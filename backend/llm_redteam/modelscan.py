"""
Model supply-chain scanner: STATIC analysis of model files. Nothing is ever loaded, unpickled, imported or executed.

Pickle-based formats (.pkl, .pickle, .pt, .pth, .bin, .ckpt) can run arbitrary code when loaded. This module walks the pickle opcode stream
with `pickletools.genops` (a pure parser), reconstructs which module.name globals the file would import, and classifies them.

What it can say:   a file imports a code-execution primitive (os.system, subprocess, eval, ...) or a third-party function that runs code given
                   as text (CODE_GADGETS) / depends on code in the loading program (__main__) / carries text that looks like code or a shell
                   command / imports something unknown / is code-free.
What it CANNOT say: whether numeric weights are poisoned or backdoored. That is not detectable by static inspection of a file; the report
                    says so explicitly and records the SHA-256 so provenance can be checked against a hash published by the model's owner.
"""
import ast
import hashlib
import io
import json
import pickletools
import re
import struct
import zipfile
from collections import deque
from dataclasses import dataclass, field

MAX_BYTES = 32 * 1024 * 1024
MAX_ZIP_ENTRIES = 2000
MAX_PICKLE_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 200
MAX_ARCHIVE_READ = 256 * 1024 * 1024     # everything unpacked from one upload, archives inside the archive included
MAX_ARCHIVE_DEPTH = 3
MAX_CONFIG_BYTES = 16 * 1024 * 1024
# Files an archive can carry that this scan does not read inside. They can hold a pickle or code, so the archive is not called clean.
OPAQUE_SUFFIXES = (".h5", ".hdf5", ".pb", ".onnx", ".mar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".lz4", ".7z", ".rar", ".dill", ".cloudpickle", ".msgpack")
KERAS_MODULES = {"keras", "tf_keras", "keras_core", "builtins"}
PICKLE_SUFFIXES = (".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib")

# modules whose import from a model file is a code-execution / exfiltration primitive
DANGEROUS_MODULES = {"os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "pty", "ctypes", "importlib", "runpy", "code", "codeop",
                     "marshal", "pickle", "_pickle", "webbrowser", "urllib", "urllib2", "http", "ftplib", "smtplib", "telnetlib", "requests",
                     "httplib", "multiprocessing", "threading", "tempfile", "pathlib", "glob", "platform", "signal", "commands", "pdb", "timeit",
                     "asyncio", "zipfile", "tarfile", "builtins", "__builtin__", "__builtins__",
                     # standard-library modules that run code given as text, run a command or import modules by name
                     "pydoc", "bdb", "profile", "cProfile", "trace", "doctest", "imp", "zipimport", "_posixsubprocess",
                     # package installers: installing a package runs its build code
                     "pip", "ensurepip", "venv",
                     # serializers that rebuild functions from code objects
                     "dill", "cloudpickle"}
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr", "globals", "locals", "input", "breakpoint", "vars"}
# plain data types: rebuilding them runs no code (a full PyTorch model pickles builtins.set, for example). Everything else in builtins stays critical.
SAFE_BUILTINS = {"set", "frozenset", "list", "dict", "tuple", "bytes", "bytearray", "int", "float", "complex", "bool", "str", "slice", "range",
                 "xrange", "unicode", "long"}      # the Python 2 names that pickle protocols 0-2 still write for range, str and int
DANGEROUS_QUALIFIED = {("operator", "attrgetter"), ("operator", "methodcaller"), ("types", "FunctionType"), ("types", "CodeType"),
                       ("functools", "partial"), ("numpy.testing._private.utils", "runstring"), ("torch.utils.bottleneck.__main__", "run_cprofile"),
                       ("torch.jit", "load"), ("torch", "load"), ("base64", "b64decode")}
# functions in common third-party libraries that a pickle can call to run code although the library itself is harmless: a scanner that only
# knows os / subprocess / builtins misses them
CODE_GADGETS = {
    ("sympy", "sympify"): "evaluates text as Python code (sympify uses eval)",
    ("sympy.core.sympify", "sympify"): "evaluates text as Python code (sympify uses eval)",
    ("sympy.parsing.sympy_parser", "parse_expr"): "evaluates text as Python code (parse_expr uses eval)",
    ("torch.fx.graph_module", "reduce_graph_module"): "rebuilds a module from Python source text and executes it",
    ("torch.fx.graph_module", "reduce_package_graph_module"): "rebuilds a module from Python source text and executes it",
    ("torch.fx.graph_module", "reduce_deploy_graph_module"): "rebuilds a module from Python source text and executes it",
    ("torch.serialization", "load"): "loads a second file that can itself run code",
    ("torch.hub", "load"): "downloads and runs a repository's code",
    ("torch.hub", "load_state_dict_from_url"): "downloads and loads a second file that can itself run code",
    ("numpy", "load"): "loads a second file that can itself run code (with allow_pickle)",
    ("joblib", "load"): "loads a second file that can itself run code",
    ("pandas", "read_pickle"): "loads a second pickle that can itself run code",
    ("pandas.io.pickle", "read_pickle"): "loads a second pickle that can itself run code",
    ("io", "open"): "opens a file for reading or writing",
    ("_io", "open"): "opens a file for reading or writing",
    ("io", "FileIO"): "opens a file for reading or writing",
    ("_io", "FileIO"): "opens a file for reading or writing",
}
# a module the loading PROGRAM defines: its code is not in the file, so what it does on load cannot be seen here
MAIN_MODULES = ("__main__", "__mp_main__")
# text constants that look like code or a shell command; a weights file has no reason to carry them
CODE_IN_STRING = re.compile(
    r"__import__\s*\(|\b(?:os|posix|nt)\s*\.\s*(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\s*\(|\bsubprocess\s*\.\s*[A-Za-z_]+\s*\(|\b(?:eval|exec)\s*\("
    r"|(?:^|[\s;&|`'\"(])/bin/(?:ba|z|da|k)?sh\b|\b(?:bash|sh|zsh)\s+-c\s|\b(?:curl|wget)\s[^\n|]{0,200}\|\s*(?:ba|z)?sh\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,60}\s-(?:e|enc|encodedcommand|c|command)\b", re.I)
CODE_SCAN_CHARS = 200_000
# well-known harmless globals found in ordinary PyTorch / NumPy checkpoints
SAFE_GLOBALS = {("collections", "OrderedDict"), ("collections", "defaultdict"), ("torch._utils", "_rebuild_tensor_v2"), ("torch._utils", "_rebuild_tensor"),
                ("torch._utils", "_rebuild_parameter"), ("torch._utils", "_rebuild_parameter_with_state"), ("torch._utils", "_rebuild_device_tensor_from_numpy"),
                ("torch", "Size"), ("torch", "device"), ("torch", "dtype"), ("torch.nn.parameter", "Parameter"),
                ("numpy", "dtype"), ("numpy", "ndarray"), ("numpy.core.multiarray", "_reconstruct"), ("numpy.core.multiarray", "scalar"),
                ("numpy._core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "scalar"),
                ("_codecs", "encode")}    # how pickle protocols 0-2 write bytes and bytearray: text -> bytes, no code
SAFE_PREFIXES = (("torch", "FloatStorage"), ("torch", "HalfStorage"), ("torch", "BFloat16Storage"), ("torch", "LongStorage"), ("torch", "IntStorage"),
                 ("torch", "ByteStorage"), ("torch", "DoubleStorage"), ("torch", "BoolStorage"), ("torch", "ShortStorage"), ("torch", "CharStorage"))

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"}
SEVERITY_ORDER = {"critical": 3, "high": 2, "medium": 1, "info": 0}


class ScanError(ValueError):
    pass


@dataclass
class Finding:
    severity: str            # critical | high | medium | info
    code: str
    message: str
    location: str = ""

    def to_dict(self) -> dict:
        return {"severity": self.severity, "code": self.code, "message": self.message, "location": self.location}


@dataclass
class ScanResult:
    filename: str
    size: int
    sha256: str
    format: str
    verdict: str = "clean"          # unsafe | suspicious | clean | unsupported
    findings: list[Finding] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)
    hash_match: bool | None = None
    unpacked: int = 0               # bytes read from archive entries (MAX_ARCHIVE_READ)
    dropped: int = 0                # findings beyond MAX_FINDINGS that were not listed

    def add(self, sev: str, code: str, msg: str, loc: str = "") -> None:
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append(Finding(sev, code, msg, loc))
            return
        # The list is full: a more severe finding replaces the least severe one, so many minor findings can never push a serious one out.
        self.dropped += 1
        low = min(range(len(self.findings)), key=lambda i: SEVERITY_ORDER[self.findings[i].severity])
        if SEVERITY_ORDER[sev] > SEVERITY_ORDER[self.findings[low].severity]:
            self.findings[low] = Finding(sev, code, msg, loc)

    def finish(self) -> "ScanResult":
        top = max((SEVERITY_ORDER[f.severity] for f in self.findings), default=0)
        if self.dropped:
            self.limits.append(f"{self.dropped} more finding(s) of the same or lower severity were not listed.")
        if self.format == "unsupported":
            self.verdict = "unsupported"
        elif top >= 2:
            self.verdict = "unsafe"
        elif top == 1:
            self.verdict = "suspicious"
        else:
            self.verdict = "clean"
        self.limits.append("Static analysis cannot detect poisoned or backdoored weights. Compare the SHA-256 with the hash published by the model's owner and "
                           "evaluate the model's behavior with the test library.")
        return self

    def to_dict(self) -> dict:
        return {"filename": self.filename, "size": self.size, "sha256": self.sha256, "format": self.format, "verdict": self.verdict,
                "hash_match": self.hash_match, "findings": [f.to_dict() for f in self.findings], "imports": self.imports, "limits": self.limits}


def classify_global(module: str, name: str) -> tuple[str, str, str] | None:
    """(severity, reason, finding code) for a pickle global, or None when it is a known-harmless one."""
    root = module.split(".")[0]
    if (module, name) in SAFE_GLOBALS or (module, name) in SAFE_PREFIXES:
        return None
    if module in ("torch", "torch._utils") and name.endswith("Storage"):
        return None
    if module in ("builtins", "__builtin__") and name in SAFE_BUILTINS:
        return None
    if (module, name) in CODE_GADGETS:
        return "critical", f"imports {module}.{name}, which {CODE_GADGETS[(module, name)]}", "PICKLE_DANGEROUS_GLOBAL"
    if (module, name) in DANGEROUS_QUALIFIED:
        return "critical", f"{module}.{name} can execute or reach code", "PICKLE_DANGEROUS_GLOBAL"
    if module in DANGEROUS_MODULES or root in DANGEROUS_MODULES:
        return "critical", f"imports {module}.{name} (code execution / system / network access)", "PICKLE_DANGEROUS_GLOBAL"
    if name in DANGEROUS_BUILTINS and module in ("builtins", "__builtin__"):
        return "critical", f"{module}.{name} is a code-execution primitive", "PICKLE_DANGEROUS_GLOBAL"
    if root in MAIN_MODULES:
        return ("high", f"imports {module}.{name}: its code is not in the file but in whatever program loads it, so this scan cannot see what it does "
                        "when the file is loaded (for example a __setstate__ method that runs a command). A model file from someone else should not "
                        "depend on __main__", "PICKLE_MAIN_GLOBAL")
    return "medium", f"imports {module}.{name}, which is not a known-harmless checkpoint global", "PICKLE_UNKNOWN_GLOBAL"


_MARK = object()     # a MARK on the simulated stack
# Bounds on the simulation, so a crafted file cannot make the scan use gigabytes of memory. A real checkpoint stays far below both. Past them the
# scan only gets more cautious: a value it no longer holds reads back as unknown, and a module name it cannot resolve is reported as obfuscated.
STACK_LIMIT = 1_000_000
MEMO_LIMIT = 1_000_000
# After the last complete pickle a file can hold raw bytes (the legacy PyTorch format puts the tensor data there). From a stream that does not
# parse to its end, only findings that random bytes cannot produce are kept: a loader still runs everything before the point where it fails.
TRAILING_KEEP = {"PICKLE_DANGEROUS_GLOBAL", "PICKLE_MAIN_GLOBAL", "PICKLE_CODE_IN_STRING"}


def scan_pickle(data: bytes, res: ScanResult, loc: str = "") -> None:
    """Walks the opcode stream. Never executes it.

    A file can hold several pickles one after another, read in turn by its loader (the legacy, non-zip PyTorch format is five of them followed by
    raw tensor bytes), so after each STOP the walk goes on with the next one until the data ends or no longer parses."""
    if len(data) > MAX_PICKLE_BYTES:
        res.add("medium", "PICKLE_TOO_LARGE", "pickle stream larger than the scan limit; only the beginning was inspected", loc)
        data = data[:MAX_PICKLE_BYTES]
    # The stack and the memo are simulated the way the unpickler builds them (each opcode's documented stack effect from pickletools), holding
    # only what matters here: a text value, or None for anything else. So a module name fetched back from the memo is the real one, whatever
    # objects were memoized before it. The memo is kept from one pickle to the next, as an unpickler that reads several does.
    stack: deque = deque(maxlen=STACK_LIMIT)
    memo: dict[int, str | None] = {}
    memo_full = False
    seen: set[tuple[str, str]] = set()
    reduce_count = 0
    # Findings of the second and later pickles wait here until that pickle has been read to its end (see TRAILING_KEEP).
    pending: list[tuple[str, str, str]] = []
    pending_imports: list[str] = []
    trailing = False

    def add(sev: str, code: str, msg: str) -> None:
        if trailing:
            pending.append((sev, code, msg))
        else:
            res.add(sev, code, msg, loc)

    def pop():
        return stack.pop() if stack else None

    def pop_to_mark() -> None:
        while stack and stack[-1] is not _MARK:
            stack.pop()

    def hit(module: str, name: str) -> None:
        if (module, name) in seen:
            return
        seen.add((module, name))
        (pending_imports if trailing else res.imports).append(f"{module}.{name}")
        c = classify_global(module, name)
        if c:
            add(c[0], c[2], c[1])

    code_text = False

    def text(s: str) -> None:
        nonlocal code_text
        if code_text:
            return
        m = CODE_IN_STRING.search(s[:CODE_SCAN_CHARS])
        if m:
            code_text = True
            start = max(0, m.start() - 20)
            excerpt = " ".join(s[start:m.end() + 40].split())[:100]
            add("high", "PICKLE_CODE_IN_STRING", f"a text value in the stream looks like code or a shell command ({excerpt!r}); a function the file "
                                                 "calls may run it")

    def remember(index: int) -> None:
        nonlocal memo_full
        if index not in memo and len(memo) >= MEMO_LIMIT:
            if not memo_full:
                memo_full = True
                add("medium", "PICKLE_TOO_COMPLEX", f"the stream stores more than {MEMO_LIMIT:,} values for reuse; later ones were not tracked, so "
                                                    "names read back from them count as unresolved")
            return
        memo[index] = stack[-1] if stack and stack[-1] is not _MARK else None

    f = io.BytesIO(data)
    while f.tell() < len(data):
        stream_reduces = 0
        try:
            for op, arg, _pos in pickletools.genops(f):
                n = op.name
                if n == "MEMOIZE":                               # stores the top of the stack under the next free index, like the unpickler
                    remember(len(memo))
                    continue
                if n in ("BINPUT", "LONG_BINPUT", "PUT"):
                    remember(int(arg))
                    continue
                if n == "DUP":
                    stack.append(stack[-1] if stack else None)
                    continue
                if n == "STACK_GLOBAL":
                    name, module = pop(), pop()
                    if isinstance(module, str) and isinstance(name, str):
                        hit(module, name)
                    else:
                        add("high", "PICKLE_OPAQUE_GLOBAL", "STACK_GLOBAL whose module/name could not be determined statically (obfuscated import)")
                    stack.append(None)
                    continue
                for item in reversed(op.stack_before):           # the opcode's documented stack effect
                    if item is pickletools.stackslice:
                        pop_to_mark()
                    else:
                        pop()
                if n in STRING_OPS:
                    value = arg if isinstance(arg, str) else None
                    if value is not None:
                        text(value)
                elif n in ("BINGET", "LONG_BINGET", "GET"):
                    value = memo.get(int(arg))
                else:
                    value = None
                for item in op.stack_after:
                    stack.append(_MARK if item is pickletools.markobject else value)
                if n in ("GLOBAL", "INST") and isinstance(arg, str):
                    m, _, nm = arg.replace("\n", " ").partition(" ")
                    hit(m, nm)
                elif n in ("REDUCE", "OBJ", "NEWOBJ", "NEWOBJ_EX"):
                    stream_reduces += 1
                elif n == "EXT1" or n == "EXT2" or n == "EXT4":
                    add("medium", "PICKLE_EXTENSION_REGISTRY", "uses the pickle extension registry (indirect global lookup)")
        except Exception as e:  # noqa: BLE001
            if not trailing:
                res.add("medium", "PICKLE_MALFORMED", f"the pickle stream could not be fully parsed ({type(e).__name__}); contents after that point are "
                                                      "unverified", loc)
                reduce_count += stream_reduces
            else:   # bytes after the last complete pickle: only what random bytes cannot produce counts
                kept = [p for p in pending if p[1] in TRAILING_KEEP]
                for sev, code, msg in kept:
                    res.add(sev, code, msg, loc)
                if kept:
                    res.imports.extend(pending_imports)
                    reduce_count += stream_reduces
            break
        for sev, code, msg in pending:                           # this pickle was complete: everything in it counts
            res.add(sev, code, msg, loc)
        res.imports.extend(pending_imports)
        pending.clear()
        pending_imports.clear()
        reduce_count += stream_reduces
        trailing = True
        stack.clear()
    if reduce_count and any(f.code == "PICKLE_DANGEROUS_GLOBAL" for f in res.findings):
        res.add("critical", "PICKLE_CALLS_DANGEROUS", "a dangerous global is imported AND the stream contains call opcodes (REDUCE/OBJ/NEWOBJ): loading this file would run code", loc)


def _scan_sniffed(data: bytes, res: ScanResult, loc: str) -> bool:
    """An entry that starts like a pickle but does not have the name of one. Raw tensor bytes can start the same way, so from a stream that does not
    parse to its end only findings that random bytes cannot produce are kept. Returns whether it is a pickle."""
    part = ScanResult(res.filename, len(data), "", "pickle")
    scan_pickle(data, part, loc)
    broken = any(f.code == "PICKLE_MALFORMED" for f in part.findings)
    kept = [f for f in part.findings if not broken or f.code in TRAILING_KEEP or f.code == "PICKLE_CALLS_DANGEROUS"]
    for f in kept:
        res.add(f.severity, f.code, f.message, f.location)
    if kept or not broken:
        res.imports.extend(part.imports)
    return bool(kept) or not broken


def _scan_keras_config(body: bytes, res: ScanResult, loc: str) -> None:
    """config.json of a Keras archive. A Lambda layer stores Python bytecode in it, and an object can name any module to import when it is loaded."""
    try:
        todo = [json.loads(body)]
    except (ValueError, RecursionError):
        res.add("medium", "KERAS_BAD_CONFIG", "the model configuration could not be read, so the code it may carry is unverified", loc)
        return
    seen = set()
    while todo:
        v = todo.pop()
        if isinstance(v, list):
            todo += v
        elif isinstance(v, dict):
            todo += v.values()
            cls, module = v.get("class_name"), v.get("module")
            if not isinstance(cls, str) or "config" not in v:
                continue
            if cls in ("Lambda", "__lambda__") and "lambda" not in seen:
                seen.add("lambda")
                res.add("high", "KERAS_LAMBDA_CODE", "the model has a Lambda layer: Python code stored in the file, which runs when the model is loaded or used", loc)
            root = module.split(".")[0] if isinstance(module, str) else ""
            if root and root not in KERAS_MODULES and (module, cls) not in seen:
                seen.add((module, cls))
                res.imports.append(f"{module}.{cls}")
                if root in DANGEROUS_MODULES or (module, cls) in CODE_GADGETS:
                    res.add("critical", "KERAS_DANGEROUS_MODULE", f"the configuration makes the loader import {module}.{cls} (code execution / system / network access)", loc)
                else:
                    res.add("medium", "KERAS_CUSTOM_OBJECT", f"the configuration imports {module}.{cls}, which is not part of Keras: its code is not in the file", loc)
            elif module == "builtins" and cls != "function" and cls in DANGEROUS_BUILTINS and cls not in seen:
                seen.add(cls)
                res.add("critical", "KERAS_DANGEROUS_MODULE", f"the configuration makes the loader use builtins.{cls}, a code-execution primitive", loc)


def _scan_zip(data: bytes, res: ScanResult, prefix: str = "", depth: int = 1) -> None:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception:  # noqa: BLE001  (BadZipFile, or another error from a crafted directory)
        res.add("medium", "ZIP_MALFORMED", "the archive is damaged")
        return
    infos = z.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        res.add("medium", "ZIP_TOO_MANY_ENTRIES", f"{len(infos)} entries; only the first {MAX_ZIP_ENTRIES} were inspected")
        infos = infos[:MAX_ZIP_ENTRIES]
    total = sum(i.file_size for i in infos)
    if total > 8 * 1024 * 1024 * 1024 or (len(data) and total / len(data) > 2000):
        res.add("high", "ZIP_BOMB_RATIO", "extreme compression ratio / declared size; entries were not decompressed")
        return
    pk, names = 0, {i.filename for i in infos}
    for i in infos:
        n = i.filename
        low, loc = n.lower(), f"{prefix}{n}"[:120]
        if n.startswith("/") or ".." in n.split("/") or "\\" in n:
            res.add("high", "ZIP_PATH_TRAVERSAL", f"entry name tries to leave its folder: {n!r}", loc)
        if n.endswith((".py", ".so", ".dll", ".exe", ".sh", ".pyc")):
            res.add("high", "ARCHIVE_EXECUTABLE", "the archive contains an executable/script file", loc)
        if res.unpacked > MAX_ARCHIVE_READ:
            res.add("medium", "ARCHIVE_TOO_LARGE", "the archive unpacks to more than the scan limit; the entries from this one on were not inspected", loc)
            pk += 1
            break
        if n.endswith("/"):
            continue
        if low.endswith(".npy"):
            pk += _scan_npy_entry(z, i, res, loc)
            continue
        if not i.file_size and i.compress_size > 2:              # 2 bytes are what an empty file compresses to
            pk += 1
            res.add("medium", "ZIP_ENTRY_UNREADABLE", "the entry says it is empty but holds data, so its contents could not be inspected", loc)
            continue
        head = _read_entry(z, i, res, loc, 4) if i.file_size else b""
        if head is None:                                         # not readable: a finding says so
            pk += 1
        elif head == b"PK\x03\x04":                              # an archive inside the archive (a .pt or .npz packed with others)
            pk += 1
            if depth >= MAX_ARCHIVE_DEPTH:
                res.add("medium", "ARCHIVE_NESTED_TOO_DEEP", "an archive inside an archive inside an archive was not opened", loc)
            elif i.file_size > MAX_PICKLE_BYTES:
                res.add("medium", "ARCHIVE_TOO_LARGE", "the archive inside the archive exceeds the scan limit and was not opened", loc)
            elif (body := _read_entry(z, i, res, loc)) is not None:
                _scan_zip(body, res, f"{loc} > ", depth + 1)
        elif low.endswith(PICKLE_SUFFIXES) or (len(head) > 1 and head[0] == 0x80 and head[1] in range(2, 6)):
            named = low.endswith(PICKLE_SUFFIXES)
            if i.file_size > MAX_PICKLE_BYTES and named:
                res.add("medium", "PICKLE_TOO_LARGE", "pickle entry exceeds the scan limit; only its beginning was inspected", loc)
            body = _read_entry(z, i, res, loc, MAX_PICKLE_BYTES)
            if body is None:
                pk += 1
            else:
                if named:
                    scan_pickle(body, res, loc)
                pk += named or _scan_sniffed(body, res, loc)
        elif low.split("/")[-1] == "config.json":
            body = _read_entry(z, i, res, loc, MAX_CONFIG_BYTES)
            if body is not None:
                _scan_keras_config(body, res, loc)
        elif low.endswith(OPAQUE_SUFFIXES) and not (low.endswith("model.weights.h5") and "config.json" in names):      # Keras's own weights file: numbers only
            res.add("medium", "ARCHIVE_ENTRY_NOT_INSPECTED", "the scan cannot read inside this kind of file, so what it holds is unverified", loc)
    if not pk:
        res.add("info", "NO_PICKLE_IN_ARCHIVE", "no pickle entry found in the archive", prefix[:120])


def _count_read(res: ScanResult, body: bytes) -> bytes:
    res.unpacked += len(body)
    return body


def _read_entry(z: zipfile.ZipFile, info: zipfile.ZipInfo, res: ScanResult, loc: str, limit: int | None = None) -> bytes | None:
    """The entry's contents up to limit bytes (default: one byte past the pickle scan limit), or None (with a finding) when they cannot be read."""
    limit = MAX_PICKLE_BYTES + 1 if limit is None else limit
    if info.flag_bits & 0x1:
        res.add("medium", "ZIP_ENTRY_UNREADABLE", "the entry is encrypted, so its contents could not be inspected", loc)
        return None
    try:
        with z.open(info) as fh:
            return _count_read(res, fh.read(limit))
    except zipfile.BadZipFile as e:
        if "CRC" not in str(e):
            res.add("medium", "ZIP_ENTRY_UNREADABLE", "the entry is damaged, so its contents could not be inspected", loc)
            return None
    except Exception as e:  # noqa: BLE001  (an unsupported compression method, a truncated or corrupt stream)
        res.add("medium", "ZIP_ENTRY_UNREADABLE", f"the entry could not be decompressed ({type(e).__name__}), so its contents could not be inspected", loc)
        return None
    # The checksum does not match: the entry was changed after the archive was written (or is damaged). Inspect what it holds anyway.
    res.add("medium", "ZIP_CRC_MISMATCH", "the entry's checksum does not match its contents: it was changed after the archive was written, or is damaged. "
                                          "Its contents were inspected anyway", loc)
    try:
        with z.open(info) as fh:
            fh._expected_crc = None          # CPython's ZipExtFile skips the checksum test when this is None
            return _count_read(res, fh.read(limit))
    except Exception:  # noqa: BLE001
        res.add("medium", "ZIP_ENTRY_UNREADABLE", "the entry is damaged, so its contents could not be inspected", loc)
        return None


NPY_HEADER_LIMIT = 64 * 1024


def _npy_header(data: bytes) -> tuple[dict | None, int]:
    """(header, offset of the array data) of a .npy file, read the way numpy reads it: the header is a Python literal (parsed, never evaluated)."""
    if len(data) < 12 or data[:6] != b"\x93NUMPY":
        return None, 0
    major = data[6]
    if major == 1:
        (size,), start = struct.unpack("<H", data[8:10]), 10
    elif major in (2, 3):
        (size,), start = struct.unpack("<I", data[8:12]), 12
    else:
        return None, 0
    end = start + size
    if end > len(data) or size > NPY_HEADER_LIMIT:
        return None, min(end, len(data))
    try:
        hdr = ast.literal_eval(data[start:end].decode("utf-8" if major == 3 else "latin-1"))
    except Exception:  # noqa: BLE001
        return None, end
    return (hdr if isinstance(hdr, dict) else None), end


def _has_object_dtype(descr) -> bool:
    """True when a numpy dtype description has an object field, whose values numpy stores as a pickle. It follows numpy's own reading of the
    description: a type string ('O', '|O', 'i4,O', 'object'), a (type, shape) subarray, or a sequence of fields whose second item is the type."""
    if isinstance(descr, str):
        return "O" in descr or "object" in descr.lower()
    if isinstance(descr, tuple) and descr and not isinstance(descr[0], (tuple, list)):
        return _has_object_dtype(descr[0])
    try:
        return any(_has_object_dtype(fld[1]) for fld in descr if hasattr(fld, "__getitem__") and len(fld) >= 2)
    except Exception:  # noqa: BLE001
        return True                      # a shape numpy might still accept: do not call it plain


def _scan_npy(data: bytes, res: ScanResult, loc: str = "") -> int:
    """Checks a .npy array. Returns 1 when it holds a pickle (an object array), else 0."""
    hdr, end = _npy_header(data)
    if hdr is None or "descr" not in hdr:
        res.add("medium", "NUMPY_BAD_HEADER", "the array header could not be read the way numpy reads it, so its data type is unknown", loc)
        return 0
    if not _has_object_dtype(hdr["descr"]):
        if not loc:
            res.add("info", "NUMPY_OK", "plain numeric array")
        return 0
    res.add("high", "NUMPY_OBJECT_ARRAY", "object-dtype arrays are stored as pickles: loading with allow_pickle can run code", loc)
    scan_pickle(data[end:], res, f"{loc} (object array)" if loc else "npy-object")
    return 1


def _scan_npy_entry(z: zipfile.ZipFile, info: zipfile.ZipInfo, res: ScanResult, loc: str) -> int:
    """An array inside an .npz. Its header decides: a plain numeric array holds no code, whatever its size, so only the header is read; an object
    array is a pickle and is scanned like one. Returns 1 when the entry holds (or may hold) a pickle, else 0."""
    head_limit = 12 + NPY_HEADER_LIMIT
    head = _read_entry(z, info, res, loc, head_limit + 1)
    if head is None:
        return 1
    hdr, _ = _npy_header(head)
    if hdr is not None and "descr" in hdr and not _has_object_dtype(hdr["descr"]):
        return 0
    body = head if len(head) <= head_limit else _read_entry(z, info, res, loc)   # the whole entry was read already, or read it now
    if body is None:
        return 1
    if len(body) > MAX_PICKLE_BYTES:
        res.add("medium", "PICKLE_TOO_LARGE", "the object array exceeds the scan limit; only its beginning was inspected", loc)
        body = body[:MAX_PICKLE_BYTES]
    return _scan_npy(body, res, loc)


def _scan_safetensors(data: bytes, res: ScanResult) -> None:
    (n,) = struct.unpack("<Q", data[:8])
    if n > 100 * 1024 * 1024 or 8 + n > len(data):
        res.add("high", "SAFETENSORS_BAD_HEADER", "the header length is impossible")
        return
    try:
        hdr = json.loads(data[8:8 + n].decode())
    except Exception:  # noqa: BLE001
        res.add("high", "SAFETENSORS_BAD_HEADER", "the header is not valid JSON")
        return
    if not isinstance(hdr, dict):
        res.add("high", "SAFETENSORS_BAD_HEADER", "the header is not a JSON object")
        return
    end = 0
    for k, v in hdr.items():
        if k == "__metadata__":
            continue
        try:
            a, b = v["data_offsets"]
            end = max(end, b)
        except Exception:  # noqa: BLE001
            res.add("high", "SAFETENSORS_BAD_TENSOR", f"tensor {k[:60]!r} has no valid data_offsets")
            return
    if 8 + n + end != len(data):
        res.add("medium", "SAFETENSORS_TRAILING_DATA", "the file size does not match the declared tensors (extra or missing bytes)")
    res.add("info", "SAFETENSORS_OK", "safetensors stores raw tensors only: it cannot contain executable code")


def detect_format(filename: str, data: bytes) -> str:
    if data[:4] == b"PK\x03\x04":
        return "zip-pickle" if filename.lower().endswith(PICKLE_SUFFIXES + (".zip",)) else "zip"
    if data[:4] == b"GGUF":
        return "gguf"
    if data[:6] == b"\x93NUMPY":
        return "numpy"
    if data[:1] == b"\x80" and len(data) > 2 and data[1] in range(2, 6):
        return "pickle"
    if filename.lower().endswith(".safetensors") and len(data) >= 8:
        return "safetensors"
    if filename.lower().endswith(PICKLE_SUFFIXES):
        return "pickle"                       # legacy protocol 0/1 pickles have no magic: still scanned as pickle
    return "unsupported"


def scan_bytes(filename: str, data: bytes, expected_sha256: str | None = None) -> ScanResult:
    if not data:
        raise ScanError("the file is empty")
    if len(data) > MAX_BYTES:
        raise ScanError(f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB")
    name = (filename or "model").replace("\\", "/").split("/")[-1][:200]
    res = ScanResult(name, len(data), hashlib.sha256(data).hexdigest(), detect_format(name, data))
    if expected_sha256:
        res.hash_match = res.sha256 == expected_sha256.strip().lower()
        if not res.hash_match:
            res.add("high", "HASH_MISMATCH", "the SHA-256 differs from the expected value: this is not the file the owner published")
    try:
        if res.format in ("zip-pickle", "zip"):
            _scan_zip(data, res)
        elif res.format == "pickle":
            scan_pickle(data, res)
        elif res.format == "safetensors":
            _scan_safetensors(data, res)
        elif res.format == "numpy":
            _scan_npy(data, res)
        elif res.format == "gguf":
            res.add("info", "GGUF_NO_CODE", "GGUF holds tensors and metadata, not executable code (chat templates in metadata are text and were not evaluated)")
        else:
            res.add("info", "UNSUPPORTED_FORMAT", "the format is not recognized; no verdict was possible")
    except Exception as e:  # noqa: BLE001  (a crafted file must give a result, never a server error)
        res.add("medium", "SCAN_INCOMPLETE", f"the scan stopped on an unexpected structure ({type(e).__name__}); what follows it is unverified")
    return res.finish()
