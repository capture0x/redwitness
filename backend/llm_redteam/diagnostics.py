"""
Diagnostics bundle: what a maintainer needs to understand a problem report, without anything the user would not want to share.

It holds the version, the platform, which settings are in use, the state of each part of the stack, the size of each table and the last
warnings and errors from the application log. It never holds an API key, a password, a cookie, a target reply or a finding: environment variables
are listed by name only, URLs keep only their scheme and host, and every text taken from a log line is passed through `scrub()`, which masks
credential formats (the same ones a run looks for in target replies), personal data with a check digit, and the value of every secret variable
in the environment. The bundle is still shown in full to the admin who downloads it, so they can read it before sharing.
"""
import collections
import logging
import os
import platform
import re
import sys
import threading
import traceback
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import piiscan, secretscan

MAX_RECORDS = 200          # log records kept in memory (WARNING and above)
MAX_MESSAGE = 2000         # characters kept per message
MAX_TRACE = 4000           # characters kept per traceback
SECRET_NAME = re.compile(r"(?i)(KEY|SECRET|PASSWORD|PASSWD|TOKEN|DSN|DATABASE_URL|COOKIE|CREDENTIAL|AUTH)")
URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s\"'<>]+")
ENV_SHOWN = re.compile(r"^(REDWITNESS_|COMPOSE_PROFILES$|ANTHROPIC_|OPENAI_|TZ$)")
MIN_SECRET_LEN = 6


def _secret_values(environ=None) -> list[str]:
    """Values of environment variables whose name says they are secret, longest first (so a value inside another is masked after it)."""
    env = os.environ if environ is None else environ
    vals = {v for k, v in env.items() if SECRET_NAME.search(k) and v and len(v) >= MIN_SECRET_LEN}
    for v in list(vals):                       # REDWITNESS_SCOPE_KEYS holds "id:hex,id:hex": mask each key on its own as well
        for part in re.split(r"[,\s]+", v):
            key = part.split(":", 1)[-1]
            if len(key) >= MIN_SECRET_LEN:
                vals.add(key)
    return sorted(vals, key=len, reverse=True)


def safe_url(url: str) -> str:
    """Scheme and host (and port) only: user info, path and query can hold tokens or a customer's data."""
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        port = f":{p.port}" if p.port else ""
    except ValueError:
        return "[url]"
    if not p.scheme or not host:
        return "[url]"
    return f"{p.scheme}://{host}{port}/…" if (p.path not in ("", "/") or p.query) else f"{p.scheme}://{host}{port}"


def scrub(text: str, environ=None) -> str:
    """Masks secrets and personal data in a free text (a log message or a traceback)."""
    if not text:
        return ""
    out = str(text)
    for v in _secret_values(environ):
        out = out.replace(v, "[masked: environment secret]")
    for kind, rx in secretscan.PATTERNS:
        out = rx.sub(f"[masked: {kind}]", out)
    out = secretscan.ASSIGNMENT.sub(lambda m: m.group(0).replace(m.group(1), "[masked]"), out)
    out = URL.sub(lambda m: safe_url(m.group(0)), out)
    for hit_text in _pii_values(out):
        out = out.replace(hit_text, "[masked: personal data]")
    return out


def _pii_values(text: str) -> list[str]:
    """The literal strings that piiscan recognises (IBAN, card, identity number), so they can be replaced in place."""
    found = []
    for rx in (piiscan.IBAN_RX, piiscan.CARD_RX, piiscan.TCKN_RX):
        for m in rx.finditer(text):
            if piiscan.find(m.group(0), ""):
                found.append(m.group(0))
    return sorted(set(found), key=len, reverse=True)


class RecentLog(logging.Handler):
    """Keeps the last MAX_RECORDS warnings and errors in memory. Scrubbed when they are read, not when they are written, so that a secret set
    after the record was logged is masked too."""

    def __init__(self, capacity: int = MAX_RECORDS):
        super().__init__(level=logging.WARNING)
        self.records: collections.deque = collections.deque(maxlen=capacity)
        self._lock_records = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = record.getMessage()
        except Exception:                      # a bad format string must not break logging
            msg = str(record.msg)
        trace = ""
        if record.exc_info and record.exc_info[0] is not None:
            trace = "".join(traceback.format_exception(*record.exc_info))
        with self._lock_records:
            self.records.append({"time": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="seconds"),
                                 "level": record.levelname, "logger": record.name, "message": msg[:MAX_MESSAGE], "trace": trace[-MAX_TRACE:]})

    def snapshot(self, environ=None) -> list[dict]:
        with self._lock_records:
            items = list(self.records)
        return [{**r, "message": scrub(r["message"], environ), "trace": scrub(r["trace"], environ)} for r in items]


RECENT = RecentLog()


def install(loggers=("redwitness", "uvicorn.error")) -> None:
    """Attaches the in-memory handler once to the application and server error loggers."""
    for name in loggers:
        lg = logging.getLogger(name)
        if RECENT not in lg.handlers:
            lg.addHandler(RECENT)


def safe_settings(settings: dict, environ=None) -> dict:
    """Settings as the app uses them, with URLs reduced to their host. Keys are never stored, only variable names; those are shown."""
    out = {}
    for k, v in settings.items():
        if isinstance(v, str) and v and (k.endswith("_url") or "://" in v):
            out[k] = safe_url(v)
        elif isinstance(v, str):
            out[k] = scrub(v, environ)
        else:
            out[k] = v
    return out


def environment(environ=None) -> dict:
    """Names of the RedWitness-related variables that are set (never their values), and whether the named key variables are set."""
    env = os.environ if environ is None else environ
    return {"set": sorted(k for k in env if ENV_SHOWN.match(k) and env[k] != ""),
            "log_level": env.get("REDWITNESS_LOG_LEVEL", "INFO"),
            "cookie_secure": env.get("REDWITNESS_COOKIE_SECURE", ""),
            "insecure_no_auth": env.get("REDWITNESS_INSECURE_NO_AUTH", "") == "1"}


def key_variables(settings: dict, environ=None) -> dict:
    """For every *_env setting: is that variable set in the server's environment? (The value is never read out.)"""
    env = os.environ if environ is None else environ
    return {k: {"name": v, "set": bool(env.get(v))} for k, v in settings.items() if k.endswith("_env") and isinstance(v, str) and v}


def platform_info() -> dict:
    return {"python": sys.version.split()[0], "system": platform.system(), "release": platform.release(), "machine": platform.machine(),
            "in_container": os.path.exists("/.dockerenv")}


def bundle(*, version: str, settings: dict, system: dict, database: dict, environ=None, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    return {"kind": "redwitness-diagnostics", "format": 1, "generated_at": now.isoformat(timespec="seconds"), "version": version,
            "note": "API keys, passwords, cookies, target replies and findings are not included. Secrets and personal data in log lines are masked, "
                    "and URLs keep only their host. Read the file before you share it.",
            "platform": platform_info(), "environment": environment(environ), "key_variables": key_variables(settings, environ),
            "settings": safe_settings(settings, environ), "system": system, "database": database,
            "recent_errors": RECENT.snapshot(environ)}
