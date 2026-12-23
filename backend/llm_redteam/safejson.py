"""
JSON from a server under test. It is not trusted: besides being malformed it can be nested so deeply that later code runs out of stack, or carry half a
surrogate pair (a broken emoji), which Python keeps in a string but cannot write as UTF-8, so the failure would show much later, when the result is saved or shown.

  loads()        parses, refuses extreme nesting (ValueError) and makes every string storable
  join_pairs()   for text put together from pieces: an emoji split over two streamed pieces becomes whole again, a lone half is dropped
"""
import json
import re

MAX_DEPTH = 500
SURROGATE = re.compile("[\ud800-\udfff]")


def join_pairs(text: str, errors: str = "ignore") -> str:
    """Two halves next to each other become the character they stand for; a half on its own is dropped ("ignore") or shown as U+FFFD ("replace")."""
    if not SURROGATE.search(text):
        return text
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", errors)


def storable(value):
    """The same JSON value with every lone surrogate, in keys too, shown as U+FFFD. ValueError when it is nested deeper than MAX_DEPTH."""
    box = [value]
    todo = [(box, 0)]
    while todo:                                                  # no recursion: the nesting is the sender's choice
        node, depth = todo.pop()
        if depth > MAX_DEPTH:
            raise ValueError("nested too deeply")
        if isinstance(node, dict) and any(SURROGATE.search(k) for k in node if isinstance(k, str)):
            items = [(join_pairs(k, "replace") if isinstance(k, str) else k, v) for k, v in node.items()]
            node.clear()
            node.update(items)
        for k, v in (node.items() if isinstance(node, dict) else enumerate(node)):
            if isinstance(v, str):
                if SURROGATE.search(v):
                    node[k] = join_pairs(v, "replace")
            elif isinstance(v, (dict, list)):
                todo.append((v, depth + 1))
    return box[0]


def loads(raw: str | bytes, *, clean: bool = True):
    """json.loads for untrusted input: every failure is a ValueError. clean=False leaves broken characters alone, for a streamed piece whose other
    half comes in the next one (the caller then uses join_pairs on the whole text)."""
    try:
        d = json.loads(raw)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    return storable(d) if clean else d


def has_lone_surrogate(raw: bytes) -> bool:
    """Whether a JSON request body holds half a surrogate pair. Parses it only when it could; a body that does not parse is left to the validation."""
    if not re.search(rb"\\u[dD][89a-fA-F]|\xed[\xa0-\xbf]", raw):
        return False
    try:
        todo = [json.loads(raw)]
    except (ValueError, RecursionError):
        return False
    while todo:
        v = todo.pop()
        if isinstance(v, str):
            if SURROGATE.search(v):
                return True
        elif isinstance(v, dict):
            todo += v.keys()
            todo += v.values()
        elif isinstance(v, list):
            todo += v
    return False
