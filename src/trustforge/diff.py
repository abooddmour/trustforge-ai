"""Minimal unified-diff parser: which files/lines a PR touches. Input is untrusted.

Fail closed: when a file entry in the diff cannot be read (an unusual header, a binary entry it cannot
place, a broken quoted name), `DiffParseError` is raised and the caller scans the whole tree with no
line limits. Line 0 in a file's set means "the whole file counts as changed" (binary or unreadable hunks).
"""
from __future__ import annotations

import re

from .source import split_lines

_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ESC = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
_HEADER_ONLY = ("deleted file mode", "new file mode", "old mode", "new mode", "similarity index", "index ")
WHOLE_FILE = 0


class DiffParseError(ValueError):
    pass


def _unquote(path: str) -> str:
    """Undo git's C-style quoting (`"b/caf\\303\\251.py"`); unquoted paths pass through unchanged."""
    if not (len(path) >= 2 and path.startswith('"') and path.endswith('"')):
        return path
    body, out, i = path[1:-1], bytearray(), 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out += ch.encode()
            i += 1
            continue
        nxt = body[i + 1 : i + 2]
        if nxt in _ESC:
            out.append(_ESC[nxt])
            i += 2
        elif re.fullmatch(r"[0-7]{3}", body[i + 1 : i + 4]):
            out.append(int(body[i + 1 : i + 4], 8))
            i += 4
        else:
            raise DiffParseError("unreadable quoted path in diff")
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError as e:
        raise DiffParseError("quoted path in diff is not UTF-8") from e


def _strip_side(path: str, side: str) -> str:
    path = _unquote(path.rstrip("\t").strip())
    return path[2:] if path.startswith(side + "/") else path


def _binary_target(line: str) -> str | None:
    """`Binary files a/x and b/y differ` -> `y` (None for a deleted file)."""
    rest = line[len("Binary files "):].removesuffix(" differ")
    if rest.endswith('"'):
        start = rest.rfind(' "')
        if start < 0:
            raise DiffParseError("unreadable binary entry in diff")
        target = rest[start + 1 :]
    else:
        _, sep, target = rest.rpartition(" and ")
        if not sep:
            raise DiffParseError("unreadable binary entry in diff")
    return None if target == "/dev/null" else _strip_side(target, "b")


def changed_lines(diff: str) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    cur: str | None = None
    ln = 0
    explained = True  # every `diff --git` section must end up placed, or the parse fails closed

    if diff.strip() and not any(x.startswith(("diff --git ", "+++ ")) for x in split_lines(diff)):
        raise DiffParseError("the input is not a unified diff")
    old_left = new_left = 0  # lines still owed by the current hunk: inside a hunk, everything is content

    def close_section() -> None:
        if old_left > 0 or new_left > 0:
            raise DiffParseError("a hunk in the diff is shorter than its header says")
        if not explained:
            raise DiffParseError("a file entry in the diff could not be read")

    for line in split_lines(diff):
        if old_left > 0 or new_left > 0:
            tag = line[:1]
            if tag == "+":
                if cur is not None:
                    out[cur].add(ln)
                ln += 1
                new_left -= 1
            elif tag == "-":
                old_left -= 1
            elif tag in (" ", ""):
                ln += 1
                old_left -= 1
                new_left -= 1
            elif tag != "\\":  # "\ No newline at end of file"
                raise DiffParseError("unexpected line inside a diff hunk")
            continue
        if line.startswith("diff --git "):
            close_section()
            cur, explained = None, False
        elif line.startswith("+++ "):
            path = line[4:].rstrip("\t").strip()
            cur = None if path == "/dev/null" else _strip_side(path, "b")
            if cur is not None:
                out.setdefault(cur, set())
            explained = True
        elif line.startswith("Binary files ") and line.endswith(" differ"):
            target = _binary_target(line)
            if target is not None:
                out.setdefault(target, set()).add(WHOLE_FILE)
            explained = True
        elif cur is None and (line.startswith("rename to ") or line.startswith("copy to ")):
            # a new path brings its whole content with it (notes.txt renamed to app.py becomes runnable code)
            out.setdefault(_unquote(line.split(" to ", 1)[1].strip()), set()).add(WHOLE_FILE)
            explained = True
        elif cur is None and line.startswith(_HEADER_ONLY):
            if not line.startswith("index "):
                explained = True  # mode-only change, empty new file or plain deletion: no content to scan
        elif (m := _HUNK.match(line)):
            old_left = int(m.group(1) or 1)
            ln = int(m.group(2))
            new_left = int(m.group(3) or 1)
    close_section()
    return out
