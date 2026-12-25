"""What a "line" is, and which source files the scanner can be trusted to read.

git and semgrep count lines by "\\n" only. `str.splitlines` also splits on form feeds, U+2028 and others, so one
such character in a comment would shift every later line number and push a real finding "outside the diff".
"""
from __future__ import annotations

import codecs
import io
import re
import subprocess
import tokenize
import unicodedata
from pathlib import Path

_LONE_CR = re.compile(rb"\r(?!\n)")
_ASCII_COMPATIBLE = {"utf-8", "ascii", "iso8859-1", "cp1252"}


def split_lines(text: str) -> list[str]:
    """Split on "\\n" only (dropping the "\\r" of CRLF), exactly as git and semgrep number lines."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def _has_disguised_name(data: bytes) -> bool:
    """True if a name is not in NFKC form, e.g. a fullwidth "eval": Python runs it as eval, the rules do not match it."""
    for tok in tokenize.tokenize(io.BytesIO(data).readline):
        # before Python 3.12 an f-string is one STRING token with live code inside it
        code = tok.type in (tokenize.NAME, tokenize.ERRORTOKEN) or (tok.type == tokenize.STRING and "f" in tok.string.split(tok.string[-1], 1)[0].lower())
        if code and unicodedata.normalize("NFKC", tok.string) != tok.string:
            return True
    return False


def unreadable_reason(data: bytes) -> str | None:
    """Why Python would read this source differently from the scanner, or None if they agree."""
    if _LONE_CR.search(data):
        return "a lone carriage return (Python treats it as a new line, the scanner does not)"
    if data.startswith(codecs.BOM_UTF8):
        return "a byte order mark (the scanner can miss code on the first line; save the file without it)"
    try:
        name = tokenize.detect_encoding(io.BytesIO(data).readline)[0]
        if codecs.lookup(name).name not in _ASCII_COMPATIBLE:
            return "a source encoding that can hide code from the scanner"
        if not data.isascii() and _has_disguised_name(data):
            return "an identifier written with look-alike characters (Python normalises it, the scanner does not)"
    except (SyntaxError, LookupError, UnicodeError, tokenize.TokenError):
        return "an unreadable source encoding or syntax"
    return None


_RUNNABLE = {".pyw", ".pyc", ".pyo", ".pyd", ".so", ".pth", ".pyz", ".zip", ".egg", ".whl"}


def unscanned_code(root: Path, files: list[str] | None = None) -> list[str]:
    """Changed (or, with no diff, tracked) entries that can run as Python but that the rules never read.

    Submodules, compiled or archived modules, `.PY`/`.pyw` spellings and Python scripts without an extension.
    The gate cannot judge them, so each one needs a human.
    """
    if files is None:
        try:
            p = subprocess.run(["git", "ls-files", "-z"], capture_output=True, timeout=60, cwd=root, check=True)
        except (OSError, subprocess.SubprocessError):
            return []  # not a git checkout: there is no list of what the project ships
        files = [f for f in p.stdout.decode("utf-8", "replace").split("\0") if f]
    out: list[str] = []
    for rel in sorted(files):
        path = root / rel
        suffix = path.suffix
        if path.is_dir() and not path.is_symlink():
            out.append(rel)  # a submodule: its content is not part of this checkout
        elif suffix.lower() in _RUNNABLE or (suffix.lower() == ".py" and suffix != ".py"):
            if path.exists():
                out.append(rel)
        elif not suffix and path.is_file():
            with path.open("rb") as fh:
                head = fh.readline(200)
            if head.startswith(b"#!") and b"python" in head:
                out.append(rel)
    return out
