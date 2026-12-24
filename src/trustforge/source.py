"""What a "line" is, and which source files the scanner can be trusted to read.

git and semgrep count lines by "\\n" only. `str.splitlines` also splits on form feeds, U+2028 and others, so one
such character in a comment would shift every later line number and push a real finding "outside the diff".
"""
from __future__ import annotations

import codecs
import io
import re
import tokenize

_LONE_CR = re.compile(rb"\r(?!\n)")
_ASCII_COMPATIBLE = {"utf-8", "utf-8-sig", "ascii", "iso8859-1", "cp1252"}


def split_lines(text: str) -> list[str]:
    """Split on "\\n" only (dropping the "\\r" of CRLF), exactly as git and semgrep number lines."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def unreadable_reason(data: bytes) -> str | None:
    """Why Python would read this source differently from the scanner, or None if they agree."""
    if _LONE_CR.search(data):
        return "a lone carriage return (Python treats it as a new line, the scanner does not)"
    try:
        name = tokenize.detect_encoding(io.BytesIO(data).readline)[0]
        if codecs.lookup(name).name not in _ASCII_COMPATIBLE:
            return "a source encoding that can hide code from the scanner"
    except (SyntaxError, LookupError):
        return "an unreadable source encoding"
    return None
