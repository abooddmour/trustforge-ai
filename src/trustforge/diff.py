"""Minimal unified-diff parser: which files/lines a PR touches. Input is untrusted."""
from __future__ import annotations

import re

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def changed_lines(diff: str) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    cur: str | None = None
    ln = 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            cur = None if path == "/dev/null" else path.removeprefix("b/")
            if cur is not None:
                out.setdefault(cur, set())
        elif (m := _HUNK.match(line)):
            ln = int(m.group(1))
        elif cur is not None and line.startswith("+") and not line.startswith("+++"):
            out[cur].add(ln)
            ln += 1
        elif cur is not None and line.startswith(" "):
            ln += 1
    return out
