"""Static analysis evidence producer (Semgrep). Tool output, not model output."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .models import Claim, Evidence, Severity
from .source import split_lines, unreadable_reason

_SEV = {"low": Severity.LOW, "medium": Severity.MEDIUM, "high": Severity.HIGH, "critical": Severity.CRITICAL}


class ScannerError(RuntimeError):
    pass


def _excerpt(root: Path, rel: str, a: int, b: int) -> str:
    try:
        lines = split_lines((root / rel).read_bytes().decode("utf-8", "replace"))
    except OSError:
        return ""
    return "\n".join(lines[a - 1 : b])[:500]


def _tracked_sources(root: Path) -> set[str]:
    """Every Python file the scan must cover when no diff limits it."""
    try:
        p = subprocess.run(["git", "ls-files", "-z", "--", "*.py"], capture_output=True, timeout=60, cwd=root, check=True)
        return {f for f in p.stdout.decode("utf-8", "replace").split("\0") if f and (root / f).is_file()}
    except (OSError, subprocess.SubprocessError):
        return {p.relative_to(root).as_posix() for p in root.rglob("*.py") if ".git" not in p.relative_to(root).parts}


def run_semgrep(root: Path, rules: Path, head_sha: str, only_files: set[str] | None = None) -> list[Claim]:
    """Run semgrep with local rules (no network) and return evidence-bound claims.

    Code under review cannot switch the scanner off: inline `nosemgrep` comments and `.semgrepignore`
    files are ignored, changed files are passed by name, and every Python file that should have been
    scanned must appear in semgrep's own list of scanned paths, or the scan fails (and the gate BLOCKs).
    """
    if only_files is None:
        expected, targets = _tracked_sources(root), ["."]
    else:
        expected = {f for f in only_files if f.endswith(".py")}
        missing = sorted(f for f in expected if not (root / f).is_file())
        if missing:
            raise ScannerError(f"{len(missing)} changed file(s) are not in the checked-out tree")
        targets = ["./" + f for f in sorted(expected)]
        if not targets:
            return []
    for f in sorted(expected):
        try:
            reason = unreadable_reason((root / f).read_bytes())
        except OSError:
            reason = "an unreadable file"
        if reason:
            raise ScannerError(f"a source file has {reason}")
    cmd = ["semgrep", "--config", str(rules), "--json", "--metrics=off", "--disable-version-check", "--quiet",
           "--disable-nosem", "--x-ignore-semgrepignore-files", "--", *targets]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, cwd=root)
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as e:
        raise ScannerError(f"semgrep produced no JSON (exit {p.returncode}): {p.stderr[-300:]}") from e
    if data.get("errors"):
        raise ScannerError(f"semgrep reported errors: {data['errors'][0].get('message', '')[:200]}")
    scanned = {Path(f).as_posix().removeprefix("./") for f in data.get("paths", {}).get("scanned", [])}
    skipped = expected - scanned
    if skipped:
        raise ScannerError(f"{len(skipped)} source file(s) were not scanned (too large, ignored or unreadable)")
    claims: list[Claim] = []
    for i, r in enumerate(data.get("results", [])):
        rel = Path(r["path"]).as_posix().removeprefix("./")
        if only_files is not None and rel not in only_files:
            continue
        meta = r["extra"].get("metadata", {})
        a, b = r["start"]["line"], r["end"]["line"]
        ev = Evidence(head_sha, "semgrep:" + r["check_id"].split(".")[-1], rel, a, b, _excerpt(root, rel, a, b))
        claims.append(Claim(
            id=f"sg-{i}-{r['check_id'].split('.')[-1]}",
            agent="security_reviewer",
            title=r["extra"]["message"],
            cwe=meta.get("cwe"),
            severity=_SEV.get(meta.get("tf_severity", "medium"), Severity.MEDIUM),
            evidence=(ev,),
        ))
    return claims
