"""Static analysis evidence producer (Semgrep). Tool output, not model output."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .models import Claim, Evidence, Severity

_SEV = {"low": Severity.LOW, "medium": Severity.MEDIUM, "high": Severity.HIGH, "critical": Severity.CRITICAL}


class ScannerError(RuntimeError):
    pass


def _excerpt(root: Path, rel: str, a: int, b: int) -> str:
    try:
        lines = (root / rel).read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(lines[a - 1 : b])[:500]


def run_semgrep(root: Path, rules: Path, head_sha: str, only_files: set[str] | None = None) -> list[Claim]:
    """Run semgrep with local rules (no network) and return evidence-bound claims."""
    cmd = ["semgrep", "--config", str(rules), "--json", "--metrics=off", "--disable-version-check", "--quiet", "."]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=300, cwd=root)
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as e:
        raise ScannerError(f"semgrep produced no JSON (exit {p.returncode}): {p.stderr[-300:]}") from e
    if data.get("errors"):
        raise ScannerError(f"semgrep reported errors: {data['errors'][0].get('message', '')[:200]}")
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
