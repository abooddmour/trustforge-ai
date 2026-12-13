"""Engineering & Test agent: run the project's tests in a constrained subprocess.

LIMITATION (documented, not hidden): this is process-level containment only (copy of the tree,
scrubbed env, rlimits, timeout). It is NOT a security boundary against hostile code. Run it only
inside an ephemeral CI runner / container. Network isolation is the container's job.
"""
from __future__ import annotations

import os
import resource
import shutil
import subprocess
import tempfile
from pathlib import Path

from .models import Claim, Evidence, Severity

_SAFE_ENV = ("PATH", "HOME", "LANG", "PYTHONPATH")


def _limits():
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (50 * 1024**2, 50 * 1024**2))


def run_tests(root: Path, head_sha: str, cmd: list[str] | None = None, timeout: int = 120) -> list[Claim]:
    """Return claims: [] if tests pass, one medium claim if they fail/time out."""
    cmd = cmd or ["python", "-m", "pytest", "-q", "-x", "--no-header", "-p", "no:cacheprovider"]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "src"
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", ".venv", ".env", "__pycache__"))
        env = {k: os.environ[k] for k in _SAFE_ENV if k in os.environ}
        try:
            p = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, timeout=timeout, preexec_fn=_limits)
            ok, out = p.returncode == 0, (p.stdout + p.stderr)
        except subprocess.TimeoutExpired:
            ok, out = False, f"timed out after {timeout}s"
    if ok:
        return []
    ev = Evidence(head_sha, "pytest", "(command)", 0, 0, out[-1500:], kind="command")
    return [Claim("tests-failed", "eng_test", "Project tests fail or time out on this commit", None, Severity.MEDIUM, (ev,))]
