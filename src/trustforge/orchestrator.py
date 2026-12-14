"""Deterministic orchestrator: fixed order, no model decides control flow."""
from __future__ import annotations

from pathlib import Path

from . import policy
from .challenger import challenge
from .diff import changed_lines
from .llm import LLMProvider
from .models import Claim, Verdict
from .scanner import run_semgrep
from .trace import Tracer


def review(root: Path, head_sha: str, diff: str | None, rules: Path, llm: LLMProvider, run_project_tests: bool = False, tracer: Tracer | None = None) -> tuple[Verdict, list[Claim]]:
    tr = tracer or Tracer(None, head_sha)
    changed = changed_lines(diff) if diff is not None else None
    try:
        with tr.span("scan", tool="semgrep") as a:
            claims = run_semgrep(root, rules, head_sha, set(changed) if changed is not None else None)
            a["claims"] = len(claims)
    except Exception:  # any scanner failure must fail closed
        with tr.span("gate", reason="scanner failure") as a:
            v = policy.decide(head_sha, [], agents_ok=False)
            a["decision"] = v.decision.value
        return v, []
    if run_project_tests:
        from .sandbox import run_tests
        with tr.span("tests", tool="pytest") as a:
            extra = run_tests(root, head_sha)
            a["failed"] = bool(extra)
        claims = claims + extra
    with tr.span("challenge") as a:
        claims = challenge(claims, root, llm, changed)
        a["statuses"] = {c.id: c.status.value for c in claims}
    with tr.span("gate") as a:
        v = policy.decide(head_sha, claims)
        a["decision"] = v.decision.value
        a["reasons"] = list(v.reasons)
    return v, claims
