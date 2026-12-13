"""Deterministic orchestrator: fixed order, no model decides control flow."""
from __future__ import annotations

from pathlib import Path

from . import policy
from .challenger import challenge
from .diff import changed_lines
from .llm import LLMProvider
from .models import Claim, Verdict
from .scanner import run_semgrep


def review(root: Path, head_sha: str, diff: str | None, rules: Path, llm: LLMProvider, run_project_tests: bool = False) -> tuple[Verdict, list[Claim]]:
    changed = changed_lines(diff) if diff is not None else None
    try:
        claims = run_semgrep(root, rules, head_sha, set(changed) if changed is not None else None)
    except Exception:  # any scanner failure must fail closed
        return policy.decide(head_sha, [], agents_ok=False), []
    if run_project_tests:
        from .sandbox import run_tests
        claims = claims + run_tests(root, head_sha)
    claims = challenge(claims, root, llm, changed)
    return policy.decide(head_sha, claims), claims
