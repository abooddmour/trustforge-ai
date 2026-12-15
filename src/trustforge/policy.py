"""Deterministic, fail-closed Policy Gate. No model is involved here.

Rules (first match wins, evaluated per claim then aggregated):
- REJECTED claims are ignored.
- A claim without evidence bound to the PR head SHA can never BLOCK, but it is not ignored: it forces REVIEW
  (an agent asserted something it cannot back, so a human looks).
- VERIFIED high/critical -> BLOCK.
- VERIFIED low/medium -> REVIEW.
- UNVERIFIED (any severity): high/critical -> REVIEW, low/medium -> REVIEW as well (fail closed: unknown is never PASS).
- Gate input errors (empty sha, agent failure flag) -> BLOCK.
- No claims and all agents ran OK -> PASS.
"""
from __future__ import annotations

from .models import ChallengeStatus, Claim, Decision, Severity, Verdict

_HIGH = {Severity.HIGH, Severity.CRITICAL}


def _bound(claim: Claim, sha: str) -> bool:
    return bool(claim.evidence) and all(e.commit_sha == sha for e in claim.evidence)


def decide(head_sha: str, claims: list[Claim], agents_ok: bool = True) -> Verdict:
    if not head_sha or not agents_ok:
        return Verdict(Decision.BLOCK, head_sha or "", ("fail-closed: missing sha or agent failure",))

    decision = Decision.PASS
    reasons: list[str] = []
    for c in claims:
        if c.status is ChallengeStatus.REJECTED:
            reasons.append(f"{c.id}: rejected by challenger")
            continue
        if not _bound(c, head_sha):
            if decision is not Decision.BLOCK:
                decision = Decision.REVIEW
            reasons.append(f"{c.id}: evidence missing or not bound to {head_sha[:7]}, needs human review")
            continue
        if c.status is ChallengeStatus.VERIFIED and c.severity in _HIGH:
            decision = Decision.BLOCK
            reasons.append(f"{c.id}: verified {c.severity.value} {c.cwe or ''}".strip())
        else:
            if decision is not Decision.BLOCK:
                decision = Decision.REVIEW
            reasons.append(f"{c.id}: {c.status.value} {c.severity.value} needs human review")
    return Verdict(decision, head_sha, tuple(reasons))
