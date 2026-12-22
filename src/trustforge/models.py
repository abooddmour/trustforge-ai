"""Core data contracts. Every claim must carry evidence bound to a commit SHA."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ChallengeStatus(str, Enum):
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    UNVERIFIED = "UNVERIFIED"


class Decision(str, Enum):
    PASS = "PASS"  # noqa: S105 (a verdict, not a password)
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


@dataclass(frozen=True)
class Evidence:
    """A fact produced by a tool (not by a model), tied to one commit."""
    commit_sha: str
    tool: str            # e.g. "semgrep"
    file: str
    line_start: int
    line_end: int
    excerpt: str = ""
    kind: str = "source"   # "source" = file lines; "command" = captured tool output


@dataclass(frozen=True)
class Claim:
    id: str
    agent: str           # which agent made it
    title: str
    cwe: str | None
    severity: Severity
    evidence: tuple[Evidence, ...] = ()
    status: ChallengeStatus = ChallengeStatus.UNVERIFIED


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    commit_sha: str
    reasons: tuple[str, ...] = field(default_factory=tuple)
