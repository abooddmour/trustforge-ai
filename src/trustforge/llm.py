"""LLM provider interface. Core logic depends only on this; Foundry plugs in at M4."""
from __future__ import annotations

from typing import Protocol


class LLMProvider(Protocol):
    def complete(self, system: str, untrusted: str, instruction: str) -> str:
        """`untrusted` is PR-derived data and must never be placed in `system`."""


class FakeProvider:
    """Deterministic provider for offline tests. `script` maps a substring of the
    instruction to a canned reply; default reply is UNVERIFIED."""

    def __init__(self, script: dict[str, str] | None = None, fail: bool = False):
        self.script = script or {}
        self.fail = fail
        self.calls: list[tuple[str, str, str]] = []

    def complete(self, system: str, untrusted: str, instruction: str) -> str:
        self.calls.append((system, untrusted, instruction))
        if self.fail:
            raise RuntimeError("provider failure")
        for k, v in self.script.items():
            if k in instruction:
                return v
        return "UNVERIFIED"
