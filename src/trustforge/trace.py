"""Minimal local tracing: one JSON line per span, so every verdict can be audited after the fact.

This is NOT Foundry/Application Insights tracing. It records what the pipeline did per PR
(scan, challenge, gate) with the commit SHA on every span, and costs nothing.
"""
from __future__ import annotations

import json
import time
import uuid
from contextlib import contextmanager
from pathlib import Path


class Tracer:
    def __init__(self, path: Path | None = None, sha: str = ""):
        self.path, self.sha, self.trace_id = path, sha, uuid.uuid4().hex
        self.spans: list[dict] = []

    @contextmanager
    def span(self, name: str, **attrs):
        rec = {"trace_id": self.trace_id, "commit_sha": self.sha, "name": name, "attrs": dict(attrs)}
        t0 = time.perf_counter()
        try:
            yield rec["attrs"]
            rec["status"] = "ok"
        except Exception as e:
            rec["status"] = "error"
            rec["attrs"]["error"] = type(e).__name__
            raise
        finally:
            rec["duration_ms"] = round((time.perf_counter() - t0) * 1000, 2)
            self.spans.append(rec)
            if self.path:
                with self.path.open("a") as f:
                    f.write(json.dumps(rec) + "\n")
