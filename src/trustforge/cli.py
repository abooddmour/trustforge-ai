from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .llm import FakeProvider
from .orchestrator import review
from .trace import Tracer


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trustforge")
    ap.add_argument("root", type=Path)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--diff", type=Path, help="unified diff of the PR (limits findings to changed lines)")
    ap.add_argument("--rules", type=Path, default=Path(__file__).resolve().parents[2] / "rules" / "python-security.yml")
    ap.add_argument("--offline", action="store_true", help="use the deterministic fake LLM (all claims stay UNVERIFIED)")
    ap.add_argument("--run-tests", action="store_true", help="run the project tests in the sandbox (use only in ephemeral CI)")
    ap.add_argument("--trace", type=Path, help="append one JSON line per pipeline span to this file")
    ap.add_argument("--markdown", type=Path, help="also write the PR comment markdown to this file")
    a = ap.parse_args(argv)
    llm = FakeProvider()  # real provider arrives with Foundry integration (M4)
    verdict, claims = review(a.root.resolve(), a.sha, a.diff.read_text() if a.diff else None, a.rules, llm, a.run_tests, Tracer(a.trace, a.sha) if a.trace else None)
    print(json.dumps({"decision": verdict.decision.value, "sha": verdict.commit_sha, "reasons": verdict.reasons,
                      "claims": [{"id": c.id, "status": c.status.value, "cwe": c.cwe, "severity": c.severity.value,
                                  "file": c.evidence[0].file, "line": c.evidence[0].line_start} for c in claims]}, indent=2))
    if a.markdown:
        from .comment import render
        a.markdown.write_text(render(verdict, claims))
    return {"PASS": 0, "REVIEW": 1, "BLOCK": 2}[verdict.decision.value]


if __name__ == "__main__":
    sys.exit(main())
