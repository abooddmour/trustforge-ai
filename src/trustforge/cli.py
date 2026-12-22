from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .llm import FakeProvider
from .models import Claim
from .orchestrator import review
from .trace import Tracer


def _claim_json(c: Claim) -> dict:
    """A claim may carry no evidence (e.g. a model finder that named no usable line); report it, never crash."""
    e = c.evidence[0] if c.evidence else None
    return {"id": c.id, "status": c.status.value, "cwe": c.cwe, "severity": c.severity.value,
            "file": e.file if e else None, "line": e.line_start if e else None}


def main(argv: list[str] | None = None) -> int:
    """Exit codes: 0 PASS, 1 REVIEW, 2 BLOCK. Any internal error also prints a BLOCK verdict and exits 2."""
    try:
        return _main(argv)
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001 - fail closed: a crash must never look like PASS or REVIEW
        print(json.dumps({"decision": "BLOCK", "sha": None, "reasons": [f"fail-closed: internal error ({type(e).__name__})"], "claims": []}, indent=2))
        return 2


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trustforge")
    ap.add_argument("root", type=Path)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--diff", type=Path, help="unified diff of the PR (scans only the changed files and keeps findings on changed lines)")
    ap.add_argument("--rules", type=Path, default=Path(__file__).resolve().parent / "rules" / "python-security.yml")
    ap.add_argument("--offline", action="store_true", help="use the deterministic fake LLM (all claims stay UNVERIFIED)")
    ap.add_argument("--run-tests", action="store_true", help="run the project tests in the sandbox (use only in ephemeral CI)")
    ap.add_argument("--trace", type=Path, help="append one JSON line per pipeline span to this file")
    ap.add_argument("--markdown", type=Path, help="also write the PR comment markdown to this file")
    ap.add_argument("--provider", help="ollama | groq | gemini | openai | foundry | compat, or an ordered fallback list such as ollama,groq "
                    "(default: offline, no model). Configure with TF_MODEL, TF_ENDPOINT, TF_API_KEY")
    ap.add_argument("--strict", action="store_true", help="a model may confirm a high or critical finding but never dismiss it")
    ap.add_argument("--find", action="store_true", help="let the model propose candidates in files the scanner did not flag (needs a real provider)")
    a = ap.parse_args(argv)
    if a.offline or not a.provider:
        llm = FakeProvider()
    else:
        import os

        from .providers import make_provider
        cred = None
        if "foundry" in a.provider.split(",") and os.environ.get("TF_TENANT"):
            from azure.identity import DeviceCodeCredential
            cred = DeviceCodeCredential(tenant_id=os.environ["TF_TENANT"])
        llm = make_provider({**os.environ, "TF_PROVIDER": a.provider}, credential=cred)
    verdict, claims = review(a.root.resolve(), a.sha, a.diff.read_bytes().decode("utf-8", errors="replace") if a.diff else None, a.rules, llm, a.run_tests, Tracer(a.trace, a.sha) if a.trace else None, find=a.find, strict=a.strict)
    print(json.dumps({"decision": verdict.decision.value, "sha": verdict.commit_sha, "reasons": verdict.reasons,
                      "claims": [_claim_json(c) for c in claims]}, indent=2))
    if a.markdown:
        from .comment import render
        a.markdown.write_text(render(verdict, claims))
    return {"PASS": 0, "REVIEW": 1, "BLOCK": 2}[verdict.decision.value]


if __name__ == "__main__":
    sys.exit(main())
