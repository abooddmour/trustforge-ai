# TrustForge AI

Evidence-bound multi-agent gate for AI-generated pull requests. Findings must carry tool evidence bound to the PR head commit; an independent Challenger tries to refute them; a deterministic, fail-closed Policy Gate (Python + Rego, parity-tested) returns PASS / REVIEW / BLOCK; a human merges.

```
PR diff -> Orchestrator (deterministic)
            |-> Security Reviewer (Semgrep, local rules) -> claims + evidence @ SHA
            |-> Engineering & Test (sandboxed test run)   -> claims + command evidence
            -> Challenger (evidence re-check + LLM judgement) -> VERIFIED / REJECTED / UNVERIFIED
            -> Policy Gate (Python == Rego) -> PASS | REVIEW | BLOCK -> PR comment -> human merges
```

Built with AI-assisted development; design decisions, review and approvals are the owner's.

## Status (honest)
| Part | State |
|---|---|
| Data contracts, Policy Gate, Rego parity | done, tested |
| Semgrep reviewer, diff scoping, Challenger, sandboxed test agent | done, tested offline with a deterministic fake LLM |
| PR comment + GitHub workflow | done; ran on a real demo PR (#1), verdict comment posted (offline mode, so REVIEW) |
| Foundry provider | written from official docs, **not yet run against a live Foundry project** (call shape unit-tested with fakes) |
| Foundry tracing, agent evaluators | not started (needs Azure) |
| LLM variants of the benchmark | not run (needs Azure) |

## Quick start
```
pip install -e ".[dev]" && pytest
python -m trustforge.cli samples --sha $(printf 'a%.0s' {1..40}) --offline
```
Offline mode keeps every claim UNVERIFIED, so vulnerable code yields REVIEW, never PASS.

## Evaluation (OWASP Benchmark for Python v0.1, GPL-3.0, not vendored)
Command: `python evals/owasp_static.py <path-to-BenchmarkPython> evals/results/static-only.json`  (raw result committed in `evals/results/`).
Scope: only the 5 categories the rules target (294 of 1,230 tests: sqli, cmdi, codeinj, deserialization, hash).

**Static-only baseline (Semgrep, local rules, no tuning to the benchmark):** precision 62.1%, recall 60.6% (TP 77, FP 47, FN 50, TN 120).
Single-agent and full TrustForge variants: **not yet measured** (need a live model). The hypothesis, not a result, is that the Challenger cuts false positives, e.g. in `codeinj` (33 FP) and `cmdi`.

See [docs/PLAN.md](docs/PLAN.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
