# TrustForge AI

Evidence-bound multi-agent gate for AI-generated pull requests. Findings must carry tool evidence bound to the PR head commit; an independent Challenger tries to refute them; a deterministic, fail-closed Policy Gate (Python + Rego, parity-tested) returns PASS / REVIEW / BLOCK; a human merges.

```
PR diff -> Orchestrator (deterministic)
            |-> Security Reviewer (Semgrep, local rules) -> claims + evidence @ SHA
            |-> Engineering & Test (sandboxed test run)   -> claims + command evidence
            -> Challenger (evidence re-check + LLM judgement) -> VERIFIED / REJECTED / UNVERIFIED
            -> Policy Gate (Python == Rego) -> PASS | REVIEW | BLOCK -> PR comment -> human merges
```

![demo](docs/demo.gif)

The GIF is a rendering of two real offline runs (a vulnerable file gives REVIEW because no model verifies it; a clean file gives PASS). Output is condensed from the CLI's JSON.

## Status (honest)
| Part | State |
|---|---|
| Data contracts, Policy Gate, Rego parity | done, tested |
| Semgrep reviewer, diff scoping, Challenger, sandboxed test agent | done, tested offline with a deterministic fake LLM |
| PR comment + GitHub workflow | done; ran on a real demo PR (#1), verdict comment posted (offline mode, so REVIEW) |
| Foundry provider | run live against Foundry (3-call smoke test and the benchmark run) |
| Tracing | local JSONL spans per stage with commit SHA (`--trace`). **Not** Foundry/Application Insights tracing: that needs extra Azure resources and was not set up |
| Foundry agent evaluators | not used; the benchmark harness computes precision/recall directly |
| GitHub Action | runs the offline pipeline only (no model in CI, so findings stay UNVERIFIED and the verdict is REVIEW) |
| LLM variants of the benchmark | run (see Evaluation): v2 Challenger raises precision, recall stays rule-bound |

## Quick start
```
pip install -e ".[dev]" && pytest
python -m trustforge.cli samples --sha $(printf 'a%.0s' {1..40}) --offline
```
Offline mode keeps every claim UNVERIFIED, so vulnerable code yields REVIEW, never PASS.

## Evaluation (OWASP Benchmark for Python v0.1, GPL-3.0, not vendored)
Scope: the 5 categories the rules target (294 of 1,230 tests: sqli, cmdi, codeinj, deserialization, hash). Model: gpt-4.1-mini (2025-04-14, Foundry, GlobalStandard). One run per variant, temperature not controlled, no confidence intervals: treat differences of a few points as noise. Raw results: `evals/results/`.

Tests are split by a hash of the test name into two halves (`tune` / `eval`). Challenger prompt v2 was written before any per-test result of v2 existed, was not adjusted afterwards, and both halves are reported. (It was motivated by the aggregate failure of v1, so it is not blind to that.)

| Variant | LLM calls | All 294: P / R | Eval half: P / R | FP / TP (all) |
|---|---|---|---|---|
| Static only (Semgrep, local rules) | 0 | 62.1% / 60.6% | 60.3% / 64.4% | 47 / 77 |
| Single agent (model reads the whole file) | 294 | 69.4% / 98.4% | 65.9% / 98.3% | 55 / 125 |
| TrustForge v1 (Challenger sees +/-15 lines, one-word verdict) | 124 | 62.0% / 59.1% | 60.0% / 61.0% | 46 / 75 |
| **TrustForge v2** (Challenger traces source, sink, data flow) | 124 | **80.9%** / 53.5% | **83.7%** / 61.0% | **16** / 68 |

What this shows:
- v1 did not help: the Challenger rejected 3 of 124 hits.
- v2 cut false positives from 47 to 16 (about 66% fewer) and raised precision from 62.1% to 80.9%, at the cost of 9 of the 77 true positives. On the eval half precision went from 60.3% (static) to 83.7%.
- Recall is bounded by the hand-written rules (they miss about 40% of vulnerable files, and all 5 sqli cases). The single agent finds almost everything (98.4% recall) but has lower precision, and produces no commit-bound evidence or fail-closed gate.
- Not tested: combining both (use the model as an extra finder, keep the Challenger and the gate), other models, other benchmark categories, variance across repeated runs.

Commands: `python evals/owasp_static.py <bench> evals/results/static-only.json`, then `python evals/owasp_llm.py <bench> evals/results/static-claims.json both evals/results/llm-eval.json --endpoint <project endpoint> --deployment gpt-41-mini` and the same with `trustforge2`.
Live Foundry smoke test: 3 calls, `evals/results/live-smoke.json`.

See [docs/PLAN.md](docs/PLAN.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
