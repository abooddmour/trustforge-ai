# TrustForge AI

Evidence-bound multi-agent gate for AI-generated pull requests. Findings must carry tool evidence bound to the PR head commit; an independent Challenger tries to refute them; a deterministic, fail-closed Policy Gate (Python + Rego, parity-tested) returns PASS / REVIEW / BLOCK; a human merges.

```
PR diff -> Orchestrator (deterministic)
            |-> Security Reviewer (Semgrep, local rules) -> claims + evidence @ SHA
            |-> Engineering & Test (sandboxed test run)   -> claims + command evidence
            -> Challenger (evidence re-check + LLM judgement) -> VERIFIED / REJECTED / UNVERIFIED
            -> Policy Gate (Python == Rego) -> PASS | REVIEW | BLOCK -> PR comment -> human merges
```

## Status (honest)
| Part | State |
|---|---|
| Data contracts, Policy Gate, Rego parity | done, tested |
| Semgrep reviewer, diff scoping, Challenger, sandboxed test agent | done, tested offline with a deterministic fake LLM |
| PR comment + GitHub workflow | done; ran on a real demo PR (#1), verdict comment posted (offline mode, so REVIEW) |
| Foundry provider | run live against Foundry (3-call smoke test and the benchmark run) |
| Foundry tracing, agent evaluators | not started (needs Azure) |
| LLM variants of the benchmark | run once (see Evaluation); Challenger did not improve precision |

## Quick start
```
pip install -e ".[dev]" && pytest
python -m trustforge.cli samples --sha $(printf 'a%.0s' {1..40}) --offline
```
Offline mode keeps every claim UNVERIFIED, so vulnerable code yields REVIEW, never PASS.

## Evaluation (OWASP Benchmark for Python v0.1, GPL-3.0, not vendored)
Scope: the 5 categories the rules target (294 of 1,230 tests: sqli, cmdi, codeinj, deserialization, hash). Model: gpt-4.1-mini (2025-04-14, Foundry, GlobalStandard). One run per variant, temperature not controlled, so treat differences of a few points as noise. Raw results: `evals/results/`.

| Variant | LLM calls | Precision | Recall | TP / FP / FN / TN |
|---|---|---|---|---|
| Static only (Semgrep, local rules) | 0 | 62.1% | 60.6% | 77 / 47 / 50 / 120 |
| Single agent (model reads the whole file) | 294 | 69.4% | 98.4% | 125 / 55 / 2 / 112 |
| TrustForge (Semgrep + Challenger on the hit) | 124 | 62.0% | 59.1% | 75 / 46 / 52 / 121 |

**Result: the hypothesis that the Challenger improves precision was not supported.** The Challenger rejected only 3 of 124 static hits (2 real vulnerabilities and 1 false positive), so TrustForge behaves almost exactly like the static baseline. Recall is capped by the hand-written rules (they miss about 40% of the vulnerable files), which the single agent does not suffer from because it reads every file. The single agent has the best numbers here, but it produces no evidence bound to a commit and has no fail-closed gate, which is the property TrustForge is built for. Possible reasons for the weak Challenger (not tested): the prompt asks for a verdict without requiring a data-flow trace, and the benchmark's false positives are data-flow traps that look vulnerable locally.

Commands: `python evals/owasp_static.py <bench> evals/results/static-only.json`, then `python evals/owasp_llm.py <bench> evals/results/static-claims.json both evals/results/llm-eval.json --endpoint <project endpoint> --deployment gpt-41-mini`.
Live Foundry smoke test: 3 calls, `evals/results/live-smoke.json`.

See [docs/PLAN.md](docs/PLAN.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
