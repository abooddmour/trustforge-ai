# TrustForge AI

[![CI](https://github.com/abooddmour/trustforge-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/abooddmour/trustforge-ai/actions/workflows/ci.yml)
![license](https://img.shields.io/badge/license-MIT-green)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![gate](https://img.shields.io/badge/gate-fail--closed-success)

**An evidence-bound, multi-agent gate for AI-generated pull requests.**
Agents propose findings. An independent Challenger tries to refute them. A deterministic, fail-closed Policy Gate decides PASS, REVIEW or BLOCK. A human merges.

![demo](docs/demo.gif)

*Two real offline runs: a vulnerable file gives REVIEW (no model has verified it, so it cannot pass), a clean file gives PASS. Output is condensed from the CLI's JSON.*

## Why

AI tools now write a lot of code, and someone has to decide whether it is safe to merge. Static scanners raise many false alarms. LLM reviewers can be wrong, and a pull request can carry text aimed at the reviewer itself. TrustForge treats both as untrusted and lets code, not a model, make the final call.

## How it works

```mermaid
flowchart LR
    PR[Pull request diff] --> O[Orchestrator<br/>fixed order, no model in control]
    O --> S[Security Reviewer<br/>Semgrep + evidence @ commit SHA]
    O --> T[Engineering and Test agent<br/>sandboxed test run]
    S --> C[Challenger<br/>VERIFIED / REJECTED / UNVERIFIED]
    T --> C
    C --> G[Policy Gate<br/>Python = Rego, fail-closed]
    G --> R{PASS / REVIEW / BLOCK}
    R --> H[PR comment, human merges]
```

Three rules hold the design together:

1. **No evidence, no claim.** Every finding is bound to a file, line range and the PR head commit SHA. Evidence that does not exist at that place, or belongs to another commit, is rejected.
2. **PR content is data, never instructions.** Untrusted code is only ever sent inside a delimited data block, never in a system prompt, and the closing delimiter is neutralised.
3. **Unknown never means PASS.** A scanner or agent failure blocks. A model failure or unparseable answer leaves the claim UNVERIFIED, which the gate turns into REVIEW.

The gate exists twice, in Python ([`policy.py`](src/trustforge/policy.py)) and in Rego ([`policy/gate.rego`](policy/gate.rego)), and a test checks that both return the same decision for every case in the table.

## Results

Benchmark: [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) v0.1 (GPL-3.0, not included in this repo), the 294 tests in the 5 categories the rules cover (sqli, cmdi, codeinj, deserialization, hash). Model: gpt-4.1-mini on Microsoft Foundry. The first table is a single run per variant; the repeated-run table below has 3 runs each.

![results](docs/assets/results.png)

| Variant | LLM calls | All 294: precision / recall | Held-out half: precision / recall | False positives / true positives |
|---|---|---|---|---|
| Static only (Semgrep, local rules) | 0 | 62.1% / 60.6% | 60.3% / 64.4% | 47 / 77 |
| Single agent (model reads the whole file) | 294 | 69.4% / 98.4% | 65.9% / 98.3% | 55 / 125 |
| TrustForge v1 (Challenger sees +/-15 lines, one-word verdict) | 124 | 62.0% / 59.1% | 60.0% / 61.0% | 46 / 75 |
| **TrustForge v2** (Challenger traces source, sink and data flow) | 124 | **80.9%** / 53.5% | **83.7%** / 61.0% | **16** / 68 |

- v1 did not help: the Challenger rejected 3 of 124 static hits.
- v2 cut false positives from 47 to 16 and raised precision from 62.1% to 80.9%, at the cost of 9 of the 77 true positives.
- Recall is bounded by the hand-written rules, which miss about 40% of vulnerable files and all 5 sqli cases. The single agent finds almost everything but has lower precision, and gives no commit-bound evidence or fail-closed gate.
- Method: tests are split by a hash of the test name into two halves. The v2 prompt and the split were fixed before v2 ran and were not adjusted afterwards; both halves are reported. The prompt was motivated by v1's aggregate failure, so it is not blind to it.

### Repeated runs (3 runs per variant, same model)

| Variant | All 294: precision / recall (mean, min-max) | Held-out half: precision / recall (mean) |
|---|---|---|
| Single agent | 70.7% (70.2-71.0) / 99.2% (98.4-100) | 68.7% / 98.9% |
| TrustForge v2 | 78.2% (74.4-81.7) / 51.4% (50.4-52.8) | 78.1% / 55.9% |
| **Hybrid** (candidates = static hit or single-agent "vulnerable", each judged by the v2 Challenger, flagged only if VERIFIED) | **81.3%** (80.3-82.7) / **86.6%** (86.6-86.6) | **81.5%** / **91.5%** |

- The first v2 run (80.9%) was at the high end of its range; the 3-run mean is 78.2%.
- The hybrid was defined before it ran and was not tuned on results. It recovers most of v2's lost recall (51% to 87%) with the highest precision, but the single agent still has the highest recall.
- The hybrid exists in the evaluation harness only. The production pipeline still takes its candidates from Semgrep, because candidates found only by the model have no tool evidence to bind to a commit.
- Still one benchmark, one model and 3 runs: differences of a few points remain within noise.
- Raw files: [`evals/results/batch/`](evals/results/batch/). Command: `python evals/run_batch.py <path-to-BenchmarkPython> evals/results/static-claims.json --endpoint <endpoint> --deployment <name> --repeats 3 --workers 4`

Raw results are in [`evals/results/`](evals/results/). Commands:
```bash
python evals/owasp_static.py <path-to-BenchmarkPython> evals/results/static-only.json
python evals/owasp_llm.py <path-to-BenchmarkPython> evals/results/static-claims.json both evals/results/llm-eval.json \
    --endpoint <foundry-project-endpoint> --deployment <deployment-name>
python evals/owasp_llm.py <path-to-BenchmarkPython> evals/results/static-claims.json trustforge2 evals/results/llm-eval-trustforge2.json \
    --endpoint <foundry-project-endpoint> --deployment <deployment-name>
```

## Model providers (no Azure lock-in)

The core never talks to a vendor directly; it uses a small `LLMProvider` interface. The provider is chosen by environment variables, and no key is ever stored in the repo:

| `TF_PROVIDER` | What it uses | Needs |
|---|---|---|
| `foundry` (default) | Microsoft Foundry (`pip install -e ".[foundry]"`) | `TF_ENDPOINT`, `TF_MODEL`, Azure sign-in (`TF_TENANT` for device-code login) |
| `openai` | OpenAI API | `TF_MODEL`, `TF_API_KEY` |
| `gemini` | Gemini through its OpenAI-compatible endpoint | `TF_MODEL`, `TF_API_KEY` |
| `ollama` | Local models, no key, nothing leaves your machine | `TF_MODEL` (and Ollama running on `localhost:11434`) |
| `compat` | Any OpenAI-compatible server (vLLM, LM Studio, OpenRouter, Azure OpenAI v1, ...) | `TF_ENDPOINT` (base URL), `TF_MODEL`, optional `TF_API_KEY` (and `TF_API_KEY_HEADER=api-key` for Azure OpenAI's key header) |

```bash
export TF_PROVIDER=ollama TF_MODEL=llama3.1
python -m trustforge.cli . --sha $(git rev-parse HEAD) --provider ollama --find
```

`--find` lets the model propose candidates in files the scanner did not flag. A model-found candidate gets evidence taken from the file itself at the line the model names, bound to the commit SHA, and is capped at medium severity: a model alone can send a PR to REVIEW but can never BLOCK it. If the model gives no usable line, fails, or answers garbage, the claim carries no evidence and the gate answers REVIEW, never PASS. Claims without evidence bound to the head SHA force REVIEW too.

The OpenAI-compatible client is unit-tested against a local stub server only; it has not been run against the real OpenAI, Gemini or Ollama services. The eval results below were produced with gpt-4.1-mini on Foundry.

## Quick start (offline, no Azure needed)

```bash
pip install -e ".[dev]"
pytest                                   # 47 tests (Rego parity tests need `opa` on PATH)
python -m trustforge.cli samples --sha $(printf 'a%.0s' {1..40}) --offline --trace trace.jsonl
```
Offline mode uses a deterministic fake model that never verifies anything, so vulnerable code yields REVIEW and never PASS. `--trace` writes one JSON line per stage (scan, challenge, gate) with the commit SHA.

A [GitHub workflow](.github/workflows/trustforge.yml) runs the offline pipeline on pull requests and posts the verdict as a comment. It uses `pull_request`, not `pull_request_target`, so fork code never runs with write secrets.

## Repository layout

| Path | What |
|---|---|
| `src/trustforge/` | contracts, orchestrator, scanner, Challenger, sandboxed test agent, gate, Foundry provider, local tracing |
| `policy/gate.rego` | the same gate in Rego (OPA) |
| `rules/` | Semgrep rules used by the Security Reviewer |
| `evals/` | benchmark harness and raw results |
| `docs/` | [plan](docs/PLAN.md), [threat model](docs/THREAT_MODEL.md), [Azure setup](docs/AZURE_SETUP.md), [tracing notes](docs/TRACING_PLAN.md), [work log](docs/WORKLOG.md) |

## Limitations

- Findings come from a small hand-written rule set, so recall is bounded by it.
- The GitHub workflow has no model in CI: findings stay UNVERIFIED and the verdict is REVIEW. The model-backed Challenger was run through the benchmark harness, not wired into the workflow.
- Tracing is local (JSONL). It is not Foundry portal / Application Insights tracing.
- The test sandbox is process-level containment only, not a security boundary. Run it inside an ephemeral CI runner.
- A claim with no evidence is ignored by the gate by design ("no evidence = doesn't count").
- Single benchmark, single run per variant, Python only.

## Next

Use the model as an additional finder (to recover recall) while keeping the Challenger and the gate; repeat runs for variance; more categories and models; Foundry portal tracing; a model-backed workflow.

## License

MIT, see [LICENSE](LICENSE). The OWASP Benchmark for Python is GPL-3.0 and is not part of this repository.

## Acknowledgements

Built on [Semgrep](https://semgrep.dev/), [Open Policy Agent](https://www.openpolicyagent.org/), Microsoft Foundry and the OWASP Benchmark for Python. Built as a final project for the Founderz x Microsoft Agent Architect program.
