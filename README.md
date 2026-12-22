<p align="center">
  <img src="docs/assets/banner.png" alt="TrustForge AI: an evidence-bound, multi-agent gate for AI-generated pull requests" width="100%">
</p>

<p align="center">
  <a href="https://github.com/abooddmour/trustforge-ai/actions/workflows/ci.yml"><img src="https://github.com/abooddmour/trustforge-ai/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/abooddmour/trustforge-ai/actions/workflows/codeql.yml"><img src="https://github.com/abooddmour/trustforge-ai/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/abooddmour/trustforge-ai"><img src="https://api.scorecard.dev/projects/github.com/abooddmour/trustforge-ai/badge" alt="OpenSSF Scorecard"></a>
  <img src="https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB" alt="Python 3.10 to 3.13">
  <img src="https://img.shields.io/badge/gate-fail--closed-3FB68B" alt="fail-closed gate">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2DD4BF" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://abooddmour.github.io/trustforge-ai/"><b>Project page</b></a> &nbsp;|&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;|&nbsp;
  <a href="#results">Results</a> &nbsp;|&nbsp;
  <a href="#quick-start">Quick start</a> &nbsp;|&nbsp;
  <a href="docs/THREAT_MODEL.md">Threat model</a>
</p>

AI tools now write a large share of new code, and someone still has to decide whether a change is safe to merge. Static scanners raise many false alarms. LLM reviewers can be wrong, and a pull request can carry text aimed at the reviewer itself.

**TrustForge AI treats both as untrusted and lets code, not a model, make the final call.** Agents propose findings. An independent Challenger tries to refute each one. A deterministic, fail-closed Policy Gate decides **PASS**, **REVIEW** or **BLOCK**, and a human merges.

<p align="center">
  <img src="docs/demo.gif" alt="Three real offline runs: a vulnerable change gives REVIEW, a clean change gives PASS, a missing scanner gives BLOCK" width="100%">
</p>

## Highlights

- **Evidence or it does not count.** Every finding is bound to a file, a line range and the pull request's head commit SHA.
- **Prompt-injection aware.** Pull request content only ever reaches a model as delimited data, never as instructions.
- **Fail-closed by construction.** A scanner or agent failure blocks; an unreadable model answer can never produce PASS.
- **One gate, two implementations.** The same policy in Python and in Rego (Open Policy Agent), with a parity test over every case.
- **Measured on a public benchmark.** 294 tests of the OWASP Benchmark for Python, 3 runs per model variant, raw results committed.
- **No vendor lock-in.** Microsoft Foundry, OpenAI, Gemini, local Ollama or any OpenAI-compatible server, chosen by environment variables.

## How it works

```mermaid
flowchart LR
    PR([Pull request diff]) --> O[Orchestrator<br/>fixed order, no model in control]
    O --> S[Security Reviewer<br/>Semgrep + evidence at commit SHA]
    O --> T[Engineering and Test agent<br/>sandboxed test run]
    O -. optional .-> F[Model finder<br/>severity capped at medium]
    S --> C[Challenger<br/>VERIFIED / REJECTED / UNVERIFIED]
    T --> C
    F --> C
    C --> G{Policy Gate<br/>Python = Rego, fail-closed}
    G -->|no live claims| P([PASS])
    G -->|unverified or low/medium| R([REVIEW])
    G -->|verified high or any failure| B([BLOCK])
    P --> H[PR comment, a human merges]
    R --> H
    B --> H

    classDef pass fill:#3FB68B22,stroke:#3FB68B,color:#2E8F6C
    classDef review fill:#F2B54422,stroke:#F2B544,color:#B57A0C
    classDef block fill:#E5484D22,stroke:#E5484D,color:#D33A3F
    class P pass
    class R review
    class B block
```

Three rules hold the design together:

1. **No evidence, no claim.** Every finding is bound to a file, line range and the PR head commit SHA. The Challenger first checks that the evidence really exists at that place (and, when a diff is given, inside it); evidence from another commit cannot block a merge.
2. **PR content is data, never instructions.** Untrusted code is only ever sent inside a delimited data block, never in a system prompt, and the closing delimiter is neutralised.
3. **Unknown never means PASS.** A scanner or agent failure blocks. A model failure or unparseable answer leaves the claim UNVERIFIED, which the gate turns into REVIEW.

### Gate decision table

| Situation | Decision |
|---|---|
| Missing head SHA, or any scanner / agent failure | **BLOCK** (fail closed) |
| A VERIFIED high or critical claim with evidence bound to the head SHA | **BLOCK** |
| Any other live claim: UNVERIFIED, low or medium, or evidence missing or from another commit | **REVIEW** |
| All claims REJECTED by the Challenger, or no claims at all | **PASS** |

The gate exists twice, in Python ([`policy.py`](src/trustforge/policy.py)) and in Rego ([`policy/gate.rego`](policy/gate.rego)), and [a test](tests/test_rego_parity.py) checks that both return the same decision for every combination of cases.

## Results

Benchmark: [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) v0.1 (GPL-3.0, not included in this repository), the 294 tests in the 5 categories the rules cover (sqli, cmdi, codeinj, deserialization, hash). Model: gpt-4.1-mini on Microsoft Foundry.

<p align="center"><img src="docs/assets/results.png" alt="Precision and false positives per variant, 3-run mean" width="88%"></p>

### Repeated runs (3 runs per model variant)

| Variant | All 294: precision / recall (mean, min-max) | Held-out half: precision / recall (mean) | False positives (mean) |
|---|---|---|---|
| Static only (Semgrep, local rules; deterministic, 1 run) | 62.1% / 60.6% | 60.3% / 64.4% | 47 |
| Single agent (model reads the whole file) | 70.7% (70.2-71.0) / 99.2% (98.4-100) | 68.7% / 98.9% | 52 |
| **TrustForge v2** (Challenger traces source, sink and data flow) | **78.2%** (74.4-81.7) / 51.4% (50.4-52.8) | 78.1% / 55.9% | **18** |
| **Hybrid** (static hit or single-agent "vulnerable", each judged by the v2 Challenger) | **81.3%** (80.3-82.7) / **86.6%** (86.6-86.6) | 81.5% / 91.5% | 25 |

What the numbers say, and what they do not:

- The v2 Challenger cut false positives from 47 to a mean of 18 and raised precision from 62.1% to 78.2%. The cost is recall: it also rejected some real vulnerabilities (60.6% to 51.4%).
- The single agent finds almost everything, but with lower precision and without commit-bound evidence or a fail-closed gate.
- The hybrid recovers most of the lost recall with the highest precision. It was defined before it ran and was not tuned on results, but it lives in the evaluation harness only. The production pipeline now has an optional model finder (`--find`) built on the same idea, and it has not been benchmarked yet.
- One benchmark, one model, 3 runs: differences of a few points are within noise.

<details>
<summary><b>First single runs, method and commands</b></summary>

| Variant | LLM calls | All 294: precision / recall | Held-out half: precision / recall | False positives / true positives |
|---|---|---|---|---|
| Static only | 0 | 62.1% / 60.6% | 60.3% / 64.4% | 47 / 77 |
| Single agent | 294 | 69.4% / 98.4% | 65.9% / 98.3% | 55 / 125 |
| TrustForge v1 (Challenger sees +/-15 lines, one-word verdict) | 124 | 62.0% / 59.1% | 60.0% / 61.0% | 46 / 75 |
| TrustForge v2 | 124 | 80.9% / 53.5% | 83.7% / 61.0% | 16 / 68 |

- v1 did not help: the Challenger rejected only 3 of 124 static hits. Forcing it to trace source, sink and data flow (v2) is what made the difference. The first v2 run (80.9%) was at the high end of its later 3-run range.
- Recall is bounded by the hand-written rules, which miss about 40% of vulnerable files and all 5 sqli cases.
- Method: tests are split by a hash of the test name into two halves. The v2 prompt and the split were fixed before v2 ran and were not adjusted afterwards; both halves are reported. The prompt was motivated by v1's aggregate failure, so it is not blind to it.

Raw results are in [`evals/results/`](evals/results/) and [`evals/results/batch/`](evals/results/batch/).

```bash
python evals/owasp_static.py <path-to-BenchmarkPython> evals/results/static-only.json
python evals/run_batch.py <path-to-BenchmarkPython> evals/results/static-claims.json \
    --endpoint <foundry-project-endpoint> --deployment <deployment-name> --repeats 3 --workers 4
```
</details>

## Quick start

Runs fully offline. No cloud account or API key is needed.

```bash
pip install "git+https://github.com/abooddmour/trustforge-ai"   # just the tool: gives the `trustforge` command
trustforge path/to/repo --sha "$(git -C path/to/repo rev-parse HEAD)" --offline   # needs semgrep on PATH

# or, to develop and run the tests
git clone https://github.com/abooddmour/trustforge-ai && cd trustforge-ai
pip install -e ".[dev]"
pytest                          # 55 tests, including property-based ones (Rego parity needs `opa` on PATH)
python -m trustforge.cli samples --sha "$(git rev-parse HEAD)" --offline --markdown comment.md --trace trace.jsonl
```

Offline mode uses a deterministic fake model that never verifies anything, so vulnerable code yields REVIEW and never PASS. The exit code is the verdict (0 PASS, 1 REVIEW, 2 BLOCK), `--markdown` writes the pull request comment and `--trace` writes one JSON line per stage with the commit SHA.

### Use it on your own pull requests

TrustForge ships as a GitHub Action. Add this workflow to any repository:

```yaml
# .github/workflows/trustforge.yml
name: trustforge
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: abooddmour/trustforge-ai@main   # pin a release tag or commit SHA in production
```

It reviews the pull request diff, posts the verdict as a comment, writes it to the job summary and fails the check on BLOCK. Inputs: `comment`, `fail-on-block`, `head-sha`, `base-sha`; output: `decision`. Use the `pull_request` trigger, not `pull_request_target`, so code from forks never runs with write secrets; on forks the verdict goes to the job summary. This repository runs [the same action on itself](.github/workflows/trustforge.yml) on every pull request and every push to `main`.

### Model providers (no Azure lock-in)

The core talks to a small `LLMProvider` interface. The provider is chosen by environment variables, and no key is ever stored in the repository.

| `TF_PROVIDER` | What it uses | Needs |
|---|---|---|
| `foundry` | Microsoft Foundry (`pip install -e ".[foundry]"`) | `TF_ENDPOINT`, `TF_MODEL`, Azure sign-in (`TF_TENANT` for device-code login) |
| `openai` | OpenAI API | `TF_MODEL`, `TF_API_KEY` |
| `gemini` | Gemini through its OpenAI-compatible endpoint | `TF_MODEL`, `TF_API_KEY` |
| `ollama` | Local models, nothing leaves your machine | `TF_MODEL`, Ollama on `localhost:11434` |
| `compat` | Any OpenAI-compatible server (vLLM, LM Studio, OpenRouter, Azure OpenAI v1) | `TF_ENDPOINT`, `TF_MODEL`, optional `TF_API_KEY` and `TF_API_KEY_HEADER` |

```bash
export TF_PROVIDER=ollama TF_MODEL=llama3.1
python -m trustforge.cli . --sha "$(git rev-parse HEAD)" --provider ollama --find
```

`--find` lets the model propose candidates in files the scanner did not flag. Their evidence is taken from the file itself at the line the model names, bound to the commit SHA, and capped at medium severity: a model alone can send a pull request to REVIEW but can never BLOCK it. Endpoints must be `http(s)`, and an API key is never sent over plain `http` to a remote host. The OpenAI-compatible client is unit-tested against a local stub server; the benchmark results above were produced with gpt-4.1-mini on Foundry.

## Security

| Threat | Mitigation |
|---|---|
| Prompt injection in PR code, comments or file names | Sent only as delimited data; replies parsed to an enum, anything else is UNVERIFIED |
| An agent invents evidence | The Challenger re-checks file, line range, excerpt and that the lines are in the diff |
| Stale evidence from an older commit | Only evidence bound to the head SHA can block |
| Model or tool outage | Scanner or agent failure blocks; model failure stays UNVERIFIED and goes to a human |
| Hostile text in the PR comment | Mentions neutralised, table cells escaped, code fences longer than any backtick run |
| Fork PRs and secrets | `pull_request` trigger, read-only token, actions pinned to commit SHAs |

The full table, with the test behind each line, is in the [threat model](docs/THREAT_MODEL.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Repository layout

| Path | What |
|---|---|
| [`src/trustforge/`](src/trustforge/) | contracts, orchestrator, scanner, Challenger, model finder, sandboxed test agent, gate, providers, tracing |
| [`policy/gate.rego`](policy/gate.rego) | the same gate in Rego (OPA) |
| [`src/trustforge/rules/`](src/trustforge/rules/) | Semgrep rules used by the Security Reviewer (shipped inside the package) |
| [`evals/`](evals/) | benchmark harness and raw results |
| [`site/`](site/) | the project page |
| [`docs/`](docs/) | [build plan](docs/PLAN.md), [threat model](docs/THREAT_MODEL.md), [Azure setup](docs/AZURE_SETUP.md), [tracing notes](docs/TRACING_PLAN.md), [work log](docs/WORKLOG.md) |

## Limitations

- Findings come from a small hand-written rule set, so recall is bounded by it.
- The GitHub workflow runs without a model: findings stay UNVERIFIED and the verdict is REVIEW. The model-backed Challenger was run through the benchmark harness.
- The model finder (`--find`) in the production pipeline has not been benchmarked yet.
- Tracing is local JSON lines, not Foundry portal or Application Insights tracing.
- A model's REJECTED verdict is trusted: a pull request that talks the Challenger's model into rejecting a real finding can reach PASS. See the [threat model](docs/THREAT_MODEL.md).
- The test sandbox is process-level containment only, not a security boundary. Run it inside an ephemeral CI runner.
- Python only, one benchmark, one model, 3 runs.

## Roadmap

- [x] Deterministic core and a fail-closed gate in Python and Rego
- [x] Challenger with data-flow tracing, measured on the OWASP Benchmark (3 runs)
- [x] Pluggable providers and an optional model finder
- [ ] Benchmark the model finder in the production path
- [ ] A stricter mode where a model alone can never reject a high-severity finding
- [ ] A model-backed GitHub workflow
- [ ] More languages, categories and models

## Author

**Abdel Rahman Wasfi Fawwaz Aldhmour**, computer science student and cybersecurity trainee in Jordan.
[LinkedIn](https://www.linkedin.com/in/abood-dmour-331a31312/) | [GitHub](https://github.com/abooddmour)

TrustForge AI is my final project for the Founderz x Microsoft **Agent Architect** program.

## License

Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldhmour. Released under the [MIT License](LICENSE). If you use this work, please cite it ([CITATION.cff](CITATION.cff)). The records that show authorship are listed in [PROVENANCE.md](PROVENANCE.md).

The OWASP Benchmark for Python is GPL-3.0 and is not part of this repository. Built on [Semgrep](https://semgrep.dev/), [Open Policy Agent](https://www.openpolicyagent.org/) and Microsoft Foundry.
