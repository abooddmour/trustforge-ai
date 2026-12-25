<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/assets/banner-dark-mobile.png">
    <source media="(max-width: 600px)" srcset="docs/assets/banner-light-mobile.png">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
    <img src="docs/assets/banner-light.png" width="100%" alt="TrustForge AI: the signal stays red until the evidence says otherwise. A fail-closed gate for pull requests written by AI coding tools, answering block, review or pass.">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/abooddmour/trustforge-ai/actions/workflows/ci.yml"><img src="https://github.com/abooddmour/trustforge-ai/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/abooddmour/trustforge-ai/actions/workflows/codeql.yml"><img src="https://github.com/abooddmour/trustforge-ai/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/abooddmour/trustforge-ai"><img src="https://api.scorecard.dev/projects/github.com/abooddmour/trustforge-ai/badge" alt="OpenSSF Scorecard"></a>
  <img src="https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-14201B" alt="Python 3.10 to 3.13">
  <img src="https://img.shields.io/badge/gate-fail--closed-14201B" alt="fail-closed gate">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-14201B" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://abooddmour.github.io/trustforge-ai/"><b>Project page</b></a> &nbsp;|&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;|&nbsp;
  <a href="#results">Results</a> &nbsp;|&nbsp;
  <a href="#quick-start">Quick start</a> &nbsp;|&nbsp;
  <a href="docs/THREAT_MODEL.md">Threat model</a>
</p>

Someone still has to decide whether a change written by an AI coding tool is safe to merge. Static scanners raise many false alarms. LLM reviewers can be wrong, and a pull request can carry text aimed at the reviewer itself.

**TrustForge AI treats both as untrusted and lets code, not a model, make the final call.** Agents propose findings. With a model configured, an independent Challenger tries to refute each one; without one, every finding goes to a human. A deterministic, fail-closed Policy Gate decides **PASS**, **REVIEW** or **BLOCK**, and a human merges.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/demo-mobile.gif">
    <img src="docs/demo.gif" alt="Three real offline runs: a vulnerable change gives REVIEW, a clean change gives PASS, a missing scanner gives BLOCK" width="800">
  </picture>
</p>

## Highlights

- **Evidence or it does not count.** Every finding is bound to a file, a line range and the pull request's head commit SHA.
- **Prompt-injection aware.** Pull request content only ever reaches a model as delimited data, never as instructions.
- **Fail-closed by construction.** A scanner or agent failure blocks; an unreadable model answer can never produce PASS.
- **One gate, two implementations.** The same policy in Python and in Rego (Open Policy Agent), with a parity test over every case.
- **Measured on a public benchmark.** 294 tests of the OWASP Benchmark for Python, 3 runs per model variant, raw results committed.
- **Private by default, no lock-in.** Runs offline with no key, or with a local Ollama model so code never leaves the machine; Groq, Gemini, OpenAI, Microsoft Foundry or any OpenAI-compatible server are optional.
- **Hard to switch off.** The code under review cannot silence the scanner or hide a changed file, and CI attacks the GitHub Action on every push to check it.

## How it works

<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/assets/pipeline-dark-mobile.png">
    <source media="(max-width: 600px)" srcset="docs/assets/pipeline-light-mobile.png">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/pipeline-dark.png">
    <img src="docs/assets/pipeline-light.png" width="100%" alt="Pipeline: the pull request diff goes to a Semgrep security review, an optional test run and an optional model finder capped at medium severity. A Challenger confirms, rejects or leaves each claim unverified. A fail-closed policy gate answers PASS when no live claims remain, BLOCK for a verified high or critical claim or any failure, and REVIEW otherwise. A person merges.">
  </picture>
</p>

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

<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/assets/results-dark-mobile.png">
    <source media="(max-width: 600px)" srcset="docs/assets/results-light-mobile.png">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/results-dark.png">
    <img src="docs/assets/results-light.png" width="100%" alt="Precision, recall and false positives for four variants: static only 62.1%, 60.6%, 47; single agent 70.7%, 99.2%, 52; TrustForge v2 78.2%, 51.4%, 18; hybrid (evaluation only) 81.3%, 86.6%, 25.">
  </picture>
</p>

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
- These numbers were measured with the 0.1.0 rule set. 0.1.1 also flags unsafe YAML loaders and has not been re-benchmarked with a model.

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
pip install semgrep "git+https://github.com/abooddmour/trustforge-ai"   # the scanner and the `trustforge` command
trustforge path/to/repo --sha "$(git -C path/to/repo rev-parse HEAD)" --offline   # without semgrep the verdict is BLOCK

# or, to develop and run the tests
git clone https://github.com/abooddmour/trustforge-ai && cd trustforge-ai
pip install -e ".[dev]"
pytest                          # 108 tests, including property-based ones (Rego parity needs `opa` on PATH)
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
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: abooddmour/trustforge-ai@7f03ac959f1f1ebe8e1caca0fccae9fba1767ac9 # pin a commit SHA, never a branch
```

It scans exactly the pull request's head commit in a clean worktree, limited to the files the pull request changed, posts the verdict as a comment and writes it to the job summary. By default it fails the check on REVIEW or BLOCK (`fail-on: review`), so nothing unreviewed goes green.

| Input | Default | What it does |
|---|---|---|
| `fail-on` | `review` | Fail the check at `review`, `block`, or `never` |
| `provider` | empty (offline) | `ollama`, `groq`, `gemini`, `openai`, `foundry`, `compat`, or an ordered list such as `ollama,groq` |
| `model`, `endpoint` | empty | Model name and base URL for the provider |
| `strict` | `true` | A model may confirm a high or critical finding, but never dismiss it |
| `comment` | `true` | Post or update the verdict comment |
| `head-sha`, `base-sha` | the pull request | Commits to review and diff against |

Keys never go in inputs: pass them through the step's `env` from repository secrets, for example `TF_GROQ_API_KEY: ${{ secrets.GROQ_API_KEY }}`. Use the `pull_request` trigger, not `pull_request_target`, so code from forks never runs with write secrets; on forks the verdict goes to the job summary. This repository runs [the same action on itself](.github/workflows/trustforge.yml) on every pull request and every push to `main`.

### Model providers: private by default, no card needed

TrustForge runs with no model at all, and every model is optional. The provider is chosen with `--provider` (or the action's `provider` input) and configured by environment variables. No key is ever stored in the repository.

| Provider | Where your code goes | Cost | Needs |
|---|---|---|---|
| none (offline) | nowhere | free | nothing; every finding stays UNVERIFIED and goes to a human |
| **`ollama`** (recommended) | stays on your machine | free | [Ollama](https://docs.ollama.com/api/openai-compatibility) running locally, `TF_MODEL` (e.g. `gpt-oss:20b`) |
| `groq` | Groq's cloud | free plan, no card | `TF_MODEL` (e.g. `openai/gpt-oss-120b`), `TF_API_KEY`; free plan limits on [Groq's page](https://console.groq.com/docs/rate-limits) |
| `gemini` | Google's cloud | free tier | `TF_MODEL`, `TF_API_KEY`. On the free tier Google may use prompts to improve its products and reviewers may read them ([terms](https://ai.google.dev/gemini-api/terms)), so keep private code off it |
| `openai` | OpenAI's cloud | paid | `TF_MODEL`, `TF_API_KEY` |
| `foundry` | your Azure subscription | paid | `pip install -e ".[foundry]"`, `TF_ENDPOINT`, `TF_MODEL`, Azure sign-in |
| `compat` | any OpenAI-compatible server (vLLM, LM Studio, OpenRouter, Azure OpenAI v1) | depends | `TF_ENDPOINT`, `TF_MODEL`, optional `TF_API_KEY` and `TF_API_KEY_HEADER` |

```bash
# private: the code never leaves your machine
ollama pull gpt-oss:20b
TF_MODEL=gpt-oss:20b trustforge . --sha "$(git rev-parse HEAD)" --provider ollama --strict

# local first, then a free cloud model if the local server is down or busy
TF_OLLAMA_MODEL=gpt-oss:20b TF_GROQ_MODEL=openai/gpt-oss-120b TF_GROQ_API_KEY=... \
  trustforge . --sha "$(git rev-parse HEAD)" --provider ollama,groq --strict
```

In an ordered list, each provider takes its own `TF_<NAME>_MODEL`, `TF_<NAME>_ENDPOINT` and `TF_<NAME>_API_KEY`, so a key meant for one service is never sent to another. The next provider is tried only when the previous one fails; if all fail, findings stay UNVERIFIED and the verdict is REVIEW, never PASS.

`--strict` stops a model from dismissing a high or critical finding: it can confirm one, but a "not a real issue" answer leaves it UNVERIFIED for a human. `--find` lets the model propose candidates in files the scanner did not flag. Their evidence is taken from the file itself at the line the model names, bound to the commit SHA, and capped at medium severity: a model alone can send a pull request to REVIEW but can never BLOCK it. Plain `http` is accepted only for `localhost`; every remote endpoint must use `https`. The OpenAI-compatible client is unit-tested against a local stub server and has not been run against these services. The benchmark results above were produced with gpt-4.1-mini on Microsoft Foundry, without `--strict`.

## Security

| Threat | Mitigation |
|---|---|
| Prompt injection in PR code, comments or file names | Sent only as delimited data; replies parsed to an enum, anything else is UNVERIFIED |
| An agent invents evidence | The Challenger re-checks file, line range, excerpt and that the lines are in the diff |
| Stale evidence from an older commit | Only evidence bound to the head SHA can block |
| Model or tool outage | Scanner or agent failure blocks; model failure stays UNVERIFIED and goes to a human |
| Code under review tries to silence the scanner | `nosemgrep` comments and `.semgrepignore` files are ignored, changed files are passed by name, and any Python file semgrep did not scan fails the scan (BLOCK) |
| A diff that hides files (odd names, binary attributes) | Names are unquoted, text diffs are forced, and an entry the parser cannot read means the whole tree is scanned |
| Git attributes or a byte order mark make the scanner read something other than what runs | A Python file rewritten on checkout (`working-tree-encoding`, `filter`) or starting with a byte order mark BLOCKs |
| Scanning a different tree than the one named | The action scans exactly the head commit in a clean worktree, and the diff is taken from the merge base |
| Hostile text in the PR comment | HTML and Markdown links escaped, mentions neutralised, code fences longer than any backtick run; only the bot's own comment is ever updated |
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
- Without a provider, the action runs offline: findings stay UNVERIFIED and the verdict is REVIEW. The model-backed Challenger was run through the benchmark harness.
- The model finder (`--find`) in the production pipeline has not been benchmarked yet.
- Tracing is local JSON lines, not Foundry portal or Application Insights tracing.
- Without `--strict`, a model's REJECTED verdict is trusted: a pull request that talks the Challenger's model into rejecting a real finding can reach PASS. `--strict` (on by default in the action) closes this for high and critical findings. See the [threat model](docs/THREAT_MODEL.md).
- The test sandbox is process-level containment only, not a security boundary. Run it inside an ephemeral CI runner.
- Only findings on changed lines count. A change elsewhere that makes an old line dangerous (for example, removing its sanitisation) is not reported.
- The scanner BLOCKs Python files saved with a byte order mark, and Python files with a `working-tree-encoding` or `filter` git attribute. Save them as plain UTF-8 and remove the attribute.
- Python only, one benchmark, one model, 3 runs.

## Roadmap

- [x] Deterministic core and a fail-closed gate in Python and Rego
- [x] Challenger with data-flow tracing, measured on the OWASP Benchmark (3 runs)
- [x] Pluggable providers and an optional model finder
- [x] Private-by-default providers (local Ollama), free cloud options with no card, ordered fallback
- [x] Strict mode: a model alone can never dismiss a high or critical finding
- [x] A hardened GitHub Action that the code under review cannot switch off
- [ ] Benchmark the model finder in the production path
- [ ] Re-run the benchmark with a local open model and with `--strict`
- [ ] More languages, categories and models

## Author

**Abdel Rahman Wasfi Fawwaz Aldmour**, computer science student and cybersecurity trainee at the National Cyber Security Center (NCSCJO).
[LinkedIn](https://www.linkedin.com/in/abood-dmour-331a31312/) | [GitHub](https://github.com/abooddmour)

TrustForge AI is my final project for the Founderz **Agent Architect** program.

## License

Copyright (c) 2026 Abdel Rahman Wasfi Fawwaz Aldmour. Released under the [MIT License](LICENSE). If you use this work, please cite it ([CITATION.cff](CITATION.cff)). The records that show authorship are listed in [PROVENANCE.md](PROVENANCE.md).

The OWASP Benchmark for Python is GPL-3.0 and is not part of this repository. Built on [Semgrep](https://semgrep.dev/), [Open Policy Agent](https://www.openpolicyagent.org/) and Microsoft Foundry.
