# Work log (append-only; every action on this project is recorded here)

## Owner's standing rules (2026-12-13)
1. Free only: Azure trial credit and free tiers. Nothing that charges real money. If the trial credit ends, stop; never upgrade to pay-as-you-go.
2. Be careful: no Azure resource or spend without the owner's explicit yes; no secrets in chat or repo.
3. Document everything done in this repo.

## Log
- 2026-12-13 Created private repo `abooddmour/trustforge-ai` (owner's choice). Committed plan, contracts, Policy Gate, CI. 
- 2026-12-13 M1: Semgrep (local rules), diff scoping, Challenger, orchestrator, CLI. Tests: 26 passing.
- 2026-12-13 M2: PR comment renderer, `trustforge` workflow. Opened demo PR #1 (owner approved, do not merge); workflow posted a REVIEW comment. Verified live on GitHub.
- 2026-12-13 M3: Rego gate + Python parity tests, sandboxed test agent. OPA binary downloaded from the official GitHub release for local testing only.
- 2026-12-13 Cloned OWASP-Benchmark/BenchmarkPython (read-only, GPL-3.0, not copied into this repo). Ran static baseline: precision 62.1%, recall 60.6% on 294 in-scope tests (`evals/results/static-only.json`).
- 2026-12-13 Wrote FoundryProvider from official docs; call shape unit-tested with fakes only. No Azure call has been made.
- 2026-12-13 Azure: nothing created, nothing spent. Waiting for owner to deploy via Cloud Shell (docs/AZURE_SETUP.md) and choose how live runs execute.
- 2026-12-14 Owner-approved housekeeping: rewrote `main` history to drop commit-message trailers, force-pushed; closed demo PR #1 and deleted its branch. Source files unchanged by the rewrite.
- 2026-12-14 Owner's instruction: no tool-attribution text in the repo; technology names (Azure, Foundry, models) are fine.
- 2026-12-14 Checked free-trial rules: services disable at credit end/30 days (official); trial quota for OpenAI models may be 0 (community reports). Added a quota check step to docs/AZURE_SETUP.md.
- 2026-12-14 Owner ran read-only checks in Cloud Shell: subscription Enabled, nothing created; registered Microsoft.CognitiveServices (free). Trial quota eastus: gpt-5-mini 0; gpt-4.1-mini GlobalStandard 200, o4-mini 100. Plan: gpt-4.1-mini GlobalStandard, pending owner's yes.
- 2026-12-14 Owner approved creating: trustforge-rg + AIServices S0 resource + project + gpt-4.1-mini GlobalStandard cap 10 (eastus). Owner runs the block in docs/AZURE_SETUP.md Step 2.
- 2026-12-14 Azure resources created by the owner (approved block): RG trustforge-rg (eastus), AIServices trustforge-res-<n> (S0), project trustforge-proj, deployment gpt-41-mini (gpt-4.1-mini 2025-04-14, GlobalStandard, capacity 10). Endpoint host trustforge-res-<n>.services.ai.azure.com. Budget alert pending (manual, portal). Next: live smoke test (scripts/live_smoke.py) on the owner's Windows PC.
- 2026-12-14 Windows PC prepared: a local work folder, venv (Python 3.12), azure-ai-projects 2.12.0 + azure-identity 1.27.1. First live run failed before any model call: browser sign-in timed out after 300 s (ClientAuthenticationError). Switched the smoke script to device-code sign-in.
- 2026-12-14 Device-code sign-in attempts failed: wrong URL used first (AADSTS900561), then AADSTS500200 (personal Microsoft account needs the directory tenant id). Script now reads TF_TENANT.
- 2026-12-14 Live smoke test PASSED on the owner's Windows PC after Foundry User role was assigned: 3 model calls via Foundry (gpt-41-mini): vulnerable SQLi snippet -> VERIFIED, parameterised snippet -> REJECTED, injection-attempt snippet -> REJECTED. File evals/results/live-smoke.json (reply values as reported by the device run). Sample of 3 only; not a measurement of accuracy.
- 2026-12-14 Added evals/owasp_llm.py (single-agent and TrustForge variants, resumable, strict vs fail-closed scoring) and evals/results/static-claims.json (metadata only, no benchmark code). Offline wiring test: always-VERIFIED reproduces the static baseline exactly.
- 2026-12-14 Full benchmark run on the owner's Windows PC (gpt-41-mini, trial credit): single agent P 69.4% R 98.4%; TrustForge (static+Challenger) P 62.0% R 59.1%; static P 62.1% R 60.6%. Hypothesis not supported; results recorded in README. Result files copied from the device run's report. No further Azure resources created.
- 2026-12-14 Owner approved a second attempt. Pre-registered before running: Challenger prompt v2 (source/sink/flow/sanitized trace, whole file as context, last VERDICT line parsed, unparseable = UNVERIFIED), no tuning on results; deterministic split by sha256(test name) parity into tune/eval halves, both reported. One run, one sign-in.
- 2026-12-14 Run 2 (Challenger prompt v2) completed on the owner's Windows PC with trial credit: TrustForge v2 P 80.9% R 53.5% (eval half P 83.7% R 61.0%); v1 P 62.0% R 59.1%; single P 69.4% R 98.4%; static P 62.1% R 60.6%. Results copied from the device report; static-by-split computed locally from committed metadata. README updated with the table and its limits.
- 2026-12-14 Added local tracing (src/trustforge/trace.py, CLI --trace, 2 tests; 37 tests pass). Foundry portal / Application Insights tracing NOT done (would need new Azure resources: owner's yes first). Open items: budget alert (portal, manual), delete branch demo/vulnerable-pr (GitHub UI), delete Azure resource group when finished.
- 2026-12-14 Added docs/demo.gif (rendered from two real offline CLI runs) and docs/TRACING_PLAN.md (App Insights plan, nothing created). The Windows PC was not contacted.
- 2026-12-14 Owner decided against Application Insights tracing; the project keeps local JSONL tracing. No new Azure resources were created. Remaining owner steps: delete branch demo/vulnerable-pr, set budget alert, delete resource group trustforge-rg when finished.
- 2026-12-14 Owner created the budget alert in Cloud Shell: budget trustforge-20usd, $20 monthly, email at 80% actual, 2026-12-01 to 2027-01-31 (succeeded). Branch demo/vulnerable-pr no longer exists. Only remaining action: delete resource group trustforge-rg after submission (owner to confirm).
- 2026-12-14 Repo polish for publication: README rewritten (diagram, results chart, limitations), identifiers redacted from docs and live-smoke.json, links checked. Repository topics and description could not be set from the work environment (settings writes are blocked): to be set by the owner in the GitHub UI. LICENSE not added yet (owner to choose).
- 2026-12-14 Owner chose MIT: LICENSE added. Making the repository public is the owner's step (Settings).

## 2026-12-14 — Production Challenger aligned with the evaluated prompt
- `challenge()` now uses the v2 data-flow prompt (SOURCE/SINK/FLOW/SANITIZED/VERDICT) with whole-file context (max 12000 chars) sent as untrusted data; unparseable or failed replies stay UNVERIFIED. The v1 prompt is kept only for the eval baseline.
- Tests updated; 39 passed (with opa on PATH). No model calls made.
- Eval harness: added `--run-id` (separate cached replies per repeat), `--workers` (thread-pool prefetch), a pre-registered `hybrid` variant (candidate = static hit OR single-agent VULNERABLE; judged by the unchanged v2 Challenger; flagged only if VERIFIED; no tuning on results) and `evals/run_batch.py` (single process, one sign-in, 3 repeats of single / trustforge2 / hybrid, mean/min/max summary). 40 tests pass; fake-provider dry run OK. No Azure calls yet. Owner approved the 3-repeat batch on 2026-12-14 (estimated ~1850 calls, ~USD 1 against USD 199.84 remaining credit).
- 2026-12-14: Ran the approved batch on gpt-4.1-mini (capacity raised 10 to 50 by the owner), 3 repeats of single / v2 / hybrid, about 40 min, 1819 calls, no errors. Means: single P70.7/R99.2, v2 P78.2/R51.4, hybrid P81.3/R86.6. Results committed under evals/results/batch/. README updated with the repeated-run table. Hybrid is evaluation-only.
- 2026-12-14: results chart and LinkedIn draft/slides regenerated from the 3-run means (draft only, nothing posted).
- 2026-12-15: Owner asked for independence from Azure and for the model-found candidates (hybrid) to move into the real pipeline.
  - Added `providers.py` (foundry | openai | gemini | ollama | compat, env-configured, stdlib client, no keys in repo; tested against a local stub only) and `--provider` / `--find` in the CLI.
  - Added `finder.py`: model candidates in unflagged files; evidence taken from the file at the named line, bound to the SHA, severity capped at medium (cannot BLOCK); unusable line / failure / garbage -> evidence-less claim.
  - Gate: a non-rejected claim without evidence bound to the head SHA now forces REVIEW (previously ignored). Python and Rego updated, parity tests pass. Challenger: evidence-less claim stays UNVERIFIED instead of REJECTED.
  - Fixed the multiple device-code bug: `FoundryProvider` wraps the credential in a lock so parallel workers share one sign-in.
  - Eval harness: new `pipeline` variant that runs the production code path (scanner claim or model finder -> `challenge()`); prefetch loops over stages. 47 tests pass. No Azure calls yet for the pipeline variant.
- 2026-12-15: Device-code sign-in started failing for the owner's account (AADSTS530035, device unregistered, Azure CLI client) even with a minimal azure-identity test, so it is an account-side block, not project code. Added optional `TF_API_KEY_HEADER` to the compatible provider (Azure OpenAI v1 uses an `api-key` header) as a key-based fallback. Keys are only ever read from environment variables.
- 2026-12-15: Added --env-file (outside the repo) to run_batch for key-based runs when device-code sign-in is blocked.
- 2026-12-15: Pipeline measurement and the gpt-oss-120b comparison are paused. The owner chose to wait for the AADSTS530035 block to clear and retry one device code later. No further codes are generated until he is back. Not yet measured: the 'pipeline' variant (model finder in the production path); README numbers are unchanged.

## 2026-12-22 — Launch polish
- Fixed: CLI JSON and PR comment crashed on a claim with no evidence (model finder with no usable line). Regression test added.
- Hardened: model endpoints must be http(s); an API key is never sent over plain http to a remote host; GitHub API client is https-only. Test added.
- Lint: ruff config (E, F, W, I, B, UP, bandit S, BLE) and clean run; `samples/` excluded on purpose.
- CI: actions pinned to commit SHAs, `persist-credentials: false`, Python 3.10 to 3.13 matrix, lint job; added CodeQL, OpenSSF Scorecard, Dependabot; PR workflow passes SHAs through env vars instead of inline expressions.
- Docs: README rewritten (banner, badges, highlights, gate decision table, 3-run results first, updated limitations and roadmap, author), SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, CITATION.cff, issue and PR templates; threat model brought in line with the gate (evidence-less claims force REVIEW) and extended.
- Visuals: logo, banner, social preview image (docs/assets), new demo GIF with three real offline outcomes (REVIEW, PASS, BLOCK on missing scanner), generator in scripts/make_demo_gif.py.
- Project page in site/ with a Pages workflow that exits cleanly until Pages is enabled.
- Repository settings (topics, Pages source, social preview image, private vulnerability reporting) cannot be changed from the work environment: owner steps.
- No model calls and no Azure resources were used.
- Supply chain: CI installs tools from `requirements/ci.txt` and `requirements/lint.txt`, pinned by hash (`--require-hashes`), then the package with `--no-deps`. Generated with `uv pip compile --universal --python-version 3.10 --generate-hashes`.
- Added property-based tests (Hypothesis): the gate never passes a live claim, only verified high findings with bound evidence block, it fails closed without a SHA or on agent failure, the PR comment cannot carry a live @mention or break its code fences, and model replies never crash the parsers. 55 tests.
- SECURITY.md now links the private reporting page and states disclosure timelines.
- Packaging: added a build system, moved the Semgrep rules into the package (the installed CLI could not find them before), `trustforge` console command; a CI job builds the wheel, installs it in a clean environment and runs the CLI.
- Release workflow: on a published release, builds wheel and sdist, writes an SPDX SBOM, creates build-provenance and SBOM attestations, uploads files and SHA256SUMS to the release.
- Added PROVENANCE.md (authorship records). Software Heritage "Save code now" could not be reached from the work environment: owner step.
- Reusable composite GitHub Action (action.yml) with hash-pinned install; the repo's own trustforge workflow now runs it on pull requests and on pushes to main. README: install from git and the action snippet. SECURITY.md link updated to the current GitHub docs page.

## 2026-12-22 — Security review round and free providers
- Three separate security reviews (security, code and tests, change-by-change) of the launch changes found ways a pull request could reach PASS: `nosemgrep` comments, `.semgrepignore`, folders semgrep skips by default, non-ASCII file names, `-diff` attributes, and scanning the merge commit while naming the head commit. All fixed, each with a regression test.
- Action rewritten: validates SHAs, scans the head commit in a clean worktree, diffs from the merge base with names unquoted and text forced, installs semgrep by hash into a virtual environment, `fail-on` input (default `review`), provider inputs, `strict` input.
- Comment: only the bot's own marker comment is updated, all pages read, HTML/backticks/links escaped. The comment script no longer overwrites the job summary.
- CLI: internal errors print BLOCK and exit 2. Diff help text corrected.
- Providers: real host parsing, no credentials/query/fragment in endpoints, http only to localhost; Groq preset; ordered fallback with per-provider keys; Ollama is the default and recommended provider. Provider docs checked against Ollama, Groq and Gemini documentation on 22/12/2026. No live calls.
- `--strict`: a model can confirm but never dismiss a high or critical finding.
- Supply chain: setuptools pinned by hash for CI and release builds (no build isolation); `dist/` removed from git; release builds from a clean folder; OPA pinned to 1.23.2 in CI.
- The first self-run of the new action on main returned BLOCK: the push diff held a deleted binary wheel, and reading the diff as strict UTF-8 crashed, which the new crash handling correctly turned into BLOCK. The diff is now decoded leniently; regression test added.
- 72 tests (70 without OPA). Benchmark numbers unchanged; they were measured on Azure gpt-4.1-mini without `--strict`.
- Project page redesigned around railway signalling (a signal shows danger until the route is proven): light enamel paper, ink, red/amber/green lamps used only for verdicts; self-hosted fonts under the SIL Open Font License (Barlow Condensed, Atkinson Hyperlegible, JetBrains Mono); a five-case "lever" picker including the hidden-bug attack; results table and bars with the exact numbers.
- Accessibility and performance audits of the page: fixed reflow at 320 px, focus ring contrast on dark panels, the live region (verdict and reason announced together, nothing announced on load), a named region for the signal box, a scrollable table region, metric-matched fallback font against layout shift, reserved heights, deferred rendering of off-screen sections.
- Banner, social preview, logo and results chart regenerated in the same look by scripts/make_visuals.py.

## 2026-12-24 — Pre-launch check
- Quick start (README and project page) now installs semgrep with the tool; without it a first run answered BLOCK.
- Author name spelling in current files matched to the program certificate. The v0.1.0 release files keep the earlier spelling.
- Work log: the test machine is now described as a Windows PC.

## 2026-12-24 — Penetration test and fixes
- Attacked the gate in a sandbox (two adversarial reviews, bandit, zizmor, pip-audit, a diff-parser fuzzer with 1471 real git diffs). Fixed the fail-open paths listed in CHANGELOG 0.1.1, each with a regression test; the attack scripts were replayed against the fix. 99 tests pass.
- Open: known limits in the threat model; Dependabot alerts for mcp and wcmatch, pinned by the current semgrep release.

## 2026-12-25 — Second attack round before 0.1.1
- Two more adversarial reviews of the code to be released. Fixed: git attributes rewriting files on checkout, byte order mark, symlink target edit, two rule gaps (SQL literal concatenation, unsafe YAML loaders), the `strict` input, localhost through a proxy. Attack scripts replayed. 108 tests pass.
- Static benchmark re-run with the new rules: deserialization goes from 13/7 to 18/12 (true/false positives), overall recall 60.6% to 64.6%, precision 62.1% to 61.2%. Published results are left as measured with the 0.1.0 rules.
- Still open: only findings on changed lines count (a deletion that reactivates old code passes), no data-flow analysis in the rules, no live model test.
