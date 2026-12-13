# Work log (append-only; every action on this project is recorded here)

## Owner's standing rules (2026-12-13)
1. Free only: Azure trial credit and free tiers. Nothing that charges real money. If the trial credit ends, stop; never upgrade to pay-as-you-go.
2. Be careful: no Azure resource or spend without the owner's explicit yes; no secrets in chat or repo.
3. Document everything done in this repo.

## Log
- 2026-12-13 Created private repo `abooddmour/trustforge-ai` (owner chose new repo). Committed plan, contracts, Policy Gate, CI. 
- 2026-12-13 M1: Semgrep (local rules), diff scoping, Challenger, orchestrator, CLI. Tests: 26 passing.
- 2026-12-13 M2: PR comment renderer, `trustforge` workflow. Opened demo PR #1 (owner approved, do not merge); workflow posted a REVIEW comment. Verified live on GitHub.
- 2026-12-13 M3: Rego gate + Python parity tests, sandboxed test agent. OPA binary downloaded from the official GitHub release for local testing only.
- 2026-12-13 Cloned OWASP-Benchmark/BenchmarkPython (read-only, GPL-3.0, not copied into this repo). Ran static baseline: precision 62.1%, recall 60.6% on 294 in-scope tests (`evals/results/static-only.json`).
- 2026-12-13 Wrote FoundryProvider from official docs; call shape unit-tested with fakes only. No Azure call has been made.
- 2026-12-13 Azure: nothing created, nothing spent. Waiting for owner to deploy via Cloud Shell (docs/AZURE_SETUP.md) and choose how live runs execute.
