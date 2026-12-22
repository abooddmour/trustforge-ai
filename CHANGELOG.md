# Changelog

All notable changes to this project are listed here. Dates are in day/month/year.

## [0.1.0] - 22/12/2026

First public release.

### Added
- Deterministic orchestrator, Semgrep Security Reviewer, sandboxed Engineering and Test agent.
- Challenger with evidence checks and a data-flow (source, sink, flow) prompt.
- Fail-closed Policy Gate in Python and in Rego, with a parity test.
- PR comment renderer and a reusable GitHub Action (`uses: abooddmour/trustforge-ai`), which this repository also runs on itself.
- Pluggable model providers: Microsoft Foundry, OpenAI, Gemini, Ollama and any OpenAI-compatible server.
- Optional model finder (`--find`) with severity capped at medium.
- OWASP Benchmark for Python harness and results (static, single agent, TrustForge v1 and v2, hybrid; 3 runs).
- Local JSON-lines tracing.
- Project page, threat model, security policy, contribution guide, provenance record.
- Installable package: `pip install` gives a `trustforge` command, with the Semgrep rules shipped inside the package.
- Release workflow: each published release gets the wheel, the source archive, an SPDX SBOM and SHA-256 checksums, with signed build-provenance and SBOM attestations.

### Fixed
- The CLI output and the PR comment no longer fail on a claim without evidence (for example, a model finder answer with no usable line).

### Security
- Model endpoints must use `http(s)`; an API key is never sent over plain `http` to a remote host.
- The GitHub API client only accepts `https` URLs.
- GitHub Actions pinned to commit SHAs; CodeQL and OpenSSF Scorecard added; Dependabot for actions and Python packages.

[0.1.0]: https://github.com/abooddmour/trustforge-ai/releases/tag/v0.1.0
