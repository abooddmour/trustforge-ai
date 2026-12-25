# Changelog

All notable changes to this project are listed here. Dates are in day/month/year.

## [0.1.1] - 25/12/2026

Security release. A penetration test of 0.1.0 found ways for a pull request to reach PASS; upgrade and move the action pin.

### Security
- The action could import modules from the pull request's own folder, so a pull request could forge the verdict and run code in the gate step.
- Findings could be pushed "outside the diff" by form feeds and other line separators, by an added line that looks like a file header, or by renaming a text file to `.py`.
- Code could be hidden from the scanner with look-alike identifiers, a lone carriage return or a source encoding such as UTF-7. These now BLOCK.
- Submodules, compiled or archived modules, `.PY`/`.pyw` files and extensionless Python scripts were not looked at. They now give REVIEW.
- With `--run-tests`, the project's tests could edit evidence before it was checked.
- The model provider client followed redirects, which sent the API key to another host.
- Very long results could exceed GitHub's comment size and leave an older verdict in place.
- A `.gitattributes` with `working-tree-encoding` could make the gate judge different bytes than the ones that run. Such files, and `filter` attributes on Python files, now BLOCK.
- A byte order mark could hide a call on the first line (it now BLOCKs), and editing the target of a `.py` symlink was not scanned (it now BLOCKs).
- The rules missed SQL built from adjacent string literals and unsafe YAML loaders.
- A `strict` value other than `true` (such as `True`) turned strict mode off; only `false` does now.
- Requests to a `localhost` model could go through an HTTP proxy.

## [0.1.0] - 22/12/2026

First public release.

### Added
- Deterministic orchestrator, Semgrep Security Reviewer, sandboxed Engineering and Test agent.
- Challenger with evidence checks and a data-flow (source, sink, flow) prompt.
- Fail-closed Policy Gate in Python and in Rego, with a parity test.
- PR comment renderer and a reusable GitHub Action (`uses: abooddmour/trustforge-ai`), which this repository also runs on itself.
- Pluggable model providers, private by default: local Ollama (recommended), Groq and Gemini free tiers, OpenAI, Microsoft Foundry and any OpenAI-compatible server, with an ordered fallback list (`--provider ollama,groq`). Azure is optional.
- `--strict`: a model may confirm a high or critical finding but never dismiss it (on by default in the action).
- Action inputs `fail-on` (default `review`), `provider`, `model`, `endpoint` and `strict`.
- Optional model finder (`--find`) with severity capped at medium.
- OWASP Benchmark for Python harness and results (static, single agent, TrustForge v1 and v2, hybrid; 3 runs).
- Local JSON-lines tracing.
- Project page (accessible, self-hosted fonts, no third-party requests), threat model, security policy, contribution guide, provenance record.
- Installable package: `pip install` gives a `trustforge` command, with the Semgrep rules shipped inside the package.
- Release workflow: each published release gets the wheel, the source archive, an SPDX SBOM and SHA-256 checksums, with signed build-provenance and SBOM attestations.

### Fixed
- The CLI output and the PR comment no longer fail on a claim without evidence (for example, a model finder answer with no usable line).

### Security
- Code under review can no longer switch the scanner off: `nosemgrep` comments and `.semgrepignore` files are ignored, changed files are passed by name, and any Python file left unscanned fails the scan (BLOCK).
- Diffs can no longer hide a changed file: quoted (non-ASCII) names are decoded, the action forces text diffs with no external drivers, and an unreadable entry makes the whole tree get scanned.
- The action scans exactly the head commit in a clean worktree, validates both SHAs, diffs from the merge base, and installs its scanner by hash into its own virtual environment.
- The verdict comment only ever updates the bot's own comment, reads every page of comments, and escapes HTML, backticks and Markdown links.
- An internal error now prints a BLOCK verdict and exits 2, so a crash can never look like REVIEW.
- Model endpoints are parsed with the standard library: credentials, queries and fragments are refused, and plain `http` is accepted only for `localhost`.
- Builds use hash-pinned setuptools without build isolation; release files are built in a clean folder, and built files are no longer kept in git.
- The GitHub API client only accepts `https` URLs.
- GitHub Actions pinned to commit SHAs; CodeQL and OpenSSF Scorecard added; Dependabot for actions and Python packages.

[0.1.1]: https://github.com/abooddmour/trustforge-ai/releases/tag/v0.1.1
[0.1.0]: https://github.com/abooddmour/trustforge-ai/releases/tag/v0.1.0
