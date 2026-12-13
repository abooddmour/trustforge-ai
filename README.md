# TrustForge AI

Evidence-bound multi-agent gate for AI-generated pull requests. Agents propose findings, an independent Challenger tries to refute them, a deterministic fail-closed Policy Gate returns PASS / REVIEW / BLOCK, and a human merges.

Status: **M0/M1 in progress.** Only the Policy Gate and data contracts exist so far. See [docs/PLAN.md](docs/PLAN.md).

```
pip install -e ".[dev]" && pytest
```
