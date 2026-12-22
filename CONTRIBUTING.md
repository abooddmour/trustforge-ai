# Contributing

Thanks for taking the time to look at TrustForge AI.

## Set up

```bash
git clone https://github.com/abooddmour/trustforge-ai && cd trustforge-ai
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]" ruff
# CI installs the same tools from requirements/ci.txt, pinned by hash
pytest          # the Rego parity tests also need `opa` on PATH
ruff check .
```

Everything runs offline. No cloud account or API key is needed for development.

## Ground rules for changes

The design rests on three invariants. A change that weakens one of them needs a test that shows why it is still safe.

1. **No evidence, no claim.** A finding that can block must carry evidence bound to the head commit SHA.
2. **Pull request content is data.** It never goes into a system prompt and never controls the pipeline.
3. **Unknown never means PASS.** Failures and unparseable answers end in REVIEW or BLOCK.

Also:

- Keep `src/trustforge/policy.py` and `policy/gate.rego` in step; the parity test must stay green.
- Every number in the README comes from a committed file under `evals/results/` and the command that produced it. Do not edit numbers by hand.
- Never commit keys, tokens, endpoints with secrets, or `.env` files.

## Pull requests

- Keep each pull request to one change, with tests.
- Describe what a reviewer would see before and after the change.
- CI (lint, tests on Python 3.10 to 3.13, CodeQL) must pass.

## Reporting a security problem

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
