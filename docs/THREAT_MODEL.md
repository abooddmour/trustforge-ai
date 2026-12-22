# Threat model (v1)

| Threat | Mitigation | Test |
|---|---|---|
| Prompt injection in PR code/comments/filenames | PR text only ever sent as `untrusted` data in a delimited block, never in system instructions; closing delimiter neutralised; Challenger replies parsed to an enum, anything else = UNVERIFIED | `test_untrusted_text_never_in_system_prompt`, `test_challenger_garbage_reply_is_unverified`, `test_foundry_shape` |
| Agent invents evidence | Challenger re-checks file, line range, excerpt and that lines are in the PR diff; failure = REJECTED | `test_challenger_rejects_*` |
| Path traversal in evidence | Resolved path must stay inside repo root | `test_challenger_rejects_path_traversal` |
| Stale evidence from an older commit | A claim whose evidence SHA != PR head SHA can never BLOCK; it forces REVIEW so a human looks | `test_stale_sha_evidence_cannot_block_but_forces_review` |
| Model/tool outage | Any scanner failure or agent failure => BLOCK (fail closed); model failure => UNVERIFIED => REVIEW | `test_scanner_failure_fails_closed`, `test_challenger_provider_failure_is_unverified` |
| Model approves bad code | A model never outputs the verdict: the gate is deterministic, and a model can only move a claim between VERIFIED, REJECTED and UNVERIFIED after the evidence checks pass (see the residual risk under Known limits) | policy tests, Rego parity |
| Hostile text in PR comment output | `@` mentions neutralised, table cells escaped, code fence longer than any backtick run | `test_comment_escapes_hostile_content` |
| Fork PR runs with secrets | Workflow uses `pull_request`, never `pull_request_target`; token read-only on forks, verdict goes to job summary; checkout does not persist credentials | workflow file (not tested live) |
| Compromised third-party action | Every action pinned to a full commit SHA; Dependabot proposes updates; OpenSSF Scorecard and CodeQL run on `main` | `.github/workflows/` |
| Model finder hallucinates a finding | Evidence is read from the file at the named line, bound to the SHA, severity capped at medium: a model alone can reach REVIEW, never BLOCK | `test_finder_claim_gets_real_evidence_and_never_blocks`, `test_finder_bad_line_or_failure_or_garbage_is_review_not_pass` |
| API key sent to the wrong place | Endpoints must be `http(s)`; a key is never sent over plain `http` to a remote host; keys only come from environment variables | `test_provider_rejects_unsafe_endpoints`, `test_provider_config_errors_and_no_secret_in_error` |
| Test execution of hostile code | Env scrubbed, rlimits, timeout, tree copy. **Not a security boundary**: only run inside an ephemeral CI runner | `test_sandbox_env_is_scrubbed`, `test_sandbox_timeout` |

## Known limits
- A model's REJECTED verdict is trusted. A pull request that persuades the Challenger's model to reject a real finding removes it, and the gate can then answer PASS. The evidence checks run first and the model never sees PR text as instructions, but this residual risk remains; a stricter mode that never lets a model alone reject a high-severity finding is on the roadmap.
- A claim without evidence bound to the head SHA cannot BLOCK a PR; it can only send it to REVIEW. An agent that fails to produce evidence therefore cannot block on its own.
- Rules are a small hand-written set; recall is bounded by them (see evals).
- The sandbox gives no network isolation by itself.
