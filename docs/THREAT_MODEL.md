# Threat model (v1)

| Threat | Mitigation | Test |
|---|---|---|
| Prompt injection in PR code/comments/filenames | PR text only ever sent as `untrusted` data in a delimited block, never in system instructions; closing delimiter neutralised; Challenger replies parsed to an enum, anything else = UNVERIFIED | `test_untrusted_text_never_in_system_prompt`, `test_challenger_garbage_reply_is_unverified`, `test_foundry_shape` |
| Agent invents evidence | Challenger re-checks file, line range, excerpt and that lines are in the PR diff; failure = REJECTED | `test_challenger_rejects_*` |
| Path traversal in evidence | Resolved path must stay inside repo root | `test_challenger_rejects_path_traversal` |
| Stale evidence from an older commit | Gate ignores claims whose evidence SHA != PR head SHA | `test_stale_sha_evidence_ignored` |
| Model/tool outage | Any scanner failure or agent failure => BLOCK (fail closed); model failure => UNVERIFIED => REVIEW | `test_scanner_failure_fails_closed`, `test_challenger_provider_failure_is_unverified` |
| Model approves bad code | Models can never produce PASS: the gate is deterministic and only the absence of live claims yields PASS | policy tests, Rego parity |
| Hostile text in PR comment output | `@` mentions neutralised, table cells escaped, code fence longer than any backtick run | `test_comment_escapes_hostile_content` |
| Fork PR runs with secrets | Workflow uses `pull_request`, never `pull_request_target`; token read-only on forks, verdict goes to job summary | workflow file (not tested live) |
| Test execution of hostile code | Env scrubbed, rlimits, timeout, tree copy. **Not a security boundary**: only run inside an ephemeral CI runner | `test_sandbox_env_is_scrubbed`, `test_sandbox_timeout` |

## Known limits
- Evidence-less claims are ignored by the gate (by design, "no evidence = doesn't count"); an agent that fails to produce evidence therefore cannot block a PR.
- Rules are a small hand-written set; recall is bounded by them (see evals).
- The sandbox gives no network isolation by itself.
