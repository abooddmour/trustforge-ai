# Threat model (v1)

| Threat | Mitigation | Test |
|---|---|---|
| Prompt injection in PR code/comments/filenames | PR text only ever sent as `untrusted` data in a delimited block, never in system instructions; closing delimiter neutralised; Challenger replies parsed to an enum, anything else = UNVERIFIED | `test_untrusted_text_never_in_system_prompt`, `test_challenger_garbage_reply_is_unverified`, `test_foundry_shape` |
| Agent invents evidence | Challenger re-checks file, line range, excerpt and that lines are in the PR diff; failure = REJECTED | `test_challenger_rejects_*` |
| Path traversal in evidence | Resolved path must stay inside repo root | `test_challenger_rejects_path_traversal` |
| Stale evidence from an older commit | A claim whose evidence SHA != PR head SHA can never BLOCK; it forces REVIEW so a human looks | `test_stale_sha_evidence_cannot_block_but_forces_review` |
| Model/tool outage | Any scanner failure or agent failure => BLOCK (fail closed); model failure => UNVERIFIED => REVIEW | `test_scanner_failure_fails_closed`, `test_challenger_provider_failure_is_unverified` |
| Model approves bad code | A model never outputs the verdict: the gate is deterministic, and a model can only move a claim between VERIFIED, REJECTED and UNVERIFIED after the evidence checks pass (see the residual risk under Known limits) | policy tests, Rego parity |
| Hostile text in PR comment output | HTML, backticks and Markdown links escaped in every cell, `@` mentions neutralised, code fence longer than any backtick run | `test_comment_escapes_hostile_content`, `test_comment_cells_cannot_carry_html_or_break_code_spans` |
| Someone else's comment poses as the verdict | Only a marker comment written by the bot account is ever updated; all pages of comments are read | `test_comment_upsert_only_updates_the_bots_own_comment` |
| Code under review switches the scanner off (`nosemgrep`, `.semgrepignore`, skipped folders, padding a file past the size limit) | Inline suppressions and ignore files are disabled, changed files are passed by name, and any Python file semgrep did not scan fails the scan, which BLOCKs | `test_scanner_cannot_be_silenced_by_the_pr`, `test_padded_large_file_cannot_pass` |
| A diff that hides a changed file (non-ASCII name, `-diff` attribute, unreadable entry) | Quoted names decoded; the action forces text diffs with no external drivers; an unreadable entry means the whole tree is scanned with no line limits | `test_non_ascii_file_name_is_still_scanned`, `test_binary_marked_python_file_is_still_scanned`, `test_unreadable_diff_entry_scans_the_whole_tree`, `test_diff_parser_reads_quoted_renamed_and_deleted_entries` |
| Scanning a different tree than the commit the evidence names | The action validates both SHAs, scans the head commit in a clean worktree, and diffs from the merge base; a changed file missing from the tree BLOCKs | `test_changed_file_missing_from_the_tree_blocks`, action script checked locally |
| A crash looks like a normal verdict | Any internal error prints a BLOCK verdict and exits 2 | `test_cli_internal_error_is_a_block_not_a_review` |
| A model is talked into dismissing a real finding | `--strict` (default in the action): a model may confirm a high or critical finding but never dismiss it | `test_strict_mode_keeps_high_findings_from_being_dismissed` |
| Fork PR runs with secrets | Workflow uses `pull_request`, never `pull_request_target`; token read-only on forks, verdict goes to job summary; checkout does not persist credentials | workflow file (not tested live) |
| Compromised third-party action | Every action pinned to a full commit SHA; Dependabot proposes updates; OpenSSF Scorecard and CodeQL run on `main` | `.github/workflows/` |
| Model finder hallucinates a finding | Evidence is read from the file at the named line, bound to the SHA, severity capped at medium: a model alone can reach REVIEW, never BLOCK | `test_finder_claim_gets_real_evidence_and_never_blocks`, `test_finder_bad_line_or_failure_or_garbage_is_review_not_pass` |
| API key or code sent to the wrong place | The endpoint's real host is parsed with the standard library; credentials, queries and fragments in it are refused; plain `http` only to `localhost`; in a fallback list each provider has its own key; keys only come from environment variables | `test_provider_rejects_unsafe_endpoints`, `test_provider_url_check_uses_the_real_host`, `test_provider_presets_and_fallback_order`, `test_provider_config_errors_and_no_secret_in_error` |
| A provider is down or rate-limited | The next configured provider is tried; if all fail, claims stay UNVERIFIED, so REVIEW, never PASS | `test_fallback_uses_next_provider_and_fails_closed_when_all_fail` |
| Test execution of hostile code | Env scrubbed, rlimits, timeout, tree copy. **Not a security boundary**: only run inside an ephemeral CI runner | `test_sandbox_env_is_scrubbed`, `test_sandbox_timeout` |
| The pull request's own files run inside the gate (`json.py`, `trustforge/`, `venv.py`) | The action never imports from the checked-out folder (`python -I` / `-P`) | `shadow` job in CI |
| Line numbers disagree between git, the scanner and the evidence check | Lines are split on `\n` only; diff hunks are read by their declared length | `test_unusual_line_separators_cannot_shift_a_finding_out_of_the_diff`, `test_added_line_that_looks_like_a_file_header_is_content` |
| Source that Python reads differently from the scanner (look-alike names, lone CR, UTF-7) | The scan fails, which BLOCKs | `test_look_alike_identifiers_block`, `test_source_the_scanner_cannot_read_as_python_does_blocks` |
| Code the rules never read (submodule, `.pyc`, `.pyw`, script without extension), renamed files | REVIEW; a renamed file counts as wholly changed | `test_runnable_files_the_rules_cannot_read_need_a_human`, `test_a_submodule_needs_a_human`, `test_renamed_file_counts_as_wholly_changed` |
| Git attributes rewrite Python files on checkout (`working-tree-encoding`, `filter`) | The committed attributes are read and such a file BLOCKs | `test_attributes_that_rewrite_python_files_block` |
| A byte order mark or a `.py` symlink hides a change from the rules | Both BLOCK | `test_byte_order_mark_cannot_hide_the_first_line`, `test_editing_the_target_of_a_python_symlink_is_not_a_pass` |
| A model endpoint redirects the request | Redirects are refused, so the key and code stay with the configured host | `test_provider_does_not_follow_redirects` |

## Known limits
- Only findings on changed lines count. A change elsewhere that makes an old line dangerous (for example, removing its sanitisation) is rejected as outside the diff, and the gate can answer PASS.
- The rules match known call shapes. Aliasing a function or calling it through `getattr` avoids them.
- Without `--strict`, a model's REJECTED verdict is trusted. A pull request that persuades the Challenger's model to reject a real finding removes it, and the gate can then answer PASS. `--strict` (the action's default) closes this for high and critical findings; medium and low findings can still be dismissed by a model.
- The gate is only as trustworthy as the action version it runs. This repository's own workflow pins the action to a reviewed commit SHA, so a pull request cannot change its own gate; users should pin a commit SHA too, never a branch.
- A claim without evidence bound to the head SHA cannot BLOCK a PR; it can only send it to REVIEW. An agent that fails to produce evidence therefore cannot block on its own.
- Rules are a small hand-written set; recall is bounded by them (see evals).
- The sandbox gives no network isolation by itself.
