# TrustForge AI — Build Plan (v1.0, 2026-12-13)

**Goal:** an evidence-bound multi-agent gate for AI-generated pull requests. Agents propose findings, an independent Challenger tries to refute them, a deterministic Policy Gate decides PASS / REVIEW / BLOCK (fail-closed), a human merges.

## Principles (the plan is held to these)
1. **LLM-optional core.** Everything except the model call runs and is tested offline with a deterministic fake provider. Foundry plugs in behind one interface (`LLMProvider`).
2. **Evidence or it doesn't count.** Every claim carries evidence (tool output, file, line range) bound to the commit SHA. Unbound claims are dropped by the gate.
3. **PR content is untrusted data**, never instructions (prompt-injection defence): delimited, never concatenated into system prompts, agents have no write tools.
4. **Gate is code, not a model.** Verdict logic is deterministic and unit-tested.
5. **No fabricated results.** Every number in the README comes from a committed eval run (`evals/results/*.json`) with the command that produced it.

## Verified platform facts (checked 2026-12-13, Microsoft Learn)
- Python SDK: `azure-ai-projects>=2.3.0` (2.x only, incompatible with 1.x). `AIProjectClient(endpoint, DefaultAzureCredential())`, `project.agents.create_version(agent_name, definition=PromptAgentDefinition(model, instructions))`, then `project.get_openai_client(agent_name=...)` and `openai.conversations.create()` / `openai.responses.create(conversation=..., input=...)`. Endpoint format `https://<resource>.services.ai.azure.com/api/projects/<project>`. Source: learn.microsoft.com/azure/foundry/agents/quickstarts/prompt-agent
- Needs: Azure subscription, a deployed model, Application Insights connected for traces.
- Evaluators (Foundry agent evaluators): Task Adherence, Task Completion, Intent Resolution, Tool Call Accuracy, Tool Selection, Tool Input Accuracy, Tool Output Utilization, composite `builtin.output_quality` / `builtin.tool_use_quality`; several are **preview**. Source: learn.microsoft.com/azure/foundry/concepts/evaluation-evaluators/agent-evaluators
- Azure for Students: $100 credit, 12 months, no credit card, full-time students with school email. Source: azure.microsoft.com/free/students
- Caveat: Foundry docs and SDK names move fast (preview features). Re-check each page right before M4.

## Milestones
| # | Milestone | Deliverables | Done when | Target |
|---|---|---|---|---|
| M0 | Foundations | Repo, plan, schemas (Claim/Evidence/Verdict), CI | `pytest` green in CI | Dec 14 |
| M1 | Deterministic core | Orchestrator, Semgrep runner, Policy Gate (Python) + decision table tests, fake LLM | Offline run on a sample diff yields a gate verdict with evidence; gate has full branch coverage | Dec 16 |
| M2 | GitHub Action v1 | Action that posts Security Reviewer comment on a PR; untrusted-input handling; injection tests | Demo PR gets a comment with SHA-bound findings | Dec 18 |
| M3 | Challenger + Eng/Test agent | Challenger labels VERIFIED/REJECTED/UNVERIFIED; sandboxed test runner; OPA/Rego gate parity with Python gate | Rejected claims never reach BLOCK; Rego and Python agree on all table cases | Dec 21 |
| M4 | Foundry integration | `FoundryProvider`, agents created via SDK, OTel/App Insights tracing per PR | One real PR traced end to end in Foundry portal (screenshot in docs) | Dec 22 |
| M5 | Evaluation | OWASP Benchmark (Python) subset harness; baselines: static-only vs single agent vs TrustForge; Foundry evaluators on agent runs | `evals/results` committed; precision/recall table in README with exact commands | Dec 26 |
| M6 | Polish + submit | README with architecture diagram, demo GIF, threat model, limitations | Fresh clone runs the offline demo in <5 min | Dec 28 |

Agent-a-Thon results are due 23/12: M0 to M4 give a working traced demo by then; M5/M6 follow as stretch. I'll flag it plainly if a date slips.

## Azure cost notes
- Offline work (M0-M3) costs $0.
- M4/M5 need a model deployment. Use a small/cheap model for agents; keep eval sets small (~50-100 cases) and cap tokens. Budget alert at $20 on the subscription. Nothing is provisioned without the owner's OK.
- Owner's university account was rejected by Azure for Students, so the plan uses a **personal Azure free account** ($200 credit valid 30 days from signup + 12 months of free services; verify exact terms at signup). **The 30-day clock starts at signup, so the owner should sign up right before M4 (about Dec 20), not now.** M4 and M5 must fit in that window; all offline work is done by then. Fallback if credit lapses: run the whole pipeline with the fake provider and document Foundry integration as designed-but-untested (labelled as such).

## Risks
- Preview APIs change -> isolate behind `LLMProvider`.
- Semgrep rules miss things -> report recall honestly in M5.
- LLM judge noise -> pin judge model, report variance.
- Scope creep -> anything outside the table goes to a "later" list.
