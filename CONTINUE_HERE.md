# Morrow — Continue Here

**This file is the mandatory entry point for every new ChatGPT/Codex/agent session.** Read it before making changes.

## Canonical continuity records

1. [Current handoff and startup protocol](docs/continuity/CONTINUE_HERE.md) — repository identity, active branch/PR, first actions, operating constraints.
2. [Machine-readable state snapshot](docs/continuity/STATE.json) — dated counts, known refs, statuses and unresolved verification.
3. [Next-action queue](docs/continuity/NEXT_ACTIONS.md) — ordered, resumable tasks with entry criteria and acceptance evidence.
4. [Decision register](docs/continuity/DECISIONS.md) — durable decisions and reasons; do not silently reverse them.
5. [Execution log](docs/continuity/EXECUTION_LOG.md) — append-only session checkpoints, exact commits, commands, outputs and blockers.
6. [Fresh ChatGPT session prompt](docs/continuity/SESSION_START_PROMPT.md) — copy-paste bootstrap for a new conversation.


## Latest verified checkpoint — 2026-12-16

- Main SHA: `6dae01670192d4a9fb14d86d7b19522ee5963d10`.
- PRs #63, #64, #65 and #66 are merged; draft PR #67 updates the live-preview gate to six domains.
- Typed evidence ledger: 222 rows; 5/45 qualified (PE, Mach-O, .NET CLR, JVM class and JVM JAR).
- 45×10 aggregate ledger: 533 domain-appropriate evidence units; do not call these 533 upstream binaries.
- JVM corpus: ten Apache-2.0 upstream JARs and ten representative classfiles from ten source repositories; manifest `training_data/manifests/jvm_upstream_corpus.json`.
- Alloy live refresh remains preview-only; latest main preview audit returned 6/45 (five checked-in domains plus preview-qualified binary_alloys), but the workflow failed a stale expected-four assertion. No live records imported into the typed ledger; gate corrected to six in draft PR #67.
- Fine-tuning remains blocked; no formal TRL assigned. See `docs/continuity/CONTINUE_HERE.md` for run IDs and next actions.

## Non-negotiable

- The project is **Morrow**, repository `Midnight-Abyss/Morrow`. Do not confuse it with the separate Reverse Forge project or its old checkout paths.
- Do not modify **Morrow's excluded/forked/private projects** or unrelated repositories.
- Do not execute acquired target binaries. Static parsing and bounded analysis only.
- Never inflate counts: upstream, compiled-upstream, generated fixtures, malformed fixtures, live datasets and formal vectors are separate evidence classes.
- Never claim a test, workflow, benchmark, cloud inventory or analysis passed unless its actual output is recorded.
- Do not merge, deploy, force-push, delete data, or start billable cloud infrastructure without explicit authorization.
- Keep handoff files updated in the same PR/branch as material work. Append an execution-log entry at every meaningful checkpoint.

If this file conflicts with an older chat summary, follow the current repository state and record the discrepancy in the execution log.
