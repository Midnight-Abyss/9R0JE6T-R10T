# Morrow — Persistent Execution Handoff

**Snapshot date:** 2026-12-16  
**Repository:** `https://github.com/Midnight-Abyss/Morrow`  
**Active research branch:** `research/live-corpus-20261216`  
**Open draft PR:** [#50 — Research: expand upstream corpus and qualify live domain data](https://github.com/Midnight-Abyss/Morrow/pull/50)  
**Base branch:** `main`  
**Status:** ongoing research / implementation; not release-ready; no formal TRL assigned.

> Read this document, `STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md`, and the tail of `EXECUTION_LOG.md` before continuing. Refresh GitHub state before relying on any commit SHA, workflow result, PR status, or artifact count.

## 1. Startup protocol for a fresh session

1. Confirm repository identity: `Midnight-Abyss/Morrow`. Do not assume a local path or reuse a checkout from another project.
2. Read root `AGENTS.md` and this continuity directory.
3. Inspect GitHub PR #50 and its current head SHA, base SHA, review state, checks and changed files. The branch name is known; the latest head SHA is intentionally not hard-coded here because the branch may advance.
4. Compare the active branch with `main`; inspect the current diff and status. At the last recorded comparison, the branch was 29 commits ahead and 0 behind `main`. Recalculate.
5. Read `training_data/manifests/scope_evidence_v2.json`; recompute counts by `evidence_class`. Do not trust prose totals without reconciling the actual ledger.
6. Inspect latest Actions runs for the active head. A workflow file existing is not proof it ran. A run starting is not proof it passed. Inspect job logs and download artifacts before recording success.
7. Continue the highest-priority unblocked task in `NEXT_ACTIONS.md`. Avoid repeating completed work.
8. At each checkpoint, update `STATE.json`, `NEXT_ACTIONS.md` if priorities/statuses change, and append one dated entry to `EXECUTION_LOG.md`.

## 2. Identity and scope boundaries

- Product: Morrow, a local-first, offline-capable, evidence-driven reverse-engineering and binary-security research platform.
- Repository: `Midnight-Abyss/Morrow`.
- Active workstream: typed evidence ledger, 45-domain corpus qualification, live-domain acquisition, XEX2 static reanalysis, ELF reanalysis and reproducible verification.
- The user's broader mission is to discover security defects missed by ordinary analysis/audits—not to reproduce commercial products.
- **Do not confuse Morrow with Reverse Forge.** Historical AWS path `/home/reforge/9R0JE6T-R10T` was not proven to be Morrow and must not be edited without repository identity verification.
- Do not modify other forked/private projects or the separately excluded Morrow-related projects. Keep changes within this repository and its approved scope.
- User has limited funds. Prefer GitHub-hosted CI and existing resources. No cloud VM restart/provisioning or paid service unless specifically approved.

## 3. Evidence and readiness snapshot

The last directly fetched v2 manifest contained 45 domain records and 202 evidence rows:
- 140 `upstream_binary`
- 10 `compiled_upstream_source`
- 49 `generated_fixture`
- 3 `environment_sample`

These are **ledger rows**, not all qualified, rehashed, license-cleared or current-revision analyzed artifacts. The 70 added upstream candidates are license-unknown and excluded from the eligible real-world floor. Generated fixtures support parser regression only and cannot satisfy a real-world acquisition gate.

The last successfully reported scope-audit result was **3/45 qualified** at an earlier 162-row checkpoint (PE, Mach-O, .NET CLR). The 202-row ledger has not yet been freshly audited. Do not repeat 3/45 as a current result until the auditor is run against the exact current manifest and its output is recorded.

No formal TRL has been assigned. Repository documentation describes an early integrated-development stage; a formal TRL requires system-level evidence against defined acceptance criteria in a relevant environment. Do not claim TRL 4 or TRL 8 based on repository activity or sample counts.

Fine-tuning remains blocked: labels are not adjudicated, vulnerability-positive and verified-negative ground truth is absent, and split-lineage/leakage controls need further validation.

## 4. Active PR work

PR #50 is open as a draft and targets `main`. It contains:
- typed evidence ledger updates;
- 60 additional pinned upstream candidate records and 10 XEX2 records;
- 30 generated regression fixture records;
- live scientific/materials dataset acquisition and qualification scripts/workflow;
- XEX2 static reanalysis script, tests and workflow;
- Assemblage ELF reanalysis workflow updates;
- audit/schema and readiness documentation changes.

The PR body and branch can change. Re-read them before acting. Do not merge automatically. Review source licensing, provenance, schema consistency, script behavior, dependency installation, workflow triggers, and full CI first.

## 5. Workflows and evidence semantics

Relevant workflows:
- `.github/workflows/live-domain-data-refresh.yml`
- `.github/workflows/xex-corpus-reanalysis.yml`
- `.github/workflows/assemblage-elf-reanalysis.yml`
- repository-wide CI workflow(s), discover from `.github/workflows/`.

The live-data workflow is configured for manual dispatch, relevant path changes on `main` and the research branch, and relevant pull requests. It acquires Gaia DR3 SB1, ATNF PSRCAT, Zenodo alloy and PubChem records, verifies snapshots/record counts, and emits per-record evidence. Only the Zenodo alloy source currently has a recorded CC-BY-4.0 basis; other sources remain license-unknown pending legal/terms review. Confirm the actual script and manifest before using this summary.

The XEX2 workflow downloads ten pinned examples, checks HTTPS, bounded size, SHA-256, size and upstream SHA-1, then calls Morrow's XEX analyzer. It is intended to be static-only. It must not decrypt, decompress, extract or execute targets. No successful run/artifact is recorded in this handoff yet.

Assemblage ELF reanalysis previously encountered HTTP 404 for the pinned 2026 dataset index. The failure is not analysis evidence. The workflow has an optional `HF_TOKEN` secret path. Never request or print the token; verify secret presence only through workflow behavior and do not expose secret values.

## 6. Engineering safety and trust rules

Follow root `AGENTS.md`. Additional task-specific rules:
- Never execute, load, emulate with side effects, or invoke target-controlled code from acquired binaries.
- Treat archives, parsers, debug metadata, symbols, firmware, core dumps and network captures as hostile input.
- Enforce input size, recursion, CPU, memory, output and cancellation budgets.
- Keep provenance immutable: exact URL/path, repository, revision/release, byte size, SHA-256, license basis, build recipe/toolchain and lineage.
- Unknown license means excluded from redistribution and training eligibility until reviewed. Do not equate public availability with permission to redistribute or train.
- Do not silently reclassify synthetic fixtures as upstream artifacts.
- Never weaken or skip tests just to get a green CI run. Optional dependencies must be declared/installed by the relevant test job rather than masking a real test.
- Distinguish parser acceptance, format identification, structural oracle agreement, vulnerability ground truth and security validation. They are not interchangeable.
- Avoid mutable source refs such as `main`, `master`, `latest`; pin immutable commit/tag/release/snapshot identities.
- Do not add heavyweight dependencies or runtime network requirements without a demonstrated need.

## 7. Current known blockers

1. Fresh audit of the current 202-row evidence ledger is outstanding.
2. Live-domain and XEX2 workflows are staged, but their latest real run status and uploaded artifacts must be inspected.
3. Assemblage ELF dataset-index retrieval returned 404; needs source snapshot recovery or authenticated access.
4. Full CI needs a complete run on the current PR head.
5. License review is unresolved for most new upstream binary candidates.
6. Cloud-side corpus SHA-256 reconciliation and execution benchmarks have not been performed. Historical AWS instance was requested to stop; last observed state was `stopping`, not confirmed stopped. Do not restart without need/authorization.
7. Dataset lineage/split leakage checks and adjudicated vulnerability labels remain insufficient for fine-tuning.
8. The broad architecture gap register is documentary, not a completed source-code audit. Do not represent it as one.

## 8. Required reporting format

For every substantial task, report:
- **Objective** — exact target and scope.
- **Reconnaissance** — files/modules/callers/inputs examined.
- **Change** — paths and behavior altered.
- **Verification** — exact command/workflow, commit SHA, test counts and logs.
- **Evidence status** — upstream/compiled/generated/live/formal class; license status; hash verification; analysis revision; oracle status.
- **Residual risk / blockers** — explicit and bounded.
- **Next action** — one concrete resumable item.

Never use vague progress percentages without a measurable denominator and acceptance criteria. Keep separate completion measures for implementation, tests, domain evidence qualification, security validation, and operational readiness.

## 9. Where to resume

Follow `NEXT_ACTIONS.md` in priority order. First action is to refresh PR #50 and current Actions state, run the current 202-row scope auditor in a reproducible environment, and record its exact output. Then inspect live-data and XEX2 workflow results/artifacts. Do not start another large acquisition batch before reconciling and qualifying the existing 202 rows.
