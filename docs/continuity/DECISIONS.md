# Morrow — Durable Decision Register

This is the project decision record. Add new decisions with date, status, rationale, consequences and supersession link. Do not silently reverse a decision.

## D-001 — Evidence classes remain separate
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** upstream binaries, compiled-upstream artifacts, generated fixtures, malformed/adversarial fixtures, live datasets, formal vectors and environment samples are distinct evidence classes.
- **Rationale:** aggregate sample counts obscure whether a domain has real-world diversity, reproducibility or only parser test coverage.
- **Consequence:** domain qualification uses class-specific policy. Fixtures cannot satisfy real-world acquisition gates.

## D-002 — Unknown licensing is not training eligibility
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** public accessibility and repository-level license labels do not establish that every binary is redistributable or usable for training.
- **Rationale:** binary artifacts may have independent provenance, embedded third-party content, firmware restrictions or unclear sample-level rights.
- **Consequence:** unknown samples may be tracked as research candidates but remain excluded from eligible corpus counts and redistribution/training until reviewed.

## D-003 — Static-only target handling
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** acquired target binaries are not executed, loaded as host modules or invoked during analysis and tests.
- **Rationale:** Morrow is a defensive reverse-engineering/security research platform; untrusted artifacts must not cross into host execution.
- **Consequence:** static parsing, bounded disassembly and safe metadata extraction only. Dynamic analysis requires a separately designed, explicitly approved isolated lab workflow and is not implied by this project state.

## D-004 — No formal TRL claim without acceptance evidence
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** do not assign or advertise a formal TRL from repository feature counts, fixture totals or CI alone.
- **Rationale:** TRL requires system-level validation in an appropriate environment against defined criteria.
- **Consequence:** report implementation, test, evidence qualification, security validation and operational readiness separately.

## D-005 — Fine-tuning is gated on adjudicated labels
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** do not fine-tune on unreviewed parser outputs, heuristic detections or synthetic labels presented as ground truth.
- **Rationale:** model training on noisy labels can amplify false positives and confirmation bias.
- **Consequence:** require provenance, adjudication, negative controls, lineage-aware splits and quality gates first.

## D-006 — No cloud spend by default
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** prefer existing GitHub Actions and local/approved resources; do not provision or restart billable cloud infrastructure without explicit need and cost review.
- **Rationale:** preserve limited project funding and avoid idle charges.
- **Consequence:** AWS historical instance state must be rechecked before any action; last recorded state was `stopping`, not confirmed stopped.

## D-007 — PR #50 remains an explicit review gate
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** PR #50 is draft research work; do not merge automatically.
- **Rationale:** newly introduced workflows have not yet produced verified outputs in this handoff, and current manifest audit/CI/licensing review remain pending.
- **Consequence:** refresh PR and CI, verify evidence, then request review/merge only with explicit authorization.

## D-008 — Continuity is repository state, not chat memory
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** every substantial session updates this continuity directory in the same branch/PR as the work.
- **Rationale:** fresh sessions must resume without reconstructing context from long chat history.
- **Consequence:** root `CONTINUE_HERE.md` is the entry point; state snapshot, task queue, decision register and append-only execution log are maintained as project artifacts.

## D-009 — Analysis provenance must use the checked-out commit
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** every analysis run must record the exact Morrow source revision actually checked out and executed by the workflow, not a historical `analysis_revision` value copied from the corpus manifest.
- **Rationale:** an XEX2 workflow passed 10/10 samples while reporting the old manifest revision even though GitHub Actions checked out a PR merge commit. That artifact is not valid evidence of current-revision analysis.
- **Consequence:** reanalysis and live-data qualification scripts resolve the commit from explicit CLI input, `GITHUB_SHA`, or `git rev-parse HEAD`; rerun the affected pipelines and reject stale attribution.
