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
- **Status:** superseded by D-010 after identifying the self-referential metadata-commit problem.
- **Decision:** every analysis run must record the exact Morrow source revision actually checked out and executed by the workflow, not a historical `analysis_revision` value copied from the corpus manifest.
- **Rationale:** an XEX2 workflow passed 10/10 samples while reporting the old manifest revision even though GitHub Actions checked out a PR merge commit. That artifact is not valid evidence of current-revision analysis.
- **Consequence:** reanalysis and live-data qualification scripts resolve the commit from explicit CLI input, `GITHUB_SHA`, or `git rev-parse HEAD`; rerun the affected pipelines and reject stale attribution.

## D-010 — Analyzer revision is a stable code-snapshot pin
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** the root `analysis_revision` is the default immutable analyzer source snapshot; a domain may override it with its own `analysis_revision` when a specialized analyzer/qualification pipeline changes independently.
- **Rationale:** importing analysis results changes the manifest commit itself. Requiring every run to equal the post-import HEAD creates a self-referential loop and invalidates otherwise reproducible results. The manifest pin must remain stable across metadata-only changes.
- **Consequence:** reanalysis workflows consume the relevant domain pin, falling back to the root pin. Update only affected domain pins when specialized analyzer logic changes, then rerun those domain corpora. Each analysis record stores its exact pinned commit. Metadata-only manifest commits do not invalidate completed analyses.

## D-011 — Normalize parser-specific CSV header representations
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** independent CSV parser comparisons normalize an empty source header consistently before comparing payloads.
- **Rationale:** stdlib `csv.DictReader` preserves a blank first header as an empty string, while pandas labels it `Unnamed: 0`. The original live Zenodo comparison falsely reported ten disagreements despite identical source values.
- **Consequence:** normalize pandas `Unnamed: N` labels to the original empty header, retain the disagreement from the original run as historical evidence, and require a fresh successful comparison before qualifying/importing those records.

## D-012 — Live data is not qualified by acquisition success alone
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** a successful download and snapshot-hash validation do not by themselves make live records eligible for the typed corpus.
- **Rationale:** independent parser agreement, source licensing, immutable provenance and domain-specific quality gates are separate acceptance criteria.
- **Consequence:** do not import the 40 live records until the Zenodo oracle passes, ATNF has an independent parser or is explicitly kept unqualified, and source license states remain accurately recorded.

## D-013 — Domain-specific analyzer revision overrides
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** support optional `domains[].analysis_revision` overrides in the typed evidence schema. The auditor resolves each domain's expected revision as: explicit CLI override, then domain override, then root manifest revision.
- **Rationale:** the live scientific-data parser/oracle pipeline evolves independently from PE/Mach-O/.NET/XEX binary analyzers. A single global revision would either misattribute live-data analyses or force unnecessary reanalysis of unaffected binary domains.
- **Consequence:** four live domains (`binary_stars`, `binary_pulsars`, `binary_alloys`, `binary_compounds`) are pinned to `03e1a84fd83b4c5b68ab4e16c464927163f4cb10`; the root revision remains `85e9a48e83dedf60c448eb2cf2f036573060813e` for existing binary-analysis batches. The live evidence merger validates the per-domain pin and the scope auditor reports it per domain.

## D-014 — Require independent source-family diversity for domain qualification
- **Date:** 2026-12-16
- **Status:** active; merged in PR #53
- **Decision:** every domain requires at least three distinct eligible source families in addition to the ten-distinct-evidence, analysis, oracle and license gates. Real-world evidence must provide `lineage.source_family_id`.
- **Rationale:** ten distinct hashes from one dataset or upstream release do not demonstrate broad domain coverage and can inflate readiness.
- **Consequence:** the ten licensed alloy rows from one Zenodo family remain pending. The earlier live-preview result of 4/45 is superseded; current checked-in audit reports 3/45.

## D-015 — Scope audit must preserve manifest-pinned analyzer revisions
- **Date:** 2026-12-16
- **Status:** active; corrected in PR #54
- **Decision:** the routine scope-audit workflow must not pass the current workflow commit as a global `--morrow-commit` override. It must resolve expected revisions using domain override, then root manifest pin.
- **Rationale:** a metadata-only workflow commit must not invalidate analyses performed by a pinned analyzer revision. A global SHA override caused a false 0/45 result.
- **Consequence:** run `49660573784` validates 202 rows at 3/45 with per-domain pins honored.

## D-016 — Test VizieR parser behavior with actual tab/newline input
- **Date:** 2026-12-16
- **Status:** active; correction proposed in PR #55
- **Decision:** TSV parser fixtures must contain actual tab and newline characters (or single escaped sequences in Python source), not double-escaped literal backslash sequences.
- **Rationale:** the previous no-data fixture never presented a valid TSV header to the parser and failed for the wrong reason.
- **Consequence:** PR #55 corrects the fixture; accept only after the focused test and full live refresh workflow pass.
