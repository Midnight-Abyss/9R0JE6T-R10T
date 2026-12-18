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

## D-017 — Isolate live Gaia acquisition behind a testable helper
- **Date:** 2026-12-16
- **Status:** active; merged in PR #56
- **Decision:** Gaia fetch/parse/record logic must be encapsulated in a helper that receives the bounded mirror-aware fetch function, provenance snapshot map and record-adder callback.
- **Rationale:** a duplicated top-level acquisition block referenced an undefined `gaia_sources` variable. Parser unit tests passed but the full live acquisition failed before collecting records.
- **Consequence:** `collect_gaia_records()` now validates the TSV, enforces a ten-row minimum, preserves source snapshot provenance and is tested offline. Do not mark the live pipeline complete until its end-to-end workflow passes.

## D-018 — Normalize padded Gaia identifiers in independent oracle
- **Date:** 2026-12-16
- **Status:** active; merged and end-to-end validated in PR #56
- **Decision:** normalize VizieR Gaia Source values with whitespace stripping in the pandas oracle before comparing against canonical record IDs.
- **Rationale:** the VizieR TSV pads numeric identifiers; the independent stdlib parser stripped them while pandas retained leading spaces, producing ten false disagreements in a 40-record live batch.
- **Consequence:** regression test added; live run 49662433564 returned 40/40 independent oracle agreements. The earlier 30/40 batch remains rejected.

## D-019 — Require source-family and chemistry-pair diversity for binary-alloy qualification
- **Date:** 2026-12-16
- **Status:** proposed in PR #61; acquisition validation pending
- **Decision:** diversify the binary_alloys evidence floor across Zenodo experimental data, JARVIS-DFT 3D and OQMD; select ten stable metallic binary records from each computational source and exclude every element already represented in earlier source families, producing element-disjoint chemistry sets.
- **Rationale:** ten rows from a single source family do not establish generalizable domain coverage. Element-disjoint selection reduces cross-source chemistry overlap and makes repeated chemical systems impossible across these selected batches. It does not replace provenance or source-family checks.
- **Consequence:** qualify only after immutable/hash-pinned source snapshots, license attribution, independent parser oracles, three distinct source_family_id values and the 4/45 preview audit pass. The Zenodo batch contains ten records but only four distinct element pairs; never assume ten records imply ten distinct chemistry systems. The selected JARVIS/OQMD batches must each have ten mutually element-disjoint pairs. At the decision's original checkpoint the preview audit was 4/45; after the JVM corpus import the baseline is 5/45, and the live-refresh gate must use that current checked-in baseline.

## D-010 — Live-data provenance uses the actual checked-out commit
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** live acquisition/qualification artifacts must record the exact commit checked out by the workflow, not a historical analyzer pin copied from the checked-in manifest.
- **Rationale:** the JARVIS/OQMD support code was added after the old binary_alloys analyzer pin. Reusing that old pin would falsely claim that the newer code ran at the historical revision.
- **Consequence:** the live workflow resolves the revision with git rev-parse HEAD. The preview merger may update a domain's analysis_revision only when that domain has no pre-existing evidence; if existing evidence would be invalidated, it fails closed and requires an explicit reanalysis/migration. The checked-in manifest remains untouched by preview workflows.

## D-011 — Immutable source revisions include versioned Figshare DOIs and content-addressed API snapshots
- **Date:** 2026-12-16
- **Status:** active
- **Decision:** accept a versioned Figshare DOI and api-snapshot-sha256 digest as immutable source revision identifiers, alongside Git commits, release tags, Zenodo DOIs and sha256 snapshots.
- **Rationale:** both identifiers are immutable, verifiable source references; rejecting them incorrectly excluded JARVIS/OQMD despite their retained source snapshots and verified hashes.
- **Consequence:** the auditor validates their exact syntax. This does not waive license verification, independent source-family identity, oracle agreement, analysis provenance or structure-level deduplication.


## D-021 — Qualify `ebpf` with reproducible builds from three licensed upstream families
- **Date:** 2026-12-18
- **Status:** implemented in PR #99; CI pending
- **Decision:** eBPF real-world evidence uses `reproducible_build` objects compiled from pinned, license-verified upstream sources (MIT / BSD-3-Clause / Apache-2.0), with deterministic double compilation, double-build byte-identity requirement and independent `readelf`, `llvm-objdump` and `bpftool` oracles.
- **Rationale:** no lawfully reusable upstream EM_BPF binary corpus with verified licence existed; compiling permissively licensed sources produces real objects with verifiable provenance, and a deterministic double build plus three independent oracles rules out analyzer/oracle self-confirmation.
- **Consequence:** targets are still never loaded, attached, tested or executed. Legacy unknown-licence candidates stay excluded. Result recorded in `training_data/manifests/ebpf_upstream_corpus.json` and imported via audited preview.

## D-022 — Dataset pins must fail closed and be repinned only after verifying targets
- **Date:** 2026-12-18
- **Status:** active
- **Decision:** when an upstream dataset is force-updated and its pinned revision 404s, repin only after confirming every target repo/commit/licence is still present in the new immutable revision, pin the new index SHA-256, and re-run hash-checked static reanalysis at the branch commit.
- **Rationale:** the Assemblage HF revision `75927b9d...` was replaced by `0d6f0c57...`; silently following HEAD would allow unverified corpus drift.
- **Consequence:** `EXPECTED_INDEX_SHA256` remains enforced; `elf` analysis is attributed to commit `a5a30bf` (current branch revision at reanalysis time), not the old main pin.

## D-020 — Ambiguous or truncated CO-RE type lookup must remain unresolved
- **Date:** 2026-12-16
- **Status:** implemented in PR #95; validation pending
- **Decision:** `TYPE_EXISTS` and `TYPE_MATCHES` may resolve to false only when the target type is definitively absent from a complete type-node index. Ambiguous name matches, anonymous-match ambiguity, search-budget exhaustion and incomplete node indexes must remain unresolved with explicit reasons.
- **Rationale:** converting ambiguity or incomplete evidence into a negative result creates a false certainty and can mislead downstream analysis. Detail-list truncation and type-node-index truncation are distinct conditions and must not be conflated.
- **Consequence:** CO-RE consumers must preserve unresolved states and cannot treat them as negative existence/match results. PR #95 adds regression tests for duplicate exact-name targets, incomplete target indexes and definitive absence. Do not claim libbpf/kernel equivalence; validate against pinned independent oracles in NQ-037.
