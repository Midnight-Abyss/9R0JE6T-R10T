# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## P0 — Reconcile and verify current state

### NQ-001 — Refresh PR and branch state
- **Status:** PRs #50, #51, #53, #54, #55, #56 and #60 are merged. Draft PR #61 (research/alloy-source-validation-20261216) is open, 29 commits ahead / 1 behind main, and currently reports mergeable=false; its only base-side change since the merge base is docs/continuity/NEXT_ACTIONS.md, which this handoff reconciles. Draft PR #62 (fix/windows-worker-broken-pipe-20261216) is open; CI, Windows containment, PE/ELF/Mach-O ground truth and iOS qualification all passed. Do not merge either PR without explicit approval.
- **Acceptance:** exact main SHA, branch compare, latest PRs, reviews, checks and changed files recorded.

### NQ-002 — Run current typed evidence audit
- **Status:** completed — run `49660573784` passed schema/audit on the checked-in 202-row manifest: **3/45 qualified** (PE, Mach-O, .NET CLR), 42 pending.
- **Policy:** every domain requires at least three distinct eligible source families; real-world evidence must include `lineage.source_family_id`. Scope audit honors per-domain analyzer pins.
- **Do not:** count generated fixtures, environment samples or unknown-license records toward real-world qualification.

### NQ-003 — Complete live-domain acquisition and preview
- **Status:** run 49667389515 acquired 60 records (30 alloys, 10 Gaia, 10 ATNF, 10 PubChem), with 60/60 independent parser agreements and 30 verified CC-BY-4.0 records. Its final acceptance gate failed: preview audit remained 3/45 rather than 4/45.
- **Artifact:** run 49667389515, artifact 16940850750, SHA-256 4f76e9a8d728138b5bfc437dccefc254a936ccdda67858306dbc303048d6f4bf. JARVIS download size/MD5 and OQMD response acquisition succeeded; all 60 parser oracles agreed.
- **Preview:** 262 rows. Audit reported 3/45 qualified because the immutable-revision policy did not recognize the Figshare DOI and OQMD api-snapshot-sha256 identifier; only the ten Zenodo records counted as eligible. The live run also used a historical manifest pin rather than the actual workflow checkout SHA. PR #61 now adds Figshare/API snapshot revision recognition, records the actual checkout SHA, and updates preview-only domain pins only when those domains have no pre-existing evidence. These fixes are not yet workflow-verified.
- **Acceptance:** rerun on the latest PR #61 head. Require 60 records, 60/60 oracle agreements, 30 verified licenses, three alloy source families, 30 eligible alloy records, and a 4/45 preview audit. Preserve preview-only status; no live rows may be imported automatically.

### NQ-004 — Inspect and execute XEX2 static reanalysis
- **Status:** completed — run `49660573886`: 10/10 static parses, no failures, `execution_performed=false`, upstream SHA-1 checks all agree. Analyzer revision `077993eaa57522cdf81532c263cfde940f2e45b6`; artifact `16934934475`.
- **Blocker:** all ten XEX2 samples remain license-unknown and excluded from eligible real-world qualification.

### NQ-005 — Full CI and independent review
- **Status:** PR #62 CI run 49666452577 passed all required jobs, including Rust/C, Python 3.10/3.11/3.12 security/regression, clean wheel builds, native builds and Windows worker containment. PR #62 remains open/draft; main-branch rerun is still required after merge.
- **Ground truth:** run 49666452591 passed Windows PE, Linux ELF and macOS Mach-O. iOS native qualification run 49666452604 also passed.
- **Acceptance:** every required job reaches a final conclusion.

## P1 — Recover blocked upstream datasets

### NQ-006 — Recover Assemblage ELF dataset snapshot
- **Status:** blocked — run `49660573995` received HTTP 404 from `hf_hub_download` for `index.jsonl` at immutable revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; `HF_TOKEN` was blank. No ELF sample was analyzed.
- **New evidence:** Hugging Face's file page confirms the 23.5 MB index exists at that revision and publishes SHA-256 `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. The dataset documentation recommends a token because anonymous requests have lower rate limits.
- **Action:** user must add a read-scoped Hugging Face token as the repository Actions secret `HF_TOKEN`, or explicitly authorize another authenticated retrieval path. Then verify SHA-256 before parsing.
- **Do not:** change the immutable revision or accept an unverified index.

### NQ-007 — Add two independent alloy source families
- **Status:** acquisition completed in live run 49667389515; qualification audit repair is implemented but awaiting a fresh workflow run.
- **Candidates:** JARVIS-DFT 3D Figshare v10 (DOI `10.6084/m9.figshare.6815699.v10`, CC BY 4.0) and OQMD REST API (CC BY 4.0).
- **Actions:** acquire pinned snapshots; select ten stable metallic binary records per source; preserve source IDs, formula, properties, license attribution and timestamps; independently parse and validate each record.
- **Quality gates:** JARVIS MD5/size, OQMD response SHA-256, distinct element pairs across Zenodo/JARVIS/OQMD, three distinct source_family_id values, 60/60 oracle agreements, 30 verified licenses, and 4/45 preview audit. Structure-level deduplication remains a follow-up requirement; disjoint element pairs are a first-line guard, not proof of unique crystal structures.
- **Goal:** qualify binary_alloys on three independently sourced families without misrepresenting computational materials data as experimental alloy measurements.

## P2 — Strengthen evidence quality and model readiness

### NQ-008 — Domain-specific eligibility and lineage
- **Status:** partially implemented — three-family policy and mandatory source_family_id merged in PR #53. Remaining: lineage graph across source repository, upstream revision, package/release, build recipe/toolchain, parent artifacts, forks, repackaging and duplicate builds.

### NQ-009 — Adjudicated vulnerability labels and oracle suite
- **Status:** blocked.
- **Actions:** define label taxonomy and adjudication protocol; collect legally usable samples; require reproducible findings, independent confirmation and negative controls; preserve uncertainty and disagreement.
- **Do not:** treat parser output or heuristic alerts as vulnerability ground truth.

### NQ-010 — Benchmarks and runtime hardening
- **Status:** pending.
- **Actions:** baseline worker scaling 1/2/4; cold/warm; normal, malformed and worst-case corpus. Measure p50/p95 latency, throughput, RSS, CPU, queue wait, failures and completeness.
- **Acceptance:** artifacts tied to exact commit, host, OS, runtime, corpus hashes and config. Cloud corpus rehash only after safe identity verification.

### NQ-011 — Acquire remaining real-world samples
- **Status:** pending.
- **Actions:** prioritize domains with zero upstream artifacts or fewer than ten eligible samples. Pin immutable sources, review licenses, deduplicate by hash and lineage, then analyze through bounded static pipelines.

### NQ-012 — Preserve live data as preview until eligible
- **Status:** completed for the 40-row preview; no import performed. Continue license review and independent family expansion before any manifest merge.

### NQ-013 — Full CI rerun after PR #56
- **Status:** pending. All jobs must finish successfully on a current main commit; include Python 3.10/3.11/3.12, native builds and platform containment.

## Session completion checklist
- [ ] Refresh main SHA, branches, PRs and workflow runs.
- [ ] Run full CI and Windows PE ground-truth qualification.
- [ ] Resolve HF_TOKEN access for Assemblage ELF.
- [ ] Acquire and verify JARVIS and OQMD binary-alloy samples; prove source independence and de-duplicate structures.
- [ ] Do not import live rows without license, lineage and three-family checks.
- [ ] Update STATE.json, queue, execution log and fresh-session handoff.

### NQ-024 — Validate three-family alloy acquisition
- **Status:** PR #61 open draft; latest head before this continuity update was d9592cddc1735b69751f6a2e2fea15c43eb815e7 (29 commits ahead, 1 behind main; mergeable=false).
- **Last run:** 49667389515 failed only at the final preview acceptance assertion. Acquisition produced 60 rows, 60/60 parser agreements, 30 verified licenses, 30 unknown licenses, 262-row preview, artifact 16940850750 (SHA-256 4f76e9a8d728138b5bfc437dccefc254a936ccdda67858306dbc303048d6f4bf). Audit remained 3/45 because Figshare DOI and OQMD API snapshot revisions were not recognized as immutable; it counted only Zenodo's ten alloy rows. The same run used historical analyzer revision 03e1a84... rather than actual workflow checkout.
- **Fixes now in PR #61:** recognize immutable Figshare version DOI and OQMD content-addressed API snapshot; use git rev-parse HEAD as analysis provenance; migrate preview domain pins to the actual analysis commit only when the affected domain has no pre-existing evidence; refuse pin migration if it would invalidate existing evidence; CSV oracle dispatch is based on file format rather than a single snapshot filename.
- **Acceptance:** rerun the latest head and verify 4/45 preview with 30 eligible alloy records across three source families. No automatic import.

### NQ-026 — Verify immutable live-source revisions and preview analyzer provenance
- **Status:** implementation committed on PR #61; fresh Actions verification pending.
- **Changes:** the auditor now recognizes versioned Figshare DOIs and api-snapshot-sha256:<digest> as immutable revisions. The live-data workflow records the actual checked-out commit. The preview merger may advance an affected domain's analysis pin only when its existing evidence list is empty; otherwise it fails closed and demands reanalysis.
- **Tests:** added immutable-revision tests and preview pin-migration / no-invalidation tests. CSV oracle dispatch now has a filename-independent regression test.
- **Acceptance:** latest workflow run must pass unit tests, acquisition, 60/60 independent oracles, source snapshot hashes, 30 eligible alloy records / three source families, and 4/45 preview audit. The checked-in 202-row manifest must remain unchanged.

### NQ-025 — Review Windows worker pipe classification fix
- **Status:** PR #62 remains open/draft. CI 49666452577, ground-truth 49666452591 and iOS qualification 49666452604 all passed.
- **Acceptance:** inspect the complete PR #62 diff and keep it draft until the user explicitly authorizes merge. Main-branch CI rerun remains necessary after any eventual merge.
