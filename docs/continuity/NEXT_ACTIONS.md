# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## P0 — Reconcile and verify current state

### NQ-001 — Refresh PR and branch state
- **Status:** PRs #50, #51, #53, #54, #55, #56 and #60 are merged. Active draft PR #61 is on `research/alloy-source-validation-20261216`; refresh its exact head and checks.
- **Acceptance:** exact main SHA, branch compare, latest PRs, reviews, checks and changed files recorded.

### NQ-002 — Run current typed evidence audit
- **Status:** completed — run `49660573784` passed schema/audit on the checked-in 202-row manifest: **3/45 qualified** (PE, Mach-O, .NET CLR), 42 pending.
- **Policy:** every domain requires at least three distinct eligible source families; real-world evidence must include `lineage.source_family_id`. Scope audit honors per-domain analyzer pins.
- **Do not:** count generated fixtures, environment samples or unknown-license records toward real-world qualification.

### NQ-003 — Complete live-domain acquisition and preview
- **Status:** previous preview successful — run `49662433564` acquired 40 records and all 40/40 independent parser oracles agreed. PR #61 extends the batch to 60 records with JARVIS/OQMD; live run `49665349336` is queued.
- **Artifact:** `16937755948`, SHA-256 `a012c25c03465d51a8ca673fbe1c7ad0c555d93eacd252a7cc345dd35a3ff3e6`. Independent inspection verified all 15 source snapshot SHA-256 hashes and all 40 canonical record payload hashes.
- **Preview:** previous 242 rows; 3/45 qualified, 42 pending. The ten CC-BY-4.0 alloy rows all share one Zenodo family (1/3 required), so binary_alloys remains pending. PR #61 aims to add ten JARVIS and ten OQMD records with disjoint metallic element pairs, yielding 3 source families; acceptance is not yet verified.
- **Acceptance:** preserve preview-only status until source-family and licensing requirements pass. No live rows imported into checked-in manifest.

### NQ-004 — Inspect and execute XEX2 static reanalysis
- **Status:** completed — run `49660573886`: 10/10 static parses, no failures, `execution_performed=false`, upstream SHA-1 checks all agree. Analyzer revision `077993eaa57522cdf81532c263cfde940f2e45b6`; artifact `16934934475`.
- **Blocker:** all ten XEX2 samples remain license-unknown and excluded from eligible real-world qualification.

### NQ-005 — Full CI and independent review
- **Status:** rerun required — PR #56 run `49662433548` was cancelled when PR #56 merged. PR #61's live refresh run `49665349336` and ground-truth run `49665349220` are queued. Full CI matrix still required; do not treat partial success as final.
- **Ground truth:** run `49662433300` completed Linux ELF and macOS Mach-O successfully; Windows PE was cancelled and must be rerun.
- **Acceptance:** every required job reaches a final conclusion.

## P1 — Recover blocked upstream datasets

### NQ-006 — Recover Assemblage ELF dataset snapshot
- **Status:** blocked — run `49660573995` received HTTP 404 from `hf_hub_download` for `index.jsonl` at immutable revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; `HF_TOKEN` was blank. No ELF sample was analyzed.
- **New evidence:** Hugging Face's file page confirms the 23.5 MB index exists at that revision and publishes SHA-256 `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. The dataset documentation recommends a token because anonymous requests have lower rate limits.
- **Action:** user must add a read-scoped Hugging Face token as the repository Actions secret `HF_TOKEN`, or explicitly authorize another authenticated retrieval path. Then verify SHA-256 before parsing.
- **Do not:** change the immutable revision or accept an unverified index.

### NQ-007 — Add two independent alloy source families
- **Status:** implementation in PR #60; tests and end-to-end workflow gate in PR #61; acquisition pending.
- **Candidates:** JARVIS-DFT 3D Figshare v10 (DOI `10.6084/m9.figshare.6815699.v10`, CC BY 4.0) and OQMD REST API (CC BY 4.0).
- **Actions:** acquire pinned snapshots; select ten stable metallic binary records per source; preserve source IDs, formula, properties, license attribution and timestamps; independently parse and validate each record.
- **Quality gates:** JARVIS MD5/size, OQMD response SHA-256, distinct element pairs across Zenodo/JARVIS/OQMD, three distinct source_family_id values, 60/60 oracle agreements, and 4/45 preview audit. Structure-level deduplication remains a follow-up requirement; disjoint element pairs are a first-line guard, not proof of unique crystal structures.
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
- **Status:** PR #61 open draft. It adds unit tests for JARVIS/OQMD selection and pandas oracle paths, and updates the live workflow acceptance gate to 60 records / 60 agreements / 30 license-verified / 3 source families / 4 qualified domains.
- **Live run:** 49665349336 queued at last check.
- **Acceptance:** both upstream downloads succeed; 10 eligible distinct metallic pairs per source; no overlap with Zenodo or each other; snapshot hashes match; all pandas oracles agree; preview audit reports 4/45; no rows are imported automatically.
