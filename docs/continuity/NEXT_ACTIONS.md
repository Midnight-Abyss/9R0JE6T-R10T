# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-16

- Main: `6dae01670192d4a9fb14d86d7b19522ee5963d10`.
- PR #63 merged at `e2c37f7222f3f71458e73cfc051a5350e9584320` (alloy structure lineage); PR #64 at `434c10bd1a7d5f15de4394f7503008fb92eeb595` (JVM corpus); PR #65 at `e69497bfd140d41ef67c3b71c3adcfa8dc4b718e` (JVM evidence import); PR #66 at `6dae01670192d4a9fb14d86d7b19522ee5963d10` (continuity checkpoint). Draft PR #67 carries the six-domain live-preview gate correction.
- Live preview run `49741069650` passed: 60 records, 60/60 parser-oracle agreements, 30 license-verified CC-BY-4.0 alloy records, three independent alloy source families, 4/45 qualified domains, 262 preview rows. Artifact `16973300131`, SHA-256 `030af595372752293f97d73e7a1bd3c5a278b3d939090c5ec617b81a45098826`; analyzer revision `7833ec10f72f0ab3e5c7cf2103a1a3ee063be7b5`.
- Checked-in typed ledger now has 222 rows and 5/45 qualified domains (PE, Mach-O, .NET CLR, JVM class, JVM JAR); the 45×10 evidence ledger has 533 domain-appropriate units. Live scientific refresh remains preview-only; 30 unknown-license records remain excluded. Fine-tuning remains disabled.
- Main ground-truth run `49741179550` passed Windows PE, Linux ELF and macOS Mach-O compiled corpora.
- Full CI run `49745469582` passed all required jobs on PR #63's branch. Post-merge main workflows are being refreshed separately.
- Main iOS run `49741179540`: device and simulator static libraries built; simulator boot/integration still running at last poll.

## P0 — Reconcile and verify current state

### NQ-001 — Refresh PR and branch state
- **Status:** PRs #50, #51, #53, #54, #55, #56, #60, #61, #62, #63, #64 and #65 are merged. Current main is `6dae01670192d4a9fb14d86d7b19522ee5963d10`; draft PR #67 is open for the live-preview gate and final state reconciliation.
- **Acceptance:** exact main SHA, branch compare, latest PRs, reviews, checks and changed files recorded.

### NQ-002 — Run current typed evidence audit
- **Status:** completed — post-import main run `49748909734` passed schema/audit on the checked-in 222-row manifest: **5/45 qualified** (PE, Mach-O, .NET CLR, JVM class, JVM JAR), 40 pending. The JVM domain pins are `e7096601b1c5759854d8e9af75e5b43f608ed65c`.
- **Policy:** every domain requires at least three distinct eligible source families; real-world evidence must include `lineage.source_family_id`. Scope audit honors per-domain analyzer pins.
- **Do not:** count generated fixtures, environment samples or unknown-license records toward real-world qualification.

### NQ-003 — Complete live-domain acquisition and preview
- **Status:** latest main run `49748909763` acquired 60 records and passed the preview audit, but failed the final workflow assertion because it still expected four qualified domains after JVM import.
- **Artifact:** `16974978785`, SHA-256 `a11b3ec70878bf7efbbffdf91aa14a6532ac9e454f0c1c4163db37a9af4d353f`; analyzer revision `e69497bfd140d41ef67c3b71c3adcfa8dc4b718e`.
- **Preview:** 282 rows; 6/45 qualified (five checked-in domains plus preview-qualified `binary_alloys`), 39 pending. 60/60 parser-oracle agreements; 20 structure-bearing alloy records; three alloy source families; 30 CC-BY-4.0 verified and 30 unknown-license records. JARVIS coordinates are Cartesian; OQMD coordinates are fractional. The pinned OQMD fallback was used and hash-verified (`11382409a8ca4073a9f77f6c4af24d060ff8a8b4a2315e03806a1bfb1b6ce1fb`).
- **Acceptance:** preview audit passed; only the stale expected-four assertion failed. The workflow gate is updated to expect six in the documentation branch; rerun required. Preserve preview-only status; no live rows imported. Exact provider fingerprints are not symmetry-normalized structural identities.

### NQ-004 — Inspect and execute XEX2 static reanalysis
- **Status:** completed — run `49660573886`: 10/10 static parses, no failures, `execution_performed=false`, upstream SHA-1 checks all agree. Analyzer revision `077993eaa57522cdf81532c263cfde940f2e45b6`; artifact `16934934475`.
- **Blocker:** all ten XEX2 samples remain license-unknown and excluded from eligible real-world qualification.

### NQ-005 — Full CI and independent review
- **Status:** completed — full CI run `49745469582` passed all required jobs, including Python 3.10/3.11/3.12, Rust/C, native builds, host-binary qualification, Windows containment and release evidence/provenance. A fresh full CI run on the latest post-merge main SHA is not yet confirmed.
- **Ground truth:** run `49662433300` completed Linux ELF and macOS Mach-O successfully; Windows PE was cancelled and must be rerun.
- **Acceptance:** all required CI jobs reached success on main. iOS qualification is tracked separately and remains incomplete.

## P1 — Recover blocked upstream datasets

### NQ-006 — Recover Assemblage ELF dataset snapshot
- **Status:** post-merge run `49748909668` failed again: `HF_TOKEN` was blank and the pinned `index.jsonl` request returned HTTP 404 (10 failures). No ELF sample was analyzed. User action remains required: add a read-scoped Hugging Face token as repository Actions secret `HF_TOKEN`, then rerun and verify the immutable index SHA-256.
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


### NQ-025 — Acquire and qualify upstream JVM JAR/class corpus
- **Status:** completed — ten Apache-2.0 Maven Central JARs and ten representative classfiles from ten independent source repositories.
- **Verification:** run `49748400025` passed 10/10 JAR parser/ZIP-oracle checks and 10/10 JVM class parser/`javap` checks; the scope preview audit qualified both JVM domains. Import run `49748843121` committed the 20 evidence rows; PR #65 merged at `e69497bfd140d41ef67c3b71c3adcfa8dc4b718e`.
- **Manifest:** `training_data/manifests/jvm_upstream_corpus.json`; analyzer revision `e7096601b1c5759854d8e9af75e5b43f608ed65c`.
- **Result:** typed ledger 222 rows, 5/45 qualified; 45×10 evidence total 533. No Java classes executed. Fine-tuning remains blocked.

### NQ-026 — Preserve alloy structure lineage
- **Status:** implementation merged in PR #63 at `e2c37f7222f3f71458e73cfc051a5350e9584320`.
- **Verification:** run `49745469606` passed 60/60 parser-oracle agreements and 20/20 structure-bearing JARVIS/OQMD records; coordinate conventions are explicit.
- **Remaining:** exact-source fingerprints are not symmetry-normalized. Add spglib-backed canonicalization and cross-source structural matching before claiming crystal-structure deduplication. Live records remain preview-only.


### NQ-027 — Align live-preview qualified-domain gate after JVM import
- **Status:** draft PR #67 updates the live workflow gate to six (five checked-in domains plus preview-qualified `binary_alloys`). Main run `49748909763` produced a valid 282-row preview and a passing 6/45 audit, but its final assertion still expected 4/45. Rerun the workflow after PR #67 merges. No live records are imported by this change.

### NQ-028 — Complete iOS native qualification
- **Status:** run `49748909764` built both iOS device and Simulator ARM64 static libraries successfully, but simulator boot was cancelled. XCFramework assembly and Swift API integration tests were skipped; iOS is not yet qualified.

## Session completion checklist
- [x] Refresh main SHA and merge state for PRs #63/#64/#65.
- [x] Complete live preview acceptance: 60/60 oracles, 3 alloy source families, explicit coordinate conventions; keep preview-only.
- [x] Pass Windows PE, Linux ELF and macOS Mach-O compiled corpus qualification.
- [x] Confirm main CI run `49741179530` fully passed, including Release Evidence & Provenance.
- [ ] Resolve/retry iOS run `49741179540`; simulator boot cancelled, integration and artifact steps skipped.
- [ ] Resolve HF_TOKEN access for Assemblage ELF; keep pinned revision/hash.
- [ ] Deduplicate alloy structures beyond disjoint element-pair selection; retain source and license provenance.
- [ ] Rerun live refresh after changing the stale expected-domain gate from four to six; keep records preview-only.
- [ ] Resolve HF_TOKEN and rerun Assemblage ELF acquisition; verify immutable source hash before analysis.
- [ ] Rerun iOS qualification with a bootable simulator; complete XCFramework and Swift API tests. Ground-truth PE/ELF/Mach-O corpus passed on main run `49748909778`.
- [ ] Add symmetry-normalized alloy structure matching; keep current exact hashes as source-representation fingerprints only.
- [ ] Update STATE.json, queue, execution log and fresh-session handoff.

### NQ-024 — Validate three-family alloy acquisition
- **Status:** completed — PR #61 merged at `458b93ce64f6d056f309fed4265d080bb7d8f458`; live run `49741069650` passed.
- **Evidence:** 60/60 oracle agreements; 30 eligible alloy records across three source families; 30 verified CC-BY-4.0 licenses; preview audit 4/45; 262 preview rows; no automatic import.
- **Artifact:** `16973300131` (SHA-256 `030af595372752293f97d73e7a1bd3c5a278b3d939090c5ec617b81a45098826`).
