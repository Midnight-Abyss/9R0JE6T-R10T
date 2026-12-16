# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-16, refreshed after PR #79

- **Main:** `ed496c8846965546ef10cca7db20c9455c17b9e2`. PRs #78 and #79 merged; no open PRs at snapshot.
- **Merged:** #67–#68 live-preview gate corrections; #69–#70 static eBPF instruction/BTF/CO-RE metadata analysis; #71–#73 BTF fixture repairs; #74 production NUL-termination fix; #75–#77 continuity updates; #78 bounded BTF type graph parser; #79 graph regression tests, signed INT fixture correction and full-width BTF bounds.
- **Typed evidence:** 222 rows, 45 domains, 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR). Evidence classes: 160 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample. eBPF remains unqualified.
- **45×10 scope:** 533 domain-appropriate units. eBPF currently tracks three raw EM_BPF ELF objects and ten generated fixtures; typed candidates are six unknown-license records from one family, zero eligible real-world and zero compiled-upstream samples.
- **Live alloy preview:** run `49751035226` passed: 60 acquired rows, 60/60 parser-oracle agreements, 30 CC-BY-4.0 verified and 30 unknown-license, 20 structure-bearing records across three families, 6/45 preview-qualified domains, 282 preview rows. Artifact `16976743894`, SHA-256 `f3d9f4bcb30dd1e0a8c0e77c73f9e8676293f9adf10ec67ce37e56d911d07500`. Preview-only; no manifest mutation.
- **Ground truth:** PE/ELF/Mach-O run `49755527055` passed. A fresh post-PR79 run `49757636189` was in progress.
- **iOS:** run `49753452854` passed device and Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload. Fresh PR79 rerun `49757636023` was queued.
- **CI history:** PR #74 fixed actual NUL-byte termination in BTF and `.license` parsing. Main run `49755527159` passed 2,033 tests, 19 skipped and 129 subtests on Python 3.10/3.11/3.12; Release Evidence & Provenance still needed completion at that checkpoint. PR #78 added bounded BTF graph parsing; main run `49756893528` then failed because the old synthetic signed-INT fixture encoded offset=32 and bit_size=1 for a 4-byte type. PR #79 corrected the fixture to signed=1, offset=0, bits=32 and added graph tests.
- **Current CI:** PR #79 run `49757606878` and main push run `49757636249` were in progress. Completed jobs were green; full Python 3.10/3.11/3.12 regression suites and macOS x86_64 native build had not yet completed. Do not claim full CI passed.
- **BTF graph:** up to 50,000 nodes, 50,000 detailed items per record and 200,000 edges; explicit truncation metadata. Supports type references, arrays, structs/unions, bitfields, INT, ENUM/ENUM64, FUNC/FUNC_PROTO, VAR, DATASEC, qualifiers and tags. No kernel-verifier equivalence or CO-RE target resolution claim.
- Fine-tuning remains disabled; no adjudicated vulnerability-positive/verified-negative ground truth exists. No formal TRL assigned.


## P0 — Reconcile and verify current state

### NQ-001 — Refresh PR and branch state
- **Status:** PRs #67–#74 are merged. Current main is `67729cb0ec5153edcf5a0146c6429ae1df86bf5e`; PR #75 merged the continuity refresh; no open PRs were present at the latest refresh.
- **Acceptance:** exact main SHA, branch compare, latest PRs, reviews, checks and changed files recorded.

### NQ-002 — Run current typed evidence audit
- **Status:** completed — post-import main run `49748909734` passed schema/audit on the checked-in 222-row manifest: **5/45 qualified** (PE, Mach-O, .NET CLR, JVM class, JVM JAR), 40 pending. The JVM domain pins are `e7096601b1c5759854d8e9af75e5b43f608ed65c`.
- **Policy:** every domain requires at least three distinct eligible source families; real-world evidence must include `lineage.source_family_id`. Scope audit honors per-domain analyzer pins.
- **Do not:** count generated fixtures, environment samples or unknown-license records toward real-world qualification.

### NQ-003 — Complete live-domain acquisition and preview
- **Status:** completed by main run `49751035226` after PR #68 corrected the six-domain and preview-row assertions.
- **Artifact:** `16974978785`, SHA-256 `a11b3ec70878bf7efbbffdf91aa14a6532ac9e454f0c1c4163db37a9af4d353f`; analyzer revision `e69497bfd140d41ef67c3b71c3adcfa8dc4b718e`.
- **Preview:** 282 rows; 6/45 qualified (five checked-in domains plus preview-qualified `binary_alloys`), 39 pending. 60/60 parser-oracle agreements; 20 structure-bearing alloy records; three alloy source families; 30 CC-BY-4.0 verified and 30 unknown-license records. JARVIS coordinates are Cartesian; OQMD coordinates are fractional. The pinned OQMD fallback was used and hash-verified (`11382409a8ca4073a9f77f6c4af24d060ff8a8b4a2315e03806a1bfb1b6ce1fb`).
- **Acceptance:** workflow passed with 6/45 preview qualification, 60/60 oracle agreements, 30 eligible license-verified records and 20 structure-bearing alloy records. Preview-only; no live rows imported. Exact provider fingerprints are not symmetry-normalized structural identities.

### NQ-004 — Inspect and execute XEX2 static reanalysis
- **Status:** completed — run `49660573886`: 10/10 static parses, no failures, `execution_performed=false`, upstream SHA-1 checks all agree. Analyzer revision `077993eaa57522cdf81532c263cfde940f2e45b6`; artifact `16934934475`.
- **Blocker:** all ten XEX2 samples remain license-unknown and excluded from eligible real-world qualification.

### NQ-005 — Full CI and independent review
- **Status:** latest main CI run `49753452839` failed two BTF string assertions on all Python versions. PR #74 fixes the production NUL-termination bug. PR #74 CI run `49755487805` passed all required PR checks; post-merge main run `49755527159` passed Python 3.10/3.11/3.12 (2,033 passed, 19 skipped, 129 subtests per version), with Release Evidence & Provenance completed after its build steps. PR #79 and current main CI are tracked separately in the latest checkpoint.
- **Ground truth:** run `49662433300` completed Linux ELF and macOS Mach-O successfully; Windows PE was cancelled and must be rerun.
- **Acceptance:** all required CI jobs reach success on main, including Release Evidence & Provenance. iOS full device/Simulator ARM64 qualification passed run `49753452854`; fresh main rerun `49755527183` was cancelled.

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
- **Status:** superseded by NQ-029; current PR #74 fix is being validated in CI runs `49755487805` and `49755527159`.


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
- **Status:** completed — PR #67 corrected the six-domain gate; PR #68 corrected the preview row-count assertion. Main run `49751035226` passed: 60/60 oracle agreements, 30 verified licenses, 20 alloy structure records, three source families, 6/45 preview qualification and 282 rows. No live records imported.

### NQ-028 — Complete iOS native qualification
- **Status:** completed — run `49753452854` passed device and Simulator ARM64 builds, simulator boot, XCFramework assembly, Swift API integration and artifact upload.


### NQ-029 — Verify production BTF NUL-termination fix across full CI
- **Status:** implementation merged in PR #74 at `91dd7728938b279acc60ae00d4f7f585683a41cb`. Root cause was literal backslash text in `strings.find()` and `.license` splitting instead of actual NUL-byte delimiters.
- **Regression:** added explicit BTF string offset test; existing BTF type-name and BTF.ext CO-RE assertions cover both failing behaviors.
- **Verification pending:** PR CI run `49755487805` and post-merge main CI run `49755527159` are running. Require all Python 3.10/3.11/3.12 suites, Rust/C, native builds, PE/ELF/Mach-O qualification, Windows containment and Release Evidence & Provenance.

### NQ-030 — Expand BTF type-graph and map semantics
- **Status:** first bounded type-graph slice merged in PR #78 at `4a23fab2022108e3831e273d2fb2213483f26731`; PR #79 corrected the INT fixture and added recursive STRUCT/PTR, ARRAY, bitfield, ENUM64, dangling-reference, full-width kind/vlen and detail-budget tests. Full CI run `49757606878` is pending.
- **Remaining:** canonical typedef/qualifier chain resolution; map definitions and inner-map relationships; differential agreement with `bpftool btf dump`; newer BTF location metadata kinds 20–22. Do not imply kernel-verifier equivalence.

### NQ-031 — Acquire licensed upstream eBPF binaries
- **Status:** blocked on acquisition and sample-level license review. Typed ledger has six candidate records, all unknown-license, from one source family; zero eligible real-world or compiled-upstream samples.
- **Actions:** select explicit MIT/BSD/GPL-eligible source files from cilium/ebpf, libbpf-bootstrap, Linux BPF selftests and aya; pin immutable revisions, per-file SPDX and source hashes; reproducibly compile at least ten distinct EM_BPF objects across three source families; compare Morrow against readelf, llvm-objdump and bpftool BTF dumps. Never load, attach, test-run or execute targets.


### NQ-032 — Support newer BTF location metadata kinds
- **Status:** pending after PR #79 CI completes.
- **Scope:** add BTF_KIND_LOC_PARAM (20), LOC_PROTO (21) and LOCSEC (22) according to current Linux UAPI; decode bounded value arrays, location-parameter type references and function/LOC_PROTO/offset records.
- **Acceptance:** fixtures cover all three kinds, valid references, dangling IDs, oversized vlen truncation and endian-aware decoding. Differential structure check against Linux UAPI definitions. No target execution.

## Session completion checklist
- [x] Refresh main SHA and merge state for PRs #63/#64/#65.
- [x] Complete live preview acceptance: 60/60 oracles, 3 alloy source families, explicit coordinate conventions; keep preview-only.
- [x] Pass Windows PE, Linux ELF and macOS Mach-O compiled corpus qualification.
- [x] Confirm main CI run `49741179530` fully passed, including Release Evidence & Provenance.
- [x] Complete iOS device and Simulator ARM64 qualification; run `49753452854` passed.
- [ ] Resolve HF_TOKEN access for Assemblage ELF; keep pinned revision/hash.
- [ ] Deduplicate alloy structures beyond disjoint element-pair selection; retain source and license provenance.
- [x] Rerun live refresh after PR #68; run `49751035226` passed at 6/45 and remains preview-only.
- [ ] Resolve HF_TOKEN and rerun Assemblage ELF acquisition; verify immutable source hash before analysis.
- [x] Ground-truth PE/ELF/Mach-O corpus passed on run `49753452836`.
- [ ] Add symmetry-normalized alloy structure matching; keep current exact hashes as source-representation fingerprints only.
- [ ] Verify PR #74 full CI and refresh the continuity state after all post-merge workflows complete.

### NQ-024 — Validate three-family alloy acquisition
- **Status:** completed — PR #61 merged at `458b93ce64f6d056f309fed4265d080bb7d8f458`; live run `49741069650` passed.
- **Evidence:** 60/60 oracle agreements; 30 eligible alloy records across three source families; 30 verified CC-BY-4.0 licenses; preview audit 4/45; 262 preview rows; no automatic import.
- **Artifact:** `16973300131` (SHA-256 `030af595372752293f97d73e7a1bd3c5a278b3d939090c5ec617b81a45098826`).
