# Preliminary Technology Readiness Baseline — 2026-12-16

## Executive determination

This is a repository-manifest audit, not a completed cloud-side artifact rehash or an independently witnessed operational demonstration. It deliberately does **not** assign Morrow a formal TRL number. A defensible TRL requires evidence against the applicable system-level criteria, relevant operating environment, verification plan, and acceptance requirements.

The current evidence supports a conclusion that Morrow is still in an early integrated-development stage. The 45-domain catalog is a taxonomy and partial implementation inventory; it is not evidence that 45 production-qualified capabilities exist.

## Evidence inspected

- `capabilities/catalog.json` — 45 capability entries; blob SHA: `9ddde8761ad8c0ac5622315ef412b3fb46a007d4`.
- `training_data/manifests/scope_45x10.json` — 45 evidence entries; blob SHA: `ba02d7819a118d55c127201f3df2270d2c88d42e`.
- `training_data/manifest.json` — dataset inventory, versions, split metadata and fine-tuning gate.
- `training_data/quality_report.md` — per-version corpus history and recorded regression/oracle results.
- `scripts/audit_training_corpus.py` — structural manifest, provenance-field, label-status and split-group integrity audit implementation.

The current branch at audit time was `main`. This report is committed separately on `research/trl-baseline-20261216` so the baseline does not silently alter main.

## Scope and evidence findings

| Measure | Manifest value | Interpretation |
|---|---:|---|
| Catalog domains | 45 | Scope taxonomy only |
| Scope manifest entries | 45 | One record per catalog domain |
| Entries marked target_met | 40 | Existing status semantics are too permissive |
| Entries marked shortfall | 5 | Does not capture all real-world evidence gaps |
| Binary-format / code-artifact domains | 27 | Executable, object, library, runtime, firmware, kernel, memory and raw-code domains |
| Binary domains with >=10 upstream or upstream-source compiled artifacts recorded | 10 | Manifest counts only; not rehashed in this audit |
| Binary domains with 1–9 such artifacts recorded | 7 | Below the initial ten-real-artifact floor |
| Binary domains with no upstream or upstream-source compiled artifacts recorded | 10 | Generated fixtures cannot substitute for real-world diversity |
| Non-binary domains with >=10 live domain records | 4 | Scientific/material datasets; require dataset-specific validation |
| Non-binary domains with >=10 synthetic formal-domain records | 4 | Require independent properties/oracles; not binary artifacts |
| Fine-tuning ready | No | Correctly blocked in the manifest |

The 10 binary domains meeting the *recorded count* are PE, ELF, Mach-O, XBE, XEX, .NET CLR, WebAssembly, APK/DEX, raw firmware, and Motorola S-record. XBE's count includes ten locally compiled outputs from upstream sample source; this is a different evidence class from ten independently acquired upstream binaries.

The seven binary domains below ten recorded upstream/compiled samples are a.out (3), NE (2), LE/LX (5), Intel HEX (7), eBPF (3), kernel modules (3), and core dumps (7). Ten additional binary domains have only generated fixtures recorded: universal Mach-O, COFF, COM, static archives, shared libraries, JVM class, JAR, UF2, DTB, and PIC/shellcode.

## Critical measurement defect

The current `scope_45x10.json` has 40 `target_met` entries, but the same manifest records 20 domains whose ten-unit evidence target is met only by generated binary fixtures. A further set of mixed-source records can combine upstream candidates and generated fixtures to reach ten aggregate units. This is acceptable for parser regression coverage, but not for claiming ten real-world artifacts.

The current field `current_evidence_units` conflates evidence classes. The next schema should report independent counters and gates rather than a single total:
- upstream binary artifacts;
- independently compiled artifacts from pinned source;
- first-party generated fixtures;
- malformed/adversarial fixtures;
- live scientific or financial records;
- synthetic/formal reference vectors;
- independently validated artifacts;
- artifacts actually analyzed by the current Morrow revision.

A domain's status must be computed from its domain-specific evidence policy. Generated fixtures remain valuable, but must never satisfy an upstream-real-world acquisition gate.

## Training-data readiness

The manifest reports 415 records, 243 unique artifact hashes, 46 connected split groups, and 0.8 dataset version. It explicitly marks the corpus as not ML-split-ready and not fine-tuning-ready. The quality report states that all records remain unreviewed and that no adjudicated vulnerability-positive or verified-negative labels exist.

The report records strong *limited structural checks* for some real-world batches: ten ELF, PE, Mach-O, WASM, APK/DEX and .NET artifacts each. Those are not equivalent to vulnerability ground truth or comprehensive semantic correctness. For example, the WASM batch has two unresolved Wasmtime validation disagreements; the .NET batch records a dnfile warning; APK DEX analysis has configured method/instruction budgets. These cases must remain visible as unresolved or bounded observations.

The 46 split groups are a material improvement over the earlier four-group state, but group count alone is not a proof of split quality. The group graph must be rebuilt from source project, binary family, build lineage, exact hash, package/release lineage and derived-artifact relationships before any ML split is trusted.

## Preliminary TRL judgement

No formal TRL number is assigned by this report. In particular, passing a large unit/regression suite, parsing a selection of binaries, or possessing an inventory does not demonstrate integrated validation in a relevant environment or operational qualification.

The evidence currently supports:
- an established technical concept and broad capability taxonomy;
- multiple experimental analyzers and integration components;
- selected real-world artifact batches with limited independent structural checks;
- incomplete coverage across the catalog;
- incomplete system-level scenario validation;
- no adjudicated security-label benchmark;
- no demonstrated operational acceptance or sustained field operation.

Therefore, Morrow must be treated as an early-stage integrated prototype until system-level evidence demonstrates otherwise. The TRL gate must be revisited only after the following are evidenced.

## Gates to progress

1. **Architecture gate:** documented component contracts, dependency graph, capability registry, dataflow, trust boundaries, resource budgets, failure semantics and reproducible build.
2. **Coverage gate:** domain-specific real-world acquisition policy, provenance verification, independent hash inventory, analyzer execution and oracle coverage.
3. **Quality gate:** malformed/boundary corpus, differential results, unresolved disagreements, accuracy and completeness measurements, regression protections.
4. **Learning gate:** adequate independent source families, adjudicated labels where labels are claimed, leakage-resistant split audit, frozen evaluation set and non-fine-tuned baseline.
5. **Execution gate:** repeatable throughput/latency/resource benchmarks, concurrency safety, crash isolation, bounded resource use and recovery.
6. **Scenario gate:** end-to-end representative workflows with explicit acceptance criteria and independently reviewable evidence.
7. **Operational gate:** deployment, monitoring, reproducibility, security controls, recovery, operator procedures and sustained validation in the intended environment.

## Next actions

- Replace aggregate `target_met` semantics with evidence-class-specific gates.
- Reconcile the manifest against actual files under the cloud corpus using SHA-256 and source provenance.
- Audit all 45 analyzer routes and shared engine contracts.
- Run controlled benchmarks only after identifying the authoritative Morrow checkout and execution entrypoint.
- Expand the real-world binary acquisition batches, prioritizing P0/P1 and the ten fixture-only binary domains.
- Preserve fine-tuning as blocked until the dataset quality gate passes.

## Limitations

This report uses the repository files and their declared evidence. It has not yet independently rehashed all 1.7 GiB of cloud corpus files, rerun all analyzers, measured live performance, or inspected every engine implementation. Those are explicit next-stage tasks, not completed work.

## Post-baseline correction — cross-source evidence drift

The first-pass 45-domain table is a report of the legacy scope manifest, not a fully reconciled inventory. Comparing it with catalog narrative exposed contradictory claims for at least COFF and static archives (legacy manifest: generated fixtures; catalog prose: real artifacts parsed), plus other domains where generated/build provenance is not encoded consistently. Consequently, the binary-domain 10/7/10 split must not be interpreted as a definitive statement about every artifact available in the repository or external corpus.

A typed v2 evidence ledger has now been added:
- `training_data/schemas/scope-evidence-v2.schema.json`
- `training_data/manifests/scope_evidence_v2.json`
- `scripts/audit_scope_evidence.py`
- `tests/test_audit_scope_evidence.py`
- `docs/readiness/TYPED_EVIDENCE_LEDGER_V2.md`

The checked-in typed ledger contains 45 domain policies and 202 evidence rows: 140 upstream binary candidates, 10 compiled-upstream-source artifacts, 49 generated fixtures and 3 environment samples. The latest checked-in-manifest audit (run `49660573784`) passed schema validation and reported **3/45 qualified domains** (PE, Mach-O and .NET CLR); 42 remain pending. Every domain now requires at least three distinct eligible source families. The root analyzer pin is `85e9a48e83dedf60c448eb2cf2f036573060813e`. The 30 PE/Mach-O/.NET artifacts were re-downloaded, hash/size verified and re-analyzed at that pin with 50 independent oracle agreements; ten XEX2 artifacts were statically parsed with upstream SHA-1 agreement but remain license-unknown. Four live-data domains use a separate analyzer pin, `03e1a84fd83b4c5b68ab4e16c464927163f4cb10`, avoiding unnecessary invalidation of the binary-analysis batch.

The corrected live refresh (run `49662433564`, artifact `16937755948`, SHA-256 `a012c25c03465d51a8ca673fbe1c7ad0c555d93eacd252a7cc345dd35a3ff3e6`) acquired 40 records across Gaia DR3 SB1, ATNF PSRCAT, Zenodo alloy and PubChem. All **40/40 independent parser checks agree**. Independent inspection verified all 15 source snapshot hashes and all 40 canonical record payload hashes. The 242-row preview audits to **3/45** under the three-source-family rule. Ten alloy rows have a CC-BY-4.0 basis but share one Zenodo source family (1/3 required); the other 30 records remain license-unknown. This is a preview artifact only; no live rows have been imported into the checked-in manifest. Fine-tuning remains blocked. Assemblage ELF reanalysis remains blocked by the pinned Hugging Face index retrieval issue.
A further 30 synthetic parser fixtures for legacy executables, kernel-module-shaped ELF ET_REL and ELF ET_CORE are recorded with pinned generator provenance; these do not increase real-world eligibility.



## Post-baseline addendum — JVM upstream corpus import (2026-12-16)

The main branch now contains PRs #63, #64 and #65. The checked-in typed evidence ledger has increased from 202 to **222 rows**:

- 160 upstream binary artifacts;
- 10 compiled-upstream-source artifacts;
- 49 generated fixtures;
- 3 environment samples.

The scope audit on main (workflow run `49748909734`) passed schema validation and reports **5/45 qualified domains**: PE, Mach-O, .NET CLR, JVM class and JVM JAR. The JVM domains each have ten Apache-2.0 licensed upstream samples from ten independent source repositories, ten current-revision analyses and ten independent oracle agreements. The corpus and package/license lineage are recorded in `training_data/manifests/jvm_upstream_corpus.json`; the analyzer revision is `e7096601b1c5759854d8e9af75e5b43f608ed65c`.

The 45×10 domain-appropriate evidence ledger now totals **533 units**. This does not mean 533 upstream binaries: generated fixtures, compiled outputs, live scientific records and synthetic vectors remain separate. The JVM addition raises the binary domains with at least ten recorded upstream artifacts from ten to twelve and reduces the fixture-only binary domains from ten to eight. a.out, NE, LE/LX, Intel HEX, eBPF, kernel modules and core dumps remain below ten recorded upstream/upstream-source compiled samples.

PR #63 also added source-coordinate provenance and exact-provider structure fingerprints for JARVIS/OQMD alloy records. Its latest preview run (`49745469606`) passed 60/60 parser-oracle comparisons and retained 20 structure-bearing alloy records, but the live dataset remains preview-only and is not imported into the typed evidence ledger. Exact provider hashes are not symmetry-normalized crystallographic identities; a spglib-backed matching phase remains necessary.

The full CI matrix passed on PR #63's branch (run `49745469582`). On the post-merge main commit `6dae01670192d4a9fb14d86d7b19522ee5963d10`, scope-evidence integrity passed (run `49748909734`). The latest live refresh (run `49748909763`) acquired 60 records, passed all 60 parser-oracle comparisons and produced a 282-row preview whose audit returned 6/45; its final workflow gate failed only because it still expected four domains. The gate is corrected to six in draft PR #67; rerun after merge. The pinned OQMD fallback was used and verified (SHA-256 `11382409a8ca4073a9f77f6c4af24d060ff8a8b4a2315e03806a1bfb1b6ce1fb`). Assemblage ELF reanalysis (run `49748909668`) failed because `HF_TOKEN` remained blank and the pinned index returned HTTP 404; no ELF sample was analyzed. iOS run `49748909764` built device and Simulator static libraries, but simulator boot was cancelled, so XCFramework and Swift API integration were skipped. Ground-truth corpus run `49748909778` passed Windows PE, Linux ELF and macOS Mach-O; real-world corpus reanalysis `49748909768` and XEX2 reanalysis `49748909738` also passed.

**Readiness conclusion unchanged:** no formal TRL number is assigned. The platform remains an early integrated prototype. Five qualified domains, broad regression coverage and an expanded JVM corpus do not demonstrate TRL 8, production readiness, an adjudicated vulnerability benchmark, or sustained operation in a relevant environment. Fine-tuning remains blocked pending adjudicated positive/negative labels and leakage-resistant lineage splits.


## Post-baseline addendum — eBPF static analysis and BTF parser repair (2026-12-16)

The main branch has advanced through PR #75 to `67729cb0ec5153edcf5a0146c6429ae1df86bf5e`. PRs #69–#70 added static eBPF instruction decoding, BTF record boundaries and BTF.ext CO-RE metadata extraction. PRs #71–#73 repaired the synthetic BTF fixture bytes; PR #74 fixed a production bug where BTF string lookup and eBPF `.license` parsing searched for literal backslash text instead of actual NUL-byte delimiters. A focused BTF string-offset regression was added.

The pre-fix main CI run `49753452839` failed two BTF tests on Python 3.10/3.11/3.12 (2,030 passed, 19 skipped, 129 subtests per version). PR CI `49755487805` and post-merge main CI `49755527159` had all non-regression matrix jobs green, while full regression suites were still running at the latest snapshot. No full CI success is claimed until those suites and Release Evidence & Provenance complete.

The eBPF capability remains partial and unqualified: six typed candidate records have unknown licenses and come from one source family; zero eligible real-world samples and zero compiled-upstream samples are present. The 45×10 ledger tracks three raw EM_BPF objects plus ten generated fixtures. BTF graph resolution, map relationships, target-BTF CO-RE evaluation, verifier-relevant dataflow and licensed multi-family upstream acquisition remain open.

The live alloy preview passed on run `49751035226` (6/45 preview domains, 60/60 oracle agreements, 30 license-verified records, 30 unknown-license records, 20 structure-bearing records, three source families), but remains preview-only with no manifest import. Ground-truth run `49755527055` passed Linux ELF, macOS Mach-O and Windows PE. Full iOS device/Simulator ARM64 qualification passed on run `49753452854`; a fresh post-PR74 main rerun was still in progress.

**Readiness conclusion unchanged:** no formal TRL is assigned. The platform is not production-ready, and none of these implementation or CI results establishes vulnerability-discovery accuracy, kernel-verifier equivalence, sustained operation in a relevant environment or TRL 8. Fine-tuning remains blocked pending adjudicated positive/negative labels and leakage-resistant lineage splits.


## BTF location metadata and canonical aliases — PR #83 (2026-12-16)

PR #83 adds BTF_KIND_LOC_PARAM (20), LOC_PROTO (21) and LOCSEC (22), including bounded value-word parsing, known/unknown location flag reporting, location-parameter references, function/LOC_PROTO/offset records and big-endian coverage. It also canonicalizes TYPEDEF/VOLATILE/CONST/RESTRICT/TYPE_TAG chains with explicit cycle, void and target-not-emitted states.

PR #83 CI run `49760430834` and post-merge main CI run `49760594313` were still in progress at the latest checkpoint; all non-regression matrix jobs passed, while Python 3.10/3.11/3.12 full regression suites were pending. Ground-truth run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE. A previous full iOS device/Simulator ARM64 qualification `49753452854` passed; fresh main rerun `49760593542` remained in progress.

The eBPF capability remains partial and unqualified: six typed candidate records have unknown licenses and come from one source family; zero eligible real-world and zero compiled-upstream samples. BTF map/inner-map semantics, CO-RE resolution against target BTF, verifier-relevant dataflow and licensed multi-family corpus acquisition remain open.

**Readiness conclusion unchanged:** no formal TRL is assigned. These parser capabilities and CI results do not establish vulnerability-discovery accuracy, kernel-verifier equivalence, sustained operation in a relevant environment or TRL 8. Fine-tuning remains blocked pending adjudicated positive/negative labels and leakage-resistant lineage splits.


## PR #84 — BTF map definitions (2026-12-16)

PR #84 is open and adds static extraction of modern BTF-described map definitions through DATASEC .maps -> VAR -> STRUCT. It decodes __uint pointer-to-array configuration values, __type key/value types and sizes, __array inner-map candidates, map type names, member offsets and DATASEC/ELF section bounds. Its HASH and ARRAY_OF_MAPS fixtures cover key/value metadata, max_entries, inner-map candidate extraction and section-bound mismatch.

At the latest checkpoint, PR #84 Morrow CI run `49762338690` had all non-regression jobs green while Python 3.10/3.11/3.12 full suites were still running. Ground-truth run `49762338856` passed Linux ELF, macOS Mach-O and Windows PE. iOS run `49762338551` was in progress at Simulator boot.

PR #83 and its post-merge main pipeline are fully verified: Python 3.10/3.11/3.12 each 2,043 passed, 19 skipped, 129 subtests; main also passed Rust/C, native Linux/Windows/macOS builds, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance. iOS main run `49760593542` passed all stages.

**Readiness conclusion unchanged:** no formal TRL is assigned. BTF map parsing and full CI do not establish vulnerability-discovery accuracy, kernel-verifier equivalence, sustained operation in a relevant environment or TRL 8. eBPF real-world evidence remains unqualified; fine-tuning remains blocked pending adjudicated positive/negative labels and leakage-resistant lineage splits.


## PR #84 — BTF map definitions and corrected validation (2026-12-16)

PR #84 merged static BTF map extraction through DATASEC .maps -> VAR -> STRUCT. It decodes __uint pointer-to-array configuration values, __type key/value types and sizes, __array values arrays containing pointers to inner-map structs, map type names, member offsets, variable linkage and DATASEC/ELF section bounds.

The initial PR CI run `49762338690` failed one test because the expected inner-map descriptor omitted the correct BTF-derived STRUCT size of four bytes. The test expectation was corrected in commit `6e6f882190fd349bae2040ae85d7561d067a826b`. Corrected PR CI `49763344599` was in progress: Python suites running, macOS x86_64/Mach-O queued. Post-merge main CI `49763384607` was in progress: Python suites running, macOS ARM64 active and macOS x86_64/Mach-O queued. Corrected ground-truth run `49763344440` passed Linux ELF, macOS Mach-O and Windows PE. Corrected iOS run `49763344722` was in progress at Simulator boot. Do not claim PR #84 full validation until corrected PR and main CI complete.

PR #83 and its post-merge main pipeline are fully verified: Python 3.10/3.11/3.12 each 2,043 passed, 19 skipped, 129 subtests; main also passed Rust/C, native Linux/Windows/macOS builds, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance. Prior iOS main run `49760593542` passed all stages.

**Readiness conclusion unchanged:** no formal TRL is assigned. BTF map parsing and full CI do not establish vulnerability-discovery accuracy, kernel-verifier equivalence, sustained operation in a relevant environment or TRL 8. eBPF real-world evidence remains unqualified; fine-tuning remains blocked pending adjudicated positive/negative labels and leakage-resistant lineage splits.


## CO-RE target-BTF capability addendum — 2026-12-16

PR #91 adds conservative structural-subset CO-RE relocation resolution against a separately parsed target BTF graph; PR #92 adds regression coverage for field offsets/sizes/existence/signedness, bitfield shifts, type existence/size/matches/IDs and enum value/existence. Pointer TYPE_SIZE requires explicit pointer width; bitfield left-shift calculation requires explicit target byte order. Ambiguous, truncated, missing and unsupported states remain explicit. The implementation does not claim full libbpf/kernel matching equivalence or verifier equivalence.

The first main CI run after PR #92, `49765920281`, failed one assertion across Python 3.10/3.11/3.12 because the test expected `target_type_size_unavailable` while the resolver correctly returned `target_pointer_size_required` for pointer TYPE_SIZE without a supplied pointer width. Test-only correction PR #93 changes the expectation; PR CI run `49848966703` passed all required jobs: each Python version reported 2,048 passed, 19 skipped and 129 subtests; native builds, packaging, Rust/C, PE/ELF/Mach-O and Windows containment passed. Ground-truth run `49848966568` passed PE/ELF/Mach-O. iOS run `49848966514` passed device/Simulator ARM64, Swift API integration and artifact upload. PR #93 remains open and no post-merge main validation is claimed.

**Readiness conclusion unchanged:** no formal TRL is assigned. eBPF remains unqualified by real-world evidence: six unknown-license candidates from one source family, zero eligible real-world samples and zero compiled-upstream samples. No vulnerability-positive/verified-negative adjudicated ground truth exists; fine-tuning remains disabled. CI and parser/oracle agreement are software-validation evidence, not proof of vulnerability-discovery accuracy or TRL 8.


## Post-PR #93 validation and PR #95 hardening checkpoint — 2026-12-16

PR #93 is merged as `e4d362b243ce72d2402638c47ec4a0e51d7a58b7`. Post-merge hardened CI run `49856111341` passed: Python 3.10/3.11/3.12 each reported 2,048 passed, 19 skipped and 129 subtests; Rust/C, packaging, Linux/Windows/macOS native builds, PE/ELF/Mach-O qualification, Windows worker containment and Release Evidence & Provenance passed. Ground-truth run `49857324488` passed Linux ELF, macOS Mach-O and Windows PE; iOS run `49857324403` passed device and Simulator ARM64.

PR #95 is open and under validation. It changes CO-RE type existence/matching so ambiguous target names and incomplete target type-node indexes remain unresolved rather than being reported as definitive false results. The tests cover ambiguity, node-index truncation and definitive absence. CI run `49860447364`, ground-truth `49860447187` and iOS `49860447157` were in progress at the latest checkpoint. This is a correctness hardening change, not evidence of vulnerability-discovery accuracy.

**Readiness conclusion unchanged:** no formal TRL is assigned. eBPF remains unqualified by real-world evidence: six unknown-license candidates from one source family, zero eligible real-world samples and zero compiled-upstream samples. Fine-tuning remains disabled. Passing CI, parser agreement and static CO-RE resolution do not establish kernel verifier equivalence or TRL 8.
