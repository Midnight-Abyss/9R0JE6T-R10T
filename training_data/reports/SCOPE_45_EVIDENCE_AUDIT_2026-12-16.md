# 45-Domain Evidence Coverage Audit — 2026-12-16

## Purpose and interpretation

This report audits the declared evidence counters in the catalog and scope manifest. It does not independently rehash the cloud files or rerun analyzers. The ten-sample floor is interpreted by evidence class: binary-format domains require real upstream artifacts or independently compiled outputs from pinned upstream source; generated fixtures are tracked separately. Scientific/data domains require live, licensed datasets and independent domain validation. Formal mathematics and encodings require exhaustive/property-based vectors with independent reference checks, not upstream binaries.

## Per-domain evidence inventory

| ID | Domain | Kind | Priority | Upstream | Compiled | Generated fixtures | Live records | Synthetic vectors | Current status |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| pe | PE / PE32+ | executable | P0 | 10 | 0 | 0 | 0 | 0 | target_met |
| elf | ELF | executable | P0 | 12 | 0 | 0 | 0 | 0 | target_met |
| macho | Mach-O | executable | P0 | 10 | 0 | 0 | 0 | 0 | target_met |
| macho_fat | Fat / Universal Mach-O | executable | P0 | 0 | 0 | 10 | 0 | 0 | target_met |
| coff | COFF | object | P1 | 0 | 0 | 10 | 0 | 0 | target_met |
| aout | a.out | legacy_executable | P2 | 3 | 0 | 7 | 0 | 0 | shortfall |
| com | COM | legacy_executable | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| ne | NE | legacy_executable | P2 | 2 | 0 | 8 | 0 | 0 | shortfall |
| le_lx | LE/LX | legacy_executable | P2 | 5 | 0 | 5 | 0 | 0 | shortfall |
| xbe | XBE | console_executable | P3 | 3 | 10 | 10 | 0 | 0 | target_met |
| xex | XEX | console_executable | P3 | 10 | 0 | 0 | 0 | 0 | target_met |
| static_archive | Static archives .a/.lib | library | P1 | 0 | 0 | 10 | 0 | 0 | target_met |
| shared_library | Shared libraries .so/.dll/.dylib | library | P0 | 0 | 0 | 10 | 0 | 0 | target_met |
| jvm_class | JVM class | runtime | P1 | 0 | 0 | 10 | 0 | 0 | target_met |
| jvm_jar | JAR | runtime | P1 | 0 | 0 | 10 | 0 | 0 | target_met |
| dotnet | .NET CIL / PE CLI | runtime | P0 | 10 | 0 | 0 | 0 | 0 | target_met |
| wasm | WebAssembly | runtime | P0 | 10 | 0 | 0 | 0 | 0 | target_met |
| apk_dex | Android APK / DEX / ART | runtime | P0 | 10 | 0 | 0 | 0 | 0 | target_met |
| raw_firmware | Raw firmware / flash / ROM / IMG | firmware | P0 | 11 | 0 | 10 | 0 | 0 | target_met |
| uf2 | UF2 | firmware | P1 | 0 | 0 | 10 | 0 | 0 | target_met |
| intel_hex | Intel HEX | firmware | P1 | 7 | 0 | 10 | 0 | 0 | target_met |
| srec | Motorola S-record | firmware | P1 | 17 | 0 | 10 | 0 | 0 | target_met |
| dtb | Device Tree Blob | firmware | P1 | 0 | 0 | 10 | 0 | 0 | target_met |
| ebpf | eBPF bytecode | kernel | P0 | 3 | 0 | 10 | 0 | 0 | target_met |
| kernel_modules | Kernel modules .ko/.kext | kernel | P1 | 3 | 0 | 7 | 0 | 0 | shortfall |
| core_dump | Core dumps .core/.dmp | memory | P1 | 7 | 0 | 3 | 0 | 0 | shortfall |
| pic_shellcode | PIC / shellcode | code_fragment | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| bcd | Weighted BCD 8421 | encoding | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| weighted_codes | 2421 / 5421 and weighted codes | encoding | P2 | 0 | 0 | 20 | 0 | 0 | target_met |
| gray | Gray code | encoding | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| excess3 | Excess-3 | encoding | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| ascii | ASCII | encoding | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| ebcdic | EBCDIC | encoding | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| unicode | UTF-8 / UTF-16 | encoding | P1 | 0 | 0 | 10 | 0 | 0 | target_met |
| parity | Parity codes | encoding | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| hamming | Hamming codes | encoding | P2 | 0 | 0 | 10 | 0 | 0 | target_met |
| binary_blob | BINARY / VARBINARY / BLOB | data | P1 | 0 | 0 | 10 | 0 | 0 | target_met |
| binary_stars | Binary star systems | scientific | P3 | 0 | 0 | 0 | 10 | 0 | target_met |
| binary_pulsars | Binary pulsars / compact binaries | scientific | P3 | 0 | 0 | 0 | 10 | 0 | target_met |
| binary_math | Base-2 numbers and binary operations | mathematics | P2 | 0 | 0 | 0 | 0 | 10 | target_met |
| binary_relations | Binary relations | mathematics | P3 | 0 | 0 | 0 | 0 | 10 | target_met |
| binary_trees | Binary trees / heaps | mathematics | P2 | 0 | 0 | 0 | 0 | 10 | target_met |
| binary_compounds | Binary compounds | materials | P3 | 0 | 0 | 0 | 10 | 0 | target_met |
| binary_alloys | Binary alloys | materials | P3 | 0 | 0 | 0 | 10 | 0 | target_met |
| binary_options | Binary options | finance | P3 | 0 | 0 | 0 | 0 | 10 | target_met |

## Evidence policy correction

- Never add upstream, compiled, generated, malformed, live-domain and synthetic counts into one readiness number.
- For executable/object/library/runtime/firmware/kernel/memory/raw-code domains, count upstream artifacts separately from independently compiled artifacts and generated fixtures.
- A compiled sample counts as an upstream-source artifact only when the source repository, immutable revision, build recipe, toolchain, build result and output hash are retained.
- For headerless formats such as DOS COM, use source provenance and trusted metadata; filename extension alone is not a reliable format oracle.
- For scientific/material/financial domains, use licensed source datasets, dataset version, schema, units, uncertainty, source record identifiers and independent domain checks.
- For encodings and mathematical domains, prefer exhaustive finite-state coverage where feasible, property-based tests, formal invariants and independent reference implementations.
- A sample only counts as analyzed when its hash, Morrow revision, engine version, configuration, result status and resource-limit outcome are recorded.
- Malformed and adversarial inputs are essential regression evidence but do not count toward valid real-world sample floors.

## Initial acquisition priorities

### Priority A — real-world coverage absent

Universal Mach-O, COFF, COM, static archives, shared libraries, JVM class, JAR, UF2, DTB and PIC/code-fragment corpora have no upstream or upstream-source compiled artifacts recorded in the current scope manifest. Their ten-unit totals are generated-fixture coverage, not upstream acquisition coverage.

### Priority B — expand incomplete real-world sets

a.out (3), NE (2), LE/LX (5), Intel HEX (7), eBPF (3), kernel modules (3), and core dumps (7) are below ten recorded upstream/compiled artifacts. Preserve existing generated fixtures separately.

### Priority C — diversify and requalify existing batches

The legacy manifest records ten or more upstream/compiled candidates for PE, ELF, Mach-O, XBE, XEX, .NET, WASM, APK/DEX, raw firmware and S-record. The typed v2 ledger has now qualified 40 permissively licensed, immutable upstream artifacts across PE, ELF, Mach-O and .NET (ten each). WASM remains blocked by mutable `main` source refs; APK/DEX is retained but blocked by copyleft/restricted license status; XBE compiled outputs lack per-sample license confirmation and exact toolchain pins; S-record candidates have unknown or copyleft/restricted license status. XEX has ten upstream candidate rows in v2 and ten static analyses at the root analyzer pin, but remains excluded because sample-level licensing is unknown; raw firmware still needs artifact-level migration into v2.

## Latest live-data qualification checkpoint

The live refresh run `49657601973` produced 40 records across four domains and 40 independent oracle agreements. It used the per-domain analyzer revision `03e1a84fd83b4c5b68ab4e16c464927163f4cb10`; snapshot hashes/byte sizes and all 40 canonical record hashes were independently rechecked from artifact `16933709590`. The merge preview contains 242 evidence rows. Its earlier 4/45 result is superseded by PR #53, which requires at least three independent source families per domain. The ten Zenodo alloy rows share one source family and cannot qualify; the corrected preview should remain 3/45 until two additional independent alloy source families are acquired. Only those ten alloy rows have a verified CC-BY-4.0 basis; the other 30 records remain license-unknown. The preview remains an Actions artifact and has not been imported into the checked-in 202-row manifest.

## Manifest defects and corrective work

1. **Implemented in v2:** replace aggregate `current_evidence_units` with typed evidence classes and per-domain policies.
2. Recompute status from the policy; do not trust manually assigned `target_met`.
3. Add `verified_sha256_count`, `provenance_complete_count`, `analyzed_by_current_revision_count`, `oracle_checked_count`, `oracle_agreement_count`, `unresolved_disagreement_count`, and `valid_sample_count`.
4. Record per-artifact immutable source URL, repository, commit/release, license evidence, acquisition timestamp, SHA-256, size, architecture/variant, analyzer revision and oracle results.
5. Require a family/split-group identity derived from source and build lineage, not just file hash.
6. Keep all training labels unreviewed until a named adjudication process records evidence, reviewer, criteria and confidence.

## Exit criteria

A domain reaches its initial evidence floor only when ten distinct, provenance-complete, hash-verified real-world artifacts have been analyzed by the current Morrow revision. For compiled samples, require independently reproducible builds from pinned source. This floor is a starting point, not proof of broad domain coverage or TRL qualification.

## Source manifests

- `capabilities/catalog.json`
- `training_data/manifests/scope_45x10.json`
- `training_data/manifest.json`
- `training_data/quality_report.md`

## Cross-source reconciliation and typed migration

The legacy scope manifest and capability catalog use different levels of evidence detail. The scope manifest classifies COFF and static archives as generated fixtures; acquisition documentation likewise describes locally compiled COFF objects and generated archives. Catalog prose that says these domains were parsed does not establish upstream provenance. JDK-generated JVM classes and independently decompiled DTB fixtures are also generated/build-derived evidence, not upstream binaries.

The typed v2 ledger contains 202 distinct evidence rows: 140 upstream binary candidates, 10 compiled-upstream-source artifacts, 49 generated fixtures and 3 environment samples. The fresh audit (`49652594204`) passed at 202 rows and qualified 3/45 domains (PE, Mach-O and .NET CLR). The manifest pins analyzer revision `85e9a48e83dedf60c448eb2cf2f036573060813e`. Thirty PE/Mach-O/.NET artifacts were re-downloaded, hash/size verified and re-analyzed with 50 independent oracle agreements. Ten XEX2 artifacts were statically parsed with upstream SHA-1 agreement, but remain license-unknown and excluded from qualification. The 70 additional upstream candidates remain license-unknown; 30 additional generated fixtures are synthetic regression inputs only. The live refresh run `49652593768` acquired 40 records (10 each from Gaia DR3 SB1, ATNF PSRCAT, Zenodo alloy and PubChem). Its initial independent comparisons returned 20 agreements and 10 disagreements, all ten from Zenodo CSV rows because pandas labeled the blank first column `Unnamed: 0` while stdlib csv retained an empty header. The fix normalizes this parser-specific header and is under regression testing in the follow-up branch. The ten ATNF records currently have no independent parser oracle. Ten Zenodo alloy records have a recorded CC-BY-4.0 basis; the other 30 live records remain license-unknown. No live records have been imported into the v2 ledger yet. ELF reanalysis remains blocked by an HTTP 404 for the pinned Assemblage dataset index.
An additional 30 synthetic parser fixtures (a.out, NE, LE/LX, kernel-module-shaped ELF ET_REL and ELF ET_CORE) are now recorded with deterministic generator provenance and exact SHA-256/size; they do not count as real-world coverage.

The 10 / 7 / 10 split remains a statement about the legacy scope manifest's upstream/compiled, incomplete and fixture-only categories; it is not the v2 readiness result. Do not promote catalog prose or aggregate counts into artifact-level proof.

See `docs/readiness/TYPED_EVIDENCE_LEDGER_V2.md` for the implementation contract and migration procedure.

## CI fixture evidence imported after the first pass

The v2 ledger now contains 19 distinct CI-generated fixture hashes across PE (six outputs), ELF (three variants) and Mach-O (ten unique outputs across two CI build passes). These are first-party builds from `tests/fixtures/ground_truth/ground_truth_fixture.c`, compiled with recorded Clang toolchains and accompanied by oracle metadata. They are tracked as `generated_fixture`, not upstream or real-world artifacts, and therefore contribute **zero** toward the ten-real-artifact domain floors.

The Windows PE, Linux ELF and macOS ARM64 workflow artifacts reported export precision/recall of 1.0 for the five expected exported symbols. The ELF debug fixture additionally reported call-edge and function-start precision/recall of 1.0. Phase S Mach-O call-graph and function-boundary metrics were explicitly `not_measured`; export concordance must not be presented as semantic or call-graph validation. The current PE/ELF/Mach-O fixture analysis is pinned to commit `e6a7ed187b13ec8b007bf713b6db50d06f40cd48`. An earlier ELF/Mach-O build pass from `c8bf019bf519ce4e7708cc47c8537a4edf99492d` is retained as historical reproducibility evidence.

The v2 auditor reports fixture counts, fixture analysis and fixture oracle coverage separately from eligible real-world evidence. Oracle disagreements now block readiness by default.

## Phase Q host-sample observations

Phase Q now emits and retains three environment-provided interpreter observations:
- Linux host Python executable: ELF, x86-64, 17,856 bytes.
- macOS host Python executable: universal Mach-O (ARM64 + x86-64), 152,096 bytes.
- Windows host Python executable: PE x64, 104,952 bytes.

All three were analyzed as inert file bytes; the target was not launched or loaded by Morrow. Their SHA-256 values, architecture, section counts, entropy and string-bucket observations are retained in the v2 ledger. The source is currently identified only as runner-installed via `actions/setup-python`, and the license/provenance status is explicitly `unknown`. They are classified as `environment_sample`, not upstream binaries, and count as zero toward real-world acquisition floors until the upstream package identity and license are independently verified.

