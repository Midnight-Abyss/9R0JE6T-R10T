# Morrow 45-capability / 10-evidence-unit coverage

Snapshot: 2026-12-16 (post-JVM upstream corpus import). Target: 45 capabilities × 10 domain-appropriate evidence units = 450. Ledger total: 533 evidence units; all 45 capabilities meet the ten-evidence-unit target.

Evidence units are intentionally separated: downloaded upstream binaries, locally compiled binaries from pinned upstream source, generated binary fixtures, live observational/materials records, and synthetic formal vectors. Compiled-source outputs are not mislabeled as downloaded upstream binaries; a generated fixture is not an upstream binary; a scientific record is not an executable; none is a vulnerability label.

| Capability | Upstream binaries | Compiled binaries | Generated fixtures | Live records | Synthetic records | Current / target | Status |
|---|---:|---:|---:|---:|---:|---:|---|
| pe | 10 | 0 | 0 | 0 | 0 | 10/10 | target_met |
| elf | 12 | 0 | 0 | 0 | 0 | 12/10 | target_met |
| macho | 10 | 0 | 0 | 0 | 0 | 10/10 | target_met |
| macho_fat | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| coff | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| aout | 3 | 0 | 0 | 0 | 0 | 3/10 | shortfall |
| com | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ne | 2 | 0 | 0 | 0 | 0 | 2/10 | shortfall |
| le_lx | 5 | 0 | 0 | 0 | 0 | 5/10 | shortfall |
| xbe | 3 | 10 | 10 | 0 | 0 | 23/10 | target_met |
| xex | 10 | 0 | 0 | 0 | 0 | 10/10 | target_met |
| static_archive | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| shared_library | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| jvm_class | 10 | 0 | 10 | 0 | 0 | 20/10 | target_met |
| jvm_jar | 10 | 0 | 10 | 0 | 0 | 20/10 | target_met |
| dotnet | 10 | 0 | 0 | 0 | 0 | 10/10 | target_met |
| wasm | 10 | 0 | 0 | 0 | 0 | 10/10 | target_met |
| apk_dex | 10 | 0 | 0 | 0 | 0 | 10/10 | target_met |
| raw_firmware | 11 | 0 | 10 | 0 | 0 | 21/10 | target_met |
| uf2 | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| intel_hex | 7 | 0 | 10 | 0 | 0 | 17/10 | target_met |
| srec | 17 | 0 | 10 | 0 | 0 | 27/10 | target_met |
| dtb | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ebpf | 3 | 0 | 10 | 0 | 0 | 13/10 | target_met |
| kernel_modules | 3 | 0 | 0 | 0 | 0 | 3/10 | shortfall |
| core_dump | 7 | 0 | 0 | 0 | 0 | 7/10 | shortfall |
| pic_shellcode | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| bcd | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| weighted_codes | 0 | 0 | 20 | 0 | 0 | 20/10 | target_met |
| gray | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| excess3 | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ascii | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ebcdic | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| unicode | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| parity | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| hamming | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| binary_blob | 0 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| binary_stars | 0 | 0 | 0 | 10 | 0 | 10/10 | target_met |
| binary_pulsars | 0 | 0 | 0 | 10 | 0 | 10/10 | target_met |
| binary_math | 0 | 0 | 0 | 0 | 10 | 10/10 | target_met |
| binary_relations | 0 | 0 | 0 | 0 | 10 | 10/10 | target_met |
| binary_trees | 0 | 0 | 0 | 0 | 10 | 10/10 | target_met |
| binary_compounds | 0 | 0 | 0 | 10 | 0 | 10/10 | target_met |
| binary_alloys | 0 | 0 | 0 | 10 | 0 | 10/10 | target_met |
| binary_options | 0 | 0 | 0 | 0 | 10 | 10/10 | target_met |

## JVM upstream corpus checkpoint (2026-12-16)

The JVM corpus is now imported into the typed evidence ledger. Ten Apache-2.0 licensed Maven Central JARs and ten representative classfiles were acquired from ten canonical upstream source repositories. Morrow's JARAnalyzer and JVMClassAnalyzer completed all 20 static analyses; Python `zipfile` and `javap -verbose` independently agreed for all 20 samples. No class was loaded or executed.

- Corpus manifest: `training_data/manifests/jvm_upstream_corpus.json`.
- Acquisition and preview audit: workflow run `49748400025`; import workflow run `49748843121`.
- Analyzer revision: `e7096601b1c5759854d8e9af75e5b43f608ed65c`.
- Typed ledger: 222 rows; 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR).
- 45×10 aggregate evidence ledger: 533 units. The JVM rows now contain 10 upstream samples plus 10 separately counted generated fixtures each.

This improves upstream corpus breadth; it does not create vulnerability labels, establish fine-tuning readiness, or qualify Morrow for a formal TRL.
Latest live refresh run `49748909763` produced a 282-row preview and passed its internal audit at 6/45 (the five checked-in domains plus preview-qualified `binary_alloys`), with 60/60 parser-oracle agreements, 20 structure-bearing alloy records, three source families, 30 CC-BY-4.0 verified records and 30 unknown-license records. The final workflow assertion failed because it still expected four qualified domains; the gate is corrected to six in the follow-up branch. OQMD used the hash-pinned fallback (`11382409a8ca4073a9f77f6c4af24d060ff8a8b4a2315e03806a1bfb1b6ce1fb`). This remains preview-only; no live rows are imported into the typed ledger.


## Remaining below-target capabilities

None. All 45 capability entries have at least ten domain-appropriate evidence units. This is an evidence-count gate only; it does not establish production qualification, ten independent upstream binaries per format, or vulnerability-label quality.

## Quality gaps despite reaching ten

- XBE has three downloaded upstream candidates (two parsed; one malformed) plus ten locally compiled binaries from pinned NXDK source; all ten compiled outputs parse successfully. Ten generated fixtures remain separate. S-record has 17 pinned upstream candidates across nine repositories; 12 parse successfully and five are retained as negative cases.
- JVM class and JAR now each have ten Apache-2.0 licensed upstream artifacts from ten independent source repositories, with Morrow parser results and independent `javap` / ZIP-oracle agreement. The pinned evidence is in `training_data/manifests/jvm_upstream_corpus.json`; generated fixtures remain separately counted. Advanced JVM variants (signed, modular, multi-release and newer classfile features) remain a follow-up.
- Universal Mach-O, COFF, COM, archives, shared libraries, UF2, Intel HEX, DTB and PIC entries still rely heavily on generated fixtures rather than ten independent upstream samples. Raw firmware has eleven upstream candidates; eBPF has three.
- Live stars, pulsars, alloys and compounds are ten-record source refreshes; earlier snapshots are not added to the count until record-level deduplication is performed.
- Binary options, binary arithmetic, relations and trees are synthetic vectors, not live market or observational feeds.
- Kernel modules now have ten evidence units (3 upstream candidates plus 7 synthetic module-shaped fixtures); the fixtures are not claimed loadable. Core dumps now have ten evidence units: seven upstream dump candidates plus three synthetic ELF ET_CORE fixtures. Windows minidump semantics and register-payload decoding remain incomplete. a.out (3), NE (2) and LE/LX (5) now reach ten evidence units using generated fixtures; their upstream sample counts remain below ten and independent qualification is still required.

## Training gate

No sample in this matrix is a vulnerability-positive or verified-negative label. Fine-tuning remains blocked on source licensing, independent adjudication, source-family split integrity, negative controls and held-out evaluation.

Machine-readable source: training_data/manifests/scope_45x10.json.


## Real legacy corpus implementation evidence

- PDP-11 a.out: three upstream candidates; hello2 parses as OMAGIC (2,320-byte text, 322-byte data); hello and tiny are rejected for inconsistent extents. Two VAX files are ELF relocatables and are counted under ELF.
- NE: two confirmed NE-signature files; anim8.exe parses its segment table; necrash is rejected for invalid alignment metadata. The third file is a Windows icon library and is excluded.
- LE/LX: five confirmed files parse structural headers and object/page-map table bounds.
- XBE: two unique upstream samples now present; triangle.xbe parses, crash.xbe is retained as a malformed negative case (invalid image base/size).
- eBPF: three real EM_BPF ELF files each produce one executable section.
- Kernel modules: three ELF relocatable .ko candidates; no modules are loaded.
- Core dumps: seven confirmed dump candidates; compressed core and dSYM companion excluded from verified count.
- Firmware: eleven raw firmware candidates; family/load-address identification is not yet qualified.
- Intel HEX: seven candidates, two successfully parsed real images (32,768 bytes each); malformed samples retained as negatives.
- S-record: one incomplete candidate rejected for missing termination.


## S-record expanded upstream corpus (2026-12-15)

A diverse batch of 11 unique S-record files was acquired from seven repositories at pinned commits. Morrow accepts 10 and rejects one mixed-address-width stream under the current conservative policy. Combined with the six previously indexed S-record candidates, the ledger now records 17 upstream files: 12 accepted and five negative cases. The accepted set includes 16-, 24- and 32-bit record layouts, sparse segments and varying data sizes. All files were hash-verified against their acquisition manifest and were not executed. See training_data/manifests/srec_diverse_samples.json.


## XBE compiled-source corpus (2026-12-15)

Built ten distinct Xbox XBE samples from XboxDev/nxdk commit 848bc0e9b4cfbc07905b95acd63d7a08f82f89dc: hello, hello++, triangle, led, gamma, gamma-fade, usb, httpd, httpd_bsd and winapi_drivelist. Each output is a unique SHA-256, identified by file(1) as an unsigned Microsoft Xbox executable, and parsed by Morrow as a four-section XBE with no warnings. No binary was executed. These are locally compiled outputs from upstream source, not ten downloaded retail/game binaries. Individual source-file licensing and binary redistribution rights remain under review; binaries are retained in the local research corpus. Rebuild instructions are in scripts/build_nxdk_xbe_samples.sh; hashes and parser results are in training_data/manifests/xbe_build_samples.json.


## Legacy fixture batch (2026-12-15)

Generated and parsed 20 unique binary fixtures: seven PDP-11 a.out, eight NE, and five LE/LX. All twenty are accepted by the corresponding Morrow readers and have distinct SHA-256 hashes. These fixtures bring each of the three capability evidence totals to ten when combined with existing upstream candidates. They are not counted as upstream binaries or vulnerability labels. Generator: scripts/generate_legacy_fixture_corpus.py; manifest: training_data/manifests/legacy_fixture_samples.json.


## Kernel-module parser and fixture checkpoint (2026-12-15)

Added KernelModuleAnalyzer to inspect ELF ET_REL kernel-module candidates without loading them. It extracts bounded .modinfo key/value metadata, inventories relocation and executable sections, detects module-structure, BTF and __versions sections, and reports a signature marker without claiming cryptographic verification. Seven synthetic module-shaped ELF fixtures across x86-64, AArch64, ARM, MIPS, PowerPC64 and RISC-V parse successfully. Three upstream module candidates remain unvalidated by this new engine. No module was loaded or executed. Generator and manifest: scripts/generate_kernel_module_fixtures.py and training_data/manifests/kernel_module_fixture_samples.json.


## Core-dump parser and fixture checkpoint (2026-12-15)

Added CoreDumpAnalyzer for bounded ELF ET_CORE analysis: validates PT_NOTE and PT_LOAD extents, parses aligned ELF note records, inventories CORE/GNU note types and hashes descriptor payloads without decoding process register state. Three synthetic fixtures across x86-64, AArch64 and RISC-V parse successfully. Seven upstream dump candidates remain separately classified. No process was executed to create these fixtures; no dump was loaded. Windows minidump semantics remain incomplete. Generator and manifest: scripts/generate_core_dump_fixtures.py and training_data/manifests/core_dump_fixture_samples.json.
