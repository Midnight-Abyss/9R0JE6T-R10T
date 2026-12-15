# Morrow 45-capability / 10-evidence-unit coverage

Snapshot: 2026-12-15. Target: 45 capabilities × 10 domain-appropriate evidence units = 450.

Evidence units are intentionally separated: upstream binaries, generated binary fixtures, live observational/materials records, and synthetic formal vectors. A generated fixture is not an upstream binary; a scientific record is not an executable; none is a vulnerability label.

| Capability | Upstream binaries | Generated fixtures | Live records | Synthetic records | Current / target | Status |
|---|---:|---:|---:|---:|---:|---|
| pe | 10 | 0 | 0 | 0 | 10/10 | target_met |
| elf | 10 | 0 | 0 | 0 | 10/10 | target_met |
| macho | 10 | 0 | 0 | 0 | 10/10 | target_met |
| macho_fat | 0 | 10 | 0 | 0 | 10/10 | target_met |
| coff | 0 | 10 | 0 | 0 | 10/10 | target_met |
| aout | 0 | 0 | 0 | 0 | 0/10 | shortfall |
| com | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ne | 0 | 0 | 0 | 0 | 0/10 | shortfall |
| le_lx | 0 | 0 | 0 | 0 | 0/10 | shortfall |
| xbe | 1 | 10 | 0 | 0 | 11/10 | target_met |
| xex | 10 | 0 | 0 | 0 | 10/10 | target_met |
| static_archive | 0 | 10 | 0 | 0 | 10/10 | target_met |
| shared_library | 0 | 10 | 0 | 0 | 10/10 | target_met |
| jvm_class | 0 | 10 | 0 | 0 | 10/10 | target_met |
| jvm_jar | 0 | 10 | 0 | 0 | 10/10 | target_met |
| dotnet | 10 | 0 | 0 | 0 | 10/10 | target_met |
| wasm | 10 | 0 | 0 | 0 | 10/10 | target_met |
| apk_dex | 10 | 0 | 0 | 0 | 10/10 | target_met |
| raw_firmware | 0 | 10 | 0 | 0 | 10/10 | target_met |
| uf2 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| intel_hex | 0 | 10 | 0 | 0 | 10/10 | target_met |
| srec | 0 | 10 | 0 | 0 | 10/10 | target_met |
| dtb | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ebpf | 0 | 10 | 0 | 0 | 10/10 | target_met |
| kernel_modules | 0 | 0 | 0 | 0 | 0/10 | shortfall |
| core_dump | 0 | 0 | 0 | 0 | 0/10 | shortfall |
| pic_shellcode | 0 | 10 | 0 | 0 | 10/10 | target_met |
| bcd | 0 | 10 | 0 | 0 | 10/10 | target_met |
| weighted_codes | 0 | 20 | 0 | 0 | 20/10 | target_met |
| gray | 0 | 10 | 0 | 0 | 10/10 | target_met |
| excess3 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ascii | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ebcdic | 0 | 10 | 0 | 0 | 10/10 | target_met |
| unicode | 0 | 10 | 0 | 0 | 10/10 | target_met |
| parity | 0 | 10 | 0 | 0 | 10/10 | target_met |
| hamming | 0 | 10 | 0 | 0 | 10/10 | target_met |
| binary_blob | 0 | 10 | 0 | 0 | 10/10 | target_met |
| binary_stars | 0 | 0 | 10 | 0 | 10/10 | target_met |
| binary_pulsars | 0 | 0 | 10 | 0 | 10/10 | target_met |
| binary_math | 0 | 0 | 0 | 10 | 10/10 | target_met |
| binary_relations | 0 | 0 | 0 | 10 | 10/10 | target_met |
| binary_trees | 0 | 0 | 0 | 10 | 10/10 | target_met |
| binary_compounds | 0 | 0 | 10 | 0 | 10/10 | target_met |
| binary_alloys | 0 | 0 | 10 | 0 | 10/10 | target_met |
| binary_options | 0 | 0 | 0 | 10 | 10/10 | target_met |

## Remaining zero-sample capabilities

| Capability | Next action |
|---|---|
| aout | Acquire a.out binaries and implement header/relocation parsing. |
| ne | Acquire NE executables and implement segmented header/resource parsing. |
| le_lx | Acquire LE/LX executables and implement object/page/fixup parsing. |
| kernel_modules | Acquire signed/unsigned modules across kernel versions; static-only analysis. |
| core_dump | Build controlled crash dumps with source/debug metadata and privacy-safe payloads. |

## Quality gaps despite reaching ten

- XBE has only one real upstream sample; ten generated fixtures do not satisfy the ten-real-sample target.
- Universal Mach-O, COFF, COM, archives, shared libraries, JVM class/JAR, firmware, UF2, Intel HEX, S-record, DTB, eBPF and PIC entries currently rely on generated fixtures rather than ten independent upstream samples.
- Live stars, pulsars, alloys and compounds are ten-record source refreshes; earlier snapshots are not added to the count until record-level deduplication is performed.
- Binary options, binary arithmetic, relations and trees are synthetic vectors, not live market or observational feeds.
- Kernel modules and core dumps have no verified samples. a.out, NE and LE/LX have no verified samples.

## Training gate

No sample in this matrix is a vulnerability-positive or verified-negative label. Fine-tuning remains blocked on source licensing, independent adjudication, source-family split integrity, negative controls and held-out evaluation.

Machine-readable source: training_data/manifests/scope_45x10.json.
