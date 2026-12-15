# Morrow 45-capability / 10-evidence-unit coverage

Snapshot: 2026-12-15. Target: 45 capabilities × 10 domain-appropriate evidence units = 450. Ledger total: 456 evidence units; five capabilities remain below ten.

Evidence units are intentionally separated: upstream binaries, generated binary fixtures, live observational/materials records, and synthetic formal vectors. A generated fixture is not an upstream binary; a scientific record is not an executable; none is a vulnerability label.

| Capability | Upstream binaries | Generated fixtures | Live records | Synthetic records | Current / target | Status |
|---|---:|---:|---:|---:|---:|---|
| pe | 10 | 0 | 0 | 0 | 10/10 | target_met |
| elf | 12 | 0 | 0 | 0 | 12/10 | target_met |
| macho | 10 | 0 | 0 | 0 | 10/10 | target_met |
| macho_fat | 0 | 10 | 0 | 0 | 10/10 | target_met |
| coff | 0 | 10 | 0 | 0 | 10/10 | target_met |
| aout | 3 | 0 | 0 | 0 | 3/10 | shortfall |
| com | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ne | 2 | 0 | 0 | 0 | 2/10 | shortfall |
| le_lx | 5 | 0 | 0 | 0 | 5/10 | shortfall |
| xbe | 2 | 10 | 0 | 0 | 12/10 | target_met |
| xex | 10 | 0 | 0 | 0 | 10/10 | target_met |
| static_archive | 0 | 10 | 0 | 0 | 10/10 | target_met |
| shared_library | 0 | 10 | 0 | 0 | 10/10 | target_met |
| jvm_class | 0 | 10 | 0 | 0 | 10/10 | target_met |
| jvm_jar | 0 | 10 | 0 | 0 | 10/10 | target_met |
| dotnet | 10 | 0 | 0 | 0 | 10/10 | target_met |
| wasm | 10 | 0 | 0 | 0 | 10/10 | target_met |
| apk_dex | 10 | 0 | 0 | 0 | 10/10 | target_met |
| raw_firmware | 11 | 10 | 0 | 0 | 21/10 | target_met |
| uf2 | 0 | 10 | 0 | 0 | 10/10 | target_met |
| intel_hex | 7 | 10 | 0 | 0 | 17/10 | target_met |
| srec | 1 | 10 | 0 | 0 | 11/10 | target_met |
| dtb | 0 | 10 | 0 | 0 | 10/10 | target_met |
| ebpf | 3 | 10 | 0 | 0 | 13/10 | target_met |
| kernel_modules | 3 | 0 | 0 | 0 | 3/10 | shortfall |
| core_dump | 7 | 0 | 0 | 0 | 7/10 | shortfall |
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

## Remaining below-target capabilities

| Capability | Verified upstream units | Next action |
|---|---:|---|
| aout | 3 | Acquire seven more; extend beyond the PDP-11 16-bit variant. |
| ne | 2 | Acquire eight more; extend entry bundles, resources and relocation parsing. |
| le_lx | 5 | Acquire five more; extend page payloads, imports and fixups. |
| kernel_modules | 3 | Acquire seven more across kernel versions and architectures. |
| core_dump | 7 | Acquire or build three more controlled dumps with debug metadata and privacy-safe payloads. |

## Quality gaps despite reaching ten

- XBE has two real upstream samples (one structurally parsed; one malformed/negative); ten generated fixtures do not satisfy the ten-real-sample target.
- Universal Mach-O, COFF, COM, archives, shared libraries, JVM class/JAR, firmware, UF2, Intel HEX, S-record, DTB, eBPF and PIC entries currently rely on generated fixtures rather than ten independent upstream samples.
- Live stars, pulsars, alloys and compounds are ten-record source refreshes; earlier snapshots are not added to the count until record-level deduplication is performed.
- Binary options, binary arithmetic, relations and trees are synthetic vectors, not live market or observational feeds.
- Kernel modules and core dumps have no verified samples. a.out, NE and LE/LX have no verified samples.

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
