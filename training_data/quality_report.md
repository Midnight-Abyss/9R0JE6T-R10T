# Corpus quality checkpoint — 2026-12-15

## Inventory

| Metric | Current value |
|---|---:|
| JSONL records | 16 |
| Artifact references across dataset versions | 6 |
| Unique artifact SHA-256 values | 5 |
| Source/binary families | 3 |
| Formats represented | APK/ZIP and ELF |
| ELF fixture variants | 3 (no-frame-pointer, stripped, unstripped) |
| Records labelled unreviewed | 16 |
| Adjudicated vulnerability positives | 0 |
| Verified-negative labels | 0 |
| Fine-tuning readiness | No |

The v0.1 and v0.2-full APK records refer to the same APK artifact. Therefore, artifact references across versions are not the same as unique artifact count.

## Provenance and rights

- Three ELF files are first-party Morrow test fixtures already tracked in the repository.
- The F-Droid APK's exact artifact license was not independently verified during collection. Only derived metadata and hashes are stored; the APK is not committed.
- The synthetic ELF pipeline trace is generated from a Morrow-owned source fixture.
- No new third-party raw binary was added.

## Label quality

All 16 records are unreviewed observations. No record is a confirmed vulnerability, and no record is a verified-negative security result. Structural indicators such as archive path collisions, security API references, magic bytes, or successful parsing are not vulnerability labels.

## Split and leakage controls

The three related ELF build variants share one split group. The APK records share artifact-family identity across v0.1 and v0.2-full. The synthetic ELF has its own family. This yields three source/binary families, which is far too few for a meaningful train/validation/test split or a credible generalization claim.

## Coverage limitations

- Only APK/ZIP and x86_64 ELF are represented in this seed.
- The fixture builder records identity and magic-byte observations; it does not execute targets or independently validate parser semantics.
- The APK's archive inventory is complete under the configured 1,024-member budget, but semantic analysis is not exhaustive.
- No vulnerability-positive benchmark or adjudicated negative control exists yet.

## Next quality gates

1. Add multi-architecture and multi-format synthetic fixtures with explicit source-level or independent-tool oracles.
2. Add parser outcome records for malformed, truncated, boundary, and mutation cases.
3. Verify provenance and license status before ingesting third-party samples.
4. Adjudicate positive and bounded negative controls independently.
5. Build family-aware split manifests only after enough independent projects and artifact families exist.
6. Benchmark deterministic analyzers before considering retrieval or fine-tuning.

**Decision:** retain the seed for pipeline regression and evidence-format development. Do not fine-tune on it.

## v0.4 parser-regression expansion

The corpus indexes 179 tracked parser-fuzz regression inputs (176 unique SHA-256 values within this source family). Signature-level observations cover ELF, MZ-signature candidates not validated as PE, Mach-O, ZIP, OLE2, PDF, ambiguous Mach-O-fat/JVM-class signatures, and unclassified data. Bounded replay reached supported parser targets for 161 inputs without an uncaught exception; 18 inputs had no supported dispatch. This does not establish successful semantic parsing, vulnerability status, or a verified-negative result. All 179 records remain unreviewed and share one source-family split group.

The schema contract for artifact.raw_artifact_committed was corrected from a contradictory constant-false constraint to a boolean, matching both metadata-only third-party records and tracked first-party fixture records.

## v0.5 ELF header differential oracle

The 106 ELF fuzz-corpus artifacts were compared against GNU readelf -h without executing the binaries. Five header fields were compared: class, endianness, type, machine, and entry point. Results: 102 full five-field matches, one partially comparable malformed identification header, and three readelf rejections. No comparable header-field mismatches remained after normalizing unknown numeric e_type values and excluding invalid EI_CLASS/EI_DATA identifiers from comparisons. These results validate only the compared ELF header fields; they do not establish semantic parser correctness or absence of vulnerabilities.

The initial comparison surfaced a false mismatch caused by an invalid ELF identification header that both tools represented as unknown. The comparator was corrected to treat invalid identification bytes as non-comparable rather than as a parser defect. This is retained as a methodological correction, not a target vulnerability.


## MZ/PE classification correction and controlled cross-format fixtures

The v0.4 fuzz-corpus classifier was tightened: an MZ prefix alone is no longer labelled PE. All 20 MZ-prefixed fuzz inputs lack a validated PE signature at the DOS header's e_lfanew offset and Morrow's PEAnalyzer reports is_pe=false for them. They are now labelled MZ-signature-not-validated-as-PE; PEAnalyzer replay dispatch remains recorded separately. This avoids training a format classifier on DOS/truncated candidates as if they were PE images.

Two first-party controlled fixtures were added in v0.6: a deterministic 1 KiB PE32+ x86-64 image and a Clang-produced x86-64 Mach-O object. The PE fixture agreed with pefile and file(1) on format, architecture, entry point, image base, and section count. The Mach-O fixture agreed with file(1) on x86_64 architecture and object-file type. v0.7 stores the two cross-format oracle records. These are parser/format controls, not security-positive or verified-negative examples.


## Cross-architecture controls

A first-party C function was compiled to AArch64, ARMv7, RISC-V64, and wasm32 outputs. GNU readelf independently confirmed ELF class, machine, and relocatable object type for the three native object files; Morrow's ELF analyzer agreed. file(1) confirmed the WASM module container, and Morrow's bytecode engine recognized WASM v1, its Code section, and decoded instructions. The WASM check is deliberately weaker than a standards-compliant validator because no independent wasm validation engine is installed. All labels remain unreviewed.


## Cross-version split-leakage audit

A global SHA-256 audit found nine artifacts represented under inconsistent split-group identifiers across corpus versions. The split normalizer merged connected groups transitively so duplicate artifact bytes cannot be assigned to different data partitions. It rewrote 297 records; a second check-only pass reported zero changes and zero remaining artifact-hash/group conflicts. The current corpus has 184 unique artifacts but only four connected split groups. That is too few independent groups for a defensible train/validation/test evaluation, so the dataset is not ML-split-ready and must not be fine-tuned on yet.

## v0.9 real-world ELF corpus expansion

Ten x86-64 ELF executables from ten independent Rust projects were downloaded from the Assemblage Rust dataset. The selected source projects declare MIT or Apache-2.0 licenses; exact source repository, commit, and license are retained per artifact. The raw binaries and source tar archives remain in the cloud lab and are not committed to Git.

Morrow's ELFAnalyzer processed all ten artifacts in parallel using four workers. GNU readelf -h, GNU objdump -f, and file(1) supplied independent format/header observations. Results: 10/10 Morrow ELF identifications, 10/10 successful readelf invocations, 10/10 successful objdump invocations, 10/10 class matches, and 10/10 entry-point matches. This is a limited header/format differential check; it does not validate all ELF semantics, establish runtime behavior, or prove absence of vulnerabilities.

The corpus now has 335 records, 194 unique artifact hashes, and 14 connected split groups after the v0.9 addition. Ten new independent project groups improve source diversity, but 14 groups remain insufficient for reliable ML evaluation. All labels remain unreviewed; fine-tuning remains blocked.

## v0.10 real-world Windows PE corpus expansion

Ten Windows x86-64 PE executables were downloaded from official releases of ten independent projects: ripgrep, fd, bat, hexyl, hyperfine, zoxide, starship, fzf, just, and GitHub CLI. GitHub repository SPDX license identifiers were checked before acquisition; selected licenses are Unlicense, Apache-2.0, MIT, ISC, and CC0-1.0. Release tag, asset URL, and archive member are recorded in each artifact's provenance. Raw files remain outside Git.

Morrow PEAnalyzer processed all ten artifacts in parallel using four workers. GNU objdump -f/-p and file(1) supplied independent format/header observations. Results: 10/10 Morrow PE identifications, 10/10 objdump success, 10/10 file(1) PE identifications, 10/10 architecture matches, and 10/10 entry-point matches. These checks validate only the tested structural fields; they do not prove complete parser correctness, runtime safety, or absence of vulnerabilities. No downloaded executable was run.

The corpus now contains 345 records, 204 unique artifact hashes, and 24 connected split groups. This includes ten new ELF and ten new PE project families. Twenty-four groups remain insufficient for strong ML generalization claims; all labels remain unreviewed and fine-tuning remains blocked.

## v0.11 real-world Mach-O corpus expansion

Ten macOS x86-64 Mach-O executables were acquired from official releases of the same ten independently licensed projects represented in the PE batch: ripgrep, fd, bat, hexyl, hyperfine, zoxide, starship, fzf, just, and GitHub CLI. Their source repositories declare permissive SPDX licenses. Raw binaries remain outside Git. Morrow MachOAnalyzer processed all ten in parallel using four workers; file(1) identified all ten as Mach-O 64-bit x86_64 executables, and Morrow identified all ten as Mach-O x86_64. This is format/architecture agreement only. No target was executed.

The Mach-O artifacts share source-project split groups with their corresponding PE release artifacts. This is intentional: related release products from the same source project must not leak across train/validation/test partitions.

## v0.12 real-world WebAssembly corpus expansion

Ten WASM v1 modules were downloaded from official Binaryen, WABT, and wasm-bindgen repositories, all recorded as Apache-2.0. Morrow BytecodeManagedEngine recognized all ten as WEBASSEMBLY/WASM v1 and decoded instruction records; file(1) identified all ten as WebAssembly. Wasmtime 51.0.0 accepted eight of ten modules during module compilation/validation without instantiation or execution. Two modules were rejected by Wasmtime; those cases remain unresolved differential-validation cases pending review of exact validator errors and feature/proposal support. They are not automatically parser bugs or security findings.

The combined corpus now contains 365 records, 224 unique artifact hashes, and 27 connected split groups. It includes ten newly acquired artifacts each for ELF, PE, Mach-O, and WASM. The corpus is still small and not representative across all architectures, ABIs, compiler families, runtime versions, or binary subformats. All labels remain unreviewed, and fine-tuning remains blocked.

## v0.13 real-world Android APK/DEX corpus expansion

Ten APKs were acquired from the official F-Droid repository for NewPipe, F-Droid, Termux, Firefox F-Droid, KDE Connect, VLC, AnkiDroid, Tasks.org, OpenKeychain, and openHAB. The F-Droid index supplied the app license, source repository, version, package filename, signer metadata, and expected SHA-256. All ten downloaded APK hashes matched their index values. Python zipfile CRC validation passed for all ten archives.

Morrow ArchiveContainerTriageEngine generated four structural/analysis records per APK. BytecodeManagedEngine analyzed 27 DEX members across the ten APKs. Large DEX files can hit configured method/instruction budgets; these are bounded observations, not exhaustive method coverage. No APK was installed or executed. All APK records remain unreviewed; a valid ZIP container or successful DEX parse is not a security verdict.

The corpus now contains 405 records, 234 unique artifact hashes, and 37 connected split groups. It includes ten new APK artifacts from ten app source families, in addition to ten each of ELF, PE, Mach-O, and WASM. Fine-tuning remains blocked: 37 split groups are still too few for credible cross-project generalization claims, and no adjudicated vulnerability-positive or verified-negative labels exist.

## v0.14 real-world .NET CLR corpus expansion

Ten managed assemblies were downloaded from official NuGet packages: Newtonsoft.Json, Serilog, Spectre.Console, Polly, Dapper, NUnit, FluentValidation, System.CommandLine, Microsoft.Extensions.Logging.Abstractions, and Moq. Their nuspec license expressions are MIT, Apache-2.0, or BSD-3-Clause. Package versions, package hashes, assembly member paths, and source URLs are recorded. Raw package archives and extracted assemblies remain outside Git.

Morrow BytecodeManagedEngine identified all ten as DOTNET_CLR. Independent dnfile inspection found CLR metadata and one Assembly table in all ten; file(1) identified the underlying PE format in all ten. dnfile emitted one compressed-integer warning during the batch even though metadata summaries were returned. This remains an unresolved oracle warning requiring per-artifact triage; it is not automatically a Morrow parser defect or a vulnerability finding. No assembly was loaded or executed.

The corpus now contains 415 records, 243 unique artifact hashes, and 46 connected split groups. It contains ten acquired artifacts each for ELF, PE, Mach-O, WASM, Android APK/DEX, and .NET CLR. The APK batch includes one exact duplicate of an earlier seed artifact, already merged into the same split group. All labels remain unreviewed, and fine-tuning remains blocked.

## Corpus audit tooling

Added scripts/audit_training_corpus.py and tests/test_training_corpus_audit.py. The audit runs without third-party dependencies and checks all versioned JSONL snapshots against the global manifest, validates required evidence/provenance fields, and rejects SHA-256 values assigned to multiple split groups. The focused audit and dataset regression set passes five tests. Current audit: 415 records, 243 unique artifact hashes, 46 split groups, zero conflicts, zero audit errors.

## Final regression checkpoint — 2026-12-15

The full Python regression suite was rerun after the v0.14 corpus addition and corpus-audit tooling: **1,324 passed, 8 skipped, 129 subtests passed**, one expected duplicate-ZIP warning, in 191.16 seconds. The corpus audit completed with zero errors: 415 records, 243 unique artifact hashes, 46 split groups, and zero artifact split conflicts. All 415 records remain unreviewed.
