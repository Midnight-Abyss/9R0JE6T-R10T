# Morrow Training Data

This directory contains normalized, provenance-bearing analysis examples—not arbitrary executables.

## Current status
- Quality checkpoint: [quality_report.md](quality_report.md)
- Versioned dataset manifest: manifest.json (325 records, 184 unique artifacts across the versioned evidence corpus)
- Schema: schema.json
- Initial seed: seed/v0.1.jsonl
- Manifest: seed/manifest.json
- Builder: scripts/build_training_corpus.py
- The seed is derived from an official F-Droid Client 2.0.3 APK already present in the isolated cloud lab. The exact artifact license was not independently verified during collection, so only hashes and normalized metadata are committed; the APK itself is not.
- Seed v0.1 records the default partial run: 128 of 973 archive entries inspected. The Morrow pass observed four case-insensitive collisions within its prioritized subset. A full Python zipfile inventory found 31 collision groups across all 973 entries. These are not inherently malicious; Android ZIP paths are case-sensitive.
- Seed v0.2-full reruns the same artifact with a 1,024-member analysis budget: 973/973 entries inspected, analysis_complete=true, inspection_truncated=false, and 31 case-insensitive collision groups. This means archive inspection completed under the configured limits; it does not mean all APK semantics were exhaustively analyzed. The APK itself is not committed.
- DEX counters include lexical register-flow metrics and must not be trained as SSA/reaching-definition ground truth.
- No vulnerability-positive or verified-negative labels are asserted in either seed.
- A synthetic ELF control fixture was also run through the pipeline. Its log exposed a report-consistency defect: Stage 7 was skipped, but Stage 8 claimed runtime telemetry correlation. This is recorded as a tooling/reporting issue, not a target vulnerability.

## Dataset principles
1. Preserve artifact SHA-256, size, format, source identity, source/license status, tool version, analysis scope, and provenance.
2. Do not commit raw third-party binaries, extracted proprietary code, credentials, personal data, or unlicensed datasets.
3. Store observations separately from hypotheses and adjudicated labels.
4. A zero-finding report is not a verified-negative sample unless the tested property and coverage are explicitly adjudicated.
5. Keep train/validation/test partitions grouped by source project and binary family to prevent leakage.
6. Keep model-generated labels out of ground truth until independently reviewed.
7. Retain unsupported, truncated, malformed, and ambiguous samples; they teach the system to recognize its own limits.
8. Regenerate datasets from immutable inputs and pinned tool versions; record the builder revision.

## Record types
artifact_summary, format_summary, analysis_observation, candidate_finding, adjudicated_finding, negative_control, differential_case, execution_trace, and parser_case.

## First-party fixture seed v0.3

- `seed/v0.3-fixtures/records.jsonl` contains six deterministic records for three Git-tracked Morrow-owned x86_64 ELF fixtures: no-frame-pointer, stripped, and unstripped variants.
- `seed/v0.3-fixtures/manifest.json` records the artifact SHA-256 values, sizes, architecture, source paths, builder revision, and format counts.
- `scripts/build_fixture_corpus.py` enumerates only Git-tracked binary fixtures under `tests/fixtures`; it never copies their bytes into the dataset output.
- Reproduce with `.venv/bin/python scripts/build_fixture_corpus.py`. The default timestamp is derived from the checked-out source commit; set `SOURCE_DATE_EPOCH=0` for a fixed-epoch deterministic test. Related no-frame-pointer, stripped, and unstripped variants share one `split_group` to prevent train/test leakage.
- These records describe fixture identity and magic bytes only. They do not encode parser correctness, vulnerability status, or a verified-negative claim.
- The three ELF fixture binaries already exist as first-party test assets in the repository. This does not authorize adding third-party binaries; third-party raw artifacts remain excluded by default.

## Fine-tuning is not the first step
First build a reliable evaluation set and non-fine-tuned baseline. The future model should learn tool selection, evidence extraction, semantic explanation, hypothesis ranking, and report synthesis. It must not learn to invent vulnerabilities from suspicious strings or APIs.

## Reproduction
Run from the repository root in the project virtual environment:

    python scripts/build_training_corpus.py --apk /path/to/authorized.apk --source-id sample-id --max-members 128 --out training_data/seed/custom/records.jsonl

For a larger explicitly budgeted archive:

    python scripts/build_training_corpus.py --apk /path/to/authorized.apk --source-id sample-id --max-members 1024 --out training_data/seed/custom-full/records.jsonl

Rebuild first-party binary fixture identity records:

    .venv/bin/python scripts/build_fixture_corpus.py --out training_data/seed/v0.6-cross-format-fixtures/records.jsonl

Run the determinism and provenance regression:

    .venv/bin/pytest -q tests/test_fixture_corpus_builder.py

The member budget is bounded by the engine's maximum archive-entry limit. The tool writes normalized metadata and a manifest; it never copies the input binary into the dataset folder.

## Parser regression corpus v0.4

- seed/v0.4-fuzz-corpus/records.jsonl indexes all 179 Git-tracked files in tests/fuzz_corpus; 176 SHA-256 values are unique within this source set. Raw artifacts were not copied or duplicated by the builder.
- Signature-level observations: 106 ELF, 20 MZ-signature candidates not validated as PE, 7 Mach-O, 24 ZIP, 2 OLE2, 2 PDF, 15 ambiguous Mach-O-fat/JVM-class magic values, and 3 unclassified inputs. These are not complete format validation.
- Bounded replay: 161 inputs reached supported parser targets and returned without an uncaught exception; 18 had no supported parser dispatch. This is not a parser-correctness verdict.
- Every record remains unreviewed with a null label; none is a vulnerability-positive or verified-negative example. All records share one split group to prevent correlated fuzz inputs leaking across partitions.
- Reproduce with python scripts/build_fuzz_corpus_dataset.py; collection time is derived from the source commit for deterministic provenance.
- artifact.raw_artifact_committed is a boolean: true for tracked first-party fixtures and false for metadata-only records whose source binary is not in the repository.

## ELF independent-oracle comparison v0.5

- seed/v0.5-elf-oracle/records.jsonl contains one differential record for each of the 106 tracked ELF fuzz inputs.
- GNU readelf -h and Morrow were compared across ELF class, endianness, type, machine architecture, and entry point, with invalid identification bytes excluded from comparisons.
- Results: 102 complete five-field matches; 1 partially comparable malformed identification header; 3 inputs rejected by readelf. No comparable header-field mismatches remained after treating unknown numeric ELF types consistently and excluding invalid EI_CLASS/EI_DATA values.
- A readelf rejection is not by itself a Morrow defect; header agreement is not a semantic or security proof. Every record remains unreviewed and shares the same source-family split group as its fuzz seed.
- Reproduce with python scripts/compare_elf_readelf_oracle.py. The script never executes the input binaries.


## Controlled PE and Mach-O fixtures v0.6

- seed/v0.6-cross-format-fixtures/records.jsonl adds two first-party artifacts: a deterministic 1 KiB PE32+ x86-64 executable fixture and a Clang-produced x86-64 Mach-O object file. The three existing ELF variants remain grouped together; PE and Mach-O each have separate split groups.
- Rebuild the PE fixture with python scripts/build_synthetic_pe_fixture.py. Rebuild the Mach-O object with scripts/build_macho_fixture.sh on a host with Clang and the requested cross-target support.
- The PE fixture was independently parsed by pefile and identified by file(1); Morrow agreed on architecture, entry point, image base, and section count. The Mach-O object was identified by Morrow and file(1) as x86_64 MH_OBJECT.

## PE and Mach-O oracle records v0.7

- seed/v0.7-cross-format-oracle/records.jsonl stores two differential cases, one PE and one Mach-O. All selected checks matched their independent tools.
- The 20 MZ-prefixed fuzz inputs in v0.4 are now labelled MZ-signature-not-validated-as-PE, because their e_lfanew offsets did not point to a valid PE signature. Morrow's PE parser also reported is_pe=false for those samples. The parser was still exercised because its fuzz harness dispatches on MZ.


## Cross-architecture fixtures v0.8

- tests/fixtures/arch_matrix/ contains one first-party C source compiled with Clang for AArch64 ELF, ARMv7 ELF, RISC-V64 ELF, and WebAssembly wasm32. The source is shared across targets so all four artifacts remain in the same train/validation/test split group.
- Rebuild with scripts/build_architecture_fixtures.sh. This requires Clang target support for aarch64-linux-gnu, armv7-linux-gnueabihf, riscv64-linux-gnu, and wasm32-unknown-unknown.
- scripts/compare_architecture_fixtures.py compares the ELF class, machine, and ET_REL type with GNU readelf; WASM is checked with file(1) and Morrow's BytecodeManagedEngine. These are format/parser controls, not security labels. The WASM check is not a full WebAssembly specification validator.
- Provenance revisions for generated datasets are now tied to the latest commit affecting their source corpus paths, rather than the moving repository HEAD. This prevents unrelated documentation or dataset commits from rewriting unchanged evidence records.


## Dataset split integrity

Run scripts/normalize_dataset_split_groups.py after rebuilding any corpus versions. It unions split groups whenever the same SHA-256 artifact appears in multiple versions, then rewrites all records to one canonical group. Run with --check in CI to fail if normalization would change records. Current snapshot: 184 unique artifacts, 4 connected split groups, zero artifact-hash/group conflicts. Four groups are not enough for a meaningful generalization split; the dataset is explicitly not ML-split-ready and remains not fine-tuning-ready.

## v0.9 real-world ELF corpus

- seed/v0.9-real-elf-corpus/records.jsonl indexes ten real-world x86-64 ELF executables from ten independent Rust projects in the Assemblage Rust dataset. The corresponding source commit and per-project MIT/Apache-2.0 license are recorded per artifact.
- Raw binaries and downloaded repository tar archives remain outside the Git repository at /home/reforge/morrow-external/assemblage-rust; only hashes, provenance, analysis observations, and oracle evidence are committed.
- Each artifact was analyzed independently with reverse_forge.elf_analyzer.ELFAnalyzer and compared with GNU readelf -h, GNU objdump -f, and file(1). Four workers were used for the ten independent analysis jobs.
- Results: 10/10 identified by Morrow as ELF; 10/10 readelf and objdump invocations succeeded; all 10 ELF class and entry-point comparisons matched. This is header/format agreement only, not a security verdict.
- Each source project has a separate split group. All records remain unreviewed; no vulnerability-positive or verified-negative labels are asserted.
- Raw binaries are not committed.

## v0.10 real-world Windows PE corpus

- seed/v0.10-real-pe-corpus/records.jsonl indexes ten Windows x86-64 PE executables from ten independent official GitHub release assets. Repository SPDX license, release tag, asset URL, and archive member are recorded per artifact.
- Raw PE files and release archives remain outside Git at /home/reforge/morrow-external/pe. Only hashes, provenance, structural analysis, and independent-oracle evidence are committed.
- Morrow PEAnalyzer processed all ten artifacts in parallel using four workers. GNU objdump -f/-p and file(1) supplied independent format, architecture, and entry-point checks.
- Results: 10/10 Morrow PE identifications, 10/10 objdump success, 10/10 file(1) PE identifications, 10/10 architecture matches, and 10/10 entry-point matches. These checks do not establish complete PE semantic correctness or security.
- All records remain unreviewed; no vulnerability-positive or verified-negative labels are asserted. Samples were not executed.

## v0.11 real-world Mach-O corpus

- seed/v0.11-real-macho-corpus/records.jsonl indexes ten macOS x86-64 Mach-O executables from official release assets of ten independent projects. Source repository, release tag, asset URL, archive member, and permissive SPDX license are recorded per artifact.
- Raw binaries and release archives remain outside Git at /home/reforge/morrow-external/macho.
- Morrow MachOAnalyzer processed all ten artifacts in parallel using four workers. file(1) independently identified all ten as Mach-O 64-bit x86_64 executables; Morrow identified all ten as Mach-O x86_64.
- These are structural format/architecture checks only. No macOS execution, code-signature trust evaluation, or vulnerability adjudication was performed. All labels remain unreviewed.

## v0.12 real-world WebAssembly corpus

- seed/v0.12-real-wasm-corpus/records.jsonl indexes ten WASM v1 modules from official Binaryen, WABT, and wasm-bindgen repositories, all with Apache-2.0 repository licenses.
- Raw modules remain outside Git at /home/reforge/morrow-external/wasm.
- Morrow BytecodeManagedEngine identified all ten as WEBASSEMBLY/WASM v1 and decoded instruction records. file(1) independently identified all ten as WebAssembly modules. Wasmtime 51.0.0 compiled/validated eight of ten modules without instantiating or executing them.
- Two modules were not accepted by the Wasmtime validation step. This is recorded as an independent-oracle disagreement requiring follow-up; it is not automatically a Morrow defect or a vulnerability. The exact validator error and proposal support must be reviewed before classifying these cases.
- All labels remain unreviewed; no vulnerability-positive or verified-negative labels are asserted.

## v0.13 real-world Android APK/DEX corpus

- seed/v0.13-real-apk-dex-corpus/records.jsonl contains 40 records for ten APK artifacts from the official F-Droid repository: NewPipe, F-Droid, Termux, Firefox F-Droid, KDE Connect, VLC, AnkiDroid, Tasks.org, OpenKeychain, and openHAB.
- License identifiers, source repositories, version names/codes, native ABI declarations, APK filenames, and F-Droid index SHA-256 values are recorded per artifact. Licenses include GPL-3.0 variants, MPL-2.0, AGPL-3.0, and EPL-2.0.
- All ten downloaded APK hashes matched the F-Droid index metadata. Python ZIP CRC integrity checks passed for all ten APKs.
- Morrow ArchiveContainerTriageEngine produced four structural/analysis records per APK. BytecodeManagedEngine inspected 27 DEX members across the ten APKs; instruction and method budgets are recorded and may truncate analysis on large DEX files.
- Raw APKs and the 75 MiB F-Droid index remain outside Git at /home/reforge/morrow-external/android. No APK was installed or executed.
- All records remain unreviewed. APK archive integrity and DEX parsing do not establish app safety or absence of vulnerabilities.

## v0.14 real-world .NET CLR assembly corpus

- seed/v0.14-real-dotnet-corpus/records.jsonl indexes ten managed .NET assemblies extracted from official NuGet packages: Newtonsoft.Json, Serilog, Spectre.Console, Polly, Dapper, NUnit, FluentValidation, System.CommandLine, Microsoft.Extensions.Logging.Abstractions, and Moq.
- Package versions, NuGet package URLs and hashes, DLL member paths, and MIT/Apache-2.0/BSD-3-Clause license expressions from nuspec metadata are recorded per artifact.
- Morrow BytecodeManagedEngine identified all ten as DOTNET_CLR. Independent dnfile inspection found CLR metadata and one Assembly metadata table in all ten; file(1) identified the underlying PE format in all ten. dnfile emitted one compressed-integer warning during the batch; it is retained as an unresolved parser discrepancy and must not be silently treated as a Morrow vulnerability.
- Raw NuGet packages and extracted assemblies remain outside Git at /home/reforge/morrow-external/dotnet. No assembly was loaded or executed.
- All records remain unreviewed; metadata parsing is not a security verdict.

Corpus deduplication note: the F-Droid package APK for org.fdroid.fdroid is byte-identical to an earlier seed artifact. The v0.13 records are retained as additional analysis observations, but the global split normalizer merged the artifact's connected split group. The global unique-artifact count therefore increases by nine, not ten, for the APK batch.

## Corpus integrity audit

Run the standard-library audit from the repository root:

    python scripts/audit_training_corpus.py

The audit checks record structure, provenance fields, label status, artifact hashes, per-version counts, global record/artifact/split-group counts, and SHA-256-to-split-group consistency. Historical dataset snapshots may reuse identical record IDs; artifact identity and split-group consistency are the leakage controls. The current audit result is clean: 415 records, 243 unique hashes, 46 groups, zero artifact split conflicts.
