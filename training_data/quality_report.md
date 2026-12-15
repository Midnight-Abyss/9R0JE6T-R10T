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

The corpus indexes 179 tracked parser-fuzz regression inputs (176 unique SHA-256 values within this source family). Signature-level observations cover ELF, PE, Mach-O, ZIP, OLE2, PDF, ambiguous Mach-O-fat/JVM-class signatures, and unclassified data. Bounded replay reached supported parser targets for 161 inputs without an uncaught exception; 18 inputs had no supported dispatch. This does not establish successful semantic parsing, vulnerability status, or a verified-negative result. All 179 records remain unreviewed and share one source-family split group.

The schema contract for artifact.raw_artifact_committed was corrected from a contradictory constant-false constraint to a boolean, matching both metadata-only third-party records and tracked first-party fixture records.
