# Typed Evidence Ledger v2 — implementation note

## Objective

Replace aggregate per-domain evidence totals with an auditable ledger that separates evidence classes and computes readiness from immutable provenance, verified licensing, analyzer execution and independent-oracle observations.

## Implemented artifacts

- `training_data/schemas/scope-evidence-v2.schema.json`: JSON Schema 2020-12 contract for the typed ledger.
- `training_data/manifests/scope_evidence_v2.json`: 45-domain migration scaffold derived from `capabilities/catalog.json`.
- `scripts/audit_scope_evidence.py`: standard-library auditor. It counts only policy-accepted classes, distinct SHA-256 identities, immutable source/release provenance, verified licensing, completed analysis at the manifest-pinned analyzer revision, and separately tracked oracle checks.
- `tests/test_audit_scope_evidence.py`: tests that fixtures do not satisfy real-world gates, duplicate hashes do not inflate counts, unverified licensing blocks readiness, analysis from a different commit is excluded, and mutable branch references are rejected.

## Counting semantics

| Evidence class | Counts toward domain's real-evidence floor? |
|---|---|
| Upstream binary | Yes, for binary artifact domains |
| Compiled upstream source | Yes, with a pinned source commit, repository, build recipe and toolchain; license must also be verified |
| Reproducible build | Yes, only with repository, immutable revision, build recipe and toolchain |
| Live dataset | Yes, for data/science/materials/finance policies |
| Formal vector | Yes, for formal mathematics and encoding policies |
| Generated fixture | No |
| Malformed/adversarial fixture | No |
| Environment-provided sample with unverified source/license | No; retain separately until provenance is verified |

Oracle checks are an independent quality dimension; they do not create additional samples. A completed analyzer run is tied to the manifest's explicit `analysis_revision` (or an optional `--morrow-commit` override). This pins the analyzer source revision independently of later metadata-only ledger commits; otherwise, recording evidence would itself change HEAD and invalidate the run. Oracle disagreement is a blocking condition by default (`maximum_oracle_disagreements: 0`), and agreement/disagreement counts are reported separately.

## Migration status

Each domain currently requires ten distinct eligible records, ten completed analyses at the manifest-pinned analyzer revision, ten independent oracle agreements, and zero unresolved oracle disagreements.

The v2 ledger now contains 202 distinct evidence rows:
- 40 eligible upstream binaries across PE, ELF, Mach-O and .NET CLR (ten each). All ten in each domain have independent oracle agreements. PE, Mach-O and .NET have now been re-downloaded, hash-verified and re-analyzed at the pinned analyzer revision: 30/30 succeeded with 50 independent oracle agreements, and these three domains now pass the v2 readiness gate. ELF's ten records still have only historical analysis at a different Morrow revision and require the same current-revision reanalysis.
- 10 WASM upstream candidates, blocked because their source references are mutable `main` branches rather than immutable commits/releases. Two records also retain Wasmtime validation inconclusives.
- 10 APK/DEX upstream candidates, retained but excluded from the real-evidence floor because their recorded licenses are copyleft/restricted under the current policy.
- 10 XBE compiled-upstream-source outputs, blocked pending per-sample license verification and a fully pinned toolchain.
- 10 accepted S-record upstream samples, blocked because the recorded repository license status is unknown or copyleft/restricted.
- 19 CI-generated fixture hashes across PE (six), ELF (three) and Mach-O (ten). These remain `generated_fixture` and never count toward real-world floors.
- 3 Phase Q environment samples (Windows PE, Linux ELF and universal macOS Mach-O host Python executables). Their SHA-256, size, format, architecture and runner release are retained, but license status remains `unknown`; they remain `environment_sample` and do not count toward real-world readiness.

The checked-in-manifest audit `49659781061` passed schema validation and the auditor after the source-family policy was added. Its first invocation incorrectly forced the current GitHub commit over the manifest's per-domain analyzer pins and therefore reported 0/45; the workflow correction now preserves each domain's pinned analyzer revision. The expected checked-in result remains 3/45 (PE, Mach-O and .NET CLR), pending the corrected rerun. The ledger contains 202 rows across 45 domains. The root analyzer pin is `85e9a48e83dedf60c448eb2cf2f036573060813e`; the four live domains use `03e1a84fd83b4c5b68ab4e16c464927163f4cb10`. The prior live preview acquired 40 records and recorded 40/40 independent parser agreements, but its earlier **4/45** result used a superseded single-source qualification rule. PR #53 introduced a minimum of three independent source families for every domain. The ten licensed Zenodo alloy rows share one source family, so they do not qualify under the new rule; a corrected preview audit is expected to remain at **3/45** until two additional independent alloy source families are acquired. No live rows have been imported into the checked-in ledger. Fine-tuning remains blocked. This is evidence-domain qualification, not an overall TRL score.

Example:

```bash
python scripts/audit_scope_evidence.py training_data/manifests/scope_evidence_v2.json
```

When an analyzer implementation changes, update the affected domain's `analysis_revision` override (or the root default when shared analyzers change), then rerun only the affected corpus. Metadata-only ledger commits must not invalidate unrelated analysis batches.

The schema is provided as a separate contract. The auditor uses Python's standard library and performs the critical readiness checks directly; CI should additionally validate the manifest against the JSON Schema using a pinned JSON Schema 2020-12 validator.

## Known reconciliation issue

The legacy scope manifest, capability catalog and per-seed manifests use different levels of provenance detail. The typed v2 ledger therefore migrates only artifact-level records with hashes, source/release identity, licensing and oracle observations. Catalog prose and aggregate evidence-unit totals are not counted as artifacts. COFF, static archives, shared libraries, JVM classes, JARs, UF2, DTB and PIC/shellcode remain fixture-only until distinct upstream artifacts are acquired and recorded.

## Safety and data quality

The ledger is metadata-only. It does not execute acquired binaries, infer vulnerability labels, or mark a parser result as a security verdict. Raw artifact execution remains outside the auditor's scope. Training readiness remains blocked until labels are independently adjudicated and leakage-resistant split lineage is demonstrated.
