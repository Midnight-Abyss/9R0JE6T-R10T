# Typed Evidence Ledger v2 — implementation note

## Objective

Replace aggregate per-domain evidence totals with an auditable ledger that separates evidence classes and computes readiness from immutable provenance, verified licensing, analyzer execution and independent-oracle observations.

## Implemented artifacts

- `training_data/schemas/scope-evidence-v2.schema.json`: JSON Schema 2020-12 contract for the typed ledger.
- `training_data/manifests/scope_evidence_v2.json`: 45-domain migration scaffold derived from `capabilities/catalog.json`.
- `scripts/audit_scope_evidence.py`: standard-library auditor. It counts only policy-accepted classes, distinct SHA-256 identities, complete source/release provenance, verified licensing, completed analysis at an explicitly supplied Morrow commit, and separately tracked oracle checks.
- `tests/test_audit_scope_evidence.py`: tests that fixtures do not satisfy real-world gates, duplicate hashes do not inflate counts, unverified licensing blocks readiness, and analysis from a different commit is excluded.

## Counting semantics

| Evidence class | Counts toward domain's real-evidence floor? |
|---|---|
| Upstream binary | Yes, for binary artifact domains |
| Reproducible build | Yes, only with repository, immutable revision, build recipe and toolchain |
| Live dataset | Yes, for data/science/materials/finance policies |
| Formal vector | Yes, for formal mathematics and encoding policies |
| Generated fixture | No |
| Malformed/adversarial fixture | No |
| Environment-provided sample with unverified source/license | No; retain separately until provenance is verified |

Oracle checks are an independent quality dimension; they do not create additional samples. A completed analyzer run is tied to the manifest's explicit `analysis_revision` (or an optional `--morrow-commit` override). This pins the analyzer source revision independently of later metadata-only ledger commits; otherwise, recording evidence would itself change HEAD and invalidate the run. Oracle disagreement is a blocking condition by default (`maximum_oracle_disagreements: 0`), and agreement/disagreement counts are reported separately.

## Migration status

Each domain currently requires ten distinct eligible records, ten completed analyses at the exact current commit, and ten independently oracle-checked records. The v2 ledger imports 19 distinct CI-generated fixture hashes across PE (six), ELF (three) and Mach-O (ten), with build, source-family and oracle metadata. The ledger also imports three Phase Q environment-sample hashes: Windows PE, Linux ELF and universal macOS Mach-O host Python executables. Their SHA-256, size, format, architecture and runner release are retained, but license status remains `unknown`; they remain `environment_sample` and do not count toward real-world readiness until provenance is independently verified. They remain explicitly `generated_fixture` and do not count toward real-world floors. The other domain evidence arrays remain empty. No legacy aggregate count is silently imported as a verified per-artifact record. The first run should therefore report 0/45 domains ready and 45/45 pending, while separately reporting fixture analysis and oracle-check counts. This is a truthful migration state, not a regression in analyzer capability.

Example:

```bash
python scripts/audit_scope_evidence.py training_data/manifests/scope_evidence_v2.json
```

When the analyzer implementation changes, update `analysis_revision` to the exact commit used for the new analysis batch and rerun the corpus qualification.

The schema is provided as a separate contract. The auditor uses Python's standard library and performs the critical readiness checks directly; CI should additionally validate the manifest against the JSON Schema using a pinned JSON Schema 2020-12 validator.

## Known reconciliation issue

The older scope manifest and `capabilities/catalog.json` contain conflicting claims for some domains. For example, the scope manifest classifies COFF and static-archive evidence as generated fixtures, while catalog prose claims real artifacts were parsed. Those claims cannot be reconciled from prose alone. They remain unverified until artifact-level records, hashes, source revisions, licenses and analysis runs are imported into v2. Do not count catalog narrative as evidence.

## Safety and data quality

The ledger is metadata-only. It does not execute acquired binaries, infer vulnerability labels, or mark a parser result as a security verdict. Raw artifact execution remains outside the auditor's scope. Training readiness remains blocked until labels are independently adjudicated and leakage-resistant split lineage is demonstrated.
