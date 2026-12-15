# Morrow capability catalog

catalog.json is the authoritative scope taxonomy. It distinguishes existing partial work from planned capabilities and separate non-executable domains.

Validate it with:

    python scripts/validate_capability_catalog.py

Presence in this catalog does not imply parser support, semantic analysis, security efficacy, or qualification. existing_partial means there is some prior implementation or corpus evidence; exact support remains to be verified per capability tuple.

## Architectural boundary

- Binary security analysis: executable/object formats, libraries, bytecode, firmware, kernel artifacts, memory snapshots, and raw code.
- Binary representation analysis: numeric codes, character encodings, error-detecting/correcting codes, and opaque blobs.
- Separate domain engines: astronomy, formal mathematics/logic, chemistry/materials, and finance. These are not executable binary formats. They may reuse ingestion, provenance, data validation, evidence, and reporting infrastructure, but require their own domain models and benchmarks.

Do not infer implementation from catalog membership. Qualification requires an explicit evidence-backed capability scorecard.

