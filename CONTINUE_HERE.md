# Morrow — Continue Here

**Mandatory entry point for every new ChatGPT/Codex/agent session.** Read this file before making changes.

## Canonical continuity records

1. [Current handoff and startup protocol](docs/continuity/CONTINUE_HERE.md)
2. [Machine-readable state snapshot](docs/continuity/STATE.json)
3. [Next-action queue](docs/continuity/NEXT_ACTIONS.md)
4. [Decision register](docs/continuity/DECISIONS.md)
5. [Append-only execution log](docs/continuity/EXECUTION_LOG.md)
6. [Fresh ChatGPT session prompt](docs/continuity/SESSION_START_PROMPT.md)

## Latest verified checkpoint — 2026-12-16

- Main SHA: `2f8f48361ee0d61d19ff22dccb34f01a7ea9f7b4`.
- PRs #67–#85 and #87 are merged; PR #84 adds BTF map definitions and map-in-map candidates.
- PR #83 full CI passed: 2,043 tests passed, 19 skipped and 129 subtests on Python 3.10/3.11/3.12; main push also passed native builds, PE/ELF/Mach-O, containment and Release Evidence & Provenance.
- PR #84 initial CI had one expected-value failure (missing BTF-derived inner-map struct size 4); fixture corrected at `6e6f882190fd349bae2040ae85d7561d067a826b`. Corrected PR CI `49763344599` and post-merge main CI `49763384607` are in progress.
- Corrected ground-truth run `49763344440` passed; main run `49763384886` passed Linux/Windows but macOS was cancelled. Corrected iOS `49763344722` was in progress at Simulator boot; main run `49763384705` was cancelled.
- Typed evidence ledger: 222 rows; 5/45 qualified. 45×10 aggregate: 533 domain-appropriate evidence units.
- Alloy live preview run `49751035226` passed at 6/45 with 60/60 parser-oracle agreements, 30 verified CC-BY-4.0 and 30 unknown-license records, 20 structure-bearing records and three source families. Artifact `16976743894`; preview-only, no manifest import.
- eBPF remains partial/unqualified: six unknown-license typed candidates, one source family, zero eligible real-world samples. Fine-tuning remains disabled; no formal TRL.

## Continue with

1. Verify PR #84 corrected PR and post-merge main CI.
2. Complete CO-RE resolution against pinned target BTF.
3. Acquire ten licensed upstream EM_BPF outputs across three independent source families.
4. Resolve Assemblage ELF `HF_TOKEN`, symmetry-normalized alloy matching and reproducible performance baselines.

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
