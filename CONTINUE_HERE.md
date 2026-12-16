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

- Main SHA: `e1371c86444202d019b206384a0b851599affe6b`.
- PRs #67–#83 and docs PR #85 are merged; PR #84 is open for BTF map definitions and map-in-map relationships.
- PR #83 full CI passed: 2,043 tests passed, 19 skipped and 129 subtests on Python 3.10/3.11/3.12; main push also passed native builds, PE/ELF/Mach-O, containment and Release Evidence & Provenance.
- Ground-truth run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE.
- iOS run `49760593542` passed device/Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload.
- Typed evidence ledger: 222 rows; 5/45 qualified. 45×10 aggregate: 533 domain-appropriate evidence units.
- Alloy live preview run `49751035226` passed at 6/45 with 60/60 parser-oracle agreements, 30 verified CC-BY-4.0 and 30 unknown-license records, 20 structure-bearing records and three source families. Artifact `16976743894`; preview-only, no manifest import.
- PR #84 Morrow CI `49762338690` had all non-regression jobs green and Python suites in progress; ground-truth `49762338856` passed; iOS `49762338551` was in progress at simulator boot.
- eBPF remains partial/unqualified: six unknown-license typed candidates, one source family, zero eligible real-world samples. Fine-tuning remains disabled; no formal TRL.

## Continue with

1. Verify PR #84 full CI.
2. Decode BTF map definitions, key/value types and sizes, and inner-map relationships; compare with bpftool.
3. Implement CO-RE resolution against pinned target BTF.
4. Acquire ten licensed upstream EM_BPF outputs across three independent source families.
5. Resolve Assemblage ELF `HF_TOKEN`, symmetry-normalized alloy matching and reproducible performance baselines.

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
