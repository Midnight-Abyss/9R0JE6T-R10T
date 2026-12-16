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

- Main SHA: `ce6fb3a1e52e6a87b4aa845abf007bca528cfaf6`.
- PRs #67–#83 are merged. PR #83 adds BTF location metadata kinds 20–22 and canonical alias/qualifier resolution.
- Typed evidence ledger: 222 rows; 5/45 qualified (PE, Mach-O, .NET CLR, JVM class and JVM JAR).
- 45×10 aggregate ledger: 533 domain-appropriate evidence units; do not call these 533 upstream binaries.
- Alloy live preview run `49751035226` passed at 6/45 with 60/60 parser-oracle agreements, 30 verified CC-BY-4.0 and 30 unknown-license records, 20 structure-bearing records and three source families. Artifact `16976743894`; preview-only, no manifest import.
- Prior main CI run `49757636249` passed all Python versions, native builds, PE/ELF/Mach-O qualification, Windows containment and Release Evidence & Provenance.
- PR #83 run `49760430834` and post-merge main CI `49760594313` were still running; all non-regression matrix jobs had passed, but full Python suites remained pending.
- Ground-truth run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE.
- Previous iOS run `49753452854` passed device/Simulator ARM64, simulator boot, XCFramework and Swift API integration; fresh main run `49760593542` was still running.
- eBPF remains partial/unqualified: six unknown-license typed candidates, one source family, zero eligible real-world samples. Fine-tuning remains disabled; no formal TRL.

## Continue with

1. Verify PR #83 and post-merge main CI to completion.
2. Decode BTF map definitions and inner-map relationships; implement CO-RE resolution against pinned target BTF.
3. Acquire ten licensed upstream EM_BPF outputs across three independent source families.
4. Resolve Assemblage ELF `HF_TOKEN`, symmetry-normalized alloy matching and reproducible performance baselines.

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
