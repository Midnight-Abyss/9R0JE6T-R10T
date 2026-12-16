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

- Main SHA: `ed496c8846965546ef10cca7db20c9455c17b9e2`.
- PRs #67–#79 are merged. PR #78 added bounded BTF type graph decoding; PR #79 added regression coverage and corrected signed INT fixture encoding.
- Typed evidence ledger: 222 rows; 5/45 qualified (PE, Mach-O, .NET CLR, JVM class and JVM JAR).
- 45×10 aggregate ledger: 533 domain-appropriate evidence units; do not call these 533 upstream binaries.
- Alloy live preview run `49751035226` passed at 6/45 with 60/60 parser-oracle agreements, 30 verified CC-BY-4.0 and 30 unknown-license records, 20 structure-bearing records and three source families. Artifact `16976743894`; preview-only, no manifest import.
- Ground-truth run `49755527055` passed Linux ELF, macOS Mach-O and Windows PE; fresh PR79 rerun `49757636189` was still running.
- iOS run `49753452854` passed device/Simulator ARM64, simulator boot, XCFramework and Swift API integration; PR79 rerun `49757636023` was queued.
- PR #74 full main CI passed: 2,033 tests, 19 skipped and 129 subtests on each Python version; Rust/C, native builds, real-binary qualification, containment and Release Evidence & Provenance passed.
- PR #79 CI `49757606878` and main push CI `49757636249` were still running; all completed jobs were green, but full Python suites and macOS x86_64 native build remained pending.
- eBPF remains partial/unqualified: six unknown-license typed candidates, one source family, zero eligible real-world samples. Fine-tuning remains disabled; no formal TRL.

## Continue with

1. Verify PR #79 and post-merge main CI to completion.
2. Extend BTF with alias/qualifier canonicalization, map semantics and newer location metadata kinds 20–22.
3. Acquire ten licensed upstream EM_BPF outputs across three independent source families.
4. Implement CO-RE resolution against pinned target BTF; resolve Assemblage ELF `HF_TOKEN`, symmetry-normalized alloy matching and reproducible performance baselines.

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
