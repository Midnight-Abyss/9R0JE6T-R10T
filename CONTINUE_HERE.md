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

- Main SHA: `67729cb0ec5153edcf5a0146c6429ae1df86bf5e`.
- PRs #67–#75 are merged. PR #74 fixed production BTF and eBPF license NUL termination; PR #75 refreshed the machine state and queue.
- Typed evidence ledger: 222 rows; 5/45 qualified (PE, Mach-O, .NET CLR, JVM class and JVM JAR).
- 45×10 aggregate ledger: 533 domain-appropriate evidence units; do not call these 533 upstream binaries.
- Alloy live preview run `49751035226` passed at 6/45 with 60/60 parser-oracle agreements, 30 verified CC-BY-4.0 and 30 unknown-license records, 20 structure-bearing records and three source families. Artifact `16976743894`; preview-only, no manifest import.
- Ground-truth run `49755527055` passed Linux ELF, macOS Mach-O and Windows PE.
- iOS run `49753452854` passed device/Simulator ARM64, simulator boot, XCFramework and Swift API integration; fresh main rerun `49755527183` was still in progress.
- Main CI run `49753452839` exposed two BTF string parsing failures across Python 3.10/3.11/3.12. PR #74 fixed the production parser to use actual NUL bytes and added a regression test. PR CI `49755487805` and main push CI `49755527159` had all non-regression jobs green; full regression suites were still running.
- eBPF remains partial/unqualified: six unknown-license typed candidates, one source family, zero eligible real-world samples. Fine-tuning remains disabled; no formal TRL.

## Continue with

1. Verify PR #74 full CI and post-merge main CI, including Release Evidence & Provenance.
2. Implement bounded BTF type graph resolution with bpftool differential checks.
3. Acquire ten licensed upstream EM_BPF outputs across three independent source families.
4. Resolve Assemblage ELF `HF_TOKEN`, symmetry-normalized alloy matching and reproducible performance baselines.

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
