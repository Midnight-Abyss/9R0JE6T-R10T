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

- Main SHA: `0022fb16cf39a60c79e79dd8fbd93072e58bd0ad`.
- PR #84 adds BTF map definitions and map-in-map candidates.
- PR #91 adds conservative structural-subset CO-RE target-BTF relocation resolution; PR #92 adds regression coverage.
- Main CI `49765920281` failed one test assertion: pointer TYPE_SIZE without explicit pointer width correctly reports `target_pointer_size_required`, but the test expected `target_type_size_unavailable`.
- PR #93 corrects only the assertion; head `069ed3adcdb70723fa5e67f479d7b79b2bc621a9`; CI `49848966703` passed all required jobs (2,048 passed, 19 skipped, 129 subtests per Python version); iOS `49848966514` passed device/Simulator ARM64, Swift API integration and artifact upload. PR #93 remains open.
- Ground-truth run `49848966568` passed PE/ELF/Mach-O; iOS run `49848966514` was still running at Simulator boot.
- Typed evidence ledger: 222 rows; 5/45 qualified. 45×10 aggregate: 533 domain-appropriate evidence units.
- eBPF remains partial/unqualified: six unknown-license candidates from one source family, zero eligible real-world and zero compiled-upstream samples. Fine-tuning disabled; no formal TRL assigned.

## Continue with

1. Complete iOS qualification for PR #93. Obtain explicit merge authorization, then verify post-merge main CI.
2. Differentially validate CO-RE against pinned bpftool/libbpf oracles.
3. Implement bounded eBPF abstract-state analysis and ELF symbol/call-graph resolution.
4. Acquire ten licensed upstream EM_BPF outputs across three independent source families.
5. Resolve Assemblage ELF token gate, alloy structural identity and reproducible performance baselines.

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
