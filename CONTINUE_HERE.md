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
- Main SHA: `5232a162f86456e881eaee1afa8097498ddddb64`.
- PR #93 merged; post-merge hardened CI `49856111341`, ground-truth `49857324488`, and iOS `49857324403` passed.
- Hardened CI: 2,048 passed, 19 skipped, 129 subtests per Python 3.10/3.11/3.12; Rust/C, packaging, native builds, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance passed.
- PR #95 is active: fail-closed CO-RE handling for ambiguous and truncated target type indexes. Head `91e7cd4fba5879f5e360d3ef6d67d5bd1590fd19`; CI `49860447364`, ground-truth `49860447187`, iOS `49860447157` in progress.
- eBPF remains unqualified by real-world evidence; six unknown-license candidates from one source family, zero eligible real-world and zero compiled-upstream samples. No formal TRL.

## Immediate next work
1. Complete PR #95 validation; do not merge without explicit user authorization.
2. Differentially validate CO-RE against pinned bpftool/libbpf oracles.
3. Implement bounded eBPF abstract-state analysis and ELF symbol/call-graph resolution.
4. Acquire at least ten eligible licensed EM_BPF objects across three independent source families.
5. Resolve remaining Assemblage, alloy identity, performance and training-label blockers.

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
