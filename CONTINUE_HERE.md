# Morrow — Continue Here

**Mandatory entry point for every new ChatGPT/Codex/agent session.** Read this file before making changes.

## Canonical continuity records
1. [Current handoff and startup protocol](docs/continuity/CONTINUE_HERE.md)
2. [Machine-readable state snapshot](docs/continuity/STATE.json)
3. [Next-action queue](docs/continuity/NEXT_ACTIONS.md)
4. [Decision register](docs/continuity/DECISIONS.md)
5. [Append-only execution log](docs/continuity/EXECUTION_LOG.md)
6. [Fresh ChatGPT session prompt](docs/continuity/SESSION_START_PROMPT.md)

## Latest verified checkpoint — 2026-12-18
- Main SHA: `d794dcc` (PR #98 merged: sourcing plan + licensed UF2 corpus; PRs #96 and #97 also merged).
- Active PR **#99** (`feat/ebpf-licensed-corpus-20261218`, head `abe8bcea`): eBPF license-section fix, licensed eBPF corpus, Assemblage ELF pin fix + reanalysis, qualification of `ebpf` and `elf`. CI in progress; merge is the user's call.
- Typed ledger: 45 domains, 237 rows (160 upstream_binary, 49 generated_fixture, 15 reproducible_build, 10 compiled_upstream_source, 3 environment_sample).
- Qualification: **7/45 ready** — `pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf`; 38 pending.
- `ebpf`: 15 `reproducible_build` EM_BPF objects across 3 licensed source families (MIT/BSD-3-Clause/Apache-2.0), analyzed at `ea38831b`, `readelf`/`llvm-objdump`/`bpftool` agree on all 15. Fixed real analyzer bug: BPF objects emit section `license` without a dot.
- `elf`: Assemblage HF dataset pin was 404; repinned to `0d6f0c57891f09ca21c4840f420ec450959ff7e0` (index SHA-256 `2107bc85...`), 10/10 re-analyzed at `a5a30bf` with `file(1)` + `readelf -h` agreements.
- UF2 corpus (from PR #98) is acquired but not imported to the ledger; 12 images / 2 organisations (third required before import).
- No formal TRL; fine-tuning remains disabled.

## Immediate next work
1. Watch PR #99 CI to green; fix real failures; do not merge without user authorization.
2. Import/the third-organisation UF2 evidence to clear the organisation warning and qualify `uf2`.
3. Continue licensed-corpus acquisitions: DTB (`dtc` oracle, sandbox has dtc 1.7.0), Intel HEX + SREC (`objcopy` oracle), Unicode `formal_vector` encodings, COD/OQMD alloys/compounds, `wasm` pinned revisions.
4. Resolve owner-gated domains (Gaia DR3 CC BY-NC, ATNF no-licence, Kalshi terms, XEX no lawful source, pic_shellcode no engine).

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
