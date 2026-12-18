# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-18  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Verified main SHA:** `d794dcc` (PR #98 merged)  
**Latest merged engineering PR:** #98 — license-clean sourcing plan and licensed UF2 upstream corpus  
**Active PR:** #99 — eBPF license-section fix, licensed eBPF corpus, Assemblage ELF pin fix; qualifies `ebpf` and `elf` (7/45)  
**Readiness:** early integrated prototype; not production-ready; no formal TRL assigned.

> This is a dated handoff, not a live status API. Refresh main, open PRs, Actions, reviews and artifacts before every session.

## Mandatory startup
1. Confirm repository identity: `Midnight-Abyss/Morrow`; do not confuse it with Reverse Forge.
2. Read root `AGENTS.md`, root `CONTINUE_HERE.md`, and every file in `docs/continuity/`.
3. Refresh main SHA, open PRs, workflow runs, reviews, artifacts and changed files.
4. Recompute evidence counts from the typed evidence ledger and 45×10 manifest; do not infer qualification from unit totals.
5. Continue the highest-priority unblocked task. Never claim a workflow result without its actual completed run and logs.
6. At each substantial checkpoint update state, queue, both handoffs and append the execution log.

## Verified engineering state
- PR #98 merged: `docs/readiness/LICENSE_CLEAN_CORPUS_SOURCING_2026-12-18.md` and `scripts/acquire_licensed_uf2_corpus.py` with 12 real UF2 images (2 organisations; not yet imported into the ledger).
- PR #99 open (head `abe8bcea0c771d330a27df43e48e14a7d3eb718d`):
  - Fixed real analyzer bug: BPF ELF objects emit section `license` without a leading dot; `EBPFAnalyzer` now accepts `license` and `.license`.
  - Licensed eBPF corpus: 15 `reproducible_build` EM_BPF objects from `cilium/ebpf` (MIT), `libbpf/libbpf-bootstrap` (BSD-3-Clause), `aya-rs/aya` (Apache-2.0); deterministic double build; `readelf`/`llvm-objdump`/`bpftool` oracles agree on all 15; imported into both ledgers.
  - Assemblage ELF dataset pin repaired (`75927b9d...` -> `0d6f0c57891f09ca21c4840f420ec450959ff7e0`, index SHA-256 `2107bc85...`); 10/10 re-analyzed at `a5a30bf` with `file(1)` + `readelf -h` agreements; imported and qualified.
- Typed ledger: 45 domains, 237 rows. 7/45 ready: `pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf`; 38 pending.
- No formal TRL; fine-tuning remains disabled.

## Next actions
1. Watch PR #99 CI to green; fix real failures; do not merge without explicit user authorization.
2. Add a third UF2 source organisation and import UF2 evidence (`uf2` qualification).
3. Continue licensed-corpus acquisitions: DTB (`dtc` oracle), Intel HEX + SREC (`objcopy` oracle), Unicode `formal_vector` encodings, COD/OQMD dataset evidence, `wasm` pinned revisions.
4. Owner-gated or blocked: Gaia DR3 (CC BY-NC), ATNF PSRCAT (no licence), Kalshi API terms, `xex` (no lawful public source), `pic_shellcode` (no analyzer engine).

## Evidence and safety rules
- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets and environment samples distinct.
- Unknown-license samples do not count as eligible real-world qualification or training.
- Parser agreement is not vulnerability ground truth.
- Never execute acquired targets or load them as modules; static parsing and bounded analysis only.
- Never weaken tests to obtain green CI.
- Never merge, deploy, force-push, delete data or start billable infrastructure without explicit authorization.
- Do not infer TRL 8 or production readiness from feature counts, corpus size or CI alone.
