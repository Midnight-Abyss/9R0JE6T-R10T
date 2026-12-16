# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-16  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Verified main SHA:** `5232a162f86456e881eaee1afa8097498ddddb64`  
**Latest merged engineering PR:** #93 — CO-RE pointer TYPE_SIZE regression expectation correction  
**Active PR:** #95 — fail closed on ambiguous and truncated CO-RE target type indexes; CI in progress  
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
- PR #84: static BTF `.maps` DATASEC → VAR → STRUCT extraction, `__uint` config, `__type` key/value metadata and `__array` inner-map candidates.
- PR #91/#92: conservative structural-subset CO-RE resolution against separately parsed target BTF for field, type, enum and bitfield relocation classes.
- PR #93: pointer TYPE_SIZE requires explicit pointer width; incorrect regression expectation corrected and merged.
- BTF graph/location support includes bounded references, STRUCT/UNION members, INT/ARRAY/ENUM/ENUM64, FUNC/FUNC_PROTO, VAR/DATASEC, LOC_PARAM/LOC_PROTO/LOCSEC and canonical alias/qualifier chains.
- Main hardened CI run `49856111341` passed: 2,048 passed, 19 skipped and 129 subtests per Python version; native builds, packaging, Rust/C, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance passed. Ground-truth `49857324488` and iOS `49857324403` passed.
- PR #95 hardens ambiguous/truncated target type handling. Head `91e7cd4fba5879f5e360d3ef6d67d5bd1590fd19`; full CI `49860447364`, ground-truth `49860447187`, iOS `49860447157` in progress at this snapshot.

## Next actions
1. Validate PR #95 all the way through Python 3.10/3.11/3.12, native builds, ground-truth and iOS. Do not merge without explicit authorization.
2. Differentially validate CO-RE against pinned bpftool/libbpf versions and independent fixtures.
3. Implement bounded eBPF abstract-state analysis and ELF symbol/BPF-to-BPF call-graph resolution.
4. Acquire at least ten eligible licensed EM_BPF outputs across three independent source families.
5. Resolve Assemblage ELF token gate, alloy structural identity and reproducible performance baselines without new cloud spend.
6. Define adjudicated vulnerability labels, independent oracles, negative controls and lineage-aware splits before fine-tuning.

## Evidence and safety rules
- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets and environment samples distinct.
- Unknown-license samples do not count as eligible real-world qualification or training.
- Parser agreement is not vulnerability ground truth.
- Never execute acquired targets or load them as modules; static parsing and bounded analysis only.
- Never weaken tests to obtain green CI.
- Never merge, deploy, force-push, delete data or start billable infrastructure without explicit authorization.
- Do not infer TRL 8 or production readiness from feature counts, corpus size or CI alone.
