# Fresh Session Start Prompt — Morrow

Continue engineering in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Live checkpoint — 2026-12-16
- Main: `5232a162f86456e881eaee1afa8097498ddddb64`.
- PR #93 merged as `e4d362b243ce72d2402638c47ec4a0e51d7a58b7`.
- Main hardened CI `49856111341` passed: Python 3.10/3.11/3.12 each 2,048 passed, 19 skipped, 129 subtests; Rust/C, packaging, native builds, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance passed.
- Ground-truth `49857324488` passed PE/ELF/Mach-O; iOS `49857324403` passed device and Simulator ARM64.
- PR #95 is open at `91e7cd4fba5879f5e360d3ef6d67d5bd1590fd19`; it fixes CO-RE ambiguity/truncation semantics. CI `49860447364`, ground-truth `49860447187`, iOS `49860447157` are in progress. No merge authorization.

## Current implementation
- Bounded BTF graph/location metadata and canonical aliases.
- Static BTF map definition and map-in-map extraction.
- Conservative structural-subset target-BTF CO-RE resolver, not libbpf/kernel equivalence.
- Pointer TYPE_SIZE requires explicit pointer size; bitfield left-shift requires explicit target byte order.
- PR #95 ensures ambiguous or truncated type indexes remain unresolved rather than being reported as false.

## Continue
1. Read root `AGENTS.md`, root `CONTINUE_HERE.md`, and all files in `docs/continuity/`.
2. Refresh branch/PR/workflow/review/artifact state; do not trust dated snapshots blindly.
3. Finish PR #95 validation and inspect logs; no merge without explicit user authorization.
4. Continue independent CO-RE differential oracle work, bounded abstract-state analysis, ELF call graph and licensed upstream eBPF evidence.
5. Update `STATE.json`, `NEXT_ACTIONS.md`, both handoffs and append `EXECUTION_LOG.md` after each substantial checkpoint.

## Non-negotiable constraints
- Never execute acquired binaries, load BPF programs, attach, test-run or invoke target-controlled code.
- Preserve provenance, hashes, per-file licenses and evidence-class separation.
- Unknown-license and generated-fixture samples do not qualify as real-world corpus.
- Parser agreement is not vulnerability ground truth; no formal TRL is assigned; fine-tuning remains disabled.
- No merge, deploy, force-push, destructive action or billable cloud resource without explicit authorization.
