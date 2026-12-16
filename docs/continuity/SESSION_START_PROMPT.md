# Fresh Session Start Prompt — Morrow

Continue engineering in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Verified checkpoint — 2026-12-16

- Main SHA: `0022fb16cf39a60c79e79dd8fbd93072e58bd0ad`.
- PR #84 adds BTF map definition/map-in-map extraction.
- PR #91 adds conservative structural-subset CO-RE target-BTF resolution.
- PR #92 adds CO-RE field/type/enum/bitfield regression coverage.
- Main CI `49765920281` failed only the pointer TYPE_SIZE test expectation on Python 3.10/3.11/3.12: resolver correctly reports `target_pointer_size_required` when no pointer width is supplied.
- PR #93 is a test-only correction, head `069ed3adcdb70723fa5e67f479d7b79b2bc621a9`; CI `49848966703` was in progress at last check.
- Ground-truth PR #93 run `49848966568` passed PE/ELF/Mach-O; iOS run `49848966514` was in progress at Simulator boot.
- Previous PR #83 full CI passed with 2,043 passed, 19 skipped and 129 subtests per Python version; native builds, ground-truth qualification, Windows containment and Rust/C passed.
- Typed ledger remains 222 rows / 5 of 45 qualified. eBPF remains unqualified: six unknown-license candidates, one source family, zero eligible real-world and zero compiled-upstream samples.
- No formal TRL assigned. Fine-tuning disabled pending adjudicated vulnerability labels and leakage-resistant evaluation.

## Immediate work

1. Poll PR #93 CI to completion; inspect test logs and all required jobs; verify merge and post-merge main CI.
2. Build differential CO-RE fixtures and compare supported relocation classes with pinned bpftool/libbpf outputs.
3. Add bounded static abstract interpretation and ELF symbol/BPF-to-BPF call graph resolution.
4. Acquire licensed upstream EM_BPF objects from at least three independent source families.
5. Resolve Assemblage ELF access, alloy structural identity and reproducible performance baseline without cloud spend.

## Constraints

- Morrow is not Reverse Forge.
- Never execute acquired target binaries or load them as modules; static parsing only.
- Keep evidence classes and licensing/provenance distinct.
- Unknown-license samples excluded from eligible qualification/training.
- Parser agreement is not vulnerability ground truth.
- Do not claim TRL 8 or production readiness from feature counts, sample totals or CI alone.
- Do not merge, deploy, force-push, delete data or start billable cloud resources without explicit authorization.
- At every substantial checkpoint update `STATE.json`, `NEXT_ACTIONS.md`, both continuation handoffs and append `EXECUTION_LOG.md`; update `DECISIONS.md` only for durable policy changes.
