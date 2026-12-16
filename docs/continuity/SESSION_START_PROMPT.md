# Fresh Session Start Prompt — Morrow

Continue engineering work in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Verified checkpoint — 2026-12-16

- Main SHA: `5169f6d67ea1b11f0083b173478c6f3e8b4b5737`.
- PRs #67–#85 and #87 merged; PR #84 adds BTF map definition and map-in-map extraction.
- PR #83 CI `49760430834` and post-merge main CI `49760594313` passed fully: 2,043 passed, 19 skipped and 129 subtests per Python version; native builds, PE/ELF/Mach-O, containment and Release Evidence & Provenance passed.
- PR #84 previous run `49762338690` failed one assertion because the expected inner-map type descriptor omitted size_bytes=4; fixture corrected at `6e6f882190fd349bae2040ae85d7561d067a826b`. Corrected PR CI `49763344599` pending and main CI `49763384607` queued.
- Ground-truth previous run `49762338856` passed Linux ELF, macOS Mach-O and Windows PE; corrected rerun `49763344440` in progress and main rerun `49763384886` queued.
- iOS previous main run `49760593542` passed all stages; corrected PR rerun `49763344722` pending and main rerun `49763384705` pending.
- Alloy preview `49751035226` passed at 6/45 with 60/60 parser oracles, 30 CC-BY-4.0 verified and 30 unknown-license records; preview-only, no manifest import.

## Highest-priority next actions

1. Poll PR #84 corrected and post-merge main CI to completion; fix any remaining map extraction regressions.
2. Complete CO-RE resolution against pinned target BTF.
3. Acquire at least ten licensed EM_BPF upstream binaries across three independent source families; verify per-file SPDX, immutable revisions, build recipe, hashes and readelf/llvm-objdump/bpftool agreement.
4. Resolve Assemblage ELF `HF_TOKEN` without changing pinned source revision/hash.
5. Implement spglib-backed alloy structural identity and establish reproducible 1/2/4 worker performance baselines without new cloud spend.
6. Define adjudicated vulnerability labels, independent positive/negative oracles, negative controls and lineage-aware splits before fine-tuning.

## Non-negotiable rules

- Morrow is not Reverse Forge. Do not reuse old checkout paths without verifying repository identity.
- Do not modify excluded, forked or private projects.
- Never execute acquired target binaries or load them as modules; static parsing only.
- Keep evidence classes distinct; fixtures do not count as upstream samples.
- Unknown-license samples are excluded from eligible real-world qualification and training.
- Parser agreement is not vulnerability ground truth.
- Do not claim TRL 8 or production readiness from feature counts, sample totals or CI alone.
- Do not merge, deploy, force-push, delete data or start billable cloud resources without explicit authorization.
- At every substantial checkpoint update `STATE.json`, `NEXT_ACTIONS.md`, both continuation handoffs and append `EXECUTION_LOG.md`; update `DECISIONS.md` only for durable policy changes.
