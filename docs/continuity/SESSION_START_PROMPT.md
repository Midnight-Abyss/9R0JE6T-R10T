# Fresh Session Start Prompt — Morrow

Continue engineering work in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Verified checkpoint — 2026-12-16

- Main SHA: `e1371c86444202d019b206384a0b851599affe6b`.
- PRs #67–#83 and docs PR #85 merged; PR #84 open for BTF map definition and map-in-map extraction.
- PR #83 CI `49760430834` passed all required PR jobs. Python 3.10/3.11/3.12 each reported 2,043 passed, 19 skipped and 129 subtests.
- Post-merge main CI `49760594313` passed Python suites, Rust/C, native Linux/Windows/macOS x86_64/ARM64, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance.
- Ground-truth run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE.
- iOS run `49760593542` passed device/Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload.
- Alloy preview `49751035226` passed at 6/45 with 60/60 parser oracles, 30 CC-BY-4.0 verified and 30 unknown-license records; preview-only, no manifest import.
- PR #84 Morrow CI `49762338690` had all non-regression jobs green and Python suites in progress; ground-truth `49762338856` passed; iOS `49762338551` in progress.

## Highest-priority next actions

1. Poll PR #84 to completion and fix any test regressions.
2. Decode BTF map definitions, key/value types and sizes, and inner-map relationships; compare with bpftool.
3. Implement CO-RE resolution against pinned target BTF.
4. Acquire at least ten licensed EM_BPF upstream binaries across three independent source families; verify per-file SPDX, immutable revisions, build recipe, hashes and readelf/llvm-objdump/bpftool agreement.
5. Resolve Assemblage ELF `HF_TOKEN` without changing pinned source revision/hash.
6. Implement spglib-backed alloy structural identity and establish reproducible 1/2/4 worker performance baselines without new cloud spend.
7. Define adjudicated vulnerability labels, independent positive/negative oracles, negative controls and lineage-aware splits before fine-tuning.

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
