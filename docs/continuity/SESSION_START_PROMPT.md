# Fresh Session Start Prompt — Morrow

Continue engineering work in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Verified checkpoint — 2026-12-16

- Main SHA: `4e341204e5bf4950cc020d5ca910875665be08ec`.
- PRs #67–#81 merged. No open PRs at the latest refresh.
- Typed evidence: 222 rows, 5/45 qualified; 45×10 aggregate: 533 domain-appropriate units.
- Live alloy preview run `49751035226` passed: 60 records, 60/60 oracles, 30 CC-BY-4.0 verified, 30 unknown-license, 20 structure records, three source families, 6/45 preview qualified. Artifact `16976743894`; no manifest import.
- Ground-truth run `49755527055` passed Linux ELF, macOS Mach-O and Windows PE. PR79 rerun `49757636189` was still running.
- iOS run `49753452854` passed device/Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload. PR79 rerun `49757636023` was still in progress.
- PR #74 full main CI passed: 2,033 passed, 19 skipped and 129 subtests per Python version; Release Evidence & Provenance passed.
- PR #78 added bounded BTF graph parsing; PR #79 corrected the malformed signed-INT fixture and added graph, bitfield, ENUM64, dangling-reference, vlen and truncation tests.
- PR #79 CI `49757606878` and post-merge main CI `49757636249` were still running. All completed jobs were green; full Python regression suites and macOS x86_64 native build remained pending.

## Highest-priority next actions

1. Poll PR #79 and post-merge main CI to completion.
2. Implement canonical typedef/qualifier chains, BTF map and inner-map relationships, and BTF location kinds 20–22.
3. Acquire at least ten licensed EM_BPF upstream binaries across three independent source families; verify per-file SPDX, immutable revisions, build recipe, binary hashes, and readelf/llvm-objdump/bpftool agreement.
4. Implement CO-RE resolution against a pinned target BTF corpus.
5. Resolve Assemblage ELF `HF_TOKEN`, implement spglib-backed alloy structural identity and establish reproducible 1/2/4 worker performance baselines without new cloud spend.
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
