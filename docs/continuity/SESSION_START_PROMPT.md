# Fresh Session Start Prompt — Morrow

Continue engineering work in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Verified checkpoint — 2026-12-16

- Main SHA: `ce6fb3a1e52e6a87b4aa845abf007bca528cfaf6`.
- PRs #67–#83 merged. No open PRs at the latest refresh.
- Typed evidence: 222 rows, 5/45 qualified; 45×10 aggregate: 533 domain-appropriate units.
- Live alloy preview run `49751035226` passed: 60 records, 60/60 oracles, 30 CC-BY-4.0 verified, 30 unknown-license, 20 structure records, three source families, 6/45 preview qualified. Artifact `16976743894`; no manifest import.
- Ground-truth run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE.
- Previous iOS run `49753452854` passed device/Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload. Fresh main rerun `49760593542` was still running.
- Prior full main CI run `49757636249` passed 2,039 tests, 19 skipped and 129 subtests on each Python version; native builds, PE/ELF/Mach-O, containment and Release Evidence & Provenance passed.
- PR #83 adds BTF_KIND_LOC_PARAM/LOC_PROTO/LOCSEC, location flag decoding, big-endian parsing and canonical TYPEDEF/VOLATILE/CONST/RESTRICT/TYPE_TAG resolution.
- PR #83 CI `49760430834` and post-merge main CI `49760594313` were still running; all non-regression jobs passed, full Python suites pending.

## Highest-priority next actions

1. Poll PR #83 and post-merge main CI to completion.
2. Decode BTF map definitions and inner-map relationships, then resolve CO-RE against pinned target BTF.
3. Acquire at least ten licensed EM_BPF upstream binaries across three independent source families; verify per-file SPDX, immutable revisions, build recipe, binary hashes, and readelf/llvm-objdump/bpftool agreement.
4. Resolve Assemblage ELF `HF_TOKEN` without changing the pinned source revision/hash.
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
