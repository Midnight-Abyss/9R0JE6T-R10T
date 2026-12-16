# eBPF Static Analysis Coverage and Evidence Gap

**Snapshot:** 2026-12-16, updated after PR #93 and PR #95 validation pending  
**Capability:** `ebpf`  
**Status:** `existing_partial` — bounded BTF graph, location metadata, alias resolution, map-definition extraction and conservative target-BTF CO-RE relocation resolution merged; PR #93 pointer-size expectation correction is merged and post-merge CI passed; PR #95 hardens ambiguous/truncated target-type resolution with CI pending; real-world evidence qualification remains blocked.

## Objective

Build a defensible static-analysis path for Linux eBPF ELF objects, including instruction semantics, helper/kfunc references, BTF metadata, map definitions, CO-RE relocations and verifier-relevant constraints. The analyzer must never load a target into the kernel, attach a program, or execute it.

## Implemented in the current analysis branch

- ELF EM_BPF container recognition through `ELFAnalyzer`.
- Little-endian and big-endian instruction decoding.
- ALU/ALU64, JMP/JMP32 operation classification and 64-bit immediate-pair handling.
- Pseudo-source classification for map FDs, map values, BTF IDs, functions and map indices.
- Helper, BPF-to-BPF and kfunc call classification.
- Branch-target validation, bounded control-flow edges and unreachable instruction-slot reporting.
- Frame-pointer stack access range checks against the conventional `[-512, 0]` BPF stack window.
- BTF v1 header and type-record parsing with bounded type graph nodes, kind-specific metadata and validated references. Includes STRUCT/UNION members and bitfields, INT, ARRAY, ENUM/ENUM64, FUNC/FUNC_PROTO, VAR, DATASEC, qualifiers/tags and canonical alias chains. PRs #78/#79 added graph budgets and regression coverage.
- BTF.ext function-info, line-info and CO-RE relocation record parsing; BTF_KIND_LOC_PARAM/LOC_PROTO/LOCSEC (20–22) with flag decoding and big-endian fixtures.
- Static BTF .maps DATASEC -> VAR -> STRUCT map extraction; __uint map configuration, __type key/value types/sizes and __array inner-map candidates (PR #84).
- Metadata hashes and feature flags for `.BTF`, `.BTF.ext`, `.maps`, `.license`, `.rodata`, `.data` and `.bss`. PR #74 also corrected `.license` termination to split on the actual NUL byte.

These are static structural checks, not a substitute for the kernel verifier.


## Latest parser regression and repair

The full CI run `49753452839` exposed two BTF parser failures on Python 3.10, 3.11 and 3.12: named BTF types and BTF.ext CO-RE section/access strings were empty. PR #74 corrected NUL-terminated string handling in BTF and eBPF license parsing. PR #74 post-merge main CI run `49755527159` passed all Python versions, Rust/C, native builds, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance.

Subsequent PR #78/#79 added the bounded BTF type graph and tests; PR #83 added location kinds 20–22 and canonical alias resolution. Their full PR and post-merge main CI passed (2,043 passed, 19 skipped, 129 subtests per Python version).


## Location metadata and canonical alias resolution — PR #83

PR #83 adds support for current Linux UAPI BTF kinds 20–22:

- LOC_PARAM: bounded 32-bit value words, known flag names and unknown flag-bit reporting.
- LOC_PROTO: location-parameter type-ID arrays and graph edges.
- LOCSEC: function type, location-prototype type and offset records with graph edges.

It also resolves TYPEDEF, VOLATILE, CONST, RESTRICT and TYPE_TAG chains to terminal type IDs. Cycle, void and target-not-emitted states are explicit. Big-endian LOC_PARAM parsing is covered by a fixture.

PR #83 CI run 49760430834 and post-merge main CI run 49760594313 passed fully. Each Python version reported 2,043 passed, 19 skipped and 129 subtests; main also passed native builds, real-binary qualification, Windows containment and Release Evidence & Provenance.



## BTF map definition extraction — PR #84 (merged; corrected CI pending)

PR #84 adds a static extractor for modern BTF-described maps. It follows BTF DATASEC .maps entries through VAR to STRUCT definitions; decodes __uint pointer-to-array fields such as type, max_entries, map_flags, pinning, numa_node and map_extra; resolves __type key/value types and sizes; and recognizes __array values arrays containing pointers to inner-map structs. It retains member bit offsets, variable linkage, section offsets/sizes and validates DATASEC bounds against ELF .maps bytes. Missing BTF, absent DATASEC, missing section bytes, truncated graph and unresolved structures produce explicit non-complete states.

Tests cover HASH map definitions, key/value type sizes, max_entries, ARRAY_OF_MAPS inner-map candidates and section-size/bounds mismatch. Initial PR #84 Morrow CI run 49762338690 failed one assertion because the expected inner-map descriptor omitted the BTF-derived STRUCT size_bytes=4. The fixture expectation was corrected in commit 6e6f882190fd349bae2040ae85d7561d067a826b. Corrected PR CI 49763344599 is in progress (Python suites running; macOS x86_64/Mach-O queued); post-merge main CI 49763384607 is in progress (Python suites running; macOS ARM64 active; macOS x86_64/Mach-O queued). Corrected ground-truth run 49763344440 passed PE/ELF/Mach-O; main run 49763384886 passed Linux/Windows but macOS was cancelled. Corrected iOS PR run 49763344722 was in progress at simulator boot; main run 49763384705 was cancelled. Do not mark the map slice fully qualified until corrected PR and main CI complete.



## CO-RE target-BTF relocation resolution — PRs #91/#92

PR #91 adds a conservative structural-subset resolver for parsed local and target BTF graphs. It matches named types (including flavor-suffixed names), FWD-to-STRUCT/UNION candidates and bounded anonymous candidates; resolves field paths through members, pointers and arrays; evaluates field existence, byte offset, byte size, signedness, bitfield shifts, type existence/size/matches/IDs and enum value/existence relocations. Pointer TYPE_SIZE requires an explicit 4- or 8-byte pointer-size input. Bitfield left-shift computation requires explicit target byte order. Missing, ambiguous, truncated and unsupported cases remain explicit unresolved results.

PR #92 adds regression coverage for field/type/enum/bitfield behavior. The resolver reports `matching_mode=conservative_structural_subset`; it is not claimed to implement every libbpf/kernel matching nuance and is not equivalent to kernel verifier validation.

### CI correction in progress

Main push run `49765920281` failed the same test assertion on Python 3.10/3.11/3.12: the test expected `target_type_size_unavailable`, while the resolver correctly reports `target_pointer_size_required` for pointer TYPE_SIZE without an explicit pointer width. PR #93 changes only that test expectation; no resolver behavior was changed. PR #93 CI run `49848966703` passed all required jobs; Python 3.10/3.11/3.12 each reported 2,048 passed, 19 skipped and 129 subtests. Ground-truth run `49848966568` passed PE/ELF/Mach-O. iOS run `49848966514` passed device/Simulator ARM64, Swift API integration and artifact upload. Pull-request Release Evidence & Provenance was skipped by workflow design. PR #93 remains open; no post-merge main validation is claimed.



## CO-RE ambiguity and truncated target-index handling — PR #95 (validation pending)

Review of the merged resolver identified a false-negative risk: `find_target_type` can report `ambiguous_target_type`, but the `TYPE_EXISTS` and `TYPE_MATCHES` branches previously converted every no-candidate result except graph truncation into a resolved false. This incorrectly treated ambiguity as definitive absence. In addition, an emitted candidate could appear unique even when the BTF type-node index omitted later type IDs.

PR #95 changes the contract:

- A target index is incomplete when emitted graph nodes are fewer than the declared BTF type count. In that case matching remains unresolved with `target_type_graph_truncated`.
- `TYPE_EXISTS` and `TYPE_MATCHES` resolve false only for definitive `target_type_not_found`.
- Ambiguous matches and incomplete indexes remain unresolved; detail-only truncation is not conflated with missing type nodes.
- Regression tests cover duplicate exact-name target types, truncated target indexes and definitive absence.

PR #95 head `91e7cd4fba5879f5e360d3ef6d67d5bd1590fd19`; hardened CI `49860447364`, ground-truth `49860447187` and iOS `49860447157` were in progress at the latest checkpoint. No merge or validation claim is made. Static metadata analysis only; no BPF program is loaded, attached, verified in-kernel or executed.

## Remaining implementation gaps

1. Differentially validate the conservative CO-RE resolver against pinned bpftool/libbpf oracles; expand ambiguous, truncated, anonymous, FWD, nested-array and relocation-kind edge cases. Do not claim kernel/libbpf equivalence.
2. Implement bounded verifier-relevant abstract interpretation: register classes, pointer provenance, scalar ranges, stack initialization/spills, packet/map bounds, reference lifetimes, helper/kfunc prototypes, loops and call-depth constraints. pointer provenance, scalar ranges, stack initialization/spills, packet bounds, reference lifetimes, helper/kfunc prototypes, loops and call-depth constraints.
3. Resolve BPF-to-BPF calls against ELF symbols and construct inter-function call graphs.
4. Add coverage for atomics, packet loads, tail calls, global data, subprograms, kfuncs, trampoline/fentry/fexit and multi-program ELF objects.
5. Acquire at least ten eligible Linux EM_BPF objects across three independent, licensed source families.
6. Add differential checks against independent toolchains and verifier diagnostics in an isolated, non-production lab. Target programs must remain unexecuted by Morrow's acquisition and parser workflows.

## Current evidence gap

The 45×10 matrix tracks three raw EM_BPF ELF objects and ten generated fixtures. The typed evidence ledger currently contains six eBPF candidate records from one repository, but all six have unknown license status and no current-revision analysis/oracle evidence. Some candidates are Solana SBPF artifacts rather than Linux EM_BPF. None of these rows currently qualifies as eligible real-world eBPF evidence.

The typed policy requires at least ten distinct eligible samples, three independent source families, verified licensing, current-revision analysis and independent oracle checks. Do not count unknown-license candidates, fixtures or SBPF objects as Linux eBPF qualification evidence.

## Acquisition plan

Candidate source families to review and pin:

- [cilium/ebpf](https://github.com/cilium/ebpf) — MIT-licensed Go library and BPF test corpus.
- [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap) — BSD-licensed libbpf examples and build recipes.
- [Linux kernel BPF selftests](https://github.com/torvalds/linux/tree/master/tools/testing/selftests/bpf) — per-file SPDX review required; source family is GPL/BSD mixed, so select only files with explicit eligible licensing.
- [aya](https://github.com/aya-rs/aya) — Rust eBPF examples; verify each selected crate's license and build recipe.

Acquisition gates:

- Pin immutable repository commits and source file paths.
- Verify per-file SPDX identifiers and applicable repository license text; retain license hashes and attribution.
- Build reproducibly with pinned Clang/LLVM or Rust/BPF linker versions and exact commands.
- Require at least ten distinct EM_BPF outputs across at least three independent source families.
- Record source hash, build recipe, toolchain, output hash, Morrow analysis revision and parent lineage.
- Require Morrow parser success plus independent `readelf`, `llvm-objdump` and, where applicable, `bpftool btf dump` agreement.
- Keep all acquired outputs static-only. No `bpf()` load, attach, test-run or execution is permitted in this pipeline.

## References

- [Linux eBPF instruction set](https://docs.kernel.org/bpf/instruction-set.html)
- [Linux BTF documentation](https://docs.kernel.org/bpf/btf.html)
- [LLVM BPF relocation documentation](https://docs.kernel.org/bpf/llvm_reloc.html)

## Acceptance statement

The current branch improves static parsing and metadata extraction, but the eBPF capability remains partial and unqualified. Do not claim BTF-complete reverse engineering, kernel-verifier equivalence, CO-RE resolution, or vulnerability-detection accuracy until the gaps and evidence gates above are closed.
