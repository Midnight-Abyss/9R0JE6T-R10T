# eBPF Static Analysis Coverage and Evidence Gap

**Snapshot:** 2026-12-16, updated after PR #79  
**Capability:** `ebpf`  
**Status:** `existing_partial` — bounded BTF graph implementation passed full main CI; real-world evidence qualification remains blocked.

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
- BTF v1 header and type-record boundary parsing, with type-kind counts and bounded named-type summaries. PR #74 corrected the production string-table lookup to search for the actual NUL byte; the focused string-offset regression is merged.
- BTF.ext function-info, line-info and CO-RE relocation record parsing.
- Metadata hashes and feature flags for `.BTF`, `.BTF.ext`, `.maps`, `.license`, `.rodata`, `.data` and `.bss`. PR #74 also corrected `.license` termination to split on the actual NUL byte.

These are static structural checks, not a substitute for the kernel verifier.


## Latest parser regression and repair

The full CI run `49753452839` exposed two BTF parser failures on Python 3.10, 3.11 and 3.12: named BTF types were empty, and BTF.ext CO-RE section/access strings were empty. The cause was production code searching for the literal four-character escape text rather than the NUL byte in `_btf_string()`; the same issue existed in eBPF license parsing. PR #74 (`91dd7728938b279acc60ae00d4f7f585683a41cb`) corrected both sites and added a focused NUL-terminated string-offset regression. PR CI `49755487805` and post-merge main CI `49755527159` were still running at the latest snapshot; do not mark the repair fully qualified until all regression suites and Release Evidence & Provenance complete.

The repair improves string decoding only. It does not resolve BTF type graphs, map semantics, CO-RE relocations against target BTF, verifier-equivalent dataflow, or eBPF vulnerability accuracy.


## Bounded BTF type graph implementation — PRs #78/#79

The main branch now includes bounded BTF type graph decoding. Each emitted node retains its type ID, kind, name, kind-specific metadata and direct references; edges carry source ID, role, target ID, and target name/kind when the target node is emitted. Recursive STRUCT/PTR relationships remain references rather than recursive inline expansion.

Supported metadata includes INT encoding, ARRAY element/index types, STRUCT/UNION members and bitfields, ENUM/ENUM64 values, FUNC/FUNC_PROTO, VAR, DATASEC, TYPEDEF, VOLATILE, CONST, RESTRICT, DECL_TAG and TYPE_TAG. Type references are validated against the final type count. BTF kind decoding uses the full seven-bit kind field and vlen uses all 24 bits.

Resource budgets: 50,000 emitted nodes, 50,000 detailed entries per node and 200,000 total reference edges. Oversized detail arrays carry explicit count/truncation metadata. The parser fails closed when the reference budget is exceeded or a nonzero type ID exceeds the type count. Tests cover recursive type edges, arrays, bitfields, dangling IDs, signed ENUM64, a 65,536-parameter FUNC_PROTO, unknown full-width kinds and bounded enum detail expansion.

The first full CI run after PR #78 exposed a malformed legacy signed-INT test fixture. PR #79 corrected the fixture to signed encoding, zero bit offset and 32 bits for a four-byte integer. PR #79 CI run 49757606878 passed all required PR jobs. Post-merge main CI run 49757636249 passed all Python 3.10/3.11/3.12 suites (2,039 passed, 19 skipped and 129 subtests per version), Rust/C, native Linux/Windows/macOS x86_64/ARM64 builds, PE/ELF/Mach-O qualification, Windows containment and Release Evidence & Provenance.

### Remaining BTF format and semantic gaps

- Canonical typedef/qualifier chain resolution (current graph preserves direct edges).
- BTF_KIND_LOC_PARAM, BTF_KIND_LOC_PROTO and BTF_KIND_LOCSEC (kinds 20–22 in current Linux UAPI).
- BTF-described map definitions, inner-map relationships and .maps data-section decoding.
- CO-RE relocation evaluation against a separately pinned target BTF corpus.
- Verifier-relevant dataflow and kernel verifier equivalence.

## Remaining implementation gaps

1. Resolve BTF type graphs fully, including typedef/qualifier chains, struct members, enums, VAR and DATASEC relationships.
2. Decode modern BTF map definitions and map-in-map / inner-map relationships from `.maps`, BTF VAR and DATASEC metadata.
3. Evaluate CO-RE relocations against a separately pinned target BTF corpus; current output records relocation metadata but does not resolve target offsets or compatibility.
4. Extend verifier-relevant dataflow: pointer provenance, scalar ranges, stack initialization/spills, packet bounds, reference lifetimes, helper/kfunc prototypes, loops and call-depth constraints.
5. Resolve BPF-to-BPF calls against ELF symbols and construct inter-function call graphs.
6. Add coverage for atomics, packet loads, tail calls, global data, subprograms, BTF tags, kfuncs, trampoline/fentry/fexit and multi-program ELF objects.
7. Add differential checks against independent toolchains and verifier diagnostics in an isolated, non-production lab. Target programs must remain unexecuted by Morrow's acquisition and parser workflows.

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
