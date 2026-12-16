# eBPF Static Analysis Coverage and Evidence Gap

**Snapshot:** 2026-12-16  
**Capability:** `ebpf`  
**Status:** `existing_partial` — implementation expanded; evidence qualification remains blocked.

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
- BTF v1 header and type-record boundary parsing, with type-kind counts and bounded named-type summaries.
- BTF.ext function-info, line-info and CO-RE relocation record parsing.
- Metadata hashes and feature flags for `.BTF`, `.BTF.ext`, `.maps`, `.license`, `.rodata`, `.data` and `.bss`.

These are static structural checks, not a substitute for the kernel verifier.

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
