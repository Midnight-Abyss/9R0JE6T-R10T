## 2026-12-18 — PR #99: licensed eBPF corpus, ELF pin fix and 7/45 qualification

- **Main before PR #99:** `d794dcc` (PR #96 CO-RE enum fix + `scripts/core_oracle/`, PR #97 perf baseline, PR #98 sourcing plan + licensed UF2 corpus all merged).
- **PR #99:** `feat/ebpf-licensed-corpus-20261218`, head `abe8bcea0c771d330a27df43e48e14a7d3eb718d`; commits `ea38831b`, `c507726`, `a5a30bf`, `abe8bce`. Open, mergeable, CI in progress at this checkpoint (19 checks passing, remainder pending); merge is the user's call.
- **eBPF analyzer fix:** real `clang -target bpf` objects emit section `license` (no dot); `EBPFAnalyzer.analyze_elf` only checked `.license`, so `bpf_license` was always `None`. Now accepts both names; regression tests in `tests/test_ebpf_engine.py`.
- **Licensed eBPF corpus (NQ-031 closed):** `scripts/acquire_licensed_ebpf_corpus.py` + tests; pinned `cilium/ebpf@6f2b5e56` (MIT), `libbpf/libbpf-bootstrap@ac021d82` (BSD-3-Clause), `aya-rs/aya@8b8137b7` (Apache-2.0); deterministic double `clang -O2 -g -target bpf` build (byte-identical required); oracles `readelf`, `llvm-objdump`, `bpftool` agree on all 15. Manifest `training_data/manifests/ebpf_upstream_corpus.json` (15 objects, 15 distinct SHA-256, 3 families, `analysis_revision` `ea38831b2f47d5186bff4cea1f6d9c5b1ad9783d`). Detected licences: `Dual MIT/GPL` (5), `GPL` (8), `Dual BSD/GPL` (2). `scripts/merge_ebpf_corpus_preview.py` preview audited and imported into both ledgers; `ebpf` ready (15 eligible, 3 families, 15 analyzed, 15 oracle-agreed).
- **ELF pin fix + reanalysis (NQ-006 closed):** Assemblage HF dataset revision `75927b9d...` now 404s; repinned to `0d6f0c57891f09ca21c4840f420ec450959ff7e0` with verified `index.jsonl` SHA-256 `2107bc85ba56a479435523cbb09be80094c48565117f3660d4b36efcced10f3c`. All 10 target repos/commits/licences still present. Sandbox reanalysis at `a5a30bf688abda485238aad9fe8cf510de50b340`: 10/10 downloaded, hash-matched, analyzed, 0 failed; fresh `file(1)` and `readelf -h` oracles agree. Added `scripts/apply_assemblage_elf_reanalysis.py` + tests; applied to `scope_evidence_v2.json`; `elf` now ready (10 eligible, 10 families, 10 analyzed at `a5a30bf`, 10 oracle-agreed).
- **Typed ledger:** 45 domains, 237 rows: 160 upstream_binary, 49 generated_fixture, 15 reproducible_build, 10 compiled_upstream_source, 3 environment_sample. Audit: `ok: true`, 7/45 ready (`pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf`), 38 pending, `errors: []`; jsonschema 0 errors.
- **Local validation:** `python -m pytest tests/test_ebpf_engine.py tests/test_acquire_licensed_ebpf_corpus.py tests/test_merge_ebpf_corpus_preview.py tests/test_apply_assemblage_elf_reanalysis.py tests/test_audit_scope_evidence.py -q` -> 79 passed (Python 3.13). `test_reanalyze_assemblage_elf.py` collects only with `zstandard` installed (present on CI, absent locally).
- **Cloud:** sandbox `i-022093c0306a1e251` running with explicit user approval; used for static compilation/analysis only (clang/bpftool/readelf/objdump). No target was loaded, attached, flashed, tested or executed.
- **Still open:** UF2 corpus imported? no — 12 images but only 2 organisations (micro:bit/pico-sdk third organisation needed); 38 pending domains (owner-gated: Gaia CC BY-NC, ATNF no licence, Kalshi terms, XEX no lawful source, pic_shellcode no engine).
- **Next:** confirm PR #99 CI green; add third UF2 organisation and import UF2 evidence; acquire DTB (dtc oracle), Intel HEX + SREC (objcopy oracle), Unicode formal vectors, COD/OQMD dataset evidence, wasm pinned revisions.

## 2026-12-16 — PR #95 CO-RE ambiguity/truncation hardening opened; continuity reconciled

- **Live repository:** main `5232a162f86456e881eaee1afa8097498ddddb64`; PR #93 merged as `e4d362b243ce72d2402638c47ec4a0e51d7a58b7`. Prior continuation files were stale and incorrectly still described PR #93 as open.
- **Post-merge main CI:** run `49856111341` passed. Python 3.10/3.11/3.12 each reported 2,048 passed, 19 skipped and 129 subtests. Rust/C, clean wheel/sdist, Linux/Windows/macOS native builds, PE/ELF/Mach-O, Windows worker containment and Release Evidence & Provenance passed.
- **Ground truth/iOS:** ground-truth runs `49856111390` and `49857324488` passed Linux ELF, macOS Mach-O and Windows PE. iOS run `49857324403` passed device and Simulator ARM64.
- **Reconnaissance finding:** CO-RE `find_target_type` can return `ambiguous_target_type`, but TYPE_EXISTS/TYPE_MATCHES previously collapsed no-target results into resolved false. Also, a visible candidate could appear unique despite omitted target type nodes. Detail-only truncation is separately represented and should not be treated as missing type nodes.
- **PR #95:** branch `fix/core-ambiguous-target-resolution-20261216`; PR URL https://github.com/Midnight-Abyss/Morrow/pull/95; head `91e7cd4fba5879f5e360d3ef6d67d5bd1590fd19`. Changes: fail closed if emitted node count is below declared type count; TYPE_EXISTS/TYPE_MATCHES resolve false only for definitive `target_type_not_found`; ambiguous/incomplete states remain unresolved. Three tests cover duplicate exact-name target types, truncated target indexes and definitive absence.
- **PR #95 validation:** CI run `49860447364`, ground-truth `49860447187` and iOS `49860447157` were in progress at latest inspection. Do not claim completion until all jobs/logs are inspected. Do not merge without explicit user authorization.
- **Continuity:** refreshed root `CONTINUE_HERE.md`, `STATE.json`, `NEXT_ACTIONS.md`, both handoffs, session prompt, eBPF gap and TRL baseline; added decision D-020. The PR branch contains these documentation updates.
- **Evidence/readiness:** unchanged 222 typed rows, 5/45 qualified; eBPF six unknown-license candidates from one source family, zero eligible real-world and zero compiled-upstream samples. No formal TRL; fine-tuning remains disabled.
- **Next:** complete PR #95 CI/ground-truth/iOS validation, inspect exact failures if any, then continue NQ-037 differential CO-RE oracle work. No target BPF program was loaded, attached, verified in-kernel or executed.

## 2026-12-16 — PR #93 iOS qualification passed

- **iOS run:** `49848966514` completed successfully: device and Simulator ARM64 static libraries, simulator boot, archive/exported C ABI checks, XCFramework assembly, Swift API integration tests and artifact upload all passed.
- **PR #93 status:** full CI `49848966703`, ground-truth `49848966568` and iOS `49848966514` all passed. PR #93 remains open; no merge was performed and no post-merge main CI is claimed.
- **Docs:** refreshed state, next-action queue, both continuation handoffs, session-start prompt, eBPF gap and TRL baseline to record the iOS success. Documentation PR #94 remains open and its own iOS workflow is running.
- **Next:** obtain explicit merge authorization for PR #93; after merge, verify main CI and update continuity. Continue with independent CO-RE differential oracles, bounded abstract-state analysis and licensed upstream eBPF acquisition.

## 2026-12-16 — PR #93 CI passed; iOS qualification still running

- **PR #93:** run `49848966703` completed successfully. Python 3.10/3.11/3.12 each reported 2,048 passed, 19 skipped, 129 subtests. Clean wheel/sdist checks, Rust/C, Linux/Windows/macOS native builds, PE/ELF/Mach-O real-binary qualification and Windows worker containment passed. Release Evidence & Provenance was skipped for pull_request events by workflow design.
- **Ground truth:** run `49848966568` passed Linux ELF, macOS Mach-O and Windows PE.
- **iOS:** run `49848966514` passed device/Simulator static libraries, simulator boot, archive/ABI verification and XCFramework assembly; Swift API integration tests were still in progress at latest check, with artifact staging/upload pending.
- **PR state:** PR #93 remains open at head `069ed3adcdb70723fa5e67f479d7b79b2bc621a9`. No merge was performed. Post-merge main CI is therefore not available.
- **Documentation:** updated the eBPF gap, TRL baseline, machine state, next-action queue, root and docs handoffs, session-start prompt and this append-only log on branch `docs/core-resolution-ci-checkpoint-20261216`. Documentation branch remains unmerged.
- **Next:** complete iOS Swift API integration and artifact upload; obtain explicit merge authorization before merging PR #93; then verify post-merge main CI. Continue CO-RE differential validation against pinned bpftool/libbpf, followed by bounded abstract-state analysis and ELF symbol/call graph resolution.

## 2026-12-16 — CO-RE target-BTF resolver and CI correction checkpoint

- **Main inspected:** `0022fb16cf39a60c79e79dd8fbd93072e58bd0ad`; PR #84, #91 and #92 are merged.
- **PR #84:** BTF DATASEC .maps -> VAR -> STRUCT extraction; __uint configuration fields, __type key/value type metadata, __array inner-map candidates and section-bound validation.
- **PR #91/#92:** conservative structural-subset CO-RE resolution against a separately parsed target BTF. Supported relocation families include field byte offset/size/existence/signedness, bitfield shifts, type IDs/existence/size/matches and enum value/existence. Explicit pointer-size and target-byteorder inputs are required where appropriate. Tests cover field/type/enum/bitfield behavior.
- **CI finding:** main run `49765920281` failed one assertion on Python 3.10/3.11/3.12. The test expected `target_type_size_unavailable`, but resolver correctly returned `target_pointer_size_required` for pointer TYPE_SIZE without explicit pointer width. Each suite otherwise reported 2,047 passed, 19 skipped and 129 subtests; non-Python native, packaging, PE/ELF/Mach-O and Windows containment jobs passed. iOS and ground-truth main workflows passed.
- **Repair:** created PR #93, head `069ed3adcdb70723fa5e67f479d7b79b2bc621a9`, changing only the expected reason string. Resolver implementation was not modified. PR CI run `49848966703` was in progress at last check; ground-truth `49848966568` passed PE/ELF/Mach-O; iOS `49848966514` was in progress at Simulator boot.
- **Documentation:** refreshed `STATE.json`, `NEXT_ACTIONS.md`, root and docs continuation handoffs, session-start prompt, eBPF gap and TRL baseline on documentation branch `docs/core-resolution-ci-checkpoint-20261216`. This documentation branch is not merged.
- **Next:** finish PR #93 validation; compare CO-RE outputs against pinned bpftool/libbpf oracles; add bounded register/pointer/scalar/stack abstract-state analysis; resolve ELF symbols and BPF-to-BPF call graph; acquire licensed upstream EM_BPF objects across three independent families.
- **Evidence/readiness unchanged:** typed ledger 222 rows / 5 of 45 qualified. eBPF has six unknown-license candidates from one source family, zero eligible real-world and zero compiled-upstream samples. No formal TRL; fine-tuning remains disabled. Do not claim kernel verifier equivalence.

## 2026-12-16 — PR #84 map extraction merged; corrected CI validation pending

- **Main:** `2f8f48361ee0d61d19ff22dccb34f01a7ea9f7b4`. PR #84 merged BTF map definitions and map-in-map relationship extraction. PR #89 refreshed state and handoffs.
- **PR #84 implementation:** static BTF .maps DATASEC -> VAR -> STRUCT extraction; __uint pointer-to-array values for map type/max_entries/flags/pinning/NUMA/map_extra; __type key/value types and sizes; direct __array values arrays of pointers to inner-map structs; map type names; variable linkage/member offsets; DATASEC/ELF section bounds; explicit partial/unavailable states when BTF/section data is missing or truncated.
- **Initial CI result:** run `49762338690` failed one assertion in `test_btf_map_in_map_definition_exposes_inner_map_candidate`. The parser correctly emitted `size_bytes: 4` for the inner-map STRUCT; the expected test object omitted this field. Corrected in commit `6e6f882190fd349bae2040ae85d7561d067a826b`.
- **Corrected PR CI:** run `49763344599` in progress; all completed non-regression jobs green, Python suites in progress and macOS x86_64/Mach-O queued.
- **Post-merge main CI:** run `49763384607` in progress; Python suites in progress, macOS ARM64 active and macOS x86_64/Mach-O queued.
- **Ground truth:** corrected PR run `49763344440` passed Linux ELF, macOS Mach-O and Windows PE. Main push run `49763384886` passed Linux ELF and Windows PE; macOS job was cancelled by a newer workflow event.
- **iOS:** previous main run `49760593542` passed device and Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload. Corrected PR rerun `49763344722` was in progress at simulator boot; main rerun `49763384705` was cancelled.
- **Evidence/readiness:** typed ledger remains 222 rows / 5 of 45 qualified; 45×10 aggregate 533 domain-appropriate units. Alloy preview remains unimported. eBPF remains unqualified: six unknown-license candidates from one source family, zero eligible real-world samples, zero compiled-upstream samples. Fine-tuning remains disabled; no formal TRL assigned.
- **Next:** verify corrected PR84 and main CI; implement CO-RE resolution against pinned target BTF; acquire licensed upstream EM_BPF objects across three source families; resolve Assemblage ELF token gate; implement spglib-backed alloy identity; measure reproducible performance without cloud spend.

## 2026-12-16 — PR #83 fully verified; PR #84 map extraction under CI

- **Main:** `e1371c86444202d019b206384a0b851599affe6b` (PR #85 continuity update merged). PR #84 remains open.
- **PR #83 CI:** run `49760430834` passed all required PR jobs. Python 3.10, 3.11 and 3.12 each: 2,043 passed, 19 skipped, 129 subtests passed. Rust/C, Linux/Windows/macOS native builds, PE/ELF/Mach-O qualification and Windows containment passed.
- **Post-merge main CI:** run `49760594313` passed all jobs, including Release Evidence & Provenance. Python 3.10/3.11/3.12 each: 2,043 passed, 19 skipped, 129 subtests passed.
- **Ground truth:** run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE.
- **iOS:** run `49760593542` passed device and Simulator ARM64 builds, simulator boot, XCFramework, Swift API integration and artifact upload.
- **PR #84 implementation:** static BTF .maps DATASEC -> VAR -> STRUCT extraction; __uint pointer-to-array values for map type/max_entries/flags/pinning/NUMA/map_extra; __type key/value types and sizes; direct __array values arrays of pointers to inner-map structs; map type names; variable linkage/member offsets; DATASEC/ELF section bounds; explicit partial/unavailable states when BTF/section data is missing or truncated.
- **PR #84 tests:** HASH map decoding, key/value sizes, max_entries, ARRAY_OF_MAPS inner-map candidate, and mismatched .maps section bounds. Morrow CI run `49762338690` had all non-regression jobs passed and Python 3.10/3.11/3.12 full suites in progress; ground-truth run `49762338856` passed; iOS run `49762338551` was in progress at Simulator boot.
- **Evidence/readiness:** typed ledger remains 222 rows / 5 of 45 qualified; 45×10 aggregate 533 domain-appropriate units. Alloy preview remains unimported. eBPF remains unqualified: six unknown-license candidates from one source family, zero eligible real-world samples, zero compiled-upstream samples. Fine-tuning remains disabled; no formal TRL assigned.
- **Next:** verify PR #84; implement CO-RE resolution against pinned target BTF; acquire licensed upstream EM_BPF objects across three source families; resolve Assemblage ELF token gate; implement spglib-backed alloy identity; measure reproducible performance without cloud spend.

## 2026-12-16 — BTF location metadata and canonical alias resolution (PR #83)

- **Main checkpoint:** `ce6fb3a1e52e6a87b4aa845abf007bca528cfaf6`. PR #83 merged location metadata kinds 20–22 and canonical typedef/qualifier resolution.
- **LOC_PARAM (kind 20):** parses bounded 32-bit value words, flags, known flag names (SIGNED, CONST, ADDR, REG, DEREF, OFFSET) and unknown flag bits.
- **LOC_PROTO (kind 21):** parses location-parameter type IDs and emits typed graph edges.
- **LOCSEC (kind 22):** parses function type ID, location-prototype type ID and offset records; emits graph edges.
- **Canonical alias resolution:** TYPEDEF, VOLATILE, CONST, RESTRICT and TYPE_TAG chains resolve to terminal type IDs with explicit self/resolved/void/cycle/missing-reference/target-not-emitted states. No recursive inline expansion.
- **Endianness:** added big-endian LOC_PARAM fixture coverage.
- **PR #83 CI:** run `49760430834` had all non-regression matrix jobs green; full Python 3.10/3.11/3.12 suites were still in progress. A pre-correction run failed only because the LOCSEC fixture expected four edges but FUNC_PROTO's void return is also represented as a type-0 edge; commit `bdad223d87057a24b89fcd21236b9628b2dee7d7` corrected expected edge count to five.
- **Post-merge main CI:** run `49760594313` was in progress; do not claim full CI passed until all Python suites and Release Evidence & Provenance complete.
- **Ground truth:** post-PR83 run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE.
- **iOS:** prior full device/Simulator ARM64 run `49753452854` passed all stages; fresh main run `49760593542` was still in progress.
- **Readiness:** typed ledger remains 222 rows / 5 of 45 qualified; eBPF remains unqualified with six unknown-license candidates from one source family, zero eligible real-world and zero compiled-upstream samples. Fine-tuning remains disabled; no formal TRL assigned.
- **Next:** verify PR83 and main CI; decode BTF map/inner-map definitions; implement CO-RE resolution against pinned target BTF; acquire licensed upstream eBPF samples from three source families; resolve Assemblage ELF token gate; implement symmetry-normalized alloy matching; measure reproducible performance without cloud spend.

## 2026-12-16 — BTF graph regression verified; PRs #78–#81 and full main CI

- **Main checkpoint:** `4e341204e5bf4950cc020d5ca910875665be08ec` (PR #81 merged). PR #78 added bounded BTF type graph decoding; PR #79 corrected the malformed signed-INT fixture and added graph regression coverage; PR #80 refreshed continuation handoffs; PR #81 advanced the machine state snapshot.
- **BTF graph implementation:** nodes and direct reference edges; STRUCT/UNION members and bitfields; INT encoding; ARRAY element/index references; ENUM/ENUM64 values; FUNC/FUNC_PROTO, VAR, DATASEC, TYPEDEF, VOLATILE, CONST, RESTRICT, DECL_TAG and TYPE_TAG references. Dangling type IDs fail closed. BTF kind field uses all seven bits and vlen uses all 24 bits.
- **Resource bounds:** 50,000 emitted nodes; 50,000 detail entries per node; 200,000 total type-reference edges. Oversized details carry explicit counts/truncation metadata. The parser does not recursively inline cycles; recursive STRUCT/PTR relationships remain graph edges.
- **Fixture correction:** PR #78 exposed the legacy signed-INT fixture's invalid encoding. The previous word encoded bit offset 32 and bit size 1 for a four-byte INT. PR #79 corrected it to signed encoding=1, offset=0, bit size=32, and added tests for recursive STRUCT/PTR edges, ARRAY references, bitfields, dangling references, signed ENUM64, full 24-bit vlen, unknown full-width kinds and detail bounds.
- **PR CI:** run `49757606878` passed all required PR jobs. Release Evidence & Provenance is skipped for pull_request events by workflow design.
- **Post-merge main CI:** run `49757636249` passed. Python 3.10, 3.11 and 3.12 each reported 2,039 passed, 19 skipped and 129 subtests passed. Rust/C, clean packaging, Linux/Windows/macOS x86_64/ARM64 native builds, PE/ELF/Mach-O real-binary qualification, Windows worker containment and Release Evidence & Provenance all passed.
- **Ground truth:** run `49757636189` passed Linux ELF, macOS Mach-O and Windows PE compiled-corpus qualification.
- **iOS:** previous full device/Simulator ARM64 run `49753452854` passed all stages. Fresh post-PR79 run `49757636023` was still in progress at the latest check.
- **Evidence and readiness:** typed manifest remains 222 rows / 5 of 45 qualified; 45×10 aggregate 533 domain-appropriate units. Live alloy preview run `49751035226` remains preview-only (6/45, 60/60 oracle agreements, 30 CC-BY-4.0 verified and 30 unknown-license, 20 structure records across three families); no manifest mutation. eBPF remains unqualified: six unknown-license typed candidates from one source family, zero eligible real-world samples, zero compiled-upstream samples; three raw EM_BPF objects plus ten generated fixtures. Fine-tuning remains disabled; no formal TRL assigned.
- **Next:** finish iOS rerun; add BTF location kinds 20–22; canonicalize typedef/qualifier chains; decode BTF map and inner-map definitions; resolve CO-RE against pinned target BTF; acquire at least ten licensed upstream EM_BPF objects across three source families; resolve Assemblage ELF token gate; implement symmetry-normalized alloy matching; measure reproducible performance without cloud spend.

## 2026-12-16 — PR #74 BTF parser fix, PR #75 continuity refresh and CI verification

- **Main checkpoint:** `67729cb0ec5153edcf5a0146c6429ae1df86bf5e` (PR #75 merged). PRs #67–#75 are merged; no open PRs at latest refresh.
- **Production root cause:** main CI run `49753452839` failed two tests on Python 3.10/3.11/3.12. `EBPFAnalyzer._btf_string()` used `strings.find(b"\\\\x00", offset)`, searching for literal backslash text instead of the NUL byte. eBPF `.license` parsing made the same mistake. This caused empty BTF type names and empty CO-RE section/access strings.
- **Fix:** PR #74 merged at `91dd7728938b279acc60ae00d4f7f585683a41cb`; both sites now use actual NUL-byte delimiters. Added explicit BTF string-offset regression coverage. No target code was loaded or executed.
- **CI at checkpoint:** PR CI `49755487805` and post-merge main CI `49755527159` had Rust/C, native builds, clean wheel/sdist checks, PE/ELF/Mach-O real-binary qualification and Windows containment green. Full Python regression suites for 3.10/3.11/3.12 were still in progress. Release Evidence & Provenance had not yet been confirmed. Do not claim full CI passed.
- **Ground truth:** post-PR74 main run `49755527055` passed Linux ELF, macOS Mach-O and Windows PE.
- **iOS:** run `49753452854` passed device and Simulator ARM64 builds, simulator boot, XCFramework assembly, Swift API integration and artifact upload. Fresh post-PR74 main run `49755527183` was still in progress.
- **Live alloy preview:** run `49751035226` passed after PR #68: 60 records, 60/60 independent parser-oracle agreements, 30 CC-BY-4.0 verified and 30 unknown-license, 20 structure-bearing alloy records across three source families, preview audit 6/45 and 282 rows. Artifact `16976743894`, SHA-256 `f3d9f4bcb30dd1e0a8c0e77c73f9e8676293f9adf10ec67ce37e56d911d07500`. Preview only; no manifest mutation.
- **Evidence:** typed manifest remains 222 rows / 5 of 45 qualified; evidence classes 160 upstream binaries, 10 compiled-upstream-source artifacts, 49 generated fixtures and 3 environment samples. 45×10 aggregate 533 domain-appropriate units. eBPF remains unqualified: six unknown-license typed candidates from one source family, zero eligible real-world samples, zero compiled-upstream samples; three raw EM_BPF objects plus ten generated fixtures in the 45×10 matrix.
- **Readiness:** no formal TRL; fine-tuning remains disabled. Next: finish CI verification; expand bounded BTF type-graph semantics; acquire licensed upstream eBPF samples from three source families; resolve Assemblage ELF token gate; implement symmetry-normalized alloy matching; measure reproducible worker performance without new cloud spend.

## 2026-12-16 — Post-merge main verification and workflow gate reconciliation

- **Main SHA:** `6dae01670192d4a9fb14d86d7b19522ee5963d10` (PR #66 merged; draft PR #67 carries the six-domain gate correction). Checked-in typed evidence audit run `49748909734` passed: 222 rows, 5/45 qualified (PE, Mach-O, .NET CLR, JVM class and JVM JAR), 40 pending.
- **Live-domain refresh:** run `49748909763` acquired 60 rows, produced 60/60 independent parser-oracle agreements and a 282-row preview. The preview audit passed at **6/45** (five checked-in domains plus preview-qualified `binary_alloys`); 30 records were CC-BY-4.0 verified and 30 remained unknown-license; 20 alloy records carried source structures from three families. Artifact `16974978785`, SHA-256 `a11b3ec70878bf7efbbffdf91aa14a6532ac9e454f0c1c4163db37a9af4d353f`. The workflow failed only because its final assertion still expected four domains. The pinned OQMD fallback was used and SHA-256 verified: `11382409a8ca4073a9f77f6c4af24d060ff8a8b4a2315e03806a1bfb1b6ce1fb`. No live rows were imported.
- **Gate correction:** live workflow acceptance is updated in this documentation branch to expect six qualified domains after the JVM import plus preview-qualified alloy domain. A fresh run is required before marking the workflow successful.
- **Assemblage ELF:** run `49748909668` failed; `HF_TOKEN` was blank and the immutable `index.jsonl` fetch returned HTTP 404 for revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`. Ten fetch attempts failed; no ELF sample was analyzed. Read-scoped repository Actions secret remains required.
- **iOS:** run `49748909764` built both device and Simulator ARM64 static libraries, but simulator boot was cancelled. XCFramework assembly and Swift API integration were skipped; iOS is not qualified.
- **Ground truth:** run `49748909778` passed Windows PE, Linux ELF and macOS Mach-O compiled corpus qualification. Real-world corpus reanalysis `49748909768` and XEX2 reanalysis `49748909738` passed.
- **Readiness:** no formal TRL; fine-tuning remains disabled. Next work: rerun the corrected six-domain live gate, resolve HF_TOKEN, complete iOS simulator integration, implement spglib-backed alloy matching, and acquire more licensed upstream samples for the remaining domains.

## 2026-12-16 — Alloy lineage, JVM upstream corpus and typed-ledger import merged

- **Main checkpoint:** `e69497bfd140d41ef67c3b71c3adcfa8dc4b718e`. PR #63 merged at `e2c37f7222f3f71458e73cfc051a5350e9584320`; PR #64 at `434c10bd1a7d5f15de4394f7503008fb92eeb595`; PR #65 at `e69497bfd140d41ef67c3b71c3adcfa8dc4b718e`.
- **Alloy lineage (PR #63):** JARVIS structure records now retain lattice, Cartesian coordinates, elements and coordinate convention; OQMD records retain `unit_cell`, fractional `sites`, and `duplicate_entry_id`. Exact-provider SHA-256 fingerprints are bounded and validated. Live run `49745469606` passed 60/60 independent parser agreements, 20/20 structure-bearing JARVIS/OQMD rows, three source families and the 4/45 preview gate. Artifact `16973928886`, SHA-256 `85855759e90a01fec0be207c09045a94a05dcd92970f35b6986b7100977df17e`. Thirty rows have verified CC-BY-4.0; thirty remain license-unknown. **No live rows were imported.** Exact-provider fingerprints are not symmetry-normalized crystallographic identities.
- **JVM corpus (PR #64):** acquired ten Apache-2.0 Maven Central JARs and ten representative classfiles from ten canonical upstream repositories. Morrow JAR and classfile analyzers completed all 20 static analyses; Python `zipfile` and `javap -verbose` independently agreed on all 20. No Java class was loaded or executed. Acquisition/preview run `49748400025`; artifact `16974449527`; analyzer revision `e7096601b1c5759854d8e9af75e5b43f608ed65c`.
- **Evidence import (PR #65):** workflow `49748843121` rebuilt and audited the preview, then committed the 20 JVM evidence rows into `training_data/manifests/scope_evidence_v2.json`, updated `scope_45x10.json`, and added `jvm_upstream_corpus.json`. Main scope audit `49748909734` passed schema validation and readiness checks: **222 evidence rows; 5/45 qualified** (PE, Mach-O, .NET CLR, JVM class, JVM JAR); 40 pending. Evidence classes: 160 upstream binary, 10 compiled-upstream-source, 49 generated fixtures, 3 environment samples. The 45×10 aggregate is 533 domain-appropriate units; do not describe it as 533 upstream binaries.
- **CI:** full CI run `49745469582` passed all 16 jobs on PR #63's branch (Python 3.10/3.11/3.12, Rust/C, native builds, ELF/PE/Mach-O qualification, Windows containment and release evidence). A new full CI run on the post-merge main SHA was not present in the latest workflow list.
- **Post-merge workflows at checkpoint:** live refresh `49748909763` in progress at typed evidence/oracle creation; Assemblage ELF `49748909668` in progress; iOS native qualification `49748909764` in progress at device static-library build; ground-truth corpus `49748909778` in progress (Linux ELF and macOS Mach-O completed; Windows PE still running). Real-world corpus reanalysis `49748909768` and XEX2 reanalysis `49748909738` completed successfully.
- **Readiness:** no formal TRL assigned. Five typed-qualified domains and 533 mixed-class evidence units do not demonstrate TRL 8, production readiness or vulnerability-discovery accuracy. Fine-tuning remains disabled pending adjudicated positive/negative labels and lineage-aware split validation.
- **Next:** implement spglib-backed alloy canonicalization and structural matching; finish post-merge live/Assemblage/iOS/ground-truth runs; prioritize licensed upstream samples for a.out, NE, LE/LX, Intel HEX, eBPF, kernel modules and core dumps; establish worker 1/2/4 performance baselines; preserve the no-target-execution and no-cloud-spend constraints.

## 2026-12-16 — Main CI completed; iOS simulator boot cancelled

- **Main CI:** run `49741179530` reached final success. Python 3.10/3.11/3.12 security and regression, Rust/C native verification, Linux/Windows/macOS native builds, clean wheel/sdist, Windows worker containment, host-binary qualification and Release Evidence & Provenance all passed.
- **Ground-truth corpus:** run `49741179550` passed Windows PE, Linux ELF and macOS Mach-O compiled corpus jobs.
- **iOS qualification:** run `49741179540`, job `153230075026`, built device and simulator static libraries successfully. Step “Boot an available iOS Simulator” ended `cancelled`; archive verification, XCFramework assembly, Swift integration tests and artifact upload were skipped. Job still appeared `in_progress` on repeated polls. A targeted rerun was rejected by GitHub with HTTP 403 because the containing workflow run was still active. Job logs endpoint returned 404/BlobNotFound, so root cause of simulator boot cancellation is not established. Do not claim iOS qualification passed. Retry only after the run reaches a final state.
- **Documentation:** corrected benchmark baseline to remove the unverified claim that the historical EC2 VM was running and removed the unverified checkout path assumption. Historical instance `i-022093c0306a1e251` remains last observed `stopping`; no benchmark was run and no cloud action was taken.
- **Continuity:** refreshed STATE, queue, persistent handoff and fresh-session prompt with final CI and iOS status. Main CI is green; iOS simulator integration remains the immediate P0.
- **Next:** poll/retry iOS workflow after finalization; then perform alloy structural deduplication and resume Assemblage ELF access and performance baseline planning. No target binaries executed; no live rows imported.

---

## 2026-12-16 — Live preview qualification passed; PR #61/#62 merged

- **Repository/main:** `Midnight-Abyss/Morrow`; main SHA at checkpoint `e77e91a49c919b4371590272ae7e69895b2dbd18`.
- **Merges:** PR #61 merged at `458b93ce64f6d056f309fed4265d080bb7d8f458` (three-family alloy acquisition); PR #62 merged at `e77e91a49c919b4371590272ae7e69895b2dbd18` (Windows worker broken-pipe classification).
- **Live-data workflow:** run `49741069650` completed successfully on PR merge checkout `23a0ebc60fa50cffdc37f0d288661ffeaa097044`. Live manifest validation passed. Analyzer revision recorded by the workflow: `7833ec10f72f0ab3e5c7cf2103a1a3ee063be7b5`.
- **Acquisition/qualification:** 60 records acquired; 60/60 independent parser-oracle agreements; 30 verified CC-BY-4.0 records and 30 unknown-license records; 30 eligible alloy records across three independent source families; preview manifest 262 rows; preview audit 4/45 qualified (41 pending). The workflow's final assertions explicitly checked `audit.ok`, four qualified domains, three alloy source families, 30 eligible alloy records, all 60 oracle agreements, license counts, and `fine_tuning_allowed == false`.
- **Artifact:** `16973300131`, name `morrow-live-domain-refresh-7833ec10f72f0ab3e5c7cf2103a1a3ee063be7b5`, SHA-256 `030af595372752293f97d73e7a1bd3c5a278b3d939090c5ec617b81a45098826`. Artifact upload completed. No rows imported into the checked-in manifest.
- **Main ground-truth:** run `49741179550` passed compiled corpus qualification for Windows PE, Linux ELF and macOS Mach-O.
- **Main CI:** run `49741179530`; Python 3.10/3.11/3.12 security/regression, Rust/C native verification, Linux/Windows/macOS native builds, clean package builds, host-binary qualification and Windows containment all passed. Release Evidence & Provenance was still in progress at last poll.
- **iOS:** main run `49741179540` remained in progress; device and simulator static libraries built, simulator boot still active. Do not claim full iOS qualification until Swift integration tests and artifact upload pass.
- **Continuity updates:** refreshed `STATE.json`, `NEXT_ACTIONS.md`, and `docs/continuity/CONTINUE_HERE.md` on main. Fine-tuning remains blocked; checked-in manifest remains 202 rows; unknown-license records remain excluded.
- **Next:** poll main CI and iOS runs; perform lineage-aware structure deduplication; resolve Assemblage ELF token/access blocker; implement benchmark baseline; define adjudicated vulnerability labels and negative controls. No cloud restart or target execution.

---

## 2026-12-16 — Final continuity snapshot

- Refreshed the resumable action queue to avoid hard-coding stale PR commit counts; exact branch state must be fetched at every new session.
- Refreshed STATE.json against PR #61 head 689cea9c6d8374c4e5eedb1c17b4c3d72ef109f7: 42 commits ahead / 1 behind main, 16 changed files, mergeable=false, no Actions runs/reviews/review threads on that exact head.
- STATE.json update commit: 15109b33b62bdab692074650788147d8f4cd0aa1. This commit itself advances the branch; refresh PR head before the next action.
- No new workflow verification was possible through the available GitHub Actions interface for the latest PR head. Do not claim the corrective pipeline passes until a fresh run exists and its artifact is inspected.

## 2026-12-16 — Fresh-session handoff and PR body reconciliation

- **PR #61 latest observed head before this log append:** ed83823cd31161a1643d528b722fc71f919ee57e; 39 commits ahead / 1 behind main; 16 changed files; GitHub reports mergeable=false; 0 reviews and 0 review threads. No Actions runs were returned for this exact head.
- **PR description:** updated to state the actual 60-row run result, the failed 4/45 gate, artifact ID/hash, root causes, corrective changes and explicit acceptance criteria. PR remains draft and is not ready to merge.
- **Mergeability/divergence:** main is at 5c622e043349a2822fa9fb78a9de179e7c89ee7f. The main-side change since PR #61's merge base is docs/continuity/NEXT_ACTIONS.md; the branch queue was rebuilt from main's version and reconciled with current PR #61/#62 status. GitHub still reports the branch one commit behind and mergeable=false; do not attempt merge. Refresh and resolve divergence without losing either side's continuity data.
- **Continuity files refreshed:** STATE.json, NEXT_ACTIONS.md, DECISIONS.md, EXECUTION_LOG.md, docs/continuity/CONTINUE_HERE.md and SESSION_START_PROMPT.md. Root CONTINUE_HERE.md remains the canonical index to these records.
- **Fresh-session instruction:** start with repository reconnaissance and these continuity files; refresh all mutable GitHub state, then rerun the latest PR #61 live refresh workflow. Prior run 49667389515 remains a failed final audit gate and must not be represented as 4/45.
- **PR #62:** still open/draft. CI 49666452577, ground-truth 49666452591 and iOS qualification 49666452604 passed. No merge performed.
- **No cloud changes:** no instance restart, no corpus rehash, no benchmarks. Assemblage ELF remains blocked on authenticated Hugging Face access. Fine-tuning remains disabled.

## 2026-12-16 — 60-record alloy acquisition, audit failure and provenance repair

- **PR #61:** open draft, branch research/alloy-source-validation-20261216. Before this log update the branch head was 7df5128145a67c5194f87c8c87d20fdab07975d3; 31 commits ahead / 1 behind main; GitHub reported mergeable=false. No reviews or review threads were present. Do not merge without explicit approval.
- **Live refresh run 49667389515:** acquisition completed for 60 records: 30 binary-alloy records (10 each Zenodo, JARVIS-DFT 3D and OQMD), 10 Gaia DR3 SB1, 10 ATNF PSRCAT and 10 PubChem. All 60 independent parser oracles agreed; 30 licenses were verified CC-BY-4.0 and 30 remained unknown. Preview ledger had 262 rows. The job failed only at final acceptance because the scope audit reported 3/45 qualified instead of 4/45.
- **Artifact:** 16940850750, SHA-256 4f76e9a8d728138b5bfc437dccefc254a936ccdda67858306dbc303048d6f4bf. Downloaded and inspected the artifact. Source snapshots were present; JARVIS archive expected size/MD5 and OQMD snapshot hash had passed acquisition-stage checks.
- **Root cause A — immutable source identifiers:** JARVIS DOI 10.6084/m9.figshare.6815699.v10 and OQMD api-snapshot-sha256:<digest> were not recognized by immutable_revision(). Consequently, 20 computational-materials rows were excluded from eligible evidence. The audit counted only Zenodo's ten records from one family, despite the artifact containing 30 records across three families.
- **Root cause B — analyzer provenance:** the workflow passed historical binary_alloys domain pin 03e1a84fd83b4c5b68ab4e16c464927163f4cb10. Inspection of scripts/qualify_live_domain_records.py at that historical commit proved it did not yet contain JARVIS/OQMD support. Using that pin for the newer analyzer would be false provenance.
- **Root cause C — earlier CSV oracle regression:** the previous live workflow run 49665349336 exposed three failures caused by source dispatch tied to one exact CSV filename. The current PR branch changes fallback dispatch to recognize CSV format and adds a regression test.
- **Corrections committed to PR #61:** audit regexes now recognize versioned Figshare DOIs and content-addressed OQMD API snapshot IDs (commit bacc25f93a775973b9a1aa87281d89080d426f1a; regression test commit 38ebd5f19568b04a8c21d13e1eae9793c3b702f8). Live workflow uses git rev-parse HEAD as the actual checked-out analysis commit. Preview merger updates domain analysis pins only for domains whose existing evidence list is empty, and rejects a migration that would invalidate prior evidence (merge commit 52331f0deb6d30e1274d121e723cb66f8fd61172; tests ce42d48ac47299358fb42bd0c3320122dbf851d0). CSV dispatch is format-based (ca6acab80c4cfc0bf6ab80a7293f6888dafbe52b) with test 0c1c329f4f5c3c1b9c9f44a8a1b8a7dc85e4d20d. Active branch is added to the live-refresh push filter (d9592cddc1735b69751f6a2e2fea15c43eb815e7).
- **Verification status:** these fixes are committed but no workflow run has yet been observed on the latest PR #61 head. Do not claim 4/45 or mark NQ-026 complete until a fresh Actions run and artifact inspection pass. The 60-row artifact remains preview-only; no live rows were imported into the checked-in manifest.
- **PR #62 Windows fix:** CI run 49666452577 passed all required jobs (Rust/C, clean wheel builds, Python 3.10/3.11/3.12 security/regression, native builds and Windows worker containment). Ground-truth run 49666452591 passed Windows PE, Linux ELF and macOS Mach-O. iOS qualification run 49666452604 also passed. PR #62 remains open/draft; no merge performed.
- **Checked-in corpus:** still 202 rows / 45 domains (140 upstream binary, 10 compiled-upstream-source, 49 generated fixtures, 3 environment samples). Latest verified checked-in audit remains 49660573784: 3/45 qualified, 42 pending.
- **Other blockers unchanged:** Assemblage ELF remains blocked by Hugging Face 404 at the pinned index revision with no HF_TOKEN. Fine-tuning remains blocked by lack of adjudicated vulnerability labels and leakage validation. EC2 state remains last observed stopping, not confirmed stopped; no cloud rehash or benchmark.
- **Next:** rerun PR #61 live refresh at the latest head; inspect test logs, source snapshot hashes, evidence revision fields, preview domain pins and 4/45 audit. Resolve the PR's one-commit divergence/mergeability without losing the main-branch continuity updates. Then review PR #62 independently; do not merge either without explicit approval.

## 2026-12-16 — Alloy source selector correction and Windows worker CI repair

- **PR #61 run 49665881201:** all offline tests passed; JARVIS archive downloaded with the expected 40,811,489-byte size and MD5; OQMD returned 1,000 entries. The run then failed on an incorrect final guard that expected 30 distinct element pairs overall.
- **Root cause:** the ten Zenodo records represent only four distinct element pairs (Co-Ce, Fe-Ce, Co-Dy, Mn-Dy). Ten JARVIS plus ten OQMD records therefore produced 24 unique pairs, not 30, even though both computational sources supplied ten unique pairs each and no source-to-source pair overlap.
- **Correction:** selector now enforces element-disjoint sets across Zenodo, JARVIS and OQMD, rather than requiring 30 total unique pairs. It selects ten disjoint element pairs per computational source and excludes all elements already represented in the earlier source families.
- **Independent artifact analysis:** JARVIS and OQMD snapshots contained sufficient candidates for ten element-disjoint systems each. The current run `49667389515` is rerunning after the correction; its unit tests and independent pandas oracle tests have passed.
- **PR #62 Windows fix:** `fix/windows-worker-broken-pipe-20261216` changes Windows pipe polling/result-read handling to classify abrupt child exits as typed worker errors. CI run `49666452577` passed all required jobs, including Windows Worker Containment; ground-truth run `49666452591` passed Windows PE, Linux ELF and macOS Mach-O. iOS native qualification run `49666452604` remains in progress.
- **No new coverage is counted yet:** until run `49667389515` completes with 60/60 parser agreements, 30 license-verified records, three source families and 4/45 preview audit, the validated live preview remains the earlier 40-record / 40-oracle / 3-of-45 batch.
## 2026-12-16 — Three-family binary-alloy acquisition implementation

- **PR #60:** merged at `8c7718c286ece03588bd68783df6b415130a685f`. It introduced pinned JARVIS-DFT 3D Figshare v10 and OQMD REST acquisition helpers.
- **PR #61:** draft PR https://github.com/Midnight-Abyss/Morrow/pull/61, branch `research/alloy-source-validation-20261216`. Adds offline selection/acquisition tests, pandas oracle tests, and a 60-row live refresh acceptance gate.
- **JARVIS source:** Figshare v10 DOI `10.6084/m9.figshare.6815699.v10`, file id 38521619, expected 40,811,489 bytes and MD5 `fb3e1eb80339a70ff313af1c644c1777`; source license CC BY 4.0.
- **OQMD source:** HTTPS REST API query for binary systems with stability below 0.1 eV/atom; response is retained and SHA-256 pinned; source license CC BY 4.0.
- **Selection policy:** ten stable metallic binary records per source, with element pairs disjoint across Zenodo/JARVIS/OQMD; explicit source-family IDs and source revisions. This reduces chemistry-system overlap but does not replace future structure-level deduplication.
- **Oracle:** pandas.json_normalize independently re-selects JARVIS JIDs and OQMD entry IDs and compares normalized payloads. Unit tests cover stable-metal filtering, source hashes, distinct-pair selection and source-family attribution.
- **Workflow:** requires 60 live rows, 60/60 oracle agreements, 30 verified licenses, three alloy source families, a 262-row preview and 4/45 qualified domains. No automatic manifest import; fine-tuning remains disabled.
- **Current validation:** PR #61 live refresh run `49665881201` is in progress at last check. Earlier run `49665349336` failed during the prior test suite; test fixtures and log retention were corrected afterward. Do not count the new source families until the current run passes and artifacts are inspected.
- **Still required:** verify the actual JARVIS download size/MD5, OQMD API response schema, 10 eligible unique pairs per source, 60/60 oracle outcomes, 3 source families, 4/45 preview audit, and no duplicate chemical systems.
- **No target execution, no vulnerability labels, no live-row import, no fine-tuning, no cloud restart.
## 2026-12-16 — Verified 40-record live preview

- **Merged PR #56:** `ba626d78c5276038023fe6157387d115dd453931`. This includes the testable Gaia acquisition helper and pandas whitespace normalization for VizieR Source IDs.
- **Live refresh run:** `49662433564` completed successfully. Acquired 40 records: Gaia DR3 SB1 10, ATNF PSRCAT 10, Zenodo alloy 10, PubChem 10.
- **Oracle:** 40/40 independent parser agreements, 0 disagreements.
- **Artifact:** `16937755948`, SHA-256 `a012c25c03465d51a8ca673fbe1c7ad0c555d93eacd252a7cc345dd35a3ff3e6`.
- **Independent artifact verification:** all 15 retained source snapshots match manifest SHA-256 values; all 40 canonical record payload hashes match the evidence ledger. Preview merger contains 242 rows.
- **Qualification:** preview audit is 3/45, 42 pending. The ten CC-BY-4.0 Zenodo alloy rows have one source family, below the three-family minimum. Thirty Gaia/ATNF/PubChem rows remain license-unknown. No rows were imported into the checked-in manifest.
- **Checked-in audit:** run `49660573784` remains the latest verified 202-row audit: 3/45 qualified (PE, Mach-O, .NET CLR), 42 pending.
- **CI:** PR #56 matrix run `49662433548` was cancelled when the PR merged; rerun full CI on current main. Ground-truth run `49662433300` completed Linux ELF and macOS Mach-O, but Windows PE was cancelled and needs rerun.
- **Assemblage ELF:** still blocked. The pinned `index.jsonl` exists on the Hugging Face file page at revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`, but anonymous `hf_hub_download` returned 404 and `HF_TOKEN` was blank. Expected index SHA-256 is `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. A read-scoped HF token in the Actions secret is the next required external input.
- **Alloy diversification:** identified two independent CC-BY-4.0 candidate sources: JARVIS-DFT 3D Figshare v10 (DOI `10.6084/m9.figshare.6815699.v10`) and OQMD public API. Neither has been acquired yet. Need metallic binary compounds, stable snapshot hashes, attribution, and cross-source structure deduplication.
- **No target execution, no vulnerability labels, no fine-tuning, no live-row import, no cloud restart or benchmark.**
- **Next:** rerun full CI and Windows PE qualification; add JARVIS/OQMD source acquisition with independent parser oracles; resolve HF_TOKEN for Assemblage.

## 2026-12-16 — Gaia oracle disagreement isolated and corrected

- **PR #56 live workflow run:** `49661800712` acquired all 40 observational/materials records and created artifact `16936529130` (SHA-256 `e6b022f590d73d093c60ddeec2d25f04a314eac93f6a348bfbb524d7a6f9d5bd`). It failed the final oracle gate: 30 agree, 10 disagree.
- **Disagreement scope:** all ten disagreements were Gaia DR3 SB1 records. The stdlib acquisition parser strips whitespace from the `Source` field; pandas retained leading spaces in the fixed-width VizieR TSV values. The oracle compared unnormalized pandas strings to normalized IDs and reported false disagreements. The other 30 ATNF/Zenodo/PubChem records agreed.
- **Correction:** `scripts/qualify_live_domain_records.py` now compares `frame["Source"].astype(str).str.strip()` to the normalized source ID. Added a regression test using a VizieR TSV row with leading whitespace.
- **Acquisition orchestration:** `collect_gaia_records()` in `reverse_forge/live_domain_data.py` now owns mirror-aware fetch, strict TSV parsing, ten-row minimum and snapshot provenance. `scripts/acquire_live_domain_data.py` calls the helper once; the undefined duplicate `gaia_sources` loop is removed.
- **PR #56 current head before this log update:** `a9e2833afb302573088734b7c66d56044455ad21`; branch `research/gaia-acquisition-fix-20261216`; draft PR #56 open.
- **Fresh validation:** live run `49662433564` in progress at last check; CI run `49662433548` pending; ground-truth run `49662433300` in progress. Refresh all before claiming completion.
- **Important:** the 40-row batch in artifact `16936529130` is not accepted because its oracle gate failed. Do not merge it into the checked-in evidence ledger.
- **No target execution, no vulnerability labels, no license upgrades, no checked-in manifest import.**

## 2026-12-16 — Gaia acquisition orchestration defect isolated

- **PR #55:** merged at `c43ad6963df0f248fec5a0bb8a76d1dc3ceac73a`. Its VizieR parser regression tests passed in live run `49660751807`.
- **Live run failure:** after tests passed, `scripts/acquire_live_domain_data.py` failed at line 114 with `NameError: gaia_sources is not defined`. The acquisition script contained the original Gaia mirror-fetch block followed by a duplicate appended loop that referenced an undefined variable. The workflow did not acquire a new batch.
- **Partial artifact:** run `49660751807` uploaded artifact `16935947501`, SHA-256 `4530f0de4332944d942c4f2188462876201128319bf34da0959cf4f425e7f472`; it contains only partial checkpoint output and is not a valid dataset batch.
- **PR #56:** draft PR `https://github.com/Midnight-Abyss/Morrow/pull/56`, branch `research/gaia-acquisition-fix-20261216`, initial head `0e751ab50552eb8bf89a69d47434651ecd272071`.
- **Code correction:** added `collect_gaia_records()` in `reverse_forge/live_domain_data.py`. It uses the existing mirror-aware bounded fetch helper, strict VizieR TSV parser, requires at least ten rows, and propagates the snapshot URL into each evidence record. Replaced the duplicated top-level Gaia logic with one helper invocation.
- **Regression tests:** added offline tests for ten-row acquisition, source snapshot provenance, and insufficient-row rejection. Corrected CR stripping in the TSV parser.
- **Validation state:** PR #56 workflow runs were not yet visible at initial checkpoint. Do not claim live acquisition success until the full workflow returns 40 rows and artifacts verify.
- **No data mutation:** no live rows imported; no license states changed; no vulnerability labels added; no target binaries executed.
- **Next:** inspect PR #56 Actions, fix any test failures, verify Gaia/ATNF/Zenodo/PubChem acquisition and oracle outputs, then inspect the preview under the three-source-family policy.

## 2026-12-16 — Live-domain preview qualified; 4/45

- **Active PR:** #51, draft, branch `research/continuity-20261216`. Refresh exact head and checks before relying on this snapshot.
- **Checked-in manifest:** 202 evidence rows; root analyzer revision `85e9a48e83dedf60c448eb2cf2f036573060813e`. Four live domains have per-domain revision `03e1a84fd83b4c5b68ab4e16c464927163f4cb10`.
- **Checked-in audit:** run `49657601880` passed schema and auditor on the 202-row manifest; 3/45 qualified (PE, Mach-O, .NET CLR).
- **Live refresh:** run `49657601973`, artifact `16933709590`, digest `4e91295d6f14a56d5fee81daad78cb71d84c499f9dc8f2605d9e41d9d390c263`. Acquired 40 records (10 each Gaia DR3 SB1, ATNF PSRCAT, Zenodo alloy, PubChem). All 40 independent parser comparisons agreed. Snapshot hashes/byte counts and all 40 canonical record hashes were verified.
- **Live merge preview:** idempotent merger verified source URL, snapshot, payload hash, collection timestamp, license basis, analysis revision and unreviewed label state. It added 40 rows to a 242-row preview. Preview audit reported 4/45 qualified (PE, Mach-O, .NET CLR, binary_alloys); 41 pending. Ten alloy rows are license-verified under CC-BY-4.0; the other 30 remain license-unknown.
- **Important qualification limitation:** the ten licensed alloy records originate from one Zenodo source family. The current domain policy permits qualification on ten distinct rows; cross-source diversity remains a separate robustness gap. The 242-row preview has not been imported into the checked-in 202-row manifest.
- **Workflow hardening:** bounded HTTPS retries, rejection of HTTP-200 VizieR error VOTables/empty tables, CDS/NAO mirror fallback, valid partial JSON checkpoint, and per-domain analyzer revision overrides are implemented. Focused live tests passed in run `49657601973`.
- **Final gate:** a stricter acceptance-gate step was added after run `49657601973`; rerun the live workflow to validate that exact final workflow revision. It remains preview-only and has read-only repository permissions.
- **Real-world corpus:** run `49657602067`, artifact `16935091442`, 30/30 completed with 50 independent oracle agreements at root revision `85e9...`.
- **XEX2:** run `49657602188`, artifact `16933814412`, 10/10 static parses, no target execution, upstream SHA-1 checks all agree; licenses remain unknown.
- **Assemblage ELF:** run `49657601907` failed HTTP 404 retrieving the pinned Hugging Face index; `HF_TOKEN` was blank.
- **Full CI:** run `49657601888` was cancelled while branch commits were still being added. `zstandard>=0.23.0` is installed by CI now; a final full matrix run is pending.
- **Fine-tuning:** remains blocked; no vulnerability labels or training-eligible live records were created.
- **Cloud:** no cloud instance restart, new provisioning, corpus rehash or benchmark was performed.
- **Next:** rerun the final live acceptance gate, then full CI with no further code changes; continue ELF source access and source-family/license review.

## 2026-12-16 — Follow-up PR #51 opened

- **PR:** [#51 — Follow-up: stabilize live-data oracle and execution continuity](https://github.com/Midnight-Abyss/Morrow/pull/51), open draft, base `main`.
- **Branch:** `research/continuity-20261216`; head at PR creation `1934ea8af9e555e9e14cfa70feb49bdb12c9e5fa`; 18 commits ahead, 0 behind; 14 changed files.
- **Scope:** blank CSV header normalization, regression test, CI zstandard dependency, updated readiness and persistent continuity records.
- **Mergeability:** GitHub reports mergeable at PR creation. No workflow runs were visible immediately after opening; refresh Actions state.
- **Do not merge:** focused live-data test, live refresh, full CI and Assemblage blocker remain unresolved.
- **Next:** inspect PR #51 Actions, fix any remaining failures, update the execution log and state, and keep PR draft until acceptance criteria are met.

## 2026-12-16 — PR #50 merged; follow-up branch and continuity refresh

- **Repository:** `Midnight-Abyss/Morrow`.
- **PR #50:** merged at `b191497b6732b98d03cb5212b889c424f4cbaddb` on 2026-12-15T21:32:28Z. The former `research/live-corpus-20261216` branch is no longer the active continuation point.
- **Follow-up branch:** `research/continuity-20261216`, created from merged `main`. It currently contains live CSV parser correction, regression test, workflow branch trigger, zstandard CI dependency, and updated readiness/continuity records. Follow-up PR not yet opened.
- **Main typed ledger:** 202 rows / 45 domains; evidence classes 140 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample; manifest analyzer revision `85e9a48e83dedf60c448eb2cf2f036573060813e`.
- **Scope audit:** run `49652594204` passed schema and qualification; 3/45 domains qualified (PE, Mach-O, .NET CLR), 42 pending.
- **PE/Mach-O/.NET:** run `49652593742`, artifact `16933990293`, 30/30 analyzed, 50 independent oracle agreements, analyzer revision `85e9a48e83dedf60c448eb2cf2f036573060813e`.
- **XEX2:** run `49652593746`, artifact `16932711573`, 10/10 static parses, zero failures, execution false, upstream SHA-1 checks all agree. Ten samples remain license-unknown and excluded.
- **Live datasets:** run `49652593768`, artifact `16931114838`, acquired 40 records across Gaia DR3, ATNF PSRCAT, Zenodo alloy and PubChem; all source snapshot hashes/record counts validated. Qualification output: 20 oracle agreements, 10 Zenodo CSV disagreements, 10 ATNF records with no independent parser oracle. The Zenodo disagreements were caused by a parser-label mismatch: stdlib CSV retained an empty first header, pandas renamed it `Unnamed: 0`. Local comparison of all ten Zenodo rows after header normalization returned 10/10 matches.
- **Follow-up live parser fix:** branch commits `2bd9782a91f75df2f611a5f374e71ade35b3251c` (header normalization), `110dc4ee340b92946815a170a74a7adc1c56baf6` (regression test), `80bac4ab1757d0b23a9122f4d4569fca5460c7b6` (workflow branch trigger), `923c40e03e52423523e643897d77d0b17e460ea7` (fix test fixture newlines). First focused workflow run `49653230831` failed because the fixture encoded literal backslash-n characters, not because the parser fix failed. Corrected fixture commit is present; fresh run still pending. Do not import old disagreement output.
- **Assemblage ELF:** run `49652593730` failed with HTTP 404 retrieving `index.jsonl` at pinned revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; expected index SHA-256 `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. `HF_TOKEN` was blank. No ELF reanalysis is counted.
- **Full CI:** run `49652593821` passed native Rust/C, package, host-binary and Windows containment jobs; Python 3.10/3.11/3.12 full regression failed test collection because `zstandard` was missing. Commit `baefa785628fcb0b4a7b7f3ce7d5923b17d8f5f1` adds `zstandard>=0.23.0` to CI test dependencies. Rerun pending.
- **Continuity:** refreshed `CONTINUE_HERE.md`, `STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md`, readiness reports and added `SESSION_START_PROMPT.md`. PR #50 received a post-merge comment with the corrected evidence checkpoint.
- **Cloud:** no cloud action. Historical EC2 state remains last observed `stopping`, not confirmed stopped; no corpus rehash or benchmark.
- **Next:** verify the corrected live-data test/workflow; open a follow-up PR after reviewing the branch diff; rerun full CI; resolve the Assemblage HF access blocker; implement an independent ATNF parser oracle. Keep fine-tuning blocked.

## 2026-12-16 — CI defect and provenance correction

- **PR head before this log update:** `fa6dacd0b9d09c827da710f44ec2f523642afea0`; PR #50 remains open/draft; 43 commits ahead, 0 behind `main`; 22 changed files.
- **Review state:** zero submitted reviews and zero review threads at last check.
- **Schema CI:** run `49650535001` failed on ten generated fixture records (seven kernel-module fixtures and three core-dump fixtures) because `collected_at` and `analysis_runs[].completed_at` were missing. Source generator commits supplied exact creation timestamps; both fields were added in manifest commit `197baa47505cffccabc4f624e4a53cf38abaac74`. A fresh schema validation is still required.
- **XEX2 run:** run `49650535024` completed successfully; 10 requested, 10 completed, 0 failed; artifact `16930684163` SHA-256 `054fbfe0bd434ab7ca8399b039b35e64a55d6252b01e45b370adbf7206b6dcc4`. Artifact inspection showed every sample parsed as Xbox 360 XEX2 and `execution_performed=false`. However, summary incorrectly attributed analysis to manifest revision `e6a7ed187b13ec8b007bf713b6db50d06f40cd48`; actual workflow checkout was merge commit `d639aeeff648ffd0927ec7f9d17cba1e43868ce4`. **Do not count that artifact as current-revision analysis.** Fixed `scripts/reanalyze_xex_corpus.py` to resolve the actual checked-out SHA and added a regression test. Re-run required.
- **Live-data workflow:** run `49650911390` failed at workflow level and returned no jobs through the available API. Inspection found job-level `${{ runner.temp }}` context in environment configuration; removed it and use `$RUNNER_TEMP` within steps in commit `fa6dacd0b9d09c827da710f44ec2f523642afea0`. This is a plausible cause, not yet verified as the actual root cause; inspect the next run.
- **Live-data script:** found `pandas_csv_payload()` used `pd` without importing pandas in that function's scope. Added the import. Also removed a stale hard-coded analysis revision; live qualification now resolves the checked-out SHA. Added a provenance regression test.
- **Continuity:** refreshed PR #50 state and current head, compare count, reviews and task statuses; updated `STATE.json`, `NEXT_ACTIONS.md` and `DECISIONS.md`.
- **Still not run/verified:** fresh 202-row scope audit, successful live-data acquisition/qualification, rerun XEX with correct revision, full CI completion, cloud corpus rehash and execution benchmarks.
- **Next:** inspect Actions on current head; confirm schema check now passes; run live-data and XEX pipelines; inspect artifacts and commit/revision fields; continue with Assemblage ELF blocker.

# Morrow — Append-Only Execution Log

Append new entries at the top. Do not rewrite prior checkpoints except to correct a demonstrable factual error; record corrections explicitly.

## 2026-12-16 — Continuity system established

- **Repository:** `Midnight-Abyss/Morrow`
- **Branch:** `research/live-corpus-20261216`
- **PR:** #50, open draft, targets `main`.
- **Branch comparison:** 29 commits ahead, 0 behind `main` at the comparison captured in this session. Refresh before relying on this.
- **Manifest:** directly fetched `training_data/manifests/scope_evidence_v2.json`; 45 domains, 202 rows: 140 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample.
- **Qualification:** last successful audit reported 3/45 at 162 rows. No fresh audit of 202 rows was run in this checkpoint.
- **Workflows:** live-domain and XEX2 workflow files and scripts exist on the branch. No successful run/artifact was independently verified during this continuity update. Assemblage ELF had a prior HTTP 404 blocker.
- **Cloud:** prior checkpoint recorded instance `i-022093c0306a1e251` in `stopping`; not confirmed stopped. No cloud actions performed in this session.
- **Changes in this checkpoint:** created root `CONTINUE_HERE.md`, `docs/continuity/CONTINUE_HERE.md`, `STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md` and this log. These are being committed to the active research branch.
- **Verification:** GitHub file reads and branch-vs-main comparison completed. No local test suite, workflow, live-data acquisition, corpus rehash or benchmark was run as part of this handoff update.
- **Next:** refresh PR #50 and Actions; run current 202-row schema/audit; inspect live-domain and XEX2 workflow results; update this log with exact run IDs and outputs.
