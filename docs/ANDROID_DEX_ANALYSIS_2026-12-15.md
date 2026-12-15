# Android DEX analysis — 2026-12-15

## Scope delivered

Morrow now has a native Rust DEX structural analyzer (android_dex.rs) and a dex-analyze CLI. APK security analysis invokes it for the conventional multidex sequence classes.dex through classes16.dex, with 64 MiB per-file and 128 MiB aggregate extraction limits.

The analyzer currently:
- validates DEX magic, header size, file size, endian tag, Adler-32 checksum, table bounds, and key string/type/method/class references;
- reads string IDs, type IDs, method IDs, class definitions and class-data encoded fields/methods;
- extracts code-item instruction arrays under explicit limits;
- walks instruction widths and recovers conservative leaders and branch/fall-through edges for goto and conditional branches;
- emits method samples and structural counts as JSON.

It deliberately reports metadata and CFG statistics, not recovered Java/Kotlin source. The former placeholder-source DEX path in the generic multi-runtime report is not used as evidence of decompilation.

## Real-binary validation

| Sample | DEX | Version | Strings | Types | Method IDs | Classes | Defined methods | Code items | Decoded instructions | Leaders | Edges |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Official F-Droid Client 2.0.3 | classes.dex | 037 | 62,734 | 12,751 | 65,003 | 11,168 | 59,793 | 57,281 | 861,342 | 202,968 | 162,098 |
| Official F-Droid Client 2.0.3 | classes2.dex | 037 | 63,884 | 13,093 | 65,236 | 11,271 | 61,035 | 58,551 | 900,398 | 182,380 | 135,214 |
| Official F-Droid Client 2.0.3 | classes3.dex | 037 | 11,294 | 2,991 | 9,668 | 2,091 | 8,333 | 8,212 | 135,131 | 26,470 | 19,804 |
| Facebook APKPure sample (supplementary only) | classes.dex | 035 | 31,191 | 5,602 | 24,405 | 4,495 | 20,775 | 17,546 | 365,276 | 89,300 | 77,045 |

All four DEX files passed the current parser and checksum checks with no parser errors. Both APKs also retained valid manifest and resource-table results. The Facebook sample is third-party sourced and is not official Meta release acceptance evidence.

## Limitations / not yet implemented

- No Java/Kotlin source decompilation or SSA/data-flow analysis.
- Switch payload target edges are not yet expanded; current switch handling only preserves the fall-through boundary.
- Exception-handler CFG edges, try/catch handler parsing, debug-info streams, annotations and full prototype signatures are not yet surfaced.
- MUTF-8 decoding is currently lossy for non-standard sequences; full modified UTF-8 / surrogate handling remains open.
- The SHA-1 DEX signature and map-list consistency are not yet validated.
- The instruction decoder is a structural width walker, not a complete semantic disassembler; unsupported/reserved opcodes need stricter version-aware handling.
- This is static analysis only; no Android runtime, ART execution, emulator or device validation was performed.

## Validation

Rust all-target tests: 66 library tests and 2 CLI tests passed after the final parser changes. The full Python suite passed with 1,311 tests, 8 skips and 129 subtests. A Python ArchiveContainerTriageEngine end-to-end run on the official F-Droid APK surfaced all three DEX reports and aggregated 129,161 defined methods, 124,044 code items, 1,896,871 decoded instructions, 411,818 conservative block leaders and 317,116 branch/fall-through edges. Real release-binary runs were performed on the official F-Droid APK and the supplementary Facebook sample.
