# Android DEX analysis — 2026-12-15

## Scope delivered

Morrow now has a native Rust DEX structural analyzer (android_dex.rs) and a dex-analyze CLI. APK security analysis invokes it for the conventional multidex sequence classes.dex through classes16.dex, with 64 MiB per-file and 128 MiB aggregate extraction limits.

The analyzer currently:
- validates DEX magic, header size, file size, endian tag, Adler-32 checksum, table bounds, and key string/type/method/class references;
- reads string IDs, type IDs, method IDs, class definitions and class-data encoded fields/methods;
- extracts code-item instruction arrays under explicit limits;
- walks instruction widths and recovers conservative leaders and branch/fall-through edges for goto and conditional branches;
- extracts bounded method-invocation references from invoke opcodes and maps them to DEX method IDs;
- reports a bounded inventory of selected security-relevant API references (TLS, WebView, crypto, permissions, PendingIntent and process execution) without claiming reachability or exploitability;
- counts selected register definitions and uses, seeds the incoming parameter register window as implicit entry definitions, and reports lexical def-use resolution totals.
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

- No Java/Kotlin source decompilation, SSA construction, CFG-aware reaching-definitions analysis, interprocedural data flow, or security-API reachability analysis. The new register metrics are a lexical linear pass only; they do not merge definitions across branches or exception edges and do not establish true reaching definitions. Unsupported opcode families may be omitted from register read/write accounting.
- Packed-switch and sparse-switch payload targets are expanded with bounds checks. Branches landing inside payload data or the middle of an instruction are discarded.
- Try-item and encoded catch-handler lists are parsed; conservative exceptional transfer edges are counted. This is not yet a verifier-grade CFG and does not model exact exception throwability or every runtime edge.
- DEX modified UTF-8 is decoded to UTF-16 code units, including encoded NUL and surrogate pairs; malformed and overlong encodings are rejected.
- The SHA-1 DEX signature and map-list consistency are not yet validated.
- The instruction decoder is a structural width walker, not a complete semantic disassembler; unsupported/reserved opcodes need stricter version-aware handling.
- This is static analysis only; no Android runtime, ART execution, emulator or device validation was performed.

## Validation

Rust all-target tests after the register-flow increment: 78 library tests and 2 CLI tests passed. The full Python suite is tracked in the final phase acceptance record. Release-binary runs were performed on the official F-Droid APK and the supplementary Facebook sample. Current official F-Droid totals: 129,161 defined methods, 124,044 code items, 1,895,598 decoded instructions, 409,322 conservative block leaders, 320,658 branch/fall-through edges, 3,566 switch targets, 92,929 conservative exceptional transfer edges and 476,268 invoke references. The bounded security-API inventory returned 17 distinct method references across its three DEX files. The supplementary Facebook sample returned 85,558 invoke references and 11 distinct security-API references.

## DEX invocation inventory phase

The invoke-reference increment is complete against a five-checkpoint phase plan: supported invoke opcode recognition; method-ID resolution; bounded deduplicated method inventory; security-relevant API marker classification; and release-binary plus Python bridge validation. **5/5 checkpoints passed (100% for this increment).**

Important interpretation: these are static method references found in instruction streams. They do not prove a method is reachable, called on a particular execution path, exploitable, or successfully used at runtime. The security marker list is a triage aid, not a vulnerability verdict. The unique general invoked-method sample is capped at 256 per DEX and security API references at 128 per DEX.

## Register def-use foundation increment

The Rust DEX analyzer now validates registers_size and ins_size for each code item and reports bounded totals for selected register definitions, register uses, and uses with a preceding lexical definition. Incoming parameter registers are treated as implicit entry definitions. The CLI and Python APK triage metadata expose these totals.

Interpretation boundary: this is a lexical instruction-order inventory (register_flow_mode=lexical_linear_not_ssa), not SSA, not CFG-aware reaching-definitions analysis, and not proof of runtime value flow. Control-flow joins, loops, exception paths, wide-register pairing, and some opcode-specific read/write semantics remain incomplete. It is groundwork for the next proper CFG data-flow phase.

### Real-binary register-flow evidence

The release CLI and Python archive bridge were rerun against the official F-Droid Client 2.0.3 APK after this increment. The APK contained 3/3 valid DEX files, with valid manifest and resource-table results. Across those DEX files the lexical pass counted **957,925 register definitions**, **1,776,662 register uses**, and **1,754,963 uses with a preceding lexical definition**. Existing invocation inventory remained at 476,268 references. No DEX parser errors were reported.

The supplementary Facebook APKPure sample (not an official Meta binary) produced 1 valid DEX with 175,038 definitions, 309,740 uses, and 306,348 lexical resolutions. These are parser-derived lexical counts, not validated runtime data-flow facts.
