# Real-Binary Acceptance Report — 2026-12-14

## Scope

Offline static analysis of a third-party Facebook Android APK. No live Facebook endpoints, accounts, or production services were contacted.

- Package: **com.facebook.katana**
- Download source: APKPure distribution endpoint; not independently verified against Google's Play Store or Meta's release channel.
- Requested version code: **473623843**
- File size: approximately 97 MiB
- SHA-256: **fb0452bb8a987de6214b80607dad420f639ba8d6f843c7acec2f1ca04843bd47**

## Execution result

Morrow's container-triage command identified the APK and completed in approximately 1.45 seconds after the archive guard was corrected.

| Measurement | Result |
|---|---:|
| Archive entries declared | 42,531 |
| Entries inspected | 128 |
| Archive entries inspected by count | 0.301% |
| Uncompressed bytes processed | 7,249,472 |
| DEX payloads identified | 2 |
| ARM64 JNI libraries identified | 15 |
| Executable/bytecode payloads recognized | 17 |
| Unsafe paths / symlinks / special files among inspected members | 0 |
| Duplicate or case-fold collision paths among inspected members | 0 |
| Encrypted members / read errors among inspected members | 0 |
| ZIP-bomb guard triggered | No |
| Full archive analysis | No — bounded inspection |

The archive policy now accepts up to 65,536 entries and selects high-value members (Android manifest, DEX, native libraries, executable and script formats) before ordinary resources. It retains the per-member and total-uncompressed-size safeguards. The report deliberately marks the result incomplete when the member cap is reached.

## DEX analysis

The classes.dex payload was processed by bytecode-audit.

| DEX field | Result |
|---|---:|
| DEX version | 035 |
| File size | 3,522,852 bytes |
| String IDs | 31,191 |
| Recovered non-empty strings | 31,190 |
| Type IDs | 5,602 |
| Method IDs | 24,405 |
| Class definitions | 4,495 |
| String/type/method/class tables | Bounds checks passed |
| Method code items decoded | 0 |

The DEX parser now recovers bounded string, type, method-reference, and class-descriptor metadata. It no longer emits fabricated Dalvik instructions or placeholder MainActivity pseudocode.

**Important limitation:** method code_item disassembly and source-level decompilation are not implemented. The JSON report includes at most 2,048 recovered strings and bounded symbol samples. This is metadata extraction, not a full DEX reverse-engineering result.

The class sample includes Facebook namespaces and components associated with Profilo, Dextricks, Breakpad, JNI, and profiling/trace providers. These are descriptive observations, not security findings.

## Native ELF analysis

Morrow extracted and audited all 15 ARM64 JNI libraries.

- Architecture: AArch64 across all 15.
- NX: enabled across all 15.
- RELRO: Full across all 15.
- Stack-canary metadata absent in:
  - libdistract-config.so
  - libbreakpad_cpp_helper.so

The scanner emitted five heuristic flags:

| Candidate | Library | Scanner rule | Assessment |
|---|---|---|---|
| CWE-120 | libbreakpad.so | imports sprintf | Unconfirmed; import alone does not prove an unsafe call or controllable input |
| CWE-120 | libc++_shared.so | imports sscanf | Unconfirmed; common runtime symbol, call-site context required |
| CWE-120 | libsuperpack-jni.so | imports strcpy | Unconfirmed; call-site and data-flow validation required |
| CWE-426 | libfbunwindstack.so | RUNPATH $ORIGIN | Likely false positive for an app-relative library path; loader context required |
| CWE-426 | libunwindstack_binary.so | RUNPATH includes $ORIGIN/... | Unconfirmed; relative path is not automatically attacker-controlled |

The ELF reports also identify dlopen, dlsym, mmap, mprotect, and ptrace in selected libraries. These capabilities can be legitimate for loaders, profilers, crash handlers, and unwinders; they are not vulnerabilities by themselves.

**Confirmed vulnerabilities: 0.** No exploitability claim is made from symbol imports or RUNPATH metadata alone.

## Android manifest and runtime coverage

The container scanner recognized AndroidManifest.xml as binary XML but did not decode its permission, component, intent-filter, exported-component, backup, cleartext-traffic, or network-security configuration values.

No Android runtime installation, emulator execution, Frida instrumentation, network traffic capture, TLS behavior assessment, or backend/API testing was performed.

## Acceptance score

This is an Android APK real-binary acceptance score, not an overall Morrow project-completion percentage. Nine gates are equally weighted; partial gates receive half credit.

| Gate | Status |
|---|---|
| Artifact ingestion and format recognition | Pass |
| Archive structure and path-safety triage | Pass |
| DEX/JNI payload discovery and extraction | Pass |
| DEX metadata and string-table recovery | Partial |
| Native ELF mitigation/import inspection | Partial |
| DEX method-body parsing and Dalvik disassembly | Partial |
| Android manifest semantic decoding | Partial |
| Complete archive coverage | Fail |
| Confirmed finding validation / call-path data flow | Partial |

**Updated effective score: 61.1% (3 pass, 5 partial, 1 fail).** The DEX gate is now partial: bounded method-body parsing and Dalvik instruction decoding are implemented, but the explicit 100,000-instruction output cap, missing CFG/data-flow, and lack of source-level decompilation prevent a full pass.

## Required next engineering work

1. Complete DEX instruction coverage with configurable safe budgets, try/catch/debug-info parsing, CFG recovery, and register/data-flow analysis; retain the distinction between disassembly and source decompilation.
2. Integrate the native AXML decoder into ArchiveContainerTriageEngine; validate it against official-source APK manifests and independently compare permission/component/security-attribute results.
3. Extend the container report to make bounded/truncated coverage explicit in the top-level summary and prioritize all executable payload variants.
4. Replace import-only CWE-120 and generic $ORIGIN heuristics with call-site, argument provenance, writable-directory, and loader-context validation.
5. Add independent differential checks against established Android tooling before describing the output as a security assessment.

## Conclusion

Morrow can ingest a real APK, perform bounded archive triage, identify and extract DEX/ARM64 payloads, recover DEX metadata, and inspect native ELF hardening/import metadata. It cannot yet produce a complete Android application security assessment. The current output is useful for reconnaissance and triage, but not sufficient to claim a clean application or confirmed vulnerabilities.

## Follow-up implementation — DEX method-body parsing (2026-12-14)

The first acceptance blocker, DEX method-body parsing, has been implemented in
reverse_forge/bytecode_clr_dex_wasm_engine.py.

### Implemented

- Validates DEX header size, endian tag, declared file size, and bounded table ranges.
- Parses string, type, prototype, field, method, and class definition tables.
- Parses class_data_item ULEB128 sequences, including encoded field and method lists.
- Resolves method descriptors and signatures from class/type/prototype/string tables.
- Parses bounded code_item headers and instruction arrays.
- Decodes Dalvik instruction widths/formats, register operands, literals, string references,
  method references, field references, and switch/array-data payload extents.
- Keeps instruction output capped at 100,000 instructions and reports whether the cap was reached.
- Does not claim Java source reconstruction; output is Dalvik disassembly.

### Validation

- DEX-specific regression module: **9 passed**.
- Synthetic DEX fixture: one class, one defined method, one code item, and two Dalvik instructions decoded.
- Facebook classes.dex:
  - 4,495 classes in the independent Androguard parse and 4,495 in Morrow.
  - 20,775 methods in the independent Androguard parse and 20,775 defined methods in Morrow.
  - 17,546 methods with code in Androguard and 17,546 code items parsed by Morrow.
  - Morrow decoded 100,000 instructions before reaching its explicit output cap; no instruction decode errors were observed in this run.
- Independent validation used Androguard in a temporary /tmp target; it is not a runtime dependency.

### Remaining limitations

- The instruction output cap means this Facebook run does not yet claim complete instruction coverage.
- DEX try/catch handler structures, debug-info streams, full control-flow graph recovery,
  register/data-flow analysis, and source-level decompilation remain future work.
- DEX 041 container semantics and compact DEX variants need separate compatibility tests.

### Acceptance score reconciliation

The earlier 50% and 55.6% scores are superseded by the updated 61.1% score after DEX method-body parsing and native AXML decoding landed. The Android manifest gate is now partial: the dedicated Rust CLI accepts raw AXML or an APK, but the parser has synthetic-fixture validation and is now exposed in the Python archive-triage report, but it has not yet been checked against a production APK manifest. Printable-string scanning is not semantic decoding.


## Follow-up implementation — native Android binary XML decoding (2026-12-15)

### Implemented in Rust

- Structural AXML chunk framing and declared-size validation.
- UTF-8 and UTF-16 string-pool decoding, including character-length and terminator checks.
- Start/end element and namespace chunk bounds validation.
- Typed attribute value decoding and Android namespace-aware extraction.
- Permission, component, SDK, and selected application security attribute extraction.
- Bounded string, element, attribute, output, ZIP entry-count, and manifest-size handling.
- morrow-rs axml-decode <manifest.axml|application.apk> accepts either a raw compiled manifest or an APK containing exactly one AndroidManifest.xml.
- Strict JSON output through serde_json; duplicate manifests and oversized manifest/entry sets are rejected.

### Validation evidence

- AXML unit tests: **6 passed, 0 failed**.
- Synthetic APK end-to-end: Rust ZIP extraction → AXML decode → JSON parse; recovered android.permission.INTERNET; asserted valid_axml=true.
- Python ArchiveContainerTriageEngine integration: synthetic APK returned the native manifest result in android_manifest_analysis and set android_manifest_valid_axml=true.
- Full repository validation after integration: Rust **50 passed**; Python **1,311 passed, 8 skipped, 129 subtests passed**; one expected duplicate-ZIP-fixture warning.
- Release CLI built successfully.
- No official-source production APK manifest has yet been used to validate this decoder. The earlier third-party Facebook APK was not reprocessed through this implementation.

### Remaining limitations

- The archive-triage bridge depends on the matching native Rust CLI being built; when unavailable it reports native_axml_cli_unavailable instead of fabricating a result.
- No independent differential comparison against aapt2, Apktool, or Androguard has been completed for AXML.
- Intent filters, exported-component resolution, resource-table references, network-security XML resolution, and faithful XML serialization remain incomplete.
- The current synthetic APK proves the CLI path and basic permission extraction, not compatibility with the full Android binary XML corpus.
