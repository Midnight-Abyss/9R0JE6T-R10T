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

Superseded by the 2026-12-15 native AXML implementation and AAPT2 differential validation recorded below.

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
| Android binary XML and manifest semantic decoding | Pass |
| Complete archive coverage | Fail |
| Confirmed finding validation / call-path data flow | Partial |

**Updated effective score: 66.7% (4 pass, 4 partial, 1 fail).** The DEX gate is now partial: bounded method-body parsing and Dalvik instruction decoding are implemented, but the explicit 100,000-instruction output cap, missing CFG/data-flow, and lack of source-level decompilation prevent a full pass.

## Required next engineering work

1. Complete DEX instruction coverage with configurable safe budgets, try/catch/debug-info parsing, CFG recovery, and register/data-flow analysis; retain the distinction between disassembly and source decompilation.
2. Resolve resources.arsc references and decode referenced network-security, backup, and data-extraction XML; independently validate resource resolution against AAPT2.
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

The earlier 50% and 55.6% scores are superseded by the updated 66.7% score after DEX method-body parsing and native AXML decoding landed. The Android manifest gate is now Pass for the tested real APK corpus; AAPT2 differential evidence and remaining resource-table limits are recorded in the superseding section below.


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

- AXML module tests: **13 passed, 0 failed**.
- Synthetic APK end-to-end: Rust ZIP extraction → AXML decode → JSON parse; recovered android.permission.INTERNET; asserted valid_axml=true.
- Python ArchiveContainerTriageEngine integration: synthetic APK returned the native manifest result in android_manifest_analysis and set android_manifest_valid_axml=true.
- Full repository validation after the current implementation: Rust **57 passed**; Python **1,311 passed, 8 skipped, 129 subtests passed**; one expected duplicate-ZIP-fixture warning.
- Release CLI built successfully.
- Superseded: the official F-Droid Client 2.0.3 APK and the supplementary Facebook APK were both processed through the current native decoder.

### Remaining limitations

- The archive-triage bridge depends on the matching native Rust CLI being built; when unavailable it reports native_axml_cli_unavailable instead of fabricating a result.
- Independent AAPT2 differential validation has been completed on the two APKs recorded in the superseding section below.
- Resource-table value resolution and referenced network-security/backup XML remain incomplete; component and intent-filter semantics are implemented and differentially validated.
- The tested real APK corpus demonstrates structural and manifest-semantic compatibility for the validated fields; broader corpus coverage remains necessary.

## Superseding AXML validation update — 2026-12-15

### Official-source artifact

- Package: org.fdroid.fdroid
- Source: official F-Droid repository, https://f-droid.org/repo/
- Version: 2.0.3, version code 2000053
- File size: 12,774,751 bytes
- SHA-256: dac55a0d17b1edf7e7286b48cfbd70c7c52fbb32a00af062c68830a437c47959
- The downloaded APK hash exactly matches the file hash in the official F-Droid index-v2.json metadata.

The independent Android XML oracle was Google AAPT2 2.20-16666295 from Google's official Maven repository. It is a validation-only tool, not a Morrow runtime dependency.

### AAPT2 differential results

| Artifact | Morrow result | AAPT2 comparison |
|---|---|---|
| Facebook third-party APK | Valid AXML; 2,430 strings; 3,030 elements; 100 permissions; 1,336 components; min/target SDK 28/36 | 100 permission declarations and 1,336 component declarations matched; zero mismatches in component names/types, exported values, intent filters, actions, categories, data constraints, permissions, and authorities |
| F-Droid Client 2.0.3 | Valid AXML; 212 strings; 177 elements; 31 permissions; 36 components; min/target SDK 24/37 | 31/31 permissions and 36/36 components matched; zero component-semantic mismatches; all 16 application attributes and both SDK values matched exactly |

The Python ArchiveContainerTriageEngine bridge was exercised end-to-end on both APKs. It returned valid_axml=true, the expected permission/component counts, and android_manifest_valid_axml=true in the normal archive report.

The Facebook APK remains third-party distribution evidence, not a Meta-signed release. The F-Droid artifact is official-repository evidence, with its downloaded SHA-256 checked against the repository index.

### Current implementation coverage

- Structural AXML chunk framing, declared-size and 4-byte alignment validation.
- UTF-8 and UTF-16 string-pool decoding and typed attribute parsing.
- Element nesting and component hierarchy tracking.
- Android resource-map handling and framework-attribute namespace/name recovery.
- Permission, component, SDK, and selected application attribute extraction.
- Explicit and target-SDK-dependent inferred android:exported handling.
- Effective component enabled-state handling.
- Intent-filter, action, category, data, permission, and authority association.

### Remaining limits

- resources.arsc resource-value resolution is not implemented. Referenced network-security, backup, and data-extraction XML remain unresolved.
- Effective cleartext policy, backup inclusion/exclusion rules, and trust-anchor/pinning behavior cannot be concluded from manifest references alone.
- Unknown framework attributes outside the bounded name/resource-ID map may remain generic; broaden the attribute corpus and differential tests.
- Reconstructed XML is a structural representation, not guaranteed byte-faithful or fully faithful source XML.
- A manifest-declared exported component is an attack-surface observation, not a vulnerability by itself. Runtime reachability, permission enforcement, and implementation-level authorization still require code-path and device/runtime validation.

The AXML acceptance gate is now Pass for structural and manifest-semantic decoding against the tested real APK corpus. Resource-table reference resolution and runtime assessment remain separate incomplete capabilities.

### F-Droid manifest attack-surface observations (not vulnerability claims)

The manifest-derived inventory for the official F-Droid APK reports 4 enabled, exported components without a manifest-level permission, 2 disabled exported components without a manifest-level permission, 4 exported components protected by a declared permission, and 23 intent filters. These are entry-point candidates for code-path and runtime authorization review; they are not confirmed vulnerabilities.

AAPT2 was also used as an external oracle to resolve the manifest's resource references:

- networkSecurityConfig @0x7f14000a resolves to res/8G.xml. Its base-config permits cleartext traffic and trusts system and user certificate sources; a domain-config permits cleartext for onion, while another domain group disables cleartext for listed service domains. Certificate-transparency settings differ between the base and domain configurations.
- dataExtractionRules @0x7f140000 resolves to res/Lz.xml. Cloud-backup and device-transfer rules exclude the file domain root; cloud backup also sets disableIfNoEncryptionCapabilities=true.
- fullBackupContent @0x7f140001 resolves to res/Qq.xml and excludes the file domain root.

These are configuration observations, not findings of exploitable weaknesses. The effective policy depends on Android platform behavior and application runtime context. Morrow itself still reports these resource IDs as unresolved; the AAPT2 output above defines the next resource-table implementation and regression target.
