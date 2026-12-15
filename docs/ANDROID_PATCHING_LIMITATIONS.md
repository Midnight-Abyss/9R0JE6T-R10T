# Android analysis and patching capability boundary

Last reviewed: 2026-12-15

Static parsing is not patching, and a successful ZIP rewrite is not proof of an installable or behavior-preserving APK.

## Current capability matrix

| Capability | Status | Evidence / boundary |
|---|---|---|
| APK ZIP central-directory inspection | Implemented, bounded | Duplicate-name detection and archive safety checks; ZIP64/multi-disk are rejected by the Android safety path. |
| Android binary manifest parsing | Partial | AXML structure and component/permission analysis; not a full lossless XML round-trip editor. |
| Android resources.arsc parsing | Partial | Default simple values and some resource-backed XML resolution; non-default configs, complex bags and complete theme/style resolution remain incomplete. |
| DEX metadata parsing | Partial | Header, checksum, strings, types, methods, class definitions and bounded code-item extraction. |
| DEX control-flow recovery | Partial | Branches, packed/sparse switch payload targets, and conservative try/catch exceptional edges; not a complete verifier-grade CFG or semantic disassembler. |
| Java/Kotlin source decompilation | Not implemented | The previous DEX source placeholder was removed. No fabricated source is emitted. |
| DEX instruction/method rewriting | Not implemented | No assembler, register allocator, branch/payload relocation, debug-info rewrite or verifier-preserving method patcher. |
| Manifest/resource mutation | Not implemented | No safe binary XML or resources.arsc write-back/round-trip pipeline. |
| APK rebuild and alignment | Not implemented | No APK rebuild acceptance path using official build tools, zipalign, or equivalent verification. |
| APK signing and certificate handling | Not implemented | No apksigner signing, v1/v2/v3/v4 signature verification, key custody, rotation, or signer identity continuity workflow. |
| Install/runtime validation | Not implemented | No emulator/device install, ART verification, app launch, instrumentation, regression or runtime behavior checks. |
| Patch integrity and reproducibility | Not implemented | No deterministic patch manifest, before/after hashes, provenance, rollback artifact, or reproducible rebuild proof. |

## Why patching is not a small extension

A valid DEX patch can require coordinated updates to instruction widths, branch offsets, switch payload offsets, try ranges, encoded catch handlers, code-item alignment, debug streams, map-list offsets, SHA-1 signature and Adler-32 checksum. A byte-level edit that omits one of these can produce a malformed DEX or subtly alter control flow.

APK-level changes also invalidate APK signing blocks. Repacking entries alone does not restore Android signature validity. Signing with a different key changes signer identity and can prevent updates over an installed app. zipalign must be performed before signing, and final signatures must be verified after all byte-changing operations.

## Patching acceptance gates

Patching remains 0/8 accepted until each gate has executable evidence:

1. DEX instruction assembler/disassembler round-trip with semantic equivalence.
2. Register and branch/payload relocation with verifier-compatible output.
3. Try/catch and debug metadata preservation or explicit safe rewrite.
4. Binary manifest/resources mutation with independent aapt2/apktool oracle comparison.
5. Deterministic APK rebuild and ZIP integrity validation.
6. zipalign plus official apksigner sign and verify.
7. Before/after hashes, patch manifest, provenance, signer identity and rollback record.
8. Install and runtime regression on a controlled emulator/device, including app launch and relevant security tests.

Do not describe a binary as patched, rebuilt, signed, installable or behavior-preserving until all relevant gates pass. Production signing keys must never be embedded in Morrow or stored in repository history; use operator-controlled keystores or a managed signing service.

## Immediate next implementation targets

- Continue DEX parser hardening and full method/prototype metadata.
- Add explicit unsupported/partial states to all decompiler and patching surfaces.
- Build a non-mutating patch-plan and preflight report before implementing binary rewriting.
- Implement mutation only behind an explicit, hash-bound human approval boundary and on a copy of the input artifact.
