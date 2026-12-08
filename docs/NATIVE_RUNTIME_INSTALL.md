# Native Runtime Installation

The Python wheel is platform-independent. Native libraries are separate release assets.
Download the matching platform/architecture asset, then place it in the installed
reverse_forge/native directory or set REVERSE_FORGE_NATIVE_LIBRARY to its absolute path.

## Verify before installation

Download RELEASE-MANIFEST.json and all release assets into one directory. Verify hashes,
source identity, and signed provenance before installing a native library:

    reverse-forge-verify-release --manifest dist/RELEASE-MANIFEST.json --dist-dir dist --expected-version 26.0.0 --expected-tag v26.0.0 --require-attestation --repo Midnight-Abyss/9R0JE6T-R10T --signer-workflow Midnight-Abyss/9R0JE6T-R10T/.github/workflows/release_and_benchmark.yml

This requires GitHub CLI (gh) and access to repository attestation records.
Do not install an artifact if verification fails. Manifest hashes alone are not
proof of publisher identity.

The loader searches the explicit environment path first, then package native,
package bin, and source-checkout native locations. It accepts platform-tagged
release asset names and Cargo's canonical library filename.

Release asset names:
- Linux x86-64: libreverse_forge_core-linux-x86_64.so
- Windows x64: reverse_forge_core-windows-x86_64.dll
- macOS x86-64: libreverse_forge_core-macos-x86_64.dylib
- macOS ARM64: libreverse_forge_core-macos-arm64.dylib

Every candidate must be a regular non-symlink file, load successfully, export the
expected backend identity, and pass ABI vectors. Invalid assets are rejected and
the loader ultimately uses the pure-Python reference backend.

Normal startup does not invoke Cargo or overwrite release artifacts. Developers
may explicitly opt into a local build with REVERSE_FORGE_BUILD_NATIVE=1.
