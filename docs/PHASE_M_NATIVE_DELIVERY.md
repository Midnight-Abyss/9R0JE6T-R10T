# Phase M — Cross-Platform Native Delivery

| Platform | Rust target | Native asset |
|---|---|---|
| Linux x86-64 | x86_64-unknown-linux-gnu | libreverse_forge_core-linux-x86_64.so |
| Windows x64 | x86_64-pc-windows-msvc | reverse_forge_core-windows-x86_64.dll |
| macOS x86-64 | x86_64-apple-darwin | libreverse_forge_core-macos-x86_64.dylib |
| macOS ARM64 | aarch64-apple-darwin | libreverse_forge_core-macos-arm64.dylib |

Native libraries are separate release assets; the Python wheel remains platform-independent.
The runtime loader uses the Cargo cdylib filename for the current host, including Windows'
no-lib-prefix convention.

CI builds each target on a native hosted runner and asserts that the expected non-empty library
exists. The tag release workflow uploads each native artifact separately, merges the artifacts
for packaging, and hashes .so, .dll, and .dylib files in RELEASE-MANIFEST.json.

Local checks do not prove Windows/macOS ABI loading or hosted runner availability. Those remain
unverified until GitHub Actions executes successfully. SHA-256 manifests are checksums, not
cryptographic signatures or provenance attestations.
