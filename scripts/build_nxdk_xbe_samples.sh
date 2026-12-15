#!/usr/bin/env bash
# Rebuild a pinned set of NXDK Xbox XBE samples. Binaries stay in the local research corpus.
set -euo pipefail
NXDK_DIR="${NXDK_DIR:-/home/reforge/morrow-external/nxdk}"
EXPECTED_COMMIT="848bc0e9b4cfbc07905b95acd63d7a08f82f89dc"
JOBS="${JOBS:-2}"
actual="$(git -C "$NXDK_DIR" rev-parse HEAD)"
if [[ "$actual" != "$EXPECTED_COMMIT" ]]; then
  echo "NXDK commit mismatch: expected $EXPECTED_COMMIT, got $actual" >&2
  exit 2
fi
eval "$("$NXDK_DIR/bin/activate" -s)"
samples=(hello hello++ triangle led gamma gamma-fade usb httpd httpd_bsd winapi_drivelist)
for name in "${samples[@]}"; do
  make -C "$NXDK_DIR/samples/$name" -j"$JOBS"
  test -s "$NXDK_DIR/samples/$name/bin/default.xbe"
done
echo "Built ${#samples[@]} XBE samples from pinned NXDK source."
