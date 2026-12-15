#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CLANG=clang
SRC="$ROOT/tests/fixtures/arch_matrix/morrow_arch_fixture.c"
mkdir -p "$(dirname "$SRC")"
cat > "$SRC" <<'C'
/* One source compiled for multiple target triples to prevent split leakage. */
int morrow_arch_fixture(int value) { return value + 42; }
C
compile() {
  local target="$1" output="$2"
  mkdir -p "$(dirname "$output")"
  "$CLANG" -target "$target" -O0 -g0 -c "$SRC" -o "$output"
}
compile aarch64-linux-gnu "$ROOT/tests/fixtures/arch_matrix/aarch64/morrow_arch_fixture.o"
compile armv7-linux-gnueabihf "$ROOT/tests/fixtures/arch_matrix/armv7/morrow_arch_fixture.o"
compile riscv64-linux-gnu "$ROOT/tests/fixtures/arch_matrix/riscv64/morrow_arch_fixture.o"
compile wasm32-unknown-unknown "$ROOT/tests/fixtures/arch_matrix/wasm32/morrow_arch_fixture.wasm"
