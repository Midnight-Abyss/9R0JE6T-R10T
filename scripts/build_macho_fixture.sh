#!/usr/bin/env bash
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
clang -target x86_64-apple-macos11 -c "$ROOT/tests/fixtures/macho_x86_64_fixture.c" -o "$ROOT/tests/fixtures/macho_x86_64_fixture.o"
