# Function boundary and CFG recovery

## Objective

Constrain per-function analysis to defensible code ranges and avoid treating arbitrary bytes as instructions or function starts.

## Findings

- Function discovery previously scanned every byte in `.text` for opcode byte `0xE8`, even when the byte occurred inside an immediate or embedded data.
- ELF symbol parsing retained symbol names but discarded `st_size` and did not distinguish `STT_FUNC` from other symbol types.
- Discovered function sizes were estimated as the distance to the next candidate, then forced to at least 16 bytes.
- Per-function disassembly used a fixed 1024-byte slice and followed direct calls into callees, allowing caller and callee instructions to appear in one analysis bundle.
- Hex rows could extend 512 bytes beyond the actual decoded function range.
- CFG fallthrough handling recognized `jmp` but not other unconditional branch mnemonics such as ARM64 `b`.

## Implemented

### Function discovery and boundaries

- ELF `STT_FUNC` entries are tracked separately from general symbols.
- Valid ELF `st_size` values are used as high-confidence function extents.
- For functions without a reliable symbol size, the range is conservatively bounded by the next discovered function start or executable text end and labelled low confidence.
- Function discovery now decodes instructions from known entry points and discovers direct call targets only from decoded call instructions. It no longer scans arbitrary byte offsets for `0xE8`.
- Discovered entries include `boundary_source` and `confidence` metadata.

### Function-level traversal

- The recursive disassembler now supports `follow_calls=False` and explicit `stop_vas` boundary sentinels. Defaults preserve prior call-traversal behavior for existing callers.
- Function analysis disables call traversal and uses the selected function's bounded range.
- Hex rows are limited to the same bounded file-backed extent as the function analysis.
- Function bundles expose boundary provenance and confidence.

### CFG

- Unconditional `jmp` and `b` terminators no longer receive a fallthrough successor.
- Conditional branches retain their internal target and fallthrough edges when those blocks are decoded.

## Tests added

`tests/test_function_boundaries_cfg.py` uses deterministic x86-64 byte fixtures to check:
- False function discovery from an `E8` byte inside a `mov` immediate
- Discovery of a direct call target from a decoded instruction
- Caller/callee separation in per-function analysis
- High-confidence ELF symbol-size boundary handling
- Optional call traversal and hard stop addresses
- No CFG fallthrough after an unconditional jump

## Validation status

Tests are committed as regression coverage but have not been executed in a clean local environment or confirmed by CI. Runtime validation against compiled ELF and PE samples, including stripped binaries and hot/cold function splitting, remains outstanding.

## Known limitations

- Non-ELF formats without reliable function-size metadata currently receive heuristic boundaries.
- A next-function boundary is conservative, not proof of a true function end; non-contiguous functions, hot/cold splitting, tail calls, and overlapping code require richer format-specific metadata and analysis.
- The pure-Python decoder's instruction coverage still limits discovery quality. Unsupported opcodes must not be treated as authoritative disassembly.
