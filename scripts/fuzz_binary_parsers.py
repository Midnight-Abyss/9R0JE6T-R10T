#!/usr/bin/env python3
"""Run deterministic parser smoke tests or optional Atheris coverage-guided fuzzing."""
from __future__ import annotations

import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))


def main() -> int:
    if "--smoke" in sys.argv:
        from reverse_forge.parser_fuzz_harness import run_smoke
        print(f"Parser fuzz smoke completed: {run_smoke()} deterministic inputs")
        return 0

    if "--seed-corpus" in sys.argv:
        from reverse_forge.parser_fuzz_harness import write_seed_corpus
        index = sys.argv.index("--seed-corpus")
        if index + 1 >= len(sys.argv):
            print("Usage: fuzz_binary_parsers.py --seed-corpus DIRECTORY")
            return 2
        destination = Path(sys.argv[index + 1]).expanduser().resolve()
        count = write_seed_corpus(destination)
        print(f"Wrote {count} parser seeds to {destination}")
        return 0

    if "--replay-corpus" in sys.argv:
        from reverse_forge.parser_fuzz_harness import replay_corpus
        index = sys.argv.index("--replay-corpus")
        if index + 1 >= len(sys.argv):
            print("Usage: fuzz_binary_parsers.py --replay-corpus DIRECTORY")
            return 2
        source = Path(sys.argv[index + 1]).expanduser().resolve()
        count = replay_corpus(source)
        print(f"Replayed {count} bounded parser corpus inputs from {source}")
        return 0

    try:
        import atheris
    except ImportError:
        print("Atheris is optional. Install with: pip install '.[fuzz]' or use --smoke.")
        return 2

    with atheris.instrument_imports():
        from reverse_forge.parser_fuzz_harness import fuzz_one_input

    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
