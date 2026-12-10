import subprocess
import sys
import unittest
from pathlib import Path

from reverse_forge.analysis_orchestrator import AnalysisCancelled
from reverse_forge.parser_fuzz_harness import (
    MAX_FUZZ_INPUT_BYTES,
    run_smoke,
    fuzz_one_input,
)


class ParserFuzzHarnessTests(unittest.TestCase):
    def test_deterministic_smoke_corpus_runs(self):
        self.assertGreaterEqual(run_smoke(), 40)

    def test_unknown_and_empty_inputs_are_ignored(self):
        self.assertIsNone(fuzz_one_input(b""))
        self.assertIsNone(fuzz_one_input(b"ordinary text"))

    def test_oversized_input_is_skipped_before_parser_dispatch(self):
        self.assertIsNone(fuzz_one_input(b"MZ" + b"x" * MAX_FUZZ_INPUT_BYTES))

    def test_work_budget_cancellation_is_contained(self):
        self.assertIsNone(fuzz_one_input(b"MZ" + bytes(126), max_checkpoints=0))

    def test_script_smoke_cli_runs_from_repository_root(self):
        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / "scripts" / "fuzz_binary_parsers.py"
        result = subprocess.run(
            [sys.executable, str(script), "--smoke"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("deterministic inputs", result.stdout)

    def test_invalid_work_budget_is_rejected(self):
        with self.assertRaises(ValueError):
            fuzz_one_input(b"MZ" + bytes(126), max_checkpoints=-1)


if __name__ == "__main__":
    unittest.main()
