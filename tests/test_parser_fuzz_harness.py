import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from reverse_forge.analysis_orchestrator import AnalysisCancelled
from reverse_forge.parser_fuzz_harness import (
    MAX_FUZZ_INPUT_BYTES,
    run_smoke,
    write_seed_corpus,
    replay_corpus,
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

    def test_seed_corpus_contains_synthetic_and_compiled_elf_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            count = write_seed_corpus(temp)
            files = sorted(Path(temp).iterdir())
            self.assertGreaterEqual(count, 10)
            self.assertTrue(any(path.suffix == ".elf" for path in files))
            self.assertTrue(any(path.suffix == ".zip" for path in files))

    def test_seed_corpus_replay_is_deterministic_and_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            count = write_seed_corpus(temp)
            self.assertEqual(replay_corpus(temp), count)
            outside = Path(temp).parent / "morrow-fuzz-outside-seed.bin"
            outside.write_bytes(b"outside-corpus")
            self.addCleanup(lambda: outside.exists() and outside.unlink())
            link = Path(temp) / "outside-link"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is unavailable on this platform")
            self.assertEqual(replay_corpus(temp), count)

    def test_replay_corpus_identifies_the_seed_that_raises(self):
        from reverse_forge import parser_fuzz_harness

        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "bad-seed.zip").write_bytes(b"seed")
            with patch.object(parser_fuzz_harness, "fuzz_one_input", side_effect=ValueError("bad seed")):
                with self.assertRaisesRegex(RuntimeError, "parser_corpus_seed_failed:bad-seed.zip"):
                    replay_corpus(temp)

    def test_repository_coverage_corpus_replays_without_optional_dependencies(self):
        repo_root = Path(__file__).resolve().parents[1]
        corpus = repo_root / "tests" / "fuzz_corpus"
        self.assertGreaterEqual(replay_corpus(corpus), 150)

    def test_script_replay_corpus_cli_runs_from_repository_root(self):
        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / "scripts" / "fuzz_binary_parsers.py"
        corpus = repo_root / "tests" / "fuzz_corpus"
        expected = replay_corpus(corpus)
        result = subprocess.run(
            [sys.executable, str(script), "--replay-corpus", str(corpus)],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Replayed {expected} bounded parser corpus inputs", result.stdout)

    def test_script_seed_corpus_cli_runs_from_repository_root(self):
        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / "scripts" / "fuzz_binary_parsers.py"
        with tempfile.TemporaryDirectory() as temp:
            result = subprocess.run(
                [sys.executable, str(script), "--seed-corpus", temp],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("parser seeds", result.stdout)
            self.assertGreaterEqual(len(list(Path(temp).iterdir())), 10)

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
