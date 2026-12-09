import tempfile
import unittest
from pathlib import Path

from reverse_forge.analysis_orchestrator import (
    AnalysisCommand, AnalysisCommandRegistry, AnalysisOrchestrator, AnalysisState,
)


class TestAnalysisCheckpointResume(unittest.TestCase):
    def test_state_round_trip_preserves_facts_and_results(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"checkpoint target")
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "one": AnalysisCommand("one", "first", produces={"one"},
                                       runner=lambda state: {"one": "done"}),
                "two": AnalysisCommand("two", "second", requires={"one"}, produces={"two"},
                                       runner=lambda state: {"two": "done"}),
            }
            first = AnalysisOrchestrator(str(target), registry=registry)
            state = first.run(max_steps=1)
            self.assertEqual(state.stop_reason, "max_steps_reached")
            restored = AnalysisState.from_dict(
                state.to_dict(), target_path=str(target),
                target_sha256=state.sha256, target_size=state.size)
            self.assertEqual(restored.completed_commands, ["one"])
            self.assertEqual(restored.facts["one"], "done")
            resumed = AnalysisOrchestrator(str(target), registry=registry, resume_state=restored.to_dict())
            final = resumed.run(max_steps=5)
            self.assertEqual(final.completed_commands, ["one", "two"])
            self.assertEqual([r.command_id for r in final.results], ["one", "two"])
            self.assertEqual(final.facts["two"], "done")

    def test_checkpoint_rejects_changed_target_and_unknown_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"first")
            state = AnalysisOrchestrator(str(target)).state.to_dict()
            target.write_bytes(b"second")
            with self.assertRaises(ValueError):
                AnalysisState.from_dict(state, target_path=str(target),
                    target_sha256=__import__("hashlib").sha256(b"second").hexdigest(),
                    target_size=len(b"second"))
            target.write_bytes(b"first")
            state["unexpected"] = True
            with self.assertRaises(ValueError):
                AnalysisState.from_dict(state, target_path=str(target),
                    target_sha256=__import__("hashlib").sha256(b"first").hexdigest(),
                    target_size=len(b"first"))


if __name__ == "__main__":
    unittest.main()
