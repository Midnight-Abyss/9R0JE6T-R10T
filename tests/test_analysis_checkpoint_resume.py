import tempfile
import unittest
from pathlib import Path

from reverse_forge.analysis_orchestrator import (
    AnalysisCommand, AnalysisCommandRegistry, AnalysisOrchestrator, AnalysisState,
)


class TestAnalysisCheckpointResume(unittest.TestCase):
    def test_builtin_commands_are_explicitly_safe_to_repeat_but_custom_defaults_are_not(self):
        registry = AnalysisCommandRegistry()
        self.assertEqual(len(registry.list()), 21)
        self.assertTrue(all(
            command.replay_policy == "safe_repeat_read_only"
            for command in registry.list()
        ))
        custom = AnalysisCommand(
            "custom", "custom action", produces={"custom"},
            runner=lambda state: {"custom": True},
        )
        self.assertEqual(custom.replay_policy, "reconcile_required")

    def test_command_lifecycle_intent_precedes_runner_and_outcome_follows_checkpoint(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"lifecycle target")
            sequence = []
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "single": AnalysisCommand(
                    "single", "one safe command", produces={"single"},
                    runner=lambda state: (sequence.append("runner") or {"single": True}),
                )
            }
            state = AnalysisOrchestrator(str(target), registry=registry).run(
                max_steps=1,
                checkpoint_callback=lambda payload: sequence.append("checkpoint"),
                command_event_callback=lambda event: sequence.append(event["type"]),
            )
            self.assertEqual(sequence, [
                "command_intent", "runner", "checkpoint", "command_outcome"
            ])
            self.assertEqual(state.completed_commands, ["single"])

    def test_failed_intent_persistence_prevents_command_dispatch(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"no dispatch without durable intent")
            calls = []
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "single": AnalysisCommand(
                    "single", "one command", produces={"single"},
                    runner=lambda state: (calls.append("runner") or {"single": True}),
                )
            }

            def fail_to_persist(event):
                if event["type"] == "command_intent":
                    raise OSError("durable journal unavailable")

            with self.assertRaisesRegex(OSError, "journal unavailable"):
                AnalysisOrchestrator(str(target), registry=registry).run(
                    max_steps=1, command_event_callback=fail_to_persist
                )
            self.assertEqual(calls, [])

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

    def test_failed_command_is_quarantined_and_independent_work_continues(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"failure isolation target")
            calls = []
            registry = AnalysisCommandRegistry()
            def fail(state):
                calls.append("fragile")
                raise OSError("transient read failure")
            registry._commands = {
                "fragile": AnalysisCommand("fragile", "fails", produces={"fragile_fact"}, runner=fail),
                "dependent": AnalysisCommand("dependent", "needs failed fact",
                    requires={"fragile_fact"}, produces={"dependent_fact"},
                    runner=lambda state: {"dependent_fact": True}),
                "independent": AnalysisCommand("independent", "independent work",
                    produces={"independent_fact"},
                    runner=lambda state: (calls.append("independent") or {"independent_fact": True})),
            }
            state = AnalysisOrchestrator(str(target), registry=registry).run(max_steps=10)
            self.assertEqual(calls, ["fragile", "independent"])
            self.assertEqual(state.failed_commands, ["fragile"])
            self.assertIn("independent", state.completed_commands)
            self.assertNotIn("dependent", state.completed_commands)
            self.assertEqual(state.stop_reason, "no_runnable_commands")
            self.assertEqual([r.status for r in state.results], ["FAILED", "COMPLETED"])
            self.assertIn("OSError", state.results[0].error)

    def test_failed_command_checkpoint_resumes_without_repeating_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"failure resume target")
            calls = []
            registry = AnalysisCommandRegistry()
            def fail(state):
                calls.append("fragile")
                raise OSError("fixture failure")
            registry._commands = {
                "fragile": AnalysisCommand("fragile", "fails", produces={"fragile_fact"}, runner=fail),
                "independent": AnalysisCommand("independent", "independent",
                    produces={"independent_fact"},
                    runner=lambda state: (calls.append("independent") or {"independent_fact": True})),
            }
            first = AnalysisOrchestrator(str(target), registry=registry).run(max_steps=1)
            self.assertEqual(first.failed_commands, ["fragile"])
            self.assertEqual(first.stop_reason, "max_steps_reached")
            restored = AnalysisState.from_dict(first.to_dict(), target_path=str(target),
                target_sha256=first.sha256, target_size=first.size)
            resumed_orchestrator = AnalysisOrchestrator(str(target), registry=registry,
                resume_state=restored.to_dict())
            self.assertNotIn("fragile", resumed_orchestrator.planner.plan(resumed_orchestrator.state))
            second = resumed_orchestrator.run(max_steps=10)
            self.assertEqual(calls, ["fragile", "independent"])
            self.assertEqual(second.failed_commands, ["fragile"])
            self.assertEqual(second.completed_commands, ["independent"])
            self.assertEqual(second.stop_reason, "no_runnable_commands")

    def test_failure_budget_stops_without_repeating_failed_commands(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"failure budget target")
            calls = []
            registry = AnalysisCommandRegistry()
            def broken(name):
                def run(state):
                    calls.append(name)
                    raise RuntimeError(name)
                return run
            registry._commands = {
                name: AnalysisCommand(name, name, produces={name + "_fact"}, runner=broken(name))
                for name in ("first", "second", "third")
            }
            state = AnalysisOrchestrator(str(target), registry=registry).run(
                max_steps=10, max_command_failures=2)
            self.assertEqual(calls, ["first", "second"])
            self.assertEqual(state.failed_commands, ["first", "second"])
            self.assertEqual(state.stop_reason, "command_failure_budget_exhausted")

    def test_failure_budget_validation_is_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"validation target")
            for value in (0, 11, True, 1.5):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        AnalysisOrchestrator(str(target)).run(max_command_failures=value)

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
