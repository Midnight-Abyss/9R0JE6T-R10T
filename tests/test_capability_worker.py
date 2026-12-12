import time
import unittest

from reverse_forge.capability_worker import (
    WorkerLimits, WorkerResourceExceeded, WorkerTimedOut, run_isolated_callable,
)
from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry


def _return_value():
    return {"ok": True, "count": 3}


def _large_value():
    return {"payload": "x" * 4096}


def _sleep():
    time.sleep(1)
    return {"late": True}


def _mutate_parent_copy(values):
    values.append("child")
    return {"length": len(values)}


class TestCapabilityWorker(unittest.TestCase):
    def test_worker_returns_validated_json_and_metrics(self):
        value, metrics = run_isolated_callable(_return_value)
        self.assertEqual(value, {"ok": True, "count": 3})
        self.assertIn("worker_exit_code", metrics)
        self.assertEqual(metrics["worker_exit_code"], 0)

    def test_worker_output_limit_is_enforced_before_publication(self):
        with self.assertRaises(WorkerResourceExceeded):
            run_isolated_callable(
                _large_value,
                limits=WorkerLimits(output_bytes=128),
            )

    def test_worker_wall_timeout_terminates_child(self):
        with self.assertRaises(WorkerTimedOut):
            run_isolated_callable(
                _sleep,
                limits=WorkerLimits(cpu_seconds=2, wall_seconds=0.1),
            )

    def test_worker_mutations_are_not_published_to_parent_memory(self):
        values = ["parent"]
        result, _ = run_isolated_callable(_mutate_parent_copy, values)
        self.assertEqual(result, {"length": 2})
        self.assertEqual(values, ["parent"])

    def test_builtin_registry_capabilities_opt_into_isolation(self):
        registry = AnalysisCommandRegistry()
        self.assertTrue(registry.get("identify_binary").isolated)

    def test_isolated_capability_discards_oversized_facts_atomically(self):
        import os
        import tempfile
        from reverse_forge.analysis_orchestrator import AnalysisCommand, AnalysisCommandRegistry, AnalysisOrchestrator
        if os.name != "posix":
            self.skipTest("POSIX worker unavailable")
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"isolated-output-limit")
            target_path = target.name
        try:
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "oversized_isolated": AnalysisCommand(
                    "oversized_isolated", "oversized isolated result",
                    produces={"must_not_publish"},
                    runner=lambda state: {"must_not_publish": "x" * 2048},
                    isolated=True,
                )
            }
            state = AnalysisOrchestrator(target_path, registry=registry).run(
                max_command_output_bytes=128
            )
            self.assertEqual(state.results[-1].status, "BUDGET_EXHAUSTED")
            self.assertNotIn("must_not_publish", state.facts)
            self.assertEqual(state.results[-1].facts, {})
        finally:
            os.unlink(target_path)

    def test_builtin_analysis_publishes_complete_worker_result(self):
        import os
        from reverse_forge.analysis_orchestrator import AnalysisOrchestrator
        fixture = os.path.join(os.path.dirname(__file__), "fixtures", "known_control_flow_unstripped.elf")
        if os.name != "posix" or not os.path.exists(fixture):
            self.skipTest("POSIX worker fixture unavailable")
        state = AnalysisOrchestrator(fixture, registry=AnalysisCommandRegistry()).run(max_steps=1)
        self.assertEqual(state.results[0].status, "COMPLETED")
        self.assertIn("metadata", state.facts)
        self.assertIn("worker", state.results[0].resource_metrics)


if __name__ == "__main__":
    unittest.main()
