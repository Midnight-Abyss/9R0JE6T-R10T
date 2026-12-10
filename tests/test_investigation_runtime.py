import enum
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from reverse_forge.analysis_orchestrator import AnalysisCommand, AnalysisCommandRegistry
from reverse_forge.investigation_runtime import (
    InvestigationRuntime,
    _build_static_registry,
    _json_safe,
)
from reverse_forge.intent_engine import InvestigationObjectiveType


class TestInvestigationRuntime(unittest.TestCase):

    def test_objective_mapping_is_conservative(self):
        self.assertEqual(
            InvestigationRuntime.map_objective(
                InvestigationObjectiveType.VULNERABILITY_RESEARCH
            ),
            "vulnerability-research",
        )
        self.assertEqual(
            InvestigationRuntime.map_objective(
                InvestigationObjectiveType.SUSPICIOUS_BEHAVIOR
            ),
            "general",
        )
        self.assertEqual(
            InvestigationRuntime.map_objective(
                InvestigationObjectiveType.BINARY_DIFFING
            ),
            "general",
        )

    def test_static_registry_excludes_dynamic_commands(self):
        fake_registry = SimpleNamespace(_commands={
            "static_a": SimpleNamespace(risk="static"),
            "static_b": SimpleNamespace(risk="read-only"),
            "dynamic_a": SimpleNamespace(risk="dynamic"),
            "unknown_a": SimpleNamespace(risk="unknown"),
        })

        with patch(
            "reverse_forge.investigation_runtime.AnalysisCommandRegistry",
            return_value=fake_registry,
        ):
            registry = _build_static_registry()

        self.assertEqual(
            set(registry._commands),
            {"static_a", "static_b"},
        )
        self.assertEqual(
            set(registry._phase_c_rejected_commands),
            {"dynamic_a", "unknown_a"},
        )

    def test_empty_static_registry_fails_closed(self):
        fake_registry = SimpleNamespace(_commands={
            "dynamic_a": SimpleNamespace(risk="dynamic"),
        })

        with patch(
            "reverse_forge.investigation_runtime.AnalysisCommandRegistry",
            return_value=fake_registry,
        ):
            with self.assertRaises(RuntimeError):
                _build_static_registry()

    def test_json_safe_handles_enums_bytes_and_nested_values(self):
        class Example(enum.Enum):
            VALUE = "example"

        result = _json_safe({
            "enum": Example.VALUE,
            "bytes": b"\x01\x02",
            "nested": [1, {"ok": True}],
        })

        self.assertEqual(result["enum"], "example")
        self.assertEqual(result["bytes"]["length"], 2)
        self.assertEqual(result["nested"][1]["ok"], True)

    def test_failed_command_report_is_partial_when_independent_work_succeeds(self):
        import tempfile
        from pathlib import Path
        runtime = InvestigationRuntime()
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"failure isolation runtime fixture")
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "fragile": AnalysisCommand("fragile", "fails", produces={"fragile_fact"},
                    runner=lambda state: (_ for _ in ()).throw(OSError("fixture read failure"))),
                "dependent": AnalysisCommand("dependent", "needs failed output",
                    requires={"fragile_fact"}, produces={"dependent_fact"},
                    runner=lambda state: {"dependent_fact": True}),
                "independent": AnalysisCommand("independent", "independent",
                    produces={"independent_fact"}, runner=lambda state: {"independent_fact": True}),
            }
            report = runtime.run(
                intent="general binary reconnaissance",
                target=str(target),
                output=str(Path(temp) / "report.json"),
                registry=registry,
                max_steps=10,
                max_seconds=10,
            )
            self.assertEqual(report["execution_status"], "partial")
            self.assertEqual(report["planning"]["failed_commands"], ["fragile"])
            self.assertIn("independent", report["planning"]["completed_commands"])
            self.assertNotIn("dependent", report["planning"]["completed_commands"])
            self.assertEqual(report["resource_budget"]["command_failures"], 1)
            self.assertIn("no blind retries", report["resource_budget"]["failure_handling"])
            self.assertEqual(report["runtime_health"]["state"], "degraded")
            self.assertEqual(report["runtime_health"]["recovery_posture"], "inspect_failed_commands_no_blind_retry")
            self.assertEqual(report["runtime_health"]["command_status_counts"]["not_run"], 1)

    def test_runtime_health_marks_cooperative_cancellation_as_interrupted(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"cancelled health fixture")
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "inspect": AnalysisCommand("inspect", "inspect", produces={"x"},
                    runner=lambda state: {"x": True}),
            }
            report = InvestigationRuntime().run(
                intent="general binary reconnaissance",
                target=str(target),
                output=str(Path(temp) / "report.json"),
                registry=registry,
                max_steps=5,
                max_seconds=5,
                cancel_check=lambda: True,
            )
            self.assertEqual(report["execution_status"], "partial")
            self.assertEqual(report["runtime_health"]["state"], "interrupted")
            self.assertEqual(report["runtime_health"]["stop_reason"], "cancelled_by_caller")
            self.assertEqual(report["runtime_health"]["command_status_counts"]["cancelled"], 0)
            self.assertEqual(report["runtime_health"]["command_status_counts"]["not_run"], 1)
            self.assertEqual(report["runtime_health"]["recovery_posture"],
                "resume_from_validated_checkpoint_or_restart_cancelled_command")

    def test_invalid_failure_budget_rejected(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"fixture")
            for value in (0, 11, True, 1.5):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        InvestigationRuntime().run(
                            intent="general binary reconnaissance",
                            target=str(target),
                            max_command_failures=value,
                        )

    def test_invalid_max_steps_rejected(self):
        runtime = InvestigationRuntime()
        with self.assertRaises(ValueError):
            runtime.run(
                intent="general binary reconnaissance",
                target="/does/not/matter",
                max_steps=0,
            )


if __name__ == "__main__":
    unittest.main()
