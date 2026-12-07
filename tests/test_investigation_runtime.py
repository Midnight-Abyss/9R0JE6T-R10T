import enum
import unittest
from types import SimpleNamespace
from unittest.mock import patch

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
