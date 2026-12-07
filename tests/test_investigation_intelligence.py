import unittest
from types import SimpleNamespace

from reverse_forge.investigation_intelligence import (
    AdaptiveAnalysisPlanner,
    calculate_quality,
    generate_hypotheses,
)


class FakeState:
    def __init__(self, objective="general", facts=None):
        self.objective = objective
        self.facts = facts or {}
        self.observations = []
        self.completed_commands = []
        self.failed_commands = []

    def has(self, *keys):
        return all(key in self.facts for key in keys)


class FakeRegistry:
    def __init__(self, commands):
        self.commands = commands

    def runnable(self, state):
        return [
            command for command in self.commands
            if command.command_id not in state.completed_commands
            and command.command_id not in state.failed_commands
            and state.has(*command.requires)
        ]


def command(name, risk="static", requires=()):
    return SimpleNamespace(
        command_id=name,
        risk=risk,
        requires=requires,
        produces=(),
    )


class TestAdaptiveAnalysisPlanner(unittest.TestCase):

    def test_objective_and_evidence_change_selection(self):
        commands = [
            command("extract_xrefs"),
            command("deep_analyze_functions"),
        ]
        state = FakeState(
            objective="credential-access",
            facts={
                "metadata": {"format": "ELF"},
                "strings": ["password", "credential", "token"],
            },
        )
        planner = AdaptiveAnalysisPlanner(FakeRegistry(commands))

        selected = planner.next_command(state)

        self.assertEqual(
            selected.command_id,
            "deep_analyze_functions",
        )
        self.assertEqual(len(planner.decisions), 1)
        self.assertIn(
            "objective-relevance",
            planner.decisions[0]["reasons"],
        )

    def test_unknown_and_dynamic_commands_are_not_selected(self):
        commands = [
            command("dynamic_execution", risk="dynamic"),
            command("unknown_operation", risk="unknown"),
        ]
        planner = AdaptiveAnalysisPlanner(FakeRegistry(commands))

        self.assertIsNone(planner.next_command(FakeState()))
        self.assertEqual(
            planner.stop_reason,
            "no_runnable_static_commands",
        )

    def test_no_runnable_command_stops_cleanly(self):
        planner = AdaptiveAnalysisPlanner(FakeRegistry([]))
        self.assertIsNone(planner.next_command(FakeState()))
        self.assertEqual(
            planner.stop_reason,
            "no_runnable_static_commands",
        )

    def test_time_budget_is_enforced_between_commands(self):
        planner = AdaptiveAnalysisPlanner(
            FakeRegistry([command("identify_binary")]),
            max_seconds=1,
        )
        planner.started_at -= 2

        self.assertIsNone(planner.next_command(FakeState()))
        self.assertEqual(
            planner.stop_reason,
            "time_budget_exhausted",
        )

    def test_invalid_budgets_are_rejected(self):
        with self.assertRaises(ValueError):
            AdaptiveAnalysisPlanner(
                FakeRegistry([]),
                max_seconds=0,
            )
        with self.assertRaises(ValueError):
            AdaptiveAnalysisPlanner(
                FakeRegistry([]),
                max_steps=0,
            )


class TestHypothesisGeneration(unittest.TestCase):

    def test_hypotheses_have_traceable_evidence(self):
        hypotheses = generate_hypotheses({
            "strings": [
                "password",
                "socket",
                "connect",
                "strcpy",
            ],
            "functions": ["function_1"],
        })

        categories = {item["category"] for item in hypotheses}

        self.assertIn("credential", categories)
        self.assertIn("network", categories)
        self.assertIn("input_validation", categories)

        for hypothesis in hypotheses:
            self.assertGreaterEqual(hypothesis["confidence"], 0.0)
            self.assertLessEqual(hypothesis["confidence"], 0.80)
            self.assertTrue(hypothesis["evidence_sources"])
            self.assertEqual(hypothesis["status"], "candidate")

    def test_no_signals_produce_no_hypotheses(self):
        self.assertEqual(
            generate_hypotheses({"metadata": {"format": "ELF"}}),
            [],
        )


class TestQualityScoring(unittest.TestCase):

    def test_quality_score_is_bounded(self):
        result = calculate_quality(
            completed=["identify_binary", "extract_strings"],
            failed=[],
            total_commands=10,
            facts={"metadata": {}, "strings": []},
            hypotheses=[],
            integrity_ok=True,
        )

        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)
        self.assertEqual(
            result["components"]["target_integrity"],
            10,
        )

    def test_integrity_failure_reduces_quality(self):
        result = calculate_quality(
            completed=["identify_binary"],
            failed=[],
            total_commands=1,
            facts={"metadata": {}},
            hypotheses=[],
            integrity_ok=False,
        )

        self.assertEqual(
            result["components"]["target_integrity"],
            0,
        )


if __name__ == "__main__":
    unittest.main()
