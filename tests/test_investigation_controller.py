import json
import os
import tempfile
import unittest
from pathlib import Path

from reverse_forge.analysis_orchestrator import (
    AnalysisCancelled,
    AnalysisCommand,
    AnalysisCommandRegistry,
    AnalysisOrchestrator,
)
from reverse_forge.investigation_controller import (
    ExecutionPolicy,
    InvestigationScope,
    InvestigationSession,
    UnifiedCapabilityRegistry,
    UnifiedInvestigationController,
)


class TestExecutionPolicy(unittest.TestCase):
    def test_static_command_allowed_dynamic_and_unknown_denied(self):
        policy = ExecutionPolicy()
        def runner(state): return {}
        static = AnalysisCommand("safe", "safe", risk="static", runner=runner)
        dynamic = AnalysisCommand("emulate", "emulate", risk="dynamic", runner=runner)
        unknown = AnalysisCommand("mystery", "mystery", risk="unknown", runner=runner)
        self.assertEqual(policy.evaluate(static), (True, "allowed"))
        self.assertEqual(policy.evaluate(dynamic), (False, "dynamic_execution_disabled"))
        self.assertEqual(policy.evaluate(unknown), (False, "unknown_risk"))

    def test_allowlist_is_enforced(self):
        policy = ExecutionPolicy(allowed_command_ids=("one",))
        command = AnalysisCommand("two", "two", risk="static", runner=lambda state: {})
        self.assertEqual(policy.evaluate(command), (False, "command_not_allowlisted"))

    def test_registry_filter_rejects_non_static_commands(self):
        registry = AnalysisCommandRegistry()
        registry.register(AnalysisCommand("test_dynamic", "test", risk="dynamic", runner=lambda state: {}))
        filtered, rejected = ExecutionPolicy().filter_registry(registry)
        self.assertNotIn("test_dynamic", filtered._commands)
        self.assertTrue(any(x["command_id"] == "test_dynamic" for x in rejected))
    def test_policy_cannot_be_configured_to_enable_dynamic_or_network(self):
        with self.assertRaises(ValueError):
            ExecutionPolicy(allow_dynamic=True)
        with self.assertRaises(ValueError):
            ExecutionPolicy(allow_network=True)


class TestInvestigationScope(unittest.TestCase):
    def test_target_bound_to_allowed_root_and_hash(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"fixture")
            scope = InvestigationScope.bind(str(target), "tenant-a", [temp])
            self.assertEqual(scope.target_sha256, __import__("hashlib").sha256(b"fixture").hexdigest())
            self.assertEqual(scope.tenant_id, "tenant-a")

    def test_scope_hash_cancellation_propagates_without_partial_scope(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "large.bin"
            target.write_bytes(b"S" * (2 * 1024 * 1024))
            calls = {"count": 0}

            def cancel_during_hash():
                calls["count"] += 1
                return calls["count"] >= 2

            with self.assertRaisesRegex(AnalysisCancelled, "cancelled_during_scope_hash"):
                InvestigationScope.bind(
                    str(target),
                    allowed_roots=[temp],
                    cancel_check=cancel_during_hash,
                )
            self.assertEqual(calls["count"], 2)

    def test_outside_root_rejected(self):
        with tempfile.TemporaryDirectory() as allowed, tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "sample.bin"
            target.write_bytes(b"x")
            with self.assertRaises(PermissionError):
                InvestigationScope.bind(str(target), allowed_roots=[allowed])

    def test_symlink_target_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            actual = Path(temp) / "actual.bin"
            link = Path(temp) / "link.bin"
            actual.write_bytes(b"x")
            link.symlink_to(actual)
            with self.assertRaises(ValueError):
                InvestigationScope.bind(str(link))


class TestCapabilityManifest(unittest.TestCase):
    def test_manifest_is_deterministic_and_catalog_is_not_executable(self):
        registry = ExecutionPolicy().filter_registry()[0]
        first = UnifiedCapabilityRegistry(registry).to_dict()
        second = UnifiedCapabilityRegistry(registry).to_dict()
        self.assertEqual(first["digest"], second["digest"])
        self.assertGreater(first["executable_command_count"], 0)
        self.assertTrue(all(not item["executable"] for item in first["catalog_only"]))
        self.assertTrue(all(item["execution_adapter"] is None for item in first["catalog_only"]))
        self.assertTrue(all(item["status"] == "available" for item in first["commands"]))
        self.assertTrue(all(item["status"] == "implemented_but_unwired" for item in first["catalog_only"]))
        self.assertEqual(first["schema_version"], "2.0")


class TestOrchestratorBudgets(unittest.TestCase):
    def test_direct_orchestrator_blocks_dynamic_command(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "binary"
            target.write_bytes(b"binary")
            called = []
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "dangerous": AnalysisCommand("dangerous", "dangerous", risk="dynamic",
                    runner=lambda state: (called.append(True) or {"executed": True})),
            }
            state = AnalysisOrchestrator(str(target), registry=registry).run(max_steps=5)
            self.assertEqual(called, [])
            self.assertEqual(state.stop_reason, "policy_rejected_command")
            self.assertEqual(state.results[0].status, "BLOCKED")
            self.assertEqual(state.policy_rejections[0]["reason"], "risk_not_allowed")

    def test_time_budget_is_checked_between_commands(self):
        import time
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "binary"
            target.write_bytes(b"binary")
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "slow": AnalysisCommand("slow", "slow", produces={"slow_fact"},
                    runner=lambda state: (time.sleep(0.15) or {"slow_fact": True})),
                "next": AnalysisCommand("next", "next", requires={"slow_fact"},
                    produces={"next_fact"}, runner=lambda state: {"next_fact": True}),
            }
            state = AnalysisOrchestrator(str(target), registry=registry).run(max_steps=5, max_seconds=0.1)
            self.assertEqual(state.completed_commands, ["slow"])
            self.assertEqual(state.stop_reason, "time_budget_exhausted")

    def test_step_budget_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "binary"
            target.write_bytes(b"binary")
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "one": AnalysisCommand("one", "one", produces={"one"},
                    runner=lambda state: {"one": True}),
                "two": AnalysisCommand("two", "two", requires={"one"}, produces={"two"},
                    runner=lambda state: {"two": True}),
            }
            state = AnalysisOrchestrator(str(target), registry=registry).run(max_steps=1)
            self.assertEqual(state.stop_reason, "max_steps_reached")
            self.assertEqual(state.completed_commands, ["one"])


class TestSessionLifecycle(unittest.TestCase):
    def test_valid_lifecycle_and_invalid_transition(self):
        session = InvestigationSession()
        session.transition("VALIDATING")
        session.transition("PLANNING")
        session.transition("RUNNING")
        session.transition("COMPLETED")
        self.assertEqual(session.status, "COMPLETED")
        self.assertEqual(len(session.events), 4)
        with self.assertRaises(RuntimeError):
            session.transition("RUNNING")


class TestUnifiedController(unittest.TestCase):
    class FakeRuntime:
        def run(self, **kwargs):
            return {
                "schema_version": "1.0",
                "execution_status": "completed",
                "execution_mode": "static_only",
                "target": {"path": kwargs["target"], "sha256_before": kwargs["expected_sha256"],
                           "sha256_after": kwargs["expected_sha256"], "integrity_verified": True},
                "security": {"target_integrity_verified": True, "dynamic_actions_blocked": True},
                "intent": {"dynamic_requested": "emulate" in kwargs["intent"].lower(),
                           "dynamic_executed": False},
                "execution": {"facts": {"semantic_source_sink_paths": []}},
                "planning": {"planned_commands": ["identify_binary"], "completed_commands": ["identify_binary"], "failed_commands": []},
                "resource_budget": {"max_steps": kwargs["max_steps"], "max_seconds": kwargs["max_seconds"],
                                    "steps_used": 1, "stop_reason": "no_runnable_commands"},
            }

    def test_controller_forwards_cancellation_and_preserves_partial_status(self):
        class CancelAwareRuntime(self.FakeRuntime):
            def run(self, **kwargs):
                self.received_cancel_check = kwargs.get("cancel_check")
                assert callable(self.received_cancel_check)
                assert self.received_cancel_check() is True
                report = super().run(**kwargs)
                report["execution_status"] = "partial"
                report["resource_budget"]["stop_reason"] = "cancelled_by_caller"
                return report

        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"cancel-aware-controller-fixture")
            runtime = CancelAwareRuntime()
            controller = UnifiedInvestigationController(runtime=runtime)
            cancel_calls = {"count": 0}

            def cancel_after_scope_hash():
                cancel_calls["count"] += 1
                return cancel_calls["count"] >= 3

            report = controller.run(
                "inspect this binary statically",
                str(target),
                max_steps=20,
                max_seconds=10,
                allowed_roots=[temp],
                cancel_check=cancel_after_scope_hash,
            )
            self.assertTrue(callable(runtime.received_cancel_check))
            self.assertEqual(
                report["unified_investigation"]["session"]["status"], "PARTIAL"
            )

    def test_controller_reports_scope_hash_cancellation_without_dispatch(self):
        class MustNotRunRuntime(self.FakeRuntime):
            def run(self, **kwargs):
                raise AssertionError("runtime must not start when scope hashing is cancelled")

        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"scope-cancel-fixture")
            report = UnifiedInvestigationController(runtime=MustNotRunRuntime()).run(
                "inspect this binary statically",
                str(target),
                allowed_roots=[temp],
                cancel_check=lambda: True,
            )
            self.assertEqual(report["status"], "CANCELLED")
            self.assertEqual(report["unified_investigation"]["session"]["status"], "CANCELLED")
            self.assertIsNone(report["unified_investigation"]["scope"])
            self.assertEqual(
                report["runtime_health"]["stop_reason"],
                "cancelled_during_scope_hash",
            )
            self.assertFalse(report["unified_investigation"]["durability"]["checkpointed"])

    def test_controller_persists_runtime_preflight_hash_cancellation(self):
        from reverse_forge.investigation_session_store import InvestigationSessionStore

        class CancelAtRuntimeHash:
            def __init__(self):
                self.calls = 0

            def __call__(self):
                self.calls += 1
                return self.calls >= 3

        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"runtime-preflight-cancel-fixture")
            store = InvestigationSessionStore(str(Path(temp) / "sessions.sqlite3"))
            report = UnifiedInvestigationController(
                runtime=__import__("reverse_forge.investigation_runtime", fromlist=["InvestigationRuntime"]).InvestigationRuntime(),
                session_store=store,
            ).run(
                "inspect this binary statically",
                str(target),
                allowed_roots=[temp],
                cancel_check=CancelAtRuntimeHash(),
            )
            self.assertEqual(report["status"], "CANCELLED")
            self.assertEqual(
                report["unified_investigation"]["session"]["status"], "CANCELLED"
            )
            self.assertTrue(report["unified_investigation"]["scope"]["target_sha256"])
            stored = store.get(report["unified_investigation"]["session"]["session_id"])
            self.assertEqual(stored["session"]["status"], "CANCELLED")
            self.assertTrue(report["unified_investigation"]["session_health"]["event_chain_valid"])

    def test_pipeline_completes_and_persists_unified_report(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"safe fixture")
            output = Path(temp) / "report.json"
            controller = UnifiedInvestigationController(runtime=self.FakeRuntime())
            report = controller.run("inspect this binary statically", str(target), str(output),
                                    max_steps=20, max_seconds=10, allowed_roots=[temp])
            unified = report["unified_investigation"]
            self.assertEqual(unified["session"]["status"], "COMPLETED")
            self.assertTrue(unified["session_health"]["event_chain_valid"])
            self.assertFalse(unified["session_health"]["resume_available"])
            self.assertEqual(unified["session_health"]["recovery_posture"], "no_recovery_required")
            self.assertEqual(unified["pipeline"]["summary"]["phase_g_hypotheses"], 0)
            self.assertIn("phase_f", unified["pipeline"])
            self.assertTrue(output.is_file())
            saved = json.loads(output.read_text())
            self.assertEqual(saved["unified_investigation"]["session"]["status"], "COMPLETED")

    def test_partial_runtime_report_keeps_session_resumable(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"safe fixture")
            class PartialRuntime:
                def run(self, **kwargs):
                    return {
                        "schema_version": "1.0",
                        "execution_status": "partial",
                        "execution_mode": "static_only",
                        "target": {"path": kwargs["target"],
                                   "sha256_before": kwargs["expected_sha256"],
                                   "sha256_after": kwargs["expected_sha256"],
                                   "integrity_verified": True},
                        "security": {"target_integrity_verified": True,
                                     "dynamic_actions_blocked": True},
                        "intent": {"dynamic_requested": False, "dynamic_executed": False},
                        "execution": {"facts": {}},
                        "planning": {"planned_commands": ["fragile", "independent"],
                                     "completed_commands": ["independent"],
                                     "failed_commands": ["fragile"]},
                        "resource_budget": {"max_steps": kwargs["max_steps"],
                                            "max_seconds": kwargs["max_seconds"],
                                            "steps_used": 2,
                                            "command_failures": 1,
                                            "stop_reason": "no_runnable_commands"},
                    }
            controller = UnifiedInvestigationController(runtime=PartialRuntime())
            report = controller.run("inspect statically", str(target), max_steps=10,
                                    max_seconds=10, allowed_roots=[temp])
            session = report["unified_investigation"]["session"]
            self.assertEqual(session["status"], "PARTIAL")
            session_health = report["unified_investigation"]["session_health"]
            self.assertTrue(session_health["event_chain_valid"])
            self.assertTrue(session_health["resume_available"])
            self.assertEqual(session_health["recovery_posture"],
                             "resume_available_from_validated_checkpoint")
            stored = controller.load_session(session["session_id"])
            self.assertEqual(stored["session"]["status"], "PARTIAL")
            self.assertTrue(stored["event_chain"]["valid"])

    def test_dynamic_intent_does_not_enable_dynamic_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"safe fixture")
            report = UnifiedInvestigationController(runtime=self.FakeRuntime()).run(
                "emulate and execute this binary", str(target), max_steps=20, max_seconds=10)
            self.assertFalse(report["security"]["dynamic_actions_blocked"] is False)
            self.assertFalse(report["intent"]["dynamic_executed"])
            self.assertFalse(report["unified_investigation"]["policy"]["allow_dynamic"])

    def test_expected_hash_mismatch_fails_before_runtime(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"safe fixture")
            class MismatchRuntime:
                def run(self, **kwargs):
                    raise RuntimeError("Target SHA-256 changed after investigation scope binding")
            controller = UnifiedInvestigationController(runtime=MismatchRuntime())
            with self.assertRaises(RuntimeError):
                controller.run("inspect", str(target), max_seconds=5)
            self.assertEqual(next(iter(controller._sessions.values())).status, "FAILED")

    def test_runtime_is_not_given_dynamic_registry_commands(self):
        from reverse_forge.investigation_runtime import InvestigationRuntime
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "sample.bin"
            target.write_bytes(b"safe fixture")
            called = []
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "only_dynamic": AnalysisCommand("only_dynamic", "dynamic", risk="dynamic",
                    runner=lambda state: (called.append(True) or {"dynamic": True}))
            }
            with self.assertRaises(RuntimeError):
                InvestigationRuntime().run(
                    intent="static inspect",
                    target=str(target),
                    registry=registry,
                    max_steps=10,
                    max_seconds=5,
                )
            self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
