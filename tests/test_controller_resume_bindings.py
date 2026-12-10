import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from dataclasses import replace

from reverse_forge.analysis_orchestrator import AnalysisCommand, AnalysisCommandRegistry
from reverse_forge.investigation_session_store import InvestigationSessionStore
from reverse_forge.investigation_controller import (
    ExecutionPolicy,
    UnifiedCapabilityRegistry,
    InvestigationSession,
    _reconcile_pending_command_intents,
    _validate_resume_bindings,
    _validate_resume_scope,
)


class TestControllerResumeBindings(unittest.TestCase):
    def setUp(self):
        self.policy = ExecutionPolicy().to_dict()
        self.session = InvestigationSession(
            session_schema_version=2,
            intent_sha256="intent-digest",
            capability_digest="capability-digest",
            policy=self.policy,
        )
        self.expected = {
            "stored_schema_version": 2,
            "expected_intent_sha256": "intent-digest",
            "capability_digest": "capability-digest",
            "policy": self.policy,
        }

    def test_matching_resume_bindings_are_accepted(self):
        _validate_resume_bindings(self.session, **self.expected)

    def test_legacy_or_future_session_schema_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Legacy investigation session"):
            _validate_resume_bindings(
                replace(self.session, session_schema_version=1), **self.expected
            )
        with self.assertRaisesRegex(ValueError, "Legacy investigation session"):
            _validate_resume_bindings(
                self.session, **{**self.expected, "stored_schema_version": 1}
            )

    def test_changed_intent_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "intent does not match"):
            _validate_resume_bindings(
                self.session,
                **{**self.expected, "expected_intent_sha256": "different"},
            )

    def test_missing_intent_binding_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "intent does not match"):
            _validate_resume_bindings(
                replace(self.session, intent_sha256=None), **self.expected
            )

    def test_changed_capability_registry_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "capability registry mismatch"):
            _validate_resume_bindings(
                self.session,
                **{**self.expected, "capability_digest": "different"},
            )

    def test_missing_capability_binding_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "capability registry mismatch"):
            _validate_resume_bindings(
                replace(self.session, capability_digest=None), **self.expected
            )

    def test_changed_execution_policy_is_rejected(self):
        changed = {**self.policy, "allow_dynamic_execution": True}
        with self.assertRaisesRegex(ValueError, "execution policy"):
            _validate_resume_bindings(
                self.session, **{**self.expected, "policy": changed}
            )

    def test_identical_scope_is_accepted_independent_of_root_order(self):
        _validate_resume_scope(
            {"tenant_id": "tenant-a", "allowed_roots": ["/a", "/b"]},
            {"tenant_id": "tenant-a", "allowed_roots": ["/b", "/a"]},
        )

    def test_changed_tenant_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "tenant binding"):
            _validate_resume_scope(
                {"tenant_id": "tenant-a", "allowed_roots": ["/a"]},
                {"tenant_id": "tenant-b", "allowed_roots": ["/a"]},
            )

    def test_changed_allowed_roots_are_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "allowed-root scope"):
            _validate_resume_scope(
                {"tenant_id": "tenant-a", "allowed_roots": ["/a"]},
                {"tenant_id": "tenant-a", "allowed_roots": ["/b"]},
            )

    def test_malformed_scope_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "malformed"):
            _validate_resume_scope(
                {"tenant_id": "tenant-a", "allowed_roots": "not-a-list"},
                {"tenant_id": "tenant-a", "allowed_roots": ["/a"]},
            )


class _PendingIntentStore:
    def __init__(self, pending):
        self.pending = [dict(item) for item in pending]
        self.events = []
        self.session_snapshots = []

    def get_unresolved_command_intents(self, session_id):
        return [dict(item) for item in self.pending]

    def checkpoint(self, session, *, target_sha256, event=None):
        self.events.append(dict(event or {}))
        self.session_snapshots.append(dict(session))
        event = event or {}
        if event.get("type") in {
            "command_outcome",
            "command_reconciled_from_checkpoint",
            "command_interrupted_replay_authorized",
        }:
            attempt_id = event.get("attempt_id")
            self.pending = [
                item for item in self.pending if item.get("attempt_id") != attempt_id
            ]
        elif event.get("type") == "command_interrupted_uncertain":
            for item in self.pending:
                if item.get("attempt_id") == event.get("attempt_id"):
                    item["uncertain"] = True
        return {"persisted": True}


class TestInterruptedCommandReconciliation(unittest.TestCase):
    @staticmethod
    def _intent(command, *, descriptor_override=None):
        import hashlib
        import json

        descriptor = command.to_dict()
        descriptor["replay_policy"] = command.replay_policy
        digest = hashlib.sha256(json.dumps(
            descriptor, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")).hexdigest()
        return {
            "type": "command_intent",
            "attempt_id": "attempt-recovery",
            "command_id": command.command_id,
            "replay_policy": command.replay_policy,
            "descriptor_sha256": descriptor_override or digest,
        }

    @staticmethod
    def _registry(command):
        registry = AnalysisCommandRegistry()
        registry._commands = {command.command_id: command}
        return registry

    def test_same_audited_read_only_command_is_authorized_for_replay(self):
        command = AnalysisCommand(
            "read_static", "static read", produces={"fact"},
            runner=lambda state: {"fact": True},
            replay_policy="safe_repeat_read_only",
        )
        store = _PendingIntentStore([self._intent(command)])
        session = InvestigationSession(runtime_checkpoint={})
        _reconcile_pending_command_intents(
            session, store, "a" * 64, self._registry(command)
        )
        self.assertEqual(
            store.events[0]["type"], "command_interrupted_replay_authorized"
        )
        self.assertEqual(store.pending, [])

    def test_unknown_command_policy_is_marked_uncertain_and_never_replayed(self):
        command = AnalysisCommand(
            "custom_effect", "unknown side effect", produces={"fact"},
            runner=lambda state: {"fact": True},
        )
        store = _PendingIntentStore([self._intent(command)])
        session = InvestigationSession(runtime_checkpoint={})
        with self.assertRaisesRegex(RuntimeError, "not classified as safe to repeat"):
            _reconcile_pending_command_intents(
                session, store, "b" * 64, self._registry(command)
            )
        self.assertEqual(store.events[0]["type"], "command_interrupted_uncertain")
        self.assertEqual(store.session_snapshots[0]["status"], "RUNNING")
        with self.assertRaisesRegex(RuntimeError, "unresolved uncertain outcome"):
            _reconcile_pending_command_intents(
                session, store, "b" * 64, self._registry(command)
            )
        self.assertEqual(len(store.events), 1)

    def test_command_completed_in_checkpoint_is_reconciled_without_replay(self):
        command = AnalysisCommand(
            "read_static", "static read", produces={"fact"},
            runner=lambda state: {"fact": True},
            replay_policy="safe_repeat_read_only",
        )
        store = _PendingIntentStore([self._intent(command)])
        session = InvestigationSession(runtime_checkpoint={
            "completed_commands": ["read_static"],
            "failed_commands": [],
            "results": [{"command_id": "read_static", "status": "COMPLETED"}],
        })
        _reconcile_pending_command_intents(
            session, store, "c" * 64, self._registry(command)
        )
        self.assertEqual(
            store.events[0]["type"], "command_reconciled_from_checkpoint"
        )
        self.assertEqual(store.events[0]["status"], "COMPLETED")
        self.assertEqual(store.pending, [])

    def test_real_sqlite_journal_authorizes_matching_readonly_replay(self):
        command = AnalysisCommand(
            "read_static", "static read", produces={"fact"},
            runner=lambda state: {"fact": True},
            replay_policy="safe_repeat_read_only",
        )
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            session = InvestigationSession(
                session_id="inv_sqlite_replay",
                status="RUNNING",
                runtime_checkpoint={},
            )
            intent = self._intent(command)
            store.checkpoint(
                asdict(session), target_sha256="a" * 64, event=intent
            )
            _reconcile_pending_command_intents(
                session, store, "a" * 64, self._registry(command)
            )
            self.assertEqual(store.get_unresolved_command_intents(session.session_id), [])
            self.assertTrue(store.verify_chain(session.session_id)["valid"])
            persisted = store.get(session.session_id)
            self.assertEqual(persisted["session"]["status"], "RUNNING")

    def test_real_sqlite_journal_reconciles_checkpointed_result_without_replay(self):
        command = AnalysisCommand(
            "read_static", "static read", produces={"fact"},
            runner=lambda state: {"fact": True},
            replay_policy="safe_repeat_read_only",
        )
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            session = InvestigationSession(
                session_id="inv_sqlite_result",
                status="RUNNING",
                runtime_checkpoint={
                    "completed_commands": ["read_static"],
                    "failed_commands": [],
                    "results": [{"command_id": "read_static", "status": "COMPLETED"}],
                },
            )
            store.checkpoint(
                asdict(session),
                target_sha256="c" * 64,
                event=self._intent(command),
            )
            _reconcile_pending_command_intents(
                session, store, "c" * 64, self._registry(command)
            )
            self.assertEqual(store.get_unresolved_command_intents(session.session_id), [])
            self.assertTrue(store.verify_chain(session.session_id)["valid"])

    def test_real_sqlite_journal_persists_uncertain_command_and_blocks_repeat(self):
        command = AnalysisCommand(
            "custom_effect", "custom behavior", produces={"fact"},
            runner=lambda state: {"fact": True},
        )
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            session = InvestigationSession(
                session_id="inv_sqlite_uncertain",
                status="RUNNING",
                runtime_checkpoint={},
            )
            store.checkpoint(
                asdict(session),
                target_sha256="b" * 64,
                event=self._intent(command),
            )
            with self.assertRaisesRegex(RuntimeError, "not classified as safe to repeat"):
                _reconcile_pending_command_intents(
                    session, store, "b" * 64, self._registry(command)
                )
            pending = store.get_unresolved_command_intents(session.session_id)
            self.assertEqual(len(pending), 1)
            self.assertTrue(pending[0]["uncertain"])
            persisted = store.get(session.session_id)
            self.assertEqual(persisted["session"]["status"], "RUNNING")
            with self.assertRaisesRegex(RuntimeError, "unresolved uncertain outcome"):
                _reconcile_pending_command_intents(
                    session, store, "b" * 64, self._registry(command)
                )
            self.assertEqual(
                store.verify_chain(session.session_id)["valid"], True
            )

    def test_capability_digest_changes_when_runner_implementation_changes(self):
        def runner_one(state):
            return {"fact": True}

        def runner_two(state):
            return {"fact": False}

        first = AnalysisCommand(
            "same_command", "static action", produces={"fact"},
            runner=runner_one, replay_policy="safe_repeat_read_only",
        )
        second = AnalysisCommand(
            "same_command", "static action", produces={"fact"},
            runner=runner_two, replay_policy="safe_repeat_read_only",
        )
        self.assertNotEqual(
            UnifiedCapabilityRegistry(self._registry(first)).digest,
            UnifiedCapabilityRegistry(self._registry(second)).digest,
        )
        self.assertNotEqual(
            first.to_dict()["runner_sha256"],
            second.to_dict()["runner_sha256"],
        )

    def test_safe_repeat_rejects_closure_backed_runner(self):
        def make_runner():
            captured = {"side_effect": "state"}

            def run(state):
                return {"fact": captured["side_effect"]}

            return run

        with self.assertRaisesRegex(ValueError, "fingerprintable Python runner"):
            AnalysisCommand(
                "captured", "captured state", produces={"fact"},
                runner=make_runner(),
                replay_policy="safe_repeat_read_only",
            )

    def test_capability_digest_changes_when_command_replay_policy_changes(self):
        safe = AnalysisCommand(
            "same_command", "static action", produces={"fact"},
            runner=lambda state: {"fact": True},
            replay_policy="safe_repeat_read_only",
        )
        unknown = AnalysisCommand(
            "same_command", "static action", produces={"fact"},
            runner=lambda state: {"fact": True},
            replay_policy="reconcile_required",
        )
        safe_registry = self._registry(safe)
        unknown_registry = self._registry(unknown)
        self.assertNotEqual(
            UnifiedCapabilityRegistry(safe_registry).digest,
            UnifiedCapabilityRegistry(unknown_registry).digest,
        )

    def test_descriptor_change_prevents_safe_repeat_authorization(self):
        command = AnalysisCommand(
            "read_static", "static read", produces={"fact"},
            runner=lambda state: {"fact": True},
            replay_policy="safe_repeat_read_only",
        )
        store = _PendingIntentStore([
            self._intent(command, descriptor_override="0" * 64)
        ])
        session = InvestigationSession(runtime_checkpoint={})
        with self.assertRaisesRegex(RuntimeError, "not classified as safe to repeat"):
            _reconcile_pending_command_intents(
                session, store, "d" * 64, self._registry(command)
            )
        self.assertEqual(store.events[0]["type"], "command_interrupted_uncertain")


if __name__ == "__main__":
    unittest.main()
