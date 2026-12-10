import unittest
from dataclasses import replace

from reverse_forge.investigation_controller import (
    ExecutionPolicy,
    InvestigationSession,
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


if __name__ == "__main__":
    unittest.main()
