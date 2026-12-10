import json
import os
import tempfile
import unittest
from pathlib import Path

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState
from reverse_forge.investigation_controller import ExecutionPolicy, UnifiedCapabilityRegistry


class TestAnalysisCheckpointCompatibility(unittest.TestCase):
    def setUp(self):
        self.target = os.path.abspath("/tmp/morrow-checkpoint-fixture.bin")
        self.target_hash = "a" * 64
        self.registry = AnalysisCommandRegistry()

    def _payload(self):
        state = AnalysisState(
            target_path=self.target,
            sha256=self.target_hash,
            size=123,
            objective="general",
        )
        return state.to_dict()

    def test_checkpoint_round_trips_current_schema(self):
        payload = self._payload()
        self.assertEqual(payload["checkpoint_schema_version"], 1)
        restored = AnalysisState.from_dict(
            payload,
            target_path=self.target,
            target_sha256=self.target_hash,
            target_size=123,
            allowed_command_ids=set(self.registry._commands),
        )
        self.assertEqual(restored.sha256, self.target_hash)
        self.assertEqual(restored.size, 123)

    def test_legacy_unversioned_analysis_checkpoint_is_migrated(self):
        payload = self._payload()
        payload.pop("checkpoint_schema_version")
        restored = AnalysisState.from_dict(
            payload,
            target_path=self.target,
            target_sha256=self.target_hash,
            target_size=123,
            allowed_command_ids=set(self.registry._commands),
        )
        self.assertEqual(restored.sha256, self.target_hash)

    def test_future_analysis_checkpoint_schema_is_rejected(self):
        payload = self._payload()
        payload["checkpoint_schema_version"] = 999
        with self.assertRaisesRegex(ValueError, "Unsupported analysis checkpoint schema"):
            AnalysisState.from_dict(
                payload,
                target_path=self.target,
                target_sha256=self.target_hash,
                target_size=123,
                allowed_command_ids=set(self.registry._commands),
            )

    def test_checkpoint_command_must_exist_in_current_registry(self):
        payload = self._payload()
        payload["completed_commands"] = ["removed_or_untrusted_command"]
        with self.assertRaisesRegex(ValueError, "absent from the current registry"):
            AnalysisState.from_dict(
                payload,
                target_path=self.target,
                target_sha256=self.target_hash,
                target_size=123,
                allowed_command_ids=set(self.registry._commands),
            )

    def test_checkpoint_rejects_overlapping_completed_and_failed_commands(self):
        payload = self._payload()
        command_id = next(iter(self.registry._commands))
        payload["completed_commands"] = [command_id]
        payload["failed_commands"] = [command_id]
        with self.assertRaisesRegex(ValueError, "both completed and failed"):
            AnalysisState.from_dict(
                payload,
                target_path=self.target,
                target_sha256=self.target_hash,
                target_size=123,
                allowed_command_ids=set(self.registry._commands),
            )

    def test_checkpoint_rejects_non_json_values_and_excessive_payloads(self):
        payload = self._payload()
        payload["facts"] = {"not_finite": float("nan")}
        with self.assertRaisesRegex(ValueError, "finite JSON"):
            AnalysisState.from_dict(
                payload,
                target_path=self.target,
                target_sha256=self.target_hash,
                target_size=123,
                allowed_command_ids=set(self.registry._commands),
            )

        payload = self._payload()
        payload["facts"] = {"oversized": "x" * (32 * 1024 * 1024)}
        with self.assertRaisesRegex(ValueError, "32 MiB"):
            AnalysisState.from_dict(
                payload,
                target_path=self.target,
                target_sha256=self.target_hash,
                target_size=123,
                allowed_command_ids=set(self.registry._commands),
            )


if __name__ == "__main__":
    unittest.main()
