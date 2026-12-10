import sqlite3
import tempfile
import unittest
from pathlib import Path

from reverse_forge.investigation_session_store import InvestigationSessionStore


class TestInvestigationSessionStore(unittest.TestCase):
    def test_checkpoint_round_trip_and_hash_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            session = {
                "session_id": "inv_test001", "session_schema_version": 2, "status": "RUNNING",
                "created_at": "2026-12-10T00:00:00+00:00",
                "updated_at": "2026-12-10T00:01:00+00:00",
                "events": [{"from": "CREATED", "to": "RUNNING"}],
            }
            target_hash = "a" * 64
            first = store.checkpoint(session, target_sha256=target_hash, event={"type": "started"})
            second = store.checkpoint({**session, "status": "COMPLETED"},
                                      target_sha256=target_hash, event={"type": "finished"})
            self.assertTrue(first["persisted"])
            self.assertNotEqual(first["event_sha256"], second["event_sha256"])
            loaded = store.get("inv_test001")
            self.assertEqual(loaded["session"]["status"], "COMPLETED")
            self.assertEqual(loaded["target_sha256"], target_hash)
            chain = store.verify_chain("inv_test001")
            self.assertTrue(chain["valid"])
            self.assertEqual(chain["verified_events"], 2)

    def test_invalid_digest_and_limit_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            with self.assertRaises(ValueError):
                store.checkpoint({"session_id": "x", "session_schema_version": 2}, target_sha256="bad")
            with self.assertRaises(ValueError):
                store.checkpoint(
                    {"session_id": "bad-target", "session_schema_version": 2},
                    target_sha256=None,
                )
            with self.assertRaises(ValueError):
                store.list(limit=0)

    def test_writer_requires_current_embedded_schema(self):
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            with self.assertRaisesRegex(ValueError, "current embedded schema version"):
                store.checkpoint({"session_id": "missing-version"}, target_sha256="d" * 64)
            with self.assertRaisesRegex(ValueError, "current embedded schema version"):
                store.checkpoint(
                    {"session_id": "future-version", "session_schema_version": 999},
                    target_sha256="d" * 64,
                )

    def test_writer_rejects_non_finite_json(self):
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            with self.assertRaisesRegex(ValueError, "finite JSON"):
                store.checkpoint(
                    {"session_id": "non-finite", "session_schema_version": 2, "facts": {"x": float("nan")}},
                    target_sha256="e" * 64,
                )

    def test_checkpoint_tampering_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "sessions.sqlite3"
            store = InvestigationSessionStore(db)
            store.checkpoint({"session_id": "inv_tamper", "session_schema_version": 2, "status": "PARTIAL"},
                             target_sha256="b" * 64)
            import sqlite3
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE session_events SET event_json='{}' WHERE session_id='inv_tamper'")
            self.assertFalse(store.verify_chain("inv_tamper")["valid"])

    def test_non_finite_checkpoint_json_is_rejected_even_with_matching_hash(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "sessions.sqlite3"
            store = InvestigationSessionStore(db)
            store.checkpoint(
                {"session_id": "inv_nonfinite", "session_schema_version": 2, "status": "PARTIAL"},
                target_sha256="f" * 64,
            )
            import hashlib
            import json
            with sqlite3.connect(db) as conn:
                row = conn.execute(
                    "SELECT checkpoint_json FROM sessions WHERE session_id='inv_nonfinite'"
                ).fetchone()
                payload = json.loads(row[0])
                payload["facts"] = {"not_finite": float("nan")}
                raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
                conn.execute(
                    "UPDATE sessions SET checkpoint_json=?, checkpoint_sha256=? WHERE session_id='inv_nonfinite'",
                    (raw, digest),
                )
            with self.assertRaisesRegex(ValueError, "malformed or non-finite"):
                store.get("inv_nonfinite")

    def test_non_finite_event_json_invalidates_the_event_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "sessions.sqlite3"
            store = InvestigationSessionStore(db)
            store.checkpoint(
                {"session_id": "inv_bad_event", "session_schema_version": 2, "status": "PARTIAL"},
                target_sha256="1" * 64,
            )
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "UPDATE session_events SET event_json=? WHERE session_id='inv_bad_event'",
                    ('{"bad":NaN}',),
                )
            result = store.verify_chain("inv_bad_event")
            self.assertFalse(result["valid"])
            self.assertEqual(result["reason"], "event_json_invalid")

    def test_pending_command_intent_is_resolved_by_outcome_event(self):
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            session = {
                "session_id": "inv_intent",
                "session_schema_version": 2,
                "status": "RUNNING",
            }
            intent = {
                "type": "command_intent",
                "attempt_id": "attempt-one",
                "command_id": "identify_binary",
                "replay_policy": "safe_repeat_read_only",
                "descriptor_sha256": "a" * 64,
            }
            store.checkpoint(session, target_sha256="2" * 64, event=intent)
            pending = store.get_unresolved_command_intents("inv_intent")
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["attempt_id"], "attempt-one")
            store.checkpoint(
                session,
                target_sha256="2" * 64,
                event={
                    "type": "command_outcome",
                    "attempt_id": "attempt-one",
                    "command_id": "identify_binary",
                    "status": "COMPLETED",
                },
            )
            self.assertEqual(store.get_unresolved_command_intents("inv_intent"), [])

    def test_uncertain_command_intent_remains_pending(self):
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            session = {
                "session_id": "inv_uncertain",
                "session_schema_version": 2,
                "status": "RUNNING",
            }
            store.checkpoint(
                session,
                target_sha256="3" * 64,
                event={
                    "type": "command_intent",
                    "attempt_id": "attempt-uncertain",
                    "command_id": "custom_side_effect",
                    "replay_policy": "reconcile_required",
                    "descriptor_sha256": "b" * 64,
                },
            )
            store.checkpoint(
                session,
                target_sha256="3" * 64,
                event={
                    "type": "command_interrupted_uncertain",
                    "attempt_id": "attempt-uncertain",
                    "command_id": "custom_side_effect",
                    "reason": "not_repeatable",
                },
            )
            pending = store.get_unresolved_command_intents("inv_uncertain")
            self.assertEqual(len(pending), 1)
            self.assertTrue(pending[0]["uncertain"])

    def test_pending_intent_query_rejects_invalid_event_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "sessions.sqlite3"
            store = InvestigationSessionStore(db)
            store.checkpoint(
                {"session_id": "inv_bad_chain", "session_schema_version": 2, "status": "RUNNING"},
                target_sha256="4" * 64,
                event={
                    "type": "command_intent",
                    "attempt_id": "attempt-bad",
                    "command_id": "identify_binary",
                    "replay_policy": "safe_repeat_read_only",
                    "descriptor_sha256": "c" * 64,
                },
            )
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "UPDATE session_events SET event_json='{}' WHERE session_id='inv_bad_chain'"
                )
            with self.assertRaisesRegex(ValueError, "invalid session event chain"):
                store.get_unresolved_command_intents("inv_bad_chain")

    def test_truncated_event_history_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "sessions.sqlite3"
            store = InvestigationSessionStore(db)
            store.checkpoint({"session_id": "inv_truncate", "session_schema_version": 2, "status": "RUNNING"},
                             target_sha256="c" * 64)
            store.checkpoint({"session_id": "inv_truncate", "session_schema_version": 2, "status": "PARTIAL"},
                             target_sha256="c" * 64)
            import sqlite3
            with sqlite3.connect(db) as conn:
                conn.execute("DELETE FROM session_events WHERE session_id='inv_truncate' AND sequence=(SELECT MIN(sequence) FROM session_events WHERE session_id='inv_truncate')")
            result = store.verify_chain("inv_truncate")
            self.assertFalse(result["valid"])
            self.assertEqual(result["reason"], "previous_hash_mismatch")

    def test_missing_session_has_empty_valid_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            self.assertIsNone(store.get("missing"))
            self.assertTrue(store.verify_chain("missing")["valid"])


if __name__ == "__main__":
    unittest.main()
