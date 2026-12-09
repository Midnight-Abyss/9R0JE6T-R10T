import tempfile
import unittest
from pathlib import Path

from reverse_forge.investigation_session_store import InvestigationSessionStore


class TestInvestigationSessionStore(unittest.TestCase):
    def test_checkpoint_round_trip_and_hash_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            store = InvestigationSessionStore(Path(temp) / "sessions.sqlite3")
            session = {
                "session_id": "inv_test001", "status": "RUNNING",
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
                store.checkpoint({"session_id": "x"}, target_sha256="bad")
            with self.assertRaises(ValueError):
                store.list(limit=0)

    def test_checkpoint_tampering_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "sessions.sqlite3"
            store = InvestigationSessionStore(db)
            store.checkpoint({"session_id": "inv_tamper", "status": "PARTIAL"},
                             target_sha256="b" * 64)
            import sqlite3
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE session_events SET event_json='{}' WHERE session_id='inv_tamper'")
            self.assertFalse(store.verify_chain("inv_tamper")["valid"])

    def test_truncated_event_history_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "sessions.sqlite3"
            store = InvestigationSessionStore(db)
            store.checkpoint({"session_id": "inv_truncate", "status": "RUNNING"},
                             target_sha256="c" * 64)
            store.checkpoint({"session_id": "inv_truncate", "status": "PARTIAL"},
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
