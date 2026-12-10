import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from reverse_forge.investigation_session_store import InvestigationSessionStore


class TestInvestigationSessionSchema(unittest.TestCase):
    def _store(self, temp):
        db = Path(temp) / "sessions.sqlite3"
        return db, InvestigationSessionStore(db)

    def _checkpoint(self, store, session_id="inv_schema"):
        return store.checkpoint(
            {
                "session_id": session_id,
                "session_schema_version": 2,
                "status": "PARTIAL",
                "events": [],
            },
            target_sha256="a" * 64,
        )

    @staticmethod
    def _rewrite_checkpoint(db, session_id, *, schema_version=None, remove_embedded=False,
                            embedded_schema=None):
        with sqlite3.connect(db) as conn:
            row = conn.execute(
                "SELECT checkpoint_json FROM sessions WHERE session_id=?", (session_id,)
            ).fetchone()
            payload = json.loads(row[0])
            if remove_embedded:
                payload.pop("session_schema_version", None)
            if embedded_schema is not None:
                payload["session_schema_version"] = embedded_schema
            raw = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            if schema_version is None:
                conn.execute(
                    "UPDATE sessions SET checkpoint_json=?, checkpoint_sha256=? WHERE session_id=?",
                    (raw, digest, session_id),
                )
            else:
                conn.execute(
                    "UPDATE sessions SET schema_version=?, checkpoint_json=?, checkpoint_sha256=? WHERE session_id=?",
                    (schema_version, raw, digest, session_id),
                )

    def test_new_checkpoint_embeds_the_database_schema(self):
        with tempfile.TemporaryDirectory() as temp:
            db, store = self._store(temp)
            self._checkpoint(store)
            with sqlite3.connect(db) as conn:
                row = conn.execute(
                    "SELECT schema_version, checkpoint_json FROM sessions WHERE session_id='inv_schema'"
                ).fetchone()
            self.assertEqual(row[0], 2)
            self.assertEqual(json.loads(row[1])["session_schema_version"], row[0])
            loaded = store.get("inv_schema")
            self.assertEqual(loaded["schema_version"], 2)
            self.assertEqual(loaded["session"]["session_schema_version"], 2)

    def test_legacy_schema_one_checkpoint_remains_readable(self):
        with tempfile.TemporaryDirectory() as temp:
            db, store = self._store(temp)
            self._checkpoint(store)
            self._rewrite_checkpoint(db, "inv_schema", schema_version=1, remove_embedded=True)
            loaded = store.get("inv_schema")
            self.assertEqual(loaded["schema_version"], 1)
            self.assertNotIn("session_schema_version", loaded["session"])

    def test_schema_two_row_without_embedded_version_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            db, store = self._store(temp)
            self._checkpoint(store)
            self._rewrite_checkpoint(db, "inv_schema", remove_embedded=True)
            with self.assertRaisesRegex(ValueError, "lacks its embedded schema version"):
                store.get("inv_schema")

    def test_embedded_and_database_schema_must_match(self):
        with tempfile.TemporaryDirectory() as temp:
            db, store = self._store(temp)
            self._checkpoint(store)
            self._rewrite_checkpoint(db, "inv_schema", embedded_schema=999)
            with self.assertRaisesRegex(ValueError, "does not match"):
                store.get("inv_schema")

    def test_future_database_schema_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            db, store = self._store(temp)
            self._checkpoint(store)
            self._rewrite_checkpoint(db, "inv_schema", schema_version=999)
            with self.assertRaisesRegex(ValueError, "Unsupported investigation session schema"):
                store.get("inv_schema")


if __name__ == "__main__":
    unittest.main()
