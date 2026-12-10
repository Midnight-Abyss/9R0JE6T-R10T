"""Durable, tamper-evident local investigation session journal.

The journal stores bounded JSON checkpoints and an append-only hash-chained
event stream. It is local-only and never contacts a remote service.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

_ZERO = "0" * 64


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _reject_non_finite_constant(value: str):
    raise ValueError(f"Non-finite JSON constant is not permitted: {value}")


class InvestigationSessionStore:
    SCHEMA_VERSION = 2

    def __init__(self, path: str | os.PathLike[str] | None = None):
        default = Path(os.environ.get("MORROW_SESSION_DB", "")).expanduser() if os.environ.get("MORROW_SESSION_DB") else (
            Path.home() / ".local" / "share" / "morrow" / "sessions.sqlite3"
        )
        self.path = Path(path).expanduser() if path else default
        if self.path.exists() and self.path.is_symlink():
            raise ValueError("Session database cannot be a symbolic link")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path = self.path.parent.resolve(strict=True) / self.path.name
        if self.path.exists() and self.path.is_symlink():
            raise ValueError("Session database cannot be a symbolic link")
        self._initialize()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _connect(self):
        if self.path.exists() and self.path.is_symlink():
            raise ValueError("Session database cannot be a symbolic link")
        conn = sqlite3.connect(str(self.path), timeout=15)
        try:
            os.chmod(self.path, 0o600)
            for suffix in ("-wal", "-shm"):
                sidecar = Path(str(self.path) + suffix)
                if sidecar.exists():
                    os.chmod(sidecar, 0o600)
        except OSError:
            pass
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def _initialize(self):
        with self._connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                target_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                checkpoint_json TEXT NOT NULL,
                checkpoint_sha256 TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                event_count INTEGER NOT NULL DEFAULT 0,
                event_head_sha256 TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
            )""")
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(sessions)").fetchall()}
            if "event_count" not in columns:
                conn.execute("ALTER TABLE sessions ADD COLUMN event_count INTEGER NOT NULL DEFAULT 0")
            if "event_head_sha256" not in columns:
                conn.execute("ALTER TABLE sessions ADD COLUMN event_head_sha256 TEXT NOT NULL DEFAULT '" + _ZERO + "'")
            conn.execute("""CREATE TABLE IF NOT EXISTS session_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                timestamp TEXT NOT NULL,
                event_json TEXT NOT NULL,
                previous_sha256 TEXT NOT NULL,
                event_sha256 TEXT NOT NULL,
                UNIQUE(session_id, event_sha256)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at DESC)")

    def checkpoint(self, session: dict, *, target_sha256: str, event: dict | None = None) -> dict:
        if not isinstance(session, dict) or not isinstance(session.get("session_id"), str) or not session["session_id"]:
            raise ValueError("A session object with a non-empty string session_id is required")
        embedded_schema = session.get("session_schema_version")
        if isinstance(embedded_schema, bool) or not isinstance(embedded_schema, int) or embedded_schema != self.SCHEMA_VERSION:
            raise ValueError(
                "New investigation session checkpoints must include the current embedded schema version"
            )
        if (
            not isinstance(target_sha256, str)
            or len(target_sha256) != 64
            or any(c not in "0123456789abcdef" for c in target_sha256.lower())
        ):
            raise ValueError("target_sha256 must be a SHA-256 hex digest")
        try:
            payload = _canonical(session).decode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("Investigation session checkpoint must contain finite JSON data") from exc
        if len(payload.encode("utf-8")) > 32 * 1024 * 1024:
            raise ValueError("Session checkpoint exceeds the 32 MiB storage limit")
        payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        now = str(session.get("updated_at") or time.time())
        sid = str(session["session_id"])
        with self._connect() as conn:
            row = conn.execute("SELECT event_sha256 FROM session_events WHERE session_id=? ORDER BY sequence DESC LIMIT 1", (sid,)).fetchone()
            previous = row["event_sha256"] if row else _ZERO
            event_value = event or {"type": "checkpoint", "status": session.get("status")}
            event_value = {"session_id": sid, "timestamp": now, "event": event_value,
                           "checkpoint_sha256": payload_hash}
            event_hash = _digest({"previous_sha256": previous, "event": event_value})
            conn.execute("""INSERT INTO sessions
                (session_id,target_sha256,status,created_at,updated_at,checkpoint_json,checkpoint_sha256,schema_version)
                VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(session_id) DO UPDATE SET
                status=excluded.status, updated_at=excluded.updated_at,
                checkpoint_json=excluded.checkpoint_json,
                checkpoint_sha256=excluded.checkpoint_sha256,
                schema_version=excluded.schema_version""",
                (sid, target_sha256.lower(), str(session.get("status", "UNKNOWN")),
                 str(session.get("created_at", now)), now, payload, payload_hash, self.SCHEMA_VERSION))
            conn.execute("""INSERT INTO session_events
                (session_id,timestamp,event_json,previous_sha256,event_sha256)
                VALUES(?,?,?,?,?)""",
                (sid, now, _canonical(event_value).decode("utf-8"), previous, event_hash))
            conn.execute("""UPDATE sessions SET event_count=event_count+1,
                event_head_sha256=? WHERE session_id=?""", (event_hash, sid))
        return {"persisted": True, "session_id": sid, "checkpoint_sha256": payload_hash,
                "event_sha256": event_hash}

    def get(self, session_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE session_id=?", (str(session_id),)).fetchone()
        if row is None:
            return None
        raw = row["checkpoint_json"]
        if not isinstance(raw, str):
            raise ValueError("Investigation session checkpoint must be text JSON")
        if len(raw.encode("utf-8")) > 32 * 1024 * 1024:
            raise ValueError("Investigation session checkpoint exceeds the 32 MiB storage limit")
        if hashlib.sha256(raw.encode("utf-8")).hexdigest() != row["checkpoint_sha256"]:
            raise ValueError("Session checkpoint integrity verification failed")
        schema_version = row["schema_version"]
        if isinstance(schema_version, bool) or schema_version not in {1, self.SCHEMA_VERSION}:
            raise ValueError(f"Unsupported investigation session schema version: {schema_version}")
        try:
            session = json.loads(raw, parse_constant=_reject_non_finite_constant)
        except (TypeError, ValueError, UnicodeError) as exc:
            raise ValueError("Investigation session checkpoint JSON is malformed or non-finite") from exc
        if not isinstance(session, dict):
            raise ValueError("Investigation session checkpoint must be an object")
        if schema_version == self.SCHEMA_VERSION and "session_schema_version" not in session:
            raise ValueError("Current investigation session checkpoint lacks its embedded schema version")
        embedded_schema = session.get("session_schema_version", 1)
        if (
            isinstance(embedded_schema, bool)
            or not isinstance(embedded_schema, int)
            or embedded_schema != schema_version
        ):
            raise ValueError("Investigation session schema version does not match its checkpoint record")
        return {"session": session, "target_sha256": row["target_sha256"],
                "checkpoint_sha256": row["checkpoint_sha256"],
                "schema_version": schema_version}

    def get_unresolved_command_intents(self, session_id: str) -> list[dict]:
        """Return durable command intents that have no recorded outcome or recovery decision."""
        with self._connect() as conn:
            # Read the session head and its event rows under one WAL snapshot.
            conn.execute("BEGIN")
            session = conn.execute(
                "SELECT event_count,event_head_sha256 FROM sessions WHERE session_id=?",
                (str(session_id),),
            ).fetchone()
            rows = conn.execute(
                "SELECT sequence,event_json,previous_sha256,event_sha256 "
                "FROM session_events WHERE session_id=? ORDER BY sequence",
                (str(session_id),),
            ).fetchall()
            verification = self._verify_chain_snapshot(session, rows)
            if not verification.get("valid"):
                raise ValueError(
                    "Cannot reconcile commands from an invalid session event chain: "
                    f"{verification.get('reason', 'unknown')}"
                )

        pending: dict[str, dict] = {}
        resolved_types = {
            "command_outcome",
            "command_reconciled_from_checkpoint",
            "command_interrupted_replay_authorized",
        }
        for row in rows:
            try:
                envelope = json.loads(
                    row["event_json"], parse_constant=_reject_non_finite_constant
                )
            except (TypeError, ValueError, UnicodeError) as exc:
                raise ValueError("Cannot read malformed session command event") from exc
            event = envelope.get("event") if isinstance(envelope, dict) else None
            if not isinstance(event, dict):
                continue
            event_type = event.get("type")
            if event_type == "command_intent":
                attempt_id = event.get("attempt_id")
                command_id = event.get("command_id")
                replay_policy = event.get("replay_policy")
                descriptor = event.get("descriptor_sha256")
                if (
                    not isinstance(attempt_id, str) or not attempt_id
                    or not isinstance(command_id, str) or not command_id
                    or replay_policy not in {"safe_repeat_read_only", "reconcile_required"}
                    or not isinstance(descriptor, str) or len(descriptor) != 64
                    or any(char not in "0123456789abcdef" for char in descriptor.lower())
                ):
                    raise ValueError("Session contains a malformed command intent")
                if attempt_id in pending:
                    raise ValueError("Session contains a duplicate pending command attempt")
                pending[attempt_id] = dict(event)
            elif event_type in resolved_types:
                attempt_id = event.get("attempt_id")
                if not isinstance(attempt_id, str) or not attempt_id:
                    raise ValueError("Session contains a malformed command recovery event")
                existing = pending.get(attempt_id)
                if existing is None or existing.get("command_id") != event.get("command_id"):
                    raise ValueError("Command recovery event does not match a pending intent")
                if (
                    event_type == "command_interrupted_replay_authorized"
                    and event.get("replay_policy") != "safe_repeat_read_only"
                ):
                    raise ValueError("Replay authorization event has an invalid policy")
                if event_type == "command_outcome" and event.get("status") not in {
                    "COMPLETED", "FAILED"
                }:
                    raise ValueError("Command outcome event has an invalid status")
                pending.pop(attempt_id, None)
            elif event_type == "command_interrupted_uncertain":
                attempt_id = event.get("attempt_id")
                existing = pending.get(attempt_id)
                if (
                    existing is None
                    or existing.get("command_id") != event.get("command_id")
                ):
                    raise ValueError("Uncertain command event does not match a pending intent")
                pending[attempt_id]["uncertain"] = True
        return list(pending.values())

    def list(self, *, limit: int = 100) -> list[dict]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        with self._connect() as conn:
            rows = conn.execute("""SELECT session_id,target_sha256,status,created_at,updated_at
                FROM sessions ORDER BY updated_at DESC LIMIT ?""", (limit,)).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _verify_chain_snapshot(session, rows) -> dict:
        if session is None:
            return {
                "valid": len(rows) == 0,
                "verified_events": 0,
                "reason": "session_not_found" if not rows else "orphaned_events",
            }
        previous = _ZERO
        verified = 0
        for row in rows:
            if row["previous_sha256"] != previous:
                return {
                    "valid": False,
                    "verified_events": verified,
                    "reason": "previous_hash_mismatch",
                }
            try:
                event = json.loads(
                    row["event_json"], parse_constant=_reject_non_finite_constant
                )
                expected = _digest({"previous_sha256": previous, "event": event})
            except (TypeError, ValueError, UnicodeError):
                return {
                    "valid": False,
                    "verified_events": verified,
                    "reason": "event_json_invalid",
                }
            if expected != row["event_sha256"]:
                return {
                    "valid": False,
                    "verified_events": verified,
                    "reason": "event_hash_mismatch",
                }
            previous = expected
            verified += 1
        if verified != int(session["event_count"]):
            return {
                "valid": False,
                "verified_events": verified,
                "reason": "event_count_mismatch",
            }
        if previous != session["event_head_sha256"]:
            return {
                "valid": False,
                "verified_events": verified,
                "reason": "event_head_mismatch",
            }
        return {"valid": True, "verified_events": verified, "head_sha256": previous}

    def verify_chain(self, session_id: str) -> dict:
        with self._connect() as conn:
            conn.execute("BEGIN")
            session = conn.execute(
                "SELECT event_count,event_head_sha256 FROM sessions WHERE session_id=?",
                (str(session_id),),
            ).fetchone()
            rows = conn.execute(
                "SELECT sequence,event_json,previous_sha256,event_sha256 "
                "FROM session_events WHERE session_id=? ORDER BY sequence",
                (str(session_id),),
            ).fetchall()
            return self._verify_chain_snapshot(session, rows)
