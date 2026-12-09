"""Offline, evidence-gated learning store for Morrow.

Execution utility is learned separately from factual claims. Command success/yield
may weakly influence future scheduling; it never establishes a binary fact.
Only Phase-F validated, independently supported/refuted observations enter the
cross-binary pattern ledger.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _valid_sha256(value: Any) -> str:
    candidate = str(value or "").strip().lower()
    if not _SHA256.fullmatch(candidate):
        raise ValueError("A valid 64-character target SHA-256 is required")
    return candidate


def _independent_sources(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted({str(item).strip() for item in value if isinstance(item, (str, int)) and str(item).strip()})


class LocalLearningStore:
    """Small transactional SQLite store; no network, model API, or target execution."""

    def __init__(self, path: str | os.PathLike[str] | None = None, *, min_strategy_samples: int = 3,
                 min_pattern_binaries: int = 3):
        configured = path or os.environ.get("MORROW_LEARNING_DB")
        self.path = Path(configured).expanduser() if configured else (
            Path.home() / ".local" / "share" / "morrow" / "learning.sqlite3"
        )
        self.min_strategy_samples = max(3, int(min_strategy_samples))
        self.min_pattern_binaries = max(3, int(min_pattern_binaries))
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        conn = sqlite3.connect(str(self.path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        if str(self.path) != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _initialize(self):
        with self._connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS learning_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS command_trials (
                    trial_id TEXT PRIMARY KEY,
                    target_sha256 TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    format TEXT NOT NULL,
                    architecture TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    succeeded INTEGER NOT NULL CHECK(succeeded IN (0,1)),
                    evidence_yield INTEGER NOT NULL CHECK(evidence_yield >= 0),
                    report_sha256 TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    UNIQUE(target_sha256, objective, command_id, report_sha256)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS validated_patterns (
                    observation_id TEXT PRIMARY KEY,
                    pattern_key TEXT NOT NULL,
                    target_sha256 TEXT NOT NULL,
                    disposition TEXT NOT NULL CHECK(disposition IN ('supported_candidate','refuted_candidate')),
                    evidence_ids_json TEXT NOT NULL,
                    independent_sources_json TEXT NOT NULL,
                    source_report_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    UNIQUE(pattern_key, target_sha256, source_report_sha256)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_trials_context ON command_trials(objective, format, architecture, command_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_patterns_key ON validated_patterns(pattern_key)")
            existing = conn.execute("SELECT value FROM learning_meta WHERE key='schema_version'").fetchone()
            if existing and int(existing["value"]) > SCHEMA_VERSION:
                raise ValueError("Learning database schema is newer than this Morrow build")
            conn.execute(
                "INSERT INTO learning_meta(key,value) VALUES('schema_version',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(SCHEMA_VERSION),)
            )

    def record_command_trials(self, *, target_sha256: str, objective: str, format: str,
                              architecture: str, command_results: list[dict],
                              report_sha256: str, target_integrity_verified: bool) -> dict:
        target_sha = _valid_sha256(target_sha256)
        if not target_integrity_verified:
            return {"recorded": 0, "skipped": len(command_results), "reason": "target_integrity_unverified"}
        report_hash = _valid_sha256(report_sha256)
        recorded = skipped = 0
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            for result in command_results:
                if not isinstance(result, dict):
                    skipped += 1
                    continue
                command_id = str(result.get("command_id", "")).strip()
                status = str(result.get("status", "")).strip().lower()
                if not command_id or status not in {"success", "completed", "failed", "error"}:
                    skipped += 1
                    continue
                succeeded = int(status in {"success", "completed"})
                produced = result.get("produced", [])
                evidence_yield = len(produced) if isinstance(produced, list) else 0
                payload = {
                    "target_sha256": target_sha, "objective": str(objective),
                    "format": str(format), "architecture": str(architecture),
                    "command_id": command_id, "succeeded": succeeded,
                    "evidence_yield": evidence_yield, "report_sha256": report_hash,
                }
                trial_id = _digest(payload)
                payload_hash = _digest({**payload, "trial_id": trial_id})
                cur = conn.execute("""
                    INSERT OR IGNORE INTO command_trials
                    (trial_id,target_sha256,objective,format,architecture,command_id,succeeded,
                     evidence_yield,report_sha256,payload_sha256,created_utc)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """, (trial_id,target_sha, str(objective), str(format), str(architecture),
                      command_id,succeeded,evidence_yield,report_hash,payload_hash,now))
                recorded += cur.rowcount
                skipped += int(cur.rowcount == 0)
        return {"recorded": recorded, "skipped": skipped, "reason": "integrity_verified_execution_telemetry"}

    def strategy_adjustment(self, *, objective: str, format: str, architecture: str,
                            command_id: str) -> dict:
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT target_sha256, AVG(succeeded) AS binary_success_rate,
                       COUNT(*) AS attempts
                FROM command_trials
                WHERE objective=? AND format=? AND architecture=? AND command_id=?
                GROUP BY target_sha256
            """, (str(objective), str(format), str(architecture), str(command_id))).fetchall()
        distinct = len(rows)
        if distinct < self.min_strategy_samples:
            return {"bonus": 0, "sample_binaries": distinct, "eligible": False}
        # Each distinct binary contributes one bounded sample, regardless of how
        # often it was re-run. A Beta(2,2) prior avoids overfitting small corpora.
        successes = sum(float(row["binary_success_rate"]) for row in rows)
        posterior = (successes + 2.0) / (distinct + 4.0)
        attempts = sum(int(row["attempts"]) for row in rows)
        bonus = max(-3, min(3, round((posterior - 0.5) * 6)))
        return {
            "bonus": int(bonus), "sample_binaries": distinct, "attempts": attempts,
            "posterior_success_rate": round(posterior, 4), "eligible": True,
            "metric": "execution_reliability_only",
        }

    def record_validated_patterns(self, *, target_sha256: str, phase_f: dict,
                                  target_integrity_verified: bool,
                                  source_report_sha256: str) -> dict:
        target_sha = _valid_sha256(target_sha256)
        report_hash = _valid_sha256(source_report_sha256)
        if not target_integrity_verified or not isinstance(phase_f, dict):
            return {"recorded": 0, "skipped": 0, "reason": "target_integrity_unverified"}
        validation = phase_f.get("validation", {})
        registry = phase_f.get("evidence_registry", {})
        if (not isinstance(validation, dict) or validation.get("status") != "completed"
                or validation.get("issue_count") != 0):
            return {"recorded": 0, "skipped": 0, "reason": "phase_f_validation_not_clean"}
        raw_evidence_ids = registry.get("ids", []) if isinstance(registry, dict) else []
        evidence_ids = {
            item for item in raw_evidence_ids if isinstance(item, str) and item
        } if isinstance(raw_evidence_ids, list) else set()
        evidence_records = registry.get("records", []) if isinstance(registry, dict) else []
        evidence_by_id = {
            str(item.get("id")): item for item in evidence_records
            if isinstance(item, dict) and item.get("id") is not None
        }
        findings = phase_f.get("findings", [])
        if not isinstance(findings, list):
            return {"recorded": 0, "skipped": 0, "reason": "malformed_findings"}
        recorded = skipped = 0
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            for finding in findings:
                if not isinstance(finding, dict):
                    skipped += 1
                    continue
                disposition = finding.get("disposition")
                if disposition not in {"supported_candidate", "refuted_candidate"}:
                    skipped += 1
                    continue
                resolved = finding.get("evidence_ids", [])
                if (not isinstance(resolved, list) or not resolved
                        or any(not isinstance(item, str) or not item for item in resolved)
                        or not set(resolved).issubset(evidence_ids)):
                    skipped += 1
                    continue
                sources_field = ("independent_support_sources" if disposition == "supported_candidate"
                                 else "independent_refutation_sources")
                declared_count = finding.get(sources_field)
                if (isinstance(declared_count, bool)
                        or not isinstance(declared_count, int) or declared_count < 2):
                    skipped += 1
                    continue
                # Recompute diversity from the provenance of resolved evidence.
                source_keys = set()
                for evidence_id in resolved:
                    record = evidence_by_id.get(str(evidence_id), {})
                    provenance = record.get("provenance", {}) if isinstance(record, dict) else {}
                    if not isinstance(provenance, dict):
                        continue
                    source_keys.add("|".join([
                        str(provenance.get("artifact") or "unknown-artifact"),
                        str(provenance.get("function") or "unknown-function"),
                        str(provenance.get("source") or "unknown-source"),
                    ]))
                sources = sorted(source_keys)
                if len(sources) < 2:
                    skipped += 1
                    continue
                claim = re.sub(r"\s+", " ", str(finding.get("claim", "")).strip().lower())
                if not claim:
                    skipped += 1
                    continue
                pattern_key = hashlib.sha256(claim.encode("utf-8")).hexdigest()
                payload = {
                    "pattern_key": pattern_key, "target_sha256": target_sha,
                    "disposition": disposition, "evidence_ids": sorted(set(map(str, resolved))),
                    "independent_sources": sources, "source_report_sha256": report_hash,
                }
                observation_id = _digest(payload)
                payload_json = _canonical(payload).decode("utf-8")
                cur = conn.execute("""
                    INSERT OR IGNORE INTO validated_patterns
                    (observation_id,pattern_key,target_sha256,disposition,evidence_ids_json,
                     independent_sources_json,source_report_sha256,payload_json,payload_sha256,created_utc)
                    VALUES(?,?,?,?,?,?,?,?,?,?)
                """, (observation_id,pattern_key,target_sha,disposition,
                      json.dumps(payload["evidence_ids"]),json.dumps(sources),report_hash,
                      payload_json,_digest(payload),now))
                recorded += cur.rowcount
                skipped += int(cur.rowcount == 0)
        return {"recorded": recorded, "skipped": skipped, "reason": "phase_f_validated_independent_evidence"}

    def promoted_patterns(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT pattern_key, disposition, COUNT(DISTINCT target_sha256) AS binary_count,
                       COUNT(*) AS observations
                FROM validated_patterns GROUP BY pattern_key, disposition
                ORDER BY pattern_key, disposition
            """).fetchall()
            counts = {}
            for row in rows:
                counts.setdefault(row["pattern_key"], []).append(dict(row))
        promoted = []
        for key, groups in counts.items():
            if len(groups) != 1:
                continue
            item = groups[0]
            if item["binary_count"] >= self.min_pattern_binaries:
                promoted.append({
                    "pattern_key": key, "disposition": item["disposition"],
                    "distinct_binaries": item["binary_count"],
                    "observations": item["observations"],
                    "promotion_policy": f"{self.min_pattern_binaries}_distinct_binaries_same_disposition",
                })
        return promoted

    def verify_integrity(self) -> dict:
        errors = []
        with self._connect() as conn:
            for row in conn.execute("SELECT * FROM command_trials"):
                payload = {
                    "target_sha256": row["target_sha256"], "objective": row["objective"],
                    "format": row["format"], "architecture": row["architecture"],
                    "command_id": row["command_id"], "succeeded": row["succeeded"],
                    "evidence_yield": row["evidence_yield"], "report_sha256": row["report_sha256"],
                }
                expected = _digest({**payload, "trial_id": row["trial_id"]})
                if expected != row["payload_sha256"] or _digest(payload) != row["trial_id"]:
                    errors.append({"table": "command_trials", "id": row["trial_id"]})
            for row in conn.execute("SELECT * FROM validated_patterns"):
                payload = json.loads(row["payload_json"])
                if (_digest(payload) != row["payload_sha256"]
                        or _digest(payload) != row["observation_id"]):
                    errors.append({"table": "validated_patterns", "id": row["observation_id"]})
        return {"valid": not errors, "error_count": len(errors), "errors": errors[:20]}

    def summary(self) -> dict:
        with self._connect() as conn:
            trials = conn.execute("SELECT COUNT(*) AS n FROM command_trials").fetchone()["n"]
            patterns = conn.execute("SELECT COUNT(*) AS n FROM validated_patterns").fetchone()["n"]
            binaries = conn.execute("SELECT COUNT(DISTINCT target_sha256) AS n FROM command_trials").fetchone()["n"]
        promoted = self.promoted_patterns()
        return {
            "schema_version": SCHEMA_VERSION, "command_trials": trials,
            "validated_pattern_observations": patterns, "distinct_trial_binaries": binaries,
            "promoted_pattern_count": len(promoted), "integrity": self.verify_integrity(),
            "network_access": False, "target_execution": False,
        }
