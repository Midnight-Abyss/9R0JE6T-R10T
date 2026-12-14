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


SCHEMA_VERSION = 3
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PATTERN_STOPWORDS = {
    "the", "and", "for", "with", "from", "into", "that", "this", "then",
    "when", "where", "what", "which", "while", "before", "after", "during",
    "function", "functions", "binary", "target", "artifact", "evidence", "observed",
    "candidate", "supported", "refuted", "analysis", "static", "source", "result",
    "true", "false", "none", "unknown", "value", "data", "used", "using",
}


def _pattern_terms(*values: Any) -> list[str]:
    """Extract deterministic technical terms with strict input and memory bounds."""
    fragments, pending, visited, consumed = [], list(values), 0, 0
    max_nodes, max_fragments, max_chars = 2000, 500, 100_000
    while pending and visited < max_nodes and len(fragments) < max_fragments and consumed < max_chars:
        value = pending.pop()
        visited += 1
        if isinstance(value, str):
            fragment = value[:min(4000, max_chars - consumed)].lower()
            fragments.append(fragment)
            consumed += len(fragment)
        elif isinstance(value, dict):
            for index, child in enumerate(value.values()):
                if index >= 200:
                    break
                pending.append(child)
        elif isinstance(value, (list, tuple, set)):
            pending.extend(list(value)[:200])
    terms = set()
    for fragment in fragments:
        for token in re.findall(r"[a-z][a-z0-9_]{2,}", fragment):
            if token in _PATTERN_STOPWORDS or token.startswith(("sub_", "fun_", "loc_")):
                continue
            if re.fullmatch(r"[a-f0-9]{6,}", token):
                continue
            terms.add(token)
            terms.update(part for part in token.split("_") if len(part) >= 3 and part not in _PATTERN_STOPWORDS)
    return sorted(terms)[:256]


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
            conn.execute("""
                CREATE TABLE IF NOT EXISTS pattern_features (
                    observation_id TEXT PRIMARY KEY REFERENCES validated_patterns(observation_id) ON DELETE CASCADE,
                    feature_json TEXT NOT NULL,
                    feature_sha256 TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS pattern_lineage (
                    observation_id TEXT PRIMARY KEY REFERENCES validated_patterns(observation_id) ON DELETE CASCADE,
                    source_family_sha256 TEXT NOT NULL,
                    lineage_sha256 TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS pattern_evaluations (
                    evaluation_id TEXT PRIMARY KEY,
                    pattern_key TEXT NOT NULL,
                    target_sha256 TEXT NOT NULL,
                    source_family_sha256 TEXT NOT NULL,
                    oracle_report_sha256 TEXT NOT NULL,
                    outcome TEXT NOT NULL CHECK(outcome IN
                        ('true_positive','false_positive','false_negative','true_negative','unknown')),
                    coverage_complete INTEGER NOT NULL CHECK(coverage_complete IN (0,1)),
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    UNIQUE(pattern_key,target_sha256,oracle_report_sha256)
                )
            """)
            # Existing v2 observations are conservatively assigned their own
            # binary hash as the family identity. No source-family relationship
            # is inferred from filenames, compiler strings, or build metadata.
            for row in conn.execute("SELECT observation_id,target_sha256 FROM validated_patterns"):
                family = row["target_sha256"]
                lineage = {"observation_id": row["observation_id"], "source_family_sha256": family}
                conn.execute(
                    "INSERT OR IGNORE INTO pattern_lineage(observation_id,source_family_sha256,lineage_sha256) VALUES(?,?,?)",
                    (row["observation_id"], family, _digest(lineage)),
                )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evaluations_pattern ON pattern_evaluations(pattern_key,outcome)")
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
                                  source_report_sha256: str,
                                  source_family_sha256: str | None = None) -> dict:
        target_sha = _valid_sha256(target_sha256)
        report_hash = _valid_sha256(source_report_sha256)
        # Unknown family is treated as this exact binary, never guessed from
        # compiler/filename/architecture. Corpus harnesses may supply a trusted
        # source-family digest to group compiler/optimization variants.
        source_family = _valid_sha256(source_family_sha256 or target_sha)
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
                lineage = {"observation_id": observation_id, "source_family_sha256": source_family}
                conn.execute(
                    "INSERT OR IGNORE INTO pattern_lineage(observation_id,source_family_sha256,lineage_sha256) VALUES(?,?,?)",
                    (observation_id, source_family, _digest(lineage)),
                )
                feature_values = [claim]
                feature_values.extend(
                    evidence_by_id[evidence_id].get("description", "")
                    for evidence_id in resolved if evidence_id in evidence_by_id
                )
                features = _pattern_terms(*feature_values)
                if len(features) >= 2:
                    feature_json = _canonical(features).decode("utf-8")
                    conn.execute(
                        "INSERT OR IGNORE INTO pattern_features(observation_id,feature_json,feature_sha256) VALUES(?,?,?)",
                        (observation_id, feature_json, hashlib.sha256(feature_json.encode("utf-8")).hexdigest()),
                    )
        return {"recorded": recorded, "skipped": skipped, "reason": "phase_f_validated_independent_evidence"}

    def promoted_patterns(self) -> list[dict]:
        """Cluster similar validated observations across binaries, not exact prose."""
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT p.pattern_key, p.disposition, p.target_sha256,
                       l.source_family_sha256, f.feature_json
                FROM validated_patterns p
                JOIN pattern_features f ON f.observation_id=p.observation_id
                JOIN pattern_lineage l ON l.observation_id=p.observation_id
                ORDER BY p.disposition, p.pattern_key, p.target_sha256
            """).fetchall()
        clusters = []
        for row in rows:
            features = set(json.loads(row["feature_json"]))
            if len(features) < 2:
                continue
            candidates = []
            for index, cluster in enumerate(clusters):
                if cluster["disposition"] != row["disposition"]:
                    continue
                union = features | cluster["anchor_terms"]
                similarity = len(features & cluster["anchor_terms"]) / len(union) if union else 0.0
                if similarity >= 0.35:
                    candidates.append((similarity, index))
            if candidates:
                _, selected = max(candidates, key=lambda item: (item[0], -item[1]))
                cluster = clusters[selected]
                cluster["rows"].append(row)
            else:
                clusters.append({
                    "disposition": row["disposition"],
                    "anchor_terms": features,
                    "rows": [row],
                })

        # Opposing evidence with a similar feature signature blocks promotion.
        conflicted = set()
        for left_index, left in enumerate(clusters):
            for right_index in range(left_index + 1, len(clusters)):
                right = clusters[right_index]
                if left["disposition"] == right["disposition"]:
                    continue
                union = left["anchor_terms"] | right["anchor_terms"]
                similarity = len(left["anchor_terms"] & right["anchor_terms"]) / len(union) if union else 0.0
                if similarity >= 0.35:
                    conflicted.update((left_index, right_index))

        promoted = []
        for index, cluster in enumerate(clusters):
            binaries = sorted({row["target_sha256"] for row in cluster["rows"]})
            families = sorted({row["source_family_sha256"] for row in cluster["rows"]})
            if index in conflicted or len(families) < self.min_pattern_binaries:
                continue
            anchor_terms = sorted(cluster["anchor_terms"])
            member_keys = sorted({row["pattern_key"] for row in cluster["rows"]})
            cluster_key = _digest({
                "disposition": cluster["disposition"],
                "anchor_terms": anchor_terms,
            })
            promoted.append({
                "pattern_key": cluster_key,
                "disposition": cluster["disposition"],
                "distinct_binaries": len(binaries),
                "distinct_source_families": len(families),
                "observations": len(cluster["rows"]),
                "member_pattern_keys": member_keys,
                "feature_terms": anchor_terms,
                "promotion_policy": f"{self.min_pattern_binaries}_distinct_binaries_similar_features_same_disposition",
            })
        promoted.sort(key=lambda item: item["pattern_key"])
        return promoted

    def match_promoted_patterns(
        self, facts: Any, *, observations: Any = None,
        target_sha256: str | None = None, target_source_family_sha256: str | None = None,
        limit: int = 5, min_similarity: float = 0.15,
    ) -> dict:
        """Return advisory cross-binary matches; never convert them into facts."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
            raise ValueError("limit must be an integer between 1 and 20")
        if isinstance(min_similarity, bool) or not isinstance(min_similarity, (int, float)) or not 0.0 <= min_similarity <= 1.0:
            raise ValueError("min_similarity must be between 0 and 1")
        integrity = self.verify_integrity()
        if not integrity["valid"]:
            return {"matches": [], "reason": "store_integrity_failed", "integrity": integrity}
        query_terms = set(_pattern_terms(facts, observations))
        if len(query_terms) < 2:
            return {"matches": [], "reason": "insufficient_query_features", "query_terms": len(query_terms)}
        excluded_target = _valid_sha256(target_sha256) if target_sha256 else None
        excluded_family = _valid_sha256(target_source_family_sha256) if target_source_family_sha256 else None
        promoted = self.promoted_patterns()
        if not promoted:
            return {"matches": [], "reason": "no_promoted_patterns", "query_terms": len(query_terms)}
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT p.pattern_key, p.disposition, p.target_sha256,
                       l.source_family_sha256, f.feature_json
                FROM validated_patterns p
                JOIN pattern_features f ON f.observation_id=p.observation_id
                JOIN pattern_lineage l ON l.observation_id=p.observation_id
                ORDER BY p.pattern_key, p.target_sha256
            """).fetchall()
        matches = []
        for pattern in promoted:
            member_keys = set(pattern["member_pattern_keys"])
            eligible_rows = [
                row for row in rows
                if row["pattern_key"] in member_keys
                and row["disposition"] == pattern["disposition"]
                and (not excluded_target or row["target_sha256"] != excluded_target)
                and (not excluded_family or row["source_family_sha256"] != excluded_family)
            ]
            training_binaries = {row["target_sha256"] for row in eligible_rows}
            training_families = {row["source_family_sha256"] for row in eligible_rows}
            if len(training_binaries) < 2 or len(training_families) < 2:
                continue
            feature_terms = set(pattern["feature_terms"])
            for row in eligible_rows:
                feature_terms.update(json.loads(row["feature_json"]))
            intersection = query_terms & feature_terms
            denominator = min(len(query_terms), len(feature_terms))
            # Overlap coefficient is robust when a target contributes a broad
            # fact corpus but the promoted signature is intentionally compact.
            similarity = len(intersection) / denominator if denominator else 0.0
            if len(intersection) >= 2 and similarity >= float(min_similarity):
                evaluation = self.pattern_evaluation_metrics(pattern["pattern_key"])
                labelled_predictions = (
                    evaluation["counts"]["true_positive"] +
                    evaluation["counts"]["false_positive"]
                )
                quality_status = "insufficient_oracle_samples"
                if labelled_predictions >= 5:
                    quality_status = (
                        "low_precision" if evaluation["precision"] is not None
                        and evaluation["precision"] < 0.5 else "oracle_evaluated_usable"
                    )
                matches.append({
                    "pattern_key": pattern["pattern_key"],
                    "disposition": pattern["disposition"],
                    "similarity": round(similarity, 4),
                    "distinct_training_binaries": len(training_binaries),
                    "distinct_training_source_families": len(training_families),
                    "evaluation": evaluation,
                    "quality_status": quality_status,
                    "planner_eligible": quality_status != "low_precision",
                    "matched_terms": sorted(query_terms & feature_terms)[:24],
                    "advisory_only": True,
                })
        matches.sort(key=lambda item: (-item["similarity"], item["pattern_key"]))
        return {
            "matches": matches[:limit],
            "reason": "cross_binary_feature_overlap" if matches else "no_similarity_above_threshold",
            "query_terms": len(query_terms),
            "excluded_current_target": bool(excluded_target),
            "excluded_current_source_family": bool(excluded_family),
            "promotion_policy": "three_distinct_source_families_similar_features_same_disposition",
            "similarity_metric": "overlap_coefficient",
        }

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
                try:
                    payload = json.loads(row["payload_json"])
                    if (not isinstance(payload, dict)
                            or _digest(payload) != row["payload_sha256"]
                            or _digest(payload) != row["observation_id"]):
                        errors.append({"table": "validated_patterns", "id": row["observation_id"]})
                except (TypeError, ValueError, json.JSONDecodeError):
                    errors.append({"table": "validated_patterns", "id": row["observation_id"]})
            for row in conn.execute("SELECT * FROM pattern_features"):
                if hashlib.sha256(row["feature_json"].encode("utf-8")).hexdigest() != row["feature_sha256"]:
                    errors.append({"table": "pattern_features", "id": row["observation_id"]})
                try:
                    features = json.loads(row["feature_json"])
                    if not isinstance(features, list) or any(not isinstance(x, str) for x in features):
                        raise ValueError("invalid feature list")
                except (TypeError, ValueError, json.JSONDecodeError):
                    errors.append({"table": "pattern_features", "id": row["observation_id"]})
            lineage_rows = conn.execute("""
                SELECT l.*, p.target_sha256 FROM pattern_lineage l
                JOIN validated_patterns p ON p.observation_id=l.observation_id
            """).fetchall()
            for row in lineage_rows:
                payload = {"observation_id": row["observation_id"],
                           "source_family_sha256": row["source_family_sha256"]}
                if _digest(payload) != row["lineage_sha256"] or not _SHA256.fullmatch(row["source_family_sha256"]):
                    errors.append({"table": "pattern_lineage", "id": row["observation_id"]})
            expected_lineage = conn.execute("SELECT COUNT(*) AS n FROM validated_patterns").fetchone()["n"]
            if len(lineage_rows) != expected_lineage:
                errors.append({"table": "pattern_lineage", "id": "missing_lineage"})
            for row in conn.execute("SELECT * FROM pattern_evaluations"):
                try:
                    payload = json.loads(row["payload_json"])
                    expected_fields = {
                        "pattern_key": row["pattern_key"],
                        "target_sha256": row["target_sha256"],
                        "source_family_sha256": row["source_family_sha256"],
                        "oracle_report_sha256": row["oracle_report_sha256"],
                        "outcome": row["outcome"],
                        "coverage_complete": bool(row["coverage_complete"]),
                    }
                    if (_digest(payload) != row["payload_sha256"]
                            or _digest(payload) != row["evaluation_id"]
                            or payload != expected_fields):
                        errors.append({"table": "pattern_evaluations", "id": row["evaluation_id"]})
                except (TypeError, ValueError, json.JSONDecodeError):
                    errors.append({"table": "pattern_evaluations", "id": row["evaluation_id"]})
        return {"valid": not errors, "error_count": len(errors), "errors": errors[:20]}

    def record_pattern_evaluation(self, *, pattern_key: str, target_sha256: str,
                                  source_family_sha256: str | None = None,
                                  oracle_report_sha256: str, outcome: str,
                                  coverage_complete: bool, oracle_attested: bool) -> dict:
        """Record an explicit oracle-labelled holdout outcome; no inferred negatives."""
        pattern = _valid_sha256(pattern_key)
        target = _valid_sha256(target_sha256)
        family = _valid_sha256(source_family_sha256 or target)
        report = _valid_sha256(oracle_report_sha256)
        allowed = {"true_positive", "false_positive", "false_negative", "true_negative", "unknown"}
        if outcome not in allowed:
            raise ValueError("unsupported pattern evaluation outcome")
        if not isinstance(coverage_complete, bool) or not isinstance(oracle_attested, bool):
            raise ValueError("coverage_complete and oracle_attested must be booleans")
        if not oracle_attested:
            return {"recorded": 0, "reason": "oracle_attestation_required"}
        if outcome in {"false_negative", "true_negative"} and not coverage_complete:
            return {"recorded": 0, "reason": "complete_coverage_required_for_negative_outcome"}
        payload = {
            "pattern_key": pattern, "target_sha256": target,
            "source_family_sha256": family, "oracle_report_sha256": report,
            "outcome": outcome, "coverage_complete": coverage_complete,
        }
        evaluation_id = _digest(payload)
        payload_json = _canonical(payload).decode("utf-8")
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute("""
                INSERT OR IGNORE INTO pattern_evaluations
                (evaluation_id,pattern_key,target_sha256,source_family_sha256,oracle_report_sha256,
                 outcome,coverage_complete,payload_json,payload_sha256,created_utc)
                VALUES(?,?,?,?,?,?,?,?,?,?)
            """, (evaluation_id, pattern, target, family, report, outcome,
                  int(coverage_complete), payload_json, _digest(payload), now))
        return {"recorded": cur.rowcount, "duplicate": cur.rowcount == 0,
                "evaluation_id": evaluation_id, "outcome": outcome}

    def pattern_evaluation_metrics(self, pattern_key: str | None = None) -> dict:
        """Return oracle metrics aggregated once per independent source family.

        Conflicting labels within one family collapse to unknown, preventing
        compiler variants or repeated builds from multiplying the same evidence.
        """
        query = "SELECT source_family_sha256, outcome FROM pattern_evaluations"
        params = ()
        if pattern_key is not None:
            query += " WHERE pattern_key=?"
            params = (_valid_sha256(pattern_key),)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        family_labels: dict[str, set[str]] = {}
        for row in rows:
            family_labels.setdefault(row["source_family_sha256"], set()).add(row["outcome"])
        counts = {name: 0 for name in
                  ("true_positive", "false_positive", "false_negative", "true_negative", "unknown")}
        for labels in family_labels.values():
            # Multiple labels, or any explicit unknown, make this family
            # ambiguous. Never pick the most favorable observation.
            label = next(iter(labels)) if len(labels) == 1 and "unknown" not in labels else "unknown"
            counts[label] += 1
        tp, fp = counts["true_positive"], counts["false_positive"]
        fn, tn = counts["false_negative"], counts["true_negative"]
        precision_denominator = tp + fp
        recall_denominator = tp + fn
        fpr_denominator = fp + tn
        return {
            "counts": counts, "total": len(family_labels),
            "distinct_source_families": len(family_labels),
            "raw_observations": len(rows),
            "precision": round(tp / precision_denominator, 4) if precision_denominator else None,
            "recall": round(tp / recall_denominator, 4) if recall_denominator else None,
            "false_positive_rate": round(fp / fpr_denominator, 4) if fpr_denominator else None,
            "metric_source": "explicit_oracle_labels_aggregated_per_source_family",
            "unknown_excluded_from_denominators": True,
        }

    def summary(self) -> dict:
        with self._connect() as conn:
            trials = conn.execute("SELECT COUNT(*) AS n FROM command_trials").fetchone()["n"]
            patterns = conn.execute("SELECT COUNT(*) AS n FROM validated_patterns").fetchone()["n"]
            binaries = conn.execute("SELECT COUNT(DISTINCT target_sha256) AS n FROM command_trials").fetchone()["n"]
        promoted = self.promoted_patterns()
        return {
            "schema_version": SCHEMA_VERSION, "command_trials": trials,
            "validated_pattern_observations": patterns, "distinct_trial_binaries": binaries,
            "promoted_pattern_count": len(promoted),
            "pattern_evaluations": self.pattern_evaluation_metrics(),
            "integrity": self.verify_integrity(),
            "network_access": False, "target_execution": False,
        }
