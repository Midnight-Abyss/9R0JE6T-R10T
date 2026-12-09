"""Phase D: evidence-aware adaptive investigation intelligence.

Uses the existing AnalysisOrchestrator and static command registry.
Dynamic execution and mutation are intentionally not enabled.
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import hashlib
import json
import math
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional

from reverse_forge.analysis_orchestrator import AnalysisOrchestrator
from reverse_forge.intent_engine import IntentCompiler

from reverse_forge.investigation_runtime import (
    _build_static_registry,
    _json_safe,
)


BASE_PRIORITY = {
    "identify_binary": 10,
    "extract_strings": 20,
    "index_functions": 30,
    "detect_capabilities": 40,
    "extract_xrefs": 50,
    "prioritize_functions": 60,
    "deep_analyze_functions": 70,
    "build_evidence_graph": 80,
    "query_evidence_graph": 90,
    "prioritize_investigations": 100,
    "expand_investigation": 105,
    "plan_investigation_strategy": 107,
    "execute_investigation_strategy": 108,
    "iterate_investigation": 109,
    "correlate_function_flows": 110,
    "build_context": 120,
    "build_dossier": 130,
}

OBJECTIVE_BOOSTS = {
    "vulnerability-research": {
        "deep_analyze_functions": 35,
        "build_evidence_graph": 25,
        "query_evidence_graph": 25,
        "prioritize_investigations": 20,
        "iterate_investigation": 20,
        "correlate_function_flows": 15,
    },
    "credential-access": {
        "deep_analyze_functions": 35,
        "correlate_function_flows": 25,
        "build_evidence_graph": 20,
        "prioritize_investigations": 20,
    },
    "persistence": {
        "detect_capabilities": 30,
        "deep_analyze_functions": 25,
        "correlate_function_flows": 20,
        "build_evidence_graph": 15,
    },
    "network": {
        "extract_xrefs": 30,
        "correlate_function_flows": 35,
        "deep_analyze_functions": 20,
        "build_evidence_graph": 15,
    },
}

SIGNAL_RULES = {
    "network": {
        "tokens": (
            "socket", "connect", "http", "https", "dns",
            "send", "recv", "network", "url", "endpoint",
        ),
        "statement": "Network-related behavior may warrant focused review.",
    },
    "credential": {
        "tokens": (
            "password", "credential", "token", "secret",
            "authentication", "login", "api_key",
        ),
        "statement": "Credential-related behavior may warrant focused review.",
    },
    "persistence": {
        "tokens": (
            "autorun", "registry", "startup", "service",
            "scheduled task", "cron", "persistence",
        ),
        "statement": "Persistence-related behavior may warrant focused review.",
    },
    "input_validation": {
        "tokens": (
            "strcpy", "strcat", "gets", "memcpy", "scanf",
            "bounds", "buffer", "length", "parse", "input",
        ),
        "statement": "Input-handling and boundary validation may warrant focused review.",
    },
    "control_flow": {
        "tokens": (
            "branch", "call", "xref", "function", "loop",
            "control flow", "basic block",
        ),
        "statement": "Control-flow relationships may warrant further correlation.",
    },
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fact_text(value: Any, depth: int = 0) -> str:
    if depth > 8:
        return ""
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)[:20000]
    if isinstance(value, dict):
        return " ".join(
            f"{_fact_text(k, depth + 1)} {_fact_text(v, depth + 1)}"
            for k, v in list(value.items())[:200]
        )
    if isinstance(value, (list, tuple, set)):
        return " ".join(_fact_text(v, depth + 1) for v in list(value)[:200])
    return repr(value)[:2000]


def _evidence_fingerprint(state) -> str:
    material = {
        "facts": _json_safe(state.facts),
        "completed": list(state.completed_commands),
        "failed": list(state.failed_commands),
    }
    encoded = json.dumps(
        material, sort_keys=True, default=str
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class AdaptiveAnalysisPlanner:
    """Select the next runnable static command using current evidence."""

    def __init__(
        self,
        registry,
        *,
        max_seconds: float = 60.0,
        max_steps: int = 100,
        stagnation_limit: int = 4,
        learning_store=None,
    ):
        if not 1 <= max_seconds <= 600:
            raise ValueError("max_seconds must be between 1 and 600")
        if not 1 <= max_steps <= 100:
            raise ValueError("max_steps must be between 1 and 100")
        if not 2 <= stagnation_limit <= 10:
            raise ValueError("stagnation_limit must be between 2 and 10")

        self.registry = registry
        self.learning_store = learning_store
        self.max_seconds = float(max_seconds)
        self.max_steps = max_steps
        self.stagnation_limit = stagnation_limit
        self.started_at = time.monotonic()
        self.decisions = []
        self.stop_reason = "running"
        self._last_fingerprint = None
        self._stagnant_count = 0

    def _signals(self, state):
        text = _fact_text(state.facts).lower()
        text += " " + _fact_text(state.observations).lower()
        return {
            category: [
                token for token in rule["tokens"]
                if token in text
            ]
            for category, rule in SIGNAL_RULES.items()
        }

    def _score(self, command, objective, signals):
        command_id = str(command.command_id)
        score = -BASE_PRIORITY.get(command_id, 1000)
        reasons = ["dependency-ready", "baseline-priority"]

        score += OBJECTIVE_BOOSTS.get(objective, {}).get(command_id, 0)
        if OBJECTIVE_BOOSTS.get(objective, {}).get(command_id, 0):
            reasons.append("objective-relevance")

        evidence_boosts = {
            "network": {
                "extract_xrefs": 8,
                "correlate_function_flows": 18,
                "deep_analyze_functions": 12,
            },
            "credential": {
                "deep_analyze_functions": 18,
                "correlate_function_flows": 15,
                "prioritize_investigations": 10,
            },
            "persistence": {
                "detect_capabilities": 12,
                "deep_analyze_functions": 14,
                "correlate_function_flows": 10,
            },
            "input_validation": {
                "deep_analyze_functions": 18,
                "correlate_function_flows": 12,
                "build_evidence_graph": 10,
            },
            "control_flow": {
                "extract_xrefs": 12,
                "correlate_function_flows": 18,
                "build_evidence_graph": 10,
            },
        }

        for category, matched in signals.items():
            if matched:
                bonus = evidence_boosts.get(category, {}).get(command_id, 0)
                if bonus:
                    score += bonus
                    reasons.append(f"{category}-evidence")

        return score, reasons

    def _check_stagnation(self, state):
        fingerprint = _evidence_fingerprint(state)

        if fingerprint == self._last_fingerprint:
            self._stagnant_count += 1
        else:
            self._stagnant_count = 0

        self._last_fingerprint = fingerprint

        return self._stagnant_count >= self.stagnation_limit

    def next_command(self, state):
        elapsed = time.monotonic() - self.started_at

        if len(self.decisions) >= self.max_steps:
            self.stop_reason = "step_budget_exhausted"
            return None

        if elapsed >= self.max_seconds:
            self.stop_reason = "time_budget_exhausted"
            return None

        if self._check_stagnation(state):
            self.stop_reason = "evidence_stagnation"
            return None

        runnable = self.registry.runnable(state)

        # Defense in depth: unknown or dynamic commands are never selected.
        runnable = [
            command for command in runnable
            if str(getattr(command, "risk", "unknown")).lower()
            in {"static", "read-only", "readonly"}
        ]

        if not runnable:
            self.stop_reason = "no_runnable_static_commands"
            return None

        signals = self._signals(state)
        objective = str(getattr(state, "objective", "general"))

        pattern_result = {"matches": [], "reason": "learning_store_unavailable"}
        if self.learning_store is not None:
            matcher = getattr(self.learning_store, "match_promoted_patterns", None)
            if callable(matcher):
                try:
                    pattern_result = matcher(
                        state.facts, observations=getattr(state, "observations", None),
                        target_sha256=getattr(state, "sha256", None),
                        target_source_family_sha256=(
                            state.facts.get("source_family_sha256")
                            or (
                                state.facts.get("metadata", {}).get("source_family_sha256")
                                if isinstance(state.facts.get("metadata"), dict) else None
                            )
                            if isinstance(state.facts, dict) else None
                        ),
                        limit=5, min_similarity=0.15,
                    )
                except Exception:
                    pattern_result = {"matches": [], "reason": "pattern_match_unavailable"}

        ranked = []
        for command in runnable:
            score, reasons = self._score(command, objective, signals)
            pattern_bonus = 0
            command_id = str(command.command_id)
            for match in pattern_result.get("matches", []):
                if not isinstance(match, dict) or match.get("advisory_only") is not True:
                    continue
                # A refuted prior is visible in the trace but never suppresses
                # analysis or changes command priority for a new binary.
                if match.get("disposition") != "supported_candidate":
                    continue
                if match.get("planner_eligible") is False:
                    continue
                if not isinstance(match.get("pattern_key"), str):
                    continue
                raw_terms = match.get("matched_terms", [])
                if not isinstance(raw_terms, list) or any(not isinstance(term, str) for term in raw_terms):
                    continue
                matched_terms = set(raw_terms)
                hinted = set()
                if matched_terms & {"memcpy", "strcpy", "strcat", "buffer", "bounds", "length", "capacity", "overflow"}:
                    hinted.update({"deep_analyze_functions", "correlate_function_flows", "build_evidence_graph"})
                if matched_terms & {"socket", "connect", "send", "recv", "network", "endpoint", "dns"}:
                    hinted.update({"extract_xrefs", "correlate_function_flows", "deep_analyze_functions"})
                if matched_terms & {"call", "branch", "control", "flow", "xref"}:
                    hinted.update({"extract_xrefs", "build_evidence_graph", "correlate_function_flows"})
                if not hinted:
                    hinted.add("deep_analyze_functions")
                if command_id in hinted and pattern_bonus < 4:
                    score += 2
                    pattern_bonus += 2
                    reasons.append(f"validated-pattern-prior:{match['pattern_key'][:8]}:+2")
            if self.learning_store is not None:
                try:
                    learned = self.learning_store.strategy_adjustment(
                        objective=objective,
                        format=str(getattr(state, "format", "Unknown")),
                        architecture=str(getattr(state, "architecture", "Unknown")),
                        command_id=str(command.command_id),
                    )
                    adjustment = int(learned.get("bonus", 0))
                    if adjustment:
                        score += adjustment
                        reasons.append(f"local-execution-history:{adjustment:+d}")
                except Exception:
                    pass
            ranked.append((score, command, reasons))

        ranked.sort(
            key=lambda item: (-item[0], str(item[1].command_id))
        )

        score, selected, reasons = ranked[0]

        self.decisions.append({
            "step": len(self.decisions) + 1,
            "selected_command": selected.command_id,
            "score": score,
            "reasons": reasons,
            "evidence_signals": {
                key: value for key, value in signals.items() if value
            },
            "validated_pattern_matches": [
                {
                    "pattern_key": item["pattern_key"],
                    "disposition": item["disposition"],
                    "similarity": item["similarity"],
                    "distinct_training_binaries": item["distinct_training_binaries"],
                    "distinct_training_source_families": item.get("distinct_training_source_families", 0),
                    "evaluation": item.get("evaluation", {}),
                    "quality_status": item.get("quality_status", "unavailable"),
                    "planner_eligible": item.get("planner_eligible", True),
                    "matched_terms": item.get("matched_terms", []),
                    "advisory_only": True,
                }
                for item in pattern_result.get("matches", [])
            ],
            "runnable_candidates": [
                {
                    "command_id": command.command_id,
                    "score": candidate_score,
                }
                for candidate_score, command, _ in ranked
            ],
            "elapsed_seconds": round(elapsed, 3),
        })

        return selected


def generate_hypotheses(facts, observations=None):
    """Generate cautious, traceable investigation hypotheses."""
    hypotheses = []
    sources = {}

    for name, value in (facts or {}).items():
        sources[str(name)] = _fact_text(value).lower()

    if observations:
        sources["observations"] = _fact_text(observations).lower()

    for category, rule in SIGNAL_RULES.items():
        matched = []
        evidence_sources = []

        for source_name, content in sources.items():
            source_matches = [
                token for token in rule["tokens"] if token in content
            ]
            if source_matches:
                matched.extend(source_matches)
                evidence_sources.append(source_name)

        matched = sorted(set(matched))

        if not matched:
            continue

        confidence = min(
            0.80,
            round(0.25 + 0.10 * len(matched), 2),
        )

        hypotheses.append({
            "hypothesis_id": f"H-{category.upper()}",
            "category": category,
            "statement": rule["statement"],
            "confidence": confidence,
            "confidence_type": "heuristic_signal_strength",
            "matched_indicators": matched,
            "evidence_sources": sorted(set(evidence_sources)),
            "status": "candidate",
            "limitations": (
                "Keyword-derived hypothesis; not a confirmed finding."
            ),
        })

    hypotheses.sort(
        key=lambda item: (-item["confidence"], item["category"])
    )
    return hypotheses


def calculate_quality(
    completed,
    failed,
    total_commands,
    facts,
    hypotheses,
    integrity_ok,
):
    """Return a transparent 0-100 investigation quality score."""
    total_commands = max(1, int(total_commands))
    attempted = len(completed) + len(failed)

    completion = min(1.0, len(completed) / total_commands)
    success = (
        len(completed) / attempted if attempted else 0.0
    )
    evidence = min(1.0, len(facts or {}) / 10.0)
    hypothesis_coverage = min(1.0, len(hypotheses or []) / 3.0)
    integrity = 1.0 if integrity_ok else 0.0

    components = {
        "command_completion": round(completion * 35, 2),
        "execution_success": round(success * 25, 2),
        "evidence_richness": round(evidence * 20, 2),
        "hypothesis_coverage": round(hypothesis_coverage * 10, 2),
        "target_integrity": round(integrity * 10, 2),
    }

    return {
        "score": round(sum(components.values()), 2),
        "scale": "0-100",
        "components": components,
        "interpretation": (
            "Operational quality indicator, not a measure of "
            "vulnerability certainty or security risk."
        ),
    }


class InvestigationIntelligenceRuntime:
    """Intent-driven, evidence-aware static investigation runtime."""

    def __init__(self, compiler=None):
        self.compiler = compiler or IntentCompiler()

    def run(
        self,
        intent: str,
        target: str,
        output: Optional[str] = None,
        format_hint: Optional[str] = None,
        arch_hint: Optional[str] = None,
        max_steps: int = 100,
        max_seconds: float = 60.0,
    ) -> Dict[str, Any]:

        if not isinstance(intent, str) or not intent.strip():
            raise ValueError("Investigation intent cannot be empty")

        if isinstance(max_steps, bool) or not isinstance(max_steps, int):
            raise ValueError("max_steps must be an integer")

        if not isinstance(max_seconds, (int, float)) or isinstance(max_seconds, bool):
            raise ValueError("max_seconds must be numeric")

        supplied = Path(target).expanduser().absolute()

        if supplied.is_symlink():
            raise ValueError("Symbolic-link targets are not accepted")

        target_path = supplied.resolve(strict=True)

        if not target_path.is_file():
            raise ValueError("Target must be a regular file")

        started = time.time()
        initial_hash = _sha256(target_path)

        specification = self.compiler.compile(
            intent_text=intent,
            target_artifact=str(target_path),
            format_hint=format_hint,
            arch_hint=arch_hint,
        )

        objective = {
            "VULNERABILITY_RESEARCH": "vulnerability-research",
            "GENERAL_RECON": "general",
        }.get(specification.objective_type.value, "general")

        registry = _build_static_registry()

        from reverse_forge.local_learning import LocalLearningStore
        learning_store = LocalLearningStore()
        planner = AdaptiveAnalysisPlanner(
            registry,
            max_seconds=float(max_seconds),
            max_steps=max_steps,
            learning_store=learning_store,
        )

        orchestrator = AnalysisOrchestrator(
            target_path=str(target_path),
            registry=registry,
            planner=planner,
            objective=objective,
            investigation_max_iterations=5,
        )

        state = orchestrator.run(max_steps=max_steps)

        final_hash = _sha256(target_path)
        integrity_ok = initial_hash == final_hash

        completed = list(state.completed_commands)
        failed = list(state.failed_commands)
        hypotheses = generate_hypotheses(
            state.facts,
            state.observations,
        )

        if failed:
            execution_status = "failed"
            planner.stop_reason = "command_failed"
        elif not integrity_ok:
            execution_status = "integrity_violation"
        elif planner.stop_reason == "no_runnable_static_commands":
            execution_status = "completed"
        elif len(completed) >= len(registry._commands):
            execution_status = "completed"
        else:
            execution_status = "partial"

        results = []
        for result in state.results:
            results.append({
                "command_id": result.command_id,
                "status": result.status,
                "duration_ms": result.duration_ms,
                "produced": result.produced,
                "facts": _json_safe(result.facts),
                "error": result.error,
            })

        quality = calculate_quality(
            completed,
            failed,
            len(registry._commands),
            state.facts,
            hypotheses,
            integrity_ok,
        )

        specification_data = (
            specification.to_dict()
            if callable(getattr(specification, "to_dict", None))
            else dataclasses.asdict(specification)
        )

        report = {
            "schema_version": "1.0",
            "phase": "D",
            "runtime": "reverse_forge.investigation_intelligence",
            "execution_status": execution_status,
            "execution_mode": "adaptive_static_only",
            "created_at_epoch": started,
            "duration_seconds": round(time.time() - started, 3),
            "target": {
                "path": str(target_path),
                "sha256_before": initial_hash,
                "sha256_after": final_hash,
                "integrity_verified": integrity_ok,
                "size_bytes": target_path.stat().st_size,
            },
            "intent": {
                "raw": intent,
                "specification": _json_safe(specification_data),
                "objective": objective,
                "dynamic_requested": bool(
                    specification.requires_dynamic_execution
                ),
                "hil_requested": bool(
                    specification.requires_hil_approval
                ),
                "dynamic_executed": False,
            },
            "execution": {
                "completed_commands": completed,
                "failed_commands": failed,
                "command_results": results,
                "facts": _json_safe(state.facts),
                "observations": _json_safe(state.observations),
                "unresolved_questions": _json_safe(
                    state.unresolved_questions
                ),
            },
            "intelligence": {
                "adaptive_decisions": planner.decisions,
                "decision_count": len(planner.decisions),
                "stop_reason": planner.stop_reason,
                "hypotheses": hypotheses,
                "quality": quality,
            },
            "resource_budget": {
                "max_steps": max_steps,
                "max_seconds": float(max_seconds),
                "elapsed_seconds": round(time.time() - started, 3),
                "enforcement": (
                    "Step and between-command time limits. "
                    "Individual synchronous command execution is not forcibly interrupted."
                ),
            },
            "security": {
                "static_only": True,
                "dynamic_actions_blocked": True,
                "intent_is_not_authorization": True,
                "unknown_risk_commands_rejected": True,
                "target_integrity_verified": integrity_ok,
            },
        }

        try:
            learning_payload = json.dumps(
                {k: v for k, v in report.items() if k != "report_path"},
                sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")
            learning_hash = hashlib.sha256(learning_payload).hexdigest()
            learning_result = learning_store.record_command_trials(
                target_sha256=initial_hash,
                objective=objective,
                format=str(state.format or "Unknown"),
                architecture=str(state.architecture or "Unknown"),
                command_results=results,
                report_sha256=learning_hash,
                target_integrity_verified=integrity_ok,
            )
            report["learning"] = {
                **learning_result,
                "store_summary": learning_store.summary(),
                "strategy_feedback": "bounded_execution_reliability_prior",
            }
        except Exception as exc:
            report["learning"] = {"status": "unavailable", "error": str(exc)[:300]}
        if output:
            report_path = Path(output).expanduser().absolute()
        else:
            report_path = (
                Path.cwd()
                / "reports"
                / f"{target_path.name}.phase-d.json"
            )

        if report_path.resolve() == target_path:
            raise ValueError("Report cannot overwrite target artifact")

        report_path.parent.mkdir(parents=True, exist_ok=True)
        report["report_path"] = str(report_path)

        fd, temp_name = tempfile.mkstemp(
            prefix=".phase-d-",
            suffix=".json",
            dir=str(report_path.parent),
        )

        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, report_path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

        return report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Evidence-aware adaptive Morrow investigation"
    )
    parser.add_argument("--intent", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output")
    parser.add_argument("--format")
    parser.add_argument("--arch")
    parser.add_argument("--max-steps", type=int, default=100)
    parser.add_argument("--max-seconds", type=float, default=60.0)
    args = parser.parse_args(argv)

    try:
        report = InvestigationIntelligenceRuntime().run(
            intent=args.intent,
            target=args.target,
            output=args.output,
            format_hint=args.format,
            arch_hint=args.arch,
            max_steps=args.max_steps,
            max_seconds=args.max_seconds,
        )

        print(json.dumps({
            "execution_status": report["execution_status"],
            "objective": report["intent"]["objective"],
            "completed_commands": report["execution"]["completed_commands"],
            "failed_commands": report["execution"]["failed_commands"],
            "decision_count": report["intelligence"]["decision_count"],
            "stop_reason": report["intelligence"]["stop_reason"],
            "hypothesis_count": len(report["intelligence"]["hypotheses"]),
            "quality": report["intelligence"]["quality"],
            "target_integrity": report["target"]["integrity_verified"],
            "report_path": report["report_path"],
        }, indent=2))

        return 0 if report["execution_status"] == "completed" else 1

    except Exception as exc:
        print(json.dumps({
            "execution_status": "error",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }, indent=2))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
