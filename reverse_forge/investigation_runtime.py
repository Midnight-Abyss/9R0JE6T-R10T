"""Unified static investigation runtime.

Connects natural-language intent compilation to the existing
dependency-driven AnalysisOrchestrator.

Dynamic execution is deliberately excluded from this runtime.
Intent flags are descriptive requirements, never authorization grants.
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import hashlib
import json
import math
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from reverse_forge.analysis_orchestrator import (
    AnalysisCancelled,
    AnalysisCommandRegistry,
    AnalysisOrchestrator,
)
from reverse_forge.intent_engine import (
    IntentCompiler,
    InvestigationObjectiveType,
)


OBJECTIVE_MAP = {
    InvestigationObjectiveType.VULNERABILITY_RESEARCH:
        "vulnerability-research",
    InvestigationObjectiveType.GENERAL_RECON:
        "general",
    # These objectives do not have exact equivalents in the
    # current orchestrator vocabulary. Preserve their full meaning
    # in the specification and use conservative general analysis.
    InvestigationObjectiveType.CONFIG_EXTRACTION: "general",
    InvestigationObjectiveType.CRASH_ROOT_CAUSE: "general",
    InvestigationObjectiveType.INPUT_VALIDATION: "general",
    InvestigationObjectiveType.DATA_FLOW_TRACING: "general",
    InvestigationObjectiveType.SUSPICIOUS_BEHAVIOR: "general",
    InvestigationObjectiveType.BINARY_DIFFING: "general",
    InvestigationObjectiveType.ARCHITECTURE_MAPPING: "general",
}


def _json_safe(value: Any, depth: int = 0) -> Any:
    """Convert runtime objects into bounded JSON-compatible values."""
    if depth > 12:
        return "<maximum serialization depth reached>"

    if value is None or isinstance(value, (str, bool, int)):
        return value

    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)

    if isinstance(value, enum.Enum):
        return value.value

    if isinstance(value, Path):
        return str(value)

    if isinstance(value, bytes):
        return {
            "type": "bytes",
            "length": len(value),
            "hex_preview": value[:128].hex(),
            "truncated": len(value) > 128,
        }

    if dataclasses.is_dataclass(value):
        return _json_safe(dataclasses.asdict(value), depth + 1)

    if isinstance(value, dict):
        return {
            str(k): _json_safe(v, depth + 1)
            for k, v in list(value.items())[:500]
        }

    if isinstance(value, (list, tuple, set)):
        values = list(value)
        return [_json_safe(v, depth + 1) for v in values[:500]]

    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            return _json_safe(to_dict(), depth + 1)
        except Exception:
            pass

    return repr(value)[:1000]


def _sha256_file(
    path: Path,
    *,
    cancel_check: Optional[Callable[[], bool]] = None,
    chunk_size: int = 1024 * 1024,
) -> str:
    if cancel_check is not None and not callable(cancel_check):
        raise ValueError("cancel_check must be callable")
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or not 4096 <= chunk_size <= 16 * 1024 * 1024:
        raise ValueError("chunk_size must be between 4 KiB and 16 MiB")

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            if cancel_check is not None and cancel_check():
                raise AnalysisCancelled("cancelled_during_runtime_preflight_hash")
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _build_static_registry() -> AnalysisCommandRegistry:
    """Keep only explicitly static commands in this execution path."""
    registry = AnalysisCommandRegistry()
    commands = getattr(registry, "_commands", None)

    if not isinstance(commands, dict):
        raise RuntimeError(
            "Unsupported AnalysisCommandRegistry structure; "
            "refusing to execute without static-command filtering"
        )

    safe_commands = {}
    rejected_commands = []

    for command_id, command in commands.items():
        risk = str(getattr(command, "risk", "unknown")).strip().lower()

        if risk in {"static", "read-only", "readonly"}:
            safe_commands[command_id] = command
        else:
            rejected_commands.append(command_id)

    if not safe_commands:
        raise RuntimeError("No explicitly static analysis commands are registered")

    registry._commands = safe_commands
    registry._phase_c_rejected_commands = rejected_commands
    return registry


class InvestigationRuntime:
    """Compile intent, select static capabilities, execute and report."""

    def __init__(self, compiler: Optional[IntentCompiler] = None):
        self.compiler = compiler or IntentCompiler()

    @staticmethod
    def map_objective(objective_type: InvestigationObjectiveType) -> str:
        try:
            return OBJECTIVE_MAP[objective_type]
        except KeyError as exc:
            raise ValueError(
                f"Unsupported investigation objective: {objective_type}"
            ) from exc

    def run(
        self,
        intent: str,
        target: str,
        output: Optional[str] = None,
        format_hint: Optional[str] = None,
        arch_hint: Optional[str] = None,
        max_steps: int = 100,
        max_seconds: float = 300.0,
        registry: Optional[AnalysisCommandRegistry] = None,
        expected_sha256: Optional[str] = None,
        resume_state: Optional[Dict[str, Any]] = None,
        checkpoint_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        command_event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        max_command_failures: int = 3,
        cancel_check: Optional[Callable[[], bool]] = None,
        max_command_cpu_seconds: float = 120.0,
        resource_budget_limits: Optional[Dict[str, Dict[str, int]]] = None,
    ) -> Dict[str, Any]:
        if not isinstance(intent, str) or not intent.strip():
            raise ValueError("Investigation intent cannot be empty")

        if isinstance(max_steps, bool) or not isinstance(max_steps, int):
            raise ValueError("max_steps must be an integer")

        if not 1 <= max_steps <= 100:
            raise ValueError("max_steps must be between 1 and 100")
        if (
            isinstance(max_seconds, bool)
            or not isinstance(max_seconds, (int, float))
            or not math.isfinite(float(max_seconds))
            or not 0.1 <= float(max_seconds) <= 3600.0
        ):
            raise ValueError("max_seconds must be between 0.1 and 3600 seconds")

        supplied_path = Path(target).expanduser().absolute()

        if supplied_path.is_symlink():
            raise ValueError("Symbolic-link targets are not accepted")

        target_path = supplied_path.resolve(strict=True)

        if not target_path.is_file():
            raise ValueError("Target must be a regular file")

        initial_hash = _sha256_file(target_path, cancel_check=cancel_check)
        if expected_sha256 is not None and initial_hash.lower() != str(expected_sha256).lower():
            raise RuntimeError("Target SHA-256 changed after investigation scope binding")
        started = time.time()

        specification = self.compiler.compile(
            intent_text=intent,
            target_artifact=str(target_path),
            format_hint=format_hint,
            arch_hint=arch_hint,
        )

        objective = self.map_objective(specification.objective_type)
        if registry is None:
            registry = _build_static_registry()
        elif not isinstance(registry, AnalysisCommandRegistry):
            raise TypeError("registry must be an AnalysisCommandRegistry")
        else:
            commands = getattr(registry, "_commands", None)
            if not isinstance(commands, dict):
                raise RuntimeError("Unsupported command registry; refusing unsafe execution")
            safe_commands = {}
            rejected = list(getattr(registry, "_phase_j_rejected_commands", []))
            for command_id, command in commands.items():
                risk = str(getattr(command, "risk", "unknown") or "unknown").strip().lower()
                if risk in {"static", "read-only", "readonly"} and callable(getattr(command, "runner", None)):
                    safe_commands[command_id] = command
                else:
                    rejected.append({"command_id": str(command_id), "reason": "risk_not_allowed", "risk": risk})
            if not safe_commands:
                raise RuntimeError("No explicitly static analysis commands remain after policy filtering")
            registry._commands = safe_commands
            registry._phase_j_rejected_commands = rejected

        if (isinstance(max_command_failures, bool)
                or not isinstance(max_command_failures, int)
                or not 1 <= max_command_failures <= 10):
            raise ValueError("max_command_failures must be an integer between 1 and 10")
        if (isinstance(max_command_cpu_seconds, bool)
                or not isinstance(max_command_cpu_seconds, (int, float))
                or not math.isfinite(float(max_command_cpu_seconds))
                or not 0.1 <= float(max_command_cpu_seconds) <= 600.0):
            raise ValueError("max_command_cpu_seconds must be between 0.1 and 600 seconds")

        orchestrator = AnalysisOrchestrator(
            target_path=str(target_path),
            registry=registry,
            objective=objective,
            resume_state=resume_state,
            expected_sha256=initial_hash,
            expected_size=target_path.stat().st_size,
        )

        # This is a planning preview. Actual command selection remains
        # state-driven inside AnalysisOrchestrator.run().
        planned_commands = orchestrator.planner.plan(
            orchestrator.state,
            max_steps=max_steps,
        )
        planned_ids = [
            getattr(command, "command_id", str(command))
            for command in planned_commands
        ]

        state = orchestrator.run(
            max_steps=max_steps,
            max_seconds=float(max_seconds),
            checkpoint_callback=checkpoint_callback,
            command_event_callback=command_event_callback,
            max_command_failures=max_command_failures,
            cancel_check=cancel_check,
            max_command_cpu_seconds=float(max_command_cpu_seconds),
            resource_budget_limits=resource_budget_limits,
        )
        final_hash = _sha256_file(target_path)

        integrity_ok = initial_hash == final_hash

        command_results = []
        for result in state.results:
            command_results.append({
                "command_id": result.command_id,
                "status": result.status,
                "started_at": result.started_at,
                "finished_at": result.finished_at,
                "duration_ms": result.duration_ms,
                "produced": result.produced,
                "facts": _json_safe(result.facts),
                "error": result.error,
                "resource_metrics": dict(result.resource_metrics),
            })

        completed = list(state.completed_commands)
        failed = list(state.failed_commands)
        result_by_id = {item["command_id"]: item for item in command_results}
        capability_status = []
        for command in registry.list():
            result = result_by_id.get(command.command_id)
            if result is not None:
                status = "available" if result.get("status") == "COMPLETED" else (
                    "budget_exhausted" if result.get("status") == "BUDGET_EXHAUSTED" else (
                        "failed" if result.get("status") == "FAILED" else (
                            "cancelled" if result.get("status") == "CANCELLED" else "blocked_by_policy")))
                reason = result.get("error")
            elif state.stop_reason in {"time_budget_exhausted", "cancelled_by_caller",
                                       "command_cpu_budget_exhausted"}:
                status, reason = "not_run", state.stop_reason
            elif state.stop_reason == "max_steps_reached":
                status, reason = "not_run", "max_steps_reached"
            else:
                status, reason = "not_run", "dependencies_not_satisfied_or_not_selected"
            capability_status.append({
                "capability_id": command.command_id,
                "status": status,
                "availability": "available",
                "execution_status": status,
                "reason": reason,
                "adapter": "internal_analysis_command",
            })
        for rejected in getattr(registry, "_phase_j_rejected_commands", []):
            capability_status.append({
                "capability_id": str(rejected.get("command_id", "unknown")),
                "status": "blocked_by_policy",
                "availability": "implemented_but_unwired",
                "execution_status": "blocked_by_policy",
                "reason": rejected.get("reason", "risk_not_allowed"),
                "adapter": None,
            })
        for rejected in getattr(registry, "_phase_c_rejected_commands", []):
            capability_status.append({
                "capability_id": str(rejected),
                "status": "blocked_by_policy",
                "availability": "implemented_but_unwired",
                "execution_status": "blocked_by_policy",
                "reason": "static_only_registry_filter",
                "adapter": None,
            })

        command_status_counts = {
            "completed": sum(item.get("status") == "COMPLETED" for item in command_results),
            "failed": sum(item.get("status") == "FAILED" for item in command_results),
            "budget_exhausted": sum(item.get("status") == "BUDGET_EXHAUSTED" for item in command_results),
            "cancelled": sum(item.get("status") == "CANCELLED" for item in command_results),
            "blocked": sum(item.get("status") in {"BLOCKED", "BLOCKED_BY_POLICY"} for item in command_results),
        }
        command_status_counts["not_run"] = max(
            0, len(planned_ids) - len(command_results)
        )

        if not integrity_ok:
            execution_status = "integrity_violation"
        elif command_status_counts["budget_exhausted"]:
            execution_status = "partial"
        elif failed and completed:
            execution_status = "partial"
        elif failed:
            execution_status = "failed"
        elif state.stop_reason in {"time_budget_exhausted", "cancelled_by_caller",
                                   "command_cpu_budget_exhausted", "max_steps_reached",
                                   "command_failure_budget_exhausted"}:
            execution_status = "partial"
        elif len(completed) < len(planned_ids):
            execution_status = "partial"
        else:
            execution_status = "completed"

        health_diagnostics = []
        if not integrity_ok:
            health_state = "integrity_violation"
            recovery_posture = "manual_review_required"
            health_diagnostics.append({
                "code": "TARGET_INTEGRITY_CHANGED", "severity": "critical",
                "message": "The target hash changed during the investigation; treat all results as untrusted.",
            })
        elif state.stop_reason == "cancelled_by_caller":
            health_state = "interrupted"
            recovery_posture = "resume_from_validated_checkpoint_or_restart_cancelled_command"
            health_diagnostics.append({
                "code": "INVESTIGATION_CANCELLED", "severity": "info",
                "message": "Cancellation was cooperative; cancelled commands publish no facts and can be replayed from their start.",
            })
        elif state.stop_reason == "command_cpu_budget_exhausted":
            health_state = "interrupted"
            recovery_posture = "resume_from_validated_checkpoint_or_reduce_analysis_scope"
            health_diagnostics.append({
                "code": "COMMAND_CPU_BUDGET_EXHAUSTED", "severity": "warning",
                "message": "A command exceeded its cooperative CPU-time budget and published no facts.",
            })
        elif state.stop_reason == "time_budget_exhausted":
            health_state = "interrupted"
            recovery_posture = "resume_from_validated_checkpoint"
            health_diagnostics.append({
                "code": "TIME_BUDGET_EXHAUSTED", "severity": "warning",
                "message": "The time budget ended before all planned work completed.",
            })
        elif command_status_counts["budget_exhausted"]:
            health_state = "degraded"
            recovery_posture = "reduce_analysis_scope_or_raise_explicit_resource_budget"
            health_diagnostics.append({
                "code": "CAPABILITY_RESOURCE_BUDGET_EXHAUSTED", "severity": "warning",
                "message": "One or more capabilities exhausted a per-command resource budget; partial facts were discarded.",
            })
        elif command_status_counts["failed"]:
            health_state = "degraded"
            recovery_posture = "inspect_failed_commands_no_blind_retry"
            health_diagnostics.append({
                "code": "COMMAND_FAILURES", "severity": "warning",
                "message": "Failed commands were quarantined; independent commands may still complete.",
            })
        elif command_status_counts["blocked"]:
            health_state = "blocked"
            recovery_posture = "review_policy_or_missing_prerequisites"
            health_diagnostics.append({
                "code": "COMMANDS_BLOCKED", "severity": "warning",
                "message": "One or more commands were blocked by policy or execution prerequisites.",
            })
        elif command_status_counts["not_run"] or state.stop_reason == "max_steps_reached":
            health_state = "incomplete"
            recovery_posture = "continue_with_remaining_planned_work"
            health_diagnostics.append({
                "code": "PLANNED_WORK_REMAINS", "severity": "info",
                "message": "The investigation ended with planned work not yet executed.",
            })
        else:
            health_state = "healthy"
            recovery_posture = "none"

        runtime_health = {
            "schema_version": 1,
            "state": health_state,
            "target_integrity": "verified" if integrity_ok else "failed",
            "planned_command_count": len(planned_ids),
            "command_status_counts": command_status_counts,
            "stop_reason": state.stop_reason,
            "recovery_posture": recovery_posture,
            "diagnostics": health_diagnostics,
            "limitations": [
                "Resume availability depends on a persisted, validated investigation session; a standalone runtime report does not itself prove a checkpoint exists.",
                "Cooperative cancellation cannot interrupt synchronous native adapters or every parser operation.",
            ],
        }

        specification_data = (
            specification.to_dict()
            if callable(getattr(specification, "to_dict", None))
            else dataclasses.asdict(specification)
        )

        report = {
            "schema_version": "1.0",
            "runtime": "reverse_forge.investigation_runtime",
            "execution_status": execution_status,
            "runtime_health": runtime_health,
            "execution_mode": "static_only",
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
                "compiled_objective": specification.objective_type.value,
                "orchestrator_objective": objective,
                "candidate_tools": _json_safe(
                    specification.candidate_tools
                ),
                "candidate_techniques": _json_safe(
                    specification.candidate_techniques
                ),
                "dynamic_requested": bool(
                    specification.requires_dynamic_execution
                ),
                "hil_requested": bool(
                    specification.requires_hil_approval
                ),
                "dynamic_executed": False,
            },
            "capability_status": capability_status,
            "planning": {
                "planned_commands": planned_ids,
                "completed_commands": completed,
                "failed_commands": failed,
                "rejected_non_static_commands": (
                    getattr(registry, "_phase_j_rejected_commands", [])
                    or getattr(registry, "_phase_c_rejected_commands", [])
                ),
            },
            "resource_budget": {
                "max_steps": max_steps,
                "steps_used": len(state.results),
                "max_seconds": float(max_seconds),
                "max_command_failures": max_command_failures,
                "max_command_output_bytes": 16 * 1024 * 1024,
                "max_command_cpu_seconds": float(max_command_cpu_seconds),
                "total_command_cpu_ms": round(sum(
                    float(item.get("resource_metrics", {}).get("cpu_time_ms", 0.0) or 0.0)
                    for item in command_results
                ), 3),
                "peak_command_cpu_ms": round(max(
                    [float(item.get("resource_metrics", {}).get("cpu_time_ms", 0.0) or 0.0)
                     for item in command_results] or [0.0]
                ), 3),
                "command_failures": len(failed),
                "total_command_output_bytes": sum(
                    int(item.get("resource_metrics", {}).get("output_bytes", 0))
                    for item in command_results
                ),
                "peak_command_output_bytes": max(
                    [int(item.get("resource_metrics", {}).get("output_bytes", 0))
                     for item in command_results] or [0]
                ),
                "command_resource_metrics": [
                    {"command_id": item["command_id"], **item.get("resource_metrics", {})}
                    for item in command_results
                ],
                "elapsed_seconds": round(time.time() - started, 3),
                "stop_reason": state.stop_reason,
                "failure_handling": "failed commands are quarantined; independent commands continue; dependent commands remain blocked; no blind retries",
                "policy_rejections": list(state.policy_rejections),
                "enforcement": "Cooperative wall-clock/deadline and per-command CPU-time checks at command and analysis checkpoints; synchronous native adapters remain non-interruptible.",
                "cancellation": {
                    "supported": True,
                    "mode": "cooperative",
                    "stop_reason": state.stop_reason if state.stop_reason in {
                        "cancelled_by_caller", "time_budget_exhausted",
                        "command_cpu_budget_exhausted",
                    } else None,
                    "cancelled_commands": [item["command_id"] for item in command_results if item["status"] == "CANCELLED"],
                    "resume_behavior": "Cancelled commands publish no facts and remain eligible for a fresh safe replay.",
                },
            },
            "execution": {
                "commands": command_results,
                "facts": _json_safe(state.facts),
                "observations": _json_safe(state.observations),
                "unresolved_questions": _json_safe(
                    state.unresolved_questions
                ),
            },
            "security": {
                "mode": "static_only",
                "dynamic_actions_blocked": True,
                "intent_flags_are_not_authorization": True,
                "note": (
                    "Dynamic execution and mutation are not performed "
                    "by this runtime. They require a separately "
                    "authorized execution path."
                ),
                "target_integrity_verified": integrity_ok,
            },
        }

        if output:
            output_path = Path(output).expanduser().absolute()
        else:
            output_path = (
                Path.cwd()
                / "reports"
                / f"{target_path.name}.investigation.json"
            )

        if output_path.resolve() == target_path:
            raise ValueError("Report output cannot overwrite the target artifact")

        output_path.parent.mkdir(parents=True, exist_ok=True)

        # Atomic report replacement prevents partially written reports.
        fd, temporary_name = tempfile.mkstemp(
            prefix=".phase-c-report-",
            suffix=".json",
            dir=str(output_path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, output_path)
        except Exception:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
            raise

        report["report_path"] = str(output_path)
        return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Run a static, intent-driven Morrow investigation"
    )
    parser.add_argument("--intent", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output")
    parser.add_argument("--format")
    parser.add_argument("--arch")
    parser.add_argument("--max-steps", type=int, default=100)
    args = parser.parse_args(argv)

    try:
        report = InvestigationRuntime().run(
            intent=args.intent,
            target=args.target,
            output=args.output,
            format_hint=args.format,
            arch_hint=args.arch,
            max_steps=args.max_steps,
        )
        print(json.dumps({
            "execution_status": report["execution_status"],
            "objective": report["intent"]["compiled_objective"],
            "completed_commands": report["planning"]["completed_commands"],
            "failed_commands": report["planning"]["failed_commands"],
            "report_path": report["report_path"],
            "target_integrity_verified": report["target"]["integrity_verified"],
        }, indent=2))

        return 0 if report["execution_status"] == "completed" else 1

    except Exception as exc:
        print(
            json.dumps({
                "execution_status": "error",
                "error_type": type(exc).__name__,
                "error": str(exc),
            }, indent=2)
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
