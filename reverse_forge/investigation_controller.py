"""Unified, scope-bound static investigation controller.

This controller joins intent compilation, the internal analysis command registry,
Phase G hypothesis generation, Phase E evidence reasoning and Phase F validation.
It never authorizes dynamic execution, network access or target mutation.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional, Sequence, Tuple

from reverse_forge.analysis_orchestrator import (
    AnalysisCancelled,
    AnalysisCommand,
    AnalysisCommandRegistry,
)
from reverse_forge.capability_registry import capability_registry as catalog_registry
from reverse_forge.evidence_reasoning import enrich_report as phase_e_enrich
from reverse_forge.investigation_hypotheses import generate_hypotheses as phase_g_generate
from reverse_forge.investigation_runtime import InvestigationRuntime
from reverse_forge.investigation_validation import assemble_report as phase_f_assemble


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_hash(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _validate_resume_bindings(
    session: "InvestigationSession",
    *,
    stored_schema_version: int,
    expected_intent_sha256: str,
    capability_digest: str,
    policy: dict,
) -> None:
    """Reject checkpoints whose execution semantics differ from this resume."""
    if stored_schema_version != 2 or session.session_schema_version != 2:
        raise ValueError(
            "Legacy investigation session lacks current resume bindings; "
            "start a new investigation instead of resuming an unbound checkpoint"
        )
    if not session.intent_sha256 or session.intent_sha256 != expected_intent_sha256:
        raise ValueError("Resume intent does not match the persisted investigation intent")
    if not session.capability_digest or session.capability_digest != capability_digest:
        raise ValueError(
            "Resume capability registry mismatch; checkpoint command semantics changed"
        )
    if not isinstance(session.policy, dict) or (
        _canonical_hash(session.policy) != _canonical_hash(policy)
    ):
        raise ValueError("Resume execution policy does not match the persisted policy")


def _validate_resume_scope(previous_scope: dict, current_scope: dict) -> None:
    """Require the resumed investigation to retain its exact tenant and root scope."""
    if not isinstance(previous_scope, dict) or not isinstance(current_scope, dict):
        raise RuntimeError("Resume scope binding is malformed")
    previous_tenant = previous_scope.get("tenant_id")
    current_tenant = current_scope.get("tenant_id")
    if not isinstance(previous_tenant, str) or not isinstance(current_tenant, str):
        raise RuntimeError("Resume tenant binding is malformed")
    if previous_tenant != current_tenant:
        raise RuntimeError("Resume tenant binding does not match the persisted session")
    previous_roots = previous_scope.get("allowed_roots")
    current_roots = current_scope.get("allowed_roots")
    if (
        not isinstance(previous_roots, (list, tuple))
        or not isinstance(current_roots, (list, tuple))
        or not all(isinstance(root, str) and root for root in (*previous_roots, *current_roots))
    ):
        raise RuntimeError("Resume allowed-root scope is malformed")
    if sorted(previous_roots) != sorted(current_roots):
        raise RuntimeError("Resume allowed-root scope does not match the persisted session")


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
                raise AnalysisCancelled("cancelled_during_scope_hash")
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class InvestigationScope:
    target_path: str
    target_sha256: str
    tenant_id: str = "default"
    allowed_roots: Tuple[str, ...] = ()

    @classmethod
    def bind(
        cls,
        target: str,
        tenant_id: str = "default",
        allowed_roots: Optional[Sequence[str]] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> "InvestigationScope":
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Target path must be a non-empty string")
        if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 128:
            raise ValueError("tenant_id must be a non-empty string of at most 128 characters")
        supplied = Path(target).expanduser().absolute()
        if supplied.is_symlink():
            raise ValueError("Symbolic-link targets are not accepted")
        resolved = supplied.resolve(strict=True)
        if not resolved.is_file():
            raise ValueError("Investigation target must be a regular file")
        roots = []
        for item in allowed_roots or ():
            root = Path(item).expanduser().absolute()
            if root.is_symlink():
                raise ValueError("Symbolic-link scope roots are not accepted")
            roots.append(str(root.resolve(strict=True)))
        if roots:
            allowed = False
            for root_text in roots:
                root = Path(root_text)
                if resolved == root or root in resolved.parents:
                    allowed = True
                    break
            if not allowed:
                raise PermissionError("Target is outside the configured investigation scope")
        return cls(
            target_path=str(resolved),
            target_sha256=_sha256_file(resolved, cancel_check=cancel_check),
            tenant_id=tenant_id,
            allowed_roots=tuple(sorted(set(roots))),
        )

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ExecutionPolicy:
    """Fail-closed policy for commands executable by the unified controller."""
    mode: str = "static_only"
    allowed_risks: Tuple[str, ...] = ("static", "read-only", "readonly")
    allow_dynamic: bool = False
    allow_network: bool = False
    allow_mutation: bool = False
    reject_unknown_risk: bool = True
    allowed_command_ids: Tuple[str, ...] = ()

    def __post_init__(self):
        if self.allow_dynamic or self.allow_network or self.allow_mutation:
            raise ValueError("Unified Phase J controller cannot enable dynamic, network or mutation capabilities")
        known = {"static", "read-only", "readonly", "dynamic", "sandbox", "emulation",
                 "network", "external_service", "mutation", "write", "destructive"}
        if any(str(item).strip().lower() not in known for item in self.allowed_risks):
            raise ValueError("allowed_risks contains an unknown risk classification")

    def evaluate(self, command: AnalysisCommand) -> Tuple[bool, str]:
        command_id = str(getattr(command, "command_id", "")).strip()
        risk = str(getattr(command, "risk", "") or "").strip().lower()
        if not command_id:
            return False, "missing_command_id"
        if not risk:
            return False, "unknown_risk"
        known_risks = {"static", "read-only", "readonly", "dynamic", "sandbox", "emulation",
                       "network", "external_service", "mutation", "write", "destructive"}
        if risk not in known_risks and self.reject_unknown_risk:
            return False, "unknown_risk"
        if self.allowed_command_ids and command_id not in self.allowed_command_ids:
            return False, "command_not_allowlisted"
        if risk in {"dynamic", "sandbox", "emulation"}:
            return False, "dynamic_execution_disabled"
        if risk in {"network", "external_service"}:
            return False, "network_access_disabled"
        if risk in {"mutation", "write", "destructive"}:
            return False, "target_mutation_disabled"
        if risk not in self.allowed_risks:
            return False, "risk_not_allowed"
        return True, "allowed"

    def filter_registry(self, source: Optional[AnalysisCommandRegistry] = None):
        registry = source or AnalysisCommandRegistry()
        commands = getattr(registry, "_commands", None)
        if not isinstance(commands, dict):
            raise RuntimeError("Unsupported command registry; refusing unsafe execution")
        accepted = {}
        rejected = []
        for command_id, command in commands.items():
            allowed, reason = self.evaluate(command)
            if allowed and callable(getattr(command, "runner", None)):
                accepted[command_id] = command
            else:
                rejected.append({"command_id": str(command_id), "reason": reason})
        if not accepted:
            raise RuntimeError("Execution policy rejected every registered command")
        registry._commands = accepted
        registry._phase_j_rejected_commands = rejected
        return registry, rejected

    def to_dict(self) -> dict:
        value = asdict(self)
        value["allowed_risks"] = list(self.allowed_risks)
        value["allowed_command_ids"] = list(self.allowed_command_ids)
        return value


class UnifiedCapabilityRegistry:
    """Stable manifest of executable internal commands and catalog-only tools."""

    def __init__(self, command_registry: AnalysisCommandRegistry):
        self.commands = []
        for command in sorted(command_registry.list(), key=lambda item: item.command_id):
            self.commands.append({
                "capability_id": command.command_id,
                "description": command.description,
                "requires": sorted(command.requires),
                "produces": sorted(command.produces),
                "risk": str(command.risk),
                "replay_policy": str(command.replay_policy),
                "runner_sha256": command.to_dict().get("runner_sha256"),
                "execution_adapter": "internal_analysis_command",
                "status": "available",
                "executable": True,
            })
        self.catalog_only = []
        for tool in sorted(catalog_registry.list_all(), key=lambda item: item.tool_id):
            category = getattr(getattr(tool, "category", None), "value", "unknown")
            self.catalog_only.append({
                "capability_id": str(tool.tool_id),
                "name": str(tool.name),
                "category": category,
                "requires_hil": bool(tool.requires_hil),
                "sandboxed": bool(tool.is_sandboxed),
                "security_review_status": str(tool.security_review_status),
                "execution_adapter": None,
                "status": "implemented_but_unwired",
                "executable": False,
                "classification": "catalog_metadata_only",
            })
        self.digest = _canonical_hash({
            "commands": self.commands,
            "catalog_only": self.catalog_only,
        })

    def to_dict(self) -> dict:
        return {
            "schema_version": "2.0",
            "digest": self.digest,
            "executable_command_count": len(self.commands),
            "catalog_only_count": len(self.catalog_only),
            "commands": self.commands,
            "catalog_only": self.catalog_only,
            "policy_note": "Catalog presence does not create an execution adapter or grant authorization.",
        }


_ALLOWED_TRANSITIONS = {
    "CREATED": {"VALIDATING", "FAILED", "CANCELLED"},
    "VALIDATING": {"PLANNING", "FAILED", "CANCELLED"},
    "PLANNING": {"RUNNING", "FAILED", "CANCELLED"},
    "RUNNING": {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "INTEGRITY_VIOLATION", "VALIDATING"},
    "COMPLETED": set(),
    "PARTIAL": {"VALIDATING"},
    "FAILED": set(),
    "INTEGRITY_VIOLATION": set(),
    "CANCELLED": set(),
}


@dataclass
class InvestigationSession:
    session_id: str = field(default_factory=lambda: "inv_" + uuid.uuid4().hex[:16])
    status: str = "CREATED"
    created_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)
    scope: Optional[dict] = None
    policy: Optional[dict] = None
    capability_digest: Optional[str] = None
    intent_sha256: Optional[str] = None
    session_schema_version: int = 2
    events: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    runtime_checkpoint: Optional[dict] = None

    def transition(self, next_status: str, detail: Optional[dict] = None) -> None:
        if next_status not in _ALLOWED_TRANSITIONS.get(self.status, set()):
            raise RuntimeError(f"Invalid investigation transition: {self.status} -> {next_status}")
        previous = self.status
        self.status = next_status
        self.updated_at = _utc_now()
        self.events.append({
            "timestamp": self.updated_at,
            "from": previous,
            "to": next_status,
            "detail": detail or {},
        })

    def to_dict(self) -> dict:
        value = asdict(self)
        value.pop("runtime_checkpoint", None)
        return value


def _reconcile_pending_command_intents(
    session: "InvestigationSession",
    session_store,
    target_sha256: str,
    registry: AnalysisCommandRegistry,
) -> None:
    """Reconcile crash-window intents before the dependency planner can dispatch."""
    pending = session_store.get_unresolved_command_intents(session.session_id)
    if not pending:
        return
    state = session.runtime_checkpoint if isinstance(session.runtime_checkpoint, dict) else {}
    completed = set(state.get("completed_commands", []))
    failed = set(state.get("failed_commands", []))
    results = {
        row.get("command_id"): row.get("status")
        for row in state.get("results", [])
        if isinstance(row, dict) and isinstance(row.get("command_id"), str)
    }

    def persist_recovery_event(event: dict) -> None:
        # VALIDATING is an in-memory transition. A crash during reconciliation
        # must leave the durable record resumable as RUNNING.
        session.updated_at = _utc_now()
        snapshot = asdict(session)
        snapshot["status"] = "RUNNING"
        try:
            session_store.checkpoint(
                snapshot, target_sha256=target_sha256, event=event
            )
        except Exception:
            session.status = "RUNNING"
            raise

    for intent in pending:
        attempt_id = intent["attempt_id"]
        command_id = intent["command_id"]
        if command_id in completed or command_id in failed:
            expected_status = "COMPLETED" if command_id in completed else "FAILED"
            if results.get(command_id) != expected_status:
                session.status = "RUNNING"
                raise RuntimeError(
                    f"Interrupted command {command_id} appears in the state ledger "
                    "without a matching result; refusing automatic reconciliation"
                )
            persist_recovery_event({
                "type": "command_reconciled_from_checkpoint",
                "attempt_id": attempt_id,
                "command_id": command_id,
                "status": expected_status,
            })
            continue

        if intent.get("uncertain"):
            session.status = "RUNNING"
            raise RuntimeError(
                f"Command {command_id} has an unresolved uncertain outcome; "
                "automatic replay is disabled"
            )

        command = getattr(registry, "_commands", {}).get(command_id)
        current_policy = getattr(command, "replay_policy", None)
        descriptor = command.to_dict() if command is not None else None
        if isinstance(descriptor, dict):
            descriptor["replay_policy"] = current_policy
            descriptor_sha256 = hashlib.sha256(json.dumps(
                descriptor, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ).encode("utf-8")).hexdigest()
        else:
            descriptor_sha256 = None

        can_repeat = (
            current_policy == "safe_repeat_read_only"
            and intent.get("replay_policy") == "safe_repeat_read_only"
            and descriptor_sha256 == intent.get("descriptor_sha256")
        )
        if can_repeat:
            persist_recovery_event({
                "type": "command_interrupted_replay_authorized",
                "attempt_id": attempt_id,
                "command_id": command_id,
                "replay_policy": "safe_repeat_read_only",
            })
            continue

        persist_recovery_event({
            "type": "command_interrupted_uncertain",
            "attempt_id": attempt_id,
            "command_id": command_id,
            "replay_policy": intent.get("replay_policy"),
            "reason": "command_is_not_proven_safe_to_repeat",
        })
        session.status = "RUNNING"
        raise RuntimeError(
            f"Command {command_id} was interrupted without a durable result and is not "
            "classified as safe to repeat; session remains blocked pending manual reconciliation"
        )


class UnifiedInvestigationController:
    """Single entry point for scoped, bounded, static binary investigations."""

    def __init__(
        self,
        runtime: Optional[InvestigationRuntime] = None,
        policy: Optional[ExecutionPolicy] = None,
        learning_store=None,
        session_store=None,
    ):
        self.runtime = runtime or InvestigationRuntime()
        self.policy = policy or ExecutionPolicy()
        self.learning_store = learning_store
        if session_store is None:
            from reverse_forge.investigation_session_store import InvestigationSessionStore
            session_store = InvestigationSessionStore()
        self.session_store = session_store
        self._sessions: Dict[str, InvestigationSession] = {}

    def _preflight_cancelled_report(
        self,
        *,
        session: InvestigationSession,
        reason: str,
        intent: str,
        target: str,
        scope: Optional[InvestigationScope],
        max_steps: int,
        max_seconds: float,
        capabilities: Optional[UnifiedCapabilityRegistry],
        rejected: Optional[list] = None,
        checkpointed: bool = False,
        event_chain_valid: bool = False,
    ) -> dict:
        scope_data = scope.to_dict() if scope is not None else None
        target_path = scope.target_path if scope is not None else str(target)
        target_hash = scope.target_sha256 if scope is not None else None
        recovery = (
            "not_resumable_preflight_cancelled"
            if checkpointed
            else "not_resumable_scope_identity_not_bound"
        )
        resource_budget = {
            "max_steps": max_steps,
            "max_seconds": float(max_seconds),
            "steps_used": 0,
            "stop_reason": reason,
        }
        diagnostic = {
            "code": reason.upper(),
            "severity": "info",
            "message": "Investigation cancelled before analysis commands were dispatched.",
        }
        report = {
            "schema_version": "1.0",
            "status": "CANCELLED",
            "execution_status": "partial",
            "execution_mode": "static_only",
            "target": {
                "path": target_path,
                "sha256_before": target_hash,
                "sha256_after": None,
                "integrity_verified": False,
                "identity_bound": scope is not None,
            },
            "security": {
                "target_integrity_verified": False,
                "dynamic_actions_blocked": True,
            },
            "intent": {
                "text": intent,
                "dynamic_requested": "emulate" in intent.lower(),
                "dynamic_executed": False,
            },
            "execution": {"commands": [], "facts": {}},
            "planning": {
                "planned_commands": [],
                "completed_commands": [],
                "failed_commands": [],
            },
            "resource_budget": resource_budget,
            "runtime_health": {
                "schema_version": 1,
                "state": "interrupted",
                "stop_reason": reason,
                "command_status_counts": {
                    "completed": 0,
                    "failed": 0,
                    "cancelled": 0,
                    "not_run": 0,
                },
                "diagnostics": [diagnostic],
                "recovery_posture": recovery,
            },
            "unified_investigation": {
                "session": session.to_dict(),
                "durability": {
                    "backend": "local_sqlite_wal",
                    "checkpointed": checkpointed,
                    "resume_semantics": "no analysis command was dispatched before preflight cancellation",
                },
                "scope": scope_data,
                "policy": self.policy.to_dict(),
                "capabilities": capabilities.to_dict() if capabilities is not None else None,
                "rejected_commands": rejected or [],
                "resource_budget": resource_budget,
                "pipeline": {
                    "phase_g": None,
                    "phase_e": None,
                    "phase_f": None,
                    "summary": {
                        "phase_g_hypotheses": 0,
                        "phase_e_evidence": 0,
                        "phase_e_hypotheses": 0,
                        "phase_f_findings": 0,
                        "phase_f_validation_issues": 0,
                    },
                    "errors": [],
                },
                "session_health": {
                    "schema_version": 1,
                    "session_id": session.session_id,
                    "session_status": session.status,
                    "event_chain_valid": event_chain_valid,
                    "event_count": len(session.events),
                    "resume_available": False,
                    "recovery_posture": recovery,
                    "limitations": [
                        "No analysis facts were produced before cancellation.",
                        "A cancellation before scope hashing completes is not durably checkpointed because no verified target identity exists.",
                    ],
                },
                "limitations": [
                    "No analysis commands were dispatched before preflight cancellation.",
                    "Dynamic execution, network access and target mutation remain disabled.",
                ],
            },
        }
        return report

    def load_session(self, session_id: str) -> Optional[dict]:
        """Load and integrity-check a durable session checkpoint."""
        stored = self.session_store.get(session_id)
        if stored is None:
            return None
        chain = self.session_store.verify_chain(session_id)
        if not chain.get("valid"):
            raise RuntimeError("Investigation session event chain failed integrity verification")
        return {**stored, "event_chain": chain}

    def list_sessions(self, limit: int = 100) -> list[dict]:
        return self.session_store.list(limit=limit)

    def resume(self, session_id: str, *, intent: str, target: str,
               output: Optional[str] = None, max_steps: int = 100,
               max_seconds: float = 300.0,
               allowed_roots: Optional[Sequence[str]] = None,
               max_command_failures: int = 3,
               cancel_check: Optional[Callable[[], bool]] = None,
               max_command_cpu_seconds: float = 120.0) -> dict:
        """Resume a partial/interrupted static analysis from its last command boundary."""
        return self.run(intent=intent, target=target, output=output,
                        max_steps=max_steps, max_seconds=max_seconds,
                        max_command_failures=max_command_failures,
                        allowed_roots=allowed_roots, resume_session_id=session_id,
                        cancel_check=cancel_check,
                        max_command_cpu_seconds=max_command_cpu_seconds)

    def _persist_session(self, session: InvestigationSession, target_sha256: str,
                         event: Optional[dict] = None) -> dict:
        return self.session_store.checkpoint(asdict(session),
            target_sha256=target_sha256, event=event)

    def get_session(self, session_id: str) -> Optional[InvestigationSession]:
        return self._sessions.get(session_id)

    @staticmethod
    def _atomic_write(path: Path, report: dict) -> None:
        if path.is_symlink():
            raise ValueError("Report output cannot be a symbolic link")
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".rf-investigation-", suffix=".json", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def run(
        self,
        intent: str,
        target: str,
        output: Optional[str] = None,
        format_hint: Optional[str] = None,
        arch_hint: Optional[str] = None,
        max_steps: int = 100,
        max_seconds: float = 300.0,
        tenant_id: str = "default",
        allowed_roots: Optional[Sequence[str]] = None,
        resume_session_id: Optional[str] = None,
        max_command_failures: int = 3,
        cancel_check: Optional[Callable[[], bool]] = None,
        max_command_cpu_seconds: float = 120.0,
    ) -> dict:
        if isinstance(max_seconds, bool) or not isinstance(max_seconds, (int, float)):
            raise ValueError("max_seconds must be a finite number")
        if not math.isfinite(float(max_seconds)) or not 0.1 <= float(max_seconds) <= 3600.0:
            raise ValueError("max_seconds must be between 0.1 and 3600 seconds")
        if (isinstance(max_command_failures, bool)
                or not isinstance(max_command_failures, int)
                or not 1 <= max_command_failures <= 10):
            raise ValueError("max_command_failures must be an integer between 1 and 10")
        if (isinstance(max_command_cpu_seconds, bool)
                or not isinstance(max_command_cpu_seconds, (int, float))
                or not math.isfinite(float(max_command_cpu_seconds))
                or not 0.1 <= float(max_command_cpu_seconds) <= 600.0):
            raise ValueError("max_command_cpu_seconds must be between 0.1 and 600 seconds")
        raw_registry = AnalysisCommandRegistry()
        try:
            filtered_registry, rejected = self.policy.filter_registry(raw_registry)
            capabilities = UnifiedCapabilityRegistry(filtered_registry)
        except Exception as exc:
            raise RuntimeError("Current capability registry failed policy validation") from exc

        normalized_intent = " ".join(str(intent).split())
        if not normalized_intent:
            raise ValueError("Investigation intent must not be empty")
        intent_sha256 = _canonical_hash({"intent": normalized_intent})
        if resume_session_id:
            stored = self.session_store.get(resume_session_id)
            if stored is None:
                raise KeyError(f"Investigation session not found: {resume_session_id}")
            chain = self.session_store.verify_chain(resume_session_id)
            if not chain.get("valid"):
                raise RuntimeError("Investigation session event chain failed integrity verification")
            session = InvestigationSession(**stored["session"])
            if session.status not in {"PARTIAL", "RUNNING"}:
                raise ValueError("Only partial or interrupted running sessions can be resumed")
            _validate_resume_bindings(
                session,
                stored_schema_version=stored.get("schema_version"),
                expected_intent_sha256=intent_sha256,
                capability_digest=capabilities.digest,
                policy=self.policy.to_dict(),
            )
            session.events.append({"timestamp": _utc_now(), "event": "resume_requested"})
        else:
            session = InvestigationSession()
        self._sessions[session.session_id] = session
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not 1 <= max_steps <= 100:
            raise ValueError("max_steps must be an integer between 1 and 100")
        session.transition("VALIDATING", {"resumed_from_checkpoint": bool(resume_session_id)})
        try:
            scope = InvestigationScope.bind(
                target, tenant_id, allowed_roots, cancel_check=cancel_check
            )
        except AnalysisCancelled:
            session.transition("CANCELLED", {
                "reason": "cancelled_during_scope_hash",
                "target_identity_bound": False,
            })
            return self._preflight_cancelled_report(
                session=session,
                reason="cancelled_during_scope_hash",
                intent=intent,
                target=target,
                scope=None,
                max_steps=max_steps,
                max_seconds=float(max_seconds),
                capabilities=capabilities,
                rejected=rejected,
            )
        except Exception as exc:
            session.errors.append({"stage": "scope_validation", "error": str(exc)[:1000]})
            session.transition("FAILED", {"reason": "scope_validation_failed"})
            raise
        if resume_session_id and stored["target_sha256"] != scope.target_sha256:
            raise RuntimeError("Resume target SHA-256 does not match the persisted session")
        if resume_session_id and session.scope and session.scope.get("target_sha256") != scope.target_sha256:
            raise RuntimeError("Resume scope binding does not match the persisted target")
        if resume_session_id:
            _validate_resume_scope(session.scope or {}, scope.to_dict())
            _reconcile_pending_command_intents(
                session, self.session_store, scope.target_sha256, filtered_registry
            )
        session.scope = scope.to_dict()
        session.policy = self.policy.to_dict()
        session.intent_sha256 = intent_sha256
        if not resume_session_id:
            # Bind compatibility metadata before the first durable session write.
            session.capability_digest = capabilities.digest
        self._persist_session(session, scope.target_sha256, {"type": "scope_bound"})
        session.transition("PLANNING", {"target_sha256": scope.target_sha256})
        self._persist_session(session, scope.target_sha256, {"type": "planning_started"})

        session.events.append({
            "timestamp": _utc_now(),
            "event": "capability_registry_built",
            "executable_count": len(capabilities.commands),
            "catalog_only_count": len(capabilities.catalog_only),
            "rejected_count": len(rejected),
        })
        session.transition("RUNNING", {"max_steps": max_steps, "max_seconds": float(max_seconds),
            "max_command_failures": max_command_failures,
            "max_command_cpu_seconds": float(max_command_cpu_seconds)})
        self._persist_session(session, scope.target_sha256, {"type": "runtime_started",
            "capability_digest": capabilities.digest})

        started = time.monotonic()
        try:
            runtime_kwargs = {
                "intent": intent,
                "target": scope.target_path,
                "output": output,
                "format_hint": format_hint,
                "arch_hint": arch_hint,
                "max_steps": max_steps,
                "max_seconds": float(max_seconds),
                "max_command_failures": max_command_failures,
                "max_command_cpu_seconds": float(max_command_cpu_seconds),
                "registry": filtered_registry,
                "expected_sha256": scope.target_sha256,
                "cancel_check": cancel_check,
            }
            if isinstance(self.runtime, InvestigationRuntime):
                def checkpoint_runtime(state_payload):
                    session.runtime_checkpoint = state_payload
                    session.updated_at = _utc_now()
                    self._persist_session(session, scope.target_sha256,
                        {"type": "analysis_checkpoint",
                         "completed_commands": len(state_payload.get("completed_commands", []))})

                def record_command_event(event):
                    session.updated_at = _utc_now()
                    self._persist_session(session, scope.target_sha256, event)

                runtime_kwargs["checkpoint_callback"] = checkpoint_runtime
                runtime_kwargs["command_event_callback"] = record_command_event
                runtime_kwargs["resume_state"] = session.runtime_checkpoint if resume_session_id else None
            report = self.runtime.run(**runtime_kwargs)
        except AnalysisCancelled:
            session.transition("CANCELLED", {
                "reason": "cancelled_during_runtime_preflight_hash",
                "target_identity_bound": True,
            })
            self._persist_session(session, scope.target_sha256, {
                "type": "terminal",
                "status": "CANCELLED",
                "reason": "cancelled_during_runtime_preflight_hash",
            })
            chain = self.session_store.verify_chain(session.session_id)
            return self._preflight_cancelled_report(
                session=session,
                reason="cancelled_during_runtime_preflight_hash",
                intent=intent,
                target=scope.target_path,
                scope=scope,
                max_steps=max_steps,
                max_seconds=float(max_seconds),
                capabilities=capabilities,
                rejected=rejected,
                checkpointed=True,
                event_chain_valid=bool(chain.get("valid")),
            )
        except Exception as exc:
            session.errors.append({"stage": "runtime", "error": str(exc)[:1000]})
            session.transition("FAILED", {"reason": "runtime_failed"})
            self._persist_session(session, scope.target_sha256, {"type": "terminal", "status": "FAILED"})
            raise
        elapsed = time.monotonic() - started

        # Catalog metadata is not an execution adapter. Report it explicitly.
        for item in capabilities.catalog_only:
            report.setdefault("capability_status", []).append({
                "capability_id": item["capability_id"],
                "status": "implemented_but_unwired",
                "availability": "implemented_but_unwired",
                "execution_status": "not_run",
                "reason": "catalog_entry_has_no_runtime_adapter",
                "adapter": None,
            })
        if report.get("intent", {}).get("dynamic_requested"):
            report.setdefault("capability_status", []).append({
                "capability_id": "dynamic_execution",
                "status": "blocked_by_policy",
                "availability": "implemented_but_unwired",
                "execution_status": "blocked_by_policy",
                "reason": "unified_controller_static_only_policy",
                "adapter": None,
            })

        pipeline_errors = []
        phase_g = phase_e = phase_f = None
        try:
            phase_g = phase_g_generate(report)
            report["phase_g"] = phase_g
            phase_e = phase_e_enrich(report)
            phase_f = phase_f_assemble(report, phase_e)
        except Exception as exc:
            pipeline_errors.append({"stage": "evidence_pipeline", "error": str(exc)[:1000]})

        if report.get("execution_status") == "integrity_violation":
            terminal = "INTEGRITY_VIOLATION"
        elif pipeline_errors:
            terminal = "PARTIAL"
        elif report.get("execution_status") == "failed":
            terminal = "FAILED"
        elif report.get("execution_status") == "partial":
            terminal = "PARTIAL"
        else:
            terminal = "COMPLETED"

        summary = {
            "phase_g_hypotheses": (phase_g or {}).get("summary", {}).get("hypothesis_count", 0),
            "phase_e_evidence": (phase_e or {}).get("evidence_count", 0),
            "phase_e_hypotheses": (phase_e or {}).get("hypothesis_count", 0),
            "phase_f_findings": len((phase_f or {}).get("findings", [])),
            "phase_f_validation_issues": (phase_f or {}).get("validation", {}).get("issue_count", 0),
        }
        session.errors.extend(pipeline_errors)
        session.transition(terminal, {"elapsed_seconds": round(elapsed, 3), **summary})
        report["unified_investigation"] = {
            "session": session.to_dict(),
            "durability": {"backend": "local_sqlite_wal", "checkpointed": True,
                           "resume_semantics": "resumes from the last completed command boundary after target identity revalidation"},
            "scope": scope.to_dict(),
            "policy": self.policy.to_dict(),
            "capabilities": capabilities.to_dict(),
            "rejected_commands": rejected,
            "resource_budget": report.get("resource_budget", {}),
            "pipeline": {
                "phase_g": phase_g,
                "phase_e": phase_e,
                "phase_f": phase_f,
                "summary": summary,
                "errors": pipeline_errors,
            },
            "limitations": [
                "Time budgets are cooperative between synchronous commands; an individual Python command cannot be forcibly interrupted safely.",
                "Failed commands are quarantined and independent analysis continues within a bounded failure budget; dependent commands remain blocked and blind retries are not performed.",
                "Session checkpoints and hash-chained event history persist locally in SQLite WAL; resume restarts from the last completed command boundary, so an interrupted in-flight command may run again.",
                "Catalog-only capabilities are descriptive and have no execution adapter unless an explicit adapter is registered.",
                "Dynamic execution, network access and target mutation remain disabled.",
            ],
        }

        if output:
            output_path = Path(output).expanduser().absolute()
        else:
            output_path = Path.cwd() / "reports" / f"{Path(scope.target_path).name}.unified-investigation.json"
        if output_path.resolve() == Path(scope.target_path):
            raise ValueError("Report output cannot overwrite the target artifact")
        try:
            if self.learning_store is None:
                from reverse_forge.local_learning import LocalLearningStore
                self.learning_store = LocalLearningStore()
            target_sha = str(report.get("target", {}).get("sha256_after", ""))
            phase_f_hash = str((phase_f or {}).get("report_sha256", ""))
            if not phase_f_hash:
                phase_f_hash = hashlib.sha256(
                    json.dumps(phase_f or {}, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
            learning_result = self.learning_store.record_validated_patterns(
                target_sha256=target_sha,
                phase_f=phase_f or {},
                target_integrity_verified=bool(report.get("target", {}).get("integrity_verified")),
                source_report_sha256=phase_f_hash,
            )
            report["unified_investigation"]["learning"] = {
                **learning_result,
                "store_summary": self.learning_store.summary(),
                "promotion_policy": "three_distinct_binaries_with_consistent_disposition",
            }
        except Exception as exc:
            report["unified_investigation"]["learning"] = {
                "status": "unavailable", "error": str(exc)[:300]
            }
        try:
            if self.learning_store is not None:
                target_info = report.get("target", {})
                metadata = report.get("execution", {}).get("facts", {}).get("metadata", {})
                command_trials = self.learning_store.record_command_trials(
                    target_sha256=str(target_info.get("sha256_after", "")),
                    objective=str(report.get("intent", {}).get("orchestrator_objective", "general")),
                    format=str(metadata.get("format", "Unknown")),
                    architecture=str(metadata.get("architecture", "Unknown")),
                    command_results=report.get("execution", {}).get("commands", []),
                    report_sha256=phase_f_hash,
                    target_integrity_verified=bool(target_info.get("integrity_verified")),
                )
                report["unified_investigation"]["learning"]["command_trials"] = command_trials
        except Exception as exc:
            report["unified_investigation"]["learning"]["command_trials"] = {
                "status": "unavailable", "error": str(exc)[:300]
            }
        report["report_path"] = str(output_path)
        self._persist_session(session, scope.target_sha256, {"type": "terminal",
            "status": terminal, "report_path": str(output_path)})
        event_chain = self.session_store.verify_chain(session.session_id)
        unresolved_intents = self.session_store.get_unresolved_command_intents(
            session.session_id
        )
        uncertain_intents = [
            item for item in unresolved_intents if item.get("uncertain")
        ]
        chain_valid = bool(event_chain.get("valid"))
        resume_available = bool(
            session.status == "PARTIAL" and chain_valid and not uncertain_intents
        )
        if not chain_valid:
            session_recovery_posture = "manual_review_event_chain_integrity_failure"
        elif uncertain_intents:
            session_recovery_posture = "manual_reconciliation_required_for_uncertain_commands"
        elif resume_available:
            session_recovery_posture = "resume_available_from_validated_checkpoint"
        elif session.status == "COMPLETED":
            session_recovery_posture = "no_recovery_required"
        else:
            session_recovery_posture = "inspect_session_state_before_recovery"
        report["unified_investigation"]["session_health"] = {
            "schema_version": 1,
            "session_id": session.session_id,
            "session_status": session.status,
            "event_chain_valid": chain_valid,
            "event_count": event_chain.get("event_count"),
            "unresolved_command_intent_count": len(unresolved_intents),
            "uncertain_command_intent_count": len(uncertain_intents),
            "unresolved_command_intents": [
                {
                    "command_id": item.get("command_id"),
                    "attempt_id": item.get("attempt_id"),
                    "uncertain": bool(item.get("uncertain")),
                    "replay_policy": item.get("replay_policy"),
                }
                for item in unresolved_intents
            ],
            "resume_available": resume_available,
            "recovery_posture": session_recovery_posture,
            "limitations": [
                "Resume availability means the persisted session is eligible for controller resume; command reconciliation can still refuse unsafe replay.",
                "A valid hash chain establishes event integrity, not correctness of every analysis fact.",
            ],
        }
        self._atomic_write(output_path, report)
        return report


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Run a unified scope-bound static investigation")
    parser.add_argument("--intent", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output")
    parser.add_argument("--max-steps", type=int, default=100)
    parser.add_argument("--max-seconds", type=float, default=300.0)
    parser.add_argument("--tenant-id", default="default")
    parser.add_argument("--allowed-root", action="append", default=[])
    args = parser.parse_args(argv)
    report = UnifiedInvestigationController().run(
        intent=args.intent,
        target=args.target,
        output=args.output,
        max_steps=args.max_steps,
        max_seconds=args.max_seconds,
        tenant_id=args.tenant_id,
        allowed_roots=args.allowed_root or None,
    )
    print(json.dumps({
        "status": report["unified_investigation"]["session"]["status"],
        "report_path": report.get("report_path"),
        "summary": report["unified_investigation"]["pipeline"]["summary"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
