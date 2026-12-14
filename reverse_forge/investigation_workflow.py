"""
Morrow — Part IV & V: Adaptive Investigation Workflow & Evidence Engine
(`investigation_workflow.py`)

Executes intent-driven investigations through an iterative, hypothesis-testing,
evidence-grounded 9-stage lifecycle with Human-In-The-Loop (HIL) safety boundaries
and CentralAuthorizationBoundary enforcement.
"""

from __future__ import annotations

import enum
import hashlib
import json
import logging
import math
import os
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from reverse_forge.authorization import (
    ApprovalGrant,
    AuthorizationDecision,
    AuthorizationDeniedError,
    CentralAuthorizationBoundary,
    OperationType,
    get_authorization_boundary,
)
from reverse_forge.capability_registry import CapabilityRegistry, capability_registry
from reverse_forge.intent_engine import InvestigationObjectiveType, InvestigationSpecification, intent_compiler
from reverse_forge.binary_intel_engine import BinaryIntelEngine
from reverse_forge.correlation_engine import CorrelationEngine
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer
from reverse_forge.yara_sigma_ioc_generator import YaraSigmaIOCGenerator
from reverse_forge.firebase_sync import firebase_sync, AuthUserContext, UserRole
from reverse_forge.provenance import ActionPermission, ProvenanceManager, ScopeLedger

logger = logging.getLogger("reverse_forge.investigation_workflow")


def _safe_va_str(va: Any) -> str:
    if isinstance(va, int):
        return f"0x{va:x}"
    s = str(va).strip()
    if s.lower().startswith("0x"):
        return s
    try:
        return f"0x{int(s):x}"
    except Exception:
        return s or "0x401000"


class HypothesisStatus(enum.Enum):
    UNTESTED = "UNTESTED"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass
class EvidenceItem:
    """Rigorous verifiable artifact linked to a virtual address, basic block, or IR instruction."""
    evidence_id: str
    stage_name: str
    source_tool_id: str
    address_va: str
    observation_summary: str
    raw_snippet: str
    confidence: float
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Hypothesis:
    """Testable scientific claim regarding binary behavior or vulnerability status."""
    hypothesis_id: str
    claim: str
    supporting_evidence_ids: List[str] = field(default_factory=list)
    contradictory_evidence_ids: List[str] = field(default_factory=list)
    confidence: float = 0.5
    status: HypothesisStatus = HypothesisStatus.UNTESTED
    test_plan: str = ""
    falsification_condition: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class InvestigationState:
    """Persistable, inspectable state of an active or completed investigation."""
    investigation_id: str
    spec: InvestigationSpecification
    current_stage_idx: int = 1
    current_stage_name: str = "Stage 1: Intake & Format Identification"
    status: str = "INITIALIZED"                 # INITIALIZED, RUNNING, BLOCKED_HIL, COMPLETED, FAILED
    tenant_id: str = "default_tenant"
    owner_uid: Optional[str] = None
    target_sha256: str = ""
    analysis_scopes: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    hypotheses: Dict[str, Hypothesis] = field(default_factory=dict)
    evidence: Dict[str, EvidenceItem] = field(default_factory=dict)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    hil_pending_request: Optional[Dict[str, Any]] = None
    hil_history: List[Dict[str, Any]] = field(default_factory=list)
    deliverables: Dict[str, Any] = field(default_factory=dict)
    iteration_count: int = 0
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    execution_started_at: Optional[str] = None
    finished_at: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "spec": self.spec.to_dict(),
            "current_stage_idx": self.current_stage_idx,
            "current_stage_name": self.current_stage_name,
            "status": self.status,
            "tenant_id": self.tenant_id,
            "owner_uid": self.owner_uid,
            "target_sha256": self.target_sha256,
            "analysis_scopes": self.analysis_scopes,
            "hypotheses": {k: h.to_dict() for k, h in self.hypotheses.items()},
            "evidence": {k: e.to_dict() for k, e in self.evidence.items()},
            "findings": self.findings,
            "hil_pending_request": self.hil_pending_request,
            "hil_history": self.hil_history,
            "deliverables": self.deliverables,
            "iteration_count": self.iteration_count,
            "started_at": self.started_at,
            "execution_started_at": self.execution_started_at,
            "finished_at": self.finished_at,
            "error": self.error,
        }


class InvestigationWorkflowEngine:
    """
    Drives investigations through the 9-stage evidence-grounded lifecycle
    with dynamic tool selection and Human-in-the-Loop decision gates.
    """

    STAGES: List[str] = [
        "Stage 1: Intake & Format Identification",
        "Stage 2: Reconnaissance & Symbol Recovery",
        "Stage 3: Static Analysis & CFG Layout",
        "Stage 4: Hypothesis Generation",
        "Stage 5: Dynamic Analysis Planning",
        "Stage 6: Sandboxed Execution & Correlation",
        "Stage 7: Deeper Program Slicing & Taint",
        "Stage 8: Finding Validation & Falsification",
        "Stage 9: Deliverable Synthesis",
    ]

    def __init__(
        self,
        registry: Optional[CapabilityRegistry] = None,
        authorization_boundary: Optional[CentralAuthorizationBoundary] = None,
    ) -> None:
        self.registry = registry or capability_registry
        self.authorization_boundary = authorization_boundary or get_authorization_boundary()
        self._investigations: Dict[str, InvestigationState] = {}

    def create_investigation(
        self,
        intent_text: str,
        target_artifact: str,
        format_hint: Optional[str] = None,
        arch_hint: Optional[str] = None,
        tenant_id: str = "default_tenant",
        owner_uid: Optional[str] = None,
    ) -> InvestigationState:
        """Compile intent and initialize a new persistent investigation."""
        spec = intent_compiler.compile(intent_text, target_artifact, format_hint, arch_hint)
        if spec.compiled_intent.get("requires_clarification"):
            raise ValueError(
                "intent_requires_operator_clarification: select one objective or resolve the negated request before starting an investigation"
            )
        inv_id = f"inv_{uuid.uuid4().hex[:12]}"
        sha = ""
        if os.path.isfile(spec.target_artifact_path):
            sha = ProvenanceManager.compute_hashes(spec.target_artifact_path)["sha256"]
        state = InvestigationState(
            investigation_id=inv_id,
            spec=spec,
            tenant_id=tenant_id,
            owner_uid=owner_uid,
            target_sha256=sha,
        )
        self._investigations[inv_id] = state
        return state

    def get_investigation(self, inv_id: str) -> Optional[InvestigationState]:
        return self._investigations.get(inv_id)

    @staticmethod
    def _resource_budget_failure(state: InvestigationState, *, check_iterations: bool = True) -> Optional[str]:
        budget_seconds = state.spec.budget_seconds
        max_iterations = state.spec.max_iterations
        if isinstance(budget_seconds, bool) or not isinstance(budget_seconds, (int, float)):
            return "invalid_wall_time_budget"
        try:
            budget_value = float(budget_seconds)
        except (TypeError, ValueError, OverflowError):
            return "invalid_wall_time_budget"
        if not math.isfinite(budget_value) or budget_value <= 0:
            return "invalid_wall_time_budget"
        if (
            isinstance(max_iterations, bool)
            or not isinstance(max_iterations, int)
            or not 1 <= max_iterations <= 100
        ):
            return "invalid_iteration_budget"
        if check_iterations and state.iteration_count >= max_iterations:
            return "iteration_budget_exhausted"
        execution_started_at = getattr(state, "execution_started_at", None)
        if execution_started_at is None:
            return None
        try:
            started = datetime.fromisoformat(execution_started_at)
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            elapsed = max(0.0, (datetime.now(timezone.utc) - started).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return "invalid_execution_start_timestamp"
        if elapsed >= float(budget_seconds):
            return "wall_time_budget_exhausted"
        return None

    def execute_next_stage(self, inv_id: str) -> InvestigationState:
        """Advance one bounded stage, pausing at HIL and enforcing compiled budgets."""
        state = self._investigations.get(inv_id)
        if not state:
            raise KeyError(f"Investigation not found: {inv_id}")

        if state.status in ("COMPLETED", "FAILED", "BLOCKED_HIL"):
            return state

        if state.execution_started_at is None:
            state.execution_started_at = datetime.now(timezone.utc).isoformat()
        budget_failure = self._resource_budget_failure(state)
        if budget_failure:
            state.status = "FAILED"
            state.error = budget_failure
            state.finished_at = datetime.now(timezone.utc).isoformat()
            return state

        state.status = "RUNNING"
        stage_idx = state.current_stage_idx
        state.current_stage_name = self.STAGES[stage_idx - 1]
        state.iteration_count += 1

        try:
            # Stage 1: Intake
            if stage_idx == 1:
                self._run_stage1_intake(state)
                state.current_stage_idx = 2

            # Stage 2: Reconnaissance
            elif stage_idx == 2:
                self._run_stage2_recon(state)
                state.current_stage_idx = 3

            # Stage 3: Static Analysis
            elif stage_idx == 3:
                self._run_stage3_static(state)
                state.current_stage_idx = 4

            # Stage 4: Hypothesis Generation
            elif stage_idx == 4:
                self._run_stage4_hypotheses(state)
                if state.spec.requires_dynamic_execution:
                    state.current_stage_idx = 5
                else:
                    state.current_stage_idx = 7

            # Stage 5: Dynamic Planning
            elif stage_idx == 5:
                self._run_stage5_dynamic_planning(state)
                if state.spec.requires_hil_approval and not self._is_hil_approved(state, "dynamic_execution"):
                    state.status = "BLOCKED_HIL"
                    state.hil_pending_request = {
                        "action": "dynamic_execution",
                        "title": "Authorize Bounded In-Memory Emulation",
                        "description": (
                            f"The investigation requests bounded in-memory emulation of a target-derived code slice "
                            f"from {state.spec.target_artifact_path}. This micro-visor does not launch the target as an "
                            "operating-system process or provide host runtime telemetry. Confirm this isolated emulation?"
                        ),
                        "options": ["APPROVE_SANDBOXED", "REJECT_STATIC_ONLY"],
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    return state
                state.current_stage_idx = 6

            # Stage 6: Sandboxed Execution & Correlation
            elif stage_idx == 6:
                self._run_stage6_dynamic_execution(state)
                state.current_stage_idx = 8

            # Stage 7: Deeper Investigation (Static Slicing & Taint)
            elif stage_idx == 7:
                self._run_stage7_deeper_investigation(state)
                state.current_stage_idx = 8

            # Stage 8: Finding Validation & Falsification
            elif stage_idx == 8:
                self._run_stage8_validation(state)
                state.current_stage_idx = 9

            # Stage 9: Deliverable Synthesis
            elif stage_idx == 9:
                self._run_stage9_deliverables(state)
                state.status = "COMPLETED"
                state.finished_at = datetime.now(timezone.utc).isoformat()

        except Exception as e:
            logger.exception(f"Error executing {state.current_stage_name} in {inv_id}")
            state.status = "FAILED"
            state.error = str(e)
            state.finished_at = datetime.now(timezone.utc).isoformat()

        if state.status not in ("FAILED", "BLOCKED_HIL"):
            time_failure = self._resource_budget_failure(state, check_iterations=False)
            if time_failure:
                state.status = "FAILED"
                state.error = time_failure
                state.finished_at = datetime.now(timezone.utc).isoformat()
        return state

    def run_to_completion_or_hil(self, inv_id: str, max_steps: int = 15) -> InvestigationState:
        """Run stages until completion/HIL or a compiled wall-time/iteration budget is reached."""
        steps = 0
        state = self.get_investigation(inv_id)
        if not state:
            raise KeyError(f"Investigation not found: {inv_id}")
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
            raise ValueError("max_steps_must_be_positive_integer")
        budget_failure = self._resource_budget_failure(state)
        if budget_failure:
            state.status = "FAILED"
            state.error = budget_failure
            state.finished_at = datetime.now(timezone.utc).isoformat()
            return state
        step_limit = min(max_steps, state.spec.max_iterations)

        while state.status in ("INITIALIZED", "RUNNING") and steps < step_limit:
            state = self.execute_next_stage(inv_id)
            steps += 1
            if state.status in ("COMPLETED", "FAILED", "BLOCKED_HIL"):
                break

        if state.status == "RUNNING" and state.iteration_count >= state.spec.max_iterations:
            state.status = "FAILED"
            state.error = "iteration_budget_exhausted"
            state.finished_at = datetime.now(timezone.utc).isoformat()
        return state

    def submit_hil_decision(
        self,
        inv_id: str,
        action: str,
        decision: str,
        operator: str = "analyst",
        principal: Optional[AuthUserContext] = None,
        approval_grant: Optional[ApprovalGrant] = None,
        strict_auth: bool = False,
        boundary: Optional[CentralAuthorizationBoundary] = None,
    ) -> InvestigationState:
        """
        Process operator HIL decision to resume execution.

        Phase 4.2: Authorization is ALWAYS enforced for APPROVE_SANDBOXED decisions.
        The previous conditional gate (`strict_auth or is_prod or principal is not None ...`)
        has been removed. Every dynamic execution approval must pass through
        `CentralAuthorizationBoundary.evaluate_request()` regardless of environment,
        development mode, or whether a principal/grant was supplied. Missing or
        unverified credentials fail closed.

        REJECT_STATIC_ONLY decisions do not trigger dynamic execution and do not
        require HIL authorization.

        The `strict_auth` parameter is retained for API compatibility but is now a no-op;
        enforcement is always active.
        """
        state = self.get_investigation(inv_id)
        if not state or state.status != "BLOCKED_HIL":
            raise ValueError(f"Investigation is not waiting for HIL approval: {inv_id}")
        if state.owner_uid is not None and (
            principal is None
            or not principal.is_cryptographically_verified()
            or principal.uid != state.owner_uid
            or principal.tenant_id != state.tenant_id
        ):
            raise PermissionError("Investigation owner authorization required")

        if decision not in ("APPROVE_SANDBOXED", "REJECT_STATIC_ONLY"):
            raise ValueError(f"Invalid HIL decision '{decision}': must be APPROVE_SANDBOXED or REJECT_STATIC_ONLY")

        verified_grant_id: Optional[str] = None

        if decision == "APPROVE_SANDBOXED":
            # Phase 4.2: unconditional authorization enforcement — no environment bypass.
            auth_boundary = boundary or self.authorization_boundary
            target_path = state.spec.target_artifact_path
            target_sha = state.target_sha256 or (
                ProvenanceManager.compute_hashes(target_path)["sha256"] if os.path.isfile(target_path) else ""
            )
            permitted, dec, reason, consumed_grant = auth_boundary.evaluate_request(
                principal=principal,
                operation=OperationType.DYNAMIC_SANDBOX,
                target_path=target_path,
                target_sha256=target_sha,
                target_tenant_id=state.tenant_id,
                parameters={"investigation_id": inv_id, "action": action},
                approval_grant=approval_grant,
            )
            if not permitted:
                # Record denial in audit history before raising.
                denial_rec = {
                    "action": action,
                    "decision": "DENIED",
                    "operator": principal.uid if principal else operator,
                    "grant_id": None,
                    "denial_reason": dec.value if hasattr(dec, 'value') else str(dec),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                state.hil_history.append(denial_rec)
                raise AuthorizationDeniedError(dec, reason, {})
            operator_id = principal.uid if principal else operator
            verified_grant_id = consumed_grant.grant_id if consumed_grant else None
        else:  # REJECT_STATIC_ONLY — no dynamic execution, no HIL grant required.
            operator_id = principal.uid if principal else operator

        rec = {
            "action": action,
            "decision": decision,
            "operator": operator_id,
            "grant_id": verified_grant_id,
            # Phase 4.2: cryptographic_auth=True means the boundary was satisfied;
            # False means REJECT_STATIC_ONLY (no dynamic execution authorized).
            "cryptographic_auth": decision == "APPROVE_SANDBOXED",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        state.hil_history.append(rec)
        state.hil_pending_request = None

        if decision == "APPROVE_SANDBOXED":
            state.status = "RUNNING"
            state.current_stage_idx = 6
        elif decision == "REJECT_STATIC_ONLY":
            state.status = "RUNNING"
            state.current_stage_idx = 7

        return state

    # --- Private Stage Implementations ---

    def _read_stage_prefix(
        self, state: InvestigationState, stage_key: str, max_bytes: int
    ) -> Tuple[bytes, Dict[str, Any]]:
        # Read a bounded prefix and persist its exact scope; never imply full-file coverage.
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
            raise ValueError("investigation_prefix_limit_must_be_positive")
        compiled_intent = getattr(state.spec, "compiled_intent", {})
        resource_budget = compiled_intent.get("resource_budget", {}) if isinstance(compiled_intent, dict) else {}
        configured_input_limit = resource_budget.get("max_input_bytes") if isinstance(resource_budget, dict) else None
        if type(configured_input_limit) is int and 1 <= configured_input_limit <= 64 * 1024 * 1024:
            max_bytes = min(max_bytes, configured_input_limit)
        target = state.spec.target_artifact_path
        with open(target, "rb") as handle:
            before = os.fstat(handle.fileno())
            data = handle.read(max_bytes)
            after = os.fstat(handle.fileno())
        identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        if identity_before != identity_after or len(data) > after.st_size:
            raise RuntimeError("investigation_target_changed_during_bounded_read")
        truncated = after.st_size > len(data)
        scope = {
            "mode": "prefix" if truncated else "complete",
            "completeness": "bounded_partial" if truncated else "complete",
            "bytes_read": len(data),
            "target_size_bytes": after.st_size,
            "truncated": truncated,
            "limit_bytes": max_bytes,
            "coverage": f"file_prefix_0x0_to_0x{len(data):x}" if truncated else "entire_file",
        }
        scopes = getattr(state, "analysis_scopes", None)
        if not isinstance(scopes, dict):
            scopes = {}
            setattr(state, "analysis_scopes", scopes)
        scopes[stage_key] = scope
        return data, scope

    @staticmethod
    def _scope_label(scope: Dict[str, Any]) -> str:
        if scope.get("truncated"):
            return f"prefix-limited ({scope.get('bytes_read', 0)} of {scope.get('target_size_bytes', 0)} bytes)"
        return f"complete input ({scope.get('bytes_read', 0)} bytes)"

    def _run_stage1_intake(self, state: InvestigationState) -> None:
        target = state.spec.target_artifact_path
        if not os.path.exists(target):
            raise FileNotFoundError(f"Target binary artifact does not exist: {target}")

        hashes = ProvenanceManager.compute_hashes(target)
        state.target_sha256 = hashes["sha256"]

        with open(target, "rb") as f:
            raw_bytes = f.read(1048576)

        fmt = CorrelationEngine().identify_format(raw_bytes)
        size = os.path.getsize(target)

        ev_id = f"ev_{uuid.uuid4().hex[:8]}"
        state.evidence[ev_id] = EvidenceItem(
            evidence_id=ev_id,
            stage_name="Stage 1: Intake",
            source_tool_id="rust_zero_copy_parser",
            address_va="0x0",
            observation_summary=f"Binary validated: format={fmt}, size={size} bytes",
            raw_snippet=f"File: {os.path.basename(target)}, Format: {fmt}, Size: {size}",
            confidence=1.0,
        )

    def _run_stage2_recon(self, state: InvestigationState) -> None:
        target = state.spec.target_artifact_path
        data, scope = self._read_stage_prefix(state, "stage2_recon", 4 * 1024 * 1024)

        intel = BinaryIntelEngine(data, filepath=target)
        dossier = intel.get_full_dossier()

        ev_id = f"ev_{uuid.uuid4().hex[:8]}"
        ep_str = _safe_va_str(dossier.get('entry_point', 0x401000))
        state.evidence[ev_id] = EvidenceItem(
            evidence_id=ev_id,
            stage_name="Stage 2: Reconnaissance",
            source_tool_id="whole_binary_indexer",
            address_va=ep_str,
            observation_summary=(
                f"Recon completed on {self._scope_label(scope)}: "
                f"{len(dossier.get('sections', []))} sections, "
                f"{len(dossier.get('strings', []))} strings, "
                f"Mitigations: ASLR={dossier.get('aslr')}, NX={dossier.get('dep_nx')}"
            ),
            raw_snippet=(
                f"Entry: {ep_str}, Architecture: {dossier.get('architecture')}, "
                f"scope={scope['completeness']}"
            ),
            confidence=0.95 if not scope["truncated"] else 0.65,
        )

    def _run_stage3_static(self, state: InvestigationState) -> None:
        target = state.spec.target_artifact_path
        data, scope = self._read_stage_prefix(state, "stage3_static", 8 * 1024 * 1024)

        intel = BinaryIntelEngine(data, filepath=target)
        indexer = WholeBinaryFunctionIndexer(data, intel.metadata)
        try:
            bundle = indexer.analyze_function(target_va=None)
        except ValueError as exc:
            # A validly ingested artifact may still lack a recoverable executable
            # function (e.g. a truncated/minimal ELF or an entry point outside the
            # file-backed executable ranges). Preserve the investigation so its
            # HIL policy can still run; record the analysis gap instead of turning
            # an evidence-collection limitation into a workflow failure.
            ev_id = f"ev_{uuid.uuid4().hex[:8]}"
            state.evidence[ev_id] = EvidenceItem(
                evidence_id=ev_id,
                stage_name="Stage 3: Static Analysis",
                source_tool_id="whole_binary_indexer",
                address_va="",
                observation_summary="Static function analysis unavailable; no valid executable function boundary was recovered.",
                raw_snippet=f"ANALYSIS_UNAVAILABLE: {type(exc).__name__}: {str(exc)[:240]}",
                confidence=0.0,
            )
            return

        c_code = getattr(bundle, "decompiled_c", "") or getattr(bundle, "c_source", "")
        addr_str = getattr(bundle, "addr", "") or _safe_va_str(getattr(bundle, "va", 0x401000))

        ev_id = f"ev_{uuid.uuid4().hex[:8]}"
        state.evidence[ev_id] = EvidenceItem(
            evidence_id=ev_id,
            stage_name="Stage 3: Static Analysis",
            source_tool_id="ghidra_pcode_ssa",
            address_va=addr_str,
            observation_summary=(
                f"Disassembled function {bundle.name} from {self._scope_label(scope)}: "
                f"{len(bundle.cfg_blocks)} basic blocks, {len(c_code)} chars C code"
            ),
            raw_snippet=(
                c_code[:300] + ("..." if len(c_code) > 300 else "")
                + f" [scope={scope['completeness']}]"
            ),
            confidence=0.9 if not scope["truncated"] else 0.6,
        )

    def _run_stage4_hypotheses(self, state: InvestigationState) -> None:
        obj_type = state.spec.objective_type
        h_id = f"hypo_{uuid.uuid4().hex[:8]}"

        if obj_type == InvestigationObjectiveType.INPUT_VALIDATION:
            hypo = Hypothesis(
                hypothesis_id=h_id,
                claim="Target binary performs input length checks prior to invoking bounded memory operations.",
                confidence=0.75,
                status=HypothesisStatus.UNTESTED,
                test_plan="Inspect decompiled branch condition at entry function and trace parameter flow.",
                falsification_condition="Direct call to memcpy/strcpy with unbounded user-supplied length.",
            )
        elif obj_type == InvestigationObjectiveType.VULNERABILITY_RESEARCH:
            hypo = Hypothesis(
                hypothesis_id=h_id,
                claim="Executable lacks stack canary protection on entry function, creating potential memory corruption risk.",
                confidence=0.7,
                status=HypothesisStatus.UNTESTED,
                test_plan="Evaluate compiler mitigation checks and inspect function prologue/epilogue instructions.",
                falsification_condition="__stack_chk_fail or security cookie verification present.",
            )
        elif obj_type == InvestigationObjectiveType.CONFIG_EXTRACTION:
            hypo = Hypothesis(
                hypothesis_id=h_id,
                claim="Embedded configuration assets reside within .rodata / resource segment.",
                confidence=0.8,
                status=HypothesisStatus.UNTESTED,
                test_plan="Scan indexed strings and evaluate references from entry functions.",
                falsification_condition="All strings dynamically retrieved via external network socket.",
            )
        else:
            hypo = Hypothesis(
                hypothesis_id=h_id,
                claim=f"Primary execution path matches intended objective: {state.spec.primary_objective}",
                confidence=0.65,
                status=HypothesisStatus.UNTESTED,
                test_plan="Correlate recovered call graph with objective questions.",
                falsification_condition="No executable functions match objective scope.",
            )

        state.hypotheses[h_id] = hypo

    def _run_stage5_dynamic_planning(self, state: InvestigationState) -> None:
        """Record planner availability honestly; do not invent an execution plan."""
        ev_id = f"ev_{uuid.uuid4().hex[:8]}"
        state.evidence[ev_id] = EvidenceItem(
            evidence_id=ev_id,
            stage_name="Stage 5: Dynamic Planning",
            source_tool_id="dynamic_execution_planner",
            address_va="",
            observation_summary=(
                "Dynamic execution planning is not integrated; no execution plan was produced."
            ),
            raw_snippet=(
                "NOT_IMPLEMENTED: planner adapter did not produce a plan; "
                "sandbox limits and isolation properties are therefore unverified."
            ),
            confidence=0.0,
        )

    def _run_stage6_dynamic_execution(self, state: InvestigationState) -> None:
        # Guard direct invocation of Stage 6: require explicit HIL approval when spec requires it
        if state.spec.requires_hil_approval and not self._is_hil_approved(state, "dynamic_execution"):
            raise AuthorizationDeniedError(AuthorizationDecision.DENIED_HIL_APPROVAL_REQUIRED, "Stage 6 dynamic execution denied: missing required HIL approval", {})

        target = state.spec.target_artifact_path
        if state.target_sha256 and os.path.isfile(target):
            current_sha = ProvenanceManager.compute_hashes(target)["sha256"]
            if current_sha != state.target_sha256:
                raise AuthorizationDeniedError(AuthorizationDecision.DENIED_HIL_TARGET_MISMATCH, "TOCTOU target hash mismatch before Stage 6 execution", {})

        data, scope = self._read_stage_prefix(state, "stage6_emulation", 1048576)

        from reverse_forge.underconstrained_visor_engine import UnderConstrainedMicroVisor
        intel = BinaryIntelEngine(data, filepath=target)
        code_slice, entry_va = CorrelationEngine._resolve_disassembly_slice(data, intel.metadata)
        if not code_slice or entry_va is None:
            ev_id = f"ev_{uuid.uuid4().hex[:8]}"
            state.evidence[ev_id] = EvidenceItem(
                evidence_id=ev_id,
                stage_name="Stage 6: In-Memory Emulation",
                source_tool_id="underconstrained_visor",
                address_va="",
                observation_summary=(
                    "In-memory emulation was not attempted: no target-derived code slice "
                    "and entry address were available."
                ),
                raw_snippet="INCONCLUSIVE: executable code slice or entry address unavailable.",
                confidence=0.0,
            )
            return
        v_rep = UnderConstrainedMicroVisor(base_va=entry_va).force_execute_function(code_slice[:256])
        steps = sum(p.steps_executed for p in v_rep.explored_paths)
        rax_val = v_rep.explored_paths[0].return_rax if v_rep.explored_paths else "UNAVAILABLE"
        halt_reason = v_rep.explored_paths[0].halt_reason if v_rep.explored_paths else "NO_PATH_EXPLORED"

        ev_id = f"ev_{uuid.uuid4().hex[:8]}"
        state.evidence[ev_id] = EvidenceItem(
            evidence_id=ev_id,
            stage_name="Stage 6: In-Memory Emulation",
            source_tool_id="underconstrained_visor",
            address_va=_safe_va_str(entry_va) if entry_va else "",
            observation_summary=(
                (
                    f"In-memory emulation returned {steps} steps across "
                    f"{v_rep.total_paths_explored} explored paths."
                    if v_rep.explored_paths else
                    "In-memory emulation returned 0 steps across 0 explored paths; "
                    "no explored paths were available for validation, so the outcome is inconclusive."
                )
                + f" Input scope: {self._scope_label(scope)}."
            ),
            raw_snippet=(
                f"Final RAX: {rax_val}, Halt: {halt_reason}, "
                f"scope={scope['completeness']}"
            ),
            confidence=(
                (0.7 if not scope["truncated"] else 0.45)
                if v_rep.explored_paths else 0.0
            ),
        )

        # Emulation output alone does not prove or refute an investigation hypothesis.
        # Preserve hypothesis status until a claim-specific validator evaluates it.

    def _run_stage7_deeper_investigation(self, state: InvestigationState) -> None:
        # The taint engine currently accepts an instruction trace, but this workflow
        # has no binary-to-trace adapter. Never feed it a fabricated instruction list.
        ev_id = f"ev_{uuid.uuid4().hex[:8]}"
        state.evidence[ev_id] = EvidenceItem(
            evidence_id=ev_id,
            stage_name="Stage 7: Deeper Investigation",
            source_tool_id="datalog_vsa_taint",
            address_va="",
            observation_summary=(
                "Program slicing and taint analysis were not performed: "
                "binary-to-instruction-trace integration is unavailable."
            ),
            raw_snippet="NOT_IMPLEMENTED: no target-derived instruction trace was supplied.",
            confidence=0.0,
        )
        for hypothesis in state.hypotheses.values():
            if hypothesis.status == HypothesisStatus.UNTESTED:
                hypothesis.status = HypothesisStatus.INCONCLUSIVE

    def _run_stage8_validation(self, state: InvestigationState) -> None:
        state.findings.clear()
        target = state.spec.target_artifact_path
        data, scope = self._read_stage_prefix(state, "stage8_validation", 4 * 1024 * 1024)

        intel = BinaryIntelEngine(data, filepath=target)
        dossier = intel.get_full_dossier()
        vulns = dossier.get("vulnerabilities", [])

        if vulns:
            for v in vulns[:5]:
                state.findings.append({
                    "finding_id": f"RF-FIND-{len(state.findings)+1:03d}",
                    "cwe_id": v.get("cwe_id"),
                    "title": v.get("title") or "Unclassified heuristic indicator",
                    "severity": v.get("severity"),
                    "cvss_score": v.get("cvss_score"),
                    "location_va": v.get("location_va"),
                    "confidence": "Heuristic",
                    "verified": False,
                    "analysis_scope": scope,
                })
        # No heuristic matches is not proof of absence. An empty findings list
        # means only that this scanner emitted no candidate findings within the
        # recorded input scope, which may be a bounded prefix.
        else:
            state.findings = []
        scope["finding_interpretation"] = (
            "no_candidates_in_scanned_prefix_not_proof_of_absence"
            if scope["truncated"] and not vulns
            else "no_candidates_in_complete_input_not_proof_of_absence"
            if not vulns
            else "heuristic_candidates_require_independent_validation"
        )

    def _run_stage9_deliverables(self, state: InvestigationState) -> None:
        target = state.spec.target_artifact_path
        data, scope = self._read_stage_prefix(state, "stage9_deliverables", 4 * 1024 * 1024)

        intel = BinaryIntelEngine(data, filepath=target)
        dossier = intel.get_full_dossier()

        code_slice, _ = CorrelationEngine._resolve_disassembly_slice(data, intel.metadata)
        detection = YaraSigmaIOCGenerator().generate_all(data, dossier, code_slice=code_slice)
        compiled_intent = getattr(state.spec, "compiled_intent", {})
        resource_budget = compiled_intent.get("resource_budget", {}) if isinstance(compiled_intent, dict) else {}
        output_limit = resource_budget.get("max_output_bytes") if isinstance(resource_budget, dict) else None
        generated_outputs = (
            detection.yara_rule_source,
            detection.sigma_rule_yaml,
            detection.stix21_bundle_json,
        )
        generated_output_bytes = sum(len(value.encode("utf-8")) for value in generated_outputs if isinstance(value, str))
        if type(output_limit) is int and 1 <= output_limit <= 16 * 1024 * 1024 and generated_output_bytes > output_limit:
            raise RuntimeError("compiled_output_budget_exceeded")

        state.deliverables = {
            "investigation_id": state.investigation_id,
            "objective": state.spec.primary_objective,
            "objective_type": state.spec.objective_type.value,
            "target": os.path.basename(target),
            "sha256": state.target_sha256 or dossier.get("sha256", "UNKNOWN"),
            "analyzed_input_sha256": dossier.get("sha256", "UNKNOWN"),
            "analysis_scope": scope,
            "stage_analysis_scopes": getattr(state, "analysis_scopes", {}),
            "analysis_completeness": (
                "bounded_partial"
                if any(item.get("truncated") for item in getattr(state, "analysis_scopes", {}).values())
                else "complete_for_recorded_stage_inputs"
            ),
            "total_hypotheses": len(state.hypotheses),
            "supported_hypotheses": sum(1 for h in state.hypotheses.values() if h.status == HypothesisStatus.SUPPORTED),
            "total_evidence_collected": len(state.evidence),
            "findings_count": len(state.findings),
            "yara_rule": detection.yara_rule_source,
            "sigma_yaml": detection.sigma_rule_yaml,
            "stix_bundle": detection.stix21_bundle_json,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

    def _is_hil_approved(self, state: InvestigationState, action: str) -> bool:
        """
        Returns True only if hil_history contains a record for `action` where:
        - decision == "APPROVE_SANDBOXED", AND
        - cryptographic_auth == True (set only by submit_hil_decision after the
          CentralAuthorizationBoundary has successfully verified and consumed a grant).

        Phase 4.2: Records written without cryptographic authorization (e.g., those
        from the old non-production bypass path) will have cryptographic_auth=False
        or absent, and are therefore rejected here. This prevents a history-poisoning
        bypass where an attacker writes an approval record via another code path and
        then causes _run_stage6_dynamic_execution to proceed.
        """
        for rec in state.hil_history:
            if (
                rec.get("action") == action
                and rec.get("decision") == "APPROVE_SANDBOXED"
                and rec.get("cryptographic_auth") is True
            ):
                return True
        return False


# Global singleton instance
investigation_engine = InvestigationWorkflowEngine()
