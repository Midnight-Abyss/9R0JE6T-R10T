"""
Morrow — Part III: Natural Language Intent Understanding & Objective Compiler
(`intent_engine.py`)

Translates freeform natural language investigation objectives into structured,
executable, hypothesis-generating `InvestigationSpecification` plans.
"""

from __future__ import annotations

import enum
import hashlib
import logging
import re
import threading
import uuid
from time import perf_counter_ns
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from reverse_forge.capability_registry import CapabilityRegistry, ToolCategory, capability_registry

logger = logging.getLogger("reverse_forge.intent_engine")


class ShadowClassifierTelemetry:
    """Thread-safe, process-local aggregate shadow-classifier metrics."""

    OUTCOMES = (
        "backend_unavailable", "invalid_result", "agreement",
        "disagreement", "exception",
    )

    def __init__(self):
        self._lock = threading.Lock()
        self._counts = {name: 0 for name in self.OUTCOMES}
        self._latency_count = 0
        self._latency_total_ns = 0
        self._latency_max_ns = 0

    def record(self, outcome, latency_ns=None):
        if outcome not in self.OUTCOMES:
            raise ValueError(f"Unsupported telemetry outcome: {outcome}")
        with self._lock:
            self._counts[outcome] += 1
            if latency_ns is not None:
                value = max(0, int(latency_ns))
                self._latency_count += 1
                self._latency_total_ns += value
                self._latency_max_ns = max(self._latency_max_ns, value)

    def snapshot(self):
        with self._lock:
            counts = dict(self._counts)
            count = self._latency_count
            total = self._latency_total_ns
            maximum = self._latency_max_ns
        return {
            "outcomes": counts,
            "total_events": sum(counts.values()),
            "native_latency_ms": {
                "count": count,
                "total": total / 1_000_000,
                "average": total / count / 1_000_000 if count else 0.0,
                "max": maximum / 1_000_000,
            },
        }

    def reset(self):
        with self._lock:
            for name in self.OUTCOMES:
                self._counts[name] = 0
            self._latency_count = 0
            self._latency_total_ns = 0
            self._latency_max_ns = 0


shadow_classifier_telemetry = ShadowClassifierTelemetry()



class InvestigationObjectiveType(enum.Enum):
    CONFIG_EXTRACTION = "CONFIG_EXTRACTION"
    CRASH_ROOT_CAUSE = "CRASH_ROOT_CAUSE"
    INPUT_VALIDATION = "INPUT_VALIDATION"
    DATA_FLOW_TRACING = "DATA_FLOW_TRACING"
    SUSPICIOUS_BEHAVIOR = "SUSPICIOUS_BEHAVIOR"
    BINARY_DIFFING = "BINARY_DIFFING"
    VULNERABILITY_RESEARCH = "VULNERABILITY_RESEARCH"
    ARCHITECTURE_MAPPING = "ARCHITECTURE_MAPPING"
    GENERAL_RECON = "GENERAL_RECON"


@dataclass
class InvestigationSpecification:
    """Rigorous compiled specification of an intent-driven reverse engineering mission."""
    spec_id: str
    raw_intent: str
    objective_type: InvestigationObjectiveType
    primary_objective: str
    target_artifact_path: str
    candidate_tools: List[str]                  # List of tool_ids from CapabilityRegistry
    candidate_techniques: List[str]            # e.g., ["SSA Decompilation", "Backward Slicing"]
    questions_to_answer: List[str]
    required_evidence_types: List[str]         # e.g., ["CFG", "Decompiled C", "Call Trace", "Taint Path"]
    expected_deliverables: List[str]           # e.g., ["SARIF", "Annotated C", "Executive Report"]
    requires_dynamic_execution: bool
    requires_hil_approval: bool
    safety_constraints: List[str]
    budget_seconds: float = 60.0
    max_iterations: int = 25
    remaining_uncertainties: List[str] = field(default_factory=list)
    inferred_assumptions: List[str] = field(default_factory=list)
    compiled_intent: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["objective_type"] = self.objective_type.value
        return d


class IntentCompiler:
    """
    Compiles human investigative intent into a machine-actionable
    investigation plan with tool selection and safety boundaries.
    """

    INTENT_KEYWORDS: Dict[InvestigationObjectiveType, List[str]] = {
        InvestigationObjectiveType.CONFIG_EXTRACTION: [
            "config", "configuration", "settings", "embedded", "c2", "endpoint", "url", "domain", "key", "secret"
        ],
        InvestigationObjectiveType.CRASH_ROOT_CAUSE: [
            "crash", "fault", "core dump", "segfault", "sigsegv", "null pointer", "exception", "panic", "root cause"
        ],
        InvestigationObjectiveType.INPUT_VALIDATION: [
            "validate", "validation", "sanitize", "boundary", "bounds check", "length check", "filter", "parameter"
        ],
        InvestigationObjectiveType.DATA_FLOW_TRACING: [
            "trace", "data flow", "dataflow", "taint", "source to sink", "user input", "network packet", "payload path"
        ],
        InvestigationObjectiveType.SUSPICIOUS_BEHAVIOR: [
            "suspicious", "malware", "trojan", "stealth", "evasion", "anti-debug", "persistence", "hollowing", "packer"
        ],
        InvestigationObjectiveType.BINARY_DIFFING: [
            "diff", "compare", "patch", "version", "changes", "modified", "bindiff"
        ],
        InvestigationObjectiveType.VULNERABILITY_RESEARCH: [
            "vulnerability", "exploit", "cwe", "cve", "overflow", "buffer overflow", "uaf", "use after free",
            "format string", "memory corruption", "heap", "rop", "gadget"
        ],
        InvestigationObjectiveType.ARCHITECTURE_MAPPING: [
            "map", "architecture", "overview", "functions", "callgraph", "call graph", "modules", "components"
        ],
    }

    def __init__(
        self,
        registry: Optional[CapabilityRegistry] = None,
        *,
        shadow_enabled: bool = False,
        native_authoritative: bool = False,
    ) -> None:
        self.registry = registry or capability_registry
        self.shadow_enabled = bool(shadow_enabled)
        self.native_authoritative = bool(native_authoritative)

    def compile(
        self,
        intent_text: str,
        target_artifact: str,
        format_hint: Optional[str] = None,
        arch_hint: Optional[str] = None,
    ) -> InvestigationSpecification:
        """Compile through Rust first; retain Python only as a migration fallback."""
        cleaned = intent_text.strip().lower()
        spec_id = f"spec_{uuid.uuid4().hex[:12]}"

        try:
            from reverse_forge.native_rust_bridge import NativeIntentCompilerError, NativeRustAccelerator

            native_plan = NativeRustAccelerator.native_compile_intent(intent_text)
        except NativeIntentCompilerError as exc:
            raise ValueError(f"Rust intent compilation failed closed: {exc}") from exc
        except Exception:
            logger.debug("Rust intent compiler unavailable; using compatibility fallback", exc_info=True)
            native_plan = None

        if native_plan is not None:
            objective_names = native_plan.get("objectives", [])
            objective_name = objective_names[0] if objective_names else InvestigationObjectiveType.GENERAL_RECON.value
            obj_type = InvestigationObjectiveType(objective_name)
            questions, evidence, deliverables = self._derive_questions_and_evidence(obj_type, cleaned)
            resource_budget = native_plan.get("resource_budget")
            if not isinstance(resource_budget, dict):
                resource_budget = {}
            effective_format = format_hint or native_plan.get("target_format")
            effective_arch = arch_hint or native_plan.get("target_architecture")
            selected = []
            for tool_id in native_plan.get("capability_nodes", []):
                capability = self.registry.get_tool(tool_id)
                if capability is None:
                    continue
                format_ok = (
                    not effective_format
                    or "*" in capability.supported_formats
                    or effective_format.upper() in [value.upper() for value in capability.supported_formats]
                )
                arch_ok = (
                    not effective_arch
                    or "*" in capability.supported_architectures
                    or effective_arch.upper() in [value.upper() for value in capability.supported_architectures]
                )
                if format_ok and arch_ok:
                    selected.append(tool_id)
            max_nodes = resource_budget.get("max_capability_nodes", 32)
            if isinstance(max_nodes, int) and not isinstance(max_nodes, bool):
                if len(selected) > max_nodes:
                    selected = selected[:max_nodes]
            unresolved = list(native_plan.get("unresolved", []))
            requested_evidence = native_plan.get("requested_evidence", [])
            if isinstance(requested_evidence, list):
                for evidence_type in requested_evidence:
                    if isinstance(evidence_type, str) and evidence_type not in evidence:
                        evidence.append(evidence_type)
            if format_hint and native_plan.get("target_format") and format_hint.upper() != native_plan["target_format"].upper():
                unresolved.append("The explicit format hint conflicts with the format inferred from the natural-language target; operator clarification is required.")
                native_plan = dict(native_plan)
                native_plan["ambiguous"] = True
                native_plan["requires_clarification"] = True
            if arch_hint and native_plan.get("target_architecture") and arch_hint.upper() != native_plan["target_architecture"].upper():
                unresolved.append("The explicit architecture hint conflicts with the architecture inferred from the natural-language request; operator clarification is required.")
                native_plan = dict(native_plan)
                native_plan["ambiguous"] = True
                native_plan["requires_clarification"] = True
            if len(objective_names) > 1:
                unresolved.append("Multiple objectives were compiled; review the typed intent before dispatch.")
            if native_plan.get("ambiguous") and not unresolved:
                unresolved.append("The compiled intent requires operator clarification.")
            safety = [
                "Rust compiler emits a plan only; it does not execute capabilities",
                "Static analysis is the default execution policy",
                "Capability dispatch requires registry validation and independent authorization",
                "Target path canonicalization and scope checks remain mandatory",
            ]
            if native_plan.get("dynamic_blocked_by_static_only"):
                safety.append("Dynamic execution was blocked by the explicit static-only constraint")
            if native_plan.get("requires_hil"):
                safety.append("Dynamic execution requires a separate verified HIL authorization")
            assumptions = list(native_plan.get("assumptions", []))
            if format_hint:
                assumptions.append(f"Operator supplied format hint: {format_hint}")
            if arch_hint:
                assumptions.append(f"Operator supplied architecture hint: {arch_hint}")
            return InvestigationSpecification(
                spec_id=spec_id,
                raw_intent=intent_text,
                objective_type=obj_type,
                primary_objective=intent_text.strip(),
                target_artifact_path=target_artifact,
                candidate_tools=selected,
                candidate_techniques=list(selected),
                questions_to_answer=questions,
                required_evidence_types=evidence,
                expected_deliverables=deliverables,
                requires_dynamic_execution=bool(native_plan.get("requires_hil")),
                requires_hil_approval=bool(native_plan.get("requires_hil")),
                safety_constraints=safety,
                budget_seconds=float(resource_budget.get("wall_time_seconds", 60)),
                max_iterations=int(resource_budget.get("max_iterations", 25)),
                remaining_uncertainties=unresolved,
                inferred_assumptions=assumptions,
                compiled_intent=native_plan,
            )

        # Compatibility fallback is retained only for environments where the Rust
        # shared library has not yet been built or cannot be loaded.
        cleaned = intent_text.strip().lower()

        # 1. Compatibility classifier path. The Rust grammar compiler above is authoritative
        # whenever the native backend is available; this path is migration fallback only.
        obj_type = self._classify_objective(cleaned)

        if self.shadow_enabled or self.native_authoritative:
            native_objective, latency_ns, outcome = self._get_native_objective(cleaned)

            if self.shadow_enabled:
                self._record_shadow_result(
                    cleaned, obj_type, native_objective, latency_ns, outcome
                )

            if self.native_authoritative and native_objective is not None:
                obj_type = native_objective

        # 2. Derive Questions to Answer and Required Evidence
        questions, evidence, deliverables = self._derive_questions_and_evidence(obj_type, cleaned)

        # 3. Dynamic execution & HIL constraints
        # Static investigation is the default, including crash triage and data-flow tracing.
        # Only explicit runtime verbs request dynamic execution; "trace" alone is static vocabulary.
        dynamic_req = any(
            phrase in cleaned for phrase in (
                "execute dynamically", "dynamic execution", "dynamic sandbox", "run in sandbox",
                "execute in sandbox", "run the binary", "live instrumentation",
                "instrument at runtime", "hook at runtime", "emulate the binary",
                "fuzz the target",
            )
        )
        static_only = any(
            phrase in cleaned for phrase in (
                "static only", "static analysis only", "do not execute",
                "don't execute", "without executing", "without running",
                "never run", "no dynamic execution", "do not run", "don't run",
            )
        )
        if static_only:
            dynamic_req = False
        hil_req = dynamic_req or any(w in cleaned for w in ["exploit", "patch", "modify"])

        # 4. Map candidate tools from CapabilityRegistry
        candidate_tools, techniques = self._select_candidate_tools(obj_type, format_hint or "*", arch_hint or "*", dynamic_req)

        # 5. Safety constraints
        safety = [
            "Host execution prohibited without verified sandbox",
            "Read-only inspection of target binary",
            "Path canonicalization and traversal blocklist enforced",
            "Resource budget bounded to 60.0s",
        ]
        if hil_req:
            safety.append("HIL authorization required prior to any dynamic execution or mutation")

        assumptions = [
            f"Assumed target format is {format_hint or 'standard PE/ELF executable'}",
            f"Prioritizing {obj_type.value} analysis modules",
        ]

        uncertainties = []
        if obj_type == InvestigationObjectiveType.GENERAL_RECON:
            uncertainties.append("Broad objective; will start with full 12-stage reconnaissance")

        return InvestigationSpecification(
            spec_id=spec_id,
            raw_intent=intent_text,
            objective_type=obj_type,
            primary_objective=intent_text.strip(),
            target_artifact_path=target_artifact,
            candidate_tools=candidate_tools,
            candidate_techniques=techniques,
            questions_to_answer=questions,
            required_evidence_types=evidence,
            expected_deliverables=deliverables,
            requires_dynamic_execution=dynamic_req,
            requires_hil_approval=hil_req,
            safety_constraints=safety,
            budget_seconds=60.0,
            max_iterations=25,
            remaining_uncertainties=uncertainties,
            inferred_assumptions=assumptions,
        )

    def _get_native_objective(self, text: str):
        """Return (objective, latency_ns, outcome) without initializing a backend."""
        latency_ns = None
        try:
            from reverse_forge.native_rust_bridge import NativeRustAccelerator

            if not NativeRustAccelerator.has_native_intent_classifier():
                return None, None, "backend_unavailable"

            started = perf_counter_ns()
            try:
                native_result = NativeRustAccelerator.native_classify_intent(text)
            finally:
                latency_ns = perf_counter_ns() - started

            if not isinstance(native_result, dict):
                return None, latency_ns, "invalid_result"

            objective_name = native_result.get("objective")
            try:
                objective = InvestigationObjectiveType(objective_name)
            except (TypeError, ValueError):
                return None, latency_ns, "invalid_result"

            return objective, latency_ns, "valid"

        except Exception:
            logger.debug("Native intent classification failed", exc_info=True)
            return None, latency_ns, "exception"

    def _record_shadow_result(
        self,
        text: str,
        python_objective: InvestigationObjectiveType,
        native_objective: Optional[InvestigationObjectiveType],
        latency_ns: Optional[int],
        outcome: str,
    ) -> None:
        """Record aggregate comparison telemetry without changing the authority."""
        if outcome != "valid" or native_objective is None:
            shadow_classifier_telemetry.record(outcome, latency_ns)
            return

        if native_objective == python_objective:
            shadow_classifier_telemetry.record("agreement", latency_ns)
            logger.debug(
                "Intent classifier shadow agreement: objective=%s",
                python_objective.value,
            )
        else:
            shadow_classifier_telemetry.record("disagreement", latency_ns)
            logger.warning(
                "Intent classifier shadow disagreement: python=%s rust=%s",
                python_objective.value,
                native_objective.value,
            )

    def _shadow_classify_objective(
        self,
        text: str,
        python_objective: InvestigationObjectiveType,
    ) -> None:
        """Compare an already-eligible Rust classifier; Python remains authoritative."""
        native_objective, latency_ns, outcome = self._get_native_objective(text)
        self._record_shadow_result(
            text, python_objective, native_objective, latency_ns, outcome
        )

    def _classify_objective(self, text: str) -> InvestigationObjectiveType:
        scores: Dict[InvestigationObjectiveType, int] = {k: 0 for k in self.INTENT_KEYWORDS}
        for obj, keywords in self.INTENT_KEYWORDS.items():
            for kw in keywords:
                if kw in text:
                    scores[obj] += (3 if " " in kw else 1)

        best_type, best_score = max(scores.items(), key=lambda kv: kv[1])
        if best_score > 0:
            return best_type
        return InvestigationObjectiveType.GENERAL_RECON

    def _derive_questions_and_evidence(
        self,
        obj_type: InvestigationObjectiveType,
        text: str,
    ) -> Tuple[List[str], List[str], List[str]]:
        if obj_type == InvestigationObjectiveType.CONFIG_EXTRACTION:
            questions = [
                "Where are embedded configuration assets or strings stored?",
                "Are configuration parameters encrypted, base64-encoded, or obfuscated?",
                "Which functions parse or decode configuration files?",
            ]
            evidence = ["Decoded Strings", "Resource Offsets", "Decompiled Decryptor Loop"]
            deliverables = ["Config JSON Extraction", "Cryptographic Key Manifest", "Annotated C Pseudocode"]

        elif obj_type == InvestigationObjectiveType.CRASH_ROOT_CAUSE:
            questions = [
                "Which instruction address and basic block triggered the fault?",
                "What were the CPU register states and memory operands at the crash site?",
                "Is the crash caused by a NULL pointer dereference, buffer overflow, or stack exhaustion?",
            ]
            evidence = ["Faulting Virtual Address", "CFG Basic Block", "Disassembly Slice", "Register State Snapshot"]
            deliverables = ["Root Cause Assessment", "Crash Triage Report", "Remediation Patch"]

        elif obj_type == InvestigationObjectiveType.INPUT_VALIDATION:
            questions = [
                "What bounds checks or size validations are performed on user input?",
                "Can input parameters trigger an off-by-one or integer truncation?",
                "Are input validation failures safely handled with graceful termination?",
            ]
            evidence = ["Branch Conditions", "Decompiled C Bounds Guard", "SMT Path Feasibility Constraint"]
            deliverables = ["Validation Matrix", "Safe Input Specifications", "CWE Analysis"]

        elif obj_type == InvestigationObjectiveType.DATA_FLOW_TRACING:
            questions = [
                "Where does untrusted data enter the executable (socket, file, env)?",
                "Through which intermediate buffers and transformations does the data flow?",
                "Does untrusted data reach sensitive sinks (execve, system, format string, memcpy)?",
            ]
            evidence = ["Source-to-Sink Taint Path", "Function Call Graph", "Intermediate Variable Assignments"]
            deliverables = ["Data Flow Graph", "Taint Propagation Report", "Sink Reachability Proof"]

        elif obj_type == InvestigationObjectiveType.VULNERABILITY_RESEARCH:
            questions = [
                "Are compiler mitigations present (ASLR/PIE, Stack Canaries, DEP/NX, CET)?",
                "Are there unbounded memory copies or unsafe format string invocations?",
                "Can a heap use-after-free or double-free condition be reached?",
            ]
            evidence = ["CWE Violation Finding", "Checksec Mitigations Matrix", "Disassembled Sinks", "Memory Map"]
            deliverables = ["SARIF 2.1 Report", "CycloneDX SBOM", "Remediation Recommendation"]

        elif obj_type == InvestigationObjectiveType.SUSPICIOUS_BEHAVIOR:
            questions = [
                "Does the binary employ anti-analysis, anti-debugging, or VM detection?",
                "Does it establish persistence or communicate with external C2 servers?",
                "Are suspicious API calls (VirtualAllocEx, CreateRemoteThread, WriteProcessMemory) present?",
            ]
            evidence = ["MITRE ATT&CK Matrix", "Detected Suspicious APIs", "Entropy Spike Regions", "YARA Rule Matches"]
            deliverables = ["Threat Intel Dossier", "YARA Rule", "SIGMA Rule", "STIX 2.1 Bundle"]

        elif obj_type == InvestigationObjectiveType.BINARY_DIFFING:
            questions = [
                "Which functions were added, deleted, or modified between versions?",
                "Did code modifications fix known security vulnerabilities?",
                "Were any new attack surfaces or dependencies introduced?",
            ]
            evidence = ["Small-Prime-Product Graph Hash", "Basic Block Diff", "Modified Opcode Sequences"]
            deliverables = ["BinDiff Visual Graph", "Patch Verification Report"]

        else: # GENERAL_RECON / ARCHITECTURE_MAPPING
            questions = [
                "What is the binary format, architecture, and toolchain provenance?",
                "What are the major exported/imported functions and entry points?",
                "What security posture and hardening score does the binary exhibit?",
            ]
            evidence = ["Format Header", "Section Entropy Map", "Whole-Binary Function Index"]
            deliverables = ["Executive Summary", "Architecture Map", "Decompiled Prototypes"]

        return questions, evidence, deliverables

    def _select_candidate_tools(
        self,
        obj_type: InvestigationObjectiveType,
        fmt: str,
        arch: str,
        dynamic_req: bool,
    ) -> Tuple[List[str], List[str]]:
        tools: List[str] = ["rust_zero_copy_parser", "whole_binary_indexer"]
        techniques: List[str] = ["Zero-Copy Format Parsing", "Whole-Binary Function Indexing", "CFG Recovery"]

        # Objective-specific selections
        if obj_type in (InvestigationObjectiveType.CONFIG_EXTRACTION, InvestigationObjectiveType.SUSPICIOUS_BEHAVIOR):
            tools.extend(["yara_sigma_synthesizer", "ida_universal_loader"])
            techniques.extend(["Wildcard Opcode Pattern Synthesis", "Resource Decryption Loop Detection"])

        if obj_type in (InvestigationObjectiveType.INPUT_VALIDATION, InvestigationObjectiveType.DATA_FLOW_TRACING):
            tools.extend(["ghidra_pcode_ssa", "datalog_vsa_taint", "smt_solver_engine"])
            techniques.extend(["Heritage SSA Lifting", "Forward Datalog Taint Analysis", "SMT Path Feasibility"])

        if obj_type in (InvestigationObjectiveType.VULNERABILITY_RESEARCH, InvestigationObjectiveType.CRASH_ROOT_CAUSE):
            tools.extend(["ghidra_pcode_ssa", "underconstrained_visor", "datalog_vsa_taint", "firebase_cloud_sync"])
            techniques.extend(["CWE Memory Safety Scanner", "Under-Constrained Force-Execution", "Cloud Findings Sync"])

        if dynamic_req:
            tools.append("frida_dbi_tracer")
            techniques.append("Sandboxed Dynamic Instruction Hooking")

        # Deduplicate while preserving order
        seen_t: Set[str] = set()
        dedup_tools = [t for t in tools if not (t in seen_t or seen_t.add(t))]
        seen_tech: Set[str] = set()
        dedup_tech = [t for t in techniques if not (t in seen_tech or seen_tech.add(t))]

        return dedup_tools, dedup_tech


# Global singleton instance
intent_compiler = IntentCompiler()
