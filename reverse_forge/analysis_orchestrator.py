"""
Phase 8: Automated Reverse-Engineering Analysis Orchestrator.

This module is intentionally deterministic: structured facts are the source of truth.
A planner selects the next registered command from dependencies, target facts, and
unresolved questions. No LLM output is allowed to mutate execution policy directly.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from reverse_forge.binary_intel_engine import BinaryIntelEngine
from reverse_forge.correlation_engine import CorrelationEngine
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


@dataclass(frozen=True)
class AnalysisCommand:
    command_id: str
    description: str
    requires: Set[str] = field(default_factory=set)
    produces: Set[str] = field(default_factory=set)
    risk: str = "static"
    runner: Optional[Callable[["AnalysisState"], Dict[str, Any]]] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("runner", None)
        d["requires"] = sorted(self.requires)
        d["produces"] = sorted(self.produces)
        return d


@dataclass
class CommandResult:
    command_id: str
    status: str
    started_at: float
    finished_at: float
    duration_ms: float
    produced: List[str]
    facts: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None


@dataclass
class AnalysisState:
    target_path: str
    sha256: str
    size: int
    format: str = "Unknown"
    architecture: str = "Unknown"
    entry_point: Any = None
    facts: Dict[str, Any] = field(default_factory=dict)
    observations: List[str] = field(default_factory=list)
    unresolved_questions: List[str] = field(default_factory=list)
    completed_commands: List[str] = field(default_factory=list)
    failed_commands: List[str] = field(default_factory=list)
    results: List[CommandResult] = field(default_factory=list)
    objective: str = "general"
    investigation_target_rank: Optional[int] = None
    investigation_max_iterations: int = 3

    def has(self, *facts: str) -> bool:
        return all(name in self.facts for name in facts)

    def add_facts(self, values: Dict[str, Any]) -> None:
        for key, value in values.items():
            self.facts[key] = value

    def context_packet(self) -> str:
        meta = self.facts.get("metadata", {})
        imports = list(meta.get("imported_symbols", []) or [])
        sections = list(meta.get("sections", []) or [])
        caps = self.facts.get("capabilities", [])
        lines = [
            "TARGET",
            f"- path: {self.target_path}",
            f"- sha256: {self.sha256}",
            f"- size: {self.size} bytes",
            f"- objective: {self.objective}",
            f"- format: {self.format}",
            f"- architecture: {self.architecture}",
            f"- entry: {self.entry_point}",
            "EXECUTABLE REGIONS",
        ]
        for sec in sections:
            if sec.get("executable"):
                lines.append(
                    f"- {sec.get('name', '?')} {sec.get('virtual_address', '?')} "
                    f"size={sec.get('virtual_size', sec.get('raw_size', '?'))}"
                )
        lines += [
            "KNOWN FUNCTIONS",
            f"- count: {len(self.facts.get('functions', []))}",
            "IMPORTS OF INTEREST",
        ]
        for name in imports[:25]:
            lines.append(f"- {name}")
        lines += ["BEHAVIORAL CAPABILITIES"]
        for cap in caps[:20]:
            lines.append(
                f"- {cap.get('name', cap.get('capability_id', '?'))} "
                f"[{cap.get('severity', 'INFO')}]"
            )
        targets = self.facts.get("analysis_targets", [])
        lines += ["PRIORITIZED FUNCTIONS"]
        for target in targets[:12]:
            lines.append(
                f"- {target.get('name')} @ {target.get('addr')} "
                f"score={target.get('score')} reason={'; '.join(target.get('reasons', []))}"
            )
        analyses = self.facts.get("function_analyses", [])
        lines += ["DEEP ANALYSIS"]
        for analysis in analyses[:12]:
            lines.append(
                f"- {analysis.get('name')} @ {analysis.get('addr')} "
                f"instructions={analysis.get('instruction_count', 0)} "
                f"cfg_blocks={analysis.get('cfg_blocks', 0)}"
            )
        lines += ["INTRA-PROCEDURAL REGISTER DATAFLOW"]
        for analysis in analyses[:12]:
            flow = analysis.get("register_dataflow", {})
            if flow:
                lines.append(
                    f"- {analysis.get('name')}: {flow.get('chain_count', 0)} "
                    "linear-order register def-use observations"
                )
                for chain in flow.get("chains", [])[:2]:
                    lines.append(
                        f"  {chain.get('register')}: {chain.get('definition_va')} "
                        f"({chain.get('definition_mnemonic')}) -> {chain.get('use_va')} "
                        f"({chain.get('use_mnemonic')}) [heuristic]"
                    )
        lines += ["CFG-AWARE REACHING DEFINITIONS"]
        for analysis in analyses[:12]:
            flow = analysis.get("cfg_register_dataflow", {})
            if flow:
                lines.append(
                    f"- {analysis.get('name')}: {flow.get('chain_count', 0)} "
                    f"reaching-definition observations across {flow.get('reachable_blocks', 0)} "
                    f"reachable blocks; converged={flow.get('converged', False)}"
                )
                for chain in flow.get("chains", [])[:3]:
                    lines.append(
                        f"  {chain.get('register')}: {chain.get('definition_va')} -> "
                        f"{chain.get('use_va')} [block {chain.get('block')}, heuristic]"
                    )
        lines += ["CFG-AWARE STACK-SLOT DATAFLOW"]
        for analysis in analyses[:12]:
            flow = analysis.get("cfg_stack_dataflow", {})
            if flow:
                lines.append(
                    f"- {analysis.get('name')}: {flow.get('chain_count', 0)} "
                    f"stack-slot def-use observations across {flow.get('reachable_blocks', 0)} "
                    f"reachable blocks; converged={flow.get('converged', False)}"
                )
                for chain in flow.get("chains", [])[:3]:
                    lines.append(
                        f"  {chain.get('slot')}: {chain.get('definition_va')} -> "
                        f"{chain.get('use_va')} [block {chain.get('block')}, heuristic]"
                    )

        lines += ["MEMORY API / BOUNDS TRIAGE"]
        for analysis in analyses[:12]:
            triage = analysis.get("memory_api_call_sites", {})
            for call_site in triage.get("call_sites", [])[:5]:
                lines.append(
                    f"- {analysis.get('name')} @ {call_site.get('call_va')}: "
                    f"{call_site.get('api')} ({call_site.get('kind')}); "
                    f"length={call_site.get('constant_length')}; {call_site.get('triage')}"
                )

        lines += ["OBJECT CAPACITY CORRELATION"]
        for analysis in analyses[:12]:
            capacity = analysis.get("object_capacity_correlation", {})
            for item in capacity.get("correlations", [])[:5]:
                lines.append(
                    f"- {analysis.get('name')} @ {item.get('call_va')}: "
                    f"{item.get('api')} status={item.get('status')}; "
                    f"capacity={item.get('capacity')}; length={item.get('copy_length')}; "
                    f"{item.get('triage')}"
                )

        graph = self.facts.get("evidence_graph", {})
        if graph:
            lines += ["STATIC EVIDENCE GRAPH"]
            lines.append(
                f"- nodes: {graph.get('node_count', 0)}; edges: {graph.get('edge_count', 0)}; "
                f"functions={graph.get('node_counts', {}).get('function', 0)}; "
                f"instructions={graph.get('node_counts', {}).get('instruction', 0)}; "
                f"objects={graph.get('node_counts', {}).get('object', 0)}; "
                f"apis={graph.get('node_counts', {}).get('api', 0)}"
            )
            for edge in graph.get("edges", [])[:12]:
                lines.append(
                    f"- {edge.get('source')} -[{edge.get('kind')}]-> {edge.get('target')} "
                    f"[{edge.get('confidence', 'unknown')}]"
                )

        evidence_queries = self.facts.get("evidence_queries", {})
        if evidence_queries:
            lines += ["EVIDENCE GRAPH QUERIES"]
            lines.append(
                f"- object→API paths: {evidence_queries.get('summary', {}).get('object_api_paths', 0)}; "
                f"alias chains: {evidence_queries.get('summary', {}).get('alias_chains', 0)}"
            )
            for item in evidence_queries.get("object_api_paths", [])[:8]:
                lines.append(
                    f"- {' -> '.join(item.get('path', []))} "
                    f"[{item.get('confidence', 'unknown')}]"
                )

        investigation_targets = self.facts.get("investigation_targets", {})
        if investigation_targets:
            lines += ["INVESTIGATION QUEUE"]
            lines.append(
                f"- candidates: {investigation_targets.get('summary', {}).get('candidate_count', 0)}; "
                f"returned: {investigation_targets.get('summary', {}).get('returned_count', 0)}"
            )
            for item in investigation_targets.get("targets", [])[:10]:
                lines.append(
                    f"- #{item.get('rank')}: {item.get('kind')} score={item.get('score')} "
                    f"{' -> '.join(item.get('path', []))} [{item.get('confidence', 'unknown')}]"
                )

        investigation_strategy = self.facts.get("investigation_strategy", {})
        if investigation_strategy:
            lines += ["INVESTIGATION STRATEGY"]
            lines.append(
                f"- status: {investigation_strategy.get('status')}; "
                f"target=#{investigation_strategy.get('target_rank')}; "
                f"gaps={investigation_strategy.get('evidence_gap_count', 0)}"
            )
            for gap in investigation_strategy.get("evidence_gaps", [])[:6]:
                lines.append(f"- gap: {gap}")
            for strategy in investigation_strategy.get("strategies", [])[:5]:
                lines.append(
                    f"- {strategy.get('strategy_id')}: "
                    f"{strategy.get('reason')} "
                    f"[commands={','.join(strategy.get('analysis_commands', []))}]"
                )

        strategy_execution = self.facts.get("strategy_execution", {})
        if strategy_execution:
            lines += ["STRATEGY EXECUTION"]
            lines.append(
                f"- status: {strategy_execution.get('status')}; "
                f"strategy={strategy_execution.get('strategy_id')}; "
                f"evidence_changed={strategy_execution.get('evidence_changed', False)}"
            )
            for action in strategy_execution.get("actions", [])[:5]:
                lines.append(f"- action: {action.get('action')}")
            for command in strategy_execution.get("refreshed_commands", [])[:10]:
                lines.append(f"- refreshed: {command}")
            for command in strategy_execution.get("skipped_commands", [])[:10]:
                lines.append(f"- skipped: {command}")

        investigation_iteration = self.facts.get("investigation_iteration", {})
        if investigation_iteration:
            lines += ["INVESTIGATION ITERATION"]
            lines.append(
                f"- status: {investigation_iteration.get('status')}; "
                f"executions={investigation_iteration.get('iteration_count', 0)}/"
                f"{investigation_iteration.get('max_iterations', 0)}; "
                f"stop={investigation_iteration.get('stop_reason')}; "
                f"final_rank={investigation_iteration.get('final_target_rank')}"
            )
            lines.append(
                f"- retained execution records: {investigation_iteration.get('execution_history_count', 0)}; "
                f"final target id={investigation_iteration.get('final_target_id')}"
            )
            for item in investigation_iteration.get("execution_history", [])[:6]:
                delta = item.get("evidence_delta", {}) or {}
                changed_domains = ",".join(
                    key for key, value in delta.items() if value.get("changed")
                ) or "none"
                lines.append(
                    f"- {item.get('phase')} cycle {item.get('cycle')}: "
                    f"strategy={item.get('strategy_id')}; target={item.get('target_id')}; "
                    f"status={item.get('status')}; changed={changed_domains}"
                )
            for strategy_id in investigation_iteration.get("pending_strategy_ids", [])[:5]:
                lines.append(f"- pending strategy: {strategy_id}")

        investigation_focus = self.facts.get("investigation_focus", {})
        if investigation_focus:
            lines += ["SELECTED INVESTIGATION DETAIL"]
            lines.append(
                f"- status: {investigation_focus.get('status')}; "
                f"nodes: {len(investigation_focus.get('nodes', []))}; "
                f"edges: {len(investigation_focus.get('edges', []))}"
            )
            selected = investigation_focus.get("selected_target") or {}
            if selected:
                lines.append(
                    f"- target: #{selected.get('rank')} {selected.get('kind')} "
                    f"score={selected.get('score')} {' -> '.join(selected.get('path', []))}"
                )
            for edge in investigation_focus.get("edges", [])[:10]:
                lines.append(
                    f"- {edge.get('source')} -[{edge.get('kind')}]-> {edge.get('target')} "
                    f"[{edge.get('confidence', 'unknown')}]"
                )

        relationship_summary = self.facts.get("relationship_summary", {})
        if relationship_summary:
            lines += ["INTERPROCEDURAL EVIDENCE"]
            lines.append(
                f"- call edges: {relationship_summary.get('call_relationships', 0)} "
                f"(internal={relationship_summary.get('internal_call_edges', 0)})"
            )
            lines.append(
                f"- candidate source-to-sink paths: {relationship_summary.get('candidate_paths', 0)}"
            )
            for path in self.facts.get("source_sink_paths", [])[:8]:
                lines.append(
                    f"- {path.get('source_function')} -> {path.get('sink_function')} "
                    f"via {' -> '.join(path.get('function_path', []))} "
                    f"[{path.get('confidence', 'unknown')}]"
                )
        lines += ["OBSERVATIONS"]
        lines.extend(f"- {x}" for x in self.observations[-20:])
        lines += ["UNRESOLVED QUESTIONS"]
        lines.extend(f"- {x}" for x in self.unresolved_questions[-20:])
        lines += ["COMPLETED COMMANDS"]
        lines.extend(f"- {x}" for x in self.completed_commands)
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_path": self.target_path,
            "sha256": self.sha256,
            "size": self.size,
            "objective": self.objective,
            "investigation_target_rank": self.investigation_target_rank,
            "investigation_max_iterations": self.investigation_max_iterations,
            "format": self.format,
            "architecture": self.architecture,
            "entry_point": self.entry_point,
            "facts": self.facts,
            "observations": self.observations,
            "unresolved_questions": self.unresolved_questions,
            "completed_commands": self.completed_commands,
            "failed_commands": self.failed_commands,
            "results": [asdict(r) for r in self.results],
            "context_packet": self.context_packet(),
        }


class AnalysisCommandRegistry:
    """Registry of deterministic analysis actions and their fact dependencies."""

    def __init__(self) -> None:
        self._commands: Dict[str, AnalysisCommand] = {}
        self._register_defaults()

    def register(self, command: AnalysisCommand) -> None:
        if command.command_id in self._commands:
            raise ValueError(f"Duplicate analysis command: {command.command_id}")
        if command.runner is None:
            raise ValueError(f"Command {command.command_id} has no runner")
        self._commands[command.command_id] = command

    def get(self, command_id: str) -> AnalysisCommand:
        return self._commands[command_id]

    def list(self) -> List[Analys