"""
Phase 8: Automated Reverse-Engineering Analysis Orchestrator.

This module is intentionally deterministic: structured facts are the source of truth.
A planner selects the next registered command from dependencies, target facts, and
unresolved questions. No LLM output is allowed to mutate execution policy directly.
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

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

    def list(self) -> List[AnalysisCommand]:
        return list(self._commands.values())

    def runnable(self, state: AnalysisState) -> List[AnalysisCommand]:
        return [
            c for c in self._commands.values()
            if c.command_id not in state.completed_commands
            and c.command_id not in state.failed_commands
            and state.has(*c.requires)
        ]

    def _register_defaults(self) -> None:
        self.register(AnalysisCommand(
            "identify_binary",
            "Identify format, architecture, entry point, sections, imports and exports.",
            produces={"metadata"},
            runner=self._identify_binary,
        ))
        self.register(AnalysisCommand(
            "extract_strings",
            "Extract and categorize embedded strings.",
            requires={"metadata"},
            produces={"strings"},
            runner=self._extract_strings,
        ))
        self.register(AnalysisCommand(
            "index_functions",
            "Recover whole-binary functions and boundaries.",
            requires={"metadata"},
            produces={"functions"},
            runner=self._index_functions,
        ))
        self.register(AnalysisCommand(
            "detect_capabilities",
            "Correlate imports and strings into behavioral capabilities.",
            requires={"metadata", "strings"},
            produces={"capabilities"},
            runner=self._detect_capabilities,
        ))
        self.register(AnalysisCommand(
            "extract_xrefs",
            "Resolve direct control-flow and RIP-relative cross-references.",
            requires={"metadata", "functions"},
            produces={"xrefs"},
            runner=self._extract_xrefs,
        ))
        self.register(AnalysisCommand(
            "build_context",
            "Recompute the analyst context packet from accumulated facts.",
            requires={"metadata", "strings", "functions", "capabilities", "xrefs"},
            produces={"context"},
            runner=self._build_context,
        ))
        self.register(AnalysisCommand(
            "build_dossier",
            "Generate the final unified binary intelligence dossier.",
            requires={"metadata", "strings", "functions", "capabilities", "xrefs"},
            produces={"dossier"},
            runner=self._build_dossier,
        ))

    @staticmethod
    def _identify_binary(state: AnalysisState) -> Dict[str, Any]:
        with open(state.target_path, "rb") as fh:
            data = fh.read()
        corr = CorrelationEngine()
        fmt = corr.identify_format(data)
        engine = BinaryIntelEngine(data, filepath=state.target_path)
        metadata = dict(engine.metadata)
        metadata["detected_format"] = fmt
        state.format = fmt
        state.architecture = str(metadata.get("architecture", "Unknown"))
        state.entry_point = metadata.get("entry_point")
        return {"metadata": metadata}

    @staticmethod
    def _extract_strings(state: AnalysisState) -> Dict[str, Any]:
        with open(state.target_path, "rb") as fh:
            data = fh.read()
        strings = BinaryIntelEngine.extract_strings_from_bytes(data, min_len=4)
        count = sum(len(v) for v in strings.values())
        state.observations.append(f"Extracted {count} categorized strings.")
        return {"strings": strings}

    @staticmethod
    def _index_functions(state: AnalysisState) -> Dict[str, Any]:
        with open(state.target_path, "rb") as fh:
            data = fh.read()
        indexer = WholeBinaryFunctionIndexer(data, state.facts["metadata"])
        functions = [asdict(fn) for fn in indexer.discover_all_functions()]
        state.observations.append(f"Indexed {len(functions)} functions.")
        return {"functions": functions}

    @staticmethod
    def _detect_capabilities(state: AnalysisState) -> Dict[str, Any]:
        with open(state.target_path, "rb") as fh:
            data = fh.read()
        caps = [asdict(x) for x in BinaryIntelEngine(data, filepath=state.target_path).detect_capabilities()]
        for cap in caps:
            state.observations.append(
                f"Capability: {cap.get('name', cap.get('capability_id'))} "
                f"({cap.get('severity', 'INFO')})."
            )
        return {"capabilities": caps}

    @staticmethod
    def _extract_xrefs(state: AnalysisState) -> Dict[str, Any]:
        with open(state.target_path, "rb") as fh:
            data = fh.read()
        xrefs = [
            asdict(x)
            for x in BinaryIntelEngine(data, filepath=state.target_path).extract_all_xrefs(max_xrefs=256)
        ]
        state.observations.append(f"Resolved {len(xrefs)} static cross-references.")
        return {"xrefs": xrefs}

    @staticmethod
    def _build_context(state: AnalysisState) -> Dict[str, Any]:
        return {"context": state.context_packet()}

    @staticmethod
    def _build_dossier(state: AnalysisState) -> Dict[str, Any]:
        with open(state.target_path, "rb") as fh:
            data = fh.read()
        dossier = BinaryIntelEngine(data, filepath=state.target_path).get_full_dossier()
        return {"dossier": dossier}


class AnalysisPlanner:
    """Dependency-aware planner. It never invents a command outside the registry."""

    def __init__(self, registry: Optional[AnalysisCommandRegistry] = None) -> None:
        self.registry = registry or AnalysisCommandRegistry()

    def next_command(self, state: AnalysisState) -> Optional[AnalysisCommand]:
        runnable = self.registry.runnable(state)
        if not runnable:
            return None

        # Deterministic priority: establish facts first, then correlations, then
        # context/dossier. This is the RE equivalent of Zenmap's scan progression.
        priority = {
            "identify_binary": 10,
            "extract_strings": 20,
            "index_functions": 30,
            "detect_capabilities": 40,
            "extract_xrefs": 50,
            "build_context": 60,
            "build_dossier": 70,
        }
        return min(runnable, key=lambda c: priority.get(c.command_id, 1000))

    def plan(self, state: AnalysisState, max_steps: int = 100) -> List[str]:
        planned: List[str] = []
        simulated_commands = set(state.completed_commands)
        simulated_facts = set(state.facts.keys())
        priority = {
            "identify_binary": 10, "extract_strings": 20, "index_functions": 30,
            "detect_capabilities": 40, "extract_xrefs": 50,
            "build_context": 60, "build_dossier": 70,
        }
        for _ in range(max_steps):
            candidates = [
                c for c in self.registry.list()
                if c.command_id not in simulated_commands
                and c.requires.issubset(simulated_facts)
            ]
            if not candidates:
                break
            cmd = min(candidates, key=lambda c: priority.get(c.command_id, 1000))
            planned.append(cmd.command_id)
            simulated_commands.add(cmd.command_id)
            simulated_facts.update(cmd.produces)
        return planned


class AnalysisOrchestrator:
    """Stateful execution loop: command -> result -> state update -> re-plan."""

    def __init__(
        self,
        target_path: str,
        registry: Optional[AnalysisCommandRegistry] = None,
        planner: Optional[AnalysisPlanner] = None,
    ) -> None:
        target_path = os.path.abspath(target_path)
        if not os.path.isfile(target_path):
            raise FileNotFoundError(f"Artifact not found: {target_path}")
        with open(target_path, "rb") as fh:
            data = fh.read()
        self.state = AnalysisState(
            target_path=target_path,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
        )
        self.registry = registry or AnalysisCommandRegistry()
        self.planner = planner or AnalysisPlanner(self.registry)

    def run(self, max_steps: int = 100) -> AnalysisState:
        steps = 0
        while steps < max_steps:
            command = self.planner.next_command(self.state)
            if command is None:
                break
            started = time.time()
            try:
                facts = command.runner(self.state)  # type: ignore[misc]
                self.state.add_facts(facts)
                for fact in command.produces:
                    if fact not in self.state.facts:
                        raise RuntimeError(
                            f"Command {command.command_id} declared fact {fact} but did not produce it"
                        )
                self.state.completed_commands.append(command.command_id)
                status = "COMPLETED"
                error = None
            except Exception as exc:
                status = "FAILED"
                error = str(exc)
                self.state.failed_commands.append(command.command_id)
                facts = {}
            finished = time.time()
            self.state.results.append(CommandResult(
                command_id=command.command_id,
                status=status,
                started_at=started,
                finished_at=finished,
                duration_ms=round((finished - started) * 1000.0, 3),
                produced=sorted(facts.keys()),
                facts=facts,
                error=error,
            ))
            steps += 1
            if status == "FAILED":
                break
        if not self.state.has("context"):
            self.state.facts["context"] = self.state.context_packet()
        return self.state
