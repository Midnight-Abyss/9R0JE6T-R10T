"""Deterministic, static-only generation of traceable investigation candidates.

Only explicit source-to-sink path records are eligible for candidate generation.
Generic call-graph reachability, API names, strings, and lexical correlations
are not treated as evidence of data flow or vulnerability.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "1.0"


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _stable_id(prefix: str, value: Any) -> str:
    digest = hashlib.sha256(_canonical(value)).hexdigest()[:24]
    return f"{prefix}_{digest}"


def _text(value: Any) -> str | None:
    if isinstance(value, str):
        value = value.strip()
        return value or None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return None


def _first_text(record: dict, *keys: str) -> str | None:
    for key in keys:
        value = _text(record.get(key))
        if value:
            return value
    return None


def _path_description(record: dict, source: str, sink: str) -> str:
    supplied = _first_text(
        record, "evidence", "description", "summary", "detail", "analysis"
    )
    path = record.get("path", record.get("call_chain", record.get("functions")))
    path_text = None

    if isinstance(path, list):
        values = [_text(item) for item in path]
        values = [item for item in values if item]
        if values:
            path_text = " -> ".join(values)

    parts = [f"Static analysis reported a source-to-sink path from {source} to {sink}."]
    if path_text:
        parts.append(f"Reported path: {path_text}.")
    if supplied:
        parts.append(f"Analyzer evidence: {supplied}")
    return " ".join(parts)


def _facts(report: dict) -> dict:
    execution = report.get("execution")
    if not isinstance(execution, dict):
        return {}
    facts = execution.get("facts")
    return facts if isinstance(facts, dict) else {}


def _explicit_paths(facts: dict) -> list[dict]:
    paths = facts.get("semantic_source_sink_paths")
    if not isinstance(paths, list):
        paths = facts.get("source_sink_paths")
    if not isinstance(paths, list):
        return []
    return [item for item in paths if isinstance(item, dict)
        and item.get("evidence_level") == "instruction_level_def_use"
        and item.get("dataflow_status") == "must_reach"
        and isinstance(item.get("evidence_refs"), list)
        and len(item["evidence_refs"]) >= 2
        and item.get("confidence_score") is not None]


def _normalize_path(record: dict) -> dict | None:
    source = _first_text(
        record, "source", "source_api", "source_name", "source_function"
    )
    sink = _first_text(
        record, "sink", "sink_api", "sink_name", "sink_function"
    )
    if not source or not sink:
        return None

    if source.casefold() == sink.casefold():
        return None

    function = _first_text(
        record, "function", "function_name", "caller", "containing_function"
    )
    address = _first_text(
        record, "address", "virtual_address", "va", "source_address"
    )
    artifact = _first_text(
        record, "artifact", "source_file", "binary", "file"
    )

    description = _path_description(record, source, sink)
    upstream_refs = record.get("evidence_refs", [])
    if not isinstance(upstream_refs, list):
        upstream_refs = []
    upstream_refs = sorted({item for item in upstream_refs if isinstance(item, str) and item.strip()})

    evidence_payload = {
        "source": source,
        "sink": sink,
        "function": function,
        "address": address,
        "artifact": artifact,
        "description": description,
        "upstream_evidence_refs": upstream_refs,
        "evidence_level": record.get("evidence_level"),
        "dataflow_status": record.get("dataflow_status"),
    }
    evidence_id = _stable_id("ev_phaseg", evidence_payload)

    evidence = {
        "id": evidence_id,
        "description": description,
        "function": function,
        "address": address,
        "artifact": artifact,
        "source": "phase_g_explicit_source_sink_path",
        "polarity": "unspecified",
        "upstream_evidence_refs": upstream_refs,
        "evidence_level": record.get("evidence_level"),
        "dataflow_status": record.get("dataflow_status"),
        "confidence_score": record.get("confidence_score"),
        "cwe": record.get("cwe"),
        "vulnerability_class": record.get("vulnerability_class"),
    }

    claim = (
        f"Investigate whether data originating at {source} can reach "
        f"{sink} without adequate validation or control."
    )

    falsification = [
        "The reported source-to-sink relationship cannot be reproduced "
        "from the underlying analysis evidence.",
        "The source value cannot influence the sink argument or relevant state.",
        "An effective validation, sanitization, or control boundary prevents "
        "the suspected flow.",
    ]

    limitations = [
        "A reported source-to-sink path is a candidate for investigation, "
        "not proof of exploitable data flow.",
        "Static path reporting may be incomplete or imprecise.",
        "No exploitability, reachability under runtime conditions, or "
        "vulnerability severity is established.",
        "Dynamic execution was not performed.",
    ]

    hypothesis_payload = {
        "source": source,
        "sink": sink,
        "function": function,
        "address": address,
        "evidence_id": evidence_id,
    }

    hypothesis = {
        "id": _stable_id("hyp_phaseg", hypothesis_payload),
        "claim": claim,
        "confidence": None,
        "status": "proposed",
        "evidence_refs": [evidence_id] + upstream_refs,
        "generation_method": "explicit_source_sink_path",
        "upstream_evidence_refs": upstream_refs,
        "cwe": record.get("cwe"),
        "vulnerability_class": record.get("vulnerability_class"),
        "analysis_confidence_score": record.get("confidence_score"),
        "candidate_type": "potential_unvalidated_data_flow",
        "source": source,
        "sink": sink,
        "falsification_conditions": falsification,
        "limitations": limitations,
    }

    return {"evidence": evidence, "hypothesis": hypothesis}


def generate_hypotheses(report: dict) -> dict:
    """Generate deterministic candidates from explicit static path records."""
    if not isinstance(report, dict):
        raise TypeError("Phase D report must be a JSON object")

    facts = _facts(report)
    evidence_by_id = {}
    hypotheses_by_id = {}
    rejected = 0

    for raw_path in _explicit_paths(facts):
        normalized = _normalize_path(raw_path)
        if normalized is None:
            rejected += 1
            continue

        evidence = normalized["evidence"]
        hypothesis = normalized["hypothesis"]

        evidence_by_id.setdefault(evidence["id"], evidence)
        hypotheses_by_id.setdefault(hypothesis["id"], hypothesis)

    evidence = sorted(
        evidence_by_id.values(), key=lambda item: item["id"]
    )
    hypotheses = sorted(
        hypotheses_by_id.values(), key=lambda item: item["id"]
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "generator": "static_evidence_hypothesis_generator",
        "generation_policy": {
            "eligible_input": "explicit_source_sink_paths",
            "generic_call_graph_is_dataflow": False,
            "api_name_alone_is_evidence": False,
            "lexical_similarity_is_evidence": False,
            "automatic_vulnerability_confirmation": False,
            "dynamic_execution": False,
            "target_modification": False,
            "candidate_status": "proposed",
        },
        "summary": {
            "input_path_count": len(_explicit_paths(facts)),
            "rejected_path_count": rejected,
            "evidence_count": len(evidence),
            "hypothesis_count": len(hypotheses),
        },
        "evidence": evidence,
        "hypotheses": hypotheses,
    }


def enrich_report(report: dict) -> dict:
    """Attach Phase G output without changing the original report sections."""
    result = dict(report)
    result["phase_g"] = generate_hypotheses(report)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate static investigation hypothesis candidates."
    )
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    source = Path(args.input)
    destination = Path(args.output)

    report = json.loads(source.read_text(encoding="utf-8"))
    enriched = enrich_report(report)

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(enriched, indent=2, sort_keys=True, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )

    summary = enriched["phase_g"]["summary"]
    print("Phase G status: completed")
    for key, value in summary.items():
        print(f"{key}: {value}")
    print(f"output: {destination}")
    print("dynamic_execution: false")
    print("vulnerability_confirmation: false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
