"""Evidence provenance, correlation and conservative hypothesis assessment.

This module is deliberately read-only with respect to analyzed targets.
It enriches an existing JSON investigation report and never executes samples.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any


STOP_WORDS = {
    "about", "after", "also", "and", "are", "been", "before", "being",
    "between", "could", "does", "during", "each", "from", "have", "into",
    "more", "other", "over", "same", "should", "some", "such", "than",
    "that", "their", "them", "then", "there", "these", "they", "this",
    "through", "under", "using", "very", "were", "what", "when", "where",
    "which", "while", "with", "would", "function", "analysis", "evidence",
    "candidate", "potential", "investigation", "hypothesis",
}

POSITIVE = {"supports", "support", "positive", "confirmed", "present"}
NEGATIVE = {"refutes", "refute", "negative", "disproves", "absent"}
NEUTRAL = {"neutral", "unknown", "inconclusive", "unverified"}


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value)


def _tokens(value: Any) -> set[str]:
    words = re.findall(r"[a-zA-Z][a-zA-Z0-9_]{2,}", _text(value).lower())
    return {w for w in words if w not in STOP_WORDS}


def _stable_id(prefix: str, value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, default=str).encode()
    return prefix + "_" + hashlib.sha256(raw).hexdigest()[:16]


def _first(item: dict, *keys: str) -> Any:
    for key in keys:
        value = item.get(key)
        if value is not None and value != "":
            return value
    return None


def _walk(value: Any, path: str = "$"):
    if isinstance(value, dict):
        yield path, value
        for key, child in value.items():
            yield from _walk(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk(child, f"{path}[{index}]")


def _normalize_polarity(value: Any) -> str:
    value = _text(value).strip().lower().replace("_", "-")
    if value in POSITIVE:
        return "supports"
    if value in NEGATIVE:
        return "refutes"
    if value in NEUTRAL:
        return "neutral"
    return "unspecified"


def _normalize_evidence(item: dict, path: str) -> dict | None:
    description = _first(
        item, "text", "content", "description", "summary",
        "statement", "detail"
    )
    if description is None:
        candidate = item.get("evidence")
        if isinstance(candidate, str):
            description = candidate
    if not description:
        return None

    function = _first(item, "function", "function_name", "function_id")
    address = _first(item, "address", "virtual_address", "va", "offset")
    artifact = _first(item, "artifact", "source_file", "file", "binary")
    source = _first(item, "source", "source_type", "operation", "command")

    provenance = {
        "report_path": path,
        "function": _text(function) if function is not None else None,
        "address": _text(address) if address is not None else None,
        "artifact": _text(artifact) if artifact is not None else None,
        "source": _text(source) if source is not None else None,
    }

    supplied_id = _first(item, "id", "evidence_id", "node_id", "ref")
    polarity = _normalize_polarity(
        _first(item, "polarity", "stance", "verdict", "assessment")
    )
    record = {
        "id": _text(supplied_id) if supplied_id else _stable_id(
            "ev", {"description": _text(description), "provenance": provenance}
        ),
        "description": _text(description),
        "provenance": provenance,
        "polarity": polarity,
        "tokens": sorted(_tokens(description)),
    }
    return record


def _extract_evidence(report: dict) -> list[dict]:
    records = {}
    for path, item in _walk(report):
        record = _normalize_evidence(item, path)
        if record:
            records.setdefault(record["id"], record)
    return list(records.values())


def _extract_hypotheses(report: dict) -> list[dict]:
    found = {}
    for path, item in _walk(report):
        title = _first(item, "hypothesis", "claim", "title")
        if not title:
            continue
        if not any(k in item for k in (
            "confidence", "status", "evidence_refs", "supporting_evidence",
            "refuting_evidence", "evidence_source_trace"
        )):
            continue

        refs = []
        for key in (
            "evidence_refs", "supporting_evidence", "refuting_evidence",
            "evidence_ids"
        ):
            value = item.get(key, [])
            if isinstance(value, list):
                refs.extend(_text(x.get("id", x.get("evidence_id", "")))
                            if isinstance(x, dict) else _text(x) for x in value)
            elif isinstance(value, str):
                refs.append(value)

        record = {
            "id": _text(_first(item, "id", "hypothesis_id")) or
                  _stable_id("hyp", {"title": _text(title), "path": path}),
            "claim": _text(title),
            "original_confidence": item.get("confidence"),
            "explicit_evidence_refs": sorted(set(x for x in refs if x)),
            "source_path": path,
        }
        found.setdefault(record["id"], record)
    return list(found.values())


def _source_key(record: dict) -> str:
    p = record["provenance"]
    return "|".join([
        p.get("artifact") or "unknown-artifact",
        p.get("function") or "unknown-function",
        p.get("source") or "unknown-source",
    ])


def _quality_weight(record: dict) -> float:
    p = record["provenance"]
    score = 0.25
    if p.get("function"):
        score += 0.20
    if p.get("address"):
        score += 0.20
    if p.get("artifact"):
        score += 0.15
    if p.get("source"):
        score += 0.10
    if len(record["description"]) >= 40:
        score += 0.10
    return min(score, 0.90)


def _correlate(records: list[dict]) -> list[dict]:
    links = []
    for i, left in enumerate(records):
        lt = set(left["tokens"])
        if len(lt) < 3:
            continue
        for right in records[i + 1:]:
            if left["id"] == right["id"]:
                continue
            lf = left["provenance"].get("function")
            rf = right["provenance"].get("function")
            if not lf or not rf or lf == rf:
                continue
            rt = set(right["tokens"])
            if len(rt) < 3:
                continue
            shared = sorted(lt & rt)
            union = lt | rt
            similarity = len(shared) / max(len(union), 1)
            if len(shared) >= 3 and similarity >= 0.20:
                links.append({
                    "left_evidence_id": left["id"],
                    "right_evidence_id": right["id"],
                    "functions": [lf, rf],
                    "shared_terms": shared[:20],
                    "jaccard_similarity": round(similarity, 4),
                    "interpretation": (
                        "Lexical correlation candidate; requires analyst validation."
                    ),
                })
    return links


def _assess_hypothesis(hypothesis: dict, evidence_by_id: dict) -> dict:
    refs = hypothesis["explicit_evidence_refs"]
    linked = [evidence_by_id[x] for x in refs if x in evidence_by_id]

    supporting = [e for e in linked if e["polarity"] == "supports"]
    refuting = [e for e in linked if e["polarity"] == "refutes"]
    neutral = [e for e in linked if e["polarity"] in ("neutral", "unspecified")]

    support_sources = {_source_key(e) for e in supporting}
    refute_sources = {_source_key(e) for e in refuting}

    if supporting and refuting:
        status = "inconclusive"
        reason = "Conflicting explicitly linked supporting and refuting evidence."
    elif len(support_sources) >= 2:
        status = "supported"
        reason = "At least two distinct provenance sources explicitly support the claim."
    elif len(refute_sources) >= 2:
        status = "refuted"
        reason = "At least two distinct provenance sources explicitly refute the claim."
    elif linked:
        status = "inconclusive"
        reason = "Evidence is linked, but polarity or independent corroboration is insufficient."
    else:
        status = "proposed"
        reason = "No explicit evidence references were available for this hypothesis."

    support_strength = 1.0
    for item in supporting:
        support_strength *= 1.0 - _quality_weight(item)
    support_strength = 1.0 - support_strength

    refute_strength = 1.0
    for item in refuting:
        refute_strength *= 1.0 - _quality_weight(item)
    refute_strength = 1.0 - refute_strength

    calibrated = abs(support_strength - refute_strength)
    if status in ("proposed", "inconclusive"):
        calibrated = min(calibrated, 0.49)
    else:
        calibrated = min(calibrated, 0.90)

    return {
        "hypothesis_id": hypothesis["id"],
        "claim": hypothesis["claim"],
        "status": status,
        "reason": reason,
        "original_heuristic_confidence": hypothesis["original_confidence"],
        "calibrated_evidence_confidence": round(calibrated, 4),
        "supporting_evidence_ids": [e["id"] for e in supporting],
        "refuting_evidence_ids": [e["id"] for e in refuting],
        "neutral_or_unspecified_evidence_ids": [e["id"] for e in neutral],
        "independent_support_sources": len(support_sources),
        "independent_refutation_sources": len(refute_sources),
        "limitations": [
            "Only explicitly linked evidence with explicit polarity affects adjudication.",
            "Lexical correlation does not establish causality or vulnerability.",
            "Confidence is an evidence-strength heuristic, not a probability.",
        ],
    }


def enrich_report(report: dict) -> dict:
    if not isinstance(report, dict):
        raise TypeError("Input report must be a JSON object.")

    evidence = _extract_evidence(report)
    hypotheses = _extract_hypotheses(report)
    evidence_by_id = {item["id"]: item for item in evidence}

    assessments = [
        _assess_hypothesis(item, evidence_by_id) for item in hypotheses
    ]
    correlations = _correlate(evidence)

    security = report.get("security")
    integrity_value = (
        security.get("target_integrity_verified")
        if isinstance(security, dict)
        else None
    )
    target_integrity = (
        integrity_value if isinstance(integrity_value, bool) else None
    )

    counts = defaultdict(int)
    for item in assessments:
        counts[item["status"]] += 1

    return {
        "schema_version": "1.0",
        "source_report_summary": {
            "execution_status": report.get("execution_status"),
            "objective": report.get("objective"),
            "target_integrity": target_integrity,
            "hypothesis_extraction_status": (
                "extracted" if hypotheses else "none_found_in_source_report"
            ),
        },
        "evidence": evidence,
        "evidence_count": len(evidence),
        "cross_function_correlations": correlations,
        "correlation_count": len(correlations),
        "hypothesis_assessments": assessments,
        "hypothesis_count": len(assessments),
        "hypothesis_status_counts": dict(sorted(counts.items())),
        "assessment_policy": {
            "supported_or_refuted_requires": (
                "At least two distinct provenance sources with explicit polarity."
            ),
            "conflicting_evidence": "inconclusive",
            "missing_explicit_links": "proposed",
            "automatic_vulnerability_confirmation": False,
            "dynamic_execution": False,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Correlate evidence and assess hypotheses in a JSON report."
    )
    parser.add_argument("--input", required=True, help="Existing Phase D JSON report")
    parser.add_argument("--output", required=True, help="Enriched report destination")
    args = parser.parse_args()

    source = Path(args.input)
    destination = Path(args.output)
    if not source.is_file():
        parser.error(f"Input report does not exist: {source}")

    report = json.loads(source.read_text(encoding="utf-8"))
    enriched = enrich_report(report)

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(
        json.dumps(enriched, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(destination)

    print(json.dumps({
        "status": "completed",
        "input": str(source),
        "output": str(destination),
        "evidence_count": enriched["evidence_count"],
        "correlation_count": enriched["correlation_count"],
        "hypothesis_count": enriched["hypothesis_count"],
        "hypothesis_status_counts": enriched["hypothesis_status_counts"],
        "dynamic_execution": False,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
