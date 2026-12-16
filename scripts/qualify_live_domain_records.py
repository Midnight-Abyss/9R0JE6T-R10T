#!/usr/bin/env python3
"""Validate live scientific/materials records and emit typed evidence rows.

No vulnerability labels are assigned. Records with unresolved source terms remain
license.status=unknown and cannot count toward the eligible real-world floor.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reverse_forge.live_domain_data import (
    jarvis_binary_payload,
    oqmd_binary_payload,
    oqmd_optimade_structure_payload,
    validate_live_domain_dataset,
)

DOI = "10.5281/zenodo.7540840"

SOURCE_NAMES = {
    "binary_stars": "Gaia DR3 SB1 / VizieR I/357/tbosb1",
    "binary_pulsars": "ATNF PSRCAT",
    "binary_alloys": "Materials/alloy data sources",
    "binary_compounds": "NIH PubChem PUG REST",
}


def canonical_payload(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_snapshot_path(manifest: dict, name: str) -> Path:
    snapshot = manifest.get("snapshots", {}).get(name)
    if not snapshot or not snapshot.get("path"):
        raise ValueError(f"snapshot_path_missing:{name}")
    return Path(snapshot["path"])


def parse_csv_payload(snapshot_path: Path, row_index: int) -> dict:
    with snapshot_path.open("r", encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if row_index < 0 or row_index >= len(rows):
        raise ValueError(f"csv_row_out_of_range:{row_index}")
    return {key: value for key, value in list(rows[row_index].items())[:24] if value not in (None, "")}


def pandas_csv_payload(snapshot_path: Path, row_index: int) -> dict:
    import pandas as pd

    frame = pd.read_csv(snapshot_path, dtype=str, keep_default_na=False)
    # pandas names an empty CSV header "Unnamed: 0"; stdlib csv keeps it as "".
    # Normalize this parser-specific label so both independent parsers compare the same source field.
    frame.columns = ["" if str(column).startswith("Unnamed:") else column for column in frame.columns]
    if row_index < 0 or row_index >= len(frame):
        raise ValueError(f"pandas_csv_row_out_of_range:{row_index}")
    row = frame.iloc[row_index].to_dict()
    return {key: value for key, value in list(row.items())[:24] if value not in (None, "")}


def independent_psrcat_payload(snapshot_path: Path, target_name: str) -> dict | None:
    """Independent line-state parser for a single ATNF PSRCAT record."""
    wanted = {
        "PSRJ", "PSRB", "BINARY", "A1", "PB", "ECC", "T0", "TASC",
        "OM", "P0", "F0", "F1", "DM", "RAJ", "DECJ",
    }
    current: dict[str, str] = {}

    def finish() -> dict | None:
        name = current.get("PSRJ") or current.get("PSRB")
        if name == target_name and current.get("BINARY"):
            return {key: current[key] for key in wanted if key in current}
        return None

    with snapshot_path.open("r", encoding="latin-1", errors="replace") as stream:
        for line in stream:
            if line.lstrip().startswith("@"):
                result = finish()
                if result is not None:
                    return result
                current = {}
                continue
            match = re.match(r"^\s*([A-Z][A-Z0-9_]*)\s+(\S+)", line)
            if match and match.group(1) in wanted:
                current.setdefault(match.group(1), match.group(2))
    return finish()


def oracle_checks_for(record: dict, manifest: dict, checked_at: str) -> list[dict]:
    import pandas as pd

    domain = record["domain"]
    snapshot_name = record["source_snapshot"]
    snapshot_path = source_snapshot_path(manifest, snapshot_name)
    checks = []

    if domain == "binary_alloys":
        if snapshot_name == "zenodo_7540840_binary_alloy.csv":
            row_index = int(record["record_id"].rsplit("-", 1)[1]) - 1
            csv_payload = parse_csv_payload(snapshot_path, row_index)
            pandas_payload = pandas_csv_payload(snapshot_path, row_index)
            agrees = csv_payload == record["payload"] == pandas_payload
            checks.append({
                "oracle": "pandas.read_csv",
                "oracle_version": pd.__version__,
                "outcome": "agree" if agrees else "disagree",
                "checked_at": checked_at,
                "details": f"Zenodo CSV row {row_index + 1}; pandas and stdlib csv payloads match={agrees}",
            })
        elif snapshot_name == "jarvis_dft_3d_v10.zip":
            with zipfile.ZipFile(snapshot_path) as archive:
                member = next((name for name in archive.namelist() if name.endswith(".json")), None)
                if member is None:
                    raise ValueError("jarvis_json_member_missing_in_oracle")
                source_rows = json.loads(archive.read(member).decode("utf-8"))
            frame = pd.json_normalize(source_rows)
            source_id = str(record["payload"]["source_record_id"])
            match = frame[frame["jid"].astype(str) == source_id]
            if match.empty:
                agrees = False
            else:
                row = match.iloc[0].to_dict()
                normalized = jarvis_binary_payload({
                    "jid": row.get("jid"),
                    "formula": row.get("formula"),
                    "atoms": {
                        "elements": row.get("atoms.elements", []),
                        "lattice_mat": row.get("atoms.lattice_mat"),
                        "coords": row.get("atoms.coords"),
                    },
                    "ehull": row.get("ehull"),
                    "formation_energy_peratom": row.get("formation_energy_peratom"),
                    "optb88vdw_bandgap": row.get("optb88vdw_bandgap"),
                    "spg": row.get("spg"),
                })
                agrees = normalized == record["payload"]
            checks.append({
                "oracle": "pandas.json_normalize",
                "oracle_version": pd.__version__,
                "outcome": "agree" if agrees else "disagree",
                "checked_at": checked_at,
                "details": f"JARVIS JID {source_id} independently selected and normalized={agrees}",
            })
        elif snapshot_name == "oqmd_binary_metallic.json":
            raw = json.loads(snapshot_path.read_text(encoding="utf-8"))
            source_rows = raw.get("data", [])
            frame = pd.json_normalize(source_rows)
            source_id = str(record["payload"]["source_record_id"])
            match = frame[frame["entry_id"].astype(str) == source_id]
            if match.empty:
                agrees = False
            else:
                normalized = oqmd_binary_payload(match.iloc[0].to_dict())
                if normalized is not None:
                    structure_snapshot = record["payload"].get("structure_snapshot")
                    structure_path = source_snapshot_path(manifest, structure_snapshot) if structure_snapshot else None
                    if structure_path is None or not structure_path.exists():
                        normalized = None
                    else:
                        structure_document = json.loads(structure_path.read_text(encoding="utf-8"))
                        structure_payload = oqmd_optimade_structure_payload(structure_document)
                        if structure_payload is None:
                            normalized = None
                        else:
                            normalized.update(structure_payload)
                            normalized["structure_snapshot"] = structure_snapshot
                            normalized["structure_snapshot_sha256"] = manifest["snapshots"][structure_snapshot]["sha256"]
                agrees = normalized == record["payload"]
            checks.append({
                "oracle": "pandas.json_normalize",
                "oracle_version": pd.__version__,
                "outcome": "agree" if agrees else "disagree",
                "checked_at": checked_at,
                "details": f"OQMD entry {source_id} independently selected and normalized={agrees}",
            })
        elif snapshot_name.lower().endswith(".csv"):
            # CSV parser independence is format-based, not tied to one upstream filename.
            # This supports renamed immutable snapshots while keeping non-CSV sources fail-closed.
            try:
                row_index = int(record["record_id"].rsplit("-", 1)[1]) - 1
                csv_payload = parse_csv_payload(snapshot_path, row_index)
                pandas_payload = pandas_csv_payload(snapshot_path, row_index)
                agrees = csv_payload == record["payload"] == pandas_payload
                checks.append({
                    "oracle": "pandas.read_csv",
                    "oracle_version": pd.__version__,
                    "outcome": "agree" if agrees else "disagree",
                    "checked_at": checked_at,
                    "details": f"CSV snapshot {snapshot_name} row {row_index + 1}; independent stdlib and pandas payloads match={agrees}",
                })
            except (IndexError, ValueError) as exc:
                checks.append({
                    "oracle": "pandas.read_csv",
                    "oracle_version": pd.__version__,
                    "outcome": "inconclusive",
                    "checked_at": checked_at,
                    "details": f"CSV row identity could not be resolved: {type(exc).__name__}: {exc}",
                })
        else:
            checks.append({
                "oracle": "binary_alloy_source_dispatch",
                "oracle_version": "1.0",
                "outcome": "inconclusive",
                "checked_at": checked_at,
                "details": f"unsupported binary-alloy source snapshot: {snapshot_name}",
            })

    elif domain == "binary_pulsars":
        independent = independent_psrcat_payload(snapshot_path, str(record["record_id"]))
        expected = record["payload"]
        agrees = independent is not None and independent == expected
        checks.append({
            "oracle": "psrcat_state_machine_regex",
            "oracle_version": "Python stdlib re",
            "outcome": "agree" if agrees else "disagree",
            "checked_at": checked_at,
            "details": f"ATNF PSRCAT record {record['record_id']} independently parsed and normalized={agrees}",
        })

    elif domain == "binary_stars":
        frame = pd.read_csv(snapshot_path, sep="\t", comment="#", dtype=str, keep_default_na=False)
        source_id = str(record["record_id"])
        if "Source" not in frame.columns:
            checks.append({"oracle": "pandas.read_csv", "oracle_version": pd.__version__,
                           "outcome": "inconclusive", "checked_at": checked_at,
                           "details": "Gaia table did not expose expected Source column"})
        else:
            # VizieR's fixed-width TSV pads identifiers with leading spaces.
            # Normalize values consistently with the independent stdlib parser.
            source_values = frame["Source"].astype(str).str.strip()
            match = frame[source_values == source_id]
            agrees = not match.empty
            checks.append({"oracle": "pandas.read_csv", "oracle_version": pd.__version__,
                           "outcome": "agree" if agrees else "disagree", "checked_at": checked_at,
                           "details": f"Gaia Source={source_id} present in independently parsed TSV={agrees}"})

    elif domain == "binary_compounds":
        raw = json.loads(snapshot_path.read_text(encoding="utf-8"))
        properties = raw.get("PropertyTable", {}).get("Properties", [])
        frame = pd.json_normalize(properties)
        expected = record["payload"]
        agrees = bool(len(frame) == 1) and all(
            str(frame.iloc[0].get(key, "")) == str(value)
            for key, value in expected.items() if key != "query_name"
        )
        checks.append({"oracle": "pandas.json_normalize", "oracle_version": pd.__version__,
                       "outcome": "agree" if agrees else "disagree", "checked_at": checked_at,
                       "details": f"PubChem PropertyTable independently normalized; record match={agrees}"})

    return checks


def resolve_analysis_revision(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    github_sha = os.environ.get("GITHUB_SHA")
    if github_sha:
        return github_sha
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    revision = result.stdout.strip()
    if not revision:
        raise RuntimeError("unable_to_resolve_checked_out_analysis_revision")
    return revision


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--jsonl", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--analysis-revision", help="Exact commit of the checked-out Morrow analyzer")
    args = parser.parse_args()
    args.analysis_revision = resolve_analysis_revision(args.analysis_revision)

    errors = validate_live_domain_dataset(args.manifest, args.jsonl, verify_files=True)
    if errors:
        raise SystemExit("live_domain_validation_failed:\n" + "\n".join(errors))

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    records = [json.loads(line) for line in args.jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    checked_at = datetime.now(timezone.utc).isoformat()
    evidence_rows = []

    for record in records:
        domain = record["domain"]
        snapshot_name = record["source_snapshot"]
        snapshot_sha = record["source_snapshot_sha256"]
        payload_bytes = canonical_payload(record["payload"])
        record_sha = sha256(payload_bytes)
        license_text = str(record.get("license_status", "unknown"))
        license_verified = domain == "binary_alloys" and "cc-by-4.0" in license_text.lower()
        revision = record.get("source_revision_or_release") or (
            DOI if snapshot_name == "zenodo_7540840_binary_alloy.csv" else f"sha256:{snapshot_sha}"
        )
        source_uri = record["source_url"]
        source_repo = record.get("source_name") or SOURCE_NAMES[domain]
        source_family_id = record.get("source_family_id") or f"{domain}:{snapshot_sha}"
        license_identifier = "CC-BY-4.0" if license_verified else license_text

        checks = oracle_checks_for(record, manifest, checked_at)
        evidence_rows.append({
            "evidence_id": f"live-{domain}-{record_sha[:16]}",
            "evidence_class": "live_dataset",
            "sha256": record_sha,
            "artifact": {
                "name": str(record["record_id"]),
                "size_bytes": len(payload_bytes),
                "format": str(record["data_class"]),
                "architecture": "not_applicable",
                "download_url": source_uri,
                "source_snapshot_sha256": snapshot_sha,
            },
            "source": {
                "uri": source_uri,
                "revision_or_release": revision,
                "repository": source_repo,
                "build_recipe": None,
                "toolchain": None,
            },
            "license": {
                "status": "verified" if license_verified else "unknown",
                "identifier_or_basis": license_identifier,
            },
            "collected_at": record["collected_at_utc"],
            "analysis_runs": [{
                "morrow_commit": args.analysis_revision,
                "engine": "LiveDomainDatasetValidator",
                "engine_version": args.analysis_revision,
                "outcome": "completed",
                "completed_at": checked_at,
            }],
            "oracle_checks": checks,
            "lineage": {
                "source_family_id": source_family_id,
                "build_family_id": None,
                "package_release_id": revision,
                "parent_evidence_ids": [],
            },
        })

    args.output.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "analysis_revision": args.analysis_revision,
        "record_count": len(evidence_rows),
        "domain_counts": {
            domain: sum(1 for item in evidence_rows if item["evidence_id"].startswith(f"live-{domain}-"))
            for domain in sorted(SOURCE_NAMES)
        },
        "eligible_license_records": sum(1 for item in evidence_rows if item["license"]["status"] == "verified"),
        "oracle_agreements": sum(1 for item in evidence_rows for check in item["oracle_checks"] if check["outcome"] == "agree"),
        "evidence": evidence_rows,
    }
    args.output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("analysis_revision", "record_count", "domain_counts", "eligible_license_records", "oracle_agreements")}, indent=2))


if __name__ == "__main__":
    main()
