"""Validation for provenance-preserving live domain datasets."""
from __future__ import annotations
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

def validate_live_domain_dataset(manifest_path: str | Path, jsonl_path: str | Path, *, verify_files: bool = True) -> list[str]:
    manifest_path = Path(manifest_path)
    jsonl_path = Path(jsonl_path)
    errors: list[str] = []
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"manifest unreadable: {type(exc).__name__}: {exc}"]
    try:
        records = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except Exception as exc:
        return [f"JSONL unreadable: {type(exc).__name__}: {exc}"]
    if manifest.get("schema_version") != "1.0":
        errors.append("unsupported manifest schema_version")
    if manifest.get("record_count") != len(records):
        errors.append(f"record_count mismatch: manifest={manifest.get('record_count')} actual={len(records)}")
    counts = Counter(str(row.get("domain", "")) for row in records)
    if dict(counts) != manifest.get("domain_counts", {}):
        errors.append("domain_counts do not match JSONL records")
    seen: set[tuple[str, str]] = set()
    snapshots = manifest.get("snapshots", {})
    for index, row in enumerate(records):
        prefix = f"record[{index}]"
        domain, record_id = row.get("domain"), row.get("record_id")
        if not domain or not record_id:
            errors.append(f"{prefix} missing domain or record_id")
        key = (str(domain), str(record_id))
        if key in seen:
            errors.append(f"{prefix} duplicate record identity {key}")
        seen.add(key)
        snapshot_name = row.get("source_snapshot")
        snapshot = snapshots.get(snapshot_name)
        if not snapshot:
            errors.append(f"{prefix} references unknown snapshot {snapshot_name!r}")
            continue
        if row.get("source_snapshot_sha256") != snapshot.get("sha256"):
            errors.append(f"{prefix} snapshot SHA-256 does not match manifest")
        if row.get("training_eligible") is not False:
            errors.append(f"{prefix} must remain training_eligible=false")
        if row.get("security_label_status") != "unreviewed":
            errors.append(f"{prefix} must remain security_label_status=unreviewed")
        if not row.get("source_url") or not row.get("collected_at_utc"):
            errors.append(f"{prefix} missing source_url or collection timestamp")
        if verify_files:
            source_path = Path(snapshot.get("path", ""))
            if not source_path.is_file():
                errors.append(f"{prefix} source snapshot missing: {source_path}")
            elif hashlib.sha256(source_path.read_bytes()).hexdigest() != snapshot.get("sha256"):
                errors.append(f"{prefix} source snapshot file hash mismatch: {source_path}")
    readiness = manifest.get("training_readiness", {})
    if readiness.get("fine_tuning_allowed") is not False:
        errors.append("fine_tuning_allowed must remain false")
    if readiness.get("security_labels") != "none":
        errors.append("security_labels must remain none until adjudication")
    return errors


def parse_vizier_tsv(text: str, required_columns: tuple[str, ...] = ("Source", "NSSmodel")) -> tuple[list[str], list[dict[str, str]]]:
    """Parse VizieR ASU TSV while ignoring comments, units and separator rows."""
    lines = [line.rstrip("\r") for line in text.splitlines() if line.strip()]
    header_index = None
    header: list[str] = []
    for index, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        columns = next(csv.reader([line], delimiter="\t"))
        if all(column in columns for column in required_columns):
            header_index = index
            header = [column.strip() for column in columns]
            break
    if header_index is None:
        preview = " | ".join(lines[:6])[:600]
        raise ValueError(f"vizier_expected_header_not_found:{preview}")
    rows: list[dict[str, str]] = []
    for line in lines[header_index + 1:]:
        if line.lstrip().startswith("#"):
            continue
        columns = next(csv.reader([line], delimiter="\t"))
        if len(columns) != len(header):
            continue
        record = {name: value.strip() for name, value in zip(header, columns)}
        source_id = record.get("Source", "")
        if source_id.isdigit():
            rows.append(record)
    if not rows:
        preview = " | ".join(lines[header_index:header_index + 5])[:600]
        raise ValueError(f"vizier_header_found_but_no_data_rows:{preview}")
    return header, rows


def collect_gaia_records(fetch, add, snapshots: dict, requested_url: str, alternate_urls: tuple[str, ...]) -> dict:
    """Fetch and qualify ten Gaia DR3 SB1 observational rows using the strict TSV parser."""
    snapshot_name = "gaia_dr3_sb1.tsv"
    text = fetch(
        requested_url,
        snapshot_name,
        alternate_urls=alternate_urls,
        reject_markers=(
            "QUERY_STATUS=ERROR",
            "database is not currently reachable",
            "no connection",
        ),
        reject_content_types=("application/x-votable+xml",),
    ).decode("utf-8", "replace")
    source = snapshots.get(snapshot_name)
    if not isinstance(source, dict) or not source.get("url"):
        raise ValueError("gaia_source_snapshot_metadata_missing")
    _, rows = parse_vizier_tsv(text)
    if len(rows) < 10:
        raise ValueError(f"gaia_source_insufficient_rows:{len(rows)}")
    for row in rows[:10]:
        add(
            "binary_stars",
            row["Source"],
            "observational_catalogue_record",
            source["url"],
            snapshot_name,
            "Gaia/ESA data terms require source-specific review before redistribution or training",
            row,
        )
    return {"snapshot_name": snapshot_name, "source_url": source["url"], "records_added": 10}
