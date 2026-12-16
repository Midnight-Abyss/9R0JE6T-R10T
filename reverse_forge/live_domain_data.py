"""Validation for provenance-preserving live domain datasets."""
from __future__ import annotations
import csv
import hashlib
import io
import json
import math
import re
import zipfile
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
        payload = row.get("payload")
        if isinstance(payload, dict):
            structure = payload.get("structure_representation")
            structure_digest = payload.get("structure_representation_sha256")
            if structure is not None:
                computed = _source_structure_fingerprint(structure)
                if not computed or structure_digest != computed:
                    errors.append(f"{prefix} structure representation SHA-256 mismatch")
            elif structure_digest is not None:
                errors.append(f"{prefix} structure fingerprint has no representation")
            structure_snapshot = payload.get("structure_snapshot")
            structure_snapshot_sha256 = payload.get("structure_snapshot_sha256")
            if structure_snapshot:
                snapshot = manifest.get("snapshots", {}).get(structure_snapshot)
                if not snapshot or snapshot.get("sha256") != structure_snapshot_sha256:
                    errors.append(f"{prefix} structure snapshot binding mismatch")
            elif structure_snapshot_sha256 is not None:
                errors.append(f"{prefix} structure snapshot hash has no snapshot name")
            if row.get("domain") == "binary_alloys" and row.get("source_name") in {
                "JARVIS-DFT 3D", "Open Quantum Materials Database (OQMD)"
            } and not structure_digest:
                errors.append(f"{prefix} missing required alloy structure representation")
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

METALLIC_ELEMENTS = set("""
Li Be Na Mg Al K Ca Sc Ti V Cr Mn Fe Co Ni Cu Zn Ga Rb Sr Y Zr Nb Mo Tc Ru Rh Pd Ag Cd In Sn Cs Ba La Ce Pr Nd Pm Sm Eu Gd Tb Dy Ho Er Tm Yb Lu Hf Ta W Re Os Ir Pt Au Hg Tl Pb Bi
""".split())

JARVIS_FIGSHARE_URL = "https://ndownloader.figshare.com/files/38521619"
JARVIS_FIGSHARE_DOI = "10.6084/m9.figshare.6815699.v10"
JARVIS_FIGSHARE_MD5 = "fb3e1eb80339a70ff313af1c644c1777"
JARVIS_FIGSHARE_BYTES = 40811489
OQMD_QUERY_URL = (
    "https://oqmd.org/oqmdapi/formationenergy?filter=ntypes%3D2%20AND%20stability%3C0.1"
    "&limit=1000&format=json&noduplicate=True&sort_by=stability&desc=False"
    "&fields=name%2Centry_id%2Cspacegroup%2Cntypes%2Cband_gap%2Cdelta_e%2Cstability%2Ccomposition_generic%2Cduplicate_entry_id%2Cnatoms"
)
OQMD_STRUCTURE_URL_TEMPLATE = "https://oqmd.org/optimade/structures/{entry_id}"


def parse_binary_metal_pair(formula: str) -> tuple[str, str] | None:
    """Return a sorted pair only for simple formulas containing exactly two metals."""
    if not isinstance(formula, str) or not re.fullmatch(r"(?:[A-Z][a-z]?\d*(?:\.\d+)?)+" , formula.strip()):
        return None
    elements = re.findall(r"[A-Z][a-z]?", formula.strip())
    unique = sorted(set(elements))
    if len(unique) != 2 or not set(unique) <= METALLIC_ELEMENTS:
        return None
    return unique[0], unique[1]


def _finite_number(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _stable_identifier(value) -> str:
    """Normalize integral numeric IDs across stdlib JSON and pandas nullable columns."""
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return str(int(value))
    return str(value)


def _source_structure_fingerprint(structure: dict) -> str | None:
    """Hash the exact provider structure representation; this is not symmetry normalization."""
    if not isinstance(structure, dict) or not structure:
        return None
    try:
        encoded = json.dumps(
            structure, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        return None
    if len(encoded) > 1_000_000:
        return None
    return hashlib.sha256(encoded).hexdigest()


def jarvis_binary_payload(row: dict) -> dict | None:
    atoms = row.get("atoms") or {}
    elements = sorted(set(str(value) for value in atoms.get("elements", []) if value))
    if len(elements) != 2 or not set(elements) <= METALLIC_ELEMENTS:
        return None
    ehull = _finite_number(row.get("ehull"))
    if ehull is None or ehull > 0.1:
        return None
    formula = row.get("formula")
    if not formula:
        counts = {element: atoms.get("elements", []).count(element) for element in elements}
        formula = "".join(element + (str(counts[element]) if counts[element] > 1 else "") for element in elements)
    payload = {
        "source_record_id": str(row.get("jid")),
        "formula": str(formula),
        "elements": elements,
        "element_pair": "-".join(elements),
        "ehull_eV_per_atom": ehull,
    }
    lattice = atoms.get("lattice_mat")
    coords = atoms.get("coords")
    atom_elements = atoms.get("elements")
    if isinstance(lattice, list) and len(lattice) == 3 and all(isinstance(axis, list) and len(axis) == 3 for axis in lattice):
        if isinstance(coords, list) and isinstance(atom_elements, list) and len(coords) == len(atom_elements) and len(coords) > 0 and all(isinstance(point, list) and len(point) == 3 for point in coords):
            structure = {
                "source_format": "jarvis_atoms_v1",
                "lattice_mat": lattice,
                "coords": coords,
                "elements": atom_elements,
            }
            fingerprint = _source_structure_fingerprint(structure)
            if fingerprint:
                payload["structure_representation"] = structure
                payload["structure_representation_sha256"] = fingerprint
                payload["structure_fingerprint_kind"] = "exact_source_representation_not_symmetry_normalized"
    for source_key, target_key in (
        ("formation_energy_peratom", "formation_energy_eV_per_atom"),
        ("optb88vdw_bandgap", "band_gap_eV"),
    ):
        number = _finite_number(row.get(source_key))
        if number is not None:
            payload[target_key] = number
    spacegroup = row.get("spg") or row.get("spacegroup")
    if spacegroup not in (None, ""):
        payload["spacegroup"] = str(spacegroup)
    return payload


def oqmd_optimade_structure_payload(document: dict) -> dict | None:
    """Extract required OPTIMADE crystal geometry from one OQMD structure response."""
    data = document.get("data") if isinstance(document, dict) else None
    attributes = data.get("attributes") if isinstance(data, dict) else None
    if not isinstance(attributes, dict):
        return None
    lattice = attributes.get("lattice_vectors")
    positions = attributes.get("cartesian_site_positions")
    species = attributes.get("species")
    species_at_sites = attributes.get("species_at_sites")
    if not (
        isinstance(lattice, list) and len(lattice) == 3
        and all(isinstance(axis, list) and len(axis) == 3 for axis in lattice)
        and isinstance(positions, list) and positions
        and all(isinstance(point, list) and len(point) == 3 for point in positions)
        and isinstance(species, list) and species
        and isinstance(species_at_sites, list) and len(species_at_sites) == len(positions)
    ):
        return None
    structure = {
        "source_format": "oqmd_optimade_v1",
        "lattice_vectors": lattice,
        "cartesian_site_positions": positions,
        "species": species,
        "species_at_sites": species_at_sites,
    }
    fingerprint = _source_structure_fingerprint(structure)
    if not fingerprint:
        return None
    return {
        "structure_representation": structure,
        "structure_representation_sha256": fingerprint,
        "structure_fingerprint_kind": "exact_source_representation_not_symmetry_normalized",
    }


def oqmd_binary_payload(row: dict) -> dict | None:
    formula = str(row.get("name") or "")
    pair = parse_binary_metal_pair(formula)
    stability = _finite_number(row.get("stability"))
    if pair is None or stability is None or stability > 0.1:
        return None
    payload = {
        "source_record_id": _stable_identifier(row.get("entry_id")),
        "formula": formula,
        "elements": list(pair),
        "element_pair": "-".join(pair),
        "stability_eV_per_atom": stability,
    }
    duplicate_entry_id = row.get("duplicate_entry_id")
    if duplicate_entry_id not in (None, ""):
        payload["provider_duplicate_entry_id"] = _stable_identifier(duplicate_entry_id)
    for source_key, target_key in (
        ("delta_e", "formation_energy_eV_per_atom"),
        ("band_gap", "band_gap_eV"),
    ):
        number = _finite_number(row.get(source_key))
        if number is not None:
            payload[target_key] = number
    if row.get("spacegroup") not in (None, ""):
        payload["spacegroup"] = str(row["spacegroup"])
    if row.get("composition_generic") not in (None, ""):
        payload["composition_generic"] = str(row["composition_generic"])
    return payload


def collect_jarvis_binary_records(fetch, add, snapshots: dict, excluded_elements: set[str]) -> set[tuple[str, str]]:
    """Acquire ten stable metallic binary entries with no element overlap against prior sources."""
    snapshot_name = "jarvis_dft_3d_v10.zip"
    raw = fetch(JARVIS_FIGSHARE_URL, snapshot_name, reject_markers=("Access denied", "File not found"))
    if len(raw) != JARVIS_FIGSHARE_BYTES or hashlib.md5(raw).hexdigest() != JARVIS_FIGSHARE_MD5:
        raise ValueError("jarvis_figshare_v10_snapshot_integrity_mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        member = next((name for name in archive.namelist() if name.endswith(".json")), None)
        if member is None:
            raise ValueError("jarvis_figshare_v10_json_member_missing")
        rows = json.loads(archive.read(member).decode("utf-8"))
    if not isinstance(rows, list):
        raise ValueError("jarvis_figshare_v10_expected_json_array")
    candidates = []
    for row in rows:
        payload = jarvis_binary_payload(row)
        if payload is None or not payload.get("structure_representation_sha256"):
            continue
        pair = tuple(payload["elements"])
        if set(pair).intersection(excluded_elements):
            continue
        candidates.append((payload["ehull_eV_per_atom"], pair, payload))
    selected = []
    seen_elements = set(excluded_elements)
    for _, pair, payload in sorted(candidates, key=lambda item: (item[0], item[1], item[2]["source_record_id"])):
        if set(pair).intersection(seen_elements):
            continue
        seen_elements.update(pair)
        selected.append(payload)
        if len(selected) == 10:
            break
    if len(selected) != 10:
        raise ValueError(f"jarvis_insufficient_disjoint_metallic_binary_pairs:{len(selected)}")
    for payload in selected:
        add(
            "binary_alloys",
            "jarvis-" + payload["source_record_id"],
            "computational_materials_record",
            JARVIS_FIGSHARE_URL,
            snapshot_name,
            "CC-BY-4.0",
            payload,
            source_name="JARVIS-DFT 3D",
            source_revision_or_release=JARVIS_FIGSHARE_DOI,
            source_family_id="jarvis_dft_3d:figshare:6815699:v10",
        )
    return {tuple(payload["elements"]) for payload in selected}


def collect_oqmd_binary_records(fetch, add, snapshots: dict, excluded_elements: set[str]) -> set[tuple[str, str]]:
    """Acquire ten stable metallic binary entries with no element overlap against prior sources."""
    snapshot_name = "oqmd_binary_metallic.json"
    raw = fetch(
        OQMD_QUERY_URL,
        snapshot_name,
        reject_markers=('"response_message": "ERROR"', "Internal Server Error", "Service Unavailable"),
    )
    document = json.loads(raw.decode("utf-8"))
    rows = document.get("data")
    if not isinstance(rows, list):
        raise ValueError("oqmd_response_missing_data_array")
    candidates = []
    for row in rows:
        payload = oqmd_binary_payload(row)
        if payload is None:
            continue
        pair = tuple(payload["elements"])
        if set(pair).intersection(excluded_elements):
            continue
        candidates.append((payload["stability_eV_per_atom"], pair, payload))
    selected = []
    seen_elements = set(excluded_elements)
    for _, pair, payload in sorted(candidates, key=lambda item: (item[0], item[1], item[2]["source_record_id"])):
        if set(pair).intersection(seen_elements):
            continue
        seen_elements.update(pair)
        selected.append(payload)
        if len(selected) == 10:
            break
    if len(selected) != 10:
        raise ValueError(f"oqmd_insufficient_disjoint_metallic_binary_pairs:{len(selected)}")
    metadata_revision = "api-snapshot-sha256:" + snapshots[snapshot_name]["sha256"]
    for payload in selected:
        entry_id = int(payload["source_record_id"])
        structure_snapshot = f"oqmd_structure_{entry_id}.json"
        structure_url = OQMD_STRUCTURE_URL_TEMPLATE.format(entry_id=entry_id)
        structure_raw = fetch(
            structure_url,
            structure_snapshot,
            reject_markers=('"errors"', "Internal Server Error", "Service Unavailable"),
        )
        structure_document = json.loads(structure_raw.decode("utf-8"))
        structure_payload = oqmd_optimade_structure_payload(structure_document)
        if structure_payload is None:
            raise ValueError(f"oqmd_structure_response_invalid:{entry_id}")
        payload.update(structure_payload)
        payload["structure_snapshot"] = structure_snapshot
        payload["structure_snapshot_sha256"] = snapshots[structure_snapshot]["sha256"]
        source_revision = (
            metadata_revision + ";structure-snapshot-sha256:"
            + snapshots[structure_snapshot]["sha256"]
        )
        add(
            "binary_alloys",
            "oqmd-" + payload["source_record_id"],
            "computational_materials_record",
            OQMD_QUERY_URL,
            snapshot_name,
            "CC-BY-4.0",
            payload,
            source_name="Open Quantum Materials Database (OQMD)",
            source_revision_or_release=source_revision,
            source_family_id="oqmd:rest-api:2026",
        )
    return {tuple(payload["elements"]) for payload in selected}
