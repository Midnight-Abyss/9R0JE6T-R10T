#!/usr/bin/env python3
"""Acquire fresh, provenance-preserving domain records from public read-only sources.

This creates observational/materials records, not vulnerability labels. Raw source
snapshots are retained outside Git by default. No downloaded executable is run.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import pathlib
import re
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from reverse_forge.live_source_fetch import fetch_with_fallback
from reverse_forge.live_domain_data import (
    collect_gaia_records,
    collect_jarvis_binary_records,
    collect_oqmd_binary_records,
    parse_binary_metal_pair,
)

DEFAULT_DATA_ROOT = pathlib.Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "morrow-live-domain"
ROOT = pathlib.Path(os.environ.get("MORROW_DOMAIN_DATA_DIR", str(DEFAULT_DATA_ROOT)))
ROOT.mkdir(parents=True, exist_ok=True)
NOW = dt.datetime.now(dt.timezone.utc).isoformat()
UA = "Morrow-Research-Corpus/1.0 (reproducible public-domain data acquisition)"
records: list[dict] = []
snapshots: dict[str, dict] = {}

def fetch(
    url: str,
    filename: str,
    *,
    alternate_urls: tuple[str, ...] = (),
    reject_markers: tuple[str, ...] = (),
    reject_content_types: tuple[str, ...] = (),
) -> bytes:
    body, content_type, effective_url = fetch_with_fallback(
        [url, *alternate_urls],
        UA,
        timeout=180,
        retries_per_url=3,
        max_bytes=64 * 1024 * 1024,
        reject_markers=reject_markers,
        reject_content_types=reject_content_types,
    )
    path = ROOT / filename
    path.write_bytes(body)
    snapshots[filename] = {
        "url": effective_url,
        "requested_url": url,
        "http_status": 200,
        "content_type": content_type,
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
        "path": str(path),
    }
    # Preserve one valid JSON checkpoint as later sources are acquired.
    partial = {
        "schema_version": "1.0",
        "collected_at_utc": NOW,
        "collection_mode": "live_http_refresh_partial",
        "snapshots": snapshots,
        "records_acquired_so_far": len(records),
        "training_eligible": False,
    }
    (ROOT / "partial_acquisition_state.json").write_text(
        json.dumps(partial, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return body

def add(domain: str, record_id: str, data_class: str, source: str,
        snapshot: str, license_status: str, payload: dict, *,
        source_name: str | None = None,
        source_revision_or_release: str | None = None,
        source_family_id: str | None = None) -> None:
    row = {
        "schema_version": "1.0", "domain": domain, "record_id": record_id,
        "data_class": data_class, "source_url": source,
        "source_snapshot": snapshot, "source_snapshot_sha256": snapshots[snapshot]["sha256"],
        "collected_at_utc": NOW, "license_status": license_status,
        "security_label_status": "unreviewed",
        "training_eligible": False, "payload": payload,
    }
    if source_name:
        row["source_name"] = source_name
    if source_revision_or_release:
        row["source_revision_or_release"] = source_revision_or_release
    if source_family_id:
        row["source_family_id"] = source_family_id
    records.append(row)

# Gaia DR3 non-single-star SB1 rows: bounded query with official mirrors.
gaia_requested_url = "https://vizier.cfa.harvard.edu/viz-bin/asu-tsv?-source=I%2F357%2Ftbosb1&-out.max=100"
gaia_fallback_url = "https://vizier.cds.unistra.fr/viz-bin/asu-tsv?-source=I%2F357%2Ftbosb1&-out.max=100"
gaia_summary = collect_gaia_records(
    fetch,
    add,
    snapshots,
    gaia_requested_url,
    (
        gaia_fallback_url,
        "https://vizier.nao.ac.jp/viz-bin/asu-tsv?-source=I%2F357%2Ftbosb1&-out.max=100",
    ),
)

# ATNF current package. Only extract the known text database member; never execute archive content.
atnf_url = "https://www.atnf.csiro.au/research/pulsar/psrcat/downloads/psrcat_pkg.tar.gz"
atnf_bytes = fetch(atnf_url, "psrcat_pkg.tar.gz")
with tarfile.open(fileobj=io.BytesIO(atnf_bytes), mode="r:gz") as archive:
    member = next((m for m in archive.getmembers()
                   if m.isfile() and m.name == "psrcat_tar/psrcat.db"), None)
    if member is None:
        raise RuntimeError("Expected ATNF psrcat_tar/psrcat.db member missing")
    extracted = archive.extractfile(member)
    if extracted is None:
        raise RuntimeError("Could not read ATNF database member")
    db_bytes = extracted.read()
(ROOT / "psrcat.db").write_bytes(db_bytes)
snapshots["psrcat.db"] = {
    "url": atnf_url + " (member psrcat_tar/psrcat.db)",
    "http_status": 200, "content_type": "text/plain",
    "bytes": len(db_bytes), "sha256": hashlib.sha256(db_bytes).hexdigest(),
    "path": str(ROOT / "psrcat.db"),
}
db_text = db_bytes.decode("latin-1", "replace")
for block in re.split(r"(?m)^@-+\s*$", db_text):
    fields = {}
    for line in block.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            fields.setdefault(parts[0], parts[1])
    name = fields.get("PSRJ") or fields.get("PSRB")
    if name and fields.get("BINARY"):
        payload = {k: fields[k] for k in (
            "PSRJ", "PSRB", "BINARY", "A1", "PB", "ECC", "T0", "TASC",
            "OM", "P0", "F0", "F1", "DM", "RAJ", "DECJ"
        ) if k in fields}
        add("binary_pulsars", name, "observational_catalogue_record",
            atnf_url, "psrcat.db",
            "ATNF package did not declare a machine-readable license; local research pending terms review",
            payload)
        if sum(1 for x in records if x["domain"] == "binary_pulsars") >= 10:
            break

# Zenodo binary-alloy dataset: select the explicitly binary_alloy.csv file, not quaternary_alloys.csv.
zenodo_url = "https://zenodo.org/api/records/7540840"
meta_bytes = fetch(zenodo_url, "zenodo_7540840_metadata.json")
meta = json.loads(meta_bytes)
zenodo_license = (meta.get("metadata", {}).get("license") or {}).get("id", "unspecified")
binary_file = next((f for f in meta.get("files", []) if f.get("key") == "binary_alloy.csv"), None)
if binary_file is None:
    raise RuntimeError("Zenodo record 7540840 no longer exposes binary_alloy.csv")
alloy_url = binary_file.get("links", {}).get("self")
alloy_bytes = fetch(alloy_url, "zenodo_7540840_binary_alloy.csv")
alloy_text = alloy_bytes.decode("utf-8-sig", "replace")
alloy_rows = list(csv.DictReader(io.StringIO(alloy_text)))
used_alloy_pairs = set()
for index, row in enumerate(alloy_rows[:10]):
    compact = {k: v for k, v in list(row.items())[:24] if v not in (None, "")}
    record_formula = str(row.get("") or "").split("-")[0]
    pair = parse_binary_metal_pair(record_formula)
    if pair:
        used_alloy_pairs.add(pair)
    add("binary_alloys", f"zenodo-7540840-row-{index+1:04d}",
        "third_party_materials_dataset_record", alloy_url,
        "zenodo_7540840_binary_alloy.csv",
        f"Zenodo record license: {zenodo_license}; attribution required",
        compact,
        source_name="Zenodo record 7540840",
        source_revision_or_release="10.5281/zenodo.7540840",
        source_family_id="zenodo:7540840:v1")

# Add two independent computational sources. Keep element sets disjoint across
# Zenodo, JARVIS and OQMD to reduce overlap in the selected chemical systems.
zenodo_pairs = set(used_alloy_pairs)
zenodo_elements = set().union(*(set(pair) for pair in zenodo_pairs)) if zenodo_pairs else set()
jarvis_pairs = collect_jarvis_binary_records(fetch, add, snapshots, zenodo_elements)
jarvis_elements = set().union(*(set(pair) for pair in jarvis_pairs)) if jarvis_pairs else set()
if len(jarvis_pairs) != 10 or jarvis_elements.intersection(zenodo_elements):
    raise RuntimeError("jarvis_source_element_diversity_incomplete")
oqmd_pairs = collect_oqmd_binary_records(fetch, add, snapshots, zenodo_elements | jarvis_elements)
oqmd_elements = set().union(*(set(pair) for pair in oqmd_pairs)) if oqmd_pairs else set()
if len(oqmd_pairs) != 10 or oqmd_elements.intersection(zenodo_elements | jarvis_elements):
    raise RuntimeError("oqmd_source_element_diversity_incomplete")


# PubChem PUG REST: ten named two-element compounds; retain exact returned formula and CID.
compound_names = [
    "sodium chloride", "magnesium oxide", "silicon dioxide", "carbon dioxide",
    "hydrogen chloride", "calcium oxide", "potassium bromide", "lithium fluoride",
    "zinc sulfide", "aluminum oxide",
]
pubchem_records = []
for name in compound_names:
    url = ("https://pubchem.ncbi.nlm.nih.gov/rest/pug/compound/name/"
           + urllib.parse.quote(name, safe="")
           + "/property/MolecularFormula,MolecularWeight/JSON")
    body = fetch(url, "pubchem_" + re.sub(r"[^a-z0-9]+", "_", name) + ".json")
    data = json.loads(body)
    props = data.get("PropertyTable", {}).get("Properties", [])
    if not props:
        raise RuntimeError(f"PubChem returned no properties for {name}")
    p = props[0]
    payload = {"query_name": name, **p}
    pubchem_records.append(payload)
    add("binary_compounds", str(p.get("CID", name)),
        "public_chemical_record", url,
        pathlib.Path(snapshots[list(snapshots)[-1]]["path"]).name,
        "PubChem aggregates contributor data; review source/contributor terms per record",
        payload)

counts = {}
for row in records:
    counts[row["domain"]] = counts.get(row["domain"], 0) + 1
expected = {"binary_stars": 10, "binary_pulsars": 10,
            "binary_alloys": 30, "binary_compounds": 10}
for domain, count in expected.items():
    if counts.get(domain) != count:
        raise RuntimeError(f"{domain}: expected {count}, acquired {counts.get(domain, 0)}")

alloy_structure_records = sum(
    1 for row in records
    if row["domain"] == "binary_alloys"
    and row.get("payload", {}).get("structure_representation_sha256")
)
if alloy_structure_records != 20:
    raise RuntimeError(f"alloy_structure_lineage_incomplete:{alloy_structure_records}/20")

jsonl_path = ROOT / "live_domain_samples.jsonl"
jsonl_path.write_text("".join(json.dumps(x, sort_keys=True) + "\n" for x in records))
manifest = {
    "schema_version": "1.0", "collected_at_utc": NOW,
    "collection_mode": "live_http_refresh", "record_count": len(records),
    "domain_counts": counts, "snapshots": snapshots,
    "source_license_metadata": {
        "zenodo_7540840": zenodo_license,
        "jarvis_dft_3d_v10": "CC-BY-4.0",
        "oqmd_rest_api": "CC-BY-4.0",
        "gaia_dr3": "ESA/DPAC source terms require review",
        "atnf_psrcat": "No machine-readable license found in package; local research pending terms review",
        "pubchem": "Contributor-specific source terms may apply",
    },
    "training_readiness": {
        "security_labels": "none",
        "all_records_unreviewed": True,
        "fine_tuning_allowed": False,
        "reason": "Domain observations and measurements are not vulnerability labels; source terms and independent adjudication remain outstanding.",
    },
}
(ROOT / "live_domain_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
print(json.dumps({"manifest": str(ROOT / "live_domain_manifest.json"),
                  "jsonl": str(jsonl_path), "record_count": len(records),
                  "domain_counts": counts, "alloy_structure_records": alloy_structure_records,
                  "snapshot_hashes": {k:v["sha256"] for k,v in snapshots.items()}},
                 indent=2, sort_keys=True))
