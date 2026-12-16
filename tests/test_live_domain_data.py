import hashlib
import json
from reverse_forge.live_domain_data import _source_structure_fingerprint, validate_live_domain_dataset

def _write_dataset(tmp_path, *, training_eligible=False, source_hash=None):
    raw = b"fresh public source snapshot\n"
    source = tmp_path / "source.bin"
    source.write_bytes(raw)
    digest = source_hash or hashlib.sha256(raw).hexdigest()
    row = {
        "schema_version": "1.0", "domain": "binary_stars", "record_id": "gaia-1",
        "data_class": "observational_catalogue_record",
        "source_url": "https://example.invalid/catalog", "source_snapshot": "source.bin",
        "source_snapshot_sha256": digest, "collected_at_utc": "2026-12-15T00:00:00+00:00",
        "license_status": "review required", "security_label_status": "unreviewed",
        "training_eligible": training_eligible, "payload": {"period_days": "1.25"},
    }
    jsonl = tmp_path / "records.jsonl"
    jsonl.write_text(json.dumps(row) + "\n", encoding="utf-8")
    manifest = {
        "schema_version": "1.0", "record_count": 1, "domain_counts": {"binary_stars": 1},
        "snapshots": {"source.bin": {"path": str(source), "sha256": hashlib.sha256(raw).hexdigest()}},
        "training_readiness": {"fine_tuning_allowed": False, "security_labels": "none"},
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path, jsonl

def test_valid_live_domain_dataset_passes(tmp_path):
    manifest, jsonl = _write_dataset(tmp_path)
    assert validate_live_domain_dataset(manifest, jsonl) == []

def test_training_eligibility_cannot_be_enabled_before_review(tmp_path):
    manifest, jsonl = _write_dataset(tmp_path, training_eligible=True)
    errors = validate_live_domain_dataset(manifest, jsonl)
    assert any("training_eligible=false" in error for error in errors)

def test_source_snapshot_hash_mismatch_fails(tmp_path):
    manifest, jsonl = _write_dataset(tmp_path, source_hash="0" * 64)
    errors = validate_live_domain_dataset(manifest, jsonl)
    assert any("snapshot SHA-256" in error for error in errors)

def test_structure_representation_hash_is_verified(tmp_path):
    manifest, jsonl = _write_dataset(tmp_path)
    row = json.loads(jsonl.read_text(encoding="utf-8"))
    structure = {
        "source_format": "test",
        "lattice_mat": [[1, 0, 0], [0, 1, 0], [0, 0, 1]],
        "coords": [[0, 0, 0]],
        "elements": ["Fe"],
    }
    row["payload"]["structure_representation"] = structure
    row["payload"]["structure_representation_sha256"] = _source_structure_fingerprint(structure)
    structure_snapshot = tmp_path / "structure.json"
    structure_snapshot.write_text(json.dumps(structure), encoding="utf-8")
    manifest_doc = json.loads(manifest.read_text(encoding="utf-8"))
    structure_snapshot_sha256 = hashlib.sha256(structure_snapshot.read_bytes()).hexdigest()
    manifest_doc["snapshots"]["structure.json"] = {
        "path": str(structure_snapshot), "sha256": structure_snapshot_sha256
    }
    manifest.write_text(json.dumps(manifest_doc), encoding="utf-8")
    row["payload"]["structure_snapshot"] = "structure.json"
    row["payload"]["structure_snapshot_sha256"] = structure_snapshot_sha256
    jsonl.write_text(json.dumps(row) + "\n", encoding="utf-8")
    assert validate_live_domain_dataset(manifest, jsonl) == []

    row["payload"]["structure_snapshot_sha256"] = "0" * 64
    jsonl.write_text(json.dumps(row) + "\n", encoding="utf-8")
    errors = validate_live_domain_dataset(manifest, jsonl)
    assert any("structure snapshot binding mismatch" in error for error in errors)
    row["payload"]["structure_snapshot_sha256"] = structure_snapshot_sha256

    structure["lattice_mat"][0][0] = 2
    jsonl.write_text(json.dumps(row) + "\n", encoding="utf-8")
    errors = validate_live_domain_dataset(manifest, jsonl)
    assert any("structure representation SHA-256 mismatch" in error for error in errors)


def test_snapshot_file_tampering_fails(tmp_path):
    manifest, jsonl = _write_dataset(tmp_path)
    (tmp_path / "source.bin").write_bytes(b"tampered")
    errors = validate_live_domain_dataset(manifest, jsonl)
    assert any("file hash mismatch" in error for error in errors)
