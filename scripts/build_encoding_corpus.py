#!/usr/bin/env python3
"""Build ten deterministic binary fixtures per encoding/data-code capability."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from reverse_forge.binary_encodings import (
    encode_ascii, encode_bcd8421, encode_blob, encode_ebcdic, encode_even_parity,
    encode_excess3, encode_gray, encode_hamming74, encode_unicode, encode_weighted,
)

ROOT = Path(__file__).resolve().parents[1] / "training_data" / "encoding_samples"
ROOT.mkdir(parents=True, exist_ok=True)
records = []

def put(domain, name, payload, input_value, encoding, notes="synthetic deterministic fixture"):
    folder = ROOT / domain
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(payload)
    records.append({
        "domain": domain, "sample": name, "path": str(path.relative_to(ROOT)),
        "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
        "encoding": encoding, "input": input_value, "data_class": "synthetic_test_fixture",
        "license_status": "Morrow-generated", "security_label_status": "not_applicable",
        "notes": notes,
    })

for i in range(10):
    digit = str(i)
    put("bcd", f"bcd8421_{i:02d}.bin", encode_bcd8421(digit), digit, "8421 BCD")
    put("weighted_codes", f"2421_{i:02d}.bin", encode_weighted(digit, "2421"), digit, "2421 Aiken")
    put("weighted_codes", f"5421_{i:02d}.bin", encode_weighted(digit, "5421"), digit, "5421")
    put("excess3", f"excess3_{i:02d}.bin", encode_excess3(digit), digit, "Excess-3")
    put("gray", f"gray_{i:02d}.bin", encode_gray(i, 8), i, "8-bit reflected Gray")
    text = f"MORROW-{i:02d}"
    put("ascii", f"ascii_{i:02d}.bin", encode_ascii(text), text, "ASCII")
    put("ebcdic", f"ebcdic_{i:02d}.bin", encode_ebcdic(text), text, "EBCDIC CP037")
    unicode_text = f"Morrow Δ-{i:02d}"
    put("unicode", f"utf8_{i:02d}.bin", encode_unicode(unicode_text, "utf-8"), unicode_text, "UTF-8")
    put("parity", f"even_parity_{i:02d}.bin", encode_even_parity(text.encode("ascii")), text, "byte + even parity bit")
    put("hamming", f"hamming74_{i:02d}.bin", encode_hamming74(bytes([i, 255-i])), [i, 255-i], "Hamming(7,4)")
    blob = bytes([0, i, 255-i, 0x4D, 0x52, i ^ 0xA5]) + bytes(range(i, i+4))
    put("binary_blob", f"blob_{i:02d}.bin", encode_blob(blob), list(blob), "opaque BLOB")

manifest = {
    "schema_version": "1.0", "generator": "scripts/build_encoding_corpus.py",
    "sample_count": len(records), "target_per_domain": 10,
    "domain_counts": {},
    "data_class": "synthetic_test_fixture",
    "warning": "These are implementation fixtures, not third-party binaries, observations, or security labels.",
    "samples": records,
}
for record in records:
    manifest["domain_counts"][record["domain"]] = manifest["domain_counts"].get(record["domain"], 0) + 1
(ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
print(json.dumps({"root": str(ROOT), "sample_count": len(records),
                  "domain_counts": manifest["domain_counts"]}, indent=2, sort_keys=True))
