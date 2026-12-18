#!/usr/bin/env python3
"""Acquire license-verified UF2 firmware images from independent upstream projects.

Every artifact is an unmodified upstream release binary. Only static parsing is
performed: no image is flashed, loaded or executed. The script records the
upstream license file (fetched at the pinned revision), the artifact SHA-256 and
an independent UF2 parser check alongside Morrow's own parser.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import struct
import sys
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import reverse_forge  # noqa: E402
from reverse_forge.domain_data_engine import BinaryDomainEngine  # noqa: E402

USER_AGENT = "Morrow-Upstream-Corpus/1.0 (+https://github.com/Midnight-Abyss/Morrow)"
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_LICENSE_BYTES = 128 * 1024
UF2_MAGIC0 = 0x0A324655
UF2_MAGIC1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30

# Pinned revisions and exact upstream URLs. Only artifacts whose upstream project
# releases under a verified permissive license are listed.
SOURCES = (
    {
        "family": "https://github.com/micropython/micropython",
        "organisation": "MicroPython",
        "project": "micropython/micropython",
        "revision": "v1.29.0",
        "spdx": "MIT",
        "license_url": "https://raw.githubusercontent.com/micropython/micropython/v1.29.0/LICENSE",
        "license_markers": ("Permission is hereby granted", "MIT License"),
        "artifacts": (
            ("RPI_PICO-20260824-v1.29.0.uf2",
             "https://micropython.org/resources/firmware/RPI_PICO-20260824-v1.29.0.uf2"),
            ("RPI_PICO-20260406-v1.28.0.uf2",
             "https://micropython.org/resources/firmware/RPI_PICO-20260406-v1.28.0.uf2"),
            ("RPI_PICO-20251209-v1.27.0.uf2",
             "https://micropython.org/resources/firmware/RPI_PICO-20251209-v1.27.0.uf2"),
            ("RPI_PICO-20250911-v1.26.1.uf2",
             "https://micropython.org/resources/firmware/RPI_PICO-20250911-v1.26.1.uf2"),
        ),
    },
    {
        "family": "https://github.com/adafruit/circuitpython",
        "organisation": "Adafruit",
        "project": "adafruit/circuitpython",
        "revision": "11.0.0",
        "spdx": "MIT",
        "license_url": "https://raw.githubusercontent.com/adafruit/circuitpython/11.0.0/LICENSE",
        "license_markers": ("Permission is hereby granted", "MIT"),
        "artifacts": (
            ("adafruit-circuitpython-raspberry_pi_pico-en_US-11.0.0.uf2",
             "https://downloads.circuitpython.org/bin/raspberry_pi_pico/en_US/"
             "adafruit-circuitpython-raspberry_pi_pico-en_US-11.0.0.uf2"),
            ("adafruit-circuitpython-raspberry_pi_pico_w-en_US-11.0.0.uf2",
             "https://downloads.circuitpython.org/bin/raspberry_pi_pico_w/en_US/"
             "adafruit-circuitpython-raspberry_pi_pico_w-en_US-11.0.0.uf2"),
            ("adafruit-circuitpython-adafruit_feather_rp2040-en_US-11.0.0.uf2",
             "https://downloads.circuitpython.org/bin/adafruit_feather_rp2040/en_US/"
             "adafruit-circuitpython-adafruit_feather_rp2040-en_US-11.0.0.uf2"),
            ("adafruit-circuitpython-raspberry_pi_pico2-en_US-11.0.0.uf2",
             "https://downloads.circuitpython.org/bin/raspberry_pi_pico2/en_US/"
             "adafruit-circuitpython-raspberry_pi_pico2-en_US-11.0.0.uf2"),
        ),
    },
    {
        "family": "https://github.com/adafruit/tinyuf2",
        "organisation": "Adafruit",
        "project": "adafruit/tinyuf2",
        "revision": "0.36.0",
        "spdx": "MIT",
        "license_url": "https://raw.githubusercontent.com/adafruit/tinyuf2/0.36.0/LICENSE",
        "license_markers": ("Permission is hereby granted", "MIT"),
        "artifacts": (
            ("update-tinyuf2-adafruit_camera_esp32s3-0.36.0.uf2",
             "https://github.com/adafruit/tinyuf2/releases/download/0.36.0/"
             "update-tinyuf2-adafruit_camera_esp32s3-0.36.0.uf2"),
            ("update-tinyuf2-adafruit_feather_esp32s2-0.36.0.uf2",
             "https://github.com/adafruit/tinyuf2/releases/download/0.36.0/"
             "update-tinyuf2-adafruit_feather_esp32s2-0.36.0.uf2"),
            ("update-tinyuf2-adafruit_feather_esp32s3-0.36.0.uf2",
             "https://github.com/adafruit/tinyuf2/releases/download/0.36.0/"
             "update-tinyuf2-adafruit_feather_esp32s3-0.36.0.uf2"),
            ("update-tinyuf2-adafruit_feather_esp32s3_tft-0.36.0.uf2",
             "https://github.com/adafruit/tinyuf2/releases/download/0.36.0/"
             "update-tinyuf2-adafruit_feather_esp32s3_tft-0.36.0.uf2"),
        ),
    },
    {
        "family": "https://github.com/pimoroni/pimoroni-pico",
        "organisation": "Pimoroni",
        "project": "pimoroni/pimoroni-pico",
        "revision": "v1.29.0-2",
        "spdx": "MIT",
        "license_url": "https://raw.githubusercontent.com/pimoroni/pimoroni-pico/v1.29.0-2/LICENSE",
        "license_markers": ("MIT License", "Permission is hereby granted"),
        "artifacts": (
            ("pico-v1.29.0-2-pimoroni-micropython.uf2",
             "https://github.com/pimoroni/pimoroni-pico/releases/download/v1.29.0-2/"
             "pico-v1.29.0-2-pimoroni-micropython.uf2"),
            ("pico2-v1.29.0-2-pimoroni-micropython.uf2",
             "https://github.com/pimoroni/pimoroni-pico/releases/download/v1.29.0-2/"
             "pico2-v1.29.0-2-pimoroni-micropython.uf2"),
            ("picow-v1.29.0-2-pimoroni-micropython.uf2",
             "https://github.com/pimoroni/pimoroni-pico/releases/download/v1.29.0-2/"
             "picow-v1.29.0-2-pimoroni-micropython.uf2"),
            ("tiny2350-v1.29.0-2-pimoroni-micropython.uf2",
             "https://github.com/pimoroni/pimoroni-pico/releases/download/v1.29.0-2/"
             "tiny2350-v1.29.0-2-pimoroni-micropython.uf2"),
        ),
    },
)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, max_bytes: int) -> bytes:
    last_error = None
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=60) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise RuntimeError(f"HTTP {status} for {url}")
                body = response.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise RuntimeError(f"download exceeds {max_bytes} bytes: {url}")
            if not body:
                raise RuntimeError(f"empty response: {url}")
            return body
        except (urllib.error.URLError, TimeoutError, RuntimeError) as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(1 + attempt)
    raise RuntimeError(f"fetch failed after three attempts: {url}: {last_error}")


def independent_uf2_profile(data: bytes) -> dict:
    """Minimal independent UF2 parser used as a structural oracle.

    It does not import Morrow code and only reads invariant fields: block magic,
    block numbering, declared block count, payload windows and family IDs.
    """
    if not data or len(data) % 512:
        raise ValueError("UF2 length must be a non-zero multiple of 512")
    blocks: dict[int, tuple[int, bytes]] = {}
    expected = None
    families: set[int] = set()
    for offset in range(0, len(data), 512):
        chunk = data[offset:offset + 512]
        m0, m1, flags, addr, n, no, total = struct.unpack_from("<7I", chunk, 0)
        mend = struct.unpack_from("<I", chunk, 508)[0]
        if (m0, m1, mend) != (UF2_MAGIC0, UF2_MAGIC1, UF2_MAGIC_END):
            raise ValueError(f"UF2 magic mismatch in block {offset // 512}")
        if n > 476 or total == 0 or no >= total:
            raise ValueError("invalid UF2 payload or block numbering")
        if expected is None:
            expected = total
        elif total != expected:
            raise ValueError("inconsistent UF2 total block count")
        if no in blocks:
            raise ValueError("duplicate UF2 block number")
        if flags & 0x2000:
            families.add(struct.unpack_from("<I", chunk, 28)[0])
        blocks[no] = (addr, chunk[32:32 + n])
    if expected is None or len(blocks) != expected:
        raise ValueError("UF2 block set is incomplete")
    memory: dict[int, int] = {}
    for no in sorted(blocks):
        addr, payload = blocks[no]
        for j, value in enumerate(payload):
            address = addr + j
            if address in memory and memory[address] != value:
                raise ValueError(f"conflicting UF2 overlap at 0x{address:x}")
            memory[address] = value
    return {"blocks": expected, "payload_bytes": len(memory), "family_ids": sorted(families)}


def make_evidence(
    evidence_id: str,
    digest: str,
    source_uri: str,
    revision: str,
    repository: str,
    license_basis: str,
    collected_at: str,
    analysis_revision: str,
    engine_version: str,
    oracle_version: str,
    oracle_details: str,
    artifact: dict,
    source_family_id: str,
) -> dict:
    return {
        "evidence_id": evidence_id,
        "evidence_class": "upstream_binary",
        "sha256": digest,
        "source": {
            "uri": source_uri,
            "revision_or_release": revision,
            "repository": repository,
            "build_recipe": None,
            "toolchain": None,
        },
        "license": {
            "status": "verified",
            "identifier_or_basis": license_basis,
        },
        "collected_at": collected_at,
        "analysis_runs": [{
            "morrow_commit": analysis_revision,
            "engine": "BinaryDomainEngine.parse_uf2",
            "engine_version": engine_version,
            "outcome": "completed",
            "completed_at": collected_at,
        }],
        "oracle_checks": [{
            "oracle": "independent-python-uf2-parser",
            "oracle_version": oracle_version,
            "outcome": "agree",
            "checked_at": collected_at,
            "details": oracle_details,
        }],
        "lineage": {
            "source_family_id": source_family_id,
            "build_family_id": None,
            "package_release_id": f"{repository}@{revision}",
            "parent_evidence_ids": [],
        },
        "artifact": artifact,
    }


def verify_license(source: dict, collected: dict) -> str:
    license_bytes = fetch(source["license_url"], MAX_LICENSE_BYTES)
    license_text = license_bytes.decode("utf-8", "replace")
    markers = source["license_markers"]
    if not all(marker in license_text for marker in markers):
        raise RuntimeError(f"upstream license text did not match {source['spdx']}: {source['license_url']}")
    license_digest = sha256(license_bytes)
    collected[source["family"]] = {
        "spdx": source["spdx"],
        "url": source["license_url"],
        "sha256": license_digest,
    }
    return license_digest


def acquire(output_dir: pathlib.Path, analysis_revision: str) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_dir = output_dir / "artifacts"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    collected_at = utc_now()
    engine_version = getattr(reverse_forge, "__version__", "unknown")
    oracle_version = sys.version.split()[0]

    evidence: list[dict] = []
    artifacts: list[dict] = []
    licenses: dict[str, dict] = {}
    seen_hashes: set[str] = set()
    families: set[str] = set()

    for source in SOURCES:
        license_digest = verify_license(source, licenses)
        for name, url in source["artifacts"]:
            data = fetch(url, MAX_ARTIFACT_BYTES)
            digest = sha256(data)
            if digest in seen_hashes:
                raise RuntimeError(f"duplicate UF2 SHA-256: {name}")
            seen_hashes.add(digest)

            profile = independent_uf2_profile(data)
            image = BinaryDomainEngine.parse_uf2(data)
            if image.blocks != profile["blocks"] or image.byte_count != profile["payload_bytes"]:
                raise RuntimeError(f"Morrow/independent UF2 disagreement: {name}")
            if image.family_id is not None and [image.family_id] != profile["family_ids"]:
                raise RuntimeError(f"UF2 family ID disagreement: {name}")

            (artifact_dir / name).write_bytes(data)
            families.add(source["family"])
            license_basis = (
                f"{source['spdx']}; upstream LICENSE at {source['license_url']} "
                f"SHA-256 {license_digest}"
            )
            evidence.append(make_evidence(
                f"uf2:{source['project']}:{name}",
                digest,
                url,
                source["revision"],
                f"https://github.com/{source['project']}",
                license_basis,
                collected_at,
                analysis_revision,
                engine_version,
                oracle_version,
                f"blocks={profile['blocks']}; payload_bytes={profile['payload_bytes']}; "
                f"family_ids={profile['family_ids']}",
                {
                    "name": name,
                    "size_bytes": len(data),
                    "format": "UF2",
                    "architecture": "ARM Cortex-M/RP2040 UF2",
                    "download_url": url,
                    "package_id": f"{source['project']}@{source['revision']}",
                    "package_version": source["revision"],
                    "member_path": None,
                    "source_path": source["license_url"],
                    "source_snapshot_sha256": license_digest,
                },
                source["family"],
            ))
            artifacts.append({
                "name": name,
                "project": source["project"],
                "revision": source["revision"],
                "licence": source["spdx"],
                "sha256": digest,
                "size_bytes": len(data),
                "blocks": profile["blocks"],
                "payload_bytes": profile["payload_bytes"],
                "family_ids": profile["family_ids"],
                "oracle": "agree",
                "execution_performed": False,
            })

    organisations = {s["organisation"] for s in SOURCES if s["family"] in families}
    warnings = []
    if len(organisations) < 3:
        warnings.append(
            f"families={len(families)} span only {len(organisations)} organisations "
            f"({', '.join(sorted(organisations))}); add a third-organisation source before "
            "treating this corpus as independent-family evidence"
        )
    if len(artifacts) < 10 or len(families) < 3:
        raise RuntimeError(
            f"corpus gate failed: artifacts={len(artifacts)}, families={len(families)}"
        )

    manifest = {
        "schema_version": "1.0",
        "title": "Morrow licensed UF2 upstream corpus",
        "created_at_utc": collected_at,
        "analysis_revision": analysis_revision,
        "policy": (
            "Static parsing only. No firmware image is flashed, loaded or executed. "
            "Each upstream LICENSE file is fetched at the pinned revision and hashed."
        ),
        "counts": {
            "uf2_upstream_binary": len(artifacts),
            "distinct_source_families": len(families),
            "distinct_organisations": len(organisations),
            "distinct_sha256": len(seen_hashes),
        },
        "warnings": warnings,
        "license_evidence": licenses,
        "artifacts": artifacts,
        "evidence": evidence,
    }
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=pathlib.Path, default=pathlib.Path("build/uf2-upstream-corpus"))
    parser.add_argument("--manifest", type=pathlib.Path, default=None,
                        help="optional path to write a copy of the corpus manifest")
    parser.add_argument("--analysis-revision", default="0.0.1-local")
    args = parser.parse_args()
    manifest = acquire(args.output_dir, args.analysis_revision)
    rendered = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    (args.output_dir / "manifest.json").write_text(rendered, encoding="utf-8")
    if args.manifest is not None:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(rendered, encoding="utf-8")
    print(json.dumps({
        "counts": manifest["counts"],
        "warnings": manifest["warnings"],
        "execution_performed": False,
        "manifest": str(args.output_dir / "manifest.json"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
