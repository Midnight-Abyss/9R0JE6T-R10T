"""Bounded, offline fuzz entry points for Morrow's static binary parsers.

Coverage-guided mode is optional and uses Atheris. The deterministic smoke corpus
runs with the Python standard library and never executes analysed inputs.
"""
from __future__ import annotations

import io
import struct
import zlib
import zipfile
from pathlib import Path
from typing import Callable

from reverse_forge.analysis_orchestrator import AnalysisCancelled
from reverse_forge.archive_container_triage_engine import ArchiveContainerTriageEngine
from reverse_forge.elf_analyzer import ELFAnalyzer
from reverse_forge.macho_analyzer import MachOAnalyzer
from reverse_forge.pe_analyzer import PEAnalyzer

MAX_FUZZ_INPUT_BYTES = 8 * 1024 * 1024
MAX_ELF_INPUT_BYTES = 1024 * 1024
DEFAULT_MAX_CHECKPOINTS = 4096

_MACHO_MAGICS = {
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
}


class _CheckpointBudget:
    def __init__(self, limit: int):
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("max_checkpoints must be a non-negative integer")
        self.limit = limit
        self.count = 0

    def __call__(self) -> None:
        if self.count >= self.limit:
            raise AnalysisCancelled("fuzz_work_budget_exhausted")
        self.count += 1


def fuzz_one_input(data: bytes, *, max_checkpoints: int = DEFAULT_MAX_CHECKPOINTS) -> None:
    """Atheris target: route by file signature and let unexpected parser errors escape."""
    if not isinstance(data, bytes) or len(data) > MAX_FUZZ_INPUT_BYTES:
        return

    budget = _CheckpointBudget(max_checkpoints)
    try:
        if data.startswith(b"\x7fELF") and len(data) <= MAX_ELF_INPUT_BYTES:
            budget()
            ELFAnalyzer(data).analyze()
        elif data.startswith(b"MZ"):
            budget()
            PEAnalyzer(data, cancel_check=budget).analyze()
        elif len(data) >= 4 and data[:4] in _MACHO_MAGICS:
            budget()
            MachOAnalyzer(data, cancel_check=budget).analyze()

        is_zip = data.startswith(b"PK\x03\x04")
        is_pdf = data.startswith(b"%PDF-")
        is_ole2 = data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        is_pyinstaller = ArchiveContainerTriageEngine.PYINSTALLER_MAGIC in data[-4096:]
        if is_zip or is_pdf or is_ole2 or is_pyinstaller:
            budget()
            ArchiveContainerTriageEngine(cancel_check=budget).triage_container(data)
    except AnalysisCancelled as exc:
        if str(exc) != "fuzz_work_budget_exhausted":
            raise


def _empty_filename_zip_bytes(payload: bytes = b"empty-name-regression-seed") -> bytes:
    """Build a valid ZIP central-directory entry with a deliberately empty name."""
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    local_header = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,
        20,
        0,
        0,
        0,
        0,
        crc,
        len(payload),
        len(payload),
        0,
        0,
    )
    local_record = local_header + payload
    central_header = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50,
        20,
        20,
        0,
        0,
        0,
        0,
        crc,
        len(payload),
        len(payload),
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    central_offset = len(local_record)
    end_record = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        1,
        1,
        len(central_header),
        central_offset,
        0,
    )
    return local_record + central_header + end_record


def _named_smoke_seeds() -> list[tuple[str, bytes]]:
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("sample.bin", b"morrow-static-fuzz-seed")

    empty_name_zip = _empty_filename_zip_bytes()

    seeds = [
        ("00-empty.bin", b""),
        ("01-text.bin", b"not-a-binary"),
        ("02-elf-header.bin", b"\x7fELF" + bytes(60)),
        ("03-pe-header.bin", b"MZ" + bytes(126)),
        ("04-macho-header.bin", b"\xcf\xfa\xed\xfe" + bytes(60)),
        ("05-macho-fat-header.bin", b"\xca\xfe\xba\xbe" + bytes(60)),
        ("06-zip-small.zip", zip_buffer.getvalue()),
        ("07-zip-empty-name.zip", empty_name_zip),
        ("07-pdf-basic.pdf", b"%PDF-1.7\n" + b"/OpenAction"),
        ("08-ole2-basic.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(128)),
        (
            "09-pyinstaller-overlay.bin",
            b"MZ" + bytes(128) + ArchiveContainerTriageEngine.PYINSTALLER_MAGIC,
        ),
    ]

    fixture_dir = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
    for fixture in sorted(fixture_dir.glob("known_control_flow*.elf")):
        if fixture.is_file() and fixture.stat().st_size <= MAX_ELF_INPUT_BYTES:
            seeds.append((fixture.name, fixture.read_bytes()))
    return seeds


def _smoke_seeds() -> list[bytes]:
    return [data for _, data in _named_smoke_seeds()]


def write_seed_corpus(directory: str | Path) -> int:
    """Write stable synthetic and available compiled fixtures for Atheris."""
    corpus_dir = Path(directory).expanduser().resolve()
    corpus_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    for filename, data in _named_smoke_seeds():
        destination = corpus_dir / filename
        if not destination.exists() or destination.read_bytes() != data:
            destination.write_bytes(data)
        written += 1
    return written


def replay_corpus(directory: str | Path) -> int:
    """Replay every bounded, regular seed in a corpus directory deterministically."""
    corpus_dir = Path(directory).expanduser().resolve()
    if not corpus_dir.is_dir():
        raise ValueError("corpus_directory_must_exist")
    cases = 0
    for seed in sorted(corpus_dir.iterdir(), key=lambda item: item.name):
        if seed.is_symlink() or not seed.is_file():
            continue
        if seed.stat().st_size > MAX_FUZZ_INPUT_BYTES:
            continue
        try:
            fuzz_one_input(seed.read_bytes())
        except Exception as exc:
            raise RuntimeError(f"parser_corpus_seed_failed:{seed.name}") from exc
        cases += 1
    return cases


def run_smoke() -> int:
    """Run a deterministic seed-and-mutation set without optional fuzz dependencies."""
    cases = 0
    for seed in _smoke_seeds():
        fuzz_one_input(seed)
        cases += 1
        for offset in sorted({0, 1, 2, 3, 4, 7, 15, len(seed) - 1}):
            if 0 <= offset < len(seed):
                mutated = bytearray(seed)
                mutated[offset] ^= 0xFF
                fuzz_one_input(bytes(mutated))
                cases += 1
    return cases
