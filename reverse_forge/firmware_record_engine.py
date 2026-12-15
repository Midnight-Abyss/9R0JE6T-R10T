"""Strict, bounded parsers for Intel HEX and Motorola S-record images.

The parser reconstructs sparse address segments only; it never executes or loads
the represented firmware. Overlapping data records are rejected by default.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


class FirmwareRecordError(ValueError):
    """Malformed or inconsistent firmware record stream."""


@dataclass(frozen=True)
class FirmwareSegment:
    address: int
    data: bytes


@dataclass(frozen=True)
class FirmwareRecordReport:
    format: str
    record_count: int
    data_record_count: int
    data_bytes: int
    segments: List[FirmwareSegment]
    start_address: Optional[int]
    warnings: List[str]


def _segments(memory: Dict[int, int]) -> List[FirmwareSegment]:
    if not memory:
        return []
    addresses = sorted(memory)
    result: List[FirmwareSegment] = []
    start = previous = addresses[0]
    current = bytearray([memory[start]])
    for address in addresses[1:]:
        if address != previous + 1:
            result.append(FirmwareSegment(start, bytes(current)))
            start = address
            current = bytearray()
        current.append(memory[address])
        previous = address
    result.append(FirmwareSegment(start, bytes(current)))
    return result


def parse_intel_hex(text: str, *, max_records: int = 1_000_000,
                    max_data_bytes: int = 256 * 1024 * 1024) -> FirmwareRecordReport:
    memory: Dict[int, int] = {}
    upper = 0
    start_address: Optional[int] = None
    eof = False
    record_count = data_count = total = 0
    for line_number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if eof:
            raise FirmwareRecordError(f"record_after_eof:{line_number}")
        if not line.startswith(":") or len(line) < 11 or len(line) % 2 != 1:
            raise FirmwareRecordError(f"invalid_record_shape:{line_number}")
        try:
            record = bytes.fromhex(line[1:])
        except ValueError as exc:
            raise FirmwareRecordError(f"non_hex_record:{line_number}") from exc
        count = record[0]
        if len(record) != count + 5:
            raise FirmwareRecordError(f"byte_count_mismatch:{line_number}")
        if sum(record) & 0xFF:
            raise FirmwareRecordError(f"checksum_mismatch:{line_number}")
        address = int.from_bytes(record[1:3], "big")
        kind = record[3]
        payload = record[4:-1]
        record_count += 1
        if record_count > max_records:
            raise FirmwareRecordError("record_budget_exceeded")
        if kind == 0x00:
            absolute = upper + address
            if absolute + count > 0x1_0000_0000:
                raise FirmwareRecordError(f"address_overflow:{line_number}")
            if total + count > max_data_bytes:
                raise FirmwareRecordError("data_budget_exceeded")
            for offset, value in enumerate(payload):
                location = absolute + offset
                if location in memory:
                    raise FirmwareRecordError(f"overlapping_data:{line_number}:{location:#x}")
                memory[location] = value
            total += count
            data_count += 1
        elif kind == 0x01:
            if count or address:
                raise FirmwareRecordError(f"invalid_eof_record:{line_number}")
            eof = True
        elif kind == 0x02:
            if count != 2 or address:
                raise FirmwareRecordError(f"invalid_segment_address_record:{line_number}")
            upper = int.from_bytes(payload, "big") << 4
        elif kind == 0x03:
            if count != 4 or address:
                raise FirmwareRecordError(f"invalid_start_segment_record:{line_number}")
            cs = int.from_bytes(payload[:2], "big")
            ip = int.from_bytes(payload[2:], "big")
            start_address = (cs << 4) + ip
        elif kind == 0x04:
            if count != 2 or address:
                raise FirmwareRecordError(f"invalid_linear_address_record:{line_number}")
            upper = int.from_bytes(payload, "big") << 16
        elif kind == 0x05:
            if count != 4 or address:
                raise FirmwareRecordError(f"invalid_start_linear_record:{line_number}")
            start_address = int.from_bytes(payload, "big")
        else:
            raise FirmwareRecordError(f"unsupported_record_type:{kind:#x}:{line_number}")
    if not eof:
        raise FirmwareRecordError("missing_eof_record")
    return FirmwareRecordReport("intel_hex", record_count, data_count, total,
                                _segments(memory), start_address, [])


def parse_motorola_srec(text: str, *, max_records: int = 1_000_000,
                        max_data_bytes: int = 256 * 1024 * 1024) -> FirmwareRecordReport:
    address_lengths = {"0": 2, "1": 2, "2": 3, "3": 4,
                       "5": 2, "6": 3, "7": 4, "8": 3, "9": 2}
    data_types = {"1", "2", "3"}
    termination = {"7": "3", "8": "2", "9": "1"}
    memory: Dict[int, int] = {}
    start_address: Optional[int] = None
    record_count = data_count = total = 0
    declared_count: Optional[int] = None
    data_record_kind: Optional[str] = None
    header_seen = False
    terminated = False
    for line_number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if terminated:
            raise FirmwareRecordError(f"record_after_termination:{line_number}")
        if len(line) < 4 or line[0] != "S" or line[1] not in address_lengths:
            raise FirmwareRecordError(f"invalid_srec_shape:{line_number}")
        kind = line[1]
        try:
            record = bytes.fromhex(line[2:])
        except ValueError as exc:
            raise FirmwareRecordError(f"non_hex_srec:{line_number}") from exc
        if len(record) < 2 or len(record) != record[0] + 1:
            raise FirmwareRecordError(f"srec_count_mismatch:{line_number}")
        if (sum(record) & 0xFF) != 0xFF:
            raise FirmwareRecordError(f"srec_checksum_mismatch:{line_number}")
        address_len = address_lengths[kind]
        if record[0] < address_len + 1:
            raise FirmwareRecordError(f"srec_record_too_short:{line_number}")
        address = int.from_bytes(record[1:1 + address_len], "big")
        payload = record[1 + address_len:-1]
        record_count += 1
        if record_count > max_records:
            raise FirmwareRecordError("record_budget_exceeded")
        if kind in data_types:
            if declared_count is not None:
                raise FirmwareRecordError(f"data_record_after_count_record:{line_number}")
            if data_record_kind is not None and data_record_kind != kind:
                raise FirmwareRecordError(f"mixed_srec_data_record_types:{line_number}")
            data_record_kind = kind
            if total + len(payload) > max_data_bytes:
                raise FirmwareRecordError("data_budget_exceeded")
            for offset, value in enumerate(payload):
                location = address + offset
                if location > 0xFFFFFFFF:
                    raise FirmwareRecordError(f"srec_address_overflow:{line_number}")
                if location in memory:
                    raise FirmwareRecordError(f"overlapping_data:{line_number}:{location:#x}")
                memory[location] = value
            total += len(payload)
            data_count += 1
        elif kind in {"5", "6"}:
            if payload or declared_count is not None or data_record_kind is None:
                raise FirmwareRecordError(f"invalid_srec_count_record:{line_number}")
            if (kind == "5" and data_record_kind != "1") or (kind == "6" and data_record_kind not in {"2", "3"}):
                raise FirmwareRecordError(f"srec_count_type_mismatch:{line_number}")
            declared_count = address
        elif kind in {"7", "8", "9"}:
            if payload or start_address is not None:
                raise FirmwareRecordError(f"invalid_srec_termination:{line_number}")
            expected = termination[kind]
            if data_record_kind is not None and expected != data_record_kind:
                raise FirmwareRecordError(f"srec_termination_type_mismatch:{line_number}")
            if data_record_kind is None:
                raise FirmwareRecordError(f"srec_termination_without_data:{line_number}")
            start_address = address
            terminated = True
        elif kind == "0":
            if header_seen or data_record_kind is not None:
                raise FirmwareRecordError(f"misplaced_srec_header:{line_number}")
            header_seen = True
    if not terminated:
        raise FirmwareRecordError("missing_srec_termination")
    if declared_count is not None and declared_count != data_count:
        raise FirmwareRecordError(f"srec_declared_data_count_mismatch:{declared_count}!={data_count}")
    return FirmwareRecordReport("motorola_srec", record_count, data_count, total,
                                _segments(memory), start_address, [])
