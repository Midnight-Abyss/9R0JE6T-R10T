import unittest

from reverse_forge.firmware_record_engine import (
    FirmwareRecordError,
    parse_intel_hex,
    parse_motorola_srec,
)


def ihex(kind, address, payload=b""):
    body = bytes([len(payload)]) + address.to_bytes(2, "big") + bytes([kind]) + payload
    checksum = (-sum(body)) & 0xFF
    return ":" + (body + bytes([checksum])).hex().upper()


def srec(kind, address, address_size, payload=b""):
    address_bytes = address.to_bytes(address_size, "big")
    count = len(address_bytes) + len(payload) + 1
    body = bytes([count]) + address_bytes + payload
    checksum = (~sum(body)) & 0xFF
    return "S" + kind + (body + bytes([checksum])).hex().upper()


class IntelHexTests(unittest.TestCase):
    def test_data_eof_and_sparse_segments(self):
        source = "\n".join([
            ihex(0, 0x1000, b"AB"),
            ihex(0, 0x1004, b"CD"),
            ihex(1, 0),
        ])
        report = parse_intel_hex(source)
        self.assertEqual(report.data_bytes, 4)
        self.assertEqual([(x.address, x.data) for x in report.segments],
                         [(0x1000, b"AB"), (0x1004, b"CD")])

    def test_extended_linear_address_and_start_address(self):
        source = "\n".join([
            ihex(4, 0, b"\x00\x01"),
            ihex(0, 0x0010, b"Z"),
            ihex(5, 0, b"\x00\x01\x00\x10"),
            ihex(1, 0),
        ])
        report = parse_intel_hex(source)
        self.assertEqual(report.segments[0].address, 0x10010)
        self.assertEqual(report.start_address, 0x10010)

    def test_s5_and_s6_count_records_are_independent_of_data_address_width(self):
        s2_source = "\n".join([
            srec("2", 0x100000, 3, b"AB"),
            srec("5", 1, 2),
            srec("8", 0x100000, 3),
        ])
        s2_report = parse_motorola_srec(s2_source)
        self.assertEqual(s2_report.data_bytes, 2)
        self.assertEqual(s2_report.start_address, 0x100000)

        s1_source = "\n".join([
            srec("1", 0x1000, 2, b"CD"),
            srec("6", 1, 3),
            srec("9", 0x1000, 2),
        ])
        s1_report = parse_motorola_srec(s1_source)
        self.assertEqual(s1_report.data_bytes, 2)
        self.assertEqual(s1_report.start_address, 0x1000)

    def test_rejects_bad_checksum(self):
        line = ihex(0, 0, b"A")[:-2] + "00"
        with self.assertRaisesRegex(FirmwareRecordError, "checksum_mismatch"):
            parse_intel_hex(line + "\n" + ihex(1, 0))

    def test_rejects_overlap(self):
        source = "\n".join([ihex(0, 0x10, b"AB"), ihex(0, 0x11, b"C"), ihex(1, 0)])
        with self.assertRaisesRegex(FirmwareRecordError, "overlapping_data"):
            parse_intel_hex(source)

    def test_requires_eof_and_rejects_trailing_record(self):
        with self.assertRaisesRegex(FirmwareRecordError, "missing_eof"):
            parse_intel_hex(ihex(0, 0, b"A"))
        with self.assertRaisesRegex(FirmwareRecordError, "record_after_eof"):
            parse_intel_hex("\n".join([ihex(1, 0), ihex(0, 0, b"A")]))


class MotorolaSrecTests(unittest.TestCase):
    def test_s1_data_count_and_termination(self):
        source = "\n".join([
            srec("0", 0, 2, b"fixture"),
            srec("1", 0x1000, 2, b"AB"),
            srec("5", 1, 2),
            srec("9", 0x1000, 2),
        ])
        report = parse_motorola_srec(source)
        self.assertEqual(report.data_bytes, 2)
        self.assertEqual(report.segments[0].address, 0x1000)
        self.assertEqual(report.segments[0].data, b"AB")
        self.assertEqual(report.start_address, 0x1000)

    def test_rejects_bad_checksum(self):
        line = srec("1", 0x1000, 2, b"A")[:-2] + "00"
        with self.assertRaisesRegex(FirmwareRecordError, "checksum_mismatch"):
            parse_motorola_srec("\n".join([line, srec("9", 0x1000, 2)]))

    def test_rejects_declared_count_mismatch(self):
        source = "\n".join([
            srec("1", 0x1000, 2, b"A"),
            srec("5", 2, 2),
            srec("9", 0x1000, 2),
        ])
        with self.assertRaisesRegex(FirmwareRecordError, "declared_data_count_mismatch"):
            parse_motorola_srec(source)

    def test_rejects_overlap_and_missing_termination(self):
        overlap = "\n".join([
            srec("1", 0x1000, 2, b"AB"),
            srec("1", 0x1001, 2, b"C"),
            srec("9", 0x1000, 2),
        ])
        with self.assertRaisesRegex(FirmwareRecordError, "overlapping_data"):
            parse_motorola_srec(overlap)
        with self.assertRaisesRegex(FirmwareRecordError, "missing_srec_termination"):
            parse_motorola_srec(srec("1", 0x1000, 2, b"A"))


if __name__ == "__main__":
    unittest.main()
