import io
import json
import struct
import unittest
from typing import Callable, List, Tuple

from fit_container_check.basetypes import BASE_TYPES, endian_bit
from fit_container_check.cli import FOOTER, MAX_BYTES, USAGE, TooLarge, main
from fit_container_check.crc import crc16
from fit_container_check.walker import Report, check_bytes, rebuild_timestamp

from tests.fitfiles import (
    CASES, DEV_DESC, DEV_ID, DEV_RECORD, GOOD, RECORD_FIELDS, T0, compressed, data, definition, dev_records,
    file_id, fit_file, record, records, standard,
)

Row = Tuple[str, str, int, str]


def rows(report: Report) -> List[Row]:
    return [(f.check_id, f.severity, f.offset, f.message) for f in report.findings]


def case(name: str) -> List[Row]:
    return rows(check_bytes(CASES[name]))


def reader_for(files: dict) -> Callable[[str], bytes]:
    def reader(name: str) -> bytes:
        value = files[name]
        if isinstance(value, Exception):
            raise value
        return value
    return reader


def run_cli(argv: List[str], files: dict) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, out, err, reader=reader_for(files))
    return code, out.getvalue(), err.getvalue()


class GoodFiles(unittest.TestCase):
    def test_good_14(self) -> None:
        self.assertEqual(case("good-14"), [])

    def test_good_12(self) -> None:
        self.assertEqual(case("good-12"), [])

    def test_hdr_crc_zero(self) -> None:
        self.assertEqual(case("hdr-crc-zero"), [])

    def test_big_endian_ok(self) -> None:
        self.assertEqual(case("big-endian-ok"), [])

    def test_chained(self) -> None:
        report = check_bytes(CASES["chained"])
        self.assertEqual(rows(report), [])
        self.assertEqual(report.files, 2)

    def test_compressed_rollover(self) -> None:
        report = check_bytes(CASES["compressed-rollover"])
        self.assertEqual(rows(report), [])
        self.assertEqual(report.timestamps, [(84, 0x4190AB3B), (88, 0x4190AB3D), (92, 0x4190AB42),
                                             (96, 0x4190AB45), (100, 0x4190AB61)])

    def test_dev_field_ok(self) -> None:
        self.assertEqual(case("dev-field-ok"), [])


class Errors(unittest.TestCase):
    def test_bad_file_crc(self) -> None:
        self.assertEqual(case("bad-file-crc"), [("file-crc", "error", 88, "file CRC 0x22a9 does not match 0x22a8")])

    def test_bad_hdr_crc(self) -> None:
        self.assertEqual(case("bad-hdr-crc"), [
            ("header-crc", "error", 12, "header CRC 0x1234 is not 0x0000 and does not match 0x9e3d")])

    def test_bad_signature(self) -> None:
        self.assertEqual(case("bad-signature"), [
            ("signature", "error", 8, 'data type bytes are 0x2e464958, not ".FIT" (0x2e464954); stopped reading')])

    def test_data_size_too_large(self) -> None:
        self.assertEqual(case("data-size-too-large"), [
            ("data-size-exceeds-file", "error", 4,
             "data size 84 needs 100 bytes with header and CRC, only 90 left; stopped reading")])

    def test_data_size_too_small(self) -> None:
        self.assertEqual(case("data-size-too-small"), [
            ("file-crc", "error", 83, "file CRC 0x4190 does not match 0x8dc3"),
            ("record-past-data", "error", 80, "record runs past the end of the data records at byte 83; stopped reading")])

    def test_trailing_bytes(self) -> None:
        self.assertEqual(case("trailing-bytes"), [
            ("trailing-bytes", "error", 90, "4 bytes after the file CRC do not start another FIT file")])

    def test_truncated_mid_record(self) -> None:
        self.assertEqual(case("truncated-mid-record"), [
            ("data-size-exceeds-file", "error", 4,
             "data size 74 needs 90 bytes with header and CRC, only 84 left; stopped reading")])

    def test_data_before_def(self) -> None:
        self.assertEqual(case("data-before-def"), [
            ("undefined-local", "error", 49, "data record for local type 1 has no definition; stopped reading")])

    def test_hdr_size_13(self) -> None:
        self.assertEqual(case("hdr-size-13"), [
            ("header-size", "error", 0, "header size 13 is below 12 or is 13; stopped reading")])

    def test_def_arch_2(self) -> None:
        self.assertEqual(case("def-arch-2"), [
            ("architecture", "error", 51, "architecture byte is 2, not 0 (little endian) or 1 (big endian)")])

    def test_endian_bit_clear(self) -> None:
        self.assertEqual(case("endian-bit-clear"), [
            ("endian-bit", "error", 55, "field 253 base type 0x06: the endian bit must be 1 for uint32")])

    def test_size_not_multiple(self) -> None:
        self.assertEqual(case("size-not-multiple"), [
            ("size-multiple", "error", 61, "field 6 size 3 is not a multiple of 2 (uint16)")])

    def test_compressed_no_timestamp_ref(self) -> None:
        message = "compressed timestamp record has no earlier full timestamp"
        self.assertEqual(case("compressed-no-timestamp-ref"), [
            ("compressed-without-timestamp", "error", 61, message),
            ("compressed-without-timestamp", "error", 65, message)])

    def test_dev_field_no_id(self) -> None:
        self.assertEqual(case("dev-field-no-id"), [
            ("dev-index-undeclared", "error", 68,
             "developer field 0 uses developer data index 0, which no earlier developer_data_id message declared")])

    def test_dev_field_undescribed(self) -> None:
        self.assertEqual(case("dev-field-undescribed"), [
            ("dev-field-undescribed", "error", 98,
             "developer field 0 of developer data index 0 has no earlier field_description message")])


class WarningsAndInfo(unittest.TestCase):
    def test_hdr_size_16(self) -> None:
        self.assertEqual(case("hdr-size-16"), [("header-size-unusual", "warning", 0, "header size 16 is neither 12 nor 14")])

    def test_def_reserved_nonzero(self) -> None:
        self.assertEqual(case("def-reserved-nonzero"), [
            ("definition-reserved", "warning", 50, "definition reserved byte is 0x01, not 0")])

    def test_zero_fields(self) -> None:
        self.assertEqual(case("zero-fields"), [
            ("zero-fields", "warning", 88, "definition for global message 21 has no fields")])

    def test_field_255(self) -> None:
        self.assertEqual(case("field-255"), [
            ("field-255", "warning", 64, "field number 255 is the invalid field number (global message 20)")])

    def test_unknown_base_type(self) -> None:
        self.assertEqual(case("unknown-base-type"), [
            ("unknown-base-type", "warning", 64, "field 7 base type number 31 is not in Table 7 (0 to 16)")])

    def test_data_hdr_bit4(self) -> None:
        self.assertEqual(case("data-hdr-bit4"), [
            ("reserved-header-bit", "warning", 72, "record header 0x11 sets reserved bit 4")])

    def test_all_invalid_hr(self) -> None:
        self.assertEqual(case("all-invalid-hr"), [
            ("all-invalid", "info", 64,
             "global message 20 field 3 (uint8) holds only the invalid value in all 3 data messages")])


class Rules(unittest.TestCase):
    def test_case_list_is_complete(self) -> None:
        self.assertEqual(len(CASES), 29)

    def test_crc_check_value(self) -> None:
        self.assertEqual(crc16(b"123456789"), 0xBB3D)
        self.assertEqual(crc16(b""), 0)

    def test_crc_over_whole_file_is_zero(self) -> None:
        self.assertEqual(crc16(GOOD), 0)

    def test_base_type_table(self) -> None:
        self.assertEqual(sorted(BASE_TYPES), list(range(17)))
        self.assertEqual([BASE_TYPES[n].size for n in range(17)], [1, 1, 1, 2, 2, 4, 4, 1, 4, 8, 1, 2, 4, 1, 8, 8, 8])
        self.assertEqual([endian_bit(n) for n in range(17)], [0, 0, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1])
        self.assertEqual(BASE_TYPES[3].invalid, 0x7FFF)
        self.assertEqual(BASE_TYPES[12].invalid, 0)

    def test_rebuild_page_example(self) -> None:
        previous = 0x4190AB3B
        rebuilt = []
        for offset in (0x1B, 0x1D, 0x02, 0x05, 0x01):
            previous = rebuild_timestamp(previous, offset)
            rebuilt.append(previous & 0xFF)
        self.assertEqual(rebuilt, [0x3B, 0x3D, 0x42, 0x45, 0x61])
        self.assertEqual(rebuild_timestamp(0xFFFFFFFF, 0), 0)

    def test_empty_input(self) -> None:
        self.assertEqual(rows(check_bytes(b"")), [
            ("truncated-header", "error", 0, "a file header needs at least 12 bytes, only 0 left; stopped reading")])

    def test_truncated_header(self) -> None:
        self.assertEqual(rows(check_bytes(GOOD[:13])), [
            ("truncated-header", "error", 0, "header size 14 but only 13 bytes left; stopped reading")])

    def test_header_size_below_12(self) -> None:
        self.assertEqual(rows(check_bytes(b"\x0b" + GOOD[1:])), [
            ("header-size", "error", 0, "header size 11 is below 12 or is 13; stopped reading")])

    def test_data_hdr_bit5(self) -> None:
        body = file_id() + definition(1, 20, RECORD_FIELDS) + records(extra=(0x20, 0x30, 0))
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("reserved-header-bit", "warning", 64, "record header 0x21 sets reserved bit 5"),
            ("reserved-header-bit", "warning", 72, "record header 0x31 sets reserved bit 4 and 5")])

    def test_definition_bit5_is_developer_flag(self) -> None:
        body = file_id() + definition(1, 20, RECORD_FIELDS, dev_fields=[]) + records()
        self.assertEqual(rows(check_bytes(fit_file(body))), [])

    def test_definition_bit4(self) -> None:
        body = file_id() + b"\x51" + definition(1, 20, RECORD_FIELDS)[1:] + records()
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("reserved-header-bit", "warning", 49, "record header 0x51 sets reserved bit 4")])

    def test_base_type_reserved_bits(self) -> None:
        body = standard([(253, 4, 0x86), (3, 1, 0x22), (6, 2, 0x84)])
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("base-type-reserved", "warning", 58, "field 3 base type 0x22 sets reserved bits 5 to 6")])

    def test_redefined_local(self) -> None:
        body = standard() + definition(1, 21, [(253, 4, 0x86), (0, 1, 0x00)]) + data(1, struct.pack("<IB", T0 + 9, 0))
        self.assertEqual(rows(check_bytes(fit_file(body))), [])

    def test_chain_error_in_second_file(self) -> None:
        second = bytearray(GOOD)
        second[-1] ^= 0x01
        report = check_bytes(GOOD + bytes(second))
        self.assertEqual(report.files, 2)
        self.assertEqual(rows(report), [("file-crc", "error", 178, "file CRC 0x23a8 does not match 0x22a8")])

    def test_compressed_undefined_local(self) -> None:
        body = standard() + compressed(3, 0x1C, b"\x00")
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("undefined-local", "error", 88, "data record for local type 3 has no definition; stopped reading")])

    def test_timestamp_from_any_message(self) -> None:
        body = (file_id() + definition(1, 21, [(253, 4, 0x86), (0, 1, 0x00)]) + data(1, struct.pack("<IB", 0x10, 0))
                + definition(2, 20, [(3, 1, 0x02)]) + compressed(2, 0x01, b"\x78"))
        report = check_bytes(fit_file(body))
        self.assertEqual(rows(report), [])
        self.assertEqual(report.timestamps, [(76, 0x21)])

    def test_short_timestamp_field_ignored(self) -> None:
        body = (file_id() + definition(1, 20, [(253, 1, 0x02), (3, 1, 0x02)]) + data(1, b"\x3b\x78")
                + definition(2, 20, [(3, 1, 0x02)]) + compressed(2, 0x01, b"\x79"))
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("compressed-without-timestamp", "error", 73, "compressed timestamp record has no earlier full timestamp")])

    def test_invalid_timestamp_not_used_as_reference(self) -> None:
        body = (file_id() + definition(1, 20, [(253, 4, 0x86), (3, 1, 0x02)]) + data(1, struct.pack("<IB", 0xFFFFFFFF, 120))
                + definition(2, 20, [(3, 1, 0x02)]) + compressed(2, 0x01, b"\x79"))
        report = check_bytes(fit_file(body))
        self.assertEqual(rows(report), [
            ("compressed-without-timestamp", "error", 76, "compressed timestamp record has no earlier full timestamp")])
        self.assertEqual(report.timestamps, [])

    def test_invalid_timestamp_preserves_prior_reference(self) -> None:
        body = (file_id() + definition(1, 20, [(253, 4, 0x86), (3, 1, 0x02)])
                + data(1, struct.pack("<IB", 0x4190AB3B, 120))
                + data(1, struct.pack("<IB", 0xFFFFFFFF, 121))
                + definition(2, 20, [(3, 1, 0x02)]) + compressed(2, 0x1D, b"\x7a"))
        report = check_bytes(fit_file(body))
        self.assertEqual(rows(report), [])
        self.assertEqual(report.timestamps, [(82, 0x4190AB3D)])

    def test_invalid_uint32z_timestamp_ignored(self) -> None:
        body = (file_id() + definition(1, 20, [(253, 4, 0x8C), (3, 1, 0x02)]) + data(1, struct.pack("<IB", 0, 120))
                + definition(2, 20, [(3, 1, 0x02)]) + compressed(2, 0x01, b"\x79"))
        report = check_bytes(fit_file(body))
        self.assertEqual(rows(report), [
            ("compressed-without-timestamp", "error", 76, "compressed timestamp record has no earlier full timestamp")])
        self.assertEqual(report.timestamps, [])

    def test_record_past_data_in_definition(self) -> None:
        body = file_id() + definition(1, 20, RECORD_FIELDS)[:5]
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("record-past-data", "error", 49, "record runs past the end of the data records at byte 54; stopped reading")])

    def test_all_invalid_needs_two_messages(self) -> None:
        body = file_id() + definition(1, 20, RECORD_FIELDS) + data(1, record(T0, 0xFF, 3000))
        self.assertEqual(rows(check_bytes(fit_file(body))), [])

    def test_all_invalid_big_endian_sint16(self) -> None:
        body = (file_id(big=True) + definition(1, 20, [(253, 4, 0x86), (2, 2, 0x83)], big=True)
                + b"".join(data(1, struct.pack(">Ih", T0 + i, 0x7FFF)) for i in range(2)))
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("all-invalid", "info", 61,
             "global message 20 field 2 (sint16) holds only the invalid value in all 2 data messages")])

    def test_strings_never_all_invalid(self) -> None:
        body = (file_id() + definition(1, 20, [(253, 4, 0x86), (9, 4, 0x07)])
                + b"".join(data(1, struct.pack("<I", T0 + i) + bytes(4)) for i in range(2)))
        self.assertEqual(rows(check_bytes(fit_file(body))), [])

    def test_dev_definition_before_metadata_passes(self) -> None:
        body = file_id() + DEV_RECORD + DEV_ID + DEV_DESC + dev_records()
        self.assertEqual(rows(check_bytes(fit_file(body))), [])

    def test_dev_field_description_before_id_fails(self) -> None:
        body = file_id() + DEV_RECORD + DEV_DESC + DEV_ID + dev_records()
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("dev-index-undeclared", "error", 86,
             "field_description for developer field 0 uses developer data index 0, "
             "which no earlier developer_data_id message declared")])

    def test_dev_data_before_field_description_fails(self) -> None:
        first_record = dev_records()[:9]
        later_records = dev_records()[9:]
        body = file_id() + DEV_RECORD + DEV_ID + first_record + DEV_DESC + later_records
        self.assertEqual(rows(check_bytes(fit_file(body))), [
            ("dev-field-undescribed", "error", 98,
             "developer field 0 of developer data index 0 has no earlier field_description message")])


class Cli(unittest.TestCase):
    def test_text_output_ok(self) -> None:
        code, out, err = run_cli(["a.fit", "b.fit"], {"a.fit": GOOD, "b.fit": CASES["chained"]})
        self.assertEqual(code, 0)
        self.assertEqual(out, "a.fit ok: no findings (1 file in the chain)\n"
                              "b.fit ok: no findings (2 files in the chain)\n" + FOOTER + "\n")
        self.assertEqual(err, "")

    def test_text_output_findings(self) -> None:
        code, out, _ = run_cli(["x.fit"], {"x.fit": CASES["data-size-too-small"]})
        self.assertEqual(code, 1)
        self.assertEqual(out, "x.fit file-crc error: file CRC 0x4190 does not match 0x8dc3 (byte 83)\n"
                              "x.fit record-past-data error: record runs past the end of the data records at byte 83; "
                              "stopped reading (byte 80)\n" + FOOTER + "\n")

    def test_json_output(self) -> None:
        code, out, _ = run_cli(["--json", "c.fit", "w.fit"],
                               {"c.fit": CASES["compressed-rollover"], "w.fit": CASES["hdr-size-16"]})
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {
            "files": [
                {"file": "c.fit", "files_in_chain": 1, "findings": [],
                 "timestamps": [{"offset": 84, "value": 1100000059}, {"offset": 88, "value": 1100000061},
                                {"offset": 92, "value": 1100000066}, {"offset": 96, "value": 1100000069},
                                {"offset": 100, "value": 1100000097}]},
                {"file": "w.fit", "files_in_chain": 1,
                 "findings": [{"check": "header-size-unusual", "severity": "warning", "offset": 0,
                               "message": "header size 16 is neither 12 nor 14"}],
                 "timestamps": []},
            ],
            "not_checked": FOOTER,
        })
        self.assertTrue(out.endswith("}\n"))

    def test_exit_codes(self) -> None:
        self.assertEqual(run_cli(["w.fit"], {"w.fit": CASES["field-255"]})[0], 0)
        self.assertEqual(run_cli(["i.fit"], {"i.fit": CASES["all-invalid-hr"]})[0], 0)
        self.assertEqual(run_cli(["g.fit", "e.fit"], {"g.fit": GOOD, "e.fit": CASES["bad-file-crc"]})[0], 1)

    def test_cannot_read(self) -> None:
        code, out, err = run_cli(["gone.fit", "e.fit"], {"gone.fit": OSError("x"), "e.fit": CASES["bad-file-crc"]})
        self.assertEqual(code, 2)
        self.assertEqual(err, "gone.fit: input error: cannot read file\n")
        self.assertTrue(out.startswith("e.fit file-crc error: "))

    def test_too_large(self) -> None:
        self.assertEqual(MAX_BYTES, 67108864)
        code, out, err = run_cli(["big.fit"], {"big.fit": TooLarge()})
        self.assertEqual(code, 2)
        self.assertEqual(err, "big.fit: input error: larger than 67108864 bytes\n")
        self.assertEqual(out, FOOTER + "\n")

    def test_usage_errors(self) -> None:
        for argv in ([], ["--json"], ["--json", "--json", "a.fit"], ["-x", "a.fit"], ["--help"]):
            code, out, err = run_cli(argv, {"a.fit": GOOD})
            self.assertEqual((code, out, err), (2, "", USAGE + "\n"), argv)


if __name__ == "__main__":
    unittest.main()
