"""Build made-up FIT files in memory. No real activity, device, person or place."""

import struct
from typing import Dict, List, Optional, Sequence, Tuple

from fit_container_check.crc import crc16

Field = Tuple[int, int, int]

T0 = 0x4190AB3B
FILE_ID_FIELDS: List[Field] = [(0, 1, 0x00), (1, 2, 0x84), (2, 2, 0x84), (3, 4, 0x8C), (4, 4, 0x86)]
RECORD_FIELDS: List[Field] = [(253, 4, 0x86), (3, 1, 0x02), (6, 2, 0x84)]


def header(data_size: int, size: int = 14, crc: Optional[int] = None, signature: bytes = b".FIT") -> bytes:
    """A file header; crc=None computes the header CRC."""
    first = struct.pack("<BBHI", size, 0x20, 2132, data_size) + signature
    if size < 14:
        return first[:size]
    value = crc16(first) if crc is None else crc
    return first + struct.pack("<H", value) + bytes(size - 14)


def definition(local: int, global_number: int, fields: Sequence[Field], big: bool = False,
               reserved: int = 0, architecture: Optional[int] = None,
               dev_fields: Optional[Sequence[Field]] = None) -> bytes:
    """A definition record; dev_fields adds the developer-data flag."""
    head = 0x40 | local | (0x20 if dev_fields is not None else 0)
    arch = (1 if big else 0) if architecture is None else architecture
    out = bytes([head, reserved, arch]) + struct.pack(">H" if big else "<H", global_number)
    out += bytes([len(fields)]) + b"".join(bytes(f) for f in fields)
    if dev_fields is not None:
        out += bytes([len(dev_fields)]) + b"".join(bytes(f) for f in dev_fields)
    return out


def data(local: int, content: bytes, extra: int = 0) -> bytes:
    """A normal data record; extra ORs reserved bits into the header."""
    return bytes([local | extra]) + content


def compressed(local: int, offset: int, content: bytes) -> bytes:
    """A compressed timestamp data record."""
    return bytes([0x80 | (local << 5) | offset]) + content


def fit_file(records: bytes, header_size: int = 14, header_crc: Optional[int] = None,
             data_size: Optional[int] = None, signature: bytes = b".FIT", crc_xor: int = 0) -> bytes:
    """A whole file: header, records and the file CRC."""
    size = len(records) if data_size is None else data_size
    body = header(size, header_size, header_crc, signature) + records
    return body + struct.pack("<H", crc16(body) ^ crc_xor)


def file_id(big: bool = False) -> bytes:
    end = ">" if big else "<"
    content = struct.pack(end + "BHHII", 4, 255, 1, 12345678, 1100000000)
    return definition(0, 0, FILE_ID_FIELDS, big=big) + data(0, content)


def record(stamp: int, heart_rate: int, speed: int, big: bool = False) -> bytes:
    return struct.pack((">" if big else "<") + "IBH", stamp, heart_rate, speed)


def records(heart_rates: Sequence[int] = (120, 121, 122), extra: Sequence[int] = (0, 0, 0)) -> bytes:
    """Three record data messages for local type 1."""
    return b"".join(data(1, record(T0 + i, hr, 3000 + i), extra[i]) for i, hr in enumerate(heart_rates))


def standard(record_fields: Sequence[Field] = RECORD_FIELDS, **kwargs: int) -> bytes:
    return file_id() + definition(1, 20, record_fields, **kwargs) + records()


def dev_records() -> bytes:
    return b"".join(data(1, record(T0 + i, 120 + i, 3000 + i) + bytes([7 + i])) for i in range(3))


DEV_ID = definition(2, 207, [(1, 16, 0x0D), (3, 1, 0x02)]) + data(2, bytes(range(1, 17)) + b"\x00")
DEV_DESC = definition(3, 206, [(0, 1, 0x02), (1, 1, 0x02), (2, 1, 0x02), (3, 16, 0x07)]) + data(
    3, b"\x00\x00\x02" + b"made_up_count".ljust(16, b"\x00"))
DEV_RECORD = definition(1, 20, RECORD_FIELDS, dev_fields=[(0, 1, 0)])

COMPRESSED = (
    file_id()
    + definition(1, 20, RECORD_FIELDS) + data(1, record(T0, 120, 3000))
    + definition(2, 20, [(3, 1, 0x02), (6, 2, 0x84)])
    + b"".join(compressed(2, off, struct.pack("<BH", 121 + i, 3001 + i))
               for i, off in enumerate((0x1B, 0x1D, 0x02, 0x05, 0x01)))
)
NO_STAMP = (
    file_id()
    + definition(2, 20, [(3, 1, 0x02), (6, 2, 0x84)])
    + b"".join(compressed(2, off, struct.pack("<BH", 121 + i, 3001 + i)) for i, off in enumerate((0x1B, 0x1D)))
)
BIG = file_id(big=True) + definition(1, 20, RECORD_FIELDS, big=True) + b"".join(
    data(1, record(T0 + i, 120 + i, 3000 + i, big=True)) for i in range(3))
GOOD = fit_file(standard())
GOOD_RECORDS = standard()
SIZE_3 = file_id() + definition(1, 20, [(253, 4, 0x86), (3, 1, 0x02), (6, 3, 0x84)]) + b"".join(
    data(1, record(T0 + i, 120 + i, 3000 + i) + b"\x00") for i in range(3))

CASES: Dict[str, bytes] = {
    "good-14": GOOD,
    "good-12": fit_file(standard(), header_size=12),
    "hdr-crc-zero": fit_file(standard(), header_crc=0),
    "big-endian-ok": fit_file(BIG),
    "chained": GOOD + GOOD,
    "compressed-rollover": fit_file(COMPRESSED),
    "dev-field-ok": fit_file(file_id() + DEV_ID + DEV_DESC + DEV_RECORD + dev_records()),
    "bad-file-crc": fit_file(standard(), crc_xor=0x0001),
    "bad-hdr-crc": fit_file(standard(), header_crc=0x1234),
    "bad-signature": fit_file(standard(), signature=b".FIX"),
    "data-size-too-large": fit_file(GOOD_RECORDS, data_size=len(GOOD_RECORDS) + 10),
    "data-size-too-small": fit_file(GOOD_RECORDS, data_size=len(GOOD_RECORDS) - 5),
    "trailing-bytes": GOOD + b"\x00\x01\x02\x03",
    "truncated-mid-record": GOOD[:len(GOOD) - 6],
    "data-before-def": fit_file(file_id() + records() + definition(1, 20, RECORD_FIELDS)),
    "hdr-size-13": b"\x0d" + GOOD[1:],
    "def-arch-2": fit_file(standard(architecture=2)),
    "endian-bit-clear": fit_file(standard([(253, 4, 0x06), (3, 1, 0x02), (6, 2, 0x84)])),
    "size-not-multiple": fit_file(SIZE_3),
    "compressed-no-timestamp-ref": fit_file(NO_STAMP),
    "dev-field-no-id": fit_file(file_id() + DEV_RECORD + dev_records()),
    "dev-field-undescribed": fit_file(file_id() + DEV_ID + DEV_RECORD + dev_records()),
    "hdr-size-16": fit_file(standard(), header_size=16),
    "def-reserved-nonzero": fit_file(standard(reserved=1)),
    "zero-fields": fit_file(standard() + definition(3, 21, [])),
    "field-255": fit_file(file_id() + definition(1, 20, RECORD_FIELDS + [(255, 1, 0x02)]) + b"".join(
        data(1, record(T0 + i, 120 + i, 3000 + i) + b"\x05") for i in range(3))),
    "unknown-base-type": fit_file(file_id() + definition(1, 20, RECORD_FIELDS + [(7, 1, 0x1F)]) + b"".join(
        data(1, record(T0 + i, 120 + i, 3000 + i) + b"\x05") for i in range(3))),
    "data-hdr-bit4": fit_file(file_id() + definition(1, 20, RECORD_FIELDS) + records(extra=(0, 0x10, 0))),
    "all-invalid-hr": fit_file(file_id() + definition(1, 20, RECORD_FIELDS) + records((0xFF, 0xFF, 0xFF))),
}
