"""Walk the bytes of a FIT file (or a chain of FIT files) and collect findings."""

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .basetypes import BASE_TYPES, endian_bit
from .crc import crc16

STOP = "; stopped reading"
SIGNATURE = b".FIT"
TIMESTAMP_FIELD = 253
DEVELOPER_DATA_ID = 207
FIELD_DESCRIPTION = 206


@dataclass(frozen=True)
class Finding:
    check_id: str
    severity: str
    offset: int
    message: str


@dataclass
class Report:
    findings: List[Finding] = field(default_factory=list)
    timestamps: List[Tuple[int, int]] = field(default_factory=list)
    files: int = 0

    @property
    def has_error(self) -> bool:
        return any(f.severity == "error" for f in self.findings)

    def add(self, check_id: str, severity: str, offset: int, message: str) -> None:
        self.findings.append(Finding(check_id, severity, offset, message))


@dataclass(frozen=True)
class Definition:
    offset: int
    global_number: int
    big_endian: bool
    fields: Tuple[Tuple[int, int, int], ...]
    dev_fields: Tuple[Tuple[int, int, int], ...]
    bad_fields: Tuple[int, ...]

    @property
    def size(self) -> int:
        return sum(f[1] for f in self.fields) + sum(f[1] for f in self.dev_fields)


class Stop(Exception):
    """Raised after a finding that loses the record framing."""


def rebuild_timestamp(previous: int, offset: int) -> int:
    """Rebuild a compressed timestamp from the previous timestamp and a 5-bit offset."""
    value = (previous & 0xFFFFFFE0) + offset
    if offset < (previous & 0x1F):
        value += 0x20
    return value & 0xFFFFFFFF


def starts_file(data: bytes, pos: int) -> bool:
    """True when the bytes at pos could start another FIT file header."""
    if len(data) - pos < 12:
        return False
    size = data[pos]
    return size >= 12 and size != 13 and data[pos + 8:pos + 12] == SIGNATURE


def check_bytes(data: bytes) -> Report:
    """Check a whole input: one FIT file or a chain of FIT files."""
    report = Report()
    pos = 0
    try:
        while True:
            report.files += 1
            pos = _check_file(data, pos, report)
            if pos == len(data):
                break
            if not starts_file(data, pos):
                report.add("trailing-bytes", "error", pos,
                           f"{len(data) - pos} bytes after the file CRC do not start another FIT file")
                break
    except Stop:
        pass
    return report


def _check_file(data: bytes, pos: int, report: Report) -> int:
    remaining = len(data) - pos
    if remaining < 12:
        report.add("truncated-header", "error", pos,
                   f"a file header needs at least 12 bytes, only {remaining} left{STOP}")
        raise Stop
    size = data[pos]
    if size < 12 or size == 13:
        report.add("header-size", "error", pos, f"header size {size} is below 12 or is 13{STOP}")
        raise Stop
    if remaining < size:
        report.add("truncated-header", "error", pos,
                   f"header size {size} but only {remaining} bytes left{STOP}")
        raise Stop
    signature = data[pos + 8:pos + 12]
    if signature != SIGNATURE:
        report.add("signature", "error", pos + 8,
                   f'data type bytes are 0x{signature.hex()}, not ".FIT" (0x2e464954){STOP}')
        raise Stop
    if size != 12 and size != 14:
        report.add("header-size-unusual", "warning", pos, f"header size {size} is neither 12 nor 14")
    if size >= 14:
        stated = struct.unpack_from("<H", data, pos + 12)[0]
        computed = crc16(data[pos:pos + 12])
        if stated != 0 and stated != computed:
            report.add("header-crc", "error", pos + 12,
                       f"header CRC 0x{stated:04x} is not 0x0000 and does not match 0x{computed:04x}")
    data_size = struct.unpack_from("<I", data, pos + 4)[0]
    start = pos + size
    end = start + data_size
    if end + 2 > len(data):
        report.add("data-size-exceeds-file", "error", pos + 4,
                   f"data size {data_size} needs {size + data_size + 2} bytes with header and CRC, "
                   f"only {remaining} left{STOP}")
        raise Stop
    stated = struct.unpack_from("<H", data, end)[0]
    computed = crc16(data[pos:end])
    if stated != computed:
        report.add("file-crc", "error", end, f"file CRC 0x{stated:04x} does not match 0x{computed:04x}")
    _walk_records(data, start, end, report)
    return end + 2


def _walk_records(data: bytes, start: int, end: int, report: Report) -> None:
    definitions: Dict[int, Definition] = {}
    last_timestamp: Optional[int] = None
    dev_indexes: Set[int] = set()
    described: Set[Tuple[int, int]] = set()
    reported_dev: Set[Tuple[int, str, int, int]] = set()
    invalid_seen: Dict[Tuple[int, int], List[Any]] = {}
    pos = start
    while pos < end:
        header = data[pos]
        if header & 0x80:
            local = (header >> 5) & 0x03
            definition = _data_definition(definitions, local, pos, report)
            values = _read_data(data, pos, end, definition, report)
            if last_timestamp is None:
                report.add("compressed-without-timestamp", "error", pos,
                           "compressed timestamp record has no earlier full timestamp")
            else:
                last_timestamp = rebuild_timestamp(last_timestamp, header & 0x1F)
                report.timestamps.append((pos, last_timestamp))
        else:
            bits = [str(b) for b in (4, 5) if header & (1 << b) and (b == 4 or not header & 0x40)]
            if bits:
                report.add("reserved-header-bit", "warning", pos,
                           f"record header 0x{header:02x} sets reserved bit {' and '.join(bits)}")
            local = header & 0x0F
            if header & 0x40:
                definitions[local] = _read_definition(data, pos, end, bool(header & 0x20), report)
                pos += 1 + 5 + 3 * len(definitions[local].fields)
                if header & 0x20:
                    pos += 1 + 3 * len(definitions[local].dev_fields)
                continue
            definition = _data_definition(definitions, local, pos, report)
            values = _read_data(data, pos, end, definition, report)
            stamp = _full_timestamp(definition, values)
            if stamp is not None:
                last_timestamp = stamp
        _check_dev_fields(definition, pos, dev_indexes, described, reported_dev, report)
        _track(definition, values, pos, invalid_seen, dev_indexes, described, report)
        pos += 1 + definition.size
    for (global_number, number), seen in invalid_seen.items():
        offset, count, all_invalid, type_number = seen
        if count >= 2 and all_invalid:
            report.add("all-invalid", "info", offset,
                       f"global message {global_number} field {number} ({BASE_TYPES[type_number].name}) "
                       f"holds only the invalid value in all {count} data messages")


def _full_timestamp(definition: Definition, values: Dict[int, List[int]]) -> Optional[int]:
    """The valid value of field 253 when it is 4 bytes of a 4-byte base type, else None."""
    for i, (number, size, base) in enumerate(definition.fields):
        if (number == TIMESTAMP_FIELD and size == 4 and i not in definition.bad_fields
                and BASE_TYPES[base & 0x1F].size == 4):
            value = values[number][0]
            if value == BASE_TYPES[base & 0x1F].invalid:
                return None
            return value
    return None


def _data_definition(definitions: Dict[int, Definition], local: int, pos: int, report: Report) -> Definition:
    if local not in definitions:
        report.add("undefined-local", "error", pos, f"data record for local type {local} has no definition{STOP}")
        raise Stop
    return definitions[local]


def _past(pos: int, end: int, report: Report) -> None:
    report.add("record-past-data", "error", pos, f"record runs past the end of the data records at byte {end}{STOP}")
    raise Stop


def _read_definition(data: bytes, pos: int, end: int, has_dev: bool, report: Report) -> Definition:
    if pos + 6 > end:
        _past(pos, end, report)
    reserved, architecture = data[pos + 1], data[pos + 2]
    count = data[pos + 5]
    length = 6 + 3 * count
    if pos + length > end:
        _past(pos, end, report)
    dev_count = 0
    if has_dev:
        if pos + length + 1 > end:
            _past(pos, end, report)
        dev_count = data[pos + length]
        if pos + length + 1 + 3 * dev_count > end:
            _past(pos, end, report)
    big = architecture == 1
    global_number = struct.unpack_from(">H" if big else "<H", data, pos + 3)[0]
    if reserved != 0:
        report.add("definition-reserved", "warning", pos + 1, f"definition reserved byte is 0x{reserved:02x}, not 0")
    if architecture > 1:
        report.add("architecture", "error", pos + 2,
                   f"architecture byte is {architecture}, not 0 (little endian) or 1 (big endian)")
    if count == 0 and dev_count == 0:
        report.add("zero-fields", "warning", pos, f"definition for global message {global_number} has no fields")
    fields = []
    bad = []
    for i in range(count):
        at = pos + 6 + 3 * i
        number, size, base = data[at], data[at + 1], data[at + 2]
        fields.append((number, size, base))
        if not _field_ok(number, size, base, at, global_number, report):
            bad.append(i)
    dev_fields = []
    for i in range(dev_count):
        at = pos + length + 1 + 3 * i
        number, size, index = data[at], data[at + 1], data[at + 2]
        dev_fields.append((number, size, index))
    return Definition(pos, global_number, big, tuple(fields), tuple(dev_fields), tuple(bad))


def _check_dev_fields(definition: Definition, pos: int, dev_indexes: Set[int],
                      described: Set[Tuple[int, int]],
                      reported_dev: Set[Tuple[int, str, int, int]],
                      report: Report) -> None:
    for number, _size, index in definition.dev_fields:
        if index not in dev_indexes:
            key = (definition.offset, "dev-index-undeclared", index, number)
            if key not in reported_dev:
                reported_dev.add(key)
                report.add("dev-index-undeclared", "error", pos,
                           f"developer field {number} uses developer data index {index}, "
                           "which no earlier developer_data_id message declared")
        elif (index, number) not in described:
            key = (definition.offset, "dev-field-undescribed", index, number)
            if key not in reported_dev:
                reported_dev.add(key)
                report.add("dev-field-undescribed", "error", pos,
                           f"developer field {number} of developer data index {index} has no earlier "
                           "field_description message")


def _field_ok(number: int, size: int, base: int, at: int, global_number: int, report: Report) -> bool:
    ok = True
    if number == 255:
        report.add("field-255", "warning", at, f"field number 255 is the invalid field number (global message {global_number})")
    if base & 0x60:
        report.add("base-type-reserved", "warning", at, f"field {number} base type 0x{base:02x} sets reserved bits 5 to 6")
    type_number = base & 0x1F
    if type_number not in BASE_TYPES:
        report.add("unknown-base-type", "warning", at, f"field {number} base type number {type_number} is not in Table 7 (0 to 16)")
        return False
    base_type = BASE_TYPES[type_number]
    expected = endian_bit(type_number)
    if (base >> 7) != expected:
        report.add("endian-bit", "error", at,
                   f"field {number} base type 0x{base:02x}: the endian bit must be {expected} for {base_type.name}")
        ok = False
    if size % base_type.size != 0:
        report.add("size-multiple", "error", at, f"field {number} size {size} is not a multiple of {base_type.size} ({base_type.name})")
        ok = False
    return ok and size > 0


def _read_data(data: bytes, pos: int, end: int, definition: Definition, report: Report) -> Dict[int, List[int]]:
    """Return the element values of each well-formed field, keyed by field number."""
    if pos + 1 + definition.size > end:
        _past(pos, end, report)
    order = "big" if definition.big_endian else "little"
    values: Dict[int, List[int]] = {}
    at = pos + 1
    for i, (number, size, base) in enumerate(definition.fields):
        if i not in definition.bad_fields:
            width = BASE_TYPES[base & 0x1F].size
            values[number] = [int.from_bytes(data[at + k:at + k + width], order) for k in range(0, size, width)]
        at += size
    return values


def _track(definition: Definition, values: Dict[int, List[int]], pos: int,
           invalid_seen: Dict[Tuple[int, int], List[Any]], dev_indexes: Set[int],
           described: Set[Tuple[int, int]], report: Report) -> None:
    number_of = definition.global_number
    if number_of == DEVELOPER_DATA_ID and 3 in values:
        dev_indexes.add(values[3][0])
    if number_of == FIELD_DESCRIPTION and 0 in values and 1 in values:
        dev_index, field_number = values[0][0], values[1][0]
        if dev_index not in dev_indexes:
            report.add("dev-index-undeclared", "error", pos,
                       f"field_description for developer field {field_number} uses developer data index {dev_index}, "
                       "which no earlier developer_data_id message declared")
        described.add((dev_index, field_number))
    for i, (number, size, base) in enumerate(definition.fields):
        if i in definition.bad_fields or base & 0x1F == 7:
            continue
        invalid = BASE_TYPES[base & 0x1F].invalid
        key = (number_of, number)
        is_invalid = all(v == invalid for v in values[number])
        seen = invalid_seen.get(key)
        if seen is None:
            invalid_seen[key] = [pos, 1, is_invalid, base & 0x1F]
        else:
            seen[1] += 1
            seen[2] = seen[2] and is_invalid
