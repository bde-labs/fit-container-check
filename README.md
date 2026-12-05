# fit-container-check

Check the header, CRCs, records, and file chain of a Garmin FIT file.

[![Checks](https://github.com/bde-labs/fit-container-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/fit-container-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing. Pass a FIT file on your machine.
uvx --from git+https://github.com/bde-labs/fit-container-check fit-container-check path/to/file.fit

# Or install as a CLI command, then pass a local file
pipx install git+https://github.com/bde-labs/fit-container-check
fit-container-check path/to/file.fit

# Or clone the repository and run the module
git clone https://github.com/bde-labs/fit-container-check.git && cd fit-container-check
python3 -B -m fit_container_check path/to/file.fit
```

A made-up one-file FIT with a valid header, definition, data records, and file CRC exits 0:

```
file.fit ok: no findings (1 file in the chain)
not checked: the global FIT profile (which fields belong to which message, scale, offset, units), the FIT epoch and local time, GPS semicircles, string contents, array sizes, manufacturer-specific messages
```

This repository does not commit a `.fit` sample. `tests/fitfiles.py` builds that file in memory. With no file, the command exits 2 and writes `usage: python3 -B -m fit_container_check [--json] FILE.fit...`. Exit 0 when no finding is an error, 1 when any finding is an error, and 2 for a usage error or a file that cannot be read or is larger than 64 MiB. `2` wins over `1`.

An offline checker for the outer structure of Garmin FIT files: the file header and its two CRCs, the data size, chained files, record headers, definition messages, compressed timestamps and developer fields.

This is an engineering demo. The tests use made-up files built in memory; no real activity, device, person or place is in this project. The tool checks structure, not sports meaning: it never works out pace, power or heart-rate zones. Garmin's FIT protocol page is the source of truth; if this tool and the page disagree, the page wins. This project is not affiliated with Garmin.

## Run

```
python3 -B -m fit_container_check [--json] FILE.fit...
```

Python 3.9 or newer, standard library only. The tool reads each file (at most 64 MiB), never writes a file and never opens a network connection.

Exit codes: `0` no error findings (warnings and info may be present), `1` at least one error finding, `2` a usage error or a file that cannot be read or is larger than 64 MiB. `2` wins over `1`; the other files are still checked.

## Output

One line per finding: `<file> <check-id> <severity>: <message> (byte <offset>)`. The offset counts from the start of the input, so in a chain of files it points into the right file. A file with no findings prints `<file> ok: no findings (<n> file(s) in the chain)`. A last line lists what is not checked.

`--json` prints one JSON object with each file's findings and the rebuilt compressed timestamps (`offset` of the record and the rebuilt 32-bit `value`).

After a finding that loses the record framing (`truncated-header`, `header-size`, `signature`, `data-size-exceeds-file`, `undefined-local`, `record-past-data`) the tool stops reading that input and the message ends with `stopped reading`.

## What it checks

| Check | Severity | Meaning |
|---|---|---|
| `truncated-header` | error | Fewer bytes left than a file header needs. |
| `header-size` | error | Header size byte below 12, or 13. |
| `signature` | error | Bytes 8 to 11 are not `.FIT`. |
| `header-size-unusual` | warning | Header size other than 12 or 14. |
| `header-crc` | error | The header CRC is not 0x0000 and does not match bytes 0 to 11. |
| `data-size-exceeds-file` | error | Header, data size and CRC run past the end of the input. |
| `file-crc` | error | The 2-byte CRC after the data records does not match. |
| `trailing-bytes` | error | Bytes after a file that do not start another FIT file. |
| `reserved-header-bit` | warning | Bit 4 of a normal record header, or bit 5 of a data record header, is set. |
| `undefined-local` | error | A data record uses a local type with no definition. |
| `record-past-data` | error | A record runs past the declared data size. |
| `definition-reserved` | warning | The reserved byte of a definition is not 0. |
| `architecture` | error | The architecture byte is not 0 or 1. |
| `zero-fields` | warning | A definition has no fields and no developer fields. |
| `field-255` | warning | Field number 255, the invalid field number. |
| `base-type-reserved` | warning | Bits 5 to 6 of a base type byte are set. |
| `unknown-base-type` | warning | Base type number above 16. |
| `endian-bit` | error | The base type's endian bit disagrees with its size. |
| `size-multiple` | error | A field size is not a multiple of its base type size. |
| `compressed-without-timestamp` | error | A compressed timestamp record comes before any full timestamp. |
| `dev-index-undeclared` | error | A developer field uses a developer data index with no earlier `developer_data_id` message. |
| `dev-field-undescribed` | error | A developer field has no earlier `field_description` message. |
| `all-invalid` | info | A field seen in two or more data messages holds only its type's invalid value. |

Compressed timestamps are rebuilt from the last full timestamp (field 253, 4 bytes of a 4-byte base type) of any message, with the 32-second rollover rule. For `all-invalid`, the base type is the one the field had the first time its message and field number pair was seen in the file. A chain of files is walked file by file, and every file is checked.

## Not checked

The global FIT profile (which fields belong to which message, scale, offset, units), the FIT epoch and local time, GPS semicircle values, string contents, array sizes, and manufacturer-specific messages. The tool does not repair or rewrite files.

## How three readers treat the same faults

Measured on the 29 made-up files in `tests/fitfiles.py` with `fitdecode` 0.11.0, `fitparse` 1.2.0 and Garmin's Python SDK `garmin-fit-sdk` 21.223.0. Loading a file without an error does not mean the file is valid.

| Fault | fitdecode | fitparse | Garmin Python SDK |
|---|---|---|---|
| Wrong file CRC, wrong header CRC, wrong signature, header size 13, data size too large, file cut mid-record | rejects | rejects | rejects |
| Data record before its definition; bytes after the CRC | rejects | rejects | decode error |
| Header size 16 | rejects | loads | rejects |
| Data size 5 bytes too small | rejects | loads | rejects |
| Header CRC 0x0000 | loads | loads | rejects |
| Field size not a multiple of its type; developer field with no ID or no description | loads with a warning | rejects | loads |
| 4-byte type without the endian bit | rejects | rejects | loads |
| Unknown base type | loads | loads | decode error |
| Compressed timestamp records (with or without an earlier full timestamp) | loads | loads | decode error |
| Reserved byte, architecture 2, reserved header bit, field 255, empty definition | loads | loads | loads |

## Sources

- Garmin, "FIT Protocol": https://developer.garmin.com/fit/articles/fit-protocol/fit_protocol.html (file header, CRC, chained files, record headers, compressed timestamp header, definition message, base types, developer data).
- The rules are restated in this project's own words; no Garmin SDK code or profile is copied.

## Test

```
bash check
```

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/fit-container-check/issues) or start a [discussion](https://github.com/bde-labs/fit-container-check/discussions). Run `bash check` from the repository root to verify all tests offline.
