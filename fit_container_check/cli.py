"""Command line: python3 -B -m fit_container_check [--json] FILE.fit..."""

import json
import sys
from typing import Any, Callable, Dict, List, TextIO

from .walker import Report, check_bytes

MAX_BYTES = 64 * 1024 * 1024
USAGE = "usage: python3 -B -m fit_container_check [--json] FILE.fit..."
FOOTER = ("not checked: the global FIT profile (which fields belong to which message, scale, offset, units), "
          "the FIT epoch and local time, GPS semicircles, string contents, array sizes, "
          "manufacturer-specific messages")


class TooLarge(Exception):
    """The file is larger than MAX_BYTES."""


def read_file(path: str) -> bytes:
    with open(path, "rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise TooLarge
    return data


def render(name: str, report: Report) -> str:
    if not report.findings:
        return f"{name} ok: no findings ({report.files} file{'s' if report.files != 1 else ''} in the chain)\n"
    return "".join(f"{name} {f.check_id} {f.severity}: {f.message} (byte {f.offset})\n" for f in report.findings)


def to_json(name: str, report: Report) -> Dict[str, Any]:
    return {
        "file": name,
        "files_in_chain": report.files,
        "findings": [{"check": f.check_id, "severity": f.severity, "offset": f.offset, "message": f.message}
                     for f in report.findings],
        "timestamps": [{"offset": offset, "value": value} for offset, value in report.timestamps],
    }


def main(argv: List[str], stdout: TextIO, stderr: TextIO, reader: Callable[[str], bytes] = read_file) -> int:
    as_json = False
    names: List[str] = []
    for arg in argv:
        if arg == "--json" and not as_json:
            as_json = True
        elif arg.startswith("-"):
            stderr.write(USAGE + "\n")
            return 2
        else:
            names.append(arg)
    if not names:
        stderr.write(USAGE + "\n")
        return 2
    input_error = False
    any_error = False
    results: List[Dict[str, Any]] = []
    for name in names:
        try:
            data = reader(name)
        except TooLarge:
            stderr.write(f"{name}: input error: larger than {MAX_BYTES} bytes\n")
            input_error = True
            continue
        except OSError:
            stderr.write(f"{name}: input error: cannot read file\n")
            input_error = True
            continue
        report = check_bytes(data)
        any_error = any_error or report.has_error
        if as_json:
            results.append(to_json(name, report))
        else:
            stdout.write(render(name, report))
    if as_json:
        stdout.write(json.dumps({"files": results, "not_checked": FOOTER}, indent=2, sort_keys=True) + "\n")
    else:
        stdout.write(FOOTER + "\n")
    if input_error:
        return 2
    return 1 if any_error else 0

def main_cli() -> int:
    return main(sys.argv[1:], sys.stdout, sys.stderr)
