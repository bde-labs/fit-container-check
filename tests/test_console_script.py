"""Smoke test for the packaged console script."""
import importlib
import inspect
import io
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def project_scripts(path):
    found = {}
    in_scripts = False
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            in_scripts = line == "[project.scripts]"
            continue
        if not in_scripts or not line or line.startswith("#"):
            continue
        name, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        found[name.strip()] = value
    return found


def load_entry(target):
    module_name, func_name = target.split(":")
    module = importlib.import_module(module_name)
    return getattr(module, func_name)


def invoke(func, argv):
    out = io.StringIO()
    err = io.StringIO()
    saved = sys.argv
    sys.argv = list(argv)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = func()
    finally:
        sys.argv = saved
    return code, out.getvalue(), err.getvalue()


def load_checked(command, target):
    scripts = project_scripts(ROOT / "pyproject.toml")
    if scripts != {command: target}:
        raise AssertionError(scripts)
    func = load_entry(target)
    required = [
        item for item in inspect.signature(func).parameters.values()
        if item.default is inspect.Parameter.empty
        and item.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
    ]
    if required:
        raise AssertionError(required)
    return func

import tempfile


class ConsoleScriptTest(unittest.TestCase):
    def test_packaged_command_runs_sample(self):
        func = load_checked("fit-container-check", "fit_container_check.cli:main_cli")
        from tests.fitfiles import fit_file, standard
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "file.fit"
            path.write_bytes(fit_file(standard()))
            code, out, _err = invoke(func, ["fit-container-check", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("ok: no findings (1 file in the chain)", out)
        self.assertIn("not checked:", out)
        bad, _out, err = invoke(func, ["fit-container-check"])
        self.assertEqual(bad, 2)
        self.assertIn("usage:", err)


if __name__ == "__main__":
    unittest.main()
