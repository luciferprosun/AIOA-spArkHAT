"""Safety invariants for the vendored sparkhat_browser package.

Adapted from MUSE CONSULTATION 01 tests/test_safety_invariants.py.
These tests never import Playwright: they parse the vendored sources
with ``ast`` / read them as text, so they run in the Core suite
(where Playwright is not installed) exactly as on a browser host.

Invariants:
* the Chromium sandbox is enabled (``CHROMIUM_SANDBOX is True``),
  and no sandbox-disabling flag is ever in the argument list
  actually passed to Chromium;
* the agent has no password-typing helper: no password-field
  selector is queried anywhere in the browser/handover modules.
"""
import ast
import unittest
from pathlib import Path

from runtime.browser_agent import sparkhat_browser as package

ROOT = Path(package.__file__).resolve().parent
FORBIDDEN = ("--no-sandbox", "--disable-setuid-sandbox", "--disable-sandbox")


def _load_module_ast(name):
    return ast.parse((ROOT / name).read_text(encoding="utf-8"))


def _module_constant(name, constant):
    tree = _load_module_ast(name)
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and target.id == constant:
                return ast.literal_eval(node.value)
    raise AssertionError(f"{constant} not found in {name}")


def _string_constants(tree):
    """String constants except docstrings (docstrings may explain
    the ban in words; only code strings can reach Chromium)."""
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (node.body and isinstance(node.body[0], ast.Expr)
                    and isinstance(node.body[0].value, ast.Constant)
                    and isinstance(node.body[0].value.value, str)):
                docstrings.add(id(node.body[0].value))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                and id(node) not in docstrings):
            yield node.value


class SparkhatBrowserSafetyTests(unittest.TestCase):
    def test_chromium_sandbox_is_enabled(self):
        # Playwright disables the sandbox by default; this codebase
        # must always opt back in.
        self.assertIs(True, _module_constant("browser.py", "CHROMIUM_SANDBOX"))

    def test_chromium_args_never_disable_sandbox(self):
        args = _module_constant("browser.py", "CHROMIUM_ARGS")
        self.assertTrue(args, "CHROMIUM_ARGS must not be empty")
        for arg in args:
            for bad in FORBIDDEN:
                self.assertNotIn(bad, arg, f"sandbox-disabling arg present: {arg!r}")
        # The launch call must opt back into the sandbox explicitly.
        source = (ROOT / "browser.py").read_text(encoding="utf-8")
        self.assertIn('"chromium_sandbox": CHROMIUM_SANDBOX', source)

    def test_extra_chromium_args_cannot_disable_the_sandbox(self):
        source = (ROOT / "browser.py").read_text(encoding="utf-8")
        for bad in FORBIDDEN:
            self.assertIn(bad, source)  # the refusal check names them
        self.assertIn("sandbox-disabling Chromium arg refused", source)

    def test_no_password_typing_helper_exists(self):
        """No password-field selector is queried anywhere in the
        production package (the synthetic test server's own login
        form is the only place a password input may exist)."""
        for name in ("browser.py", "handover.py", "core.py"):
            src = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(module=name):
                self.assertNotIn("input[type=password]", src)
                self.assertNotIn('type="password"', src)
                self.assertNotIn("type_password", src)

    def test_no_no_sandbox_flag_in_vendored_sources(self):
        """The forbidden flags may appear only in the single refusal
        check in browser.py that rejects them; never in an argument
        list or any other string constant."""
        found = set()
        for name in ("browser.py", "handover.py", "core.py", "egress.py", "cli.py"):
            tree = _load_module_ast(name)
            for value in _string_constants(tree):
                for bad in FORBIDDEN:
                    if bad in value:
                        found.add((name, value))
        self.assertEqual(
            {("browser.py", bad) for bad in FORBIDDEN},
            found,
            "forbidden sandbox flags found outside the browser.py refusal check",
        )


if __name__ == "__main__":
    unittest.main()
