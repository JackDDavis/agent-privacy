"""
Tests for _is_verification_command false positives.

Ensures that only actual verification commands (pytest, ruff, mypy, etc.)
are recognized, not commands that happen to contain those words as arguments.
"""
import os
import unittest

from privacy_router.hook_policy import _is_verification_command


class VerificationCommandTests(unittest.TestCase):
    """Tests for _is_verification_command accuracy."""

    # ===== TRUE POSITIVES =====

    def test_pytest_is_verification(self):
        self.assertTrue(_is_verification_command("pytest tests/"))

    def test_pytest_with_flags(self):
        self.assertTrue(_is_verification_command("pytest tests/ -v --tb=short"))

    def test_python_m_pytest(self):
        self.assertTrue(_is_verification_command("python -m pytest tests/"))

    def test_python3_m_pytest(self):
        self.assertTrue(_is_verification_command("python3 -m pytest tests/"))

    def test_python_m_unittest(self):
        self.assertTrue(_is_verification_command("python -m unittest discover"))

    def test_ruff_check(self):
        self.assertTrue(_is_verification_command("ruff check src/"))

    def test_mypy(self):
        self.assertTrue(_is_verification_command("mypy src/"))

    def test_tox(self):
        self.assertTrue(_is_verification_command("tox"))

    def test_nox(self):
        self.assertTrue(_is_verification_command("nox"))

    def test_rtk_pytest(self):
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk"
            self.assertTrue(_is_verification_command("rtk pytest tests/"))
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)

    def test_rtk_python_m_pytest(self):
        old = os.environ.get("PRIVACY_COMMAND_WRAPPERS", "")
        try:
            os.environ["PRIVACY_COMMAND_WRAPPERS"] = "rtk"
            self.assertTrue(_is_verification_command("rtk python -m pytest tests/"))
        finally:
            if old:
                os.environ["PRIVACY_COMMAND_WRAPPERS"] = old
            else:
                os.environ.pop("PRIVACY_COMMAND_WRAPPERS", None)

    # ===== FALSE POSITIVES FIXED =====

    def test_cat_pytest_ini_is_NOT_verification(self):
        """Reading pytest.ini is a file read, not running tests."""
        self.assertFalse(_is_verification_command("cat pytest.ini"))

    def test_echo_pytest_is_NOT_verification(self):
        """echo pytest is not running tests."""
        self.assertFalse(_is_verification_command("echo pytest"))

    def test_echo_ruff_is_NOT_verification(self):
        """echo ruff is not a linter."""
        self.assertFalse(_is_verification_command("echo ruff"))

    def test_grep_pytest_is_NOT_verification(self):
        """Searching for 'pytest' in files is not verification."""
        self.assertFalse(_is_verification_command("grep pytest requirements.txt"))

    def test_cat_mypy_ini_is_NOT_verification(self):
        """Reading mypy.ini is not running mypy."""
        self.assertFalse(_is_verification_command("cat mypy.ini"))

    def test_rg_pytest_is_NOT_verification(self):
        """Searching for 'pytest' string is not verification."""
        self.assertFalse(_is_verification_command("rg pytest setup.cfg"))

    # ===== NON-VERIFICATION COMMANDS =====

    def test_python_script_is_NOT_verification(self):
        self.assertFalse(_is_verification_command("python script.py"))

    def test_git_push_is_NOT_verification(self):
        self.assertFalse(_is_verification_command("git push"))

    def test_npm_test_is_NOT_verification(self):
        """npm test is not in the VERIFICATION_COMMANDS list."""
        self.assertFalse(_is_verification_command("npm test"))

    def test_empty_is_NOT_verification(self):
        self.assertFalse(_is_verification_command(""))


if __name__ == "__main__":
    unittest.main()
