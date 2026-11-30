import re
from pathlib import Path

import fail_open_ast_audit


def test_installed_version_matches_pyproject():
    """The receipt publishes this string, so it cannot drift from the package metadata."""
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    declared = re.search(r'^version = "([^"]+)"', text, re.MULTILINE).group(1)
    assert fail_open_ast_audit.__version__ == declared
