"""fail-open-ast-audit: find fail-open defaults in Python by AST, without running it."""

__version__ = "0.1.1"

from .detector import Finding, Report, exit_code, scan_source, scan_tree  # noqa: F401
