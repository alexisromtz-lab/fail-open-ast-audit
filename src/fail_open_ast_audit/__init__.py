"""fail-open-ast-audit: find fail-open defaults in Python by AST, without running it."""

from ._version import __version__  # noqa: F401
from .detector import (  # noqa: F401
    FORMS,
    LEVEL_1,
    LEVEL_2,
    Finding,
    Report,
    exit_code,
    scan_artifact,
    scan_source,
    scan_tree,
)
