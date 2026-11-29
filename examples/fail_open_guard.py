"""Deliberately defective: the exact shapes this tool exists to find.

    PYTHONPATH=src python -m fail_open_ast_audit.cli examples
"""


def closes(ley):
    # A step that never stated "ok" is counted as passing.
    return all(x.get("ok", True) for x in ley)


def score(record):
    # "we could not measure" is published as a plausible zero.
    return record.get("no_medido", 0)
