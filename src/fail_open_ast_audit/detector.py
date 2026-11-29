"""Static detection of fail-open and fail-silent defaults, without running the code.

Two shapes are reported because they fail in opposite directions:

``COLLAPSE``
    A value named as *not measured* (``no_medido``, ``unknown``, ``sin_dato``...)
    is turned into a falsy scalar or empty container: ``x or 0``,
    ``d.get(k, [])``, ``x if x else False``. The result looks exactly like a
    measured zero, so downstream code cannot tell "nothing here" from
    "we could not look".

``DEFAULT_SUCCESS``
    The mirror image: a wide default on a *verdict* key (``ok``, ``passed``,
    ``verde``...). ``all(x.get("ok", True) for x in checks)`` reports success for
    a record that never stated one. Nothing named "unknown" ever appears, so no
    unmeasured-value vocabulary can find it.

A default of ``0`` on a verdict key is deliberately **not** reported: it narrows
the accepted set to the success code, so a record that omits the key fails
loudly. The unsafe direction is the wide one.

``NOTICE`` is informational and never blocks: an aggregate (``sum``, ``max``,
``min``, ``len``) filtering on a bare name drops ``0`` and ``None`` alike.

``MARK`` is a non-empty string default: it does not invent a zero, it declares a
cause. Reported so the reader can see it was considered, not as a defect.
"""

from __future__ import annotations

import ast
import time
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA = "fail-open-ast-audit/1"

UNMEASURED_NAMES = frozenset(
    {
        "no_medido",
        "no_medida",
        "no_medidos",
        "sin_medir",
        "sin_medicion",
        "sin_medida",
        "sin_dato",
        "sin_datos",
        "sin_autor",
        "unknown",
        "desconocido",
        "ambig",
        "ambiguo",
        "no_measure",
        "unmeasured",
    }
)

SUCCESS_KEYS = frozenset({"verde", "ok", "exito", "sano", "passed", "pass", "success"})

AGGREGATES = frozenset({"sum", "max", "min", "len"})

BLOCKING = frozenset({"COLLAPSE", "DEFAULT_SUCCESS"})

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "site-packages",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        "build",
        "dist",
    }
)

TEST_DIRS = frozenset({"test", "tests"})


@dataclass
class Finding:
    locus: str
    kind: str
    operand: str
    default: object
    source: str
    note: str

    @property
    def blocking(self) -> bool:
        return self.kind in BLOCKING

    def as_dict(self) -> dict:
        return {
            "locus": self.locus,
            "kind": self.kind,
            "operand": self.operand,
            "default": self.default,
            "source": self.source,
            "note": self.note,
        }


@dataclass
class Report:
    root: str
    sources_total: int = 0
    sources_scanned: int = 0
    skipped_tests: int = 0
    unparsed: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    seconds: float = 0.0

    def count(self, kind: str) -> int:
        return sum(1 for f in self.findings if f.kind == kind)

    @property
    def blocking(self) -> list:
        return [f for f in self.findings if f.blocking]

    @property
    def coverage(self) -> float:
        if not self.sources_total:
            return 0.0
        return self.sources_scanned / self.sources_total

    def as_dict(self) -> dict:
        return {
            "schema": SCHEMA,
            "root": self.root,
            "seconds": round(self.seconds, 3),
            "sources": {
                "total_py": self.sources_total,
                "scanned": self.sources_scanned,
                "skipped_tests": self.skipped_tests,
                "coverage": round(self.coverage, 4),
            },
            "unparsed": self.unparsed,
            "counts": {
                "COLLAPSE": self.count("COLLAPSE"),
                "DEFAULT_SUCCESS": self.count("DEFAULT_SUCCESS"),
                "MARK": self.count("MARK"),
                "NOTICE": self.count("NOTICE"),
            },
            "findings": [f.as_dict() for f in self.findings],
        }


def _name(node) -> "str | None":
    """The name an operand declares, without inferring types: ``x``, ``a.x``, ``d["x"]``."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        cut = getattr(node, "slice", None)
        if isinstance(cut, ast.Constant) and isinstance(cut.value, str):
            return cut.value
    return None


def _is_unmeasured(name: "str | None") -> bool:
    return bool(name) and name.lower() in UNMEASURED_NAMES


def _classify_default(node) -> "tuple[str, object] | None":
    """``("falsy", value)`` invents a zero, ``("mark", value)`` declares a cause, ``("text", "")`` neither."""
    if isinstance(node, ast.Constant):
        value = node.value
        if value is None:
            return ("falsy", None)
        if isinstance(value, bool):
            return ("falsy", value) if value is False else None
        if isinstance(value, (int, float)):
            return ("falsy", value) if value == 0 else None
        if isinstance(value, str):
            return ("text", "") if value == "" else ("mark", value)
        return None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and not node.elts:
        return ("falsy", type(node).__name__)
    if isinstance(node, ast.Dict) and not node.keys:
        return ("falsy", "dict")
    return None


def _asserts_success(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _aggregate_filters(node) -> "list[str]":
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
        return []
    if node.func.id not in AGGREGATES:
        return []
    names: "list[str]" = []
    for arg in node.args:
        if not isinstance(arg, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
            continue
        for gen in arg.generators:
            for cond in gen.ifs:
                if isinstance(cond, ast.Name):
                    names.append(cond.id)
    return names


def scan_source(text: str, path: str) -> "list[Finding]":
    """Findings of one source, ordered by line. No side effects."""
    tree = ast.parse(text)
    lines = text.splitlines()
    out: "list[Finding]" = []

    def record(node, kind: str, operand: str, default: object, note: str) -> None:
        line = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""
        out.append(
            Finding(
                locus=f"{path}:{node.lineno}",
                kind=kind,
                operand=str(operand),
                default=default if not isinstance(default, str) else default[:60],
                source=line[:160],
                note=note,
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            for i, value in enumerate(node.values[:-1]):
                operand = _name(value)
                if not _is_unmeasured(operand):
                    continue
                classified = _classify_default(node.values[i + 1])
                if classified is None:
                    continue
                shape, default = classified
                record(
                    node,
                    {"falsy": "COLLAPSE", "text": "NOTICE", "mark": "MARK"}[shape],
                    operand,
                    default,
                    "the unmeasured operand falls into a fixed default",
                )
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr != "get" or len(node.args) != 2:
                continue
            key = node.args[0]
            if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
                continue
            classified = _classify_default(node.args[1])
            if _is_unmeasured(key.value) and classified is not None:
                shape, default = classified
                record(
                    node,
                    {"falsy": "COLLAPSE", "text": "NOTICE", "mark": "MARK"}[shape],
                    key.value,
                    default,
                    "the key declares 'not measured' and its default closes it into a value",
                )
            elif key.value.lower() in SUCCESS_KEYS and _asserts_success(node.args[1]):
                record(
                    node,
                    "DEFAULT_SUCCESS",
                    key.value,
                    "success default",
                    "the default asserts success: a check that stated nothing is born passing",
                )
        elif isinstance(node, ast.IfExp):
            operand = _name(node.test)
            if not _is_unmeasured(operand):
                continue
            classified = _classify_default(node.orelse)
            if classified is None:
                continue
            shape, default = classified
            record(
                node,
                {"falsy": "COLLAPSE", "text": "NOTICE", "mark": "MARK"}[shape],
                operand,
                default,
                "the false branch replaces the unmeasured value with a fixed default",
            )
        else:
            for operand in _aggregate_filters(node):
                record(
                    node,
                    "NOTICE",
                    operand,
                    "filter",
                    "the filter drops 0 and None alike",
                )
    out.sort(key=lambda f: (f.locus.rsplit(":", 1)[0], int(f.locus.rsplit(":", 1)[1])))
    return out


def _sources(root: Path, include_tests: bool, extra_excludes: "set[str]") -> "tuple[list[Path], int]":
    """Subjects of the measurement, and how many .py of the tree were set aside as tests."""
    picked: "list[Path]" = []
    skipped = 0
    for path in root.rglob("*.py"):
        parts = path.relative_to(root).parts[:-1]
        if EXCLUDED_DIRS.intersection(parts) or extra_excludes.intersection(parts):
            continue
        if not path.is_file():
            continue
        if not include_tests and TEST_DIRS.intersection(parts):
            skipped += 1
            continue
        picked.append(path)
    return sorted(picked), skipped


def scan_tree(
    root: "str | Path",
    include_tests: bool = False,
    excludes: "list[str] | None" = None,
) -> Report:
    """Measure a tree and publish the coverage its number rests on."""
    base = Path(root).expanduser()
    report = Report(root=str(base))
    if not base.is_dir():
        return report
    started = time.perf_counter()
    extra = set(excludes or ())
    sources, skipped = _sources(base, include_tests, extra)
    report.skipped_tests = skipped
    report.sources_total = len(sources) + skipped
    for path in sources:
        rel = str(path.relative_to(base))
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:  # unreadable is unmeasured, never zero
            report.unparsed.append({"path": rel, "error": f"{type(exc).__name__}: {exc}"})
            continue
        try:
            findings = scan_source(text, rel)
        except SyntaxError as exc:
            report.unparsed.append({"path": rel, "error": f"SyntaxError: {exc.msg} (line {exc.lineno})"})
            continue
        report.sources_scanned += 1
        report.findings.extend(findings)
    report.seconds = time.perf_counter() - started
    return report


def exit_code(report: Report) -> int:
    """Deterministic: 2 nothing measured · 1 blocking · 3 unparsed frontier · 0 clean."""
    if report.sources_scanned == 0:
        return 2
    if report.blocking:
        return 1
    if report.unparsed:
        return 3
    return 0
