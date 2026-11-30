"""Static detection of fail-open and fail-silent defaults, without running the code.

The family has six forms. The split between the two strata is a criterion that
was measured, not a taste: a form blocks by default only when its *lexicon* names
a verdict, so "absent" provably reads as "passed" and no call site can rescue it.

``STRATUM 1`` — fail-open by vocabulary (blocks: exit 1 unless the caller says otherwise)

``DEFAULT_SUCCESS`` (F1)
    A wide default on a *verdict* key: ``x.get("ok", True)``. A record that never
    stated a result is born passing.
``ERROR_NEGADO`` (F2)
    A negated error key with a falsy default: ``if not d.get("errors", [])``. A
    record that never reported errors is read as "no errors".

Both take a verdict out of a key that is not there, and there is no reading of
that which is correct. Measured on published wheels: every stratum-1 finding in
the population was a real one.

``STRATUM 2`` — shape-compatible, direction undecided (counted, blocks with ``--strict``)

``EXCEPT_TRUE`` (F4)
    A handler that returns ``True`` and never raises. Fail-open in a capability
    probe, *fail-closed* in a liveness check where ``True`` means "do not touch
    it": ``except PermissionError: return True`` after ``os.kill(pid, 0)`` is the
    safe answer, not a defect. The AST cannot see which one it is.
``ALL_VACUO`` (F5)
    ``all(...)`` over ``d.get(k, [])`` or ``x or []``. True by vacancy — but the
    vacuous truth of a universal quantifier is *correct logic*; it only hurts
    when the caller needed non-emptiness, and that is a site-level fact.
``EXCEPT_PASS`` (F3)
    ``except X: pass``. Legitimate for optional imports, indistinguishable from a
    swallowed failure to a reader.
``ASSERT_VALIDACION`` (F6)
    ``assert`` in production code: ``python -O`` removes the check and the guard
    disappears without a word.

Demoting F4 and F5 cost nothing in recall and bought the gate its precision: on
prefect 3.9.5 they fire seven times and every one is a conservative default or a
guarded vacuous truth. A gate that returns ``1`` on a healthy orchestrator is
removed from CI within a week, and a removed gate reports nothing at all.
``--strict`` promotes the stratum for a team that wants the whole family.

Two shapes already in the family complete the picture. ``COLLAPSE`` is the mirror
of ``DEFAULT_SUCCESS``: a value named as *not measured* turned into a falsy scalar
or empty container, so a downstream reader cannot tell "nothing here" from "we
could not look". A default of ``0`` on a verdict key is deliberately **not**
reported: it narrows the accepted set to the success code, so a record that omits
the key fails loudly. The unsafe direction is the wide one.

``NOTICE`` is informational and never blocks: an aggregate (``sum``, ``max``,
``min``, ``len``) filtering on a bare name drops ``0`` and ``None`` alike.
``MARK`` is a non-empty string default: it does not invent a zero, it declares a
cause. Reported so the reader can see it was considered, not as a defect.

``COLLAPSE``
    A value named as *not measured* (``no_medido``, ``unknown``, ``sin_dato``...)
    is turned into a falsy scalar or empty container: ``x or 0``,
    ``d.get(k, [])``, ``x if x else False``. The result looks exactly like a
    measured zero, so downstream code cannot tell "nothing here" from
    "we could not look".

"""

from __future__ import annotations

import ast
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from ._version import __version__

SCHEMA = "fail-open-ast-audit/2"

INSTRUMENT = "fail-open-ast-audit"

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

ERROR_KEYS = frozenset(
    {
        "error",
        "errors",
        "err",
        "errs",
        "errores",
        "fallo",
        "fallos",
        "failure",
        "failures",
        "issues",
        "problems",
        "problemas",
    }
)

AGGREGATES = frozenset({"sum", "max", "min", "len"})

# The six forms of the family, published in every receipt so a run can be joined
# to a census of the family form by form.
FORMS = {
    "F1": "DEFAULT_SUCCESS",
    "F2": "ERROR_NEGADO",
    "F3": "EXCEPT_PASS",
    "F4": "EXCEPT_TRUE",
    "F5": "ALL_VACUO",
    "F6": "ASSERT_VALIDACION",
}
KIND_FORM = {kind: form for form, kind in FORMS.items()}

# Stratum 1 blocks by default; stratum 2 is counted always and blocks on --strict.
# Only the forms whose lexicon names a verdict stay in stratum 1. F4 and F5 were
# moved out after measuring them: on prefect 3.9.5 they fire 6 + 1 times and none
# of those is a defect (conservative `return True` in liveness probes, a vacuous
# `all` that the caller guards). COLLAPSE stays: it is the same failure read in
# the other direction, and its vocabulary is just as explicit.
LEVEL_1 = frozenset({"COLLAPSE", *(k for f, k in FORMS.items() if f in {"F1", "F2"})})
LEVEL_2 = frozenset({*(k for f, k in FORMS.items() if f in {"F3", "F4", "F5", "F6"})})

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
    def form(self) -> str:
        return KIND_FORM.get(self.kind, "-")

    @property
    def level(self) -> int:
        if self.kind in LEVEL_1:
            return 1
        return 2 if self.kind in LEVEL_2 else 0

    @property
    def blocking(self) -> bool:
        return self.level == 1

    def blocks(self, strict: bool = False) -> bool:
        return self.level == 1 or (strict and self.level == 2)

    def as_dict(self) -> dict:
        return {
            "locus": self.locus,
            "kind": self.kind,
            "form": self.form,
            "level": self.level,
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
    subject: str = "tree"
    strict: bool = False

    def count(self, kind: str) -> int:
        return sum(1 for f in self.findings if f.kind == kind)

    def stratum(self, level: int) -> int:
        return sum(1 for f in self.findings if f.level == level)

    def blocking(self, strict: "bool | None" = None) -> list:
        promote = self.strict if strict is None else strict
        return [f for f in self.findings if f.blocks(promote)]

    @property
    def coverage(self) -> float:
        if not self.sources_total:
            return 0.0
        return self.sources_scanned / self.sources_total

    def as_dict(self) -> dict:
        counts = {kind: self.count(kind) for kind in ("COLLAPSE", *FORMS.values())}
        counts["MARK"] = self.count("MARK")
        counts["NOTICE"] = self.count("NOTICE")
        return {
            "schema": SCHEMA,
            "instrument": {"name": INSTRUMENT, "version": __version__},
            "subject": self.subject,
            "root": self.root,
            "strict": self.strict,
            "seconds": round(self.seconds, 3),
            "sources": {
                "total_py": self.sources_total,
                "scanned": self.sources_scanned,
                "skipped_tests": self.skipped_tests,
                "coverage": round(self.coverage, 4),
            },
            "strata": {"level_1": self.stratum(1), "level_2": self.stratum(2)},
            "unparsed": self.unparsed,
            "counts": counts,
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


def _is_empty_container(node) -> bool:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
        return not node.elts if not isinstance(node, ast.Dict) else not node.keys
    return isinstance(node, ast.Constant) and node.value == ""


def _error_negado(node) -> "tuple[str, object] | None":
    """``not d.get(<error key>, <falsy>)`` — absence read as "no errors"."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        return None
    if node.func.attr != "get" or len(node.args) != 2:
        return None
    key = node.args[0]
    if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
        return None
    if key.value.lower() not in ERROR_KEYS:
        return None
    classified = _classify_default(node.args[1])
    if classified is None or classified[0] != "falsy":
        return None
    return key.value, classified[1]


def _vacuous_all(node) -> "str | None":
    """``all(...)`` over ``d.get(k, [])`` or ``x or []``: true by vacancy."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
        return None
    if node.func.id != "all" or not node.args:
        return None
    arg = node.args[0]
    if not isinstance(arg, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
        return None
    if not arg.generators:
        return None
    source = arg.generators[0].iter
    if isinstance(source, ast.Call) and isinstance(source.func, ast.Attribute):
        if source.func.attr == "get" and len(source.args) == 2:
            key = source.args[0]
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                if _is_empty_container(source.args[1]):
                    return key.value
        return None
    if isinstance(source, ast.BoolOp) and isinstance(source.op, ast.Or) and source.values:
        if _is_empty_container(source.values[-1]):
            return _name(source.values[0])
    return None


def _handler_statements(body) -> "list":
    """Statements of a handler, without entering a function or class scope."""
    stack = list(body)
    out = []
    while stack:
        stmt = stack.pop()
        out.append(stmt)
        if isinstance(stmt, ast.If):
            stack.extend(stmt.body)
            stack.extend(stmt.orelse)
        elif isinstance(stmt, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            stack.extend(stmt.body)
            stack.extend(getattr(stmt, "orelse", []) or [])
        elif isinstance(stmt, ast.Try) or type(stmt).__name__ == "TryStar":
            stack.extend(stmt.body)
            stack.extend(stmt.orelse)
            stack.extend(stmt.finalbody)
            for handler in stmt.handlers:
                stack.extend(handler.body)
    return out


def _except_returns_true(handler) -> bool:
    """A handler that announces success: returns ``True`` and never raises."""
    statements = _handler_statements(handler.body)
    if any(isinstance(s, ast.Raise) for s in statements):
        return False
    return any(
        isinstance(s, ast.Return)
        and isinstance(s.value, ast.Constant)
        and s.value.value is True
        for s in statements
    )


def _except_is_pass(handler) -> bool:
    """``except X: pass`` — or an ellipsis body, which reads the same."""
    if not handler.body:
        return False
    for stmt in handler.body:
        if isinstance(stmt, ast.Pass):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        ):
            continue
        return False
    return True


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
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            negated = _error_negado(node.operand)
            if negated is not None:
                record(
                    node,
                    "ERROR_NEGADO",
                    negated[0],
                    negated[1],
                    "a missing error key is negated into 'no errors'",
                )
        elif isinstance(node, ast.Assert):
            operand = _name(node.test) or type(node.test).__name__
            record(
                node,
                "ASSERT_VALIDACION",
                operand,
                "disabled under -O",
                "python -O removes the check and the guard disappears",
            )
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "all":
            source = _vacuous_all(node)
            if source is not None:
                record(
                    node,
                    "ALL_VACUO",
                    source,
                    "empty container",
                    "the universal quantifier is true by vacancy, not by evidence",
                )
        elif type(node).__name__ in {"Try", "TryStar"}:
            for handler in node.handlers:
                if _except_returns_true(handler):
                    record(
                        handler,
                        "EXCEPT_TRUE",
                        type(handler.type).__name__ if handler.type is not None else "bare except",
                        True,
                        "the failure path returns success and never raises",
                    )
                elif _except_is_pass(handler):
                    record(
                        handler,
                        "EXCEPT_PASS",
                        type(handler.type).__name__ if handler.type is not None else "bare except",
                        "pass",
                        "the failure is suppressed without a trace",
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
    strict: bool = False,
) -> Report:
    """Measure a tree and publish the coverage its number rests on."""
    base = Path(root).expanduser()
    report = Report(root=str(base), strict=strict)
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
    if report.blocking():
        return 1
    if report.unparsed:
        return 3
    return 0


def scan_artifact(path: "str | Path", strict: bool = False) -> Report:
    """Measure a wheel in memory: no extraction, no imports, coverage published."""
    whl = Path(path).expanduser()
    report = Report(root=str(whl), subject="artifact", strict=strict)
    if not whl.is_file():
        return report
    started = time.perf_counter()
    try:
        with zipfile.ZipFile(whl) as archive:
            members = sorted(
                name
                for name in archive.namelist()
                if name.endswith(".py") and ".dist-info/" not in name and not name.endswith("/")
            )
            report.sources_total = len(members)
            for name in members:
                try:
                    text = archive.read(name).decode("utf-8")
                except UnicodeDecodeError:
                    report.unparsed.append({"path": name, "error": "UnicodeDecodeError"})
                    continue
                try:
                    findings = scan_source(text, f"{whl.name}::{name}")
                except SyntaxError as exc:
                    report.unparsed.append(
                        {"path": name, "error": f"SyntaxError: {exc.msg} (line {exc.lineno})"}
                    )
                    continue
                report.sources_scanned += 1
                report.findings.extend(findings)
    except (zipfile.BadZipFile, OSError) as exc:
        report.unparsed.append({"path": whl.name, "error": f"{type(exc).__name__}: {exc}"})
    report.seconds = time.perf_counter() - started
    return report
