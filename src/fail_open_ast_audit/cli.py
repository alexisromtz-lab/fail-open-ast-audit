"""Command line entry point: ``fail-open-audit <path>``."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import zipfile
from pathlib import Path

from . import __version__
from .detector import (
    FORMS,
    INSTRUMENT,
    Report,
    exit_code,
    scan_artifact,
    scan_source,
    scan_tree,
)

RC_MEASURED_CLEAN = 0
RC_BLOCKING = 1
RC_NOTHING_MEASURED = 2
RC_UNPARSED = 3
RC_USAGE = 20

MAX_EXAMPLES = 8


def _render(report: Report, notices: bool, examples: int) -> str:
    def breakdown(kinds) -> str:
        return " · ".join(f"{kind} {report.count(kind)}" for kind in kinds)

    subject = "artifact" if report.subject == "artifact" else "tree"
    stratum_1 = breakdown(("COLLAPSE", FORMS["F1"], FORMS["F2"]))
    stratum_2 = breakdown((FORMS["F4"], FORMS["F5"], FORMS["F3"], FORMS["F6"]))
    lines = [
        f"root      : {report.root}",
        f"instrument: {INSTRUMENT} {__version__} · subject {subject}",
        (
            f"sources   : {report.sources_scanned} of {report.sources_total} .py scanned"
            f" ({report.coverage:.1%}) · {report.skipped_tests} test file(s) skipped"
            f" · {len(report.unparsed)} unparsed"
        ),
        f"measured  : {report.seconds:.2f}s",
        f"stratum 1 : {report.stratum(1)} blocks by default · {stratum_1}",
        f"stratum 2 : {report.stratum(2)} blocks only on --strict · {stratum_2}",
        f"findings  : MARK {report.count('MARK')} · NOTICE {report.count('NOTICE')}",
    ]
    blocking = report.blocking()
    if blocking:
        lines.append("")
        lines.append(
            "blocking findings (stratum 1"
            + (", promoted by --strict" if report.strict else "")
            + ")"
        )
        for finding in blocking[:examples]:
            shown = finding.default
            if isinstance(shown, str):
                shown = f'"{shown}"'
            lines.append(f"  {finding.locus}  {finding.kind}  default={shown}")
            lines.append(f"      {finding.source}")
        if len(blocking) > examples:
            lines.append(f"  ... {len(blocking) - examples} more (use --json for the full list)")
    if notices:
        blocked = {id(f) for f in blocking}
        rest = [f for f in report.findings if id(f) not in blocked]
        if rest:
            lines.append("")
            lines.append("informational")
            for finding in rest[:examples]:
                lines.append(f"  {finding.locus}  {finding.kind}  {finding.note}")
            if len(rest) > examples:
                lines.append(f"  ... {len(rest) - examples} more (use --json for the full list)")
    if report.unparsed:
        lines.append("")
        lines.append("unparsed sources (not measured, not zero)")
        lines.append(
            f"  hint: this run parsed with Python {sys.version_info.major}.{sys.version_info.minor};"
            " files using newer syntax need a newer interpreter"
        )
        for item in report.unparsed[:examples]:
            lines.append(f"  {item['path']}  {item['error']}")
        if len(report.unparsed) > examples:
            lines.append(f"  ... {len(report.unparsed) - examples} more (use --json for the full list)")
    code = exit_code(report)
    verdict = {
        0: "clean: no fail-open default found in the measured population",
        1: "blocking: a failure path is read as success",
        2: "nothing measured: no .py source under this root",
        3: "partial: some sources could not be parsed, so the count is a lower bound",
    }[code]
    if report.stratum(2) and not report.strict:
        verdict += (
            f" — {report.stratum(2)} stratum-2 finding(s) recorded, not blocking;"
            " rerun with --strict to promote them"
        )
    if report.skipped_tests:
        verdict += (
            f" — measured {report.sources_scanned} of {report.sources_total} sources;"
            f" {report.skipped_tests} test file(s) were not measured"
            " (rerun with --include-tests to cover them)"
        )
    lines.append("")
    lines.append(f"verdict   : {verdict}")
    lines.append(f"exit      : {code}")
    return "\n".join(lines)


def _self_test() -> int:
    cases = [
        # (snippet, expected kinds in order)
        ("def f(d):\n    return d.get('no_medido', 0)\n", ["COLLAPSE"]),
        ("def f(d):\n    return d.get('sin_dato', [])\n", ["COLLAPSE"]),
        ("def f(x):\n    return x or 0\n", []),
        ("def f(no_medido):\n    return no_medido or 0\n", ["COLLAPSE"]),
        ("def f(no_medido):\n    return no_medido if no_medido else False\n", ["COLLAPSE"]),
        ("def f(ley):\n    return all(x.get('ok', True) for x in ley)\n", ["DEFAULT_SUCCESS"]),
        ("def f(r):\n    return r.get('passed', True)\n", ["DEFAULT_SUCCESS"]),
        ("def f(r):\n    return r.get('ok', 0) == 0\n", []),
        ("def f(r):\n    return r.get('ok', False)\n", []),
        ("def f(d):\n    return d.get('no_medido', 'sin lectura')\n", ["MARK"]),
        ("def f(no_medido):\n    return no_medido or 'sin lectura'\n", ["MARK"]),
        ("def f(xs):\n    return sum(x for x in xs if x)\n", ["NOTICE"]),
        ("def f(d):\n    return d.get('no_medido', None)\n", ["COLLAPSE"]),
        ("def f(d):\n    return d['no_medido'] or 0\n", ["COLLAPSE"]),
        # stratum 1: the two forms whose lexicon names a verdict
        ("def f(d):\n    if not d.get('errors', []):\n        return True\n", ["ERROR_NEGADO"]),
        ("def f(t):\n    return t.get('success', True)\n", ["DEFAULT_SUCCESS"]),
        # stratum 2: shape-compatible, counted always, blocking only on --strict
        ("def f(d):\n    return all(x for x in d.get('checks', []))\n", ["ALL_VACUO"]),
        ("def f(xs):\n    return all(x for x in xs or [])\n", ["ALL_VACUO"]),
        (
            "def f():\n    try:\n        g()\n    except Exception:\n        return True\n",
            ["EXCEPT_TRUE"],
        ),
        # a handler that raises is not fail-open, whatever else it does
        ("def f():\n    try:\n        g()\n    except Exception:\n        raise\n", []),
        # stratum 2: counted always, blocking only on --strict
        (
            "def f():\n    try:\n        g()\n    except ImportError:\n        pass\n",
            ["EXCEPT_PASS"],
        ),
        ("def f(x):\n    assert x > 0\n    return x\n", ["ASSERT_VALIDACION"]),
    ]
    failures = 0
    for snippet, expected in cases:
        got = [f.kind for f in scan_source(snippet, "case.py")]
        if got != expected:
            failures += 1
            print(f"self-test FAIL: expected {expected}, got {got} :: {snippet.strip()!r}")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "pkg").mkdir()
        (root / "pkg" / "guards.py").write_text(
            "def verdict(records):\n    return all(r.get('ok', True) for r in records)\n",
            encoding="utf-8",
        )
        (root / "pkg" / "broken.py").write_text("def oops(:\n", encoding="utf-8")
        (root / "tests").mkdir()
        (root / "tests" / "test_guards.py").write_text(
            "def test_x():\n    assert True\n", encoding="utf-8"
        )
        report = scan_tree(root)
        if report.sources_scanned != 1 or len(report.findings) != 1:
            failures += 1
            print(f"self-test FAIL: tree scan expected 1 scanned / 1 finding, got {report}")
        if len(report.unparsed) != 1:
            failures += 1
            print(f"self-test FAIL: tree scan expected 1 unparsed, got {report.unparsed}")
        if report.skipped_tests != 1:
            failures += 1
            print(f"self-test FAIL: tree scan expected 1 skipped test, got {report.skipped_tests}")
        if (report.stratum(1), report.stratum(2)) != (1, 0):
            failures += 1
            print(f"self-test FAIL: strata expected 1/0, got {report.stratum(1)}/{report.stratum(2)}")
        if exit_code(report) != RC_BLOCKING:
            failures += 1
            print(f"self-test FAIL: exit code expected {RC_BLOCKING}, got {exit_code(report)}")
        if report.as_dict()["instrument"] != {"name": INSTRUMENT, "version": __version__}:
            failures += 1
            print("self-test FAIL: the receipt does not publish the instrument version")
        (root / "vacuum").mkdir()
        clean = scan_tree(root / "vacuum")
        if exit_code(clean) != RC_NOTHING_MEASURED:
            failures += 1
            print(f"self-test FAIL: empty universe expected {RC_NOTHING_MEASURED}, got {exit_code(clean)}")
        (root / "quiet").mkdir()
        (root / "quiet" / "a.py").write_text(
            "def f():\n    try:\n        g()\n    except ImportError:\n        pass\n", encoding="utf-8"
        )
        if exit_code(scan_tree(root / "quiet")) != RC_MEASURED_CLEAN:
            failures += 1
            print("self-test FAIL: stratum 2 must not block without --strict")
        if exit_code(scan_tree(root / "quiet", strict=True)) != RC_BLOCKING:
            failures += 1
            print("self-test FAIL: --strict must promote stratum 2 to blocking")
    with tempfile.TemporaryDirectory() as tmp:
        wheel = Path(tmp) / "demo-0.0.1-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr(
                "demo/guards.py",
                "def f(tool_use):\n    return tool_use.get('success', True)\n",
            )
            archive.writestr("demo/good.py", "def f(x):\n    return x\n")
        artifact = scan_artifact(wheel)
        if artifact.subject != "artifact" or artifact.sources_scanned != 2:
            failures += 1
            print(f"self-test FAIL: wheel scan expected 2 sources, got {artifact.sources_scanned}")
        if artifact.coverage != 1.0 or exit_code(artifact) != RC_BLOCKING:
            failures += 1
            print("self-test FAIL: wheel scan must measure every member and block on DEFAULT_SUCCESS")
        if sorted(p.name for p in Path(tmp).iterdir()) != [wheel.name]:
            failures += 1
            print("self-test FAIL: the wheel was extracted to disk")
    if failures:
        print(f"self-test: {failures} failure(s)")
        return 1
    print(f"self-test: {len(cases)} snippet(s) + 10 tree/artifact assertion(s) OK")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fail-open-audit",
        description=(
            "Statically find fail-open defaults in Python: six forms of the family, split in a "
            "blocking stratum and a reporting stratum. Reads a tree or a .whl; no imports, "
            "no extraction, no network."
        ),
    )
    parser.add_argument(
        "paths", nargs="*", help="one or more trees or .whl files to measure (default: .)"
    )
    parser.add_argument("--json", action="store_true", help="machine-readable report on stdout")
    parser.add_argument("--include-tests", action="store_true", help="measure test directories too")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="DIR",
        help="skip a directory name anywhere in the tree (repeatable)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="promote stratum 2 (except-true, vacuous all, except-pass, assert) to blocking",
    )
    parser.add_argument("--notices", action="store_true", help="show MARK and NOTICE examples")
    parser.add_argument("--examples", type=int, default=MAX_EXAMPLES, help="examples per section")
    parser.add_argument("--self-test", action="store_true", help="run the built-in checks and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: "list[str] | None" = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    if args.examples < 1:
        parser.error("--examples must be >= 1")
    targets = [Path(p) for p in (args.paths or ["."])]
    missing = [str(p) for p in targets if not p.exists()]
    if missing:
        print(f"error: no such path: {', '.join(missing)}", file=sys.stderr)
        return RC_USAGE
    reports = [
        scan_artifact(p, strict=args.strict)
        if p.is_file() and p.suffix == ".whl"
        else scan_tree(
            p, include_tests=args.include_tests, excludes=args.exclude, strict=args.strict
        )
        for p in targets
    ]
    if args.json:
        payload = reports[0].as_dict() if len(reports) == 1 else {"reports": [r.as_dict() for r in reports]}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for i, report in enumerate(reports):
            if i:
                print()
            print(_render(report, args.notices, args.examples))
    codes = [exit_code(r) for r in reports]
    for severe in (RC_NOTHING_MEASURED, RC_BLOCKING, RC_UNPARSED):
        if severe in codes:
            return severe
    return RC_MEASURED_CLEAN


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
