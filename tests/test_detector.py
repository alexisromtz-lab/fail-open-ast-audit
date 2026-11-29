from pathlib import Path

import pytest

from fail_open_ast_audit import exit_code, scan_source, scan_tree


def kinds(code: str) -> list:
    return [f.kind for f in scan_source(code, "m.py")]


def test_collapse_on_unmeasured_key_with_falsy_default():
    assert kinds("def f(d):\n    return d.get('no_medido', 0)\n") == ["COLLAPSE"]
    assert kinds("def f(d):\n    return d.get('sin_dato', [])\n") == ["COLLAPSE"]
    assert kinds("def f(d):\n    return d.get('unknown', None)\n") == ["COLLAPSE"]


def test_collapse_on_unmeasured_name_in_or_and_ifexp():
    assert kinds("def f(no_medido):\n    return no_medido or 0\n") == ["COLLAPSE"]
    assert kinds("def f(no_medido):\n    return no_medido if no_medido else False\n") == ["COLLAPSE"]


def test_verdict_key_defaulting_to_true_is_the_mirror_defect():
    assert kinds("def f(ley):\n    return all(x.get('ok', True) for x in ley)\n") == ["DEFAULT_SUCCESS"]
    assert kinds("def f(r):\n    return r.get('passed', True)\n") == ["DEFAULT_SUCCESS"]


def test_narrow_default_on_a_verdict_key_is_not_reported():
    # 0 and False narrow the accepted set: a record that omits the key fails loudly.
    assert kinds("def f(r):\n    return r.get('ok', 0)\n") == []
    assert kinds("def f(r):\n    return r.get('ok', False)\n") == []
    assert kinds("def f(r):\n    return r.get('ok', [0])\n") == []


def test_a_declared_cause_is_a_mark_not_a_collapse():
    assert kinds("def f(d):\n    return d.get('no_medido', 'sin lectura')\n") == ["MARK"]


def test_a_name_outside_the_vocabulary_is_not_operand_of_interest():
    assert kinds("def f(x):\n    return x or 0\n") == []


def test_aggregate_filtering_on_a_bare_name_is_a_notice():
    assert kinds("def f(xs):\n    return sum(x for x in xs if x)\n") == ["NOTICE"]
    assert kinds("def f(xs):\n    return len([x for x in xs if x])\n") == ["NOTICE"]


def test_scan_tree_publishes_coverage_and_unparsed_frontier(tmp_path: Path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "guards.py").write_text(
        "def verdict(records):\n    return all(r.get('ok', True) for r in records)\n", encoding="utf-8"
    )
    (tmp_path / "pkg" / "broken.py").write_text("def oops(:\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")

    report = scan_tree(tmp_path)
    assert report.sources_scanned == 1
    assert report.skipped_tests == 1
    assert len(report.unparsed) == 1
    assert report.count("DEFAULT_SUCCESS") == 1
    assert report.coverage == pytest.approx(1 / 3)


def test_exit_codes_are_deterministic(tmp_path: Path):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert exit_code(scan_tree(empty)) == 2

    blocking = tmp_path / "blocking"
    blocking.mkdir()
    (blocking / "a.py").write_text("def f(r):\n    return r.get('ok', True)\n", encoding="utf-8")
    assert exit_code(scan_tree(blocking)) == 1

    partial = tmp_path / "partial"
    partial.mkdir()
    (partial / "a.py").write_text("x = 1\n", encoding="utf-8")
    (partial / "b.py").write_text("def oops(:\n", encoding="utf-8")
    assert exit_code(scan_tree(partial)) == 3

    # Nothing parsed at all: "nothing measured" outranks "partial frontier".
    blind = tmp_path / "blind"
    blind.mkdir()
    (blind / "a.py").write_text("def oops(:\n", encoding="utf-8")
    assert exit_code(scan_tree(blind)) == 2

    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "a.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    assert exit_code(scan_tree(clean)) == 0


def test_include_tests_measures_the_skipped_population(tmp_path: Path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text(
        "def f(r):\n    return r.get('ok', True)\n", encoding="utf-8"
    )
    assert exit_code(scan_tree(tmp_path)) == 2
    assert exit_code(scan_tree(tmp_path, include_tests=True)) == 1
