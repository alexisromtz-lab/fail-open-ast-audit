import json
import sys
import zipfile

from fail_open_ast_audit.cli import main


def test_self_test_passes():
    assert main(["--self-test"]) == 0


def test_json_report_carries_sources_counts_and_interval(tmp_path, capsys):
    (tmp_path / "guards.py").write_text(
        "def v(rows):\n    return all(r.get('ok', True) for r in rows)\n", encoding="utf-8"
    )
    assert main([str(tmp_path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "fail-open-ast-audit/2"
    assert payload["instrument"] == {"name": "fail-open-ast-audit", "version": __import__("fail_open_ast_audit").__version__}
    assert payload["sources"] == {"total_py": 1, "scanned": 1, "skipped_tests": 0, "coverage": 1.0}
    assert payload["counts"]["DEFAULT_SUCCESS"] == 1
    assert payload["findings"][0]["locus"] == "guards.py:2"


def test_text_report_is_quiet_about_exit_code_zero(tmp_path, capsys):
    (tmp_path / "clean.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    assert main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "clean" in out and "exit      : 0" in out


def test_missing_path_is_a_usage_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope")]) == 20
    assert "no such path" in capsys.readouterr().err


def test_multiple_trees_take_the_most_severe_code(tmp_path, capsys):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "a.py").write_text("x = 1\n", encoding="utf-8")
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "b.py").write_text("def f(r):\n    return r.get('ok', True)\n", encoding="utf-8")
    assert main([str(clean), str(bad), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["reports"]) == 2


def test_a_clean_verdict_carries_the_population_it_did_not_measure(tmp_path, capsys):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "guards.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_guards.py").write_text("y = 2\n", encoding="utf-8")
    assert main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "1 of 2 sources" in out
    assert "1 test file(s) were not measured" in out
    assert "--include-tests" in out


def test_a_wheel_argument_reaches_the_artifact_subject(tmp_path, capsys):
    wheel = tmp_path / "demo-0.0.1-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("demo/g.py", "def f(r):\n    return r.get('ok', True)\n")
    assert main([str(wheel), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["subject"] == "artifact"
    assert payload["sources"]["coverage"] == 1.0
    assert payload["findings"][0]["locus"] == "demo-0.0.1-py3-none-any.whl::demo/g.py:2"


def test_strict_promotes_stratum_two_in_the_verdict(tmp_path, capsys):
    (tmp_path / "a.py").write_text("def g(x):\n    assert x\n    return x\n", encoding="utf-8")
    assert main([str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "1 stratum-2 finding(s) recorded, not blocking" in text
    assert main([str(tmp_path), "--strict"]) == 1
    assert "promoted by --strict" in capsys.readouterr().out


if __name__ == "__main__":  # pragma: no cover
    sys.exit(0)
