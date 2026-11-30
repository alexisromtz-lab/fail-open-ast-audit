"""The six forms of the family, and the two strata that decide what blocks."""

import json
import zipfile
from pathlib import Path

import pytest

from fail_open_ast_audit import FORMS, LEVEL_1, LEVEL_2, exit_code, scan_artifact, scan_source, scan_tree


def findings(code: str):
    return scan_source(code, "m.py")


def kinds(code: str) -> list:
    return [f.kind for f in findings(code)]


def test_f1_is_the_crewai_shape_and_blocks():
    code = "def f(tool_use):\n    return all(t.get('success', True) for t in tool_use)\n"
    got = findings(code)
    assert [f.kind for f in got] == ["DEFAULT_SUCCESS"]
    assert got[0].form == "F1"
    assert got[0].level == 1
    assert got[0].blocking is True


def test_f2_negated_error_key_reads_absence_as_no_errors():
    assert kinds("def f(d):\n    if not d.get('errors', []):\n        return True\n") == ["ERROR_NEGADO"]
    assert kinds("def f(d):\n    if not d.get('error', False):\n        return None\n") == ["ERROR_NEGADO"]
    # A truthy default is not a negation of "no errors"; a non-error key is outside the form.
    assert kinds("def f(d):\n    if not d.get('errors', 'sin lectura'):\n        return True\n") == []
    assert kinds("def f(d):\n    if not d.get('items', []):\n        return True\n") == []


def test_f4_handler_that_announces_success():
    code = "def f():\n    try:\n        g()\n    except Exception:\n        return True\n"
    assert kinds(code) == ["EXCEPT_TRUE"]
    # Reported, not blocked: the same shape protects a liveness probe whose safe
    # answer is True ("do not reap it"). The caller's direction is not in the AST.
    assert findings(code)[0].level == 2
    assert findings(code)[0].blocking is False
    # A handler that re-raises is not fail-open, even if another path returns True.
    raises = (
        "def f(x):\n    try:\n        g()\n    except ValueError:\n        raise\n"
        "    except Exception:\n        return True\n"
    )
    assert kinds(raises) == ["EXCEPT_TRUE"]


def test_f4_does_not_descend_into_a_nested_function():
    code = (
        "def f():\n    try:\n        g()\n    except Exception:\n"
        "        def inner():\n            return True\n        return inner\n"
    )
    assert kinds(code) == []


def test_f5_universal_quantifier_true_by_vacancy():
    assert kinds("def f(d):\n    return all(x for x in d.get('checks', []))\n") == ["ALL_VACUO"]
    assert kinds("def f(xs):\n    return all(x for x in xs or [])\n") == ["ALL_VACUO"]
    # `any` over an empty container is false: it fails closed.
    assert kinds("def f(d):\n    return any(x for x in d.get('checks', []))\n") == []


def test_stratum_two_is_counted_but_only_blocks_on_demand(tmp_path: Path):
    (tmp_path / "a.py").write_text(
        "def f():\n    try:\n        import ujson\n    except ImportError:\n        pass\n",
        encoding="utf-8",
    )
    (tmp_path / "b.py").write_text("def g(x):\n    assert x\n    return x\n", encoding="utf-8")

    quiet = scan_tree(tmp_path)
    assert quiet.count("EXCEPT_PASS") == 1
    assert quiet.count("ASSERT_VALIDACION") == 1
    assert (quiet.stratum(1), quiet.stratum(2)) == (0, 2)
    assert exit_code(quiet) == 0
    assert exit_code(scan_tree(tmp_path, strict=True)) == 1


def test_levels_partition_the_family_without_overlap():
    assert LEVEL_1.isdisjoint(LEVEL_2)
    assert set(FORMS.values()) | {"COLLAPSE"} == LEVEL_1 | LEVEL_2
    assert "COLLAPSE" in LEVEL_1 and "COLLAPSE" not in LEVEL_2


def test_only_the_forms_whose_lexicon_names_a_verdict_block_by_default():
    """The stratum a reader can rely on: verdict vocabulary blocks, shapes report.

    Measured on published wheels: the stratum-1 forms found 6 real sites in crewAI
    1.15.45 and none anywhere else; the stratum-2 forms fired seven times in prefect
    3.9.5 and every one was a conservative default or a guarded vacuous truth.
    """
    assert LEVEL_1 == {"COLLAPSE", "DEFAULT_SUCCESS", "ERROR_NEGADO"}
    assert LEVEL_2 == {"EXCEPT_TRUE", "ALL_VACUO", "EXCEPT_PASS", "ASSERT_VALIDACION"}
    blocking = {
        "def f(r):\n    return r.get('ok', True)\n": True,
        "def f(d):\n    if not d.get('error', False):\n        return None\n": True,
        "def f(d):\n    return d.get('no_medido', 0)\n": True,
        "def f():\n    try:\n        g()\n    except Exception:\n        return True\n": False,
        "def f(xs):\n    return all(x for x in xs or [])\n": False,
    }
    for code, expected in blocking.items():
        found = scan_source(code, "m.py")
        assert found, code
        assert all(f.blocking is expected for f in found), code


def test_a_wheel_is_measured_in_memory_and_every_member_counts(tmp_path: Path):
    wheel = tmp_path / "demo-0.0.1-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "demo/guards.py",
            "def f(tool_use):\n    return tool_use.get('success', True)\n",
        )
        archive.writestr("demo/clean.py", "def f(x):\n    return x\n")
        archive.writestr("demo-0.0.1.dist-info/METADATA", "Name: demo\n")

    report = scan_artifact(wheel)
    assert report.subject == "artifact"
    assert report.sources_total == 2 and report.sources_scanned == 2
    assert report.coverage == 1.0
    assert exit_code(report) == 1
    # The locus carries the member path inside the archive, never an extracted file.
    assert report.findings[0].locus == "demo-0.0.1-py3-none-any.whl::demo/guards.py:2"
    # Nothing was unpacked next to the wheel.
    assert [p.name for p in tmp_path.iterdir()] == [wheel.name]


def test_a_file_that_is_not_a_wheel_is_unmeasured_not_clean(tmp_path: Path):
    broken = tmp_path / "broken.whl"
    broken.write_bytes(b"not a zip")
    report = scan_artifact(broken)
    assert report.sources_scanned == 0
    assert len(report.unparsed) == 1
    assert exit_code(report) == 2


def test_the_receipt_is_deterministic(tmp_path: Path):
    """Same tree, same findings: wall-clock seconds is the only field that may move."""
    (tmp_path / "m.py").write_text(
        "def f(d):\n    if not d.get('errors', []):\n        return all(x for x in d.get('ok', []))\n",
        encoding="utf-8",
    )

    def stable() -> dict:
        payload = scan_tree(tmp_path).as_dict()
        payload.pop("seconds")
        return payload

    assert json.dumps(stable(), sort_keys=True) == json.dumps(stable(), sort_keys=True)


def test_findings_publish_stratum_and_form_in_the_receipt(tmp_path: Path):
    (tmp_path / "m.py").write_text("def f(r):\n    return r.get('ok', True)\n", encoding="utf-8")
    payload = scan_tree(tmp_path).as_dict()
    assert payload["strata"] == {"level_1": 1, "level_2": 0}
    assert payload["counts"]["DEFAULT_SUCCESS"] == 1
    assert payload["counts"]["ASSERT_VALIDACION"] == 0
    assert payload["findings"][0]["form"] == "F1"
    assert payload["findings"][0]["level"] == 1


if __name__ == "__main__":  # pragma: no cover
    import sys

    sys.exit(pytest.main([__file__, "-q"]))
