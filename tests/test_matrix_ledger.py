"""An example location alone is never passing evidence."""
from types import SimpleNamespace

import pytest

from tools import matrix_ledger as ledger


def test_distinct_matrix_cases():
    from megalodon.rule_catalog import RULES

    assert set(ledger.locations()) == {r.rule_id for r in RULES}


@pytest.mark.parametrize("phases, expected", [
    ([], "missing"),
    (["setup", "call"], "incomplete"),
    (["setup", "call", "call", "teardown"], "incomplete"),
    (["setup", "call", "teardown"], "passed"),
    (["setup", "call", "failed"], "failed"),
    (["setup", "skipped", "teardown"], "skipped-or-xmarked"),
    (["setup", "xpass", "teardown"], "skipped-or-xmarked"),
])
def test_phase_accounting(phases, expected):
    results = ledger.Results(["case"])
    for phase in phases:
        report = SimpleNamespace(nodeid="case", when=phase, outcome="passed")
        if phase == "xpass":
            report.when, report.wasxfail = "call", "reason"
        if phase in ("skipped", "failed"):
            report.outcome = phase
        results.pytest_runtest_logreport(report)
    assert results.status("case") == expected
    results.pytest_runtest_logreport(SimpleNamespace(nodeid="unexpected"))
    assert results.unexpected


def test_compare_is_exact_and_revision_bound():
    value = dict(schema=ledger.SCHEMA, revision="a" * 40, rows=[])
    raw = ledger.encode(value)
    assert ledger.compare(raw, value) == "MATCH"
    assert ledger.compare(raw, dict(value, revision="b" * 40)) == "STALE"
    assert ledger.compare(raw, dict(value, rows=[{}])) == "DIFFERENT"
    for bad in (b"[]", b"invalid", raw + b" " * ledger.LIMIT):
        with pytest.raises(ValueError):
            ledger.compare(bad, value)


@pytest.mark.parametrize("fault", ["unexpected", "exit", "missing", "changed"])
def test_run_refuses_incomplete_evidence(monkeypatch, fault):
    revisions = iter(["a" * 40, ("b" if fault == "changed" else "a") * 40])
    monkeypatch.setattr(ledger, "revision", lambda: next(revisions))
    monkeypatch.setattr(ledger, "locations", lambda: {"RULE": "case"})
    for key in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"):
        monkeypatch.setenv(key, "fixture")

    def simulate(args, plugins):
        result, = plugins
        if fault == "unexpected":
            result.pytest_runtest_logreport(SimpleNamespace(nodeid="extra"))
        if fault != "missing":
            for phase in ("setup", "call", "teardown"):
                result.pytest_runtest_logreport(SimpleNamespace(nodeid="case", when=phase, outcome="passed"))
        return int(fault == "exit")

    monkeypatch.setattr(pytest, "main", simulate)
    if fault == "changed":
        with pytest.raises(ValueError, match="changed"):
            ledger.run()
    else:
        assert ledger.run()["all_examples_passed"] is False


def test_archive_reproduces_exact_bytes_and_rejects_unqualified_results():
    import json
    from pathlib import Path
    from megalodon import matrix_archive

    result = json.loads(matrix_archive.LEDGER)
    assert ledger.archive_source(result) == Path(matrix_archive.__file__).read_text(encoding="ascii").encode("ascii")
    with pytest.raises(ValueError, match="Unqualified"):
        ledger.archive_source(dict(result, all_examples_passed=False))
