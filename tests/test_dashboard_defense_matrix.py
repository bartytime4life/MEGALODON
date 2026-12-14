"""The matrix links to evidence. It cannot promote a reference to a test result."""
import ast
from hashlib import sha256
import json
from pathlib import Path

from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML
from megalodon.dashboard_defense_matrix import CASES, MATRIX_HTML, MATRIX_JS, bind_starter
from megalodon.rule_catalog import RULES


def test_catalog_and_repository_cases_stay_aligned():
    assert set(CASES) == {r.rule_id for r in RULES}
    assert INDEX_HTML.count('id="defense-matrix-title"') == 1
    assert "'defense-matrix-title': 'help'" in DASHBOARD_JS
    for rule in RULES:
        assert MATRIX_HTML.count(f'data-rule="{rule.rule_id}"') == 1
        assert rule.unit in MATRIX_HTML
        for technique in rule.attack:
            assert f'data-technique="{technique}"' in MATRIX_HTML
        filename, *nodes = ("test_" + CASES[rule.rule_id]).split("::")
        tree = ast.parse(Path(__file__).with_name(filename).read_text(encoding="utf-8"))
        for name in nodes:
            tree, = [n for n in tree.body if getattr(n, "name", None) == name]
        assert isinstance(tree, ast.FunctionDef)
        assert rule.rule_id in {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)}


def test_only_distinct_catalog_ids_from_the_checked_pack_enter_the_asset():
    path = Path(__file__).parents[1] / "megalodon/reference/security-v1/starter.json"
    raw = path.read_bytes()
    assert sha256(raw).hexdigest() == path.with_suffix(".sha256").read_text().strip()
    seed = json.loads(raw)
    catalog = {t for r in RULES for t in r.attack}
    included = {e["identifier"] for e in seed["entries"] if e["source"] == "attack"}
    code = DASHBOARD_JS.encode()
    marker = b"const matrixStarter = null;"
    assert code.count(marker) == 1
    expected = json.dumps(sorted(catalog & included)).encode()
    assert bind_starter(code, seed) == code.replace(marker, b"const matrixStarter = " + expected + b";")
    seed["entries"] = [
        {"source": "attack", "identifier": "T1046", "title": "untrusted"},
        {"source": "attack", "identifier": "T1046"},
        {"source": "attack", "identifier": "untrusted"},
        {"source": "other", "identifier": "T1110"},
    ]
    assert bind_starter(marker, seed) == b'const matrixStarter = ["T1046"];'
    seed["entries"].append(None)
    assert bind_starter(code, seed) == code
    assert bind_starter(code, {}) == code


def test_matrix_does_not_start_work_or_persist_searches():
    for token in ("fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "innerHTML",
                  "setInterval", "setTimeout", "/api/", "window.open", "eval("):
        assert token not in MATRIX_JS
    assert 'id="matrix-total">Unknown' in MATRIX_HTML
    assert 'Readiness unknown' in MATRIX_HTML
    assert 'Test results are unavailable here' in MATRIX_HTML
