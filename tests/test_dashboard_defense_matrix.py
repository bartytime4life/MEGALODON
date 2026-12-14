"""Reference completeness must never become a claim about observed activity."""

import ast
from hashlib import sha256
import json
from pathlib import Path

from megalodon import dashboard_defense_matrix as matrix
from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML
from megalodon.rule_catalog import RULES


def test_matrix_matches_packaged_catalog():
    assert "'defense-matrix': 'help'" in DASHBOARD_JS
    assert INDEX_HTML.count('id="defense-matrix"') == 1
    assert INDEX_HTML.count('<details data-reference=') == len(RULES)
    assert "__DEFENSE_MATRIX__" not in INDEX_HTML
    root = matrix.files("megalodon.reference").joinpath("security-v1")
    pack = json.loads(root.joinpath("starter.json").read_bytes())
    ids = {row["identifier"] for row in pack["entries"] if row["source"] == "attack"}
    mapped = {code for rule in RULES for code in rule.attack}
    html = matrix.matrix_html()
    assert f"<dd>{len(ids & mapped)} / {len(mapped)}</dd>" in html
    assert "<dt>Detection validation</dt><dd>Unassessed</dd>" in html
    for field in ("recording", "intake"):
        assert f'<dd id="dm-{field}">Unknown</dd>' in html
    for rule in RULES:
        state = "complete" if set(rule.attack) <= ids else "gap"
        assert f'data-reference="{state}">\n          <summary><strong>{rule.rule_id}</strong>' in html


def test_unreadable_or_ambiguous_pack_is_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(matrix, "files", lambda _: tmp_path)
    root = tmp_path / "security-v1"
    root.mkdir()
    assert matrix.matrix_html().count('data-reference="unknown"') == len(RULES)
    row = dict(source="attack", identifier="T1046", edition="date",
               id="attack@date:T1046", title="<img src=x>")
    pack = dict(schema="megalodon-security-starter-v1", entries=[row],
                sources={"attack": dict(edition="date", entries=1)})
    for count in (1, 2):
        pack["entries"] = [row] * count
        pack["sources"]["attack"]["entries"] = count
        raw = json.dumps(pack).encode()
        (root / "starter.json").write_bytes(raw)
        assert matrix._references(root) is None
        (root / "starter.sha256").write_text(sha256(raw).hexdigest())
        if count == 1:
            html = matrix.matrix_html()
            assert "&lt;img src=x&gt;" in html and "<img src=x>" not in html
            assert 'data-reference="gap"' in html
        else:
            assert matrix._references(root) is None


def test_each_catalog_rule_points_to_an_existing_synthetic_case():
    assert set(matrix.CASES) == {r.rule_id for r in RULES}
    assert len(set(matrix.CASES.values())) == len(RULES)
    for rule in RULES:
        location = "test_" + matrix.CASES[rule.rule_id]
        card = INDEX_HTML.split(f"<summary><strong>{rule.rule_id}</strong>", 1)[1].split("</details>", 1)[0]
        assert f"<samp>tests/{location}</samp>" in card
        filename, *nodes = location.split("::")
        tree = ast.parse(Path(__file__).with_name(filename).read_text(encoding="utf-8"))
        for name in nodes:
            tree, = [n for n in tree.body if getattr(n, "name", None) == name]
        assert isinstance(tree, ast.FunctionDef)
        assert rule.rule_id in {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)}


def test_archived_results_are_historical_and_fail_closed(monkeypatch):
    from megalodon import matrix_archive

    raw = matrix_archive.LEDGER
    assert matrix._archive_available()
    assert INDEX_HTML.count("Archived example passed at") == len(RULES)
    assert matrix.ARCHIVE_REVISION in INDEX_HTML
    assert matrix.ARCHIVE_SHA256 in INDEX_HTML
    assert "Historical evidence only" in INDEX_HTML
    for bad in (raw + b' ', raw.replace(b'"unassessed"', b'"approved"'),
                raw.replace(b'"passed"', b'"failed"', 1), raw.replace(b'"rows"', b'"extra"')):
        with monkeypatch.context() as patch:
            patch.setattr(matrix_archive, "LEDGER", bad)
            assert not matrix._archive_available()
            patch.setattr(matrix, "ARCHIVE_SHA256", sha256(bad).hexdigest())
            assert not matrix._archive_available()
    monkeypatch.setitem(matrix.CASES, "PORT_SCAN", "changed.py::test_changed")
    html = matrix.matrix_html()
    assert "Archived synthetic results unavailable" in html
    assert "Archived example passed" not in html
    assert matrix.ARCHIVE_SHA256 not in html
    assert "<dd>Unassessed</dd>" in html
