"""Reference completeness must never become a claim about observed activity."""

import ast
from hashlib import sha256
import json
from pathlib import Path

from megalodon import dashboard_defense_matrix as matrix
from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML
from megalodon.rule_catalog import RULES


def test_matrix_matches_packaged_catalog():
    assert "'defense-matrix': 'analysis'" in DASHBOARD_JS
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


def test_accuracy_panel_matches_bundled_replay_and_preserves_scope():
    from megalodon.accuracy_receipt import build_receipt

    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40)
    assert receipt["corpus"]["origin"] == "synthetic"
    assert receipt["corpus"]["manifest_sha256"] == matrix.ACCURACY_MANIFEST
    assert receipt["results_sha256"] == matrix.ACCURACY_RESULTS
    rules = receipt["results"]["rules"]
    html = matrix._accuracy_panel()
    assert html in INDEX_HTML
    assert set(rules) == set(matrix.ACCURACY_COUNTS)
    for key, data in rules.items():
        counts, outside = data["matrix"], data["outside_matrix"]
        tp, fp, fn, tn = (counts[k] for k in ("true_positive", "false_positive", "false_negative", "true_negative"))
        excluded = [outside[k + "_fired"] + outside[k + "_quiet"] for k in ("indeterminate", "unlabelled")]
        assert matrix.ACCURACY_COUNTS[key] == (tp, fp, fn, tn, *excluded, data["negatives_not_examined"])
        assert outside["degraded"] == 0
        card = html.split(f"<h5>{key}</h5>")[1].split("</section>")[0]
        for metric in ("precision", "recall", "false_positive_rate", "false_positive_rate_examined"):
            ratio = data[metric]
            low, high = ratio["wilson95"]
            assert (f"{ratio['numerator']}/{ratio['denominator']} · <b>{ratio['value']:.0%}</b>"
                    f" <small>({100 * low:.0f}–{100 * high:.0f}%)</small>") in card
        assert f"{fp} false alarm · {fn} miss" in card
    loss = receipt["results"]["loss"]
    assert matrix.ACCURACY_LOSS == (
        receipt["corpus"]["cases"], loss["rows_read"], loss["rows_replayed"],
        loss["rows_refused_by_admission"], len(loss["cases_with_refused_rows"]),
        loss["rows_refused_by_detector"])
    assert "1,699 of 1,702 rows replayed. Admission refused 3 rows in 1 case." in html
    assert "The detector refused 0 rows. Capture loss was not recorded" in html
    assert "3 true positives · 11 true negatives" in html and "1 true positive ·" in html
    settings = receipt["effective_settings"]
    assert (f"Measured at the default settings: {settings['syn_flood_threshold']} SYN in "
            f"{settings['syn_flood_window_seconds']} s, {settings['port_scan_distinct_ports']} ports in "
            f"{settings['port_scan_window_seconds']} s, DNS query {settings['dns_query_length']} characters") in html
    assert "labelled by their author rather than independently" in html
    assert "Undefined" in matrix._accuracy_rate("Recall", 0, 0)


def test_accuracy_profile_matches_the_shipped_defaults():
    from megalodon.config import DetectionSettings

    # The snapshot says "default settings", so the corpus profile must be the shipped default.
    d = DetectionSettings()
    assert (f"default settings: {d.syn_flood_threshold} SYN in {d.syn_flood_window_seconds} s, "
            f"{d.port_scan_distinct_ports} ports in {d.port_scan_window_seconds} s, "
            f"DNS query {d.dns_query_length} characters.") in matrix._accuracy_panel()


def test_accuracy_unavailable_on_missing_or_changed_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(matrix, "files", lambda _: tmp_path)
    root = tmp_path / "labelled-v1"
    root.mkdir()
    for data in (None, b'{}'):
        if data is not None:
            (root / "manifest.json").write_bytes(data)
        html = matrix.matrix_html()
        assert "Synthetic accuracy snapshot unavailable" in html
        assert "dm-scores" not in html and "Measured at" not in html
        assert "<dd>Unassessed</dd>" in html
