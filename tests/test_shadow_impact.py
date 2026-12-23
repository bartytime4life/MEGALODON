import json

import pytest

from megalodon import evaluation, shadow_impact

ARGS = ["shadow-impact", "--source-commit", "a" * 40, "--source-tree", "b" * 40]


def test_preview_is_repeatable_and_counts_distinct_cases(capsys):
    assert evaluation.main(ARGS) == 0
    first = capsys.readouterr().out
    assert evaluation.main(ARGS) == 0
    assert first == capsys.readouterr().out
    report = json.loads(first)
    groups = report["groups"]
    ids = [name for group in groups.values() for names in group.values() for name in names]
    assert len(ids) == len(set(ids)) == report["cases"] == 18
    assert report["matched_cases"] == 10
    assert report["potential_disruptions"] == 4
    assert set(groups["preserve"]["matched"]) == {
        "scan-authorized-inventory", "ftp-passive-data",
        "service-repeat-one-port", "dns-long-legitimate",
    }
    assert len(groups["labelled_behavior"]["matched"]) == 3
    assert report["quiet_labelled_behaviors"] == 5
    assert report["excluded_cases"] == 4
    assert groups["incomplete"]["matched"] == ["scan-with-damaged-rows"]
    assert groups["uncertain"]["quiet"] == ["mixed-background-unlabelled"]
    assert report["loss"]["rows_refused_by_admission"] == 3
    assert report["release"] == "HOLD"
    assert report["action_status"] == report["persistence_status"] == "not_attempted"
    assert report["network_access_performed"] is False


@pytest.mark.parametrize("flag", ["--corpus", "--out", "--apply", "--source-tree"])
def test_no_extra_inputs_or_actions(flag, capsys):
    with pytest.raises(SystemExit) as error:
        evaluation.main([*ARGS, flag, "private-value"])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and "private-value" not in captured.err
    assert json.loads(captured.err)["error"] == "INVALID_ARGUMENTS"


def test_changed_manifest_requires_review(monkeypatch, capsys):
    monkeypatch.setattr(shadow_impact, "_MANIFEST", "0" * 64)
    assert evaluation.main(ARGS) == 2
    refusal = json.loads(capsys.readouterr().out)
    assert refusal["error"] == "SHADOW_FIXTURE_REVIEW_REQUIRED"
    assert "groups" not in refusal


def test_intrusion_preview_tracks_bundled_replay_without_live_inputs():
    from megalodon.dashboard_assets import INDEX_HTML
    from megalodon.dashboard_intrusion import _IMPACT, _IMPACT_DIGEST, _impact_preview

    report = shadow_impact.shadow_impact(source_commit="a" * 40, source_tree="b" * 40)
    assert _IMPACT_DIGEST == report["results_sha256"]
    assert _IMPACT == report["groups"]
    preview = _impact_preview()
    assert INDEX_HTML.count(preview) == 1
    assert f'{report["matched_cases"]} of {report["cases"]}' in preview
    assert preview.count("<i>") == report["matched_cases"]
    assert preview.count("<li>") == report["cases"]
    for group in report["groups"].values():
        for outcome, cases in group.items():
            for case in cases:
                assert f"<span>{outcome.title()}</span> {case}</li>" in preview
    for tag in ("script", "form", "input", "button", "a ", "iframe"):
        assert f"<{tag}" not in preview
