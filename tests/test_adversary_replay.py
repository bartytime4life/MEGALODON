import json

from megalodon import evaluation
from megalodon.adversary_replay import PROFILES, SOURCE, replay, replay_all

EXPECTED = {
    "artex-scan-unpaced": {"PORT_SCAN", "SYN_FLOOD"},
    "artex-scan-aggressive": {"PORT_SCAN", "SYN_FLOOD"},
    "artex-scan-balanced": {"PORT_SCAN"},
    "artex-scan-quiet": {"SLOW_SCAN"},
    "artex-scan-quiet-short-list": set(),
    "artex-scan-quiet-short-list-decoy-23": {"DECOY_TOUCH"},
    "artex-fuzz-aggressive": {"WEB_PATH_SCAN"},
    "artex-fuzz-quiet": {"WEB_PATH_SCAN"},
    "artex-params-aggressive": {"WEB_PARAM_SCAN"},
    "artex-params-quiet": {"WEB_PARAM_SCAN"},
    "artex-id-walk-balanced": {"WEB_ID_WALK"},
    "artex-id-walk-quiet": {"WEB_ID_WALK"},
}


def test_each_documented_profile_meets_the_expected_rules():
    results = {item["profile"]: item for item in replay_all()["profiles"]}
    assert set(results) == set(EXPECTED)
    for name, rules in EXPECTED.items():
        assert set(results[name]["fired"]) == rules, name


def test_a_quiet_scan_is_left_to_the_slow_scan_rule_and_found_within_a_minute():
    quiet = next(p for p in PROFILES if p.name == "artex-scan-quiet")
    result = replay(quiet)
    assert "PORT_SCAN" not in result["fired"]
    assert result["fired"]["SLOW_SCAN"] < 60


def test_a_short_quiet_scan_is_unseen_without_a_decoy_port():
    by_name = {p.name: p for p in PROFILES}
    assert replay(by_name["artex-scan-quiet-short-list"])["fired"] == {}
    decoy = replay(by_name["artex-scan-quiet-short-list-decoy-23"])
    assert set(decoy["fired"]) == {"DECOY_TOUCH"}
    assert decoy["defender_settings"] == {"decoy_ports": [23]}


def test_replay_is_deterministic_and_cites_its_source():
    assert replay_all() == replay_all()
    assert SOURCE["commit"] == "62841c20955b1461e69fc60daa6ef7c24706d52d"
    for profile in PROFILES:
        assert profile.basis


def test_cli_prints_the_replay(capsys):
    assert evaluation.main(["adversary-replay"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["schema"] == "adversary-replay-v1"
    assert printed["action_status"] == "not_attempted"


def test_probing_pages_that_exist_is_never_a_path_scan():
    for profile in PROFILES:
        if profile.activity in ("param_fuzz", "id_walk"):
            assert "WEB_PATH_SCAN" not in replay(profile)["fired"], profile.name


def test_every_result_says_what_it_can_conclude():
    result = replay_all()
    assert result["deployment_coverage"] == "not_measured"
    for item in result["profiles"]:
        assert item["verdict"] == ("found" if item["fired"] else "missed_in_full_view")
    assert set(result["deployment_verdicts"]) == {"found", "not_found_with_coverage", "not_observable"}


def test_a_run_spread_over_hours_needs_a_longer_campaign_window():
    runs = {item["run"]: item["raised_by_window_seconds"] for item in replay_all()["campaigns"]}
    assert all(runs["artex-run-15-minutes"].values())
    assert runs["artex-run-2-hours"]["600"] is None and runs["artex-run-2-hours"]["3600"]
    assert runs["artex-run-6-hours"]["3600"] is None and runs["artex-run-6-hours"]["21600"]["severity"] == "CRITICAL"
