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
