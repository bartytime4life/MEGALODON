"""Labelled receipts for the name, TLS, paced-guessing and local-network rules (issue #1418), over labelled-network-v1."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

from megalodon import evaluation
from megalodon.accuracy_receipt import BUNDLED_CORPORA, LIST_SETTINGS, NETWORK_RULES, AccuracyReceiptError, build_receipt

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "megalodon" / "reference" / "labelled-network-v1"
GUIDE = ROOT / "docs" / "detector-accuracy-receipts.md"
COMMIT, TREE = "a" * 40, "b" * 40
SCORED = (*NETWORK_RULES, "BRUTE_FORCE", "DISTRIBUTED_BRUTE_FORCE")
# TP, FP, FN, TN and the misclassified cases, as measured. A change here is a change in what a rule reports.
EXPECTED = {
    "SLOW_BRUTE_FORCE": (1, 1, 1, 2, ["guess-config-tool-every-minute", "guess-one-every-three-minutes"]),
    "BRUTE_FORCE": (1, 0, 0, 4, []),
    "DISTRIBUTED_BRUTE_FORCE": (1, 1, 1, 1, ["shared-guessing-few-networks", "shared-sign-in-70-customers"]),
    "DGA_DOMAIN": (1, 2, 1, 1, ["dga-cloud-host-names", "dga-joined-words", "dga-other-languages"]),
    "OAST_CALLBACK": (3, 1, 0, 1, ["oast-service-home-page"]),
    "LOOKALIKE_DOMAIN": (3, 1, 1, 2, ["lookalike-joined-word", "lookalike-real-neighbour"]),
    "TLS_WITHOUT_SNI": (1, 1, 1, 2, ["tls-appliance-no-name", "tls-implant-borrowed-name"]),
    "DNS_BYPASS": (4, 1, 1, 2, ["bypass-dns-over-https-private", "bypass-provider-web-page"]),
    "ARP_SPOOFING": (1, 1, 1, 2, ["arp-poisoned-after-silence", "arp-quick-device-swap"]),
    "NDP_SPOOFING": (2, 1, 1, 4, ["ndp-poisoned-after-silence", "ndp-quick-device-swap"]),
    "ROGUE_DHCP": (3, 2, 0, 2, ["dhcp-server-moved", "dhcp-through-a-relay"]),
    "ROGUE_IPV6_ROUTER": (2, 2, 1, 1, ["router-backup-takes-over", "router-forged-address",
                                       "router-replaced-same-address"]),
}
# The second set, labelled before ROGUE_DHCP, ROGUE_IPV6_ROUTER and OAST_CALLBACK changed.
EXPECTED_V2 = {
    "ROGUE_DHCP": (2, 1, 1, 2, ["dhcp-forged-name-and-sender", "dhcp-new-relay"]),
    "ROGUE_IPV6_ROUTER": (1, 1, 4, 3, ["router-forged-after-two-hours", "router-forged-claim-then-advert",
                                       "router-forged-hardware-too", "router-forged-no-hardware",
                                       "router-swapped-in-20-minutes"]),
    "OAST_CALLBACK": (3, 1, 1, 2, ["oast-private-service", "oast-testers-own-tool"]),
    "NDP_SPOOFING": (1, 0, 4, 4, ["router-forged-after-20-minutes", "router-forged-after-two-hours",
                                  "router-forged-hardware-too", "router-forged-no-hardware"]),
}


def _receipt(**kwargs):
    return build_receipt(source_commit=COMMIT, source_tree=TREE, **kwargs)


def _rewrite(tmp_path, change):
    target = tmp_path / "corpus"
    shutil.copytree(CORPUS, target)
    manifest = json.loads((target / "manifest.json").read_text())
    change(manifest, target)
    (target / "manifest.json").write_text(json.dumps(manifest))
    return target


def _profile(tmp_path, **changes):
    return _rewrite(tmp_path, lambda manifest, _target: manifest["threat_profile"].update(changes))


@pytest.fixture(scope="module")
def bundled():
    return _receipt(bundled="labelled-network-v1")


def test_corpus_matches_its_generator():
    assert subprocess.run([sys.executable, "tools/build_network_corpus.py", "--check"], cwd=ROOT).returncode == 0


def test_each_rule_scores_as_measured(bundled):
    rules = bundled["results"]["rules"]
    assert set(rules) == {"SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING", *SCORED}
    measured = {rule: (*(rules[rule]["matrix"][key] for key in (
        "true_positive", "false_positive", "false_negative", "true_negative")),
        rules[rule]["cases_misclassified"]) for rule in SCORED}
    assert measured == EXPECTED
    loss = bundled["results"]["loss"]
    assert (loss["rows_read"], loss["rows_replayed"], loss["cases_degraded"]) == (1970, 1970, [])


def test_the_second_set_matches_its_generator_and_scores_as_measured():
    assert subprocess.run([sys.executable, "tools/build_network_corpus_v2.py", "--check"], cwd=ROOT).returncode == 0
    results = _receipt(bundled="labelled-network-v2")["results"]
    measured = {rule: (*(results["rules"][rule]["matrix"][key] for key in (
        "true_positive", "false_positive", "false_negative", "true_negative")),
        results["rules"][rule]["cases_misclassified"]) for rule in EXPECTED_V2}
    assert measured == EXPECTED_V2
    assert (results["loss"]["rows_read"], results["loss"]["rows_replayed"]) == (184, 184)


def test_the_guide_shows_both_sets_after_the_change():
    section = GUIDE.read_text(encoding="utf-8").split("## Three rule changes, before and after", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\| `([A-Z0-9_]+)` \| [\d /]+ \| (\d+) / (\d+) / (\d+) / (\d+) \|", section, re.M)
    shown = [(rule, tuple(map(int, counts))) for rule, *counts in rows]
    assert shown == [*((rule, EXPECTED[rule][:4]) for rule in ("ROGUE_DHCP", "ROGUE_IPV6_ROUTER", "OAST_CALLBACK")),
                     *((rule, counts[:4]) for rule, counts in EXPECTED_V2.items())]


def test_the_command_offers_every_bundled_set():
    assert evaluation.BUNDLED_CORPORA == BUNDLED_CORPORA


def test_each_rule_has_attacks_and_ordinary_cases():
    cases = json.loads((CORPUS / "manifest.json").read_text())["cases"]
    for rule in SCORED:
        labels = [case["labels"][rule] for case in cases if rule in case["labels"]]
        assert labels.count("positive") >= 1 and labels.count("negative") >= 2


def test_a_row_a_rule_reports_is_one_it_is_said_to_examine(bundled):
    for case in bundled["results"]["cases"]:
        for rule in SCORED:
            assert case["rows_examined"][rule] >= (case["findings"][rule] > 0), (case["id"], rule)


def test_the_guide_shows_the_measured_table():
    section = GUIDE.read_text(encoding="utf-8").split("## The bundled name and network result", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\| `([A-Z0-9_]+)` \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|", section, re.M)
    assert {rule: tuple(map(int, counts)) for rule, *counts in rows} == {r: v[:4] for r, v in EXPECTED.items()}


def test_the_receipt_records_the_lists_it_ran_with(bundled):
    settings = bundled["effective_threat_settings"]
    assert list(settings["dns_resolvers"]) == ["192.168.1.1"]
    assert list(settings["dhcp_servers"]) == ["192.168.1.1", "fe80::1"]
    assert list(settings["ipv6_routers"]) == ["fe80::1"]
    assert list(settings["lookalike_domains"]) == ["harborbank.test", "northmail.test"]
    assert settings["lan_integrity"] is True


@pytest.mark.parametrize("name, value", [
    *((name, bad) for name in LIST_SETTINGS for bad in ("192.168.1.1", [1], [None], {"a": 1}, True, 3)),
    ("dns_resolvers", ["not-an-address"]),
    ("dhcp_servers", ["192.168.1.1", "192.168.1.1"]),
    ("ipv6_routers", ["192.168.1.1"]),                      # only IPv6 routers are listed
    ("dns_resolvers", [f"192.168.1.{n}" for n in range(1, 18)]),
    ("lookalike_domains", ["com"]),
    ("lookalike_domains", ["www.harborbank.test"]),         # a registrable domain only
    ("lateral_ports", [22]),                                # every other list stays refused
    ("decoy_ports", [4444]),
    ("decoy_addresses", ["192.168.1.9"]),
    ("internal_networks", ["192.168.1.0/24"]),
])
def test_lists_get_the_detectors_own_checks_and_no_other_list_is_taken(tmp_path, name, value):
    with pytest.raises(AccuracyReceiptError, match=r"^INVALID_THREAT_PROFILE$"):
        _receipt(corpus=_profile(tmp_path, **{name: value}))


@pytest.mark.parametrize("changes, rules", [
    ({"lan_integrity": False}, ("ARP_SPOOFING", "NDP_SPOOFING", "ROGUE_DHCP", "ROGUE_IPV6_ROUTER")),
    ({"tls_fingerprints": False}, ("TLS_WITHOUT_SNI",)),
    ({"dns_bypass": False}, ("DNS_BYPASS",)),
    ({"dns_names": False, "tls_fingerprints": False}, ("DGA_DOMAIN", "OAST_CALLBACK", "LOOKALIKE_DOMAIN")),
    ({"lookalike_domains": []}, ("LOOKALIKE_DOMAIN",)),
])
def test_a_rule_that_is_switched_off_examines_nothing(tmp_path, changes, rules):
    scored = _receipt(corpus=_profile(tmp_path, **changes))["results"]["rules"]
    for rule in rules:
        positives = EXPECTED[rule][0] + EXPECTED[rule][2]
        negatives = EXPECTED[rule][1] + EXPECTED[rule][3]
        assert scored[rule]["matrix"] == {"true_positive": 0, "false_positive": 0, "false_negative": positives,
                                          "true_negative": negatives}
        assert scored[rule]["negatives_not_examined"] == negatives


def test_a_name_seen_only_in_tls_is_not_examined_without_tls_fingerprints(tmp_path):
    receipt = _receipt(corpus=_profile(tmp_path, tls_fingerprints=False))
    cases = {case["id"]: case for case in receipt["results"]["cases"]}
    assert cases["oast-tls-only"]["rows_examined"]["OAST_CALLBACK"] == 0
    assert cases["oast-lookup"]["rows_examined"]["OAST_CALLBACK"] == 1


@pytest.mark.parametrize("rule, source, port", [
    ("BRUTE_FORCE", "192.168.1.5", 22), ("SLOW_BRUTE_FORCE", "192.168.1.5", 22), ("DISTRIBUTED_BRUTE_FORCE", "", 22)])
@pytest.mark.parametrize("answer", [["ACK", "SYN"], ["ACK", "RST"]])
def test_the_guessing_rules_do_not_see_whether_a_sign_in_was_accepted(tmp_path, rule, source, port, answer):
    """The cause of the rehearsal's BRUTE_FORCE false alarm: 20 sessions in 40 seconds, accepted or refused."""
    count, gap = {"BRUTE_FORCE": (20, 2), "SLOW_BRUTE_FORCE": (60, 60), "DISTRIBUTED_BRUTE_FORCE": (70, 3)}[rule]
    rows = []
    for n in range(count):
        src, at = source or f"8.8.{n}.7", n * gap
        stamp = f"2020-01-01T{at // 3600:02d}:{at // 60 % 60:02d}:{at % 60:02d}"
        base = {"byte_count": 60, "interface": "t", "metadata": {}, "protocol": "TCP"}
        rows += [{**base, "observed_at": f"{stamp}.000000Z", "src_ip": src, "dst_ip": "192.168.1.10",
                  "src_port": 40000 + n, "dst_port": port, "tcp_flags": ["SYN"]},
                 {**base, "observed_at": f"{stamp}.010000Z", "src_ip": "192.168.1.10", "dst_ip": src,
                  "src_port": port, "dst_port": 40000 + n, "tcp_flags": answer}]
    data = ("\n".join(json.dumps(row) for row in rows) + "\n").encode()

    def change(manifest, target):
        (target / "signins.jsonl").write_bytes(data)
        manifest["cases"] = [{"id": "signins", "file": "signins.jsonl", "sha256": hashlib.sha256(data).hexdigest(),
                              "records": len(rows), "labels": {rule: "indeterminate"}}]

    assert _receipt(corpus=_rewrite(tmp_path, change))["results"]["cases"][0]["findings"][rule] >= 1


def test_cli_replays_the_bundled_network_corpus(capsys):
    assert evaluation.main(["accuracy-receipt", "--source-commit", COMMIT, "--source-tree", TREE,
                            "--bundled", "labelled-network-v1"]) == 0
    assert json.loads(capsys.readouterr().out)["corpus"]["corpus_id"] == "synthetic-labelled-network-v1"
