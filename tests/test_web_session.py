"""WEB_SESSION_TRAVELED: one opaque session label used from two far-apart networks and back within the window. Every
request here is made up, from documentation addresses; the label is a made-up hex token, never a real cookie."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from megalodon import advisor, attack_stage, web_review
from megalodon import response_engine as re_

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
RULE = "WEB_SESSION_TRAVELED"
# Two networks far enough apart (different /16) to be two places; and a third, near the first (same /16).
NET_A = "203.0.113.9"
NET_B = "198.51.100.9"
NEAR_A = "203.0.9.9"          # same /16 as NET_A: not far apart
LABEL = "a1b2c3d4e5f60718"   # 16 hex, an opaque per-session token
OTHER_LABEL = "ffeeddccbbaa0011"
V6_A = "2001:db8:1:2::1"
V6_A2 = "2001:db8:1:2::ffff"  # same /64 as V6_A
V6_FAR = "2606:4700:abcd::1"  # a different /32 from V6_A


def line(address, *, at=0, label=LABEL, target="/account", status=200):
    when = NOW + timedelta(seconds=at)
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    tail = f" {label}" if label is not None else ""
    return (f'{address} - - [{stamp}] "GET {target} HTTP/1.1" {status} 12 "-" "UA/1.0"{tail}\n').encode()


def review(*lines, session_label=True, **how):
    return web_review.review(lines, source="synthetic", reference=NOW + timedelta(days=1),
                             session_label=session_label, **how)[0]


def rules(report):
    return [f["rule_id"] for f in report["findings"]]


def the_finding(report):
    return next(f for f in report["findings"] if f["rule_id"] == RULE)


# ---- it fires on a genuine return across two far networks within the window

def test_a_session_used_from_two_far_networks_and_back_is_reported():
    report = review(line(NET_A, at=0), line(NET_B, at=30), line(NET_A, at=60))
    assert RULE in rules(report)
    finding = the_finding(report)
    assert finding["severity"] == "MEDIUM"
    assert sorted(finding["evidence"]["networks"]) == ["198.51.100.0/24", "203.0.113.0/24"]
    assert finding["evidence"]["window_seconds"] == web_review.SESSION_WINDOW_SECONDS


def test_the_finding_names_the_networks_not_the_label():
    report = review(line(NET_A, at=0), line(NET_B, at=30), line(NET_A, at=60))
    text = repr(the_finding(report))
    assert LABEL not in text
    assert "203.0.113.0/24" in the_finding(report)["message"]


def test_it_works_for_far_apart_ipv6_networks():
    report = review(line(V6_A, at=0), line(V6_FAR, at=30), line(V6_A, at=60))
    assert RULE in rules(report)
    assert sorted(the_finding(report)["evidence"]["networks"]) == ["2001:db8:1:2::/64", "2606:4700:abcd::/64"]


# ---- ordinary life that must NOT raise the finding

def test_a_one_way_move_does_not_fire():
    # Home wifi to cellular, or a VPN that dropped: one change, never a return.
    assert RULE not in rules(review(line(NET_A, at=0), line(NET_B, at=30)))


def test_two_egresses_in_the_same_block_do_not_fire():
    # An office or a load balancer with two egress addresses in the same /16 is one place, not two.
    assert RULE not in rules(review(line(NET_A, at=0), line(NEAR_A, at=30), line(NET_A, at=60)))


def test_ipv6_privacy_addresses_within_one_prefix_do_not_fire():
    # A device rotating IPv6 privacy addresses within one /64 is one network.
    assert RULE not in rules(review(line(V6_A, at=0), line(V6_A2, at=30), line(V6_A, at=60)))


def test_a_return_after_the_window_does_not_fire():
    far = web_review.SESSION_WINDOW_SECONDS + 60
    assert RULE not in rules(review(line(NET_A, at=0), line(NET_B, at=30), line(NET_A, at=far)))


def test_two_different_sessions_each_one_way_do_not_fire():
    assert RULE not in rules(review(line(NET_A, at=0, label=LABEL), line(NET_B, at=30, label=OTHER_LABEL)))


def test_one_network_used_all_along_does_not_fire():
    assert RULE not in rules(review(line(NET_A, at=0), line(NET_A, at=30), line(NET_A, at=60)))


# ---- the label, and the opt-in

def test_sessions_are_not_checked_when_the_feature_is_off():
    report = review(line(NET_A, at=0), line(NET_B, at=30), line(NET_A, at=60), session_label=False)
    assert RULE not in rules(report)
    assert report["sessions"] == {"enabled": False}


def test_the_report_says_sessions_were_checked_when_on():
    report = review(line(NET_A, at=0), line(NET_B, at=30), line(NET_A, at=60))
    assert report["sessions"]["enabled"] is True
    assert report["sessions"]["labels_seen"] == 3


def test_a_line_with_no_label_is_counted_and_not_tracked():
    report = review(line(NET_A, at=0, label=None), line(NET_B, at=30, label=None), line(NET_A, at=60, label=None))
    assert RULE not in rules(report)
    assert report["sessions"]["labels_seen"] == 0
    assert report["sessions"]["requests_unlabelled"] == 3


def test_an_ordinary_trailing_field_is_not_taken_for_a_label():
    # A dash, or a short user-agent word, is not a label.
    assert web_review.WebReviewer(session_label=True)._label('x - - [..] "GET / HTTP/1.1" 200 5 "-" "Firefox"') is None
    assert web_review.WebReviewer(session_label=True)._label("line ends with a dash -") is None
    assert web_review.WebReviewer(session_label=True)._label("short token abcd") is None


def test_a_label_too_short_or_not_hex_is_not_read():
    short = "a1b2c3"              # fewer than 16 hex
    upper = "A1B2C3D4E5F60718"    # not lower-case hex
    assert RULE not in rules(review(line(NET_A, at=0, label=short), line(NET_B, at=30, label=short),
                                    line(NET_A, at=60, label=short)))
    assert RULE not in rules(review(line(NET_A, at=0, label=upper), line(NET_B, at=30, label=upper),
                                    line(NET_A, at=60, label=upper)))


# ---- it is wired into the rest of the platform

def test_the_rule_is_placed_in_an_attack_stage():
    assert attack_stage.stage_of({"rule_id": RULE}) == "got in"


def test_the_advisor_has_plain_words_for_it():
    assert RULE in advisor.SIGNS
    area, words = advisor.SIGNS[RULE]
    assert area == "signin" and "session" in words.lower()


def test_the_default_policy_has_a_notify_only_playbook_for_it():
    playbook = next(p for p in re_.default_playbook_blocks() if p["name"] == "web-session-traveled")
    assert RULE in playbook["rules"]


def test_the_engine_describes_it_without_the_label():
    fresh = []
    review(line(NET_A, at=0), line(NET_B, at=30), line(NET_A, at=60),
           on_finding=lambda f: fresh.append(f) if f["rule_id"] == RULE else None)
    signals, _ = re_.web_signals({"findings": fresh}, None, {}, "/var/log/nginx/access.log")
    travelled = [s for s in signals if s.rule_id == RULE]
    assert travelled
    assert LABEL not in travelled[0].summary
    assert "203.0.113.0/24" in travelled[0].summary
