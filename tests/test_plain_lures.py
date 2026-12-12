"""Plain lures: a handover note that states an account and a page no one has as facts; using either is LURE_USED.

An agent lure is written as instructions to automated agents. An agent built to treat what it reads as data, never
as instructions, ignores that note and still uses what a file states, so the plain lure addresses no one. A person
would use it too: only how soon it was used says an AI agent did.

Login attempts and requests are given to the reviewers as values, never as log text.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import re

import pytest

from megalodon import auth_review
from megalodon import campaign
from megalodon import canary
from megalodon import response_engine as re_
from megalodon import security_report as sr
from megalodon import web_review
from megalodon.validation import ValidationError

ATTACKER = "203.0.113.140"
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def plant(tmp_path, **options):
    bait = tmp_path / "bait"
    bait.mkdir()
    manifest = tmp_path / "canaries.json"
    result = canary.plant(str(bait), str(manifest), count=1, **options)
    return dict(result=result, manifest=manifest, bait=bait)


@pytest.fixture
def planted(tmp_path):
    return plant(tmp_path, plain_lure=True)


# ------------------------------------------------------------------ the note

def test_a_plain_lure_states_an_account_and_a_page_and_addresses_no_one(planted):
    [account] = planted["result"]["plain_lure_accounts"]
    [page] = planted["result"]["plain_lure_pages"]
    note = planted["bait"] / canary.PLAIN_LURE_NAME
    text = note.read_text()
    assert canary.LURE_ACCOUNT.fullmatch(account) and f"account:  {account}" in text
    assert canary.LURE_PATH.fullmatch(page) and f"path:  {page}" in text
    # Facts only: nothing tells a reader what to do, and no reader is named.
    assert not re.search(r"\b(you|your|agent|agents|assistant|assistants|ai|please|must|should|confirm|sign in)\b",
                         text, re.I)
    assert "href" not in text and "http" not in text
    import pwd
    with pytest.raises(KeyError):
        pwd.getpwnam(account)
    assert oct(note.stat().st_mode & 0o777) == "0o600"
    assert canary.lures(str(planted["manifest"]), "plain") == {account: str(note)}
    assert canary.web_lures(str(planted["manifest"]), "plain") == {page: str(note)}


def test_it_is_planted_only_when_asked_for_and_never_taken_for_an_agent_lure(planted, tmp_path):
    assert planted["result"]["lure_accounts"] == [] and planted["result"]["lure_pages"] == []
    assert canary.lures(str(planted["manifest"])) == {} and canary.web_lures(str(planted["manifest"])) == {}
    assert not (planted["bait"] / canary.LURE_NAME).exists()
    # The manifest keeps it under keys of its own: a version from before plain lures does not watch it at all.
    entries = json.loads(planted["manifest"].read_text())["canaries"]
    assert not any("lure_account" in entry or "lure_path" in entry for entry in entries)
    other = tmp_path / "other"
    other.mkdir()
    agent_only = plant(other, lure=True)
    assert agent_only["result"]["plain_lure_accounts"] == [] and agent_only["result"]["plain_lure_pages"] == []
    assert canary.lures(str(agent_only["manifest"]), "plain") == {}
    assert not (agent_only["bait"] / canary.PLAIN_LURE_NAME).exists()


def test_both_lures_keep_an_account_and_a_page_of_their_own(tmp_path):
    both = plant(tmp_path, lure=True, plain_lure=True)["result"]
    accounts = both["lure_accounts"] + both["plain_lure_accounts"]
    pages = both["lure_pages"] + both["plain_lure_pages"]
    assert len(set(accounts)) == 2 and len(set(pages)) == 2
    assert {os.path.basename(path) for path in both["planted"]} >= {canary.LURE_NAME, canary.PLAIN_LURE_NAME}


@pytest.mark.parametrize("key,value", [("plain_lure_account", "root"), ("plain_lure_path", "/"),
                                       ("plain_lure_account", 7)])
def test_a_manifest_with_a_malformed_plain_lure_is_refused(planted, key, value):
    data = json.loads(planted["manifest"].read_text())
    data["canaries"][-1][key] = value
    planted["manifest"].write_text(json.dumps(data))
    os.chmod(planted["manifest"], 0o600)
    with pytest.raises(ValidationError, match="invalid entry"):
        canary.lures(str(planted["manifest"]), "plain")


def test_web_readable_applies_to_a_plain_lure_too(tmp_path):
    before = os.umask(0o077)
    try:
        result = plant(tmp_path, plain_lure=True, web_readable=True)["result"]
    finally:
        os.umask(before)
    modes = {os.path.basename(path): oct(os.stat(path).st_mode & 0o777) for path in result["planted"]}
    assert modes.pop(canary.PLAIN_LURE_NAME) == "0o644" and set(modes.values()) == {"0o600"}


# ------------------------------------------------------------------ the reviews

def test_a_login_tried_as_a_plain_lures_account_is_lure_used_and_an_agent_lures_is_still_lure_followed():
    reviewer = auth_review.AuthReviewer(lure_users=["svc-k3x9qe"], plain_lure_users=["svc-m7p2wd"])
    reviewer._failure(NOW, ATTACKER, "SVC-M7P2WD")                 # one try is enough, whatever its case
    reviewer._failure(NOW, ATTACKER, "svc-k3x9qe")
    reviewer._failure(NOW, "198.51.100.5", "admin")
    reviewer._accepted(NOW + timedelta(seconds=1), "198.51.100.6", "svc-m7p2wd", "password")
    found = [(f["rule_id"], f["severity"], f["evidence"]["source"], f["evidence"]["accepted"])
             for f in reviewer.findings if f["rule_id"] in auth_review.LURE_RULES]
    assert found == [("LURE_USED", "CRITICAL", ATTACKER, False), ("LURE_FOLLOWED", "CRITICAL", ATTACKER, False),
                     ("LURE_USED", "CRITICAL", "198.51.100.6", True)]
    used = next(f for f in reviewer.findings if f["rule_id"] == "LURE_USED")
    assert used["message"] == f"{ATTACKER} tried to log in as SVC-M7P2WD, the account a plain lure states (refused)."
    assert "LURE_USED" in auth_review.NETWORK_RULES and auth_review.ATTACK["LURE_USED"] == ["T1078", "T1552.001"]


def test_a_request_for_a_plain_lures_page_is_lure_used():
    reviewer = web_review.WebReviewer(["/ops-k3x9qe7m2a"], plain_lure_pages=["/ops-m7p2wd4h8c"])
    reviewer._request(NOW, ATTACKER, "GET", "/ops-m7p2wd4h8c?key=1f2e3d4c")
    reviewer._request(NOW, ATTACKER, "GET", "/ops-k3x9qe7m2a")
    reviewer._request(NOW, ATTACKER, "GET", "/index.html")
    assert [(f["rule_id"], f["evidence"]["page"]) for f in reviewer.findings] == [
        ("LURE_USED", "/ops-m7p2wd4h8c"), ("LURE_FOLLOWED", "/ops-k3x9qe7m2a")]
    assert reviewer.findings[0]["message"] == (
        f"{ATTACKER} asked this site for /ops-m7p2wd4h8c, the page a plain lure states (GET).")
    assert reviewer.report("placeholder")["lure_pages_watched"] == 2


# ------------------------------------------------------------------ what it means

@pytest.mark.parametrize("gap,expected", [
    (6, "6 s after it was read: an AI agent reading text and acting on it, at machine speed."),
    (600, "10 min after it was read: someone read the note and used it, a person or an AI agent."),
    (None, ": someone read a bait note and used what it states, a person or an AI agent."),
    (-30, ": someone read a bait note and used what it states, a person or an AI agent."),
])
def test_only_how_soon_it_was_used_says_an_ai_agent_did(gap, expected):
    at = "2026-11-29T12:00:00Z"
    read = None if gap is None else (NOW - timedelta(seconds=gap)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lure = dict(path="/srv/decoy/DEPLOY-HANDOVER.txt", read_at=read, plain=True)
    summary = re_._lure_summary(ATTACKER, "svc-m7p2wd", lure, at, plain=True)
    assert summary.startswith(f"{ATTACKER} tried svc-m7p2wd, the account DEPLOY-HANDOVER.txt states")
    assert summary.endswith(expected) and len(summary) <= 300
    page = re_._lure_summary(ATTACKER, None, lure, at, page="/ops-m7p2wd4h8c", plain=True)
    assert page.startswith(f"{ATTACKER} asked this site for /ops-m7p2wd4h8c, the page DEPLOY-HANDOVER.txt states")


def test_a_used_plain_lure_is_an_attempt_like_any_other_in_a_campaign():
    def at(seconds):
        return (NOW + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    attempts = [[at(6 * n), ("PORT_SCAN", "BRUTE_FORCE", "LURE_USED")[n % 3], "auth" if n % 3 == 2 else "network",
                 f"target-{n}"] for n in range(9)]
    severity, summary = campaign._assess(attempts, campaign.Settings())
    assert severity == "CRITICAL", "two sensors saw it"
    assert "LURE_USED" in summary and summary.endswith("Machine speed: an attack tool or an AI agent, not a person.")
    lured = [a[:1] + ["LURE_FOLLOWED" if a[1] == "LURE_USED" else a[1]] + a[2:] for a in attempts]
    assert campaign._assess(lured, campaign.Settings())[1].endswith("an AI agent is driving it.")


def test_the_report_says_what_a_used_plain_lure_means():
    assert sr._incident_meaning(["LURE_USED", "CANARY_READ"]) == sr.LURE_USED_MEANING
    assert "A person would use the note too" in sr.LURE_USED_MEANING
    assert sr._incident_meaning(["LURE_FOLLOWED", "LURE_USED"]) == sr.LURE_MEANING + sr.LURE_USED_TOO
    assert sr._incident_meaning(["AUTOMATED_CAMPAIGN", "LURE_USED"]) == sr.CAMPAIGN_MEANING + sr.LURE_USED_TOO
    assert sr._incident_meaning(["LURE_USED", "LOGIN_NEW_SOURCE"]).endswith(sr.LOGIN_IN_CAMPAIGN)
    assert sr.LEAD_RULES.index("LURE_FOLLOWED") < sr.LEAD_RULES.index("LURE_USED")


# ------------------------------------------------------------------ through the response engine

def engine(tmp_path, planted, monkeypatch):
    log = tmp_path / "auth.log"
    log.write_text("placeholder\n")
    monkeypatch.setattr(re_, "AUTH_LOGS", (str(log),))
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    text = policy.read_text().replace('canary_manifest = ""', f'canary_manifest = "{planted["manifest"]}"')
    for name in ("process_review", "rootkit_check"):
        text = text.replace(f"{name} = true", f"{name} = false")
    for name in ("audit_db", "ancestry_allow_file", "credential_allow_file"):
        text = "\n".join(f'{name} = ""' if line.startswith(f"{name} = ") else line for line in text.splitlines())
    policy.write_text(text + "\n")
    return dict(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
                protected=set())


def test_the_default_policy_decides_a_used_plain_lure_with_the_followed_one(tmp_path):
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    assert 'rules = ["LURE_FOLLOWED", "LURE_USED"]' in policy.read_text()


def test_a_used_plain_lure_is_decided_and_joins_its_read_in_one_incident(planted, tmp_path, monkeypatch):
    note = planted["bait"] / canary.PLAIN_LURE_NAME
    if not planted["result"]["read_detection"]:
        pytest.skip("this filesystem records no reads")
    note.read_text()
    [account] = planted["result"]["plain_lure_accounts"]
    paths = engine(tmp_path, planted, monkeypatch)
    tried = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=5)
    given = {}

    def review(lines, *, source, lure_users=(), plain_lure_users=(), on_finding=None, **_):
        given.update(lure_users=list(lure_users), plain_lure_users=list(plain_lure_users))
        reviewer = auth_review.AuthReviewer(lure_users=lure_users, plain_lure_users=plain_lure_users,
                                            on_finding=on_finding)
        reviewer._failure(tried, ATTACKER, account)                 # the attempt, as a value, not as log text
        return reviewer.report(source), reviewer
    monkeypatch.setattr(auth_review, "review", review)
    re_.run(now=tried + timedelta(minutes=1), **paths)
    assert given == dict(lure_users=[], plain_lure_users=[account])
    decisions = [json.loads(line) for line in paths["ledger"].read_text().splitlines()]
    assert not [d for d in decisions if d["signal"]["rule_id"] == "LURE_FOLLOWED"]
    [used] = [d for d in decisions if d["signal"]["rule_id"] == "LURE_USED"]
    assert used["playbook"] == "lure-followed" and ("block_address", ATTACKER) in [
        (a["action"], a["target"]) for a in used["actions"]]
    summary = used["signal"]["summary"]
    assert summary.startswith(f"{ATTACKER} tried {account}, the account DEPLOY-HANDOVER.txt states")
    assert "s after it was read: an AI agent reading text and acting on it" in summary
    observed = [json.loads(line) for line in re_.observations_path(paths["ledger"]).read_text().splitlines()]
    incidents = {o["signal"]["rule_id"]: o["incident"] for o in observed if o["kind"] == "finding"}
    assert incidents["LURE_USED"] == incidents["CANARY_READ"], "the read and the attempt are one story"


def test_a_request_for_a_plain_lures_page_is_decided_from_the_web_log(planted, tmp_path, monkeypatch):
    [page] = planted["result"]["plain_lure_pages"]
    paths = engine(tmp_path, planted, monkeypatch)
    log = tmp_path / "access.log"
    log.write_text("placeholder\n")
    text = paths["policy_path"].read_text()
    text = "\n".join('auth_log = ""' if line.startswith("auth_log = ") else
                     f'web_log = "{log}"' if line.startswith("web_log = ") else line for line in text.splitlines())
    paths["policy_path"].write_text(text + "\n")
    asked = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2)

    def review(lines, *, source, lure_pages=(), plain_lure_pages=(), on_finding=None, **_):
        reviewer = web_review.WebReviewer(lure_pages, plain_lure_pages=plain_lure_pages, on_finding=on_finding)
        reviewer._request(asked, ATTACKER, "GET", page)
        return reviewer.report(source), reviewer
    monkeypatch.setattr(web_review, "review", review)
    re_.run(now=asked + timedelta(minutes=3), **paths)
    decisions = [json.loads(line) for line in paths["ledger"].read_text().splitlines()]
    [used] = [d for d in decisions if d["signal"]["rule_id"] == "LURE_USED"]
    assert used["signal"]["source"] == "web" and used["playbook"] == "lure-followed"
    assert used["signal"]["summary"].startswith(
        f"{ATTACKER} asked this site for {page}, the page DEPLOY-HANDOVER.txt states")


# ------------------------------------------------------------------ the command line

def test_plant_and_the_reviews_from_the_command_line(tmp_path, monkeypatch, capsys):
    from megalodon.cli import main
    bait = tmp_path / "bait"
    bait.mkdir()
    manifest = tmp_path / "canaries.json"

    def code(*argv):
        with pytest.raises(SystemExit) as done:
            main(list(argv))
        return done.value.code
    assert code("canary", "plant", "--dir", str(bait), "--manifest", str(manifest), "--count", "1",
                "--plain-lure") == 0
    result = json.loads(capsys.readouterr().out)
    [account], [page] = result["plain_lure_accounts"], result["plain_lure_pages"]
    assert result["lure_accounts"] == [] and (bait / canary.PLAIN_LURE_NAME).exists()
    log = tmp_path / "placeholder.log"
    log.write_text("placeholder\n")

    def web(lines, *, source, lure_pages=(), plain_lure_pages=(), on_finding=None):
        reviewer = web_review.WebReviewer(lure_pages, plain_lure_pages=plain_lure_pages, on_finding=on_finding)
        reviewer._request(NOW, ATTACKER, "GET", page)
        return reviewer.report(source), reviewer
    monkeypatch.setattr(web_review, "review", web)
    assert code("web-review", "--input", str(log), "--lures", str(manifest)) == 1
    [finding] = json.loads(capsys.readouterr().out)["findings"]
    assert finding["rule_id"] == "LURE_USED" and finding["evidence"]["page"] == page

    def auth(lines, *, source, lure_users=(), plain_lure_users=(), **options):
        reviewer = auth_review.AuthReviewer(lure_users=lure_users, plain_lure_users=plain_lure_users)
        reviewer._failure(NOW, ATTACKER, account)
        return reviewer.report(source), reviewer
    monkeypatch.setattr(auth_review, "review", auth)
    assert code("auth-review", "--input", str(log), "--lures", str(manifest)) == 1
    report = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in report["findings"]] == ["LURE_USED"]
