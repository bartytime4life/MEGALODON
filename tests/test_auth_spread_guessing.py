"""Password guessing spread over many addresses, slowed down, or aimed at a mail server. Every log here is synthetic.

The first tests are the attacks auth-review reported nothing for; the ordinary-life tests below them must stay quiet.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from megalodon import auth_review
from megalodon import response_engine as re_
from megalodon.auth_review import AuthReviewSettings, review

START = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
NEW = {"AUTH_DISTRIBUTED_GUESSING", "AUTH_SUCCESS_DURING_GUESSING", "AUTH_SLOW_GUESSING", "MAIL_LOGIN_GUESSING"}


def ip(n):
    """A different /24 for each n below 62,500."""
    return f"{45 + n // 62500}.{n // 250 % 250 + 1}.{n % 250 + 1}.7"


def line(seconds, program, message, pid=1):
    return f"{(START + timedelta(seconds=seconds)).isoformat()} host {program}[{pid}]: {message}"


def fail(seconds, address, user="andy", method="password", pid=None):
    return line(seconds, "sshd", f"Failed {method} for {user} from {address} port 50000 ssh2",
                pid if pid is not None else 1000 + int(seconds))


def accept(seconds, address, user="andy", method="password"):
    return line(seconds, "sshd", f"Accepted {method} for {user} from {address} port 50000 ssh2", 7)


def dovecot(seconds, address, user="andy", attempts=1, version="2.3"):
    """The line shapes of Dovecot 2.3.21 and 2.4.1 (src/login-common/client-common.c and login-settings.c)."""
    tail = f"user=<{user}>, method=PLAIN, rip={address}, lip=10.0.0.2, TLS, session=<abc>"
    if version == "2.3":
        said = f"Disconnected (auth failed, {attempts} attempts in 2 secs)"
    else:
        said = f"Login aborted: Connection closed (auth failed, {attempts} attempts in 2 secs) (auth_failed)"
    return f"{(START + timedelta(seconds=seconds)).isoformat()} host dovecot: imap-login: {said}: {tail}"


def dovecot_in(seconds, address, user="andy", said="Login"):
    return (f"{(START + timedelta(seconds=seconds)).isoformat()} host dovecot: imap-login: {said}: user=<{user}>, "
            f"method=PLAIN, rip={address}, lip=10.0.0.2, mpid=5, TLS, session=<abc>")


def postfix(seconds, address, reason="UGFzc3dvcmQ6", user=None, program="postfix/smtpd"):
    """Postfix's `SASL METHOD authentication failed: REASON[, sasl_username=NAME]` (src/smtpd/smtpd_sasl_glue.c)."""
    named = f", sasl_username={user}" if user is not None else ""
    return line(seconds, program, f"warning: unknown[{address}]: SASL LOGIN authentication failed: {reason}{named}")


def run(lines, **settings):
    report, reviewer = review([(text + "\n").encode() for text in lines], source="test",
                              settings=AuthReviewSettings(**settings) if settings else None,
                              reference=START + timedelta(days=3))
    assert report["input"]["unrecognized_lines"] == 0 and report["input"]["invalid_timestamps"] == 0
    return report, reviewer


def found(report):
    return [(f["rule_id"], f["severity"]) for f in report["findings"]]


# ------------------------------------------------------------- the missed attacks

@pytest.mark.parametrize("sources, step", [(300, 6), (300, 12), (600, 6)])
def test_many_networks_guessing_one_real_account(sources, step):
    report, reviewer = run([fail(i * step, ip(i)) for i in range(sources)])
    assert found(report) and set(found(report)) == {("AUTH_DISTRIBUTED_GUESSING", "MEDIUM")}
    [first, *_] = report["findings"]
    assert first["subject"] == "andy" and first["evidence"]["networks"] == 20
    assert "source" not in first["evidence"] and reviewer.attacker_sources() == []


def test_a_login_during_the_guessing_is_high_and_says_only_may():
    lines = [fail(i * 6, ip(i)) for i in range(300)] + [accept(1810, "91.200.8.9")]
    report, reviewer = run(lines)
    assert found(report) == [("AUTH_DISTRIBUTED_GUESSING", "MEDIUM"), ("AUTH_SUCCESS_DURING_GUESSING", "HIGH")]
    last = report["findings"][-1]
    assert last["evidence"]["source"] == "91.200.8.9" and "may have worked" in last["message"]
    assert reviewer.attacker_sources() == [], "it may be the owner: never put on the watchlist of attackers"


def test_a_login_up_to_an_hour_after_counts_and_later_does_not():
    guesses = [fail(i * 6, ip(i)) for i in range(100)]
    assert ("AUTH_SUCCESS_DURING_GUESSING", "HIGH") in found(run(guesses + [accept(3600, "91.200.8.9")])[0])
    assert NEW & {r for r, _ in found(run(guesses + [accept(600 + 2 * 3600, "91.200.8.9")])[0])} == {
        "AUTH_DISTRIBUTED_GUESSING"}


def test_a_guesser_that_gets_in_after_many_tries_of_its_own_is_one_finding():
    lines = [fail(i * 6, ip(i)) for i in range(30)] + [fail(200 + i * 60, "91.200.8.9") for i in range(5)]
    report, _ = run(sorted(lines) + [accept(500, "91.200.8.9")])
    assert [r for r, _ in found(report) if "SUCCESS" in r] == ["AUTH_SUCCESS_AFTER_FAILURES"]


@pytest.mark.parametrize("minutes, tries", [(15, 90), (30, 90)])
def test_one_address_guessing_slowly_for_hours(minutes, tries):
    report, _ = run([fail(i * minutes * 60, "45.9.9.9") for i in range(tries)])
    assert found(report) and set(found(report)) == {("AUTH_SLOW_GUESSING", "MEDIUM")}
    assert report["findings"][0]["evidence"]["span_seconds"] >= 3600


def test_known_limit_one_try_an_hour_is_not_seen():
    assert run([fail(i * 3600, "45.9.9.9") for i in range(48)])[0]["findings"] == []


@pytest.mark.parametrize("version", ["2.3", "2.4"])
@pytest.mark.parametrize("step", [1, 2])
def test_dovecot_failures_from_one_address(version, step):
    report, _ = run([dovecot(i * step, "45.9.9.9", version=version) for i in range(200)])
    assert found(report) == [("MAIL_LOGIN_GUESSING", "MEDIUM")]
    assert report["mail"]["failed_logins"] == 200 and report["observed"]["failed_logins"] == 0


@pytest.mark.parametrize("program", ["postfix/smtpd", "postfix/submission/smtpd", "postfix/submissions/smtpd"])
@pytest.mark.parametrize("user", [None, "andy"])
def test_postfix_failures_from_one_address(program, user):
    report, _ = run([postfix(i, "45.9.9.9", user=user, program=program) for i in range(200)])
    assert found(report) == [("MAIL_LOGIN_GUESSING", "MEDIUM")]


def test_a_few_mail_tries_at_many_names():
    report, _ = run([dovecot(i * 60, "45.9.9.9", user=f"name{i}") for i in range(12)])
    assert found(report) == [("MAIL_LOGIN_GUESSING", "MEDIUM")]


def test_a_mailbox_known_from_its_own_logins_guessed_from_many_networks():
    guesses = [dovecot(100 + i * 6, ip(i)) for i in range(60)]
    assert run(guesses)[0]["findings"] == [], "no login of it here: whether the mailbox exists is not known"
    for said in ("Login", "Logged in"):
        assert found(run([dovecot_in(0, "91.200.8.9", said=said), *guesses])[0]) == [
            ("AUTH_DISTRIBUTED_GUESSING", "MEDIUM")]


# ------------------------------------------------------------- ordinary life

def test_background_guessing_at_names_that_are_not_here_is_counted_only():
    lines = [line(i * 6, "sshd", f"Failed password for invalid user admin from {ip(i)} port 5 ssh2") for i in range(300)]
    lines += [fail(1800 + i * 6, ip(i), user="root") for i in range(300)]
    report, _ = run(lines)
    assert report["findings"] == []
    assert report["background"]["failures_for_unknown_names"] == 300
    assert report["background"]["failures_for_root"] == 300


def test_an_office_behind_one_address_on_monday_morning():
    lines = [fail(i * 45, "91.200.8.9", user=f"person{i % 60}") for i in range(3)]
    lines += [accept(200 + i * 5, "91.200.8.9", user=f"person{i}") for i in range(60)]
    assert run(lines)[0]["findings"] == []


@pytest.mark.parametrize("minutes", [1, 5, 15])
def test_a_phone_with_an_old_mail_password(minutes):
    assert run([dovecot(i * minutes * 60, "91.200.8.9") for i in range(300)])[0]["findings"] == []
    assert run([postfix(i * minutes * 60, "91.200.8.9", user="andy") for i in range(300)])[0]["findings"] == []


def test_an_owner_travelling_through_four_networks():
    lines = []
    for n in range(4):
        lines += [fail(n * 18000 + i * 10, ip(n)) for i in range(2)] + [accept(n * 18000 + 60, ip(n))]
    assert run(lines)[0]["findings"] == []


@pytest.mark.parametrize("login", [
    accept(400, "91.200.8.9", method="publickey"),          # a key cannot be guessed as a password is
    accept(400, "192.168.1.20"),                            # someone on the home network
])
def test_the_owner_signing_in_during_the_guessing(login):
    assert ("AUTH_SUCCESS_DURING_GUESSING", "HIGH") not in found(run([fail(i * 6, ip(i)) for i in range(60)] + [login])[0])


def test_a_network_that_signed_in_before_is_the_owners():
    lines = [accept(0, "91.200.8.9"), *(fail(10 + i * 6, ip(i)) for i in range(60)), accept(400, "91.200.8.77")]
    assert found(run(lines)[0]) == [("AUTH_DISTRIBUTED_GUESSING", "MEDIUM")]


def test_a_refused_key_and_a_closed_connection_are_not_wrong_passwords():
    lines = [fail(i * 6, ip(i), method="publickey") for i in range(60)]
    lines += [line(400 + i, "sshd", f"Connection closed by authenticating user andy {ip(i)} port 5 [preauth]")
              for i in range(60)]
    lines += [fail(1000 + i * 900, "45.9.9.9", method="publickey") for i in range(90)]
    assert run(lines)[0]["findings"] == []


def test_a_mail_servers_own_outage_is_nobodys_guess():
    lines = [postfix(i, "91.200.8.9", reason=reason) for i, reason in enumerate(
        ["Connection lost to authentication server", "Can't connect to authentication server",
         "Temporary authentication failure", "Authentication backend error"] * 50)]
    report, _ = run(lines)
    assert report["findings"] == [] and report["mail"]["failed_logins"] == 0


def test_a_burst_then_nothing_is_the_burst_rules_alone():
    assert found(run([fail(i, "45.9.9.9") for i in range(200)])[0]) == [("AUTH_FAILURE_BURST", "HIGH")]


# ------------------------------------------------------------- hostile input and bounds

def test_a_name_cannot_forge_the_address_or_the_outcome():
    evil = "x>, method=PLAIN, rip=8.8.8.8, lip=1.1.1.1, TLS, session=<y"
    report, _ = run([dovecot(i, "45.9.9.9", user=evil) for i in range(70)])
    assert {f["evidence"]["source"] for f in report["findings"]} == {"45.9.9.9"}
    forged = "a, sasl_username=b]: SASL LOGIN authentication failed: x"
    report, _ = run([postfix(i, "45.9.9.9", user=forged) for i in range(70)])
    assert {f["evidence"]["source"] for f in report["findings"]} == {"45.9.9.9"}
    # Another program, or a client's words quoted by Postfix, is not a mail login.
    other = [line(i, "smtpd", "warning: unknown[45.9.9.9]: SASL LOGIN authentication failed: x") for i in range(70)]
    other += [line(100 + i, "postfix/smtpd", "NOQUEUE: reject: warning: unknown[45.9.9.9]: SASL LOGIN authentication "
                   "failed: x") for i in range(70)]
    assert run(other)[0]["findings"] == []


def test_a_hundred_thousand_addresses_stay_bounded(monkeypatch):
    monkeypatch.setattr(auth_review, "MAX_NETWORKS_PER_ACCOUNT", 50)
    monkeypatch.setattr(auth_review, "MAX_GUESSED_ACCOUNTS", 10)
    monkeypatch.setattr(auth_review, "MAX_TRACKED_KEYS", 100)
    lines = [fail(i / 100, ip(i % 60000), user=f"u{i % 40}", pid=1) for i in range(100_000)]
    _, reviewer = run(lines)
    assert len(reviewer.guessed) <= 10 and len(reviewer.slow) <= 100 and len(reviewer.failures) <= 100
    assert all(len(state.networks) <= 50 for state in reviewer.guessed.values())


# ------------------------------------------------------------- the response engine

@pytest.fixture
def policy(tmp_path, monkeypatch):
    auth, mail = tmp_path / "auth.log", tmp_path / "mail.log"
    auth.write_text("\n".join([fail(i * 6, ip(i)) for i in range(60)] + [accept(400, "91.200.8.9")]) + "\n")
    mail.write_text("\n".join(dovecot(i, "45.9.9.9") for i in range(200)) + "\n")
    monkeypatch.setattr(re_, "AUTH_LOGS", (str(auth),))
    monkeypatch.setattr(re_, "MAIL_LOGS", (str(mail),))
    path = tmp_path / "policy.toml"
    re_.write_default_policy(path)
    keep = {"auth_log", "mail_log", "web_scan", "ai_assistants", "rootkit_ports", "memory_sweep", "web_tripwires"}
    text, table = [], ""
    for row in path.read_text().splitlines():
        table = row if row.startswith("[") else table
        name = row.partition(" = ")[0]
        if table == "[response.sources]" and " = " in row and not row.startswith("#") and name not in keep:
            text.append(f"{name} = " + ("false" if row.endswith(("true", "false")) else '""'))
        else:
            text.append(row)
    path.write_text("\n".join(text) + "\n")
    return dict(policy_path=path, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
                protected=set()), mail


def decided(paths):
    import json
    path = paths["ledger"]
    return [json.loads(row) for row in path.read_text().splitlines()] if path.exists() else []


def test_every_new_finding_only_notifies_once_and_nothing_is_blocked(policy):
    paths, _ = policy
    now = START + timedelta(minutes=8)
    re_.run(now=now, **paths)
    rows = decided(paths)
    assert {r["signal"]["rule_id"] for r in rows} == {
        "AUTH_DISTRIBUTED_GUESSING", "AUTH_SUCCESS_DURING_GUESSING", "MAIL_LOGIN_GUESSING"}
    assert {(r["playbook"], a["action"]) for r in rows for a in r["actions"]} == {("spread-login-guessing", "notify")}
    guessed, signed_in = ([r for r in rows if r["signal"]["rule_id"] == rule][0] for rule in (
        "AUTH_DISTRIBUTED_GUESSING", "AUTH_SUCCESS_DURING_GUESSING"))
    assert guessed["incident"]["id"] == signed_in["incident"]["id"], "the guessed account joins both halves"
    re_.run(now=now + timedelta(days=2), **paths)
    assert len(decided(paths)) == len(rows), "read again, decided once"


def test_a_mail_log_that_cannot_be_read_is_a_gap(policy):
    paths, mail = policy
    mail.unlink()
    result = re_.run(now=START + timedelta(minutes=8), **paths)
    assert any(gap.startswith("mail: ") for gap in result["gaps"])


def test_a_finding_of_many_sources_is_never_a_campaigns_address():
    report, _ = run([fail(i * 6, ip(i)) for i in range(60)])
    [signal], _ = re_.auth_signals(report)
    assert not signal.entities.get("address") and signal.entities["account"] == {"andy"}


@pytest.mark.parametrize("lines, service", [
    ([dovecot(i, "45.9.9.9") for i in range(70)], ""),
    ([postfix(i, "45.9.9.9") for i in range(70)], ""),
    ([fail(i * 900, "45.9.9.9") for i in range(30)], "sshd"),
])
def test_mail_guessing_is_never_laid_at_sshds_door(lines, service):
    signals, _ = re_.auth_signals(run(lines)[0])
    assert {signal.service for signal in signals} == {service}


def test_a_login_that_may_be_the_owners_never_counts_toward_a_campaign():
    report, _ = run([fail(i * 6, ip(i)) for i in range(60)] + [accept(400, "91.200.8.9")])
    signal = next(s for s in re_.auth_signals(report)[0] if s.rule_id == "AUTH_SUCCESS_DURING_GUESSING")
    assert not signal.entities.get("address") and "91.200.8.9" in signal.summary


def test_init_writes_the_mail_log_kept_here(tmp_path, monkeypatch):
    log = tmp_path / "maillog"
    log.write_text("")
    monkeypatch.setattr(re_, "MAIL_LOGS", (str(tmp_path / "none"), str(log)))
    re_.write_default_policy(tmp_path / "a.toml")
    assert re_.load_policy(tmp_path / "a.toml").sources["mail_log"] == str(log)
    monkeypatch.setattr(re_, "MAIL_LOGS", ())
    re_.write_default_policy(tmp_path / "b.toml")
    assert re_.load_policy(tmp_path / "b.toml").sources["mail_log"] == ""
