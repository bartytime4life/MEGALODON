"""The scheduler counts exit 1 as a run that found something (SuccessExitStatus=1). So an error, including alerts
that could not be sent, an undelivered heartbeat and an unexpected exception, must exit 2, or a broken job looks
healthy."""
from __future__ import annotations

import pytest

from megalodon import cli
from megalodon.config import load_settings
from megalodon.validation import ValidationError

FINDING = dict(rule_id="X_FOUND", severity="HIGH", techniques=["T1000"], subject="s", detail="d", summary="s",
               change="added", category="cron", location="/etc/cron.d/x", technique="T1053.003", log="/var/log/x")


def code(argv):
    try:
        cli.entry(argv)
    except SystemExit as exit_:
        return exit_.code
    return None


@pytest.fixture
def broken_settings(tmp_path):
    settings = tmp_path / "settings.toml"
    settings.write_text("[alerts\nenabled = true\n")      # does not parse
    return settings


@pytest.fixture(params=["does-not-parse", "nested-too-deep", "number-too-long", "secret-file-missing"])
def unusable_settings(request, tmp_path):
    """Alert settings a command cannot send with, and the line it must print instead of a traceback: a file that
    does not parse, one nested past what Python's TOML reader takes (RecursionError, not TOMLDecodeError), one
    holding a whole number past 4300 digits (a plain ValueError, not TOMLDecodeError), and one that parses but
    names a webhook whose URL file is missing (refused as the dispatcher is built)."""
    settings = tmp_path / "settings.toml"
    if request.param == "does-not-parse":
        settings.write_text("[alerts\nenabled = true\n")
        return settings, "megalodon: alerts unavailable: "
    if request.param == "nested-too-deep":
        settings.write_text("[alerts]\nenabled = true\nx = " + "[" * 2000 + "]" * 2000 + "\n")
        return settings, "megalodon: alerts unavailable: "
    if request.param == "number-too-long":
        settings.write_text("[alerts]\nenabled = true\nx = " + "1" * 5000 + "\n")
        return settings, "megalodon: alerts unavailable: "
    gone = tmp_path / "alerts" / "gone.url"
    settings.write_text('[alerts]\nenabled = true\n\n[[alerts.destination]]\nname = "phone"\nkind = "webhook"\n'
                        f'format = "ntfy"\nurl_file = "{gone}"\n', encoding="utf-8")
    return settings, (f"megalodon: alerts unavailable: alert secret file {gone} cannot be opened "
                      "(No such file or directory)\n")


@pytest.mark.parametrize("argv, module, function", [
    (["tamper", "check"], "megalodon.tamper", "check"),
    (["persistence", "check"], "megalodon.persistence_watch", "check"),
    (["logwatch", "check"], "megalodon.log_integrity", "check"),
    (["hardening", "check"], "megalodon.hardening_drift", "check"),
    (["packages", "check"], "megalodon.package_sources", "check"),
    (["secrets", "check"], "megalodon.exposed_secrets", "check"),
    (["boot", "check"], "megalodon.boot_integrity", "check"),
    (["ebpf", "check"], "megalodon.ebpf_watch", "check"),
    (["binaries", "check"], "megalodon.binary_integrity", "check"),
    (["vulns", "check"], "megalodon.vuln_check", "check"),
    # Where systemd is missing, the crontab runs these checks in place of the watches.
    (["listeners", "check"], "megalodon.listener_watch", "check"),
    (["webroot", "check"], "megalodon.webroot_watch", "check"),
    (["containers", "check"], "megalodon.container_watch", "check"),
    (["logins", "check"], "megalodon.login_watch", "check"),
    (["rootkit", "check"], "megalodon.rootkit_check", "check"),
    (["clock", "check"], "megalodon.clock_quality", "check"),
    (["tpm", "check"], "megalodon.measured_boot", "check"),
    (["trust", "check"], "megalodon.trust_store", "check"),
    (["access", "check"], "megalodon.root_access", "check"),
    (["keys", "check"], "megalodon.login_keys", "check"),
    (["assistants", "check"], "megalodon.ai_assistants", "check"),
])
def test_findings_whose_alert_cannot_be_sent_are_an_error(argv, module, function, unusable_settings, monkeypatch,
                                                          capsys):
    import importlib
    settings, expected = unusable_settings
    monkeypatch.setattr(importlib.import_module(module), function, lambda *a, **k: dict(findings=[FINDING], fixes=([], 0)))
    assert code([*argv, "--alert", "--config", str(settings)]) == 2
    err = capsys.readouterr().err
    assert expected in err and "Traceback" not in err
    # Without --alert, findings are findings.
    assert code(argv) == 1


@pytest.mark.parametrize("argv", [
    ["listeners", "watch"], ["ancestry", "watch"], ["devices", "watch"], ["devices", "check"], ["webroot", "watch"],
    ["egress", "watch"], ["egress", "check"], ["containers", "watch"], ["credentials", "watch"],
])
def test_a_watch_that_cannot_alert_stops_before_it_starts(argv, unusable_settings, capsys):
    """These read their alert settings before they look at anything, so they stop at once, rather than run on with
    no way to send what they find."""
    settings, expected = unusable_settings
    assert code([*argv, "--alert", "--config", str(settings)]) == 2
    err = capsys.readouterr().err
    assert expected in err and "Traceback" not in err


def test_ransomware_watch_that_cannot_alert_stops_before_it_starts(unusable_settings, tmp_path, capsys):
    """`ransomware watch` has no --alert flag: it alerts whenever a settings file is given or present."""
    settings, expected = unusable_settings
    (tmp_path / "watched").mkdir()
    assert code(["ransomware", "watch", "--dir", str(tmp_path / "watched"), "--config", str(settings)]) == 2
    err = capsys.readouterr().err
    assert expected in err and "Traceback" not in err


def test_a_settings_file_that_does_not_parse_is_a_settings_error(broken_settings):
    with pytest.raises(ValidationError, match="not valid TOML"):
        load_settings(broken_settings)


def test_an_unexpected_error_exits_2_with_its_traceback(monkeypatch, capsys):
    from megalodon import tamper

    def broken(*a, **k):
        raise RuntimeError("something unexpected")
    monkeypatch.setattr(tamper, "check", broken)
    assert code(["tamper", "check"]) == 2
    err = capsys.readouterr().err
    assert "Traceback" in err and "RuntimeError: something unexpected" in err
    with pytest.raises(RuntimeError):            # in-process callers still see the exception
        cli.main(["tamper", "check"])


def test_the_command_and_python_m_megalodon_both_go_through_entry():
    import tomllib
    from pathlib import Path
    root = Path(cli.__file__).resolve().parents[1]
    scripts = tomllib.loads((root / "pyproject.toml").read_text())["project"]["scripts"]
    assert scripts["megalodon"] == "megalodon.cli:entry"
    assert "entry()" in (root / "megalodon/__main__.py").read_text()


def test_a_heartbeat_that_was_not_delivered_is_an_error(monkeypatch, capsys):
    from megalodon import tamper
    monkeypatch.setattr(tamper, "heartbeat", lambda: (dict(url="https://monitor.invalid/ping"),
                                                      dict(sequence=7, findings=[])))
    monkeypatch.setattr(tamper, "destinations", lambda settings: [settings["url"]])

    def refused(settings, body):
        raise OSError("connection refused")
    monkeypatch.setattr(tamper, "send", refused)
    assert code(["heartbeat", "send"]) == 2
    assert "was not delivered" in capsys.readouterr().err
    monkeypatch.setattr(tamper, "destinations", lambda settings: [settings["url"], "https://second.invalid/p"])
    assert code(["heartbeat", "send"]) == 2, "with several destinations too"


@pytest.fixture
def missing_secret_home(tmp_path, monkeypatch):
    """Settings that parse, naming a webhook whose URL file is absent: the dispatcher refuses to build."""
    config = tmp_path / ".config/megalodon"
    (config / "alerts").mkdir(parents=True)
    (config / "settings.toml").write_text(
        '[alerts]\nenabled = true\n\n[[alerts.destination]]\nname = "phone"\nkind = "webhook"\n'
        'format = "ntfy"\nurl_file = "~/.config/megalodon/alerts/gone.url"\n', encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))
    return config / "alerts/gone.url"


@pytest.mark.parametrize("argv, module, function", [
    (["ancestry", "watch"], None, None),
    (["persistence", "check"], "megalodon.persistence_watch", "check"),
])
def test_a_missing_alert_secret_file_is_a_clean_error(argv, module, function, missing_secret_home, monkeypatch,
                                                      capsys):
    import importlib
    if module:
        monkeypatch.setattr(importlib.import_module(module), function, lambda *a, **k: dict(findings=[FINDING]))
    assert code([*argv, "--alert"]) == 2
    err = capsys.readouterr().err
    assert err.endswith(f"megalodon: alerts unavailable: alert secret file {missing_secret_home} cannot be opened "
                        "(No such file or directory)\n")
    assert "Traceback" not in err


def test_an_evidence_digest_whose_alert_cannot_be_sent_is_an_error(unusable_settings, tmp_path, monkeypatch, capsys):
    from megalodon import evidence
    settings, expected = unusable_settings
    monkeypatch.setattr(evidence, "collect", lambda **k: dict(output=str(tmp_path / "bundle"), files=[]))
    assert code(["evidence", "collect", "--output", str(tmp_path / "bundle"), "--alert",
                 "--config", str(settings)]) == 2
    err = capsys.readouterr().err
    assert expected in err and "Traceback" not in err
