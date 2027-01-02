"""The checkup runs everything it can, never stops at a broken check, and sends nothing that could name anybody."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys
import time

import pytest

from megalodon import checkup, cli

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the checkup runs on Linux only")
FIXTURE = json.loads((Path(__file__).parent / "fixtures/checkup/cases.json").read_text(encoding="utf-8"))
NEVER, CASES = FIXTURE["never"], FIXTURE["cases"]
NOW = datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def outcome(case):
    printed = case["printed"]
    return dict(exit=case["exit"], result=printed if isinstance(printed, dict) else None,
                stderr=case.get("stderr", ""), seconds=1)


def sent(record):
    return checkup.page([record], now=NOW)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
@pytest.mark.parametrize("account", checkup.ACCOUNTS)
def test_each_made_up_answer_gets_the_expected_words(case, account):
    record = checkup.summarize(case["check"], outcome(case), account)
    text = sent(record)
    assert record["state"] == case["state"]
    for words in (case["state"], *case["says"]):
        assert words in text
    for private in NEVER:
        assert private.lower() not in text.lower()
    # What the administrator's copy sends says the same after it is checked again.
    assert checkup.admit(json.loads(json.dumps(record))) == dict(record, account="administrator")


def planted(value, text):
    """The same answer with `text` in place of every string, as a key and as a value, and beside every list."""
    if isinstance(value, dict):
        return {**{key: planted(inner, text) for key, inner in value.items()}, text: text}
    if isinstance(value, list):
        return [*(planted(inner, text) for inner in value), text, {"rule_id": text, "severity": text}]
    return text if isinstance(value, str) else value


@pytest.mark.parametrize("check", checkup.CHECKS)
@pytest.mark.parametrize("private", NEVER)
def test_private_text_planted_anywhere_in_an_answer_is_never_sent(check, private):
    answer = {"findings": [{"rule_id": "X", "severity": "HIGH", "packages": ["x"]}], "gaps": ["x"], "files": 1,
              "counts": {"running": 1, "off": "x", "unknown": 2}, "apps": {"discord": {"usual": "x", "elsewhere": 1}},
              "listening": [1], "accounts": "x", "ways": {"x": 1}, "keys": ["x"], "private_keys": "x",
              "cves": {"state": "x"}, "synchronization": {"state": "x"}, "input": {"lines": "x"},
              "observed": {"failed_logins": "x"}, "assistants": ["x"], "not_understood": "x",
              "truncated": True, "severity_counts": {"HIGH": "x", "LOW": 2}}
    for stderr, code in (("", 1), (private, 2), (f"no {private} baseline", 2)):
        text = sent(checkup.summarize(check, dict(exit=code, result=planted(answer, private), stderr=stderr,
                                                  seconds=1)))
        assert private.lower() not in text.lower()


def test_a_record_from_the_other_copy_is_rebuilt_from_allowed_things_only():
    record = checkup.summarize("doors", outcome(CASES[0]), "administrator")
    for name in ("rules", "gaps", "numbers", "words"):
        for private in NEVER:
            dirty = checkup.admit({**record, name: {private: {private: private}}, "reason": private, private: private})
            assert private.lower() not in sent(dirty).lower()
            assert dirty["state"] == checkup.PARTLY and dirty["left_out"] == 1
    assert checkup.admit({**record, "state": "marjorie"}) is None
    assert checkup.admit({**record, "check": "marjorie"}) is None
    assert checkup.admit(["marjorie"]) is None
    assert checkup.admit({**record, "seconds": "marjorie", "left_out": -1, "numbers": {"open ports": 10 ** 12}})[
        "numbers"] == {}


def command(*words):
    with pytest.raises(SystemExit) as done:
        cli.main(list(words))
    return done.value.code


def fake(answers):
    def runner(words, seconds):
        answer = answers.get(words[0], dict(exit=0, result={"findings": [], "gaps": [], "counts": {}, "apps": {}},
                                            stderr="", seconds=0))
        if isinstance(answer, Exception):
            raise answer
        return answer
    return runner


def states(records):
    return {(record["check"], record["account"]): record["state"] for record in records}


def test_a_broken_check_does_not_stop_the_others(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    records, everything = checkup.checkup(runner=fake({
        "binaries": OSError("marjorie"), "vulns": dict(exit=None, result=None, stderr="", seconds=240),
        "clock": dict(exit=0, result={"findings": [3], "gaps": 7}, stderr="", seconds=0)}))
    found = states(records)
    assert found[("binaries", "you")] == found[("vulns", "you")] == checkup.FAILED
    assert found[("clock", "you")] == checkup.FOUND_PARTLY
    assert found[("doors", "you")] == checkup.CLEAN and found[("defense", "you")] == checkup.COUNTED
    assert set(found) == {(check, "you") for check in checkup.CHECKS}
    assert set(everything) == set(checkup.CHECKS) - {"access", "keys"}


def test_without_administrator_rights_root_checks_say_not_run_first(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    records, _ = checkup.checkup(runner=fake({}))
    text = checkup.page(records, now=NOW)
    for title in ("Who can become root", "SSH keys that can sign in"):
        assert f"{title}: not run, needs administrator rights" in text
    assert text.index("DID NOT RUN") < text.index("FOUND NOTHING")


ROOTS = {check for check, about in checkup.CHECKS.items() if about["root"] in (True, "only", "both")}


def test_root_by_itself_runs_all_but_the_home_folder(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    found = states(checkup.checkup(runner=fake({}))[0])
    assert set(found) == {(check, "administrator") for check in checkup.CHECKS}
    assert [check for (check, _), state in found.items() if state == checkup.NOT_RUN] == ["apps"]


def test_with_the_administrator_part_each_check_has_one_answer(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    part, _ = checkup.checkup(administrator=True, runner=fake({}))
    assert {record["check"] for record in part} == ROOTS
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    records, _ = checkup.checkup(administrator=True, runner=fake({}), ask=lambda: (part, None))
    found = states(records)
    assert len(found) == len(records)
    assert found[("access", "administrator")] == found[("doors", "administrator")] == checkup.CLEAN
    assert {check for check, account in found if account == "you"} == {"binaries", "clock", "apps", "defense"}


@pytest.mark.parametrize("why", ["copy", "administrator"])
def test_what_the_administrator_part_did_not_do_is_said_and_tried_without_it(monkeypatch, why):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    records, _ = checkup.checkup(administrator=True, runner=fake({}), ask=lambda: ([], why))
    found = states(records)
    assert {check for (check, account), state in found.items()
            if account == "administrator" and state == checkup.NOT_RUN} == ROOTS
    assert found[("doors", "you")] == checkup.CLEAN and ("access", "you") not in found
    assert checkup.REASONS[why] in checkup.page(records, now=NOW)


@pytest.fixture
def root_copy(tmp_path, monkeypatch):
    """A made-up administrator copy. This account stands in for root, and the sudo that is asked is recorded."""
    from megalodon import schedule
    asked = []

    def sudo(command, *, stdout, **_):
        asked.append(command)
        stdout.write(json.dumps({"records": [checkup.summarize("doors", outcome(CASES[0]))]}).encode())
        return checkup.subprocess.CompletedProcess(command, 0)
    monkeypatch.setattr(schedule, "TRUSTED", frozenset({0, os.getuid(), os.getgid()}))
    monkeypatch.setattr(checkup, "ROOT_PYTHON", "/bin/sh")
    monkeypatch.setattr(checkup, "_system_folders", lambda: [str(tmp_path / "system")])
    monkeypatch.setattr(checkup.subprocess, "run", sudo)
    for name in ("system", "opt/megalodon"):
        (tmp_path / name).mkdir(parents=True)
    (tmp_path / "opt/megalodon/cli.py").write_text("")
    copy = tmp_path / "launcher"
    copy.write_text(f"#!/bin/sh\nexec /usr/bin/env PYTHONPATH={tmp_path}/opt /usr/bin/python3 -s -P -m megalodon "
                    '"$@"\n')
    for path in (tmp_path, *tmp_path.rglob("*")):
        path.chmod(0o755)
    return copy, asked


def test_sudo_runs_a_copy_that_only_root_can_change(root_copy):
    copy, asked = root_copy
    records, why = checkup._administrator(copy)
    assert why is None and records[0]["check"] == "doors"
    assert [command[1:] for command in asked] == [["--", copy, "checkup", "--administrator-part"]]


@pytest.mark.parametrize("name", ["launcher", "opt", "opt/megalodon", "opt/megalodon/cli.py", "system"])
def test_sudo_is_never_asked_when_another_account_could_change_what_it_runs(root_copy, tmp_path, name):
    copy, asked = root_copy
    (tmp_path / name).chmod(0o777)
    assert checkup._administrator(copy) == ([], "copy") and not asked


def test_sudo_is_never_asked_to_run_what_cannot_be_judged(root_copy, tmp_path):
    copy, asked = root_copy
    written = copy.read_text()
    (tmp_path / "loose").mkdir()
    (tmp_path / "loose").chmod(0o777)
    for text in ("#!/bin/sh\n", written + "/tmp/more\n", written.replace("-s -P ", "-s "),
                 written.replace("/opt ", "/opt:/tmp "), written.replace("/opt ", "/gone ")):
        copy.write_text(text)
        assert checkup._administrator(copy) == ([], "copy")
    copy.write_text(written)
    (tmp_path / "opt/json").symlink_to(tmp_path / "loose")
    assert checkup._administrator(copy) == ([], "copy")
    assert checkup._administrator(tmp_path / "missing") == ([], "copy")
    assert not asked


@pytest.mark.skipif(not os.path.exists(checkup.ROOT_PYTHON), reason="no system Python here")
def test_the_system_python_says_where_it_loads_code_from():
    assert any(os.path.exists(os.path.join(folder, "os.py")) for folder in checkup._system_folders())


def test_the_launcher_in_the_install_guide_is_the_one_that_is_understood():
    guide = (Path(__file__).parents[1] / "INSTALL.md").read_text(encoding="utf-8")
    line = next(line for line in guide.splitlines() if "sudo tee /usr/local/bin/megalodon" in line)
    import shlex
    first, second = shlex.split(line)[2:4]
    assert checkup.LAUNCHER.fullmatch(f"{first}\n{second}\n")[1] == "/opt/megalodon"


def module(tmp_path, monkeypatch, body):
    (tmp_path / "fake").mkdir()
    (tmp_path / "fake/megalodon.py").write_text(body)
    monkeypatch.setattr(checkup, "_code", lambda: ([sys.executable, "-P", "-m", "megalodon"], str(tmp_path / "fake")))


def test_a_check_that_never_ends_is_stopped_with_what_it_started(tmp_path, monkeypatch):
    mark = tmp_path / "late"
    late = f"import time; time.sleep(2.5); open({str(mark)!r}, 'w')"
    module(tmp_path, monkeypatch, "import subprocess, sys, time\n"
           f"subprocess.Popen([sys.executable, '-c', {late!r}])\n"
           "time.sleep(60)\n")
    found = checkup.run(("vulns", "check"), 1)
    assert found["exit"] is None and checkup.summarize("vulns", found)["reason"] == "slow"
    time.sleep(2.5)
    assert not mark.exists()


def test_what_a_check_prints_is_kept_whole_for_the_owner(tmp_path, monkeypatch):
    module(tmp_path, monkeypatch, "import sys\nprint('not json marjorie')\nprint('why', file=sys.stderr)\nsys.exit(1)\n")
    found = checkup.run(("vulns", "check"), 30)
    assert found["printed"] == "not json marjorie\n" and found["stderr"] == "why\n" and found["exit"] == 1
    assert "marjorie" not in sent(checkup.summarize("vulns", found))


def test_only_two_files_are_new_and_only_the_owner_can_read_them(tmp_path):
    records = [checkup.summarize("doors", outcome(CASES[0]))]
    folder, text = checkup.save(records, {"doors": outcome(CASES[0])}, now=NOW, parent=tmp_path)
    again, _ = checkup.save(records, {}, now=NOW, parent=tmp_path)
    assert folder != again and sorted(p.name for p in folder.iterdir()) == ["full.json", "to-send.txt"]
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert {stat.S_IMODE(p.stat().st_mode) for p in folder.iterdir()} == {0o600}
    assert (folder / "to-send.txt").read_text() == text
    assert "secret-project" in (folder / "full.json").read_text() and "secret-project" not in text


def test_app_folders_are_named_by_place_and_links_are_not_followed(tmp_path):
    home, other = tmp_path / "home", tmp_path / "other"
    for name in (".config/discord/Local Storage/discord-inner", ".local/share/TelegramDesktop/tdata", "work/tdata",
                 "snap/thunderbird/common/.thunderbird", "a/b/c/d/e/f/g/h/i/.thunderbird",
                 "snap/telegram-desktop/6540/.local/share/TelegramDesktop/tdata"):
        (home / name).mkdir(parents=True)
    (other / "tdata").mkdir(parents=True)
    (home / "link").symlink_to(other)
    found = checkup.app_folders(home)
    assert found["apps"] == {"discord": dict(usual=1, elsewhere=0), "telegram": dict(usual=2, elsewhere=1),
                             "mail": dict(usual=1, elsewhere=1)}
    assert found["gaps"] == [] and len(found["folders"]) == 6
    ticks = iter([0, 1, 10 ** 6])
    cut = checkup.app_folders(home, clock=lambda: next(ticks))
    assert "there was more than one run lists 1" in sent(checkup.summarize("apps", dict(exit=0, result=cut, seconds=1)))


def test_every_place_the_credential_watch_knows_is_found_as_usual(tmp_path):
    from megalodon.credential_watch import CATEGORIES
    for app in checkup.APPS:
        for number, pattern in enumerate(CATEGORIES[app]["home"]):
            home = tmp_path / f"{app}{number}"
            (home / pattern.replace("[Tt]", "t").replace("*", "x")).mkdir(parents=True)
            assert checkup.app_folders(home)["apps"][app] == dict(usual=1, elsewhere=0), pattern


def test_a_real_run_changes_only_its_own_folder_and_the_usual_results(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    if os.geteuid() == 0:
        pytest.skip("run as an ordinary account")
    monkeypatch.setattr(checkup, "CHECKS", {name: about for name, about in checkup.CHECKS.items()
                                            if name in ("clock", "apps", "defense", "access")})
    assert command("checkup") == 0
    out, err = capsys.readouterr()
    assert out.startswith("MEGALODON checkup, safe to send\n") and str(tmp_path) not in out and str(tmp_path) in err
    new = {path.relative_to(tmp_path).parts for path in tmp_path.rglob("*") if path.is_file()}
    assert {parts[0] for parts in new} <= {".local", next(p for p in new if p[-1] == "to-send.txt")[0]}
    assert all(parts[:3] == (".local", "state", "megalodon") for parts in new if parts[0] == ".local")
    assert not any("looked" in parts[-1] for parts in new)


def test_root_refuses_a_copy_another_account_can_change(monkeypatch, capsys):
    from megalodon import schedule
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(schedule, "untrusted", lambda launcher: ["/home/marjorie/megalodon"])
    monkeypatch.setattr(checkup, "checkup", lambda **_: pytest.fail("it ran"))
    assert command("checkup") == 2
    assert "must not run it" in capsys.readouterr().err


def test_the_sign_in_rules_are_the_ones_the_review_has():
    import inspect

    from megalodon import auth_review
    source = inspect.getsource(auth_review)
    assert all(f'"{rule}"' in source for rule in checkup.rules("logins"))


def test_every_check_command_exists_and_changes_nothing_by_its_words():
    parser = cli.build_parser()
    for check in checkup.CHECKS:
        words = checkup._words(check)
        parser.parse_args(list(words))
        assert not {"baseline", "accept", "allow", "learn", "install", "report", "--alert", "update"} & set(words)
