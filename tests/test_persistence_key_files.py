"""sshd's AuthorizedKeysFile: the key files sshd_config names are watched like the default ones.

Each rule below was checked against OpenSSH 9.6p1: `sshd -T -f FILE` and `sshd -T -C user=...` for which value
applies, and a login through a scratch sshd (`sshd -D -d`) for the files it opens.
"""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from megalodon import enforcement as en
from megalodon import persistence_watch as pw
from megalodon import response_engine as re_
from test_enforcement import enable, enforce, p, stat_mode  # noqa: F401
from test_enforcement_persistence import Machine, found
from test_persistence_watch import key_line, put

ME = os.geteuid()
OWN = "root" if ME == 0 else "me"   # the account running the tests, as the scratch /etc/passwd names it
ALICE = 4242 if ME != 4242 else 4243


@pytest.fixture
def machine(tmp_path):
    root, home = tmp_path / "root", tmp_path / "home"
    passwd = ("root:x:0:0:root:/root:/bin/bash\n"
              f"alice:x:{ALICE}:{ALICE}::/home/alice:/bin/bash\n"
              "svc:x:998:998::/nonexistent:/usr/sbin/nologin\n")
    if ME != 0:
        passwd += f"me:x:{ME}:{ME}::/home/me:/bin/bash\n"
    put(root / "etc/passwd", passwd)
    put(home / ".bashrc", "export EDITOR=vi\n")
    (root / "home/alice").mkdir(parents=True)
    options = dict(root=str(root), home=str(home), setuid_dirs=(), all_homes=True)
    return root, home, options, tmp_path / "persistence.json"


def config(root, text, name="sshd_config"):
    put(root / "etc/ssh" / name, text)


def ssh_entries(options):
    return {key: entry for key, entry in pw.snapshot(**options)["entries"].items() if key.startswith("ssh:")}


def findings(report):
    return [(f["change"], f["location"], f["severity"]) for f in report["findings"]]


def test_a_key_added_at_a_custom_absolute_path_is_critical(machine):
    root, _home, options, manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/keys/%u .ssh/authorized_keys\n")
    put(root / "etc/ssh/keys" / OWN, key_line(1, "admin@laptop"), 0o600)
    pw.baseline(manifest, **options)
    assert "ssh:/etc/ssh/keys/*" in json.loads(manifest.read_text())["watched"]
    put(root / "etc/ssh/keys" / OWN, key_line(1, "admin@laptop") + key_line(9, "intruder"), 0o600)
    report = pw.check(manifest, **options)
    assert findings(report) == [("changed", f"/etc/ssh/keys/{OWN}", "CRITICAL")]
    assert [k["comment"] for k in report["findings"][0]["detail"]["keys_added"]] == ["intruder"]
    assert "newly_watched_entries" not in report


def test_a_key_file_created_at_the_custom_path_for_another_account_is_added_with_its_keys(machine):
    root, _home, options, manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/keys/%u\n")
    pw.baseline(manifest, **options)
    # svc has no home folder: sshd still reads its file, so it is watched too.
    put(root / "etc/ssh/keys/svc", key_line(9, "intruder"), 0o600)
    put(root / "etc/ssh/keys/alice", key_line(8, "also"), 0o600)
    report = pw.check(manifest, **options)
    assert findings(report) == [("added", "/etc/ssh/keys/alice", "HIGH"), ("added", "/etc/ssh/keys/svc", "HIGH")]
    assert [k["comment"] for k in report["findings"][1]["detail"]["keys_added"]] == ["intruder"]


def test_a_relative_path_is_in_each_home(machine):
    root, home, options, _manifest = machine
    config(root, "AuthorizedKeysFile .ssh/team_keys\n")
    put(home / ".ssh/team_keys", key_line(1, "mine"), 0o600)
    put(root / "home/alice/.ssh/team_keys", key_line(2, "alices"), 0o600)
    entries = ssh_entries(options)
    assert [k["comment"] for k in entries["ssh:~/.ssh/team_keys"]["keys"]] == ["mine"]
    assert [k["comment"] for k in entries["ssh:~alice/.ssh/team_keys"]["keys"]] == ["alices"]


def test_a_home_path_and_the_other_tokens(machine):
    root, home, options, _manifest = machine
    config(root, "AuthorizedKeysFile %h/.config/keys /etc/ssh/by-uid/%U.%%\n")
    put(home / ".config/keys", key_line(1, "home"), 0o600)
    put(root / f"etc/ssh/by-uid/{ALICE}.%", key_line(2, "uid"), 0o600)
    entries = ssh_entries(options)
    assert [k["comment"] for k in entries["ssh:~/.config/keys"]["keys"]] == ["home"]
    assert [k["comment"] for k in entries[f"ssh:/etc/ssh/by-uid/{ALICE}.%"]["keys"]] == ["uid"]


def test_a_tilde_is_root_s_home_or_the_named_account_s(machine):
    """sshd replaces ~ when it reads its config, with the home of the account it runs as, root. The result is one
    fixed path for every account, keyed as it is, as /root/.ssh/authorized_keys is; ~NAME of no account is skipped,
    as sshd refuses to start on it."""
    root, _home, options, _manifest = machine
    config(root, "AuthorizedKeysFile ~/fleet_keys ~alice/fleet_keys ~nosuch/keys\n")
    put(root / "root/fleet_keys", key_line(1, "root-fleet"), 0o600)
    put(root / "home/alice/fleet_keys", key_line(2, "alice-fleet"), 0o600)
    entries = ssh_entries(options)
    assert [k["comment"] for k in entries["ssh:/root/fleet_keys"]["keys"]] == ["root-fleet"]
    assert [k["comment"] for k in entries["ssh:/home/alice/fleet_keys"]["keys"]] == ["alice-fleet"]
    assert not [key for key in entries if "nosuch" in key]


def test_none_names_no_file(machine):
    root, _home, options, _manifest = machine
    config(root, "AuthorizedKeysFile NONE /etc/ssh/keys/%u none\n")
    put(root / "etc/ssh/keys" / OWN, key_line(1, "k"), 0o600)
    assert set(ssh_entries(options)) == {f"ssh:/etc/ssh/keys/{OWN}", "ssh:/etc/ssh/sshd_config"}
    config(root, "AuthorizedKeysFile none\n")
    assert set(ssh_entries(options)) == {"ssh:/etc/ssh/sshd_config"}


def test_the_first_value_wins_and_an_included_file_counts_where_it_is_included(machine):
    root, _home, options, _manifest = machine
    put(root / "etc/ssh/first/k", key_line(1, "first"), 0o600)
    put(root / "etc/ssh/second/k", key_line(2, "second"), 0o600)
    config(root, "AuthorizedKeysFile /etc/ssh/first/k\nAuthorizedKeysFile /etc/ssh/second/k\n")
    assert "ssh:/etc/ssh/second/k" not in ssh_entries(options)
    assert "ssh:/etc/ssh/first/k" in ssh_entries(options)
    # Ubuntu's layout: the Include is the first line, so a value in sshd_config.d wins over the main file's.
    config(root, "Include /etc/ssh/sshd_config.d/*.conf\nAuthorizedKeysFile /etc/ssh/first/k\n")
    config(root, "authorizedkeysfile=/etc/ssh/second/%u\n", "sshd_config.d/50-cloud.conf")
    config(root, "AuthorizedKeysFile /etc/ssh/never\n", "sshd_config.d/60-later.conf")
    put(root / "etc/ssh/second" / OWN, key_line(3, "included"), 0o600)
    entries = ssh_entries(options)
    assert f"ssh:/etc/ssh/second/{OWN}" in entries and "ssh:/etc/ssh/first/k" not in entries


def test_match_blocks_name_files_too_and_match_all_is_for_every_connection(machine):
    """A Match block can set the value for some connections: its files are watched for every account. After
    Match all, a value is the one for every connection, as outside a block."""
    root, _home, options, _manifest = machine
    config(root, "Match User alice\n  AuthorizedKeysFile /srv/keys/%u\nMatch all\n"
                 "AuthorizedKeysFile /etc/ssh/global/%u\n")
    put(root / "srv/keys/alice", key_line(1, "match"), 0o600)
    put(root / "etc/ssh/global/alice", key_line(2, "global"), 0o600)
    watched = pw.snapshot(**options)["watched"]
    assert {"ssh:/srv/keys/*", "ssh:/etc/ssh/global/*"} <= set(watched)
    assert {"ssh:/srv/keys/alice", "ssh:/etc/ssh/global/alice"} <= set(ssh_entries(options))


def test_sshd_stops_at_an_unknown_token(machine):
    """sshd fails the login at %x: neither that file nor the ones after it are read."""
    root, _home, options, _manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/a/%u /etc/ssh/b/%x /etc/ssh/c/%u\n")
    watched = set(pw.snapshot(**options)["watched"])
    assert "ssh:/etc/ssh/a/*" in watched
    assert not [item for item in watched if item.startswith(("ssh:/etc/ssh/b", "ssh:/etc/ssh/c"))]


def test_without_root_only_your_own_file_is_read_and_the_rest_is_a_gap(machine):
    root, _home, options, _manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/keys/%u\n")
    put(root / "etc/ssh/keys" / OWN, key_line(1, "mine"), 0o600)
    put(root / "etc/ssh/keys/alice", key_line(2, "alices"), 0o600)
    state = pw.snapshot(**dict(options, all_homes=False))
    assert {k for k in state["entries"] if k.startswith("ssh:/etc/ssh/keys/")} == {f"ssh:/etc/ssh/keys/{OWN}"}
    assert dict(category="ssh", location="/etc/ssh/keys/%u",
                reason="AuthorizedKeysFile: other accounts' files are read only as root") in state["gaps"]
    # What it watched is only what it read: alice's file is not covered, so root's check lists it as newly watched.
    assert f"ssh:/etc/ssh/keys/{OWN}" in state["watched"] and "ssh:/etc/ssh/keys/*" not in state["watched"]


def test_an_older_baseline_lists_files_already_at_the_configured_path(machine):
    root, _home, options, manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/keys/%u\n")
    put(root / "etc/ssh/keys" / OWN, key_line(1, "there-before"), 0o600)
    pw.baseline(manifest, **options)
    value = json.loads(manifest.read_text())     # as a version from before AuthorizedKeysFile was read wrote it
    value["watched"] = pw.watched_now()
    value["entries"] = {k: v for k, v in value["entries"].items() if not k.startswith("ssh:/etc/ssh/keys/")}
    manifest.write_text(json.dumps(value))
    report = pw.check(manifest, **options)
    assert report["findings"] == []
    [item] = report["newly_watched_entries"]
    assert item["location"] == f"/etc/ssh/keys/{OWN}" and item["keys"][0].startswith("SHA256:")
    pw.accept(manifest, **options)
    put(root / "etc/ssh/keys/alice", key_line(2, "later"), 0o600)
    assert findings(pw.check(manifest, **options)) == [("added", "/etc/ssh/keys/alice", "HIGH")]


def test_an_unreadable_config_is_a_gap(machine):
    root, _home, options, _manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/keys/%u\n")
    (root / "etc/ssh/sshd_config").chmod(0)
    if os.access(root / "etc/ssh/sshd_config", os.R_OK):
        pytest.skip("root reads files whatever their mode")
    gaps = pw.snapshot(**options)["gaps"]
    assert any(g["location"] == "/etc/ssh/sshd_config" and "AuthorizedKeysFile" in g.get("reason", "") for g in gaps)


@pytest.mark.parametrize(("line", "words"), [
    ('"/sp ace/%u" /b', ["/sp ace/%u", "/b"]),
    ("/a\\ b /c # comment", ["/a b", "/c"]),
    ("'/q' x#y", ["/q", "x#y"]),
    ('"/open', None),
])
def test_arguments_are_split_as_sshd_splits_them(line, words):
    assert pw._sshd_words(line) == words


def test_a_pattern_covers_every_account_s_file_and_only_a_home_at_the_start_makes_it_a_home_path():
    def pattern(value):
        [(_, template)] = pw._key_file_templates([value], {})
        return pw._key_file_pattern(template)
    assert pattern("/etc/ssh/keys/%u.pub") == "/etc/ssh/keys/*.pub"
    assert pattern("%h/.ssh/k") == "~/.ssh/k"
    assert pattern(".ssh/k[1]") == "~/.ssh/k[[]1]"
    assert pattern("u%u") == "~/u*"
    assert pattern("/srv%h/k") is None


# ------------------------------------------------------------------ disable_persistence

def decided(p, machine, signals):
    """A response pass over the machine at machine.root: its guards look the target up there."""
    re_.run(policy_path=p["policy"], ledger=p["ledger"], state_path=p["state"], signals=signals, protected=set(),
            root=str(machine.root))


def keyed_machine(tmp_path, p, settings):
    machine = Machine(tmp_path, p)
    put(machine.root / "etc/passwd",
        f"root:x:0:0:root:/root:/bin/bash\nalice:x:{ALICE}:{ALICE}::/home/alice:/bin/bash\n")
    (machine.root / "home/alice").mkdir(parents=True)
    config(machine.root, settings)
    return machine


def test_a_key_file_added_at_a_configured_path_is_moved_aside_and_put_back(p, tmp_path):
    machine = keyed_machine(tmp_path, p, "AuthorizedKeysFile /etc/ssh/keys/%u .ssh/authorized_keys\n")
    keys = put(machine.root / "etc/ssh/keys/alice", key_line(9, "intruder"), 0o600)
    digest = hashlib.sha256(keys.read_bytes()).hexdigest()
    enable(p, ["disable_persistence"], ["new-persistence-entry"])
    decided(p, machine, found("added", "ssh", "/etc/ssh/keys/alice", "HIGH"))
    result = enforce(p, executor=machine.executor)
    [applied] = result["applied"]
    assert applied["action"] == "disable_persistence" and not keys.exists()
    en.undo(applied["id"], journal=p["journal"], executor=machine.executor)
    assert hashlib.sha256(keys.read_bytes()).hexdigest() == digest and stat_mode(keys) == 0o600


def test_a_configured_key_file_in_a_home_is_moved_aside(p, tmp_path):
    machine = keyed_machine(tmp_path, p, "AuthorizedKeysFile .ssh/team_keys\n")
    keys = put(machine.root / "home/alice/.ssh/team_keys", key_line(9, "intruder"), 0o600)
    enable(p, ["disable_persistence"], ["new-persistence-entry"])
    decided(p, machine, found("added", "ssh", "~alice/.ssh/team_keys", "HIGH"))
    [applied] = enforce(p, executor=machine.executor)["applied"]
    assert applied["undo"]["path"] == str(keys) and not keys.exists()


@pytest.mark.parametrize(("settings", "category", "location"), [
    # Only the file sshd reads for an account, not any file in that folder.
    ("AuthorizedKeysFile /etc/ssh/keys/%u\n", "ssh", "/etc/ssh/keys/nobody-by-that-name"),
    ("AuthorizedKeysFile /etc/ssh/keys/%u\n", "ssh", "/etc/ssh/keys/alice.bak"),
    # sshd no longer reads it: the setting changed since the check, or never named it.
    ("AuthorizedKeysFile /srv/keys/%u\n", "ssh", "/etc/ssh/keys/alice"),
    ("AuthorizedKeysFile none\n", "ssh", "/etc/ssh/keys/alice"),
    # A key file is an ssh entry, and a path through .. is refused before sshd_config is read.
    ("AuthorizedKeysFile /etc/ssh/keys/%u\n", "cron", "/etc/ssh/keys/alice"),
    ("AuthorizedKeysFile /etc/ssh/keys/%u\n", "ssh", "/etc/ssh/keys/../keys/alice"),
])
def test_only_a_file_sshd_reads_keys_from_now_can_be_moved_aside(p, tmp_path, settings, category, location):
    machine = keyed_machine(tmp_path, p, settings)
    put(machine.root / location[1:], key_line(9, "intruder"), 0o600)
    assert pw.why_not_disabled(category, location, root=str(machine.root), home=str(machine.home)) is not None
    with pytest.raises(en.EnforcementError):
        machine.executor._entry(f"{category}:{location}")


def test_the_guards_refuse_a_file_the_machine_s_sshd_config_does_not_name(p, tmp_path):
    machine = keyed_machine(tmp_path, p, "AuthorizedKeysFile /etc/ssh/keys/%u\n")
    keys = put(machine.root / "etc/ssh/keys/alice", key_line(9, "intruder"), 0o600)
    config(machine.root, "AuthorizedKeysFile .ssh/authorized_keys\n")   # changed after the check reported it
    enable(p, ["disable_persistence"], ["new-persistence-entry"])
    decided(p, machine, found("added", "ssh", "/etc/ssh/keys/alice", "HIGH"))
    assert "not a location the persistence watch covers" in p["ledger"].read_text()
    assert enforce(p, executor=machine.executor)["applied"] == [] and keys.exists()
