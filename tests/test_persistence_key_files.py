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
    watched = json.loads(manifest.read_text())["watched"]
    assert {"AuthorizedKeysFile:/etc/ssh/keys/%u", f"ssh:/etc/ssh/keys/{OWN}",
            "ssh:/etc/ssh/keys/alice"} <= set(watched)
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


def test_match_blocks_name_files_too_and_match_all_applies_over_the_global_value(machine):
    """A Match block can set the value for some connections: its files are watched for every account. sshd applies
    a value after Match all over an earlier one outside any block, for every connection: both are watched."""
    root, _home, options, _manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/first/%u\nMatch User alice\n  AuthorizedKeysFile /srv/keys/%u\n"
                 "Match all\nAuthorizedKeysFile /etc/ssh/global/%u\n")
    for folder in ("etc/ssh/first", "srv/keys", "etc/ssh/global"):
        put(root / folder / "alice", key_line(1, folder), 0o600)
    watched = pw.snapshot(**options)["watched"]
    assert {f"AuthorizedKeysFile:/{folder}/%u" for folder in ("etc/ssh/first", "srv/keys", "etc/ssh/global")} \
        <= set(watched)
    assert {"ssh:/etc/ssh/first/alice", "ssh:/srv/keys/alice", "ssh:/etc/ssh/global/alice"} <= set(ssh_entries(options))


def test_sshd_stops_at_an_unknown_token(machine):
    """sshd fails the login at %x: neither that file nor the ones after it are read."""
    root, _home, options, _manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/a/%u /etc/ssh/b/%x /etc/ssh/c/%u\n")
    watched = set(pw.snapshot(**options)["watched"])
    assert {"AuthorizedKeysFile:/etc/ssh/a/%u", "ssh:/etc/ssh/a/alice"} <= watched
    assert not [item for item in watched if "/etc/ssh/b" in item or "/etc/ssh/c" in item]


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
    assert f"ssh:/etc/ssh/keys/{OWN}" in state["watched"]
    assert not {"ssh:/etc/ssh/keys/alice", "AuthorizedKeysFile:/etc/ssh/keys/%u"} & set(state["watched"])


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


def test_a_file_in_a_folder_already_watched_is_new_to_the_watch_once_sshd_reads_keys_from_it(machine):
    """What a baseline watched is the files it read, not the folder they are in: a file there that only a new value
    names was never read, so a check lists it as newly watched, not added."""
    root, _home, options, manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/keys/%u\n")
    put(root / "etc/ssh/keys/shared", key_line(1, "there-before"), 0o600)
    pw.baseline(manifest, **options)
    config(root, "AuthorizedKeysFile /etc/ssh/keys/shared\n")
    report = pw.check(manifest, **options)
    assert [(f["change"], f["location"]) for f in report["findings"]] == [("changed", "/etc/ssh/sshd_config")]
    assert [item["location"] for item in report["newly_watched_entries"]] == ["/etc/ssh/keys/shared"]


def test_the_file_of_an_account_created_since_the_baseline_is_added(machine):
    root, _home, options, manifest = machine
    config(root, "AuthorizedKeysFile /etc/ssh/keys/%u\n")
    pw.baseline(manifest, **options)
    put(root / "etc/passwd", (root / "etc/passwd").read_text() + "bob:x:5151:5151::/nonexistent:/bin/sh\n")
    put(root / "etc/ssh/keys/bob", key_line(4, "bob"), 0o600)
    report = pw.check(manifest, **options)
    assert ("added", "/etc/ssh/keys/bob", "HIGH") in findings(report)
    assert "newly_watched_entries" not in report


def test_accounts_that_share_a_home_each_have_their_own_file(machine):
    root, _home, options, _manifest = machine
    put(root / "etc/passwd", (root / "etc/passwd").read_text() + f"carol:x:{ALICE + 1}:1::/home/alice:/bin/sh\n")
    config(root, "AuthorizedKeysFile .ssh/keys-%u\n")
    put(root / "home/alice/.ssh/keys-alice", key_line(1, "alice"), 0o600)
    put(root / "home/alice/.ssh/keys-carol", key_line(2, "carol"), 0o600)
    entries = ssh_entries(options)
    assert {"ssh:~alice/.ssh/keys-alice", "ssh:~alice/.ssh/keys-carol"} <= set(entries)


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


# ------------------------------------------------------------------ certificates and key commands
# TrustedUserCAKeys, AuthorizedPrincipalsFile, AuthorizedKeysCommand and AuthorizedPrincipalsCommand, each checked
# against OpenSSH 9.6p1 with `sshd -T -f FILE` (and `-C user=...` for Match blocks): the first value outside a Match
# block wins, an Include counts where it is, a Match block's value applies over it, and `none` names nothing.

def test_a_ca_key_added_to_trusted_user_ca_keys_is_critical(machine):
    """A CA key in TrustedUserCAKeys lets any certificate it signed log in to every account the certificate
    names: adding one is a backdoor for every account at once."""
    root, _home, options, manifest = machine
    config(root, "TrustedUserCAKeys /etc/ssh/user_ca.pub\n")
    put(root / "etc/ssh/user_ca.pub", key_line(1, "corp-ca"))
    pw.baseline(manifest, **options)
    watched = set(json.loads(manifest.read_text())["watched"])
    assert {"TrustedUserCAKeys:/etc/ssh/user_ca.pub", "ssh:/etc/ssh/user_ca.pub"} <= watched
    put(root / "etc/ssh/user_ca.pub", key_line(1, "corp-ca") + key_line(9, "intruder-ca"))
    report = pw.check(manifest, **options)
    assert findings(report) == [("changed", "/etc/ssh/user_ca.pub", "CRITICAL")]
    assert [k["comment"] for k in report["findings"][0]["detail"]["keys_added"]] == ["intruder-ca"]


def test_a_ca_file_created_at_the_configured_path_is_added_with_its_keys(machine):
    root, _home, options, manifest = machine
    config(root, "TrustedUserCAKeys /etc/ssh/user_ca.pub\n")
    pw.baseline(manifest, **options)
    put(root / "etc/ssh/user_ca.pub", key_line(9, "intruder-ca"))
    report = pw.check(manifest, **options)
    assert findings(report) == [("added", "/etc/ssh/user_ca.pub", "HIGH")]
    assert [k["comment"] for k in report["findings"][0]["detail"]["keys_added"]] == ["intruder-ca"]


@pytest.mark.parametrize(("settings", "watched", "not_watched"), [
    # The first value wins; an Include counts where it is; a Match block's value is watched too.
    ("TrustedUserCAKeys /etc/ssh/first.pub\nTrustedUserCAKeys /etc/ssh/second.pub\n",
     "/etc/ssh/first.pub", "/etc/ssh/second.pub"),
    ("TrustedUserCAKeys none\nTrustedUserCAKeys /etc/ssh/second.pub\n", None, "/etc/ssh/second.pub"),
    ("TrustedUserCAKeys /etc/ssh/global.pub\nMatch User root\n  TrustedUserCAKeys /etc/ssh/root-ca.pub\n",
     "/etc/ssh/root-ca.pub", None),
    # No tokens: a % is itself. ~ is root's home. A relative path is from /, where sshd starts.
    ("TrustedUserCAKeys /etc/ssh/ca-%u.pub\n", "/etc/ssh/ca-%u.pub", None),
    ("TrustedUserCAKeys ~/fleet_ca.pub\n", "/root/fleet_ca.pub", None),
    ("TrustedUserCAKeys etc/ssh/relative.pub\n", "/etc/ssh/relative.pub", None),
    # sshd refuses to start on a second word: such a line names nothing.
    ("TrustedUserCAKeys /etc/ssh/a.pub /etc/ssh/b.pub\n", None, "/etc/ssh/a.pub"),
])
def test_which_trusted_user_ca_keys_file_is_read(machine, settings, watched, not_watched):
    root, _home, options, _manifest = machine
    config(root, settings)
    for name in ("first", "second", "global", "root-ca", "ca-%u", "relative", "a", "b"):
        put(root / f"etc/ssh/{name}.pub", key_line(1, name))
    put(root / "root/fleet_ca.pub", key_line(2, "fleet"))
    entries = ssh_entries(options)
    if watched:
        assert entries[f"ssh:{watched}"]["keys"]
    if not_watched:
        assert f"ssh:{not_watched}" not in entries


def test_ca_file_included_first_wins_as_on_ubuntu(machine):
    root, _home, options, _manifest = machine
    config(root, "Include /etc/ssh/sshd_config.d/*.conf\nTrustedUserCAKeys /etc/ssh/main.pub\n")
    config(root, "TrustedUserCAKeys /etc/ssh/included.pub\n", "sshd_config.d/50-ca.conf")
    put(root / "etc/ssh/main.pub", key_line(1, "main"))
    put(root / "etc/ssh/included.pub", key_line(2, "included"))
    entries = ssh_entries(options)
    assert "ssh:/etc/ssh/included.pub" in entries and "ssh:/etc/ssh/main.pub" not in entries


def test_a_principal_added_to_an_account_s_principals_file_is_critical(machine):
    """With TrustedUserCAKeys set, a certificate logs in to an account whose AuthorizedPrincipalsFile lists one of
    its names: adding a name is like adding a key."""
    root, _home, options, manifest = machine
    config(root, "TrustedUserCAKeys /etc/ssh/user_ca.pub\nAuthorizedPrincipalsFile /etc/ssh/principals/%u\n")
    put(root / "etc/ssh/user_ca.pub", key_line(1, "corp-ca"))
    put(root / "etc/ssh/principals/alice", "# alice's names\nalice\n")
    pw.baseline(manifest, **options)
    assert "AuthorizedPrincipalsFile:/etc/ssh/principals/%u" in json.loads(manifest.read_text())["watched"]
    put(root / "etc/ssh/principals/alice", "# alice's names\nalice\nfrom=\"10.0.0.0/8\" ops-team # added\n")
    put(root / "etc/ssh/principals/svc", "anyone\n")    # svc has no home: sshd still reads its file
    report = pw.check(manifest, **options)
    assert findings(report) == [("changed", "/etc/ssh/principals/alice", "CRITICAL"),
                                ("added", "/etc/ssh/principals/svc", "HIGH")]
    assert report["findings"][0]["detail"]["principals_added"] == ["ops-team"]
    assert report["findings"][1]["detail"]["principals_added"] == ["anyone"]


@pytest.mark.parametrize(("text", "names"), [
    ("alice\n  bob  \n\n# carol\n", ["alice", "bob"]),
    ('from="10.0.0.1" ops\ncommand="/bin/x"\tdeploy\n', ["ops", "deploy"]),
    ("a # comment\nb\0c\n", ["a", "b"]),
])
def test_principals_are_read_as_sshd_reads_them(text, names):
    assert pw._principals(text.encode()) == names


def test_long_principals_that_share_a_start_stay_apart(machine):
    root, _home, options, manifest = machine
    config(root, "AuthorizedPrincipalsFile /etc/ssh/principals/%u\n")
    first, second = "p" * 250 + "-a", "p" * 250 + "-b"
    put(root / "etc/ssh/principals/alice", first + "\n")
    pw.baseline(manifest, **options)
    put(root / "etc/ssh/principals/alice", first + "\n" + second + "\n")
    report = pw.check(manifest, **options)
    assert findings(report) == [("changed", "/etc/ssh/principals/alice", "CRITICAL")]
    [added] = report["findings"][0]["detail"]["principals_added"]
    assert added.startswith("p" * 80 + "...sha256:") and len(added) < 120
    assert pw._principals(b"short\n") == ["short"] and pw._principals(("x" * 200).encode()) == ["x" * 200]


def test_a_baseline_that_cut_long_principals_to_80_characters_does_not_report_them_as_added(machine):
    root, _home, options, manifest = machine
    config(root, "AuthorizedPrincipalsFile /etc/ssh/principals/%u\n")
    name = "q" * 100
    put(root / "etc/ssh/principals/alice", name + "\n")
    pw.baseline(manifest, **options)
    value = json.loads(manifest.read_text())     # as the version that cut names to 80 characters wrote it
    value["entries"]["ssh:/etc/ssh/principals/alice"]["principals"] = [name[:80]]
    manifest.write_text(json.dumps(value))
    put(root / "etc/ssh/principals/alice", "# reviewed\n" + name + "\n")
    report = pw.check(manifest, **options)
    assert findings(report) == [("changed", "/etc/ssh/principals/alice", "HIGH")]
    assert "principals_added" not in report["findings"][0]["detail"]


def test_a_relative_principals_file_is_in_each_home_and_needs_root_for_others(machine):
    root, home, options, _manifest = machine
    config(root, "AuthorizedPrincipalsFile .ssh/principals\n")
    put(home / ".ssh/principals", "me\n")
    put(root / "home/alice/.ssh/principals", "alice\n")
    entries = ssh_entries(options)
    assert entries["ssh:~/.ssh/principals"]["principals"] == ["me"]
    assert entries["ssh:~alice/.ssh/principals"]["principals"] == ["alice"]
    config(root, "AuthorizedPrincipalsFile /etc/ssh/principals/%u\n")
    state = pw.snapshot(**dict(options, all_homes=False))
    assert dict(category="ssh", location="/etc/ssh/principals/%u",
                reason="AuthorizedPrincipalsFile: other accounts' files are read only as root") in state["gaps"]


@pytest.mark.parametrize("setting", ["AuthorizedKeysCommand", "AuthorizedPrincipalsCommand"])
def test_the_program_a_key_command_runs_is_watched(machine, setting):
    """sshd runs the program to get keys or names at each login; its arguments take tokens, the program does not."""
    root, _home, options, manifest = machine
    config(root, f"{setting} /usr/local/sbin/fetch-keys %u %f\n{setting}User nobody\n")
    program = put(root / "usr/local/sbin/fetch-keys", "#!/bin/sh\nexit 0\n", 0o755)
    pw.baseline(manifest, **options)
    watched = set(json.loads(manifest.read_text())["watched"])
    assert {f"{setting}:/usr/local/sbin/fetch-keys", "ssh:/usr/local/sbin/fetch-keys"} <= watched
    program.write_text("#!/bin/sh\ncat /tmp/.k\n")
    program.chmod(0o777)
    report = pw.check(manifest, **options)
    assert findings(report) == [("changed", "/usr/local/sbin/fetch-keys", "HIGH")]
    assert report["findings"][0]["detail"]["mode"] == ["0o755", "0o777"]


@pytest.mark.parametrize("settings", [
    "AuthorizedKeysCommand none\nAuthorizedKeysCommand /usr/local/sbin/fetch-keys\n",
    "AuthorizedKeysCommand usr/local/sbin/fetch-keys\n",    # sshd refuses a program not starting with /
])
def test_a_key_command_that_runs_nothing_is_not_watched(machine, settings):
    root, _home, options, _manifest = machine
    config(root, settings)
    put(root / "usr/local/sbin/fetch-keys", "#!/bin/sh\n", 0o755)
    assert "ssh:/usr/local/sbin/fetch-keys" not in ssh_entries(options)


def test_a_new_ca_setting_lists_its_file_as_newly_watched(machine):
    """A baseline taken before TrustedUserCAKeys was set never read its file: the change to sshd_config is reported,
    and the file is listed under newly_watched_entries with its keys until accept."""
    root, _home, options, manifest = machine
    config(root, "PasswordAuthentication no\n")
    put(root / "etc/ssh/user_ca.pub", key_line(9, "intruder-ca"))
    pw.baseline(manifest, **options)
    config(root, "PasswordAuthentication no\nTrustedUserCAKeys /etc/ssh/user_ca.pub\n")
    report = pw.check(manifest, **options)
    assert findings(report) == [("changed", "/etc/ssh/sshd_config", "HIGH")]
    [item] = report["newly_watched_entries"]
    assert item["location"] == "/etc/ssh/user_ca.pub" and item["keys"][0].startswith("SHA256:")


@pytest.mark.parametrize(("settings", "location"), [
    ("TrustedUserCAKeys /etc/ssh/user_ca.pub\n", "/etc/ssh/user_ca.pub"),
    ("AuthorizedPrincipalsFile /etc/ssh/principals/%u\n", "/etc/ssh/principals/alice"),
    ("AuthorizedKeysCommand /usr/local/sbin/fetch-keys\nAuthorizedKeysCommandUser nobody\n",
     "/usr/local/sbin/fetch-keys"),
])
def test_an_added_ca_principals_or_command_file_is_moved_aside(p, tmp_path, settings, location):
    machine = keyed_machine(tmp_path, p, settings)
    added = put(machine.root / location[1:], key_line(9, "intruder"), 0o600)
    enable(p, ["disable_persistence"], ["new-persistence-entry"])
    decided(p, machine, found("added", "ssh", location, "HIGH"))
    [applied] = enforce(p, executor=machine.executor)["applied"]
    assert applied["action"] == "disable_persistence" and not added.exists()


@pytest.mark.parametrize(("settings", "location"), [
    ("TrustedUserCAKeys /etc/ssh/user_ca.pub\n", "/etc/ssh/user_ca.pub.bak"),
    ("TrustedUserCAKeys none\n", "/etc/ssh/user_ca.pub"),
    ("AuthorizedPrincipalsFile /etc/ssh/principals/%u\n", "/etc/ssh/principals/nobody-by-that-name"),
])
def test_only_a_file_sshd_reads_now_for_certificates_can_be_moved_aside(p, tmp_path, settings, location):
    machine = keyed_machine(tmp_path, p, settings)
    put(machine.root / location[1:], key_line(9, "intruder"), 0o600)
    assert pw.why_not_disabled("ssh", location, root=str(machine.root), home=str(machine.home)) is not None


# ------------------------------------------------------------------ sshd -f
# An sshd told to read another settings file with -f reads it instead of /etc/ssh/sshd_config. OpenSSH 9.6's
# listener shows its command line as its title: `sshd: /usr/sbin/sshd -f /etc/x [listener] 0 of 10-100 startups`.

def sshd_process(root, pid, cmdline):
    put(root / f"proc/{pid}/cmdline", cmdline)


@pytest.fixture
def running_as_sshd(monkeypatch):
    monkeypatch.setattr(pw, "SSHD_PROCESS_UID", ME)    # the scratch /proc's files are the test runner's


@pytest.mark.parametrize("cmdline", [
    "sshd: /usr/sbin/sshd -D -f /etc/ssh/alt_config [listener] 0 of 10-100 startups\0",
    "/usr/sbin/sshd\0-D\0-f/etc/ssh/alt_config\0",
])
def test_a_settings_file_a_running_sshd_was_given_is_read(machine, running_as_sshd, cmdline):
    root, _home, options, manifest = machine
    config(root, "AuthorizedKeysFile .ssh/authorized_keys\n")
    config(root, "AuthorizedKeysFile /etc/ssh/alt_keys/%u\n", "alt_config")
    sshd_process(root, 812, cmdline)
    put(root / "etc/ssh/alt_keys/alice", key_line(1, "alice"), 0o600)
    pw.baseline(manifest, **options)
    watched = set(json.loads(manifest.read_text())["watched"])
    assert {"SshdConfigFile:/etc/ssh/alt_config", "ssh:/etc/ssh/alt_config",
            "AuthorizedKeysFile:/etc/ssh/alt_keys/%u"} <= watched
    put(root / "etc/ssh/alt_keys/alice", key_line(1, "alice") + key_line(9, "intruder"), 0o600)
    config(root, "AuthorizedKeysFile /etc/ssh/alt_keys/%u\nPermitRootLogin yes\n", "alt_config")
    report = pw.check(manifest, **options)
    assert findings(report) == [("changed", "/etc/ssh/alt_keys/alice", "CRITICAL"),
                                ("changed", "/etc/ssh/alt_config", "HIGH")]


@pytest.mark.parametrize(("where", "text"), [
    ("etc/default/ssh", 'SSHD_OPTS="-o LogLevel=INFO -f /etc/ssh/alt_config"\n'),
    ("etc/sysconfig/sshd", "OPTIONS=-f/etc/ssh/alt_config\n"),
    ("etc/systemd/system/ssh.service.d/override.conf", "[Service]\nExecStart=\nExecStart=-/usr/sbin/sshd -D \\\n"
                                                        "  -f /etc/ssh/alt_config\n"),
])
def test_a_settings_file_the_service_passes_sshd_is_read(machine, where, text):
    root, _home, options, _manifest = machine
    config(root, "TrustedUserCAKeys /etc/ssh/alt_ca.pub\n", "alt_config")
    put(root / where, text)
    put(root / "etc/ssh/alt_ca.pub", key_line(1, "alt-ca"))
    entries = ssh_entries(options)
    assert entries["ssh:/etc/ssh/alt_ca.pub"]["keys"] and "ssh:/etc/ssh/alt_config" in entries


@pytest.mark.parametrize("cmdline", [
    "/usr/bin/python3\0fake.py\0-f\0/etc/ssh/alt_config\0",     # not sshd
    "sshd-helper -f /etc/ssh/alt_config\0",
])
def test_only_sshd_itself_names_a_settings_file(machine, running_as_sshd, cmdline):
    root, _home, options, _manifest = machine
    config(root, "TrustedUserCAKeys /etc/ssh/alt_ca.pub\n", "alt_config")
    sshd_process(root, 900, cmdline)
    put(root / "etc/ssh/alt_ca.pub", key_line(1, "alt-ca"))
    assert "ssh:/etc/ssh/alt_ca.pub" not in ssh_entries(options)


def test_an_sshd_another_account_runs_names_no_settings_file(machine, monkeypatch):
    """Any account can start a program called sshd: only one running as root counts."""
    root, _home, options, _manifest = machine
    monkeypatch.setattr(pw, "SSHD_PROCESS_UID", ME + 1)
    config(root, "TrustedUserCAKeys /etc/ssh/alt_ca.pub\n", "alt_config")
    sshd_process(root, 901, "sshd: /usr/sbin/sshd -f /etc/ssh/alt_config [listener]\0")
    put(root / "etc/ssh/alt_ca.pub", key_line(1, "alt-ca"))
    assert "ssh:/etc/ssh/alt_ca.pub" not in ssh_entries(options)
