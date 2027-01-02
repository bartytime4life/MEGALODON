"""What a broken-into account could read, from a stand-in root. Secret shapes are put together at run time."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from megalodon import cli
from megalodon import exposed_secrets as sc
from megalodon import secret_reach as sr
from megalodon import timeline
from test_exposed_secrets import AWS, GITHUB, PASSWORD, private_key, put

ME, GROUP = os.getuid(), os.getgid()
ANTHROPIC = "sk-" + "ant-api03-" + "Zq7rT2xW" * 5


@pytest.fixture
def root(tmp_path):
    """The account running the tests stands in for the web server's; nobody else's number is used for a file."""
    base = tmp_path / "root"
    put(base, "/etc/passwd", f"root:x:0:0::/root:/bin/sh\nweb:x:{ME}:{GROUP}::/var/www:/usr/sbin/nologin\n"
                             f"bob:x:{ME + 1}:{GROUP + 1}::/home/bob:/bin/sh\n")
    put(base, "/etc/group", f"web:x:{GROUP}:\nbob:x:{GROUP + 1}:\n")
    put(base, "/srv/app/.env", f"AWS_ACCESS_KEY_ID={AWS}\nDB_PASSWORD={PASSWORD}\nOPENAI_API_KEY={PASSWORD}x\n"
                               "DB_PASSWORD_FILE=/run/secrets/db\nAPP_TOKEN=changeme\nTOKEN_TTL=86400000\n", 0o600)
    for folder in [base, *base.rglob("*")]:
        if folder.is_dir():
            os.chmod(folder, 0o755)
    return base


def found(result):
    return [(r["group"], r["what"], r["file"]) for r in result["secrets"]]


def test_a_key_only_the_web_server_can_read_is_on_its_list_and_not_exposed(root):
    result = sr.reach(account="web", root=str(root), search=("/srv",))
    assert found(result) == [("cloud", "AWS access key", "/srv/app/.env"),
                             ("ai", "setting OPENAI_API_KEY", "/srv/app/.env"),
                             ("database", "setting DB_PASSWORD", "/srv/app/.env")]
    assert result["secrets"][0]["readable_by"] == [dict(account="web", because="the account owns it")]
    assert sc.scan_files(root=str(root), search=("/srv",))[0] == [], "still nobody else can read it"
    assert found(sr.reach(account="bob", root=str(root), search=("/srv",))) == []


def test_a_value_is_never_shown(root):
    put(root, "/srv/app/key.pem", private_key(), 0o600)
    put(root, "/srv/app/config.yml", f"  token: {GITHUB}\nurl: mysql://app:{PASSWORD}@10.0.0.2/x\nai: {ANTHROPIC}\n", 0o600)
    result = sr.reach(account=str(ME), root=str(root), search=("/srv",))
    shown = json.dumps(result) + sr.text(result)
    for secret in (AWS, GITHUB, PASSWORD, ANTHROPIC, "hmac", "characters"):
        assert secret not in shown
    assert [r["group"] for r in result["secrets"]] == ["cloud", "cloud", "sign_in", "ai", "ai", "database", "database"]


def test_the_order_and_the_advice(root):
    text = sr.text(sr.reach(account="web", root=str(root), search=("/srv",)))
    places = [text.index(t) for t in ("Cloud and code-hosting", "AI service keys", "Databases and")]
    assert places == sorted(places)
    assert "revoke those too" in text and "could become root" in text and "This cannot see:" in text
    assert "Sign-in and signing" not in text, "a heading with nothing under it is left out"


def test_why_an_account_can_read_a_file(root):
    put(root, "/srv/all.env", f"API_TOKEN={PASSWORD}\n", 0o644)
    result = sr.reach(account="bob", root=str(root), search=("/srv",))
    assert [(r["file"], r["readable_by"][0]["because"]) for r in result["secrets"]] == [
        ("/srv/all.env", "every account can read it")]
    os.chmod(root / "srv", 0o700)
    assert found(sr.reach(account="bob", root=str(root), search=("/srv",))) == [], "a closed folder closes the file"


def test_only_root_reaches_a_file_closed_to_the_account(root, monkeypatch):
    """A file of another number: the test cannot make one, so the account asked about is another."""
    assert found(sr.reach(account="bob", root=str(root), search=("/srv",))) == []
    result = sr.reach(account="root", root=str(root), search=("/srv",))
    assert len(result["secrets"]) == 3 and result["root"]
    assert "treat every secret on this computer as stolen" in sr.text(result)


def test_a_service_is_given_files_its_account_cannot_read(root):
    put(root, "/etc/app.env", f"SESSION_SECRET={PASSWORD}\n", 0o600)
    put(root, "/etc/systemd/system/app.service", "[Unit]\nUser=nobody\n[Service]\nUser=root\nEnvironmentFile=-/etc/app.env\n")
    put(root, "/etc/systemd/system/app.service.d/10-user.conf", "[Service]\nUser=bob\n")
    result = sr.reach(service="app", root=str(root), search=("/srv",))
    assert result["accounts"] == ["bob"], "a drop-in comes after the unit"
    assert found(result) == [("sign_in", "setting SESSION_SECRET", "/etc/app.env")]
    assert "systemd reads it" in result["secrets"][0]["readable_by"][0]["because"]
    put(root, "/etc/systemd/system/plain.service", "[Service]\nExecStart=/usr/sbin/nginx\n")
    plain = sr.reach(service="plain.service", root=str(root), search=("/srv",))
    assert plain["accounts"] == ["root"] and "often www-data" in plain["notes"][0]


def test_a_service_is_read_as_systemd_reads_it(root):
    def unit(name, text):
        put(root, f"/etc/systemd/system/{name}", "[Service]\n" + text)
    put(root, "/etc/group", f"web:x:{GROUP}:\nbob:x:{GROUP + 1}:\nold:x:4300:\nnew:x:4301:\n")
    accounts = sc._Accounts(str(root))
    # A pattern names every file it matches, and an empty line clears those before it.
    for name in ("a", "b"):
        put(root, f"/etc/app/{name}.env", f"SESSION_SECRET={PASSWORD}\n", 0o600)
    put(root, "/etc/gone.env", f"API_TOKEN={PASSWORD}\n", 0o600)
    unit("many.service", "User=bob\nEnvironmentFile=/etc/gone.env\nEnvironmentFile=\nEnvironmentFile=-/etc/app/*.env\n")
    assert [f for _, _, f in found(sr.reach(service="many", root=str(root), search=("/srv",)))] == [
        "/etc/app/a.env", "/etc/app/b.env"]
    unit("filled.service", "User=bob\nEnvironmentFile=/etc/%p.env\n")
    assert "systemctl cat" in " ".join(sr._service(str(root), accounts, "filled")[4])
    # The same for its groups; the last Group= wins.
    unit("g.service", "User=bob\nGroup=old\nSupplementaryGroups=old\n")
    assert sr._service(str(root), accounts, "g")[1] == {4300}
    unit("g.service.d/1.conf", "SupplementaryGroups=\nGroup=new\n")
    assert sr._service(str(root), accounts, "g")[1] == {4301}
    # Group= takes the place of the account's own group, which then opens nothing unless /etc/group lists the account.
    put(root, "/etc/passwd", f"root:x:0:0::/root:/bin/sh\nbob:x:{ME + 1}:{GROUP}::/home/bob:/bin/sh\n")
    put(root, "/srv/app/.env", f"DB_PASSWORD={PASSWORD}\n", 0o640)
    for listed, group, seen in (("", "", 1), ("", "Group=new\n", 0), ("bob", "Group=new\n", 1)):
        put(root, "/etc/group", f"web:x:{GROUP}:{listed}\nnew:x:4301:\n")
        unit("p.service", "User=bob\n" + group)
        assert len(found(sr.reach(service="p", root=str(root), search=("/srv",)))) == seen
    # An instance's name can hold dots.
    unit("site@.service", "User=bob\n")
    for name in ("site@alpha", "site@alpha.example.service"):
        assert sr._service(str(root), accounts, name)[0] == "bob"


@pytest.mark.parametrize("options, said", [
    (dict(account="nobody-here"), "no account"), (dict(service="missing"), "no service"),
    (dict(service="../../etc/passwd"), "not a service name"), (dict(), "give one of"),
    (dict(account="web", service="x"), "give one of")])
def test_what_cannot_be_looked_up_is_refused(root, options, said):
    with pytest.raises(sr.ReachError, match=said):
        sr.reach(root=str(root), **options)


def test_an_account_made_at_start_is_refused(root):
    put(root, "/etc/systemd/system/d.service", "[Service]\nDynamicUser=yes\nUser=made\n")
    with pytest.raises(sr.ReachError, match="made when it starts"):
        sr.reach(service="d", root=str(root))
    put(root, "/etc/systemd/system/e.service", "[Service]\nDynamicUser=yes\n")
    with pytest.raises(sr.ReachError, match="made when it starts"):
        sr.reach(service="e", root=str(root))
    put(root, "/etc/systemd/system/bob.service", "[Service]\nDynamicUser=yes\n")
    assert sr.reach(service="bob", root=str(root), search=("/srv",))["accounts"] == ["bob"], "an account of that name"


def test_an_incident_gives_the_accounts_it_names(root, monkeypatch):
    events = [dict(kind="finding", entities=dict(account=["bob", "gone"])), dict(kind="decision", entities=dict(account=["web"]))]
    monkeypatch.setattr(timeline, "show", lambda identifier, **_: dict(incident="abc123", events=events))
    result = sr.reach(incident="abc", root=str(root), search=("/srv",))
    assert (result["accounts"], result["incident"]) == (["bob"], "abc123")
    events[0]["entities"] = {}
    with pytest.raises(sr.ReachError, match="--account"):
        sr.reach(incident="abc", root=str(root))
    events[0]["service"] = "/usr/sbin/webd"
    monkeypatch.setattr(sr, "_running_as", lambda program: {0, ME})
    assert sr.reach(incident="abc", root=str(root), search=("/srv",))["accounts"] == ["web"], "the worker, not its master"


def test_an_empty_list_is_not_the_all_clear(root):
    text = sr.text(sr.reach(account="bob", root=str(root), search=("/srv",)))
    assert "does not mean nothing was stolen" in text
    if os.geteuid():
        assert "run it with sudo" in text


def test_a_search_cut_short_says_so(root, monkeypatch):
    monkeypatch.setattr(sc, "MAX_FILES", 0)
    result = sr.reach(account="web", root=str(root), search=("/srv",))
    assert any("only part" in gap for gap in result["gaps"])


def test_the_command(root, monkeypatch, capsys):
    monkeypatch.setattr(sr.sc.os.path, "realpath", lambda path: str(root))
    args = SimpleNamespace(secrets_command="reach", account="web", service=None, incident=None, path=None, format="text",
                           ledger=None)
    assert cli._secrets(args) == 0 and "setting DB_PASSWORD" in capsys.readouterr().out
    args.account = "nobody-here"
    assert cli._secrets(args) == 2 and "no account" in capsys.readouterr().err


def test_long_hostile_lines_end_quickly():
    line = "a_" * 60_000 + "\n" + "token" * 30_000 + "=" + "x" * 50_000
    assert list(sr._settings_in(line)) == []


def test_a_variable_in_a_program_is_not_a_setting(root):
    """A real folder of source code gave 14,000 of these before."""
    put(root, "/srv/app/main.py", "token = next_token\nself.password = password1\nSECRET_NAME_2 = 'access_token'\n"
                                  "def f(api_key=None):\n  secret = getenv('SECRET1')\n", 0o600)
    put(root, "/srv/app/wp-config.php", f"<?php\ndefine( 'DB_PASSWORD', '{PASSWORD}' );\n", 0o600)
    put(root, "/srv/app/config.js", f"const apiKey = '{PASSWORD}';\nmodule.exports = {{\n  DB_PASSWORD: '{PASSWORD}',\n"
                                    "  token: nextToken,\n}\n", 0o600)
    put(root, "/srv/app/app.yml", "password: ${DB_PASSWORD}\ntoken: null\nsecret: <fill in>\n", 0o600)
    result = sr.reach(account="web", root=str(root), search=("/srv/app",))
    assert [f for f in found(result) if not f[2].endswith(".env")] == [
        ("database", "setting DB_PASSWORD", "/srv/app/config.js"),
        ("database", "setting DB_PASSWORD", "/srv/app/wp-config.php"), ("other", "setting apiKey", "/srv/app/config.js")]


@pytest.mark.parametrize("typed, calls", [
    (str(ME or 4242), ["groups", "group", "user", "user 0"]),      # your own ledger, with sudo
    ("4243", []),                                                  # somebody else's stays refused
    ("", []),                                                      # no sudo
])
def test_with_sudo_your_own_ledger_is_read_as_you(tmp_path, monkeypatch, typed, calls):
    """`timeline show` gives a sudo command that names your ledger, which root does not own."""
    import pwd
    ledger, owner, seen = tmp_path / "ledger.jsonl", ME or 4242, []
    ledger.touch()
    monkeypatch.setenv("SUDO_UID", typed)
    monkeypatch.setenv("HOME", "/root")
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_gid=7, pw_dir="/home/me"))
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    monkeypatch.setattr(sr.os, "lstat", lambda path: SimpleNamespace(st_uid=owner))
    monkeypatch.setattr(sr.os, "setgroups", lambda groups: seen.append("groups"))
    monkeypatch.setattr(sr.os, "setegid", lambda gid: seen.append("group"))
    monkeypatch.setattr(sr.os, "seteuid", lambda uid: seen.append("user" if uid == owner else f"user {uid}"))
    with pytest.raises(timeline.TimelineError), sr._as_its_owner(ledger):
        assert seen == calls[:3] and os.environ["HOME"] == ("/home/me" if calls else "/root")
        raise timeline.TimelineError("no such incident")
    assert seen[:4] == calls and os.environ["HOME"] == "/root", "root again, also after an error"


def test_the_logins_the_credential_watch_knows_are_named_and_not_opened(root, monkeypatch):
    for path in (".claude/.credentials.json", ".codex/auth.json", "Documents/me.kdbx", "Documents/work.kdbx", ".password-store/bank.gpg",
                 ".password-store/mail.gpg", ".password-store/work/vpn.gpg", ".config/rclone/rclone.conf",
                 ".cargo/credentials.toml", ".config/solana/id.json", ".config/Signal/config.json",
                 ".config/Slack/Cookies"):
        put(root, f"/home/bob/{path}", f"token = {PASSWORD}\n", 0o644)
    for name in ("1", "2"):
        put(root, f"/etc/netplan/90-NM-{name}.yaml", f"password: {PASSWORD}\n", 0o644)
    for folder in root.rglob("*"):
        if folder.is_dir():
            folder.chmod(0o755)
    opened, real = [], sc._read
    monkeypatch.setattr(sc, "_read", lambda path, *a: (opened.append(path), real(path, *a))[1])
    result = sr.reach(account="bob", root=str(root), search=("/home",))
    assert sorted((r["group"], r["file"].split("bob/")[-1]) for r in result["secrets"]) == sorted([
        ("ai", ".claude/.credentials.json"), ("ai", ".codex/auth.json"), ("passwords", "Documents/me.kdbx"),
        ("passwords", "Documents/work.kdbx"),
        ("passwords", ".password-store/bank.gpg"), ("passwords", ".password-store/work/vpn.gpg"),
        ("cloud", ".config/rclone/rclone.conf"), ("cloud", ".cargo/credentials.toml"),
        ("other", ".config/solana/id.json"), ("other", ".config/Signal/config.json"),
        ("other", ".config/Slack/Cookies"), ("sign_in", "/etc/netplan/90-NM-1.yaml"),
        ("sign_in", "/etc/netplan/90-NM-2.yaml")])
    assert opened == []
    assert result["secrets"][0]["group"] == "passwords" and "mail and bank first" in sr.text(result)
