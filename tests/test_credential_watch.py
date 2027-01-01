"""Credential access: unexpected readers of keys, browser stores, tokens and shadow, live and at a glance."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import pytest

from megalodon import credential_watch as cw
from megalodon import response_engine as re_

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")


@pytest.fixture
def home(tmp_path):
    base = tmp_path / "home"
    for path, text in ((".ssh/id_ed25519", "placeholder key\n"), (".ssh/id_ed25519.pub", "public\n"),
                       (".ssh/known_hosts", "host\n"), (".aws/credentials", "[default]\n"),
                       (".mozilla/firefox/abc.default/logins.json", "{}"), (".bitcoin/wallet.dat", "w")):
        (base / path).parent.mkdir(parents=True, exist_ok=True)
        (base / path).write_text(text)
    return base


def info(path, argv=None, start=1000, deleted=False):
    return dict(path=path, deleted=deleted, argv=argv or [path], start=start, cwd="/")


def test_what_counts_as_a_credential(home):
    watched = cw.patterns([str(home)])
    assert cw.classify(str(home / ".ssh/id_ed25519"), watched) == "ssh"
    assert cw.classify(str(home / ".ssh/id_ed25519.pub"), watched) is None, "public keys are not secrets"
    assert cw.classify(str(home / ".ssh/known_hosts"), watched) is None
    assert cw.classify(str(home / ".mozilla/firefox/abc.default/logins.json"), watched) == "browser"
    assert cw.classify("/etc/shadow", watched) == "system"
    files, folders = cw.targets(watched)
    assert str(home / ".ssh/id_ed25519") in files and str(home / ".ssh/id_ed25519.pub") not in files
    assert str(home / ".ssh") in folders, "folders are watched for keys created later"


SNAP_STORES = ("snap/firefox/common/.mozilla/firefox/k2x9.default/logins.json",
               "snap/firefox/common/.mozilla/firefox/k2x9.default/key4.db",
               "snap/firefox/common/.mozilla/firefox/k2x9.default/cookies.sqlite",
               "snap/chromium/common/chromium/Default/Login Data", "snap/chromium/common/chromium/Default/Cookies",
               "snap/chromium/common/chromium/Profile 1/Network/Cookies", "snap/chromium/common/chromium/Local State")


def test_a_snap_browser_s_password_and_cookie_stores_are_credentials(home):
    """Ubuntu installs Firefox and Chromium as snaps, which keep their profiles under ~/snap: none of those stores
    was watched, so a stealer reading the default browser's saved passwords there went unseen."""
    for path in SNAP_STORES:
        (home / path).parent.mkdir(parents=True, exist_ok=True)
        (home / path).write_text("{}")
    (home / "snap/firefox/common/.mozilla/firefox/k2x9.default/prefs.js").write_text("// settings\n")
    watched = cw.patterns([str(home)])
    for path in SNAP_STORES:
        assert cw.classify(str(home / path), watched) == "browser", path
    assert cw.classify(str(home / "snap/firefox/common/.mozilla/firefox/k2x9.default/prefs.js"), watched) is None
    files, folders = cw.targets(watched)
    assert {str(home / path) for path in SNAP_STORES} <= set(files)
    assert str(home / "snap/firefox/common/.mozilla/firefox/k2x9.default") in folders
    judge = cw.Judge(own_pid=1)
    logins, chromium = str(home / SNAP_STORES[0]), str(home / SNAP_STORES[3])
    # The snaps' own browsers are expected readers, as the packaged ones are.
    assert judge.judge(20, info("/snap/firefox/5647/usr/lib/firefox/firefox"), logins, "browser", 0) == []
    assert judge.judge(21, info("/snap/chromium/3051/usr/lib/chromium-browser/chrome"), chromium, "browser", 0) == []
    stolen = judge.judge(22, info("/dev/shm/collector"), logins, "browser", 1)
    assert [f["rule_id"] for f in stolen] == ["CREDENTIAL_READ_BY_DROPPED_TOOL"]
    copied = judge.judge(23, info("/usr/bin/python3.12", ["python3", "/home/u/grab.py"]), chromium, "browser", 2)
    assert [f["rule_id"] for f in copied] == ["CREDENTIAL_READ"]


def test_expected_readers_impostors_dropped_tools_and_sweeps(home):
    judge = cw.Judge(own_pid=1)
    key, aws, wallet = str(home / ".ssh/id_ed25519"), str(home / ".aws/credentials"), str(home / ".bitcoin/wallet.dat")
    assert judge.judge(10, info("/usr/bin/ssh"), key, "ssh", 0) == []
    assert judge.judge(11, info("/usr/bin/python3.12", ["aws", "/usr/bin/aws", "s3", "ls"]), aws, "cloud", 0) == []
    # A program called ssh, but not where packages install programs.
    impostor = judge.judge(12, info("/home/u/.local/bin/ssh"), key, "ssh", 0)
    assert [(f["rule_id"], f["severity"]) for f in impostor] == [("CREDENTIAL_READ", "HIGH")]
    # A dropped tool, and the same tool going on to a second kind of credential.
    first = judge.judge(13, info("/tmp/.x/update"), key, "ssh", 1)
    assert [f["rule_id"] for f in first] == ["CREDENTIAL_READ_BY_DROPPED_TOOL"] and first[0]["severity"] == "CRITICAL"
    second = judge.judge(13, info("/tmp/.x/update"), wallet, "wallet", 2)
    assert [f["rule_id"] for f in second] == ["CREDENTIAL_SWEEP", "CREDENTIAL_READ_BY_DROPPED_TOOL"]
    assert set(second[0]["files"]) == {key, wallet}
    assert [f["rule_id"] for f in judge.judge(13, info("/tmp/.x/update"), aws, "cloud", 3)] == [
        "CREDENTIAL_READ_BY_DROPPED_TOOL"], "one sweep per process"
    # A script in /tmp run by an installed interpreter is a dropped tool too.
    staged = judge.judge(14, info("/usr/bin/python3.12", ["python3", "/tmp/s.py"]), key, "ssh", 4)
    assert staged[0]["rule_id"] == "CREDENTIAL_READ_BY_DROPPED_TOOL"
    assert judge.judge(12, info("/home/u/.local/bin/ssh"), key, "ssh", 5) == [], "once an hour per program and file"
    assert judge.judge(1, info("/tmp/x"), key, "ssh", 6) == [], "MEGALODON's own process"


@pytest.mark.parametrize("program, argv", [
    ("/usr/bin/newgrp", ["sg", "docker", "-c", "docker ps"]),         # opens /etc/gshadow and /etc/shadow
    ("/usr/bin/systemd-sysusers", ["systemd-sysusers"]),              # a package adding a system user
    ("/usr/sbin/chgpasswd", ["chgpasswd"]),
    ("/usr/sbin/pwunconv", ["pwunconv"]),
    ("/usr/sbin/grpunconv", ["grpunconv"]),
])
def test_account_tools_that_open_shadow_are_expected_readers(program, argv):
    judge = cw.Judge(own_pid=1)
    for path in ("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"):
        assert judge.judge(30, info(program, argv), path, "system", 0) == []
    # The same name outside the system folders is still not the tool.
    copied = judge.judge(31, info("/home/u/bin/" + program.rsplit("/", 1)[1]), "/etc/shadow", "system", 0)
    assert [(f["rule_id"], f["severity"]) for f in copied] == [("CREDENTIAL_READ", "HIGH")]


def test_an_installed_virus_scanner_reads_every_kind_without_a_finding(home):
    """`clamscan -r /home` opens keys, browser stores and keyrings one after another: not a sweep."""
    judge = cw.Judge(own_pid=1)
    files = [(str(home / ".ssh/id_ed25519"), "ssh"), (str(home / ".config/gh/hosts.yml"), "cloud"),
             (str(home / ".config/google-chrome/Default/Login Data"), "browser"),
             (str(home / ".local/share/keyrings/login.keyring"), "keyring")]
    for moment, (path, kind) in enumerate(files):
        assert judge.judge(20, info("/usr/bin/clamscan", ["clamscan", "-r", "/home"]), path, kind, moment) == []
        assert judge.judge(21, info("/usr/sbin/clamd"), path, kind, moment) == []
    # One copied elsewhere or run from a temporary folder is not a scanner.
    elsewhere = [f["rule_id"] for path, kind in files[:2]
                 for f in judge.judge(22, info("/home/u/clamscan"), path, kind, 9)]
    assert elsewhere == ["CREDENTIAL_READ", "CREDENTIAL_SWEEP", "CREDENTIAL_READ"]
    assert judge.judge(23, info("/tmp/.x/clamscan"), *files[0], 10)[0]["rule_id"] == "CREDENTIAL_READ_BY_DROPPED_TOOL"


def test_allow_list_is_owner_only_and_respected(home, tmp_path):
    allow = tmp_path / "allow.json"
    assert cw.allow(allow, "/usr/bin/rsync", "any") == 1 and oct(allow.stat().st_mode & 0o777) == "0o600"
    judge = cw.Judge(cw._load_allow(allow), own_pid=1)
    assert judge.judge(20, info("/usr/bin/rsync"), str(home / ".ssh/id_ed25519"), "ssh", 0) == []
    with pytest.raises(cw.CredentialError, match="category"):
        cw.allow(allow, "/usr/bin/rsync", "everything")
    os.chmod(allow, 0o666)
    with pytest.raises(cw.CredentialError, match="writable only by you"):
        cw._load_allow(allow)


def test_an_app_helper_unpacked_to_a_new_temporary_folder_each_run_can_be_allowed(home, tmp_path):
    node = "/usr/lib/chatgpt/resources/cua_node/bin/node"
    reported = f"{node} /tmp/.tmp9JfGw3/trusted-worker.js"
    assert cw.allow_as(reported) == f"{node} /tmp/*/trusted-worker.js"
    assert cw.allow_as("/usr/bin/rsync") == "/usr/bin/rsync"
    assert cw.allow_as(f"{node} /tmp/worker.js") == f"{node} /tmp/worker.js", "no folder to stand for"
    allow = tmp_path / "allow.json"
    cw.allow(allow, cw.allow_as(reported), "browser")
    judge = cw.Judge(cw._load_allow(allow), own_pid=1)
    state = str(home / ".config/google-chrome/Local State")
    for moment, folder in enumerate((".tmp9JfGw3", ".tmpQ2zLx8")):
        assert judge.judge(30 + moment, info(node, [node, f"/tmp/{folder}/trusted-worker.js"]), state, "browser",
                           moment) == []
    # Only that program, that file name, one folder deep, and that kind of credential.
    for pid, (argv, kind) in enumerate((([node, "/tmp/.tmpA/other.js"], "browser"), ([node, "/tmp/a/b/trusted-worker.js"], "browser"),
                       ([node, "/tmp/.tmpA/trusted-worker.js"], "ssh"),
                       (["/usr/bin/node", "/tmp/.tmpA/trusted-worker.js"], "browser")), 40):
        found = judge.judge(pid, info(argv[0], argv), state, kind, 100)
        assert [f["rule_id"] for f in found] == ["CREDENTIAL_READ_BY_DROPPED_TOOL"], argv


def test_a_star_names_a_temporary_folder_never_the_program(tmp_path):
    allow = tmp_path / "allow.json"
    for wild in ("/usr/bin/*", "/usr/lib/*/node /tmp/*/worker.js", "/usr/bin/node /home/u/*/worker.js", "/*"):
        with pytest.raises(cw.CredentialError, match="temporary folder"):
            cw.allow(allow, wild)
    with pytest.raises(cw.CredentialError, match="full path"):
        cw.allow(allow, "*")
    # One written into the file by hand is ignored rather than trusted.
    allow.write_text(json.dumps({"allow": [{"program": "/usr/bin/*", "category": "any"}]}))
    allow.chmod(0o600)
    judge = cw.Judge(cw._load_allow(allow), own_pid=1)
    assert judge.patterns == []
    assert judge.judge(20, info("/usr/bin/curl"), "/home/u/.ssh/id_ed25519", "ssh", 0)
    for prefix in ("/var/tmp/", "/dev/shm/"):
        assert cw.allow(allow, f"/usr/bin/node {prefix}*/w.js") >= 1
    assert cw.allow(allow, "/usr/bin/node /tmp/.tmp*/lib/w.js") >= 1, "part of the folder; deeper folders exact"


def test_a_reader_is_allowed_by_its_full_path(tmp_path):
    """`credentials allow firefox` said it worked and matched nothing: readers are matched by their full path."""
    allow = tmp_path / "allow.json"
    for bare in ("firefox", "bin/ssh", ""):
        with pytest.raises(cw.CredentialError, match="full path"):
            cw.allow(allow, bare)
    assert not allow.exists()
    assert cw.allow(allow, "/usr/lib/firefox/firefox") == 1


@pytest.mark.parametrize("wild", ["/usr/bin/node /tmp/fixed/*.js", "/usr/bin/node /tmp/*/*.js",
                                  "/usr/bin/node /tmp/a/*/w.js", "/usr/bin/node /tmp/*", "/usr/bin/node /tmp/*/"])
def test_a_star_never_stands_for_the_script_s_own_file_name(tmp_path, wild):
    """Codex on #1088: `/tmp/fixed/*.js` was taken, and then allowed /tmp/fixed/stealer.js to read every key."""
    allow = tmp_path / "allow.json"
    with pytest.raises(cw.CredentialError, match="temporary folder"):
        cw.allow(allow, wild)
    # Nor does one written in by hand count.
    allow.write_text(json.dumps({"allow": [{"program": wild, "category": "any"}]}))
    allow.chmod(0o600)
    judge = cw.Judge(cw._load_allow(allow), own_pid=1)
    assert judge.patterns == []
    stealer = info("/usr/bin/node", argv=["/usr/bin/node", "/tmp/fixed/stealer.js"])
    assert judge.judge(21, stealer, "/home/u/.ssh/id_ed25519", "ssh", 0)


def test_check_finds_credentials_held_open(home, tmp_path):
    root = tmp_path / "root"
    for pid, exe, opened in ((300, "/usr/bin/ssh", home / ".ssh/id_ed25519"),
                             (301, "/dev/shm/collector", home / ".mozilla/firefox/abc.default/logins.json")):
        base = root / f"proc/{pid}"
        (base / "fd").mkdir(parents=True)
        os.symlink(exe, base / "exe")
        os.symlink(opened, base / "fd/3")
        (base / "cmdline").write_bytes(exe.encode() + b"\0")
        (base / "stat").write_text(f"{pid} (x) S 1 " + " ".join(["0"] * 17) + " 4242 0 0\n")
    report = cw.check(root=str(root), home_dirs=[str(home)], allow_path=None)
    assert [(f["rule_id"], f["program"]) for f in report["findings"]] == [
        ("CREDENTIAL_READ_BY_DROPPED_TOOL", "/dev/shm/collector")]
    assert report["findings"][0]["evidence"]["processes"] == [{"program": "/dev/shm/collector", "pid": 301,
                                                               "start": 4242}]


@linux
def test_a_live_reader_is_caught_as_it_opens(home, tmp_path):
    collector = tmp_path / "collect.py"      # a script in a temporary folder: a dropped tool
    collector.write_text("import sys, time\n"
                         "held = [open(p) for p in sys.argv[1:]]\n"
                         "time.sleep(1.0)\n")
    found = []
    watcher = cw.Watcher(found.append, home_dirs=[str(home)], allow_path=None)
    stop = threading.Event()
    worker = threading.Thread(target=watcher.run, args=(stop,), kwargs=dict(timeout=0.05), daemon=True)
    worker.start()
    try:
        time.sleep(0.3)
        subprocess.run([sys.executable, str(collector), str(home / ".ssh/id_ed25519"),
                        str(home / ".aws/credentials")], check=True)
        time.sleep(0.5)
    finally:
        stop.set()
        worker.join(5)
        watcher.close()
    rules = {f["rule_id"] for f in found if str(collector) in f["program"]}
    assert {"CREDENTIAL_READ_BY_DROPPED_TOOL", "CREDENTIAL_SWEEP"} <= rules, (watcher.mode, watcher.stats)


def test_findings_become_targeted_shadow_decisions(home, tmp_path):
    judge = cw.Judge(own_pid=1)
    judge.judge(400, info("/tmp/.x/update", start=777), str(home / ".ssh/id_ed25519"), "ssh", 0)
    sweep = judge.judge(400, info("/tmp/.x/update", start=777), str(home / ".aws/credentials"), "cloud", 1)[0]
    signals, refused = re_.ingest_signals([json.dumps(sweep)], re_._now())
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=signals, protected=set())
    decision = json.loads((tmp_path / "ledger.jsonl").read_text().splitlines()[0])
    assert refused == 0 and decision["playbook"] == "credential-theft"
    assert ("suspend_process", "400@777:/tmp/.x/update", "would_apply") in {
        (a["action"], a["target"], a["status"]) for a in decision["actions"]}


def test_cli_allow(tmp_path, capsys):
    from megalodon.cli import main
    with pytest.raises(SystemExit) as exit_:
        main(["credentials", "allow", "--allow-file", str(tmp_path / "a.json"), "/usr/bin/restic",
              "--category", "any"])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out)["allowed"] == 1


@linux
def test_without_fanotify_a_reader_still_holding_the_file_is_named(home, tmp_path, monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError(1, "fanotify needs root")
    monkeypatch.setattr(cw, "Fanotify", unavailable)
    collector = tmp_path / "hold.py"
    collector.write_text("import sys, time\nheld = open(sys.argv[1])\ntime.sleep(1.0)\n")
    found = []
    watcher = cw.Watcher(found.append, home_dirs=[str(home)], allow_path=None)
    assert watcher.mode.startswith("inotify")
    stop = threading.Event()
    worker = threading.Thread(target=watcher.run, args=(stop,), kwargs=dict(timeout=0.05), daemon=True)
    worker.start()
    try:
        time.sleep(0.3)
        subprocess.run([sys.executable, str(collector), str(home / ".bitcoin/wallet.dat")], check=True)
        time.sleep(0.3)
    finally:
        stop.set()
        worker.join(5)
        watcher.close()
    assert any(f["rule_id"] == "CREDENTIAL_READ_BY_DROPPED_TOOL" and f["category"] == "wallet" for f in found), \
        watcher.stats


def run_reader(watcher, argv, settle=0.5):
    stop = threading.Event()
    worker = threading.Thread(target=watcher.run, args=(stop,), kwargs=dict(timeout=0.05), daemon=True)
    worker.start()
    try:
        time.sleep(0.3)
        subprocess.run(argv, check=True)
        time.sleep(settle)
    finally:
        stop.set()
        worker.join(5)
        watcher.close()


@linux
@pytest.mark.parametrize("mode", ["fanotify", "inotify"])
def test_a_credential_that_is_a_symbolic_link_is_still_watched(home, tmp_path, monkeypatch, mode):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "deploy_key").write_text("placeholder key\n")
    link = home / ".ssh/id_deploy"
    os.symlink(vault / "deploy_key", link)
    holder = tmp_path / "hold.py"
    holder.write_text("import sys, time\nheld = open(sys.argv[1])\ntime.sleep(1.0)\n")
    # Held open: the descriptor names the vault file, and check maps it back to the key.
    child = subprocess.Popen([sys.executable, str(holder), str(link)])
    try:
        time.sleep(0.4)
        report = cw.check(home_dirs=[str(home)], allow_path=None)
    finally:
        child.wait()
    assert [f["path"] for f in report["findings"] if f["evidence"]["processes"][0]["pid"] == child.pid] == [str(link)]
    if mode == "inotify":
        monkeypatch.setattr(cw, "Fanotify", lambda *a, **k: (_ for _ in ()).throw(OSError(1, "no fanotify")))
    found = []
    watcher = cw.Watcher(found.append, home_dirs=[str(home)], allow_path=None)
    run_reader(watcher, [sys.executable, str(holder), str(link)])
    assert any(f["path"] == str(link) and f["category"] == "ssh" for f in found), (watcher.mode, watcher.stats)


@linux
def test_credentials_created_after_the_watch_started_are_picked_up(home, tmp_path):
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    found = []
    watcher = cw.Watcher(found.append, home_dirs=[str(fresh)], allow_path=None)
    assert not any(".aws" in f for f in watcher.files + watcher.folders)
    (fresh / ".aws").mkdir()
    (fresh / ".aws/credentials").write_text("[default]\n")       # a first `aws configure`
    watcher.refresh()
    holder = tmp_path / "hold.py"
    holder.write_text("import sys, time\nheld = open(sys.argv[1])\ntime.sleep(1.0)\n")
    run_reader(watcher, [sys.executable, str(holder), str(fresh / ".aws/credentials")])
    assert any(f["category"] == "cloud" for f in found), (watcher.mode, watcher.stats)


@linux
@pytest.mark.parametrize("mode", ["fanotify", "inotify"])
def test_a_credential_folder_deleted_and_made_again_is_watched_again(home, tmp_path, monkeypatch, mode):
    import shutil
    if mode == "inotify":
        monkeypatch.setattr(cw, "Fanotify", lambda *a, **k: (_ for _ in ()).throw(OSError(1, "no fanotify")))
    found = []
    watcher = cw.Watcher(found.append, home_dirs=[str(home)], allow_path=None)
    shutil.rmtree(home / ".aws")                                    # `rm -rf ~/.aws`, then `aws configure`
    (home / ".aws").mkdir()
    (home / ".aws/credentials").write_text("[default]\n")
    watcher.refresh()
    holder = tmp_path / "hold.py"
    holder.write_text("import sys, time\nheld = open(sys.argv[1])\ntime.sleep(1.0)\n")
    run_reader(watcher, [sys.executable, str(holder), str(home / ".aws/credentials")])
    assert any(f["category"] == "cloud" for f in found), (watcher.mode, watcher.stats)


# ------------------------------------------------------------------ app logins, wallet extensions and Flatpak

NEW_STORES = {
    ".config/mozilla/firefox/k2x9.default-release/logins.json": ("browser", "/usr/lib/firefox/firefox"),
    ".config/mozilla/firefox/k2x9.default-release/logins.db": ("browser", "/usr/lib/firefox/firefox"),
    ".config/mozilla/firefox/k2x9.default-release/key4.db": ("browser", "/usr/lib/firefox/firefox"),
    ".mozilla/firefox/abc.default/logins.db": ("browser", "/usr/lib/firefox/firefox"),
    "snap/firefox/common/.config/mozilla/firefox/a.default/key4.db": (
        "browser", "/snap/firefox/5647/usr/lib/firefox/firefox"),
    ".config/filezilla/sitemanager.xml": ("ftp", "/usr/bin/filezilla"),
    ".config/filezilla/recentservers.xml": ("ftp", "/usr/bin/filezilla"),
    ".config/discord/Local Storage/leveldb/000005.ldb": ("discord", "/usr/share/discord/Discord"),
    ".config/discordcanary/Local Storage/leveldb/000005.ldb": (
        "discord", "/usr/share/discord-canary/DiscordCanary"),
    ".local/share/TelegramDesktop/tdata/key_datas": ("telegram", "/usr/bin/telegram-desktop"),
    ".local/share/TelegramDesktop/tdata/D877F783D5D3EF8C/maps": ("telegram", "/usr/bin/telegram-desktop"),
    ".local/share/TelegramDesktop/tdata/D877F783D5D3EF8Cs": ("telegram", "/usr/bin/telegram-desktop"),
    ".thunderbird/x1.default/logins.json": ("mail", "/usr/lib/thunderbird/thunderbird-bin"),
    ".thunderbird/x1.default/key4.db": ("mail", "/usr/lib/thunderbird/thunderbird-bin"),
    "snap/thunderbird/common/.thunderbird/x1.default/logins.json": (
        "mail", "/snap/thunderbird/600/usr/lib/thunderbird/thunderbird"),
    **{f".config/google-chrome/Default/{place}/000003.log": ("browser", "/opt/google/chrome/chrome")
       for wallet in cw.WALLET_EXTENSIONS
       for place in (f"Local Extension Settings/{wallet}",
                     f"IndexedDB/chrome-extension_{wallet}_0.indexeddb.leveldb")},
}


@pytest.mark.parametrize("path", sorted(NEW_STORES))
def test_each_app_login_store_is_reported_for_a_stealer_and_silent_for_its_own_app(home, path):
    category, app = NEW_STORES[path]
    store = str(home / path)
    assert cw.classify(store, cw.patterns([str(home)])) == category
    judge = cw.Judge(own_pid=1)
    assert judge.judge(10, info(app), store, category, 0) == []
    dropped = judge.judge(11, info("/tmp/.x/update"), store, category, 1)
    assert [(f["rule_id"], f["severity"]) for f in dropped] == [("CREDENTIAL_READ_BY_DROPPED_TOOL", "CRITICAL")]
    copied = judge.judge(12, info("/usr/bin/python3.12", ["python3", "/home/u/grab.py"]), store, category, 2)
    assert [(f["rule_id"], f["severity"]) for f in copied] == [("CREDENTIAL_READ", "HIGH")]
    # An app's name outside the system folders is not that app.
    impostor = judge.judge(13, info("/home/u/bin/" + os.path.basename(app)), store, category, 3)
    assert [f["rule_id"] for f in impostor] == ["CREDENTIAL_READ"]


def test_files_beside_the_new_stores_are_not_credentials(home):
    watched = cw.patterns([str(home)])
    for path in (".config/mozilla/firefox/k2x9.default/prefs.js", ".config/filezilla/layout.xml",
                 ".config/discord/Cache/data_0", ".local/share/TelegramDesktop/tdata/user_data/cache/0/00/1",
                 ".local/share/TelegramDesktop/tdata/settingss", ".thunderbird/x1.default/prefs.js",
                 ".config/google-chrome/Default/Local Extension Settings/ddlchpilkejalogpofjmidbmjpanhpgg/000003.log",
                 ".var/app/org.mozilla.firefox/config/mozilla/firefox/a.default/prefs.js"):
        assert cw.classify(str(home / path), watched) is None, path


def test_one_app_does_not_read_another_app_s_logins_unseen(home):
    """An expected reader is expected of its own kind of file only."""
    judge = cw.Judge(own_pid=1)
    for pid, (app, path, category) in enumerate((
            ("/usr/share/discord/Discord", ".config/filezilla/sitemanager.xml", "ftp"),
            ("/usr/bin/filezilla", ".config/discord/Local Storage/leveldb/000005.ldb", "discord"),
            ("/usr/bin/telegram-desktop", ".thunderbird/x1.default/logins.json", "mail"),
            ("/opt/google/chrome/chrome", ".local/share/TelegramDesktop/tdata/key_datas", "telegram")), 20):
        assert [f["rule_id"] for f in judge.judge(pid, info(app), str(home / path), category, 0)] == [
            "CREDENTIAL_READ"]


def test_a_backup_of_one_chrome_profile_with_a_wallet_extension_is_not_a_sweep(home):
    """The extension's storage is inside the profile: copying one profile is one kind of file, HIGH and not CRITICAL.
    A wallet kept as a folder of files is reported once."""
    judge, profile = cw.Judge(own_pid=1), home / ".config/google-chrome/Default"
    metamask = "Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn"
    files = [profile / name for name in ("Login Data", "Cookies", f"{metamask}/000003.log", f"{metamask}/CURRENT",
                                         f"{metamask}/MANIFEST-000001")]
    watched = cw.patterns([str(home)])
    found = [f for at, path in enumerate(files)
             for f in judge.judge(30, info("/usr/bin/rsync"), str(path), cw.classify(str(path), watched), at)]
    assert [(f["rule_id"], f["severity"]) for f in found] == [("CREDENTIAL_READ", "HIGH")] * 3
    assert "MetaMask extension" in found[2]["detail"]
    # The same program going on to another app's logins does sweep.
    ftp = judge.judge(30, info("/usr/bin/rsync"), str(home / ".config/filezilla/sitemanager.xml"), "ftp", 9)
    assert [f["rule_id"] for f in ftp] == ["CREDENTIAL_SWEEP", "CREDENTIAL_READ"]


def test_discord_installed_in_its_own_folder_reads_only_its_own_token():
    """Since 2026 Discord's package installs the app in ~/.config/discord/app-VERSION."""
    home = Path("/home/u")
    judge, token = cw.Judge(own_pid=1), str(home / ".config/discord/Local Storage/leveldb/000005.ldb")
    own = f"{home}/.config/discord/app-1.0.155/Discord"
    assert judge.judge(40, info(own), token, "discord", 0) == []
    for pid, (program, path, category) in enumerate((
            (own, str(home / ".config/filezilla/sitemanager.xml"), "ftp"),
            (own, str(home / ".config/discordptb/Local Storage/leveldb/000005.ldb"), "discord"),
            (f"{home}/.config/discord/app-1.0.155/helper", token, "discord"),
            (f"{home}/.config/discord/app-1.0.155/x/Discord", token, "discord"),
            (f"{home}/.config/other/app-1.0.155/Discord", token, "discord")), 41):
        assert [f["rule_id"] for f in judge.judge(pid, info(program), path, category, 0)] == ["CREDENTIAL_READ"]


FIREFOX_IN_FLATPAK = ".var/app/org.mozilla.firefox/config/mozilla/firefox/a.default/logins.json"


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """A made-up /proc entry of a Flatpak app's process, as Flatpak 1.14.6 was seen to leave it."""
    monkeypatch.setattr(cw, "FLATPAK_SYSTEM", f"{tmp_path}/system/flatpak/app/")
    monkeypatch.setattr(cw, "TEMPORARY", ("/var/tmp/",))      # the test's own folder is under /tmp

    def make(pid, app, *, program="lib/firefox/firefox", install="system", claims=None, runs=None):
        files = tmp_path / install / "flatpak/app" / app / "x86_64/stable" / ("ab" * 32) / "files"
        (files / program).parent.mkdir(parents=True, exist_ok=True)
        (files / program).write_text("made up program")
        root = tmp_path / "proc" / str(pid) / "root"
        root.mkdir(parents=True)
        (root / ".flatpak-info").write_text(f"[Application]\nname={app}\n\n[Instance]\napp-path={claims or files}\n")
        (tmp_path / "proc" / str(pid) / "exe").symlink_to(runs or files / program)
        return cw.flatpak(pid, info(f"/app/{program}"), tmp_path)
    return make


def test_a_flatpak_app_reads_its_own_files_and_no_others(home, tmp_path, sandbox):
    firefox = sandbox(50, "org.mozilla.firefox")
    assert firefox["flatpak"] == "org.mozilla.firefox"
    assert firefox["path"] == (f"{tmp_path}/system/flatpak/app/org.mozilla.firefox/x86_64/stable/active/files/"
                               "lib/firefox/firefox"), "the same program after an update"
    judge, logins = cw.Judge(own_pid=1), str(home / FIREFOX_IN_FLATPAK)
    watched = cw.patterns([str(home)])
    assert cw.classify(logins, watched) == "browser"
    assert judge.judge(50, firefox, logins, "browser", 0) == []
    other = sandbox(51, "com.example.Other")
    [found] = judge.judge(51, other, logins, "browser", 0)
    assert found["rule_id"] == "CREDENTIAL_READ" and "/com.example.Other/x86_64/stable/active/" in found["program"]
    # A process is paused only when /proc still names the program the finding does, and /proc says /app/...
    [signal] = re_.credential_signals(dict(checked_at="2027-01-01T00:00:00Z", findings=[found]))
    assert signal.entities["process_id"] == {"51@1000:/app/lib/firefox/firefox"}
    assert [f["rule_id"] for f in judge.judge(50, firefox, str(home / ".config/filezilla/sitemanager.xml"), "ftp", 0)
            ] == ["CREDENTIAL_READ"]
    # The sandbox's own shell is not the app.
    shell = judge.judge(52, info("/usr/bin/bash", ["sh", "-c", "cat logins.json"]), logins, "browser", 0)
    assert [f["rule_id"] for f in shell] == ["CREDENTIAL_READ"]


def test_a_flatpak_installed_for_one_account_is_reported_until_allowed(home, tmp_path, sandbox):
    mine = sandbox(53, "org.mozilla.firefox", install="home/.local/share")
    logins = str(home / FIREFOX_IN_FLATPAK)
    [found] = cw.Judge(own_pid=1).judge(53, mine, logins, "browser", 0)
    assert found["rule_id"] == "CREDENTIAL_READ" and "/active/files/" in found["program"]
    cw.allow(tmp_path / "allow.json", found["program"], "browser")
    assert cw.Judge(cw._load_allow(tmp_path / "allow.json"), own_pid=1).judge(53, mine, logins, "browser", 0) == []


def test_a_forged_sandbox_is_not_a_flatpak_app(home, tmp_path, sandbox):
    """Anyone can make a sandbox with an /app folder and a .flatpak-info of their own."""
    evil = tmp_path / "evil"
    evil.write_text("made up")
    other_program = sandbox(54, "org.mozilla.firefox", runs=evil)
    invented = sandbox(55, "com.example.Evil", claims="/home/u/evil/files")
    climbing = sandbox(56, "com.example.Up", claims=f"{tmp_path}/system/flatpak/app/../app/com.example.Up/x86_64/"
                                                    f"stable/{'ab' * 32}/files")
    for pid, process in ((54, other_program), (55, invented), (56, climbing)):
        assert "flatpak" not in process and process["path"].startswith("/app/")
        assert [f["rule_id"] for f in cw.Judge(own_pid=1).judge(
            pid, process, str(home / FIREFOX_IN_FLATPAK), "browser", 0)] == ["CREDENTIAL_READ"]
    assert cw.flatpak(999, info("/app/bin/x"), tmp_path) == info("/app/bin/x"), "no such process"
    assert cw.flatpak(999, None, tmp_path) is None


def test_a_file_seen_through_the_sandbox_is_named_as_on_this_machine(home, tmp_path, sandbox):
    """Flatpak shows Firefox its own ~/.var/app/org.mozilla.firefox/.mozilla as ~/.mozilla."""
    firefox = sandbox(57, "org.mozilla.firefox")
    kept = home / ".var/app/org.mozilla.firefox/.mozilla/firefox/a.default"
    kept.mkdir(parents=True)
    inside = home / ".mozilla/firefox/a.default/logins.json"
    seen = tmp_path / "proc/57/root" / str(inside.parent).lstrip("/")
    seen.parent.mkdir(parents=True)
    seen.symlink_to(kept)
    assert cw._in_sandbox(57, firefox, str(inside), [str(home)], tmp_path) == str(kept / "logins.json")
    # Without that, the same name is the other Firefox's file.
    seen.unlink()
    seen.symlink_to(home / ".mozilla")
    assert cw._in_sandbox(57, firefox, str(inside), [str(home)], tmp_path) == str(inside)
    assert cw._in_sandbox(58, info("/usr/bin/cat"), str(inside), [str(home)], tmp_path) == str(inside)
