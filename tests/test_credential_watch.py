"""Credential access: unexpected readers of keys, browser stores, tokens and shadow, live and at a glance."""
from __future__ import annotations

import json
import os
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
