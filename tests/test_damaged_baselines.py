"""A baseline changed by hand or by someone else is refused as one, not with a traceback in the middle of a check.

Each loader is given a baseline with the right schema in which one part has the wrong type, as the comparison
would read it, and must refuse it with its own error. The same baseline undamaged still loads.
"""
from __future__ import annotations

import copy
import json
import os
import threading

import pytest

from megalodon import binary_integrity as bn
from megalodon import boot_integrity as bi
from megalodon import canary as cn
from megalodon import command_log as cl
from megalodon import container_watch as cw
from megalodon import credential_watch as cr
from megalodon import device_watch as dw
from megalodon import ebpf_watch as ew
from megalodon import egress_watch as eg
from megalodon import enforcement as en
from megalodon import evidence_shipping as sh
from megalodon import exposed_secrets as es
from megalodon import fleet as fl
from megalodon import hardening_drift as hd
from megalodon import listener_watch as lw
from megalodon import log_integrity as li
from megalodon import login_watch as lg
from megalodon import package_sources as ps
from megalodon import persistence_watch as pw
from megalodon import process_ancestry as pa
from megalodon import ransomware_watch as rw
from megalodon import response_engine as re_
from megalodon import results as rs
from megalodon import tamper as tm
from megalodon import timeline as tl
from megalodon import tool_locations as tloc
from megalodon import webroot_watch as ww

LOG = dict(kind="file", device=65024, inode=8763, size=62224, uid=0, mode="0o644", head="5b61", head_bytes=4096,
           piece_bytes=1048576, pieces=["7c98"])
LISTENER = dict(protocol="tcp", port=22, scope="all", addresses=["0.0.0.0:22"], addresses_complete=True,
                owners_known=True, programs=[dict(path="/usr/sbin/sshd", kind="service")])
SOURCE = dict(manager="apt", file="/etc/apt/sources.list", suite="noble", uri="http://archive.ubuntu.com/ubuntu",
              signed_by="(any trusted key)", keys=[])
ENTRY = dict(category="cron", kind="file", lines=2, mode="0o644", sha256="d4df", size=201, uid=0,
             keys=[dict(fingerprint="SHA256:abc")])
SCRIPT = dict(kind="script", indicators=[], mode="0o644", mtime_ns=1, sha256="9399", size=14, uid=0)
PROGRAM = dict(first_seen="2026-12-06T20:06:30Z", networks=["160.79.104.0/24"], ports=["tcp/443"])
PROFILE = dict(networks=["10.0.0.0/24"], methods=["publickey"], keys=["SHA256:abc"], hours=[0] * 10 + [1] + [0] * 13,
               logins=1, remote=True)
AT = "2026-12-06T20:24:24Z"
INCIDENT = dict(id="b79a8dcb8246", opened_at=AT, last_seen=AT, entities=["address:192.0.2.9"], sources=["network"],
                signals=["network:1"])
RESPONSE = dict(cursor=3, seen={"network:1": AT}, source_checked={"rootkit_check": AT}, incidents=[INCIDENT],
                recent_actions=[dict(at=AT, action="notify", target="x")],
                campaigns={"192.0.2.9": dict(attempts=[[AT, "AUTH_FAILURE", "auth", "ssh"]], raised_at=None)},
                campaign_networks={}, web_cursor=dict(at=AT, keys=[], recent={}), program_hashes={})
HEARTBEAT = dict(schema=tm.HEARTBEAT_SCHEMA + "-config", url="https://collector.example/heartbeat",
                 urls=["https://collector.example/heartbeat"], key="ab" * 32, sensor="host")
ACCOUNT = dict(uid=42, gid=65534, home="/nonexistent", shell="/usr/sbin/nologin")

CASES = {
    "boot": (bi._read, bi.BootError,
             dict(schema=bi.SCHEMA, files={"/boot/vmlinuz": dict(sha256="ab", mtime=1.0)}, root="/",
                  kernel=dict(cmdline="quiet", lockdown="none"), esp=[], weakening={"/etc/default/grub": []}, gaps=[]),
             [(("kernel",), "x"), (("kernel",), None), (("root",), 7), (("kernel", "cmdline"), 7),
              (("files", "/boot/vmlinuz"), "x"), (("weakening", "/etc/default/grub"), None)]),
    "hardening": (hd._read, hd.HardeningError,
                  dict(schema=hd.SCHEMA, root="/", checks={"aslr": dict(state="pass", observed="2", title="ASLR")},
                       capabilities={"/usr/bin/ping": dict(caps=["NET_RAW"], effective=True)}, folders={},
                       programs={}, relative={}),
                  [(("capabilities",), "x"), (("capabilities",), None), (("root",), None), (("checks", "aslr"), "x"),
                   (("checks", "aslr"), 7), (("capabilities", "/usr/bin/ping"), None),
                   (("capabilities", "/usr/bin/ping", "caps"), 7)]),
    "logwatch": (li._read, li.LogIntegrityError,
                 dict(schema=li.SCHEMA, logs={"/var/log/auth.log": LOG}, journals={}, gaps=[]),
                 [(("logs",), None), (("logs",), "x"), (("journals",), 7), (("logs", "/var/log/auth.log"), "x"),
                  (("logs", "/var/log/auth.log", "size"), None), (("logs", "/var/log/auth.log", "mode"), "rw-")]),
    "listeners": (lw._read, lw.ListenerError,
                  dict(schema=lw.SCHEMA, listeners={"tcp:22": LISTENER}),
                  [(("listeners", "tcp:22"), "x"), (("listeners", "tcp:22"), {}),
                   (("listeners", "tcp:22", "addresses"), "x"),
                   (("listeners", "tcp:22", "addresses"), ["not-an-address:22"]),
                   (("listeners", "tcp:22", "programs"), None), (("listeners", "tcp:22", "scope"), "everywhere")]),
    "containers": (cw._read, cw.ContainerError,
                   dict(schema=cw.SCHEMA, root="/", containers={"docker:1": dict(risks=["privileged"])},
                        hooks={"core_pattern": "core"}, groups={"docker": ["alice"]}, primary_groups={},
                        socket_access={"/run/docker.sock": dict(users=["bob"], groups=["users"])}),
                   [(("hooks",), "x"), (("hooks",), 7), (("root",), None), (("groups",), []),
                    (("groups", "docker"), None), (("socket_access",), []), (("socket_access", "/run/docker.sock"), "x"),
                    (("socket_access", "/run/docker.sock", "users"), "bob"),
                    (("socket_access", "/run/docker.sock", "groups"), [7]),
                    (("socket_access", "/run/docker.sock", "limited"), "carol"), (("containers", "docker:1"), "x"),
                    (("containers", "docker:1", "risks"), [["privileged"]])]),
    "packages": (ps._load, ps.PackageSourcesError,
                 dict(schema=ps.SCHEMA, root="/", sources={"apt:1": SOURCE}, keys={"153F": dict(scope="all")},
                      hooks={}, weakenings={}, writable={}),
                 [(("root",), None), (("root",), 7), (("keys", "153F"), "x"), (("keys", "153F"), []),
                  (("sources", "apt:1"), 7), (("sources", "apt:1"), {})]),
    "persistence": (pw._read, pw.PersistenceError,
                    dict(schema=pw.SCHEMA, entries={"cron:/etc/cron.d/x": ENTRY}, setuid={"/bin/chage": ENTRY},
                         modules=["ext4"], accounts={"_apt": ACCOUNT}, all_homes=True, gaps=[]),
                    [(("accounts",), "x"), (("accounts",), None), (("accounts", "_apt"), 7),
                     (("accounts", "_apt"), {}), (("entries",), None), (("entries", "cron:/etc/cron.d/x"), "x"),
                     (("entries", "cron:/etc/cron.d/x", "keys"), "x"),
                     (("entries", "cron:/etc/cron.d/x", "keys"), [dict(fingerprint=[1])]), (("modules",), None),
                     (("modules",), [["ext4"]]), (("setuid",), 7), (("setuid", "/bin/chage"), [])]),
    "tamper": (tm._baseline, tm.TamperError,
               dict(schema=tm.SCHEMA, code={"__init__.py": "6943"}, configs={"boot.json": "4921"}, units={},
                    package="/usr/lib/megalodon", config_dir="/root/.config/megalodon",
                    unit_dir="/etc/systemd/system", system=True),
               [(("code",), "x"), (("code",), None), (("configs",), 7), (("units",), None),
                (("config_dir",), None), (("config_dir",), 7), (("package",), 7), (("system",), "yes")]),
    "secrets": (es._load, es.SecretsError,
                dict(schema=es.SCHEMA, root="/", search=["/etc"], accepted=["a1b2"], fingerprint_key="ab" * 32),
                [(("root",), None), (("root",), 7), (("search",), 7), (("search",), [7]), (("accepted",), [["a"]])]),
    "webroot": (ww._read, ww.WebrootError,
                dict(schema=ww.SCHEMA, files={"/var/www/index.php": SCRIPT}, roots=["/var/www"], gaps=[]),
                [(("roots",), 7), (("roots",), [7]), (("roots",), ["/var/www\0x"]),
                 (("files", "/var/www/index.php"), "x"), (("files", "/var/www/index.php"), [])]),
    "egress": (eg.read, eg.EgressError,
               dict(schema=eg.SCHEMA, programs={"/usr/bin/curl": PROGRAM}, destinations=["tcp/443@10.0.0.0/8"]),
               [(("programs", "/usr/bin/curl"), "x"), (("programs", "/usr/bin/curl"), {}),
                (("programs", "/usr/bin/curl", "ports"), None), (("programs", "/usr/bin/curl", "networks"), 7),
                (("destinations",), 7), (("destinations",), [7])]),
    "ebpf": (ew._read, ew.EbpfError,
             dict(schema=ew.SCHEMA, programs={}, pinned=["/sys/fs/bpf/x"], unprivileged_bpf_disabled="2"),
             [(("pinned",), None), (("pinned",), 7), (("pinned",), [["x"]])]),
    "binaries": (bn._read, bn.BinaryIntegrityError,
                 dict(schema=bn.SCHEMA, files={"/usr/bin/ls": dict(sha256="9399", size=14)}, user=0),
                 [(("files", "/usr/bin/ls"), "x"), (("files", "/usr/bin/ls"), 7), (("files", "/usr/bin/ls"), {}),
                  (("files", "/usr/bin/ls", "sha256"), None)]),
    "logins": (lg._baseline, lg.LoginError,
               dict(schema=lg.SCHEMA, users={"root": PROFILE}, sudo={"alice": ["root"]}, su={}),
               [(("users",), None), (("sudo",), 7), (("sudo", "alice"), "root"), (("users", "root"), "x"),
                (("users", "root", "hours"), []), (("users", "root", "hours"), "x" * 24),
                (("users", "root", "keys"), None), (("users", "root", "networks"), 7),
                (("users", "root", "logins"), None), (("users", "root", "remote"), "yes")]),
    "command log state": (cl.read_state, cl.CommandLogError,
                          dict(schema=cl.STATE_SCHEMA, next=3, key="ab" * 32, key_id="842fffad91f4533a",
                               last_mac="00" * 32, log="/var/log/megalodon/commands.jsonl"),
                          [(("next",), "3"), (("key",), None), (("key",), "zz"), (("key_id",), 7),
                           (("last_mac",), None)]),
    "response state": (re_._read_state, re_.ResponseError, RESPONSE,
                       [(("seen", "network:1"), "x"), (("seen",), "x"), (("source_checked", "rootkit_check"), 7),
                        (("incidents",), {}), (("incidents", 0), "x"), (("incidents", 0, "last_seen"), None),
                        (("incidents", 0, "entities"), "x"), (("recent_actions",), None),
                        (("recent_actions", 0), {}), (("campaigns",), "x"), (("campaigns", "192.0.2.9"), 7),
                        (("campaigns", "192.0.2.9", "attempts"), [7]), (("campaign_networks",), []),
                        (("web_cursor", "at"), "x"), (("web_cursor", "keys"), 7), (("web_cursor",), "x"),
                        (("program_hashes",), 7)]),
    "enforcement state": (en._state, en.EnforcementError, dict(offset=120, inode=688313, applied=["ab12"]),
                          [(("offset",), "x"), (("offset",), -1), (("inode",), "x"), (("applied",), 7),
                           (("applied",), [[1]])]),
    "timeline push record": (tl._cursor, tl.TimelineError, dict(last_at=AT, ids=["a1", "b2"]),
                             [(("last_at",), None), (("ids",), None), (("ids",), [7])]),
    "evidence push record": (sh._read_cursor, sh.ShippingError,
                             dict(commands={"842fffad91f4533a": 2},
                                  bundles={"b1": dict(manifest="ab", files={"f": 10})},
                                  manifest_parts={"b2": dict(sha256="cd", have=1)}),
                             [(("commands",), 7), (("commands", "842fffad91f4533a"), "2"), (("bundles",), "x"),
                              (("bundles", "b1"), "x"), (("bundles", "b1", "files"), 7),
                              (("bundles", "b1", "files", "f"), None), (("manifest_parts",), 7),
                              (("manifest_parts", "b2"), "x")]),
    "heartbeat": (tm.heartbeat_settings, tm.TamperError, HEARTBEAT,
                  [(("key",), 7), (("key",), "zz"), (("key",), ""), (("url",), 7), (("url",), ""), (("sensor",), 7)]),
    "heartbeat sequence": (tm._sender_state, tm.TamperError, dict(schema=tm.HEARTBEAT_SCHEMA + "-sequence", sequence=4),
                           [(("sequence",), "4"), (("sequence",), None)]),
}


def damaged(good, where, value):
    """good with the part at the keys `where` set to value."""
    bad = copy.deepcopy(good)
    target = bad
    for key in where[:-1]:
        target = target[key]
    target[where[-1]] = value
    return bad


def write(path, value):
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    return path


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_damaged_baseline_is_refused_as_one(name, tmp_path):
    load, error, good, damages = CASES[name]
    assert load(write(tmp_path / "good.json", good)) == good
    for where, value in damages:
        with pytest.raises(error, match="unsupported format"):
            load(write(tmp_path / "bad.json", damaged(good, where, value)))



@pytest.mark.parametrize("name, keys", [("listeners", ["ssh", "tcp:x", "tcp:", ""]),
                                       ("persistence", ["cron", "nosuchplace:/etc/x", ":/etc/x", ""])])
def test_a_baseline_whose_keys_the_comparison_cannot_read_is_refused_as_one(name, keys, tmp_path):
    """The comparison reads a listener's key as PROTOCOL:PORT and a persistence entry's as CATEGORY:LOCATION: a key in
    another shape is refused as damaged, not left to raise IndexError, ValueError or KeyError at the check."""
    load, error, good, _ = CASES[name]
    part = "listeners" if name == "listeners" else "entries"
    for key in keys:
        bad = copy.deepcopy(good)
        bad[part] = {key: next(iter(good[part].values()))}
        with pytest.raises(error, match="unsupported format"):
            load(write(tmp_path / "bad.json", bad))


def test_a_persistence_baseline_account_without_a_shell_in_text_is_refused_as_one(tmp_path):
    """The comparison reads an account's shell as a path. A number or a list raised TypeError when the account changed
    otherwise; it is refused as damaged, and so is None, which no version writes."""
    load, error, good, _ = CASES["persistence"]
    account = next(iter(good["accounts"]))
    for shell in (None, 7, ["/bin/sh"]):
        with pytest.raises(error, match="unsupported format"):
            load(write(tmp_path / "bad.json", damaged(good, ("accounts", account, "shell"), shell)))


def test_a_log_baseline_without_content_digests_needs_its_first_bytes_digest(tmp_path):
    """A log recorded without whole-content digests (an IN_PLACE log, or a baseline from before them) is compared by
    its first bytes: one whose first-bytes digest or length is missing or of another type is refused as damaged,
    not left to raise KeyError or TypeError at the comparison."""
    first_bytes = {k: v for k, v in LOG.items() if k not in ("pieces", "piece_bytes")}
    good = dict(schema=li.SCHEMA, logs={"/var/log/auth.log": first_bytes}, journals={}, gaps=[])
    assert li._read(write(tmp_path / "good.json", good)) == good
    for where, value in [(("head",), None), (("head",), 7), (("head_bytes",), None), (("head_bytes",), "4096"),
                         (("head_bytes",), -1)]:
        with pytest.raises(li.LogIntegrityError, match="unsupported format"):
            li._read(write(tmp_path / "bad.json", damaged(good, ("logs", "/var/log/auth.log") + where, value)))
    for missing in ("head", "head_bytes"):
        bad = copy.deepcopy(good)
        del bad["logs"]["/var/log/auth.log"][missing]
        with pytest.raises(li.LogIntegrityError, match="unsupported format"):
            li._read(write(tmp_path / "bad.json", bad))


def test_a_command_log_state_without_its_key_id_is_refused_as_one(tmp_path):
    state = dict(schema=cl.STATE_SCHEMA, next=3, key="ab" * 32, last_mac="00" * 32)
    with pytest.raises(cl.CommandLogError, match="unsupported format"):
        cl.read_state(write(tmp_path / "state.json", state))


def test_a_heartbeat_config_without_a_key_is_refused_as_one(tmp_path):
    settings = {k: v for k, v in HEARTBEAT.items() if k != "key"}
    with pytest.raises(tm.TamperError, match="unsupported format"):
        tm.heartbeat_settings(write(tmp_path / "heartbeat.json", settings))


@pytest.mark.parametrize("cursor", [{}, {"last": 7}, {"last": None}])
def test_a_damaged_login_cursor_is_refused_as_one(cursor, tmp_path):
    baseline = write(tmp_path / "logins.json", dict(schema=lg.SCHEMA, users={}, sudo={}, su={}))
    path = write(tmp_path / "cursor.json", dict(schema=lg.SCHEMA + "-cursor", **cursor))
    log = tmp_path / "auth.log"
    log.write_text("")
    with pytest.raises(lg.LoginError, match="unreadable time"):
        lg.check(baseline, logs=[str(log)], cursor=path)


@pytest.mark.parametrize("damage", [dict(findings="x"), dict(findings=None), dict(result=dict(findings=None)),
                                    dict(result=dict(findings=[], suspicious="x"))])
def test_a_damaged_check_result_is_that_checks_error_not_the_reports_end(damage, tmp_path):
    good = dict(schema=rs.SCHEMA, check="egress", at="2026-12-06T20:08:09Z", exit_code=1, ran=True, findings=1,
                result=dict(findings=[dict(rule_id="OUTBOUND_NEW_PROGRAM", severity="MEDIUM")], gaps=[]))
    write(tmp_path / "egress.json", good)
    assert rs.latest(folder=tmp_path)["egress"] == good
    write(tmp_path / "egress.json", dict(good, **damage))
    assert "unsupported format" in rs.latest(folder=tmp_path)["egress"]["error"]


@pytest.mark.parametrize("damage", ["x", {}, dict(sensor="web1", alert_token_sha256="5d19"),
                                    dict(heartbeat_key="zz", sensor="web1", alert_token_sha256="5d19"),
                                    dict(heartbeat_key="ab" * 32, sensor=7, alert_token_sha256="5d19")])
def test_a_damaged_fleet_registry_is_refused_as_one(damage, tmp_path):
    good = dict(heartbeat_key="ab" * 32, sensor="web1", alert_token_sha256="5d19", enrolled_at=AT)
    write(tmp_path / "machines.json", dict(schema=fl.SCHEMA, machines={"web1": good}))
    assert fl.machines(tmp_path) == {"web1": good}
    write(tmp_path / "machines.json", dict(schema=fl.SCHEMA, machines={"web1": good, "db1": damage}))
    with pytest.raises(fl.FleetError, match="unsupported format"):
        fl.machines(tmp_path)



@pytest.mark.parametrize("playbook", [7, "reverse-shell", dict(name="reverse-shell", rules=["SHELL_HOLDS_SOCKET"],
                                                               min_severity=["HIGH"], actions=["notify"])])
def test_a_response_playbook_with_a_wrong_type_is_refused_as_one(playbook):
    good = dict(name="reverse-shell", rules=["SHELL_HOLDS_SOCKET"], min_severity="HIGH", actions=["notify"])
    assert re_._playbook(good, 1)
    with pytest.raises(re_.ResponseError):
        re_._playbook(playbook, 1)


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_baseline_nested_past_pythons_limit_is_refused_as_one(name, tmp_path, json_past_limit):
    """JSON nested deeper than Python's JSON reader goes (about 10,000 levels) raises RecursionError, which is not a
    ValueError: a baseline made of brackets was a traceback in the middle of a check, not a refused baseline."""
    load, error, _good, _ = CASES[name]
    path = tmp_path / "deep.json"
    path.write_text(json_past_limit)
    os.chmod(path, 0o600)
    with pytest.raises(error):
        load(path)


# Other files a check reads before it starts, each with the loader that reads it and the error it refuses one with.
OTHER_FILES = {
    "canary manifest": (lambda path: cn.load_manifest(str(path)), ValueError),
    "credential allow list": (cr._load_allow, cr.CredentialError),
    "device baseline": (dw._read, dw.DeviceError),
    "fleet registry": (lambda path: fl.machines(path.parent), fl.FleetError),
    "ancestry allow list": (pa._load_allow, pa.AncestryError),
    "ransomware folders": (rw.load_folders, rw.WatchError),
    "check result": (rs._read, rs.ResultError),
}


@pytest.mark.parametrize("name", sorted(OTHER_FILES))
def test_another_file_nested_past_pythons_limit_is_refused_as_one(name, tmp_path, json_past_limit):
    load, error = OTHER_FILES[name]
    path = fl._registry(tmp_path) if name == "fleet registry" else tmp_path / "deep.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json_past_limit)
    os.chmod(path, 0o600)
    with pytest.raises(error):
        load(path)


# Every file above, and the tool directory profile, with the loader that reads it and the error it refuses one with.
PIPES = {**{name: case[:2] for name, case in CASES.items()}, **OTHER_FILES,
         "tool directory profile": (lambda path: tloc.load_directories(path.parents[2]), ValueError)}


@pytest.mark.parametrize("name", sorted(PIPES))
def test_a_named_pipe_in_place_of_the_file_is_refused_not_waited_on(name, tmp_path):
    """Opening a named pipe to read waits until something opens it to write. Each loader refuses a file that is
    not a regular one, but only once it has opened it: a check that comes after an open that waits is never reached,
    and the command waits for ever."""
    load, error = PIPES[name]
    path = fl._registry(tmp_path) if name == "fleet registry" else \
        tloc.profile_path(tmp_path / "home") if name == "tool directory profile" else tmp_path / "pipe.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(path, 0o600)
    refused = []

    def read():
        try:
            load(path)
        except error as exc:
            refused.append(exc)

    worker = threading.Thread(target=read, daemon=True)
    worker.start()
    worker.join(10)
    waiting = worker.is_alive()
    if waiting:                                      # let the open that waits return, so the thread ends
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(10)
    assert not waiting, f"the {name} loader waited on a named pipe"
    assert refused


@pytest.mark.parametrize("text", ["[]", "null", "7", '"x"', "true", "[{}]"])
def test_a_response_state_that_is_not_an_object_is_refused_not_read_as_empty(text, tmp_path):
    """Read as empty, the next pass decides again every finding it had decided, and writes over the damaged file."""
    path = tmp_path / "state.json"
    path.write_text(text)
    os.chmod(path, 0o600)
    with pytest.raises(re_.ResponseError, match="unsupported format"):
        re_._read_state(path)
    assert re_._read_state(write(tmp_path / "new.json", {})) == {}             # a state with nothing in it yet


def test_a_folder_in_place_of_the_ransomware_folders_file_is_refused_by_its_name(tmp_path):
    (tmp_path / "ransomware.json").mkdir()
    with pytest.raises(rw.WatchError, match=r"ransomware\.json must be a file owned by you"):
        rw.load_folders(tmp_path / "ransomware.json")
