"""The brake for floods: only a port the owner listed, only new connections, never the owner, undone and ended."""
from __future__ import annotations

from datetime import timedelta
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import textwrap
import time
from types import SimpleNamespace

import pytest

from megalodon import enforcement as en
from megalodon import response_engine as re_
from test_enforcement import enable, enforce, p

OWN = "192.0.2.10"


@pytest.fixture(autouse=True)
def this_machine(monkeypatch):
    """This machine has one address, and nobody is signed in from elsewhere."""
    monkeypatch.setattr(re_, "own_addresses", lambda root="/": {OWN})
    monkeypatch.setattr(re_, "signed_in_addresses", lambda root="/": set())


def flood(rule="DISTRIBUTED_SYN_FLOOD", service=f"{OWN}:443", source="network", key="f1", at=None, **entities):
    return re_.Signal(key, source, rule, "HIGH", re_._iso(at or re_._now()), "many", re_._entities(**entities),
                      service=service)


def list_ports(p, ports, **settings):
    text = p["policy"].read_text().replace("limit_ports = []", f"limit_ports = {ports}")
    for name, value in settings.items():
        text = text.replace(f"{name} = ", f"{name} = {value}\n# was: ", 1)
    p["policy"].write_text(text)
    en.init(p["enforce"], response_policy=p["policy"], replace=True)


def decide(p, *signals, now=None):
    re_.run(policy_path=p["policy"], ledger=p["ledger"], state_path=p["state"], signals=list(signals),
            protected=set(), now=now)
    return [json.loads(line) for line in p["ledger"].read_text().splitlines()]


def limits(decision):
    return {a["target"]: a.get("guard") or a["status"] for a in decision["actions"] if a["action"] == "limit_service"}


class Nft:
    """Stands in for nft: keeps the ports limited, or answers `fails`."""

    def __init__(self):
        self.ports, self.ran, self.fails, self.raises = {}, [], "", None

    def __call__(self, argv, data=None):
        self.ran.append((list(argv), data))
        assert argv[0] == "nft"
        if argv[1] == "list":
            if not self.ports:
                return SimpleNamespace(returncode=1, stdout="", stderr="Error: No such file or directory")
            shown = ", ".join(f"{port} timeout 1h expires {left}s500ms" for port, left in self.ports.items())
            return SimpleNamespace(returncode=0, stdout="elements = { %s }" % shown, stderr="")
        if self.fails:
            return SimpleNamespace(returncode=1, stdout="", stderr=self.fails)
        if data and "delete table" in data:
            self.ports = {int(port): int(left) for port, left in
                          en.re.findall(r"(\d+) timeout (\d+)s", data.split("elements = {")[1].split("}")[0])}
        elif data:
            [(port, left)] = en.re.findall(r"\{ (\d+) timeout (\d+)s \}", data)
            self.ports[int(port)] = int(left)
        elif argv[1:3] == ["delete", "table"]:
            self.ports.clear()
        else:
            del self.ports[int(argv[-2])]
        if self.raises:
            raise self.raises
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def loaded(self):
        return [data for argv, data in self.ran if data and "delete table" in data]


# ------------------------------------------------------------------ deciding

def test_no_port_is_listed_by_default_so_none_is_ever_limited(p):
    [decision] = decide(p, flood())
    assert decision["playbook"] == "flood-brake"
    assert limits(decision) == {"443": "port 443 is not listed in limit_ports"}


def test_a_listed_port_of_this_machine_is_planned_for_a_limited_time(p):
    list_ports(p, [443])
    [decision] = decide(p, flood())
    [plan] = [a for a in decision["actions"] if a["action"] == "limit_service"]
    assert (plan["target"], plan["status"], plan["minutes"]) == ("443", "would_apply", 15)


def test_a_flood_at_another_machine_names_no_port_to_limit(p):
    list_ports(p, [443])
    [decision] = decide(p, flood(service="192.0.2.99:443"))
    assert limits(decision) == {None: "the finding names no port of this machine to limit"}


def test_a_web_log_flood_means_the_usual_web_ports_and_only_the_listed_one(p):
    list_ports(p, [443])
    [decision] = decide(p, flood("WEB_REQUEST_FLOOD", service="nginx", source="web"))
    assert limits(decision) == {"80": "port 80 is not listed in limit_ports", "443": "would_apply"}


def test_what_the_detector_itself_reports_reaches_the_listed_port(p, monkeypatch):
    """From captured packets, through the finding as the audit store keeps it, to the plan."""
    from test_shared_network_attacks import ME, alive, ip, run, syn
    monkeypatch.setattr(re_, "own_addresses", lambda root="/": {ME})
    [found] = [f for f in run(alive(6) + [syn(i / 1000, ip(i), 443, 1024 + i, ME) for i in range(6000)])
               if f.rule_id == "DISTRIBUTED_SYN_FLOOD"]
    signal = re_._detection_signal("network:1", (1, re_._iso(re_._now()), found.rule_id, found.severity, found.src_ip,
                                                 found.dst_ip, found.message, json.dumps(found.evidence)))
    list_ports(p, [443])
    [decision] = decide(p, signal)
    assert limits(decision) == {"443": "would_apply"}


def test_a_udp_flood_s_port_is_never_taken_for_a_tcp_service():
    row = (1, re_._iso(re_._now()), "UDP_FLOOD", "HIGH", "198.51.100.1", OWN, "m", json.dumps({"attacked_port": 443}))
    assert re_._detection_signal("network:1", row).service == ""


def test_what_the_web_log_review_itself_reports_reaches_the_listed_port(p):
    import test_web_load as web
    list_ports(p, [443])
    signals, _ = re_.web_signals(web.review(
        web.quiet() + [web.ask(web.QUIET + i / 400, web.ip(i % 800), "/search") for i in range(20_000)]))
    assert [s.rule_id for s in signals] == ["WEB_REQUEST_FLOOD"]
    [decision] = decide(p, *signals, now=re_.datetime.fromisoformat(signals[0].observed_at.replace("Z", "+00:00"))
                        + timedelta(minutes=1))
    assert limits(decision)["443"] == "would_apply"


@pytest.mark.parametrize("target", ["22", "0443", "443 ", "٤٤٣", "99999999999", "443; flush ruleset", ""])
def test_only_a_listed_port_passes_the_guard(p, target):
    list_ports(p, [443])
    guards = re_.Guards(re_.load_policy(p["policy"]), {}, re_._now(), protected=set())
    assert "not listed" in guards.check("limit_service", target)


def test_it_is_refused_when_the_owner_could_be_limited(p, monkeypatch):
    list_ports(p, [443])
    policy = re_.load_policy(p["policy"])
    guards = re_.Guards(policy, {}, re_._now(), protected=set(), internal=None)
    assert "internal_networks" in guards.check("limit_service", "443")
    monkeypatch.setattr(re_, "signed_in_addresses", lambda root="/": None)
    guards = re_.Guards(policy, {}, re_._now(), protected=set())
    assert "signed in" in guards.check("limit_service", "443")


@pytest.mark.parametrize("line", ['limit_ports = [0]', 'limit_ports = [65536]', 'limit_ports = [true]',
                                  'limit_ports = ["443"]', 'limit_ports = 443', f'limit_ports = {list(range(1, 18))}'])
def test_a_bad_port_list_is_refused(p, line):
    p["policy"].write_text(p["policy"].read_text().replace("limit_ports = []", line))
    with pytest.raises(re_.ResponseError, match="limit_ports"):
        re_.load_policy(p["policy"])


@pytest.mark.parametrize("old,new", [("limit_new_per_minute = 120", "limit_new_per_minute = 1"),
                                     ("limit_minutes = 15", "limit_minutes = 0")])
def test_a_rate_that_would_shut_people_out_and_an_endless_limit_are_refused(p, old, new):
    p["policy"].write_text(p["policy"].read_text().replace(old, new))
    with pytest.raises(re_.ResponseError, match=new.split()[0]):
        re_.load_policy(p["policy"])


def test_an_older_policy_is_told_where_the_new_playbook_goes(p):
    text = p["policy"].read_text()
    block = next(b["toml"] for b in re_.default_playbook_blocks() if b["name"] == "flood-brake")
    p["policy"].write_text(text.replace(block, "").replace("limit_ports = []\nlimit_new_per_minute = 120\n", ""))
    assert re_.load_policy(p["policy"]).limit_ports == frozenset()
    found = re_.missing_playbooks(p["policy"])
    assert [b["name"] for b in found["missing"]] == ["flood-brake"]
    assert "Put flood-brake above spread-web-attack" in found["note"]


# ------------------------------------------------------------------ who is signed in

def signed_in(tmp_path, **sessions):
    folder = tmp_path / "run/systemd/sessions"
    folder.mkdir(parents=True)
    for name, text in sessions.items():
        (folder / name).write_text(text)
    os.mkfifo(folder / "1.ref")
    return tmp_path


def test_the_addresses_signed_in_are_read_from_systemd(tmp_path, monkeypatch):
    monkeypatch.undo()
    root = signed_in(tmp_path, a="USER=andy\nREMOTE=1\nREMOTE_HOST=198.51.100.7\n", b="REMOTE=0\nTTY=tty1\n",
                     c="REMOTE=1\nREMOTE_HOST=fe80::1%eth0\n", d="REMOTE=1\nREMOTE_HOST=::ffff:203.0.113.4\n")
    assert re_.signed_in_addresses(root) == {"198.51.100.7", "fe80::1", "203.0.113.4"}


def test_a_session_from_a_name_or_no_record_at_all_cannot_be_told(tmp_path, monkeypatch):
    monkeypatch.undo()
    assert re_.signed_in_addresses(tmp_path) is None
    assert re_.signed_in_addresses(signed_in(tmp_path, a="REMOTE=1\nREMOTE_HOST=home.example\n")) is None


# ------------------------------------------------------------------ carrying out

ALLOWED = (["limit_service"], ["flood-brake"])


@pytest.mark.parametrize("actions,playbooks", [([], ["flood-brake"]), (["limit_service"], []),
                                               (["block_address"], ["flood-brake"])])
def test_the_owner_has_to_list_the_action_and_the_playbook(p, actions, playbooks):
    list_ports(p, [443])
    enable(p, actions, playbooks)
    decide(p, flood())
    nft = Nft()
    assert enforce(p, executor=en.Executor(run=nft))["applied"] == [] and nft.ran == []


def test_a_port_taken_off_the_list_after_the_decision_is_not_limited(p):
    list_ports(p, [443])
    decide(p, flood())
    p["policy"].write_text(p["policy"].read_text().replace("limit_ports = [443]", "limit_ports = []"))
    en.init(p["enforce"], response_policy=p["policy"], replace=True)
    enable(p, *ALLOWED)
    nft = Nft()
    [refused] = enforce(p, executor=en.Executor(run=nft))["refused"]
    assert "other than the pinned one" in refused["reason"] and nft.ran == []


def test_applied_listed_and_undone(p, monkeypatch):
    monkeypatch.setattr(re_, "signed_in_addresses", lambda root="/": {"198.51.100.7"})
    list_ports(p, [443], limit_new_per_minute=60, never_touch_addresses='["203.0.113.0/28"]')
    enable(p, *ALLOWED)
    decide(p, flood())
    nft = Nft()
    executor = en.Executor(run=nft)
    [done] = en.run(policy_path=p["enforce"], response_policy=p["policy"], ledger=p["ledger"], journal=p["journal"],
                    state_path=p["enforce_state"], protected={"192.0.2.1"}, internal=("198.18.0.0/16",),
                    executor=executor)["applied"]
    assert nft.ports == {443: 900} and done["undo"]["new_per_minute"] == 60
    [text] = nft.loaded()
    assert "limit rate over 60/minute burst 60 packets" in text
    for kept in ("198.51.100.7/32", "203.0.113.0/28", "192.0.2.1/32", "198.18.0.0/16", "192.168.0.0/16", "fe80::/10"):
        assert kept in text
    assert [r["id"] for r in en.active(p["journal"])] == [done["id"]]
    assert enforce(p, executor=executor)["applied"] == [], "carried out once"
    assert en.undo(done["id"], journal=p["journal"], executor=executor)["status"] == "undone"
    assert nft.ports == {} and en.active(p["journal"]) == []


def test_a_second_limit_keeps_the_others_and_the_later_end(p):
    nft = Nft()
    nft.ports = {443: 3000, 80: 100}
    guards = re_.Guards(re_.load_policy(p["policy"]), {}, re_._now(), protected=set())
    rules = re_.load_policy(p["policy"])
    en.Executor(run=nft).limit_service("443", dict(actions=[dict(action="limit_service", target="443", minutes=15)]),
                                       rules=rules, guards=guards)
    assert nft.ports == {443: 3001, 80: 101}


def test_undoing_one_of_two_limits_keeps_the_port_limited(p):
    list_ports(p, [443])
    enable(p, *ALLOWED)
    nft = Nft()
    executor = en.Executor(run=nft)
    ids = []
    for key in ("f1", "f2"):
        decide(p, flood(key=key))
        ids += [r["id"] for r in enforce(p, executor=executor)["applied"]]
    assert "still limited by" in en.undo(ids[0], journal=p["journal"], executor=executor)["note"]
    assert list(nft.ports) == [443]
    en.undo(ids[1], journal=p["journal"], executor=executor)
    assert nft.ports == {}


def test_the_end_needs_nothing_from_megalodon(p):
    list_ports(p, [443])
    enable(p, *ALLOWED)
    decide(p, flood())
    nft = Nft()
    [done] = enforce(p, executor=en.Executor(run=nft))["applied"]
    later = en._now() + timedelta(minutes=16)
    assert en.active(p["journal"], later) == []
    with pytest.raises(en.EnforcementError, match="the limit ended by itself then"):
        en.undo(done["id"], journal=p["journal"], executor=en.Executor(run=nft), now=later)


def test_a_crash_after_the_limit_began_leaves_an_id_to_undo(p):
    list_ports(p, [443])
    enable(p, *ALLOWED)
    decide(p, flood())
    nft = Nft()
    nft.raises = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        enforce(p, executor=en.Executor(run=nft))
    nft.raises = None
    [left] = en.active(p["journal"])
    assert (left["status"], nft.ports) == ("pending", {443: 900})
    assert enforce(p, executor=en.Executor(run=nft))["applied"] == [], "not carried out twice"
    en.undo(left["id"], journal=p["journal"], executor=en.Executor(run=nft))
    assert nft.ports == {} and en.active(p["journal"]) == []


def test_a_crash_before_it_began_is_undone_too_and_forgotten_after_its_time(p):
    list_ports(p, [443])
    enable(p, *ALLOWED)
    decide(p, flood())

    def crash(argv, data=None):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        enforce(p, executor=en.Executor(run=crash))
    [left] = en.active(p["journal"])
    assert en.active(p["journal"], en._now() + timedelta(minutes=17)) == []
    en.undo(left["id"], journal=p["journal"], executor=en.Executor(run=Nft()))


def test_a_limit_nft_refuses_is_failed_and_leaves_nothing_to_undo(p):
    list_ports(p, [443])
    enable(p, *ALLOWED)
    decide(p, flood())
    nft = Nft()
    nft.fails = "Operation not permitted"
    [failed] = enforce(p, executor=en.Executor(run=nft))["refused"]
    assert (failed["status"], failed["limit_in_force"]) == ("failed", False)
    assert en.active(p["journal"]) == []


def test_an_nft_that_does_not_answer_may_have_limited_so_it_can_be_undone(p):
    list_ports(p, [443])
    enable(p, *ALLOWED)
    decide(p, flood())
    nft = Nft()
    nft.raises = subprocess.TimeoutExpired("nft", 30)
    [failed] = enforce(p, executor=en.Executor(run=nft))["refused"]
    assert failed["status"] == "failed" and len(en.active(p["journal"])) == 1


# ------------------------------------------------------------------ real nftables, between two network namespaces

live = pytest.mark.skipif(not (sys.platform.startswith("linux") and os.geteuid() == 0
                               and all(map(shutil.which, ("nft", "unshare", "nsenter", "ip")))),
                          reason="needs root, nft, unshare, nsenter and ip")
FLOOD, VISITOR, HOME = "198.51.100", "203.0.113", "10.9.9"
FLOOD6, VISITOR6, HOME6 = "2001:db8:1:1:", "2001:db8:1:2:", "fd00:1:1:1:"          # three /64 networks
SERVER = textwrap.dedent("""
    import selectors, socket
    chosen = selectors.DefaultSelector()
    for port in (443, 8080):
        s = socket.create_server(("::", port), family=socket.AF_INET6, backlog=1000, dualstack_ipv6=True) \\
            if socket.has_dualstack_ipv6() else socket.create_server(("0.0.0.0", port), backlog=1000)
        s.setblocking(False); chosen.register(s, 1)
    print("ready", flush=True)
    while True:
        for key, _ in chosen.select():
            if key.fileobj.type and key.data is None:
                c, _ = key.fileobj.accept(); chosen.register(c, 1, "client")
            else:
                got = key.fileobj.recv(100)
                if got: key.fileobj.send(got)
                else: chosen.unregister(key.fileobj); key.fileobj.close()
    """)
CLIENT = textwrap.dedent("""
    import select, socket, sys, time
    kept = {}
    def opened(source, port, count):
        # Many connections at once; how many were answered within 0.7 seconds, before a first retry.
        tries = []
        for n in range(count):
            six = ":" in source
            s = socket.socket(socket.AF_INET6 if six else socket.AF_INET); s.setblocking(False)
            s.bind((f"{source}:{1 + n % 50}" if six else f"{source}.{1 + n % 50}", 0))
            s.connect_ex(("2001:db8::10" if six else "192.0.2.10", port)); tries.append(s)
        time.sleep(0.7)
        ok = len(select.select([], tries, [], 0)[1])
        for s in tries: s.close()
        return ok
    def hold(source, port):
        kept[source] = socket.create_connection(("192.0.2.10", port), 3, (f"{source}.1", 0)); return 1
    def echo(source):
        kept[source].settimeout(3)
        for _ in range(500): kept[source].send(b"x"); assert kept[source].recv(1) == b"x"
        return 1
    for line in sys.stdin:
        name, *args = line.split()
        print(globals()[name](args[0], *map(int, args[1:])), flush=True)
    """)


@pytest.fixture
def lab():
    """A server's and its clients' network namespaces, joined by one cable. Nothing touches this machine's own."""
    started = []

    def inside(process, *argv, **kw):
        return subprocess.run(["nsenter", f"--net=/proc/{process.pid}/ns/net", *argv], capture_output=True, text=True,
                              check=kw.pop("check", True), **kw)

    def program(space, text):
        process = subprocess.Popen(["nsenter", f"--net=/proc/{space.pid}/ns/net", sys.executable, "-c", text],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        started.append(process)
        return process
    try:
        spaces = []
        for _ in range(2):
            space = subprocess.Popen(["unshare", "--net", "sleep", "120"])
            started.append(space)
            for _ in range(100):
                if os.readlink(f"/proc/{space.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
                    break
                time.sleep(0.02)
            else:
                pytest.fail("no network namespace of its own")
            spaces.append(space)
        server, client = spaces
        made = inside(server, "ip", "link", "add", "a0", "type", "veth", "peer", "name", "b0", "netns",
                      str(client.pid), check=False)
        if made.returncode:
            pytest.skip(f"no virtual cable here: {made.stderr.strip()}")
        inside(server, "ip", "addr", "add", f"{OWN}/24", "dev", "a0")
        for space, link in ((server, "a0"), (client, "b0")):
            inside(space, "ip", "link", "set", link, "up")
            inside(space, "ip", "link", "set", "lo", "up")
        batch = "".join(f"addr add {net}.{n}/32 dev b0\n" for net in (FLOOD, VISITOR, HOME) for n in range(1, 51))
        inside(client, "ip", "-batch", "-", input=batch + "route add 192.0.2.0/24 dev b0\n")
        for net in (FLOOD, VISITOR, HOME):
            inside(server, "ip", "route", "add", f"{net}.0/24", "dev", "a0")
        six = not inside(server, "ip", "addr", "add", "2001:db8::10/64", "dev", "a0", "nodad", check=False).returncode
        batch = "".join(f"addr add {net}:{n}/128 dev b0 nodad\n" for net in (FLOOD6, VISITOR6, HOME6)
                        for n in range(1, 51))
        if six:
            inside(client, "ip", "-6", "-batch", "-", input=batch + "route add 2001:db8::/64 dev b0\n")
        for net in (FLOOD6, VISITOR6, HOME6) if six else ():
            inside(server, "ip", "-6", "route", "add", f"{net}:/64", "dev", "a0")
        assert program(server, SERVER).stdout.readline() == "ready\n"
        clients = program(client, CLIENT)

        def ask(*words):
            clients.stdin.write(" ".join(map(str, words)) + "\n")
            clients.stdin.flush()
            return int(clients.stdout.readline())
        yield SimpleNamespace(ask=ask, six=six, nft=lambda argv, data=None: inside(server, *argv, input=data, check=False))
    finally:
        for process in reversed(started):
            process.kill()
            process.wait()
            for pipe in (process.stdin, process.stdout):
                if pipe:
                    pipe.close()


@live
def test_a_real_flood_is_slowed_and_an_ordinary_visitor_gets_through(p, lab):
    own_tables = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout
    list_ports(p, [443], limit_new_per_minute=30)
    enable(p, *ALLOWED)
    executor = en.Executor(run=lab.nft)
    assert lab.ask("opened", FLOOD, 443, 200) == 200, "before: every connection of the flood is taken"
    lab.ask("hold", FLOOD, 443)
    decide(p, flood())
    [done] = enforce(p, executor=executor)["applied"]
    assert 25 <= lab.ask("opened", FLOOD, 443, 200) <= 35, "one network, 50 addresses, one rate"
    assert lab.ask("opened", VISITOR, 443, 12) == 12, "a browser from another network opens all it needs"
    assert lab.ask("echo", FLOOD) == 1, "an open connection is never touched, whatever its network"
    assert lab.ask("opened", HOME, 443, 200) == 200, "the owner's own network is never limited"
    assert lab.ask("opened", FLOOD, 8080, 200) == 200, "nor is a port that is not listed"
    en.undo(done["id"], journal=p["journal"], executor=executor)
    assert lab.ask("opened", FLOOD, 443, 200) == 200, "after the undo"
    assert "megalodon_limits" not in lab.nft(["nft", "list", "tables"]).stdout
    assert subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout == own_tables


@live
def test_a_real_flood_over_ipv6_is_counted_by_its_64(p, lab):
    if not lab.six:
        pytest.skip("this kernel has no IPv6")
    list_ports(p, [443], limit_new_per_minute=30)
    enable(p, *ALLOWED)
    assert lab.ask("opened", FLOOD6, 443, 200) == 200
    decide(p, flood())
    enforce(p, executor=en.Executor(run=lab.nft))
    assert 25 <= lab.ask("opened", FLOOD6, 443, 200) <= 35, "one /64, 50 addresses, one rate"
    assert lab.ask("opened", VISITOR6, 443, 12) == 12 and lab.ask("opened", HOME6, 443, 200) == 200


@live
def test_a_real_limit_ends_by_itself_and_survives_a_crash_halfway(p, lab):
    list_ports(p, [443], limit_new_per_minute=30)
    enable(p, *ALLOWED)
    decide(p, flood())

    def crash(argv, data=None):
        lab.nft(argv, data)
        if data:
            raise KeyboardInterrupt
        return SimpleNamespace(returncode=1, stdout="", stderr="No such file or directory")
    with pytest.raises(KeyboardInterrupt):
        enforce(p, executor=en.Executor(run=crash))
    executor = en.Executor(run=lab.nft)
    assert 890 <= executor._limits()[443] <= 901
    assert lab.ask("opened", FLOOD, 443, 100) <= 35
    [left] = en.active(p["journal"])
    assert enforce(p, executor=executor)["applied"] == []
    executor.hold_limit_service(left, en._now() + timedelta(seconds=1))       # as the last second of its time
    time.sleep(3)
    assert executor._limits() == {}
    assert lab.ask("opened", FLOOD, 443, 100) == 100, "the kernel ended it; nothing of MEGALODON's ran"
    en.undo(left["id"], journal=p["journal"], executor=executor)
    assert en.active(p["journal"]) == []


@live
def test_a_listing_that_fails_for_another_reason_is_not_an_empty_one(lab):
    executor = en.Executor(run=lambda argv, data=None: SimpleNamespace(returncode=1, stdout="",
                                                                       stderr="Operation not permitted"))
    with pytest.raises(en.EnforcementError, match="could not be read"):
        executor.undo_limit_service(dict(target="443"))
    assert en.Executor(run=lab.nft)._limits() is None
    assert Path("/proc/self/ns/net").exists()
