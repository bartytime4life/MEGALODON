"""Names for outgoing connections: DNS answers and TLS server names, cached by lifetime and joined to the egress watch."""
from __future__ import annotations

import os
import socket
import struct
import sys
import time

import pytest

from megalodon import connection_names as cn
from megalodon import egress_watch as ew
from megalodon import response_engine as re_
from megalodon.watchlist import Watchlist, parse_lines
from test_egress_watch import add_connection, host, stat_line  # noqa: F401
from test_process_network import proc, row, tables  # noqa: F401


def label(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def dns_answer(name, records, *, flags=0x8180, ident=7):
    """A response for `name` whose answers are (type, ttl, value) records, compressed the usual way."""
    answers = b""
    for kind, ttl, value in records:
        answers += struct.pack("!HHHIH", 0xC00C, kind, 1, ttl, len(value)) + value
    return (struct.pack("!HHHHHH", ident, flags, 1, len(records), 0, 0) + label(name) + struct.pack("!HH", 1, 1)
            + answers)


def dns_query(name, *, ident=7):
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + label(name) + struct.pack("!HH", 1, 1)


def told(names, records, *, server="192.0.2.53", port=40000, ident=7):
    """Learn an answer the way the listener does: the question first, then its answer."""
    question = (server, port, ident, records[0][1])
    names.learn(("query", question))
    return names.learn(("dns", records, question))


def client_hello(name):
    host_ = name.encode()
    sni = struct.pack("!HHHBH", 0, len(host_) + 5, len(host_) + 3, 0, len(host_)) + host_
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
            + struct.pack("!H", len(sni)) + sni)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def ipv4_udp(source_port, payload, *, port=40000, source="8.8.8.8", destination="192.168.1.5"):
    udp = struct.pack("!HHHH", source_port, port, 8 + len(payload), 0) + payload
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton(source),
                       socket.inet_aton(destination)) + udp


def ipv4_query(name, *, ident=7, server="8.8.8.8", port=40000):
    """The query this machine (192.168.1.5) sends from `port` to `server`."""
    return ipv4_udp(port, dns_query(name, ident=ident), port=53, source="192.168.1.5", destination=server)


def ipv6_tcp(destination, port, payload):
    tcp = struct.pack("!HHIIBBHHH", 50000, port, 1, 0, 5 << 4, 0x18, 1024, 0, 0) + payload
    return (struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + socket.inet_pton(socket.AF_INET6, "2001:db8::5")
            + socket.inet_pton(socket.AF_INET6, destination) + tcp)


def test_dns_answers_map_addresses_to_the_name_asked_for():
    cname = label("edge.cdn.example")
    answer = dns_answer("updates.example.org", [(5, 300, cname), (1, 30, socket.inet_aton("93.184.216.34")),
                                                (28, 999999, socket.inet_pton(socket.AF_INET6, "2001:db8::34"))])
    assert cn.parse_dns(answer) == [("93.184.216.34", "updates.example.org", 60),        # short lifetimes held a minute
                                    ("2001:db8::34", "updates.example.org", 86400)]      # long ones a day at most
    assert cn.parse_dns(dns_answer("x.example", [(1, 60, b"\x01\x02\x03\x04")], flags=0x0100)) == [], "a query"
    assert cn.parse_dns(dns_answer("x.example", [(1, 60, b"\x01\x02\x03\x04")], flags=0x8183)) == [], "NXDOMAIN"
    assert cn.parse_dns(answer[:30]) == [] and cn.parse_dns(b"") == []
    looping = struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    assert cn.parse_dns(looping) == [], "a name that points at itself"


def test_client_hello_server_names():
    assert cn.parse_client_hello(client_hello("api.example.net")) == "api.example.net"
    assert cn.parse_client_hello(client_hello("api.example.net")[:50]) is None
    assert cn.parse_client_hello(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n" + b"\0" * 40) is None
    assert cn.parse_packet(ipv4_udp(53, dns_answer("a.example", [(1, 120, b"\x5d\xb8\xd8\x22")]))) == \
        ("dns", [("93.184.216.34", "a.example", 120)], ("8.8.8.8", 40000, 7, "a.example"))
    assert cn.parse_packet(ipv4_query("A.Example", ident=9)) == ("query", ("8.8.8.8", 40000, 9, "a.example"))
    assert cn.parse_packet(ipv4_udp(53, dns_query("a.example"))) is None, "a question from port 53 is no answer"
    assert cn.parse_packet(ipv4_udp(5353, dns_answer("a.example", [(1, 120, b"\x5d\xb8\xd8\x22")]))) is None
    assert cn.parse_packet(ipv6_tcp("2001:db8::99", 443, client_hello("b.example"))) == \
        ("sni", "2001:db8::99", 443, 50000, "b.example")


def test_a_server_name_with_its_root_dot_is_the_same_name_and_still_on_the_watchlist():
    """`c2.bad-actor.example.` is `c2.bad-actor.example`: a client that sends the root dot must not step past the
    watchlist's `bad-actor.example`."""
    assert cn.parse_client_hello(client_hello("C2.Bad-Actor.Example.")) == "c2.bad-actor.example"
    assert cn.parse_client_hello(client_hello(".")) is None
    watchlist = Watchlist(parse_lines(["bad-actor.example  # reported by the CERT"]))
    for name in ("c2.bad-actor.example.", "C2.Bad-Actor.Example", "bad-actor.example."):
        assert watchlist.match_domain(name) == ("bad-actor.example", "reported by the CERT"), name
    assert watchlist.match_domain("bad-actor.example.org.") is None


def test_the_cache_prefers_the_name_asked_for_and_forgets_on_time():
    now = [100.0]
    names = cn.Names(clock=lambda: now[0])
    told(names, [("93.184.216.34", "updates.example.org", 60)])
    names.learn(("sni", "93.184.216.34", 443, 51000, "api.example.net"))
    assert names.lookup("93.184.216.34", 443, 51000) == ["api.example.net", "updates.example.org"]
    assert names.lookup("93.184.216.34", 8443) == ["updates.example.org"]
    now[0] += 61
    assert names.lookup("93.184.216.34", 8443) == [], "the answer's lifetime is over"
    for number in range(cn.MAX_NAMES + 3):
        told(names, [("93.184.216.35", f"n{number}.example", 300)])
    assert len(names.lookup("93.184.216.35")) == cn.MAX_NAMES


def test_a_cut_short_record_is_ignored_and_never_stops_the_listener():
    whole = dns_answer("a.example", [(1, 120, socket.inet_aton("93.184.216.34"))])
    assert cn.parse_dns(whole[:-1]) == [], "the A record's last byte is missing"
    names = cn.Names()
    listener = cn.Listener(names)
    listener.handle(ipv4_query("a.example"))
    listener.handle(ipv4_udp(53, whole[:-1]))
    listener.handle(b"\x45" + b"\xff" * 30)                     # a header that claims more than it has
    listener.handle(ipv4_query("a.example"))
    listener.handle(ipv4_udp(53, whole))
    assert names.lookup("93.184.216.34") == ["a.example"], "it kept going after the bad packets"


def test_only_an_answer_to_a_question_this_machine_asked_names_an_address(monkeypatch):
    """Anyone can send a packet from port 53. An answer nobody asked for, from a server that was not asked, to a
    port that did not ask, under another transaction ID or name, a second answer or a late one, must neither name an
    address nor push out the name it was looked up as."""
    now = [100.0]
    names = cn.Names(clock=lambda: now[0])
    listener = cn.Listener(names)
    c2 = socket.inet_aton("93.184.216.40")

    def answer(name, *, ident=7, server="8.8.8.8", port=40000):
        return ipv4_udp(53, dns_answer(name, [(1, 300, c2)], ident=ident), port=port, source=server)

    listener.handle(ipv4_query("c2.bad-actor.example"))
    for number in range(cn.MAX_NAMES):
        listener.handle(answer(f"cover{number}.example"))                           # the name was not asked for
        listener.handle(answer("c2.bad-actor.example", server="203.0.113.53"))     # nor was that server
        listener.handle(answer("c2.bad-actor.example", ident=8))                   # nor under that ID
        listener.handle(answer("c2.bad-actor.example", port=40001))                # nor from that port
    assert names.lookup("93.184.216.40") == []
    listener.handle(answer("c2.bad-actor.example"))
    assert names.lookup("93.184.216.40") == ["c2.bad-actor.example"]
    listener.handle(answer("c2.bad-actor.example"))                                # answered once already
    listener.handle(ipv4_query("late.example", ident=11))
    now[0] += cn.QUERY_SECONDS + 1
    listener.handle(answer("late.example", ident=11))
    assert names.lookup("93.184.216.40") == ["c2.bad-actor.example"], "nothing pushed out the name it was asked as"
    assert listener.stats["unasked"] == 4 * cn.MAX_NAMES + 2 and listener.stats["dns"] == 1
    assert listener.stats["query"] == 2

    monkeypatch.setattr(cn, "MAX_QUERIES", 2)
    for ident in (21, 22, 23):
        listener.handle(ipv4_query("busy.example", ident=ident))
    assert len(names.queries) == 2
    listener.handle(answer("busy.example", ident=21))
    assert names.lookup("93.184.216.40") == ["c2.bad-actor.example"], "the oldest question was let go"
    listener.handle(answer("busy.example", ident=23))
    assert names.lookup("93.184.216.40") == ["busy.example", "c2.bad-actor.example"]

    # Queries sent to this machine are someone else's questions: a flood of them pushes out none of its own.
    listener.handle(ipv4_query("mine.example", ident=31))
    for ident in range(100, 140):
        listener.handle(ipv4_udp(40000 + ident, dns_query(f"flood{ident}.example", ident=ident), port=53,
                                 source="203.0.113.9", destination="192.168.1.5"), sent=False)
    assert listener.stats["queries_received"] == 40
    listener.handle(answer("mine.example", ident=31))
    assert "mine.example" in names.lookup("93.184.216.40"), "its own question was still waiting"


def test_a_server_name_belongs_to_one_connection():
    names = cn.Names()
    names.learn(("sni", "93.184.216.40", 443, 40001, "c2.bad-actor.example"))
    names.learn(("sni", "93.184.216.40", 443, 40002, "good.example"))   # a second program, the same front end
    assert names.lookup("93.184.216.40", 443, 40002) == ["good.example"]
    assert names.lookup("93.184.216.40", 443, 40001) == ["c2.bad-actor.example"]
    assert names.lookup("93.184.216.40", 443) == [], "without the connection, no server name is guessed"


def ipv4_tcp(source, source_port, destination, port, payload):
    tcp = struct.pack("!HHIIBBHHH", source_port, port, 1, 0, 5 << 4, 0x18, 1024, 0, 0) + payload
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, socket.inet_aton(source),
                       socket.inet_aton(destination)) + tcp


def test_a_client_hello_sent_to_this_machine_names_none_of_its_connections(monkeypatch):
    """A ClientHello sent to this machine names a service it serves, not one it asked for. Every connection to a
    busy server here, or a flood of them, must not push out the server names of this machine's own connections."""
    monkeypatch.setattr(cn, "MAX_ENTRIES", 8)
    names = cn.Names()
    listener = cn.Listener(names)
    listener.handle(ipv4_tcp("192.168.1.5", 51000, "93.184.216.40", 443, client_hello("c2.bad-actor.example")))
    for client_port in range(40000, 40040):
        listener.handle(ipv4_tcp("203.0.113.9", client_port, "192.168.1.5", 443, client_hello("www.example.org")),
                        sent=False)
    assert names.lookup("93.184.216.40", 443, 51000) == ["c2.bad-actor.example"]
    assert names.lookup("192.168.1.5", 443, 40039) == [], "the name a client asked this machine for"
    assert listener.stats["sni"] == 1 and listener.stats["hellos_received"] == 40


def test_the_egress_watch_names_destinations_and_reports_watchlisted_and_generated_names(host, tmp_path):
    manifest = tmp_path / "egress.json"
    ew.learn(manifest, root=str(host))
    names = cn.Names()
    told(names, [("151.101.1.69", "deb.example.org", 300)])                  # the known package manager
    add_connection(host, 822, ("93.184.215.71", 443), 221, "/usr/bin/python3", b"python3\0job.py\0")
    names.learn(("sni", "93.184.215.71", 443, 51822, "c2.bad-actor.example"))     # add_connection's local port
    add_connection(host, 823, ("93.184.215.72", 443), 222, "/usr/bin/curl", b"curl\0")
    told(names, [("93.184.215.72", "q8x7k2v9n4m3b6z1w5p0.example", 300)])
    watchlist = Watchlist(parse_lines(["bad-actor.example  # reported by the CERT"]))
    found = []
    watcher = ew.Watcher(manifest, found.append, root=str(host), names=names, watchlist=watchlist)
    watcher.poll()
    watcher.poll()
    by_rule = {f["rule_id"]: f for f in found}
    assert sorted(f["rule_id"] for f in found) == ["NEW_OUTBOUND_PROGRAM", "NEW_OUTBOUND_PROGRAM",
                                                   "OUTBOUND_TO_GENERATED_NAME", "OUTBOUND_TO_WATCHLISTED_NAME"]
    hit = by_rule["OUTBOUND_TO_WATCHLISTED_NAME"]
    assert hit["severity"] == "CRITICAL" and hit["name"] == "c2.bad-actor.example"
    assert "on the watchlist as bad-actor.example: reported by the CERT" in hit["detail"]
    new = next(f for f in found if f["rule_id"] == "NEW_OUTBOUND_PROGRAM" and f["port"] == 443
               and f["address"] == "93.184.215.71")
    assert "c2.bad-actor.example (93.184.215.71):443/tcp" in new["detail"]
    assert new["names"] == ["c2.bad-actor.example"]
    assert by_rule["OUTBOUND_TO_GENERATED_NAME"]["severity"] == "MEDIUM"
    # Watchlisted names are acted on like dropped tools phoning home; in shadow mode, nothing is carried out.
    signals = re_.egress_signals(dict(findings=[hit], checked_at="2026-11-19T00:00:00Z"))
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=signals, protected=set())
    import json
    decision = json.loads((tmp_path / "ledger.jsonl").read_text().splitlines()[0])
    assert decision["playbook"] == "watchlisted-name"
    assert {a["action"] for a in decision["actions"]} >= {"suspend_process", "block_address"}


def test_a_dual_stack_sockets_connection_is_named_and_judged_by_the_ipv4_address_it_reaches(host, tmp_path):
    """A program on an IPv6 socket (Java's default) reaches an IPv4 server as ::ffff:a.b.c.d. The answer and the
    server name are kept under a.b.c.d, as the packets carry it: the connection must be looked up, and reported,
    under that address too."""
    manifest = tmp_path / "egress.json"
    ew.learn(manifest, root=str(host))
    with open(host / "proc/net/tcp6", "a") as table:
        table.write(row(("::ffff:192.168.1.5", 51822), ("::ffff:93.184.215.71", 443), "01", 822))
    proc(host, 822, "/usr/bin/java", [822], cmdline=b"java\0-jar\0job.jar\0")
    stat_line(host, 822, 9000)
    names = cn.Names()
    names.learn(("query", ("192.0.2.53", 40000, 7, "c2.bad-actor.example")))
    names.learn(("dns", [("93.184.215.71", "c2.bad-actor.example", 300)], ("192.0.2.53", 40000, 7,
                                                                          "c2.bad-actor.example")))
    found = []
    watcher = ew.Watcher(manifest, found.append, root=str(host), names=names,
                         watchlist=Watchlist(parse_lines(["bad-actor.example  # reported by the CERT"])))
    watcher.poll()
    watcher.poll()
    assert sorted((f["rule_id"], f["address"], f["names"]) for f in found) == [
        ("NEW_OUTBOUND_PROGRAM", "93.184.215.71", ["c2.bad-actor.example"]),
        ("OUTBOUND_TO_WATCHLISTED_NAME", "93.184.215.71", ["c2.bad-actor.example"])]


def _loopback_ports(packet):
    """(protocol, source port, destination port) of an IPv4 packet from 127.0.0.1 to 127.0.0.1, else None."""
    if len(packet) < 20 or packet[0] >> 4 != 4 or packet[12:20] != socket.inet_aton("127.0.0.1") * 2:
        return None
    header = (packet[0] & 0x0F) * 4
    return (packet[9],) + struct.unpack_from("!HH", packet, header) if len(packet) >= header + 4 else None


def _capture():
    try:
        names, listener, error = cn.start()
    except OSError:
        return None
    return None if error else (names, listener)


@pytest.mark.skipif(not sys.platform.startswith("linux") or os.geteuid() != 0, reason="raw capture needs root")
def test_live_capture_reads_only_dns_answers_and_client_hellos():
    started = _capture()
    if started is None:
        pytest.skip("raw packet capture is not available here")
    names, listener = started
    # The capture sees every packet its filter passes on the machine, other programs' too, so keep what it passed
    # and judge only the packets of this test's own sockets. (Run's loop looks `handle` up on each packet.)
    passed, handle = [], listener.handle
    listener.handle = lambda packet, **how: (passed.append(bytes(packet)), handle(packet, **how))
    try:
        time.sleep(0.2)
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            server.bind(("127.0.0.1", 53))
        except OSError:
            pytest.skip("port 53 is in use")
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.sendto(dns_query("updates.example.org"), server.getsockname())
        _, asker = server.recvfrom(512)
        server.sendto(dns_answer("updates.example.org", [(1, 300, socket.inet_aton("93.184.216.34"))]), asker)
        server.sendto(dns_answer("spoofed.example", [(1, 300, socket.inet_aton("93.184.216.35"))]), asker)
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x" * 64, client.getsockname())   # not from 53
        listening = socket.socket()
        listening.bind(("127.0.0.1", 0))
        listening.listen(2)
        plain = socket.create_connection(listening.getsockname())
        plain.sendall(b"GET / HTTP/1.1\r\n\r\n")                                                     # not a handshake
        tls = socket.create_connection(listening.getsockname())
        tls.sendall(client_hello("api.example.net"))
        deadline = time.monotonic() + 3
        mine = ("127.0.0.1", listening.getsockname()[1], tls.getsockname()[1])
        while time.monotonic() < deadline and not (names.lookup("93.184.216.34") and names.lookup(*mine)):
            time.sleep(0.05)
        assert names.lookup("93.184.216.34") == ["updates.example.org"]
        assert names.lookup("93.184.216.35") == [], "an answer to no question asked"
        assert names.lookup(*mine) == ["api.example.net"]
        assert names.lookup("127.0.0.1", listening.getsockname()[1], plain.getsockname()[1]) == [], "not its name"
        # Of this test's packets (the query from `client`, the answers and the stray datagram to it; the
        # handshakes, request and ClientHello on `listening`'s connections), the kernel filter passed only the
        # query, the answers and the ClientHello.
        udp_port, tcp_port = client.getsockname()[1], listening.getsockname()[1]
        ours = [p for p in list(passed) if (flow := _loopback_ports(p))
                and ((flow[0] == 17 and udp_port in flow[1:]) or (flow[0] == 6 and tcp_port in flow[1:]))]
        kinds = [(cn.parse_packet(p) or ("neither DNS nor a ClientHello",))[0] for p in ours]
        assert sorted(set(kinds)) == ["dns", "query", "sni"], kinds
    finally:
        listener.stop.set()
