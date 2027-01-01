"""Rebuild the bundled synthetic name and local-network corpus (megalodon/reference/labelled-network-v1).

Labelled cases for the ten rules issue #1418 left without a score (slow password guessing, looked-up and TLS
names, resolver bypass, ARP and neighbour-discovery spoofing, rogue DHCP servers and IPv6 routers, look-alike
domains), and an attack case for DISTRIBUTED_BRUTE_FORCE, which had none. Every rule gets an attack, an ordinary
look-alike and a near miss. Labels come from each case's written description and were committed before any rule
ran on the rows. Some attacks are built to slip past a rule and some ordinary activity makes the same records as
an attack, so the receipt shows misses and false alarms instead of a perfect score. Case files are
bzip2-compressed JSONL. Output is deterministic; a test checks the checked-in bytes.

    python tools/build_network_corpus.py            # rewrite the corpus
    python tools/build_network_corpus.py --check    # exit 1 if it differs
"""

from __future__ import annotations

import argparse
import bz2
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_slow_corpus import encoded, ts  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "megalodon" / "reference" / "labelled-network-v1"
IFACE = "synthetic-labelled-network-v1"

# Internal addresses are RFC 1918 or link-local. The rules under test look at traffic to or from public addresses,
# and documentation ranges (RFC 5737) are not public, so 8.8.x.x addresses stand in for "somewhere on the
# internet", as in the slow-attack corpus. 8.8.8.8 and 1.1.1.1 are used as the public resolvers they are. No
# traffic was sent to any of them. Hardware addresses use the RFC 7042 documentation block 00-00-5E-00-53-xx.
HOST, SERVER, ADMIN = "192.168.1.50", "192.168.1.10", "192.168.1.5"
GATEWAY, INTRUDER, PRINTER = "192.168.1.1", "192.168.1.66", "192.168.1.30"
GATEWAY6, INTRUDER6, PRINTER6, HOST6 = "fe80::1", "fe80::66", "fe80::30", "fe80::50"
ALL_NODES, ALL_ROUTERS = "ff02::1", "ff02::2"
SITE, OTHER_SITE, VENDOR = "8.8.100.7", "8.8.101.7", "8.8.120.7"
PROTECTED = ("harborbank.test", "northmail.test")
JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
JA4_PLAIN = "t13i190800_9dc949149365_97f8aa674fd9"


def mac(n: int) -> str:
    return f"00:00:5e:00:53:{n:02x}"


GATEWAY_MAC, INTRUDER_MAC, PRINTER_MAC, NEW_MAC, BACKUP_MAC = mac(1), mac(0x66), mac(0x30), mac(0x31), mac(2)


def row(t, src, dst, protocol, sport=None, dport=None, flags=(), size=60, **extra):
    return {"byte_count": size, "dst_ip": dst, "dst_port": dport, "interface": IFACE, "metadata": {},
            "observed_at": ts(t), "protocol": protocol, "src_ip": src, "src_port": sport,
            "tcp_flags": sorted(flags), **extra}


def connect(t, src, dst, port, accepted, sport=40000):
    """One connection request and its answer: accepted, or refused with a reset."""
    return [row(t, src, dst, "TCP", sport, port, {"SYN"}),
            row(t + 0.01, dst, src, "TCP", port, sport, {"SYN", "ACK"} if accepted else {"RST", "ACK"})]


def lookup(t, src, name, resolver=GATEWAY, sport=53000):
    return row(t, src, resolver, "DNS", sport, 53, size=60 + len(name), dns_query_length=len(name),
               dns_query_name=name)


def hello(t, src, dst, name=None, port=443, ja4=None, sport=50000):
    """One TLS ClientHello, with or without a server name."""
    extra = {"tls_ja4": ja4 or (JA4 if name else JA4_PLAIN)}
    if name:
        extra["tls_sni"] = name
    return row(t, src, dst, "TCP", sport, port, {"PSH", "ACK"}, 571, **extra)


def arp(t, address, hardware, target=HOST, opcode=2):
    return row(t, address, target, "ARP", arp_opcode=opcode, arp_sender_mac=hardware, size=42)


def advert(t, address, hardware, src=None, dst=ALL_NODES):
    """A neighbour advertisement: `hardware` says it answers for `address`."""
    return row(t, src or address, dst, "ICMPV6", nd_type=136, nd_mac=hardware, nd_target=address, size=86)


def solicit(t, src, hardware=None, dst="ff02::1:ff00:1"):
    extra = {"nd_mac": hardware} if hardware else {}
    return row(t, src, dst, "ICMPV6", nd_type=135, size=86, **extra)


def router(t, src, hardware, lifetime=1800):
    return row(t, src, ALL_NODES, "ICMPV6", nd_type=134, nd_mac=hardware, ra_router_lifetime=lifetime, size=118)


def dhcp(t, src, kind, server=None, dst="255.255.255.255"):
    """A DHCP message from a server (or relay): 2 is an offer, 5 an acknowledgement."""
    extra = {"dhcp_server_id": server} if server else {}
    return row(t, src, dst, "UDP", 67, 68, size=342, dhcp_message_type=kind, **extra)


def lease(t, src, server):
    """A client asks, the server offers, the client requests, the server confirms."""
    return [row(t, "0.0.0.0", "255.255.255.255", "UDP", 68, 67, size=342, dhcp_message_type=1),
            dhcp(t + 0.1, src, 2, server),
            row(t + 0.2, "0.0.0.0", "255.255.255.255", "UDP", 68, 67, size=342, dhcp_message_type=3),
            dhcp(t + 0.3, src, 5, server)]


def letters(n: int, length: int, salt: str) -> str:
    """Pseudo-random lowercase letters, as a domain generation algorithm writes them."""
    digest = hashlib.sha256(f"{salt}:{n}".encode()).digest()
    return "".join(chr(97 + byte % 26) for byte in digest[:length])


def cases():
    c = {}
    slow, fast, shared = "SLOW_BRUTE_FORCE", "BRUTE_FORCE", "DISTRIBUTED_BRUTE_FORCE"
    # Password guessing. No password is in any record, only connections.
    c["guess-one-a-minute"] = (
        "Attack: one internal host opens SSH on a server once a minute for an hour; every try is refused.",
        {slow: "positive", fast: "negative"},
        [r for n in range(60) for r in connect(60 * n, HOST, SERVER, 22, False, 40000 + n)])
    c["guess-one-every-three-minutes"] = (
        "Attack: one outside address opens SSH on a server once every three minutes for six hours; every try is "
        "refused.",
        {slow: "positive", fast: "negative"},
        [r for n in range(120) for r in connect(180 * n, OTHER_SITE, SERVER, 22, False, 40000 + n)])
    c["guess-fast-burst"] = (
        "Near miss for the slow rule: 30 refused SSH tries in 30 seconds, a fast burst and not a slow one.",
        {slow: "negative", fast: "positive"},
        [r for n in range(30) for r in connect(n, HOST, SERVER, 22, False, 40000 + n)])
    c["guess-person-retypes"] = (
        "Near miss: a person mistypes a password and opens SSH six times in five minutes, then gets in.",
        {slow: "negative", fast: "negative"},
        [r for n in range(6) for r in connect(60 * n, ADMIN, SERVER, 22, True, 40000 + n)])
    c["guess-config-tool-every-minute"] = (
        "Ordinary look-alike: a configuration tool opens SSH on a server once a minute for an hour, and every "
        "session is accepted.",
        {slow: "negative", fast: "negative"},
        [r for n in range(60) for r in connect(60 * n, ADMIN, SERVER, 22, True, 41000 + n)])
    # Guessing shared between many outside networks.
    c["shared-guessing-70-networks"] = (
        "Attack: 70 outside addresses in 70 networks open SSH on one server twice each within four minutes; every "
        "try is refused.",
        {shared: "positive"},
        [r for n in range(140) for r in connect(1.7 * n, f"8.8.{n % 70}.7", SERVER, 22, False, 40000 + n)])
    c["shared-guessing-few-networks"] = (
        "Attack: 80 outside addresses in only four networks open SSH on one server twice each within four minutes; "
        "every try is refused.",
        {shared: "positive"},
        [r for n in range(160) for r in connect(1.5 * n, f"8.8.{n % 4}.{1 + n % 80}", SERVER, 22, False, 40000 + n)])
    c["shared-sign-in-10-colleagues"] = (
        "Near miss: ten colleagues in ten outside networks open SSH on one server once each within four minutes, "
        "and all get in.",
        {shared: "negative"},
        [r for n in range(10) for r in connect(24 * n, f"8.8.{n}.7", SERVER, 22, True, 40000 + n)])
    c["shared-sign-in-70-customers"] = (
        "Ordinary look-alike: 70 customers in 70 outside networks open a file-transfer service (port 22) once each "
        "within four minutes, and all get in.",
        {shared: "negative"},
        [r for n in range(70) for r in connect(3.4 * n, f"8.8.{n}.7", SERVER, 22, True, 40000 + n)])
    # Machine-generated domains.
    dga = "DGA_DOMAIN"
    c["dga-random-letters"] = (
        "Attack: malware looks up 20 domains made of 16 random letters, one every 10 seconds.",
        {dga: "positive"},
        [lookup(10 * n, HOST, f"{letters(n, 16, 'dga')}.test") for n in range(20)])
    c["dga-joined-words"] = (
        "Attack: malware looks up 12 domains, each made by joining two dictionary words, one every 10 seconds.",
        {dga: "positive"},
        [lookup(10 * n, HOST, f"{a}{b}.test") for n, (a, b) in enumerate((
            ("winter", "table"), ("orange", "window"), ("people", "garden"), ("market", "silver"),
            ("button", "river"), ("carpet", "morning"), ("travel", "yellow"), ("simple", "captain"),
            ("bottle", "street"), ("summer", "letter"), ("forest", "number"), ("copper", "evening")))])
    c["dga-ordinary-names"] = (
        "Ordinary: a host looks up 12 everyday service names.",
        {dga: "negative"},
        [lookup(20 * n, HOST, name) for n, name in enumerate((
            "www.example.com", "mail.example.com", "login.example.net", "api.example.org", "images.example.com",
            "news.harborbank.test", "calendar.northmail.test", "updates.example.net", "docs.example.org",
            "support.example.com", "static.example.net", "time.example.org"))])
    c["dga-other-languages"] = (
        "Near miss: a host looks up six long but ordinary German, Polish, Welsh and Finnish domain names.",
        {dga: "negative"},
        [lookup(20 * n, HOST, name) for n, name in enumerate((
            "rechtsschutzversicherung.test", "angstschweiss.test", "szczebrzeszyn.test", "wstrzasajace.test",
            "llanfairpwllgwyngyll.test", "lentokonesuihkuturbiini.test"))])
    c["dga-cloud-host-names"] = (
        "Ordinary look-alike: a web page loads from six machine-written host names of a hosting company.",
        {dga: "negative"},
        [lookup(2 * n, HOST, f"{encoded(n, 16, 'cloud')}.web.example.net") for n in range(6)])
    # Callback names of security testing services.
    oast = "OAST_CALLBACK"
    c["oast-lookup"] = (
        "Attack: a payload makes an internal server look up a random name under a public callback service.",
        {oast: "positive"},
        [lookup(0, SERVER, f"{encoded(1, 33, 'oast')}.oast.fun")])
    c["oast-tls-only"] = (
        "Attack: a payload makes an internal server open TLS to a random name under a public callback service; the "
        "lookup itself is not seen.",
        {oast: "positive"},
        [hello(0, SERVER, SITE, f"{encoded(2, 33, 'oast')}.oast.live")])
    c["oast-other-service"] = (
        "Attack: a payload makes an internal server look up a random name under oastify.com, the callback service "
        "another widely used testing tool has by default.",
        {oast: "positive"},
        [lookup(0, SERVER, f"{encoded(3, 30, 'oast')}.oastify.com")])
    c["oast-similar-names"] = (
        "Near miss: a host looks up names that only end in the same letters, such as a toast recipe site.",
        {oast: "negative"},
        [lookup(10 * n, HOST, name) for n, name in enumerate((
            "www.toast.fun", "coast.live", "roast.site", "boast.me", "oast.fun.example.com"))])
    c["oast-service-home-page"] = (
        "Ordinary look-alike: a person reads about a callback service and opens its own www page.",
        {oast: "negative"},
        [lookup(0, HOST, "oast.fun"), lookup(1, HOST, "www.oast.fun")])
    # TLS without a server name.
    sni = "TLS_WITHOUT_SNI"
    c["tls-implant-no-name"] = (
        "Attack: an implant opens TLS to a public address every ten minutes and sends no server name.",
        {sni: "positive"},
        [hello(600 * n, HOST, SITE, sport=50000 + n) for n in range(6)])
    c["tls-implant-borrowed-name"] = (
        "Attack: an implant opens TLS to its own public address every ten minutes and sends the name of a "
        "well-known site it has nothing to do with.",
        {sni: "positive"},
        [hello(600 * n, HOST, SITE, "www.example.com", sport=50000 + n) for n in range(6)])
    c["tls-browsing-named"] = (
        "Ordinary: a browser opens TLS to two public sites and sends each site's name.",
        {sni: "negative"},
        [hello(30 * n, HOST, (SITE, OTHER_SITE)[n % 2], ("www.example.com", "www.example.net")[n % 2],
               sport=50000 + n) for n in range(10)])
    c["tls-inside-no-name"] = (
        "Near miss: a person opens a printer's settings page at its internal address, so no server name is sent.",
        {sni: "negative"},
        [hello(5 * n, HOST, PRINTER, sport=50000 + n) for n in range(4)])
    c["tls-appliance-no-name"] = (
        "Ordinary look-alike: a television checks for updates at its maker's fixed public address once an hour and "
        "sends no server name.",
        {sni: "negative"},
        [hello(3600 * n, PRINTER, VENDOR, sport=50000 + n) for n in range(5)])
    # Name lookups that skip the resolver this network should use (192.168.1.1).
    bypass = "DNS_BYPASS"
    c["bypass-plain-dns"] = (
        "Bypass: an internal host sends its lookups straight to a public resolver instead of the configured one.",
        {bypass: "positive"},
        [lookup(10 * n, HOST, f"www{n}.example.com", "8.8.8.8") for n in range(10)])
    c["bypass-dns-over-tls"] = (
        "Bypass: an internal host opens DNS over TLS to a public resolver.",
        {bypass: "positive"},
        connect(0, HOST, "1.1.1.1", 853, True))
    c["bypass-dns-over-https-known"] = (
        "Bypass: an internal host sends its lookups over HTTPS to a well-known public resolver's address.",
        {bypass: "positive"},
        [r for n in range(5) for r in (*connect(60 * n, HOST, "1.1.1.1", 443, True, 50000 + n),
                                       hello(60 * n + 0.02, HOST, "1.1.1.1", "cloudflare-dns.com",
                                             sport=50000 + n))])
    c["bypass-dns-over-https-private"] = (
        "Bypass: malware sends its lookups over HTTPS to a resolver its authors run at an address on no list.",
        {bypass: "positive"},
        [r for n in range(5) for r in (*connect(60 * n, HOST, SITE, 443, True, 50000 + n),
                                       hello(60 * n + 0.02, HOST, SITE, "resolve.example.net",
                                             sport=50000 + n))])
    c["bypass-other-inside-resolver"] = (
        "Bypass: an internal host sends its lookups to another internal machine that is not the configured resolver.",
        {bypass: "positive"},
        [lookup(10 * n, HOST, f"www{n}.example.com", INTRUDER) for n in range(10)])
    c["bypass-configured-resolver"] = (
        "Ordinary: an internal host sends its lookups to the configured resolver, and opens HTTPS to two sites.",
        {bypass: "negative"},
        [lookup(10 * n, HOST, f"www{n}.example.com") for n in range(20)]
        + [r for n in range(4) for r in connect(5 + 20 * n, HOST, (SITE, OTHER_SITE)[n % 2], 443, True, 50000 + n)])
    c["bypass-resolver-forwards"] = (
        "Near miss: the configured resolver itself passes lookups on to a public resolver.",
        {bypass: "negative"},
        [r for n in range(10) for r in (lookup(10 * n, HOST, f"www{n}.example.com"),
                                        lookup(10 * n + 0.01, GATEWAY, f"www{n}.example.com", "8.8.8.8"))])
    c["bypass-provider-web-page"] = (
        "Ordinary look-alike: a person opens the web page that a public resolver shows at its own address.",
        {bypass: "negative"},
        [*connect(0, HOST, "1.1.1.1", 443, True), hello(0.02, HOST, "1.1.1.1", "one.one.one.one", sport=40000)])
    # One address, two hardware addresses: IPv4 (ARP) and IPv6 (neighbour discovery).
    poison, poison6 = "ARP_SPOOFING", "NDP_SPOOFING"
    routine = [arp(60 * n, GATEWAY, GATEWAY_MAC) for n in range(5)]
    c["arp-gateway-poisoned"] = (
        "Attack: another machine claims the gateway's address every two seconds while the gateway still answers "
        "for it.",
        {poison: "positive"},
        routine + [arp(245 + 2 * n, GATEWAY, INTRUDER_MAC) for n in range(30)] + [arp(270, GATEWAY, GATEWAY_MAC)])
    c["arp-poisoned-after-silence"] = (
        "Attack: the gateway has been quiet for 20 minutes when another machine claims its address and keeps it.",
        {poison: "positive"},
        routine + [arp(1440 + 2 * n, GATEWAY, INTRUDER_MAC) for n in range(30)])
    c["arp-ordinary-announcements"] = (
        "Ordinary: eight devices each answer for their own address every minute, and one probes an address before "
        "using it.",
        {poison: "negative"},
        [arp(60 * n + k, f"192.168.1.{40 + k}", mac(0x40 + k)) for n in range(6) for k in range(8)]
        + [arp(100, "0.0.0.0", mac(0x49), "192.168.1.49", 1)])
    c["arp-printer-replaced"] = (
        "Near miss: a broken printer is switched off and a new one takes over its address 40 minutes later.",
        {poison: "negative"},
        [arp(60 * n, PRINTER, PRINTER_MAC) for n in range(5)]
        + [arp(2640 + 60 * n, PRINTER, NEW_MAC) for n in range(5)])
    c["arp-quick-device-swap"] = (
        "Ordinary look-alike: a person unplugs a printer and plugs its replacement in at the same address two "
        "minutes later; the old one never returns.",
        {poison: "negative"},
        [arp(60 * n, PRINTER, PRINTER_MAC) for n in range(5)]
        + [arp(360 + 60 * n, PRINTER, NEW_MAC) for n in range(5)])
    c["ndp-gateway-poisoned"] = (
        "Attack: another machine advertises itself as the IPv6 gateway's address every two seconds while the "
        "gateway still answers for it.",
        {poison6: "positive"},
        [advert(60 * n, GATEWAY6, GATEWAY_MAC) for n in range(5)]
        + [advert(245 + 2 * n, GATEWAY6, INTRUDER_MAC, INTRUDER6) for n in range(30)]
        + [advert(270, GATEWAY6, GATEWAY_MAC)])
    c["ndp-poisoned-after-silence"] = (
        "Attack: the IPv6 gateway has been quiet for 20 minutes when another machine claims its address and keeps "
        "it.",
        {poison6: "positive"},
        [advert(60 * n, GATEWAY6, GATEWAY_MAC) for n in range(5)]
        + [advert(1440 + 2 * n, GATEWAY6, INTRUDER_MAC, INTRUDER6) for n in range(30)])
    c["ndp-ordinary-announcements"] = (
        "Ordinary: six devices each answer for their own IPv6 address every minute, and one checks that an address "
        "is free before using it.",
        {poison6: "negative"},
        [advert(60 * n + k, f"fe80::{40 + k}", mac(0x40 + k)) for n in range(6) for k in range(6)]
        + [solicit(100, "::")])
    c["ndp-printer-replaced"] = (
        "Near miss: a new printer takes over the old one's fixed IPv6 address 40 minutes after it was switched off.",
        {poison6: "negative"},
        [advert(60 * n, PRINTER6, PRINTER_MAC) for n in range(5)]
        + [advert(2640 + 60 * n, PRINTER6, NEW_MAC) for n in range(5)])
    c["ndp-quick-device-swap"] = (
        "Ordinary look-alike: a replacement printer is plugged in at the same fixed IPv6 address two minutes after "
        "the old one; the old one never returns.",
        {poison6: "negative"},
        [advert(60 * n, PRINTER6, PRINTER_MAC) for n in range(5)]
        + [advert(360 + 60 * n, PRINTER6, NEW_MAC) for n in range(5)])
    # Servers that hand out addresses. The expected server is 192.168.1.1 (and fe80::1 for IPv6).
    rogue = "ROGUE_DHCP"
    c["dhcp-second-server"] = (
        "Attack: a machine that is not the expected DHCP server answers clients under its own name.",
        {rogue: "positive"},
        [r for n in range(4) for r in lease(600 * n, GATEWAY, GATEWAY)] + lease(1900, INTRUDER, INTRUDER))
    c["dhcp-forged-server-name"] = (
        "Attack: a machine that is not the expected DHCP server answers clients, but writes the expected server's "
        "address in the server field.",
        {rogue: "positive"},
        [r for n in range(4) for r in lease(600 * n, GATEWAY, GATEWAY)] + lease(1900, INTRUDER, GATEWAY))
    c["dhcp-second-server-ipv6"] = (
        "Attack: a machine that is not the expected DHCPv6 server answers clients.",
        {rogue: "positive"},
        [row(60 * n, src, HOST6, "UDP", 547, 546, size=150, dhcp_message_type=kind)
         for n, (src, kind) in enumerate(((GATEWAY6, 2), (GATEWAY6, 7), (INTRUDER6, 2), (INTRUDER6, 7)))])
    c["dhcp-expected-server"] = (
        "Ordinary: the expected DHCP server answers clients for an hour.",
        {rogue: "negative"},
        [r for n in range(7) for r in lease(600 * n, GATEWAY, GATEWAY)])
    c["dhcp-through-a-relay"] = (
        "Near miss: another part of the network passes on the expected server's answers, so they arrive from the "
        "relay's address.",
        {rogue: "negative"},
        [r for n in range(4) for r in lease(600 * n, "192.168.2.1", GATEWAY)])
    c["dhcp-server-replaced-same-address"] = (
        "Near miss: the router that hands out addresses is replaced by a new one at the same address.",
        {rogue: "negative"},
        [*lease(0, GATEWAY, GATEWAY), arp(1, GATEWAY, GATEWAY_MAC), *lease(3000, GATEWAY, GATEWAY),
         arp(3001, GATEWAY, NEW_MAC)])
    c["dhcp-server-moved"] = (
        "Ordinary look-alike: the owner moves the DHCP service to a new server and has not added its address to the "
        "expected list yet.",
        {rogue: "negative"},
        [*lease(0, GATEWAY, GATEWAY), *lease(7200, "192.168.1.2", "192.168.1.2")])
    # Routers that advertise themselves. The expected router is fe80::1.
    ra = "ROGUE_IPV6_ROUTER"
    steady = [router(200 * n, GATEWAY6, GATEWAY_MAC) for n in range(6)]
    c["router-second-advertiser"] = (
        "Attack: a machine that is not the expected router advertises itself as one.",
        {ra: "positive"},
        steady + [router(1050 + 5 * n, INTRUDER6, INTRUDER_MAC) for n in range(5)])
    c["router-shared-connection"] = (
        "Accident the rule is also meant to catch: a laptop with connection sharing switched on advertises itself as "
        "a router.",
        {ra: "positive"},
        steady + [router(1100, HOST6, mac(0x50), 1800)])
    c["router-forged-address"] = (
        "Attack: a machine sends router advertisements from the expected router's own address and its own hardware "
        "address, telling clients the router is gone.",
        {ra: "positive", poison6: "positive"},
        steady + [router(1050 + 2 * n, GATEWAY6, INTRUDER_MAC, 0) for n in range(10)])
    c["router-expected-only"] = (
        "Ordinary: the expected router advertises itself every 200 seconds while hosts look for their neighbours.",
        {ra: "negative", poison6: "negative"},
        steady + [solicit(100 * n + 7, HOST6, mac(0x50)) for n in range(10)])
    c["router-replaced-same-address"] = (
        "Near miss: the router is replaced by a new one at the same address after 40 minutes off.",
        {ra: "negative", poison6: "negative"},
        steady + [router(3400 + 200 * n, GATEWAY6, NEW_MAC) for n in range(4)])
    c["router-backup-takes-over"] = (
        "Ordinary look-alike: the owner's backup router, which is not on the expected list yet, takes over after the "
        "first one fails.",
        {ra: "negative"},
        steady + [router(1030 + 200 * n, "fe80::2", BACKUP_MAC) for n in range(4)])
    # Domains that imitate harborbank.test or northmail.test.
    fake = "LOOKALIKE_DOMAIN"
    c["lookalike-swapped-characters"] = (
        "Attack: a person follows a link to harb0rbank.test, with a zero for the letter o.",
        {fake: "positive"}, [lookup(0, HOST, "www.harb0rbank.test")])
    c["lookalike-added-word"] = (
        "Attack: a person follows a link to harborbank-login.test.",
        {fake: "positive"}, [lookup(0, HOST, "harborbank-login.test")])
    c["lookalike-name-in-front"] = (
        "Attack: a person opens harborbank.test.account-check.example over TLS; the lookup is not seen.",
        {fake: "positive"}, [hello(0, HOST, SITE, "harborbank.test.account-check.example")])
    c["lookalike-joined-word"] = (
        "Attack: a person follows a link to harborbanklogin.test, with the extra word joined on without a hyphen.",
        {fake: "positive"}, [lookup(0, HOST, "harborbanklogin.test")])
    c["lookalike-real-names"] = (
        "Ordinary: a person uses the two protected sites themselves, and their subdomains.",
        {fake: "negative"},
        [lookup(5 * n, HOST, name) for n, name in enumerate((
            "harborbank.test", "www.harborbank.test", "login.harborbank.test", "northmail.test",
            "imap.northmail.test"))])
    c["lookalike-similar-words"] = (
        "Near miss: a person visits other businesses whose names share one word with a protected name.",
        {fake: "negative"},
        [lookup(5 * n, HOST, name) for n, name in enumerate((
            "harborhotel.test", "riverbank.test", "northtrail.test", "webmail.test"))])
    c["lookalike-real-neighbour"] = (
        "Ordinary look-alike: a person visits arborbank.test, a real and unrelated business in this example, whose "
        "name is one letter shorter.",
        {fake: "negative"}, [lookup(0, HOST, "www.arborbank.test")])
    return c


def render() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    entries = []
    for case_id, (note, labels, rows) in cases().items():
        ordered = sorted(rows, key=lambda r: (r["observed_at"], r["src_ip"], r.get("src_port") or 0))
        data = ("\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in ordered) + "\n").encode()
        name = f"{case_id}.jsonl.bz2"
        files[name] = bz2.compress(data, 9)
        entries.append({"id": case_id, "file": name, "sha256": hashlib.sha256(data).hexdigest(),
                        "records": len(ordered), "labels": dict(sorted(labels.items())), "note": note})
    manifest = {
        "schema": "megalodon-labelled-corpus-v1",
        "corpus_id": "synthetic-labelled-network-v1",
        "origin": "synthetic",
        "population": f"{len(entries)} synthetic cases for password guessing, looked-up and TLS names, resolver "
                      "bypass, address spoofing, and unexpected DHCP servers and IPv6 routers. Each rule has attacks, "
                      "ordinary look-alikes and near misses, several of them chosen to slip past it or to set it off.",
        "labelling_rules": [
            "Labels were decided from each case's written description and committed before any rule ran on the rows.",
            "positive: the case contains what the rule exists to warn about, whether or not its records show it.",
            "negative: the case is ordinary activity, or an activity another rule is named for, even when its records "
            "look the same as an attack's. Such a case counts as a false alarm if the rule fires.",
            "SLOW_BRUTE_FORCE is named for guessing paced below the fast rule, so a fast burst is negative for it.",
            "DNS_BYPASS is named for lookups that skip the configured resolver, whoever runs the other one.",
            "ROGUE_IPV6_ROUTER covers a machine that advertises itself by accident, which breaks a network the same way.",
            "A rule with no label for a case was not reviewed for that case and is counted as unlabelled.",
        ],
        "labeller": "tools/build_network_corpus.py (synthetic, written with the case descriptions)",
        "limitations": [
            "Synthetic cases chosen to exercise edges; their mix is not the mix of any real network.",
            "Rates here describe these cases only and are not population error rates.",
            "Internal addresses are RFC 1918 or link-local, hardware addresses are from the RFC 7042 documentation "
            "block, and most names are under RFC 2606 domains. 8.8.x.x addresses stand in for remote hosts. Public "
            "resolvers and callback services appear under their real names; no traffic was sent to any of them.",
            "DHCP servers, IPv6 routers and resolvers are checked against a configured list. The mode that learns "
            "them, used when no list is set, is not measured here.",
            "IOC_MATCH and DECOY_TOUCH are left out on purpose: a score would measure the owner's lists.",
        ],
        "detector_profile": {"alert_cooldown_seconds": 30, "dns_query_length": 50, "max_events_per_source_window": 4096,
                             "max_tracked_sources": 4096, "port_scan_distinct_ports": 20, "port_scan_window_seconds": 5,
                             "syn_flood_threshold": 100, "syn_flood_window_seconds": 10},
        "threat_profile": {"dns_bypass": True, "dns_names": True, "lan_integrity": True, "tls_fingerprints": True,
                           "dns_resolvers": [GATEWAY], "dhcp_servers": [GATEWAY, GATEWAY6],
                           "ipv6_routers": [GATEWAY6], "lookalike_domains": list(PROTECTED)},
        "detector_clock": "2030-01-01T00:00:00.000000Z",
        "capture_loss": {"status": "not_recorded"},
        "cases": entries,
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    files = render()
    if args.check:
        current = {p.name: p.read_bytes() for p in OUT.glob("*")} if OUT.is_dir() else {}
        if current != files:
            print("labelled-network-v1 differs from tools/build_network_corpus.py output", file=sys.stderr)
            return 1
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for stale in OUT.glob("*"):
        if stale.name not in files:
            stale.unlink()
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
