"""Bounded threat-signal rules that run beside the core specification detector.

The three core rules (SYN_FLOOD, PORT_SCAN, DNS_TUNNELING) are a published,
corpus-qualified specification and are deliberately left unchanged. This
module adds five review signals a defender expects from a network sensor:

``BRUTE_FORCE``
    Repeated connection attempts from one source to one authentication service
    (SSH, RDP, SMB, databases, mail, directory, remote management, ...).
``HOST_SWEEP``
    One source opening contact with many distinct *internal* hosts: subnet
    discovery and the first step of lateral movement.
``DATA_EXFILTRATION``
    An internal host sending a large reported byte volume to one public address.
``BEACONING``
    Connection starts from an internal host to one public service repeating at
    a near-constant interval, the classic command-and-control heartbeat.
``IOC_MATCH``
    Any source or destination that matches an operator-supplied local watchlist.
``SLOW_SCAN``
    One source trying many distinct ports on one host over a long window, paced
    below what the core ``PORT_SCAN`` rule's few seconds can see. A burst that
    rule already reports is not reported a second time.
``OAST_CALLBACK``
    A lookup of a name under a public out-of-band testing service. Scanners
    and attack payloads make a target look up a unique name there to prove
    that a blind injection, SSRF or prompt injection ran. Also a name of the
    form ARTEX 0.7.3 is called back under, on any server.
``DISTRIBUTED_SYN_FLOOD``, ``UDP_REFLECTION``, ``UDP_FLOOD``, ``SHARED_PORT_SCAN``, ``DISTRIBUTED_BRUTE_FORCE``
    One host attacked from many addresses, or flooded. These count by the host attacked, since no sender alone does
    much, and name no address to block: a sender's address can be forged, and the host is the one attacked.
``ICMP_TUNNEL``
    Pings between an internal host and one public address that carry far more than a ping does, minute after minute.

Every rule is a heuristic finding for human review, never a malware verdict.
State is bounded by each rule's own threshold plus one global LRU key cap, and
all time arithmetic uses exact integer microseconds. ``prepare`` stages state
behind a closure undo journal so that the service can roll back when the
event's audit bundle does not commit, exactly as the core detector does.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
from itertools import islice
import math
import re
from typing import Any, ClassVar

from . import domain_signals, lookalike, public_resolvers, public_suffix
from .models import DetectionResult, PacketEvent
from .rule_catalog import BY_ID, RULED_OUT_BY, THREAT_RULE_IDS


_US = 1_000_000
_MIB = 1024 * 1024
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MISSING = object()

# Fixed in code: an update to reference data can never widen these.
AUTH_SERVICES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 88: "kerberos", 110: "pop3",
    139: "netbios-ssn", 143: "imap", 389: "ldap", 445: "smb", 465: "smtps",
    587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 2222: "ssh-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 5985: "winrm", 5986: "winrm-tls", 6379: "redis", 8291: "mikrotik-winbox",
    27017: "mongodb",
}
# Service-discovery chatter that legitimately reaches many hosts.
_SWEEP_EXEMPT_UDP_PORTS = frozenset({53, 67, 68, 123, 137, 138, 546, 547, 1900, 5353, 5355})
# Public out-of-band interaction (OAST) servers: ProjectDiscovery's default public Interactsh servers, which nuclei
# and other scanners use unless pointed at a private one (github.com/projectdiscovery/interactsh, README), and the two
# domains of the public Burp Collaborator server (portswigger.net/burp/documentation/desktop/settings/project/
# collaborator). Both lists were read Jan 1 2027. Fixed in code like AUTH_SERVICES. A lookup under one of them means a
# payload made this host resolve a callback name, or that the tool itself runs here. A private server is not seen.
OAST_SUFFIXES = ("oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me",
                 "oastify.com", "burpcollaborator.net")
# ARTEX (since 0.7.3, off until set up) calls back to a server its user chooses: in DNS, under a name whose whole first
# part is `oob-` and 32 hex characters (its oob/oob.go, read Jan 2 2027). The form can be changed, so silence says little.
_CALL_HOME = re.compile(r"oob-[0-9a-f]{32}\.[^.]")
# Explicit internal address space. Python's is_private also covers the RFC
# 5737/3849 documentation ranges, which real LANs never use.
_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "169.254.0.0/16", "fc00::/7", "fe80::/10",
))
_LIMITED_BROADCAST = ipaddress.ip_address("255.255.255.255")
MAX_DECOY_PORTS = 64
# First contacts one prober's walk remembers; the oldest are forgotten first.
MAX_WALK_CONTACTS = 256
# Subdomains of one domain one host is remembered to have queried, for DNS_TUNNEL_VOLUME.
MAX_CARRIED_NAMES = 512
MAX_DECOY_ADDRESSES = 256
MAX_LATERAL_PORTS = 64
# LATERAL_NEW_EDGE severity from Good-Turing: a source's chance that its next admin-port start goes to a peer it
# never used is about N1 / n (pairs started exactly once over all its starts). A source that already made this many
# admin starts and keeps that chance below LATERAL_SURPRISE_MASS rarely reaches a new peer, so a new one stays at the
# rule's MEDIUM even though the source is an admin host; otherwise an admin host's new peer is LOW.
LATERAL_MIN_STARTS = 30
LATERAL_SURPRISE_MASS = 0.05
MAX_DHCP_SERVERS = 16
MAX_IPV6_ROUTERS = 16
MAX_DNS_RESOLVERS = 16
MAX_INTERNAL_NETWORKS = 64
# Plain DNS, DNS over TLS/QUIC, and DNS over HTTPS to a known public resolver.
_DNS_BYPASS_PORTS = frozenset({53, 853, 443})
# The replies a client acts on: DHCP OFFER and ACK, DHCPv6 ADVERTISE and REPLY.
_DHCP_REPLIES = frozenset({2, 5})
_DHCPV6_REPLIES = frozenset({2, 7})


# ---- attacks counted by the host attacked
FLOOD_SECONDS = 10
# A reply to a connection request comes within this time, or the request is judged never finished.
HANDSHAKE_US = 3 * _US
FLOOD_SOURCES = 10                      # from fewer, one of them is a SYN_FLOOD by itself
FLOOD_JUDGED = 100                      # requests followed to their end before a flood is called one
FLOOD_UNFINISHED_PERCENT = 80
MAX_HANDSHAKES = 512                    # followed at once for one port; with no room a request is counted, not judged
MAX_FLOOD_SOURCES = 256
MAX_FLOOD_PORTS = 16
MAX_FLOOD_REGULARS = 1024
# Services over UDP that answer a short question with a long answer, to whatever address the question claimed to
# come from: QOTD, CharGEN, DNS, TFTP, portmapper, NTP, NetBIOS, SNMP, CLDAP, SLP, RIP, SSDP, Apple Remote Desktop,
# WS-Discovery, mDNS, CoAP, Ubiquiti discovery, memcached.
AMPLIFIERS = frozenset({17, 19, 53, 69, 111, 123, 137, 161, 389, 427, 520, 1900, 3283, 3702, 5353, 5683, 10001, 11211})
REFLECTED_BYTES = 200                   # an ordinary NTP answer is 76 bytes, one sent to flood somebody 468
REFLECTORS = 20
ASKED_US = 30 * _US                     # a question is remembered for this half minute and the next
MAX_ASKED = 8192
MAX_UDP_SENDERS = 256
MAX_LATE_PORTS = 16                     # past this, whatever the host sends counts as a reply
UDP_REPLY_PERCENT = 1
SHARED_SCAN_US = 300 * _US
SHARED_SCAN_SOURCES = 20
MAX_SHARED_PROBES = 1024
# Sign-in services an owner uses and few others do. Mail and directory services have many users by design.
GUESSED_SERVICES = frozenset({21, 22, 23, 445, 1433, 1521, 2222, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8291, 27017})
SHARED_LOGIN_US = 600 * _US
MAX_LOGIN_NETWORKS = 1024
VISIBLE_US = 600 * _US                  # a host heard sending this lately: its answers would be seen here
PING_BYTES = 128                        # an ordinary ping is 84 to 100 bytes
PING_MINUTES = 10
PING_BUSY_MINUTES = 5
# RFC 6052's well-known NAT64 prefix: the low 32 bits are the IPv4 host. The local-use 64:ff9b:1::/48 places it
# where its operator chose, so it is not unwrapped.
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")


def _microseconds(value: datetime) -> int:
    delta = value.astimezone(timezone.utc) - _UNIX_EPOCH
    return (delta.days * 86_400 + delta.seconds) * _US + delta.microseconds


def _canonical(address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    parsed = ipaddress.ip_address(address)
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


class LabNetworks(tuple):
    """Which networks count as inside when a labelled lab case is replayed, and the one that stands in for the outside.

    Several rules look only at traffic between the inside and the internet, and a lab may not send to the internet.
    Only accuracy_receipt builds one, from a corpus that declares its lab. No configuration key, command option or
    environment variable reaches it, so a running service cannot be told that a private network is public.
    """

    outside: ipaddress.IPv4Network

    def __new__(cls, inside, outside):
        self = super().__new__(cls, inside)
        self.outside = outside
        return self


def is_internal(address: str, extra: tuple = ()) -> bool:
    """Private, link-local, unique-local or carrier-grade NAT unicast space, or one of the owner's `extra` networks
    (threat_detection.internal_networks)."""
    parsed = _canonical(address)
    if parsed.is_multicast or parsed.is_unspecified or parsed.is_loopback:
        return False
    if parsed == _LIMITED_BROADCAST:
        return False
    if type(extra) is LabNetworks and parsed in extra.outside:
        return False
    return any(parsed in network for network in (*_INTERNAL_NETWORKS, *extra)
               if network.version == parsed.version)


def is_public(address: str, extra: tuple = ()) -> bool:
    """Global unicast space, except the owner's own `extra` networks, which are internal however they are numbered."""
    parsed = _canonical(address)
    if type(extra) is LabNetworks and parsed in extra.outside:
        return True
    if any(parsed in network for network in extra if network.version == parsed.version):
        return False
    return parsed.is_global and not parsed.is_multicast


def internal_networks(values) -> tuple:
    """Parse threat_detection.internal_networks: the owner's own networks numbered outside private space."""
    if (not isinstance(values, (tuple, list)) or len(values) > MAX_INTERNAL_NETWORKS
            or not all(isinstance(v, str) for v in values)):
        raise ValueError(f"threat_detection.internal_networks must be up to {MAX_INTERNAL_NETWORKS} networks")
    networks = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError:
            raise ValueError("threat_detection.internal_networks contains an invalid network "
                             "(write it as ADDRESS/PREFIX with no host bits, such as 172.40.0.0/24)") from None
        if network.is_loopback or network.is_multicast or network.is_unspecified or network.prefixlen == 0:
            raise ValueError("threat_detection.internal_networks must be unicast networks, not the whole space")
        if network.prefixlen < (16 if network.version == 6 else 8):
            raise ValueError("threat_detection.internal_networks must be no wider than /8 (IPv4) or /16 (IPv6)")
        networks.append(network)
    if len(set(networks)) != len(networks):
        raise ValueError("threat_detection.internal_networks must be distinct")
    return tuple(networks)


def registrable_domain(name: str) -> str | None:
    """A PSL registrant boundary, or None for a bare public suffix. Never a trust verdict."""
    return public_suffix.registrable_domain(name)


def _churn_exempt(name: str) -> bool:
    # Reverse lookups, local service discovery and CDNs generate many names by design.
    if name.endswith((".local", ".arpa", ".lan", ".internal")):
        return True
    return any(name == s or name.endswith("." + s) for s in domain_signals.GENERATED_SUFFIXES)


def _new_chars(child: str, seen) -> int:
    """Characters of `child` not shared, as a common prefix plus a common suffix, with its closest seen sibling."""
    shared = 0
    for other in seen:
        limit = min(len(child), len(other))
        prefix = 0
        while prefix < limit and child[prefix] == other[prefix]:
            prefix += 1
        suffix = 0
        while suffix < limit - prefix and child[-1 - suffix] == other[-1 - suffix]:
            suffix += 1
        shared = max(shared, prefix + suffix)
    return len(child) - shared


def oast_service(name: str) -> str | None:
    """The public out-of-band testing service a name is a callback under, or None (the bare service is not)."""
    for service in OAST_SUFFIXES:
        if name.endswith("." + service):
            return service
    return None


def calls_home(name: str) -> bool:
    """Whether a looked-up name has the form ARTEX gives the names it is called back under, on whatever server."""
    return _CALL_HOME.match(name.strip().lower()) is not None


# Remote-administration services LATERAL_NEW_EDGE names; other listed ports read "remote administration".
_LATERAL_SERVICES = {
    22: "SSH", 135: "RPC endpoint mapper", 139: "NetBIOS session (SMB)", 445: "SMB", 3389: "RDP",
    5900: "VNC", 5985: "WinRM", 5986: "WinRM over TLS",
}


def _connection_start(event: PacketEvent) -> bool:
    """A TCP connection-attempt candidate: SYN without ACK, or a flagless flow record."""
    if event.protocol != "TCP":
        return False
    flags = event.tcp_flags
    return not flags or ("SYN" in flags and "ACK" not in flags)


def _port_probe(event: PacketEvent) -> bool:
    """What the core PORT_SCAN rule counts: TCP to a port, without ACK or RST (SYN, FIN, Xmas, flagless)."""
    return (event.protocol == "TCP" and event.dst_port is not None
            and not event.tcp_flags.intersection({"ACK", "RST"}))


def _densest(times: list[int], width: int) -> int:
    """The most of the ascending `times` that any span of `width` holds."""
    most = first = 0
    for last, moment in enumerate(times):
        while moment - times[first] > width:
            first += 1
        most = max(most, last - first + 1)
    return most


def _densest_ports(items: list[tuple[int, int]], width: int) -> int:
    """The most distinct ports that any span of `width` holds, over ascending (time, port) pairs."""
    most = first = 0
    held: dict[int, int] = {}
    for moment, port in items:
        held[port] = held.get(port, 0) + 1
        while moment - items[first][0] > width:
            old = items[first][1]
            held[old] -= 1
            if not held[old]:
                del held[old]
            first += 1
        most = max(most, len(held))
    return most


@dataclass
class _Port:
    """Connection requests to one port of one host, while there are many."""
    counts: deque = field(default_factory=deque)            # (second, requests, judged, never finished, answered)
    # (source, its port) -> (when, how it ended so far).
    followed: OrderedDict = field(default_factory=OrderedDict)
    sources: OrderedDict = field(default_factory=OrderedDict)
    # When it was last crowded, half way to a flood, and the sources that then sent more than a request: real clients,
    # or guessers, that the other rules go on reviewing.
    crowded: int | None = None
    regulars: OrderedDict = field(default_factory=OrderedDict)
    flooded: int | None = None                              # when it was last under a flood


@dataclass
class _Victim:
    """What is sent to one host by everybody together. Every table in it has a fixed limit."""
    last: int
    spoke: int | None = None                                # when the capture last saw it send anything
    requests: deque = field(default_factory=deque)          # (second, connection requests), to every port
    ports: dict[int, _Port] = field(default_factory=dict)
    reflected: deque = field(default_factory=deque)         # (second, packets, bytes)
    reflectors: OrderedDict = field(default_factory=OrderedDict)
    reflecting: int | None = None
    slot: int | None = None                                 # the present ten seconds, for UDP
    udp: dict[str, tuple[int, int]] = field(default_factory=dict)       # sender -> (packets from it, packets to it)
    udp_all: tuple[int, int] = (0, 0)
    late_ports: frozenset[int] = frozenset()                # ports that senders beyond `udp` sent to
    probes: OrderedDict = field(default_factory=OrderedDict)            # port -> (when, who asked first, how it ended)
    logins: dict[int, OrderedDict] = field(default_factory=dict)        # sign-in port -> networks


@dataclass(frozen=True)
class ThreatDetectionSettings:
    enabled: bool = True
    brute_force_window_seconds: int = 60
    brute_force_attempts: int = 15
    # SLOW_BRUTE_FORCE: Page's CUSUM form of Wald's sequential probability ratio test on connection starts to one
    # host's authentication service, Poisson rate `normal` against `attack` per hour. Each start adds
    # ln(attack/normal) nats, each second drains (attack - normal)/3600, and the sum is reported at `threshold`.
    # At 6 against 60 an hour and 20 nats: one try a minute is reported after about 15, one every two minutes after
    # about 40, and one every 2.5 minutes or slower never adds up.
    slow_brute_force_normal_per_hour: int = 6
    slow_brute_force_attack_per_hour: int = 60
    slow_brute_force_threshold: int = 20
    host_sweep_window_seconds: int = 15
    host_sweep_distinct_hosts: int = 24
    # SLOW_SCAN: distinct ports one source tries on one host, counted over a
    # window long enough to hold a scan paced below PORT_SCAN's few seconds.
    slow_scan_window_seconds: int = 1800
    slow_scan_distinct_ports: int = 40
    exfiltration_window_seconds: int = 300
    exfiltration_threshold_mib: int = 100
    # SLOW_EXFILTRATION: a CUSUM (leaky bucket) of reported bytes from one internal
    # host to one public address. Each second drains the allowance; what is sent
    # above it accumulates until the excess reaches the threshold, however slowly.
    slow_exfiltration_allowance_kib: int = 128
    slow_exfiltration_threshold_mib: int = 512
    # SEQUENTIAL_SCAN: a threshold random walk over first contacts. A refused or
    # unanswered contact steps up, an answered one steps down (floored at zero);
    # the walk reports at `scan_walk_threshold` net failed contacts.
    scan_walk_threshold: int = 8
    scan_walk_reply_seconds: int = 5
    scan_walk_idle_seconds: int = 21600
    # LATERAL_NEW_EDGE: after a learning period, the first connection start from
    # one internal host to another on a remote-administration port (SSH, RPC,
    # SMB, RDP, VNC, WinRM) that this detector has not seen before.
    lateral_learning_hours: int = 24
    # On start, the service relearns admin-port pairs (and the learning clock) from
    # the audit store's last this-many days of events, so a restart does not
    # forget them. 0 starts from an empty memory, as before Dec 17 2026.
    lateral_history_days: int = 30
    lateral_ports: tuple[int, ...] = (22, 135, 139, 445, 3389, 5900, 5985, 5986)
    beacon_min_intervals: int = 8
    beacon_min_interval_seconds: int = 5
    beacon_max_interval_seconds: int = 3600
    beacon_jitter_percent: int = 10
    alert_cooldown_seconds: int = 600
    max_tracked_keys: int = 8192
    watchlist_path: str = ""
    watchlist_severity: str = "HIGH"
    # Tripwires: ports no real service on this network uses, and unassigned
    # internal addresses. Any contact is a near-certain sign of scanning.
    decoy_ports: tuple[int, ...] = ()
    decoy_addresses: tuple[str, ...] = ()
    # Opt-in: read DNS query names from capture. Off by default because names
    # are a record of every site visited; only a flagged domain is retained.
    dns_names: bool = False
    dns_churn_window_seconds: int = 60
    dns_churn_distinct_subdomains: int = 30
    # A subdomain counts toward churn only when at least this many of its characters
    # are new: not shared as a prefix or suffix with a subdomain already counted.
    # Tunnels put fresh encoded data in every name; a busy page asks for static1,
    # static2 ... img35, which differ by a digit or two. 0 counts every subdomain.
    dns_churn_min_new_chars: int = 8
    # DNS_TUNNEL_VOLUME: a CUSUM of the information new subdomain names of one
    # domain could carry (characters x Shannon bits per character), drained by
    # an allowance per second, for tunnels paced below the churn window.
    dns_volume_allowance_bits: int = 2
    dns_volume_threshold_kib: int = 16
    # DIRECT_IP_CONNECT (with dns_names): an internal host that uses visible DNS
    # opens TCP to a public address no DNS answer seen here has named. Learning
    # lasts this long after the first answer, for addresses looked up earlier;
    # the host must have sent a DNS query within direct_ip_query_seconds.
    direct_ip_learning_seconds: int = 3600
    direct_ip_query_seconds: int = 3600
    # LOOKALIKE_DOMAIN (with dns_names or tls_fingerprints): the domains worth imitating here (your own, your
    # bank, your mail provider). A looked-up name that imitates one by homoglyphs, a one-letter typo, a hyphenated
    # word, another suffix or by spelling it in front of another domain is reported. Empty: off.
    lookalike_domains: tuple[str, ...] = ()
    # Opt-in: read TLS ClientHello JA3/JA4 fingerprints and server names (SNI)
    # from capture. Off by default: server names are a record of sites visited.
    tls_fingerprints: bool = False
    # Opt-in: read ARP sender bindings and DHCP reply server identities from
    # capture, for ARP_SPOOFING and ROGUE_DHCP. Off by default: DHCP options
    # lie past the metadata-only snapshot, so whole packets are captured.
    lan_integrity: bool = False
    arp_rebind_seconds: int = 300
    dhcp_window_seconds: int = 3600
    # The DHCP servers this network should have. Empty: learn them, and flag
    # a second server answering within dhcp_window_seconds. Each address
    # family is checked on its own: DHCPv6 servers are listed by the address
    # their replies come from, usually a link-local fe80:: address. With a
    # list, the address a DHCP reply came from must be on it too, so a DHCP
    # relay is reported until its address is added here.
    dhcp_servers: tuple[str, ...] = ()
    # The same opt-in covers IPv6: neighbour-discovery bindings (NDP_SPOOFING,
    # within arp_rebind_seconds) and router advertisements (ROGUE_IPV6_ROUTER).
    # The routers this network should have, by their link-local address.
    # Empty: learn them, and flag a second router within router_window_seconds.
    # A listed router that returns with another hardware address within
    # router_window_seconds is flagged too, unless NDP_SPOOFING already did.
    ipv6_routers: tuple[str, ...] = ()
    router_window_seconds: int = 3600
    # Opt-in: flag name resolution that skips this network's resolvers
    # (DNS_BYPASS): plain DNS or DNS over TLS/QUIC to an outside server, and
    # DNS over HTTPS to a well-known public resolver. Uses addresses and ports
    # only; with tls_fingerprints on, DoH host names are recognized too.
    dns_bypass: bool = False
    # The resolvers hosts here should use. Empty: any internal resolver is
    # fine and only public ones are flagged. Listed resolvers may forward
    # upstream without being flagged themselves.
    dns_resolvers: tuple[str, ...] = ()
    # The owner's own networks that are numbered outside private space (10/8, 172.16/12, 192.168/16, 100.64/10,
    # link-local, fc00::/7), such as a lab on 172.40.0.0/24 or a site on public addresses it owns. Hosts there
    # count as internal and never as public: the beacon, upload, lateral-movement and direct-address rules
    # otherwise skip them, or treat them as outside destinations.
    internal_networks: tuple[str, ...] = ()
    # Attacks shared between many addresses, and floods, counted by the host attacked. DISTRIBUTED_SYN_FLOOD:
    # connection requests to one port in 10 seconds, most of them never finished. UDP_REFLECTION: large answers
    # nobody asked for in 10 seconds. UDP_FLOOD: packets from one address in 10 seconds with almost no reply (five
    # times as many from many addresses). SHARED_PORT_SCAN: different ports that did not answer, in 5 minutes.
    # DISTRIBUTED_BRUTE_FORCE: networks that opened one sign-in service in 10 minutes. ICMP_TUNNEL: what pings to
    # or from one public address carry beyond an ordinary ping in 10 minutes, or how many pings each way.
    distributed_syn_flood_requests: int = 1000
    udp_reflection_packets: int = 500
    udp_flood_packets: int = 2000
    shared_scan_distinct_ports: int = 100
    distributed_brute_force_networks: int = 60
    icmp_tunnel_kib: int = 1024
    icmp_tunnel_pings: int = 2400

    def __post_init__(self) -> None:
        self._validate_decoys()
        ports = self.lateral_ports
        if (not isinstance(ports, tuple) or len(ports) > MAX_LATERAL_PORTS
                or any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535 for p in ports)
                or len(set(ports)) != len(ports)):
            raise ValueError(
                f"threat_detection.lateral_ports must be up to {MAX_LATERAL_PORTS} distinct ports 1-65535"
            )
        servers = self.dhcp_servers
        if (not isinstance(servers, tuple) or len(servers) > MAX_DHCP_SERVERS
                or not all(isinstance(s, str) for s in servers)):
            raise ValueError(f"threat_detection.dhcp_servers must be up to {MAX_DHCP_SERVERS} addresses")
        try:
            canonical = tuple(str(_canonical(s)) for s in servers)
        except ValueError:
            raise ValueError("threat_detection.dhcp_servers contains an invalid address") from None
        if len(set(canonical)) != len(canonical):
            raise ValueError("threat_detection.dhcp_servers must be distinct")
        object.__setattr__(self, "dhcp_servers", canonical)
        routers = self.ipv6_routers
        if (not isinstance(routers, tuple) or len(routers) > MAX_IPV6_ROUTERS
                or not all(isinstance(r, str) for r in routers)):
            raise ValueError(f"threat_detection.ipv6_routers must be up to {MAX_IPV6_ROUTERS} addresses")
        try:
            canonical = tuple(_canonical(r) for r in routers)
        except ValueError:
            raise ValueError("threat_detection.ipv6_routers contains an invalid address") from None
        if any(r.version != 6 for r in canonical):
            raise ValueError("threat_detection.ipv6_routers must be IPv6 addresses")
        if len(set(canonical)) != len(canonical):
            raise ValueError("threat_detection.ipv6_routers must be distinct")
        object.__setattr__(self, "ipv6_routers", tuple(str(r) for r in canonical))
        resolvers = self.dns_resolvers
        if (not isinstance(resolvers, tuple) or len(resolvers) > MAX_DNS_RESOLVERS
                or not all(isinstance(r, str) for r in resolvers)):
            raise ValueError(f"threat_detection.dns_resolvers must be up to {MAX_DNS_RESOLVERS} addresses")
        try:
            canonical_resolvers = tuple(str(_canonical(r)) for r in resolvers)
        except ValueError:
            raise ValueError("threat_detection.dns_resolvers contains an invalid address") from None
        if len(set(canonical_resolvers)) != len(canonical_resolvers):
            raise ValueError("threat_detection.dns_resolvers must be distinct")
        object.__setattr__(self, "dns_resolvers", canonical_resolvers)
        object.__setattr__(self, "internal_networks",
                           tuple(str(n) for n in internal_networks(self.internal_networks)))
        if self.watchlist_severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError(
                "threat_detection.watchlist_severity must be LOW, MEDIUM, HIGH or CRITICAL"
            )
        for name, minimum, maximum in (
            ("brute_force_window_seconds", 1, 3600),
            ("brute_force_attempts", 2, 4096),
            ("slow_brute_force_normal_per_hour", 1, 3600),
            ("slow_brute_force_attack_per_hour", 2, 36000),
            ("slow_brute_force_threshold", 1, 1000),
            ("host_sweep_window_seconds", 1, 3600),
            ("host_sweep_distinct_hosts", 2, 4096),
            ("slow_scan_window_seconds", 60, 86400),
            ("slow_scan_distinct_ports", 2, 4096),
            ("exfiltration_window_seconds", 1, 3600),
            ("exfiltration_threshold_mib", 1, 65536),
            ("slow_exfiltration_allowance_kib", 1, 1_048_576),
            ("slow_exfiltration_threshold_mib", 1, 1_048_576),
            ("scan_walk_threshold", 3, 256),
            ("scan_walk_reply_seconds", 1, 60),
            ("scan_walk_idle_seconds", 300, 604800),
            ("lateral_learning_hours", 1, 720),
            ("lateral_history_days", 0, 365),
            ("direct_ip_learning_seconds", 60, 604800),
            ("direct_ip_query_seconds", 60, 86400),
            ("beacon_min_intervals", 3, 256),
            ("beacon_min_interval_seconds", 1, 3600),
            ("beacon_max_interval_seconds", 1, 3600),
            ("beacon_jitter_percent", 0, 50),
            ("alert_cooldown_seconds", 0, 86400),
            ("max_tracked_keys", 16, 1_048_576),
            ("dns_churn_window_seconds", 1, 3600),
            ("dns_churn_distinct_subdomains", 2, 4096),
            ("dns_churn_min_new_chars", 0, 253),
            ("dns_volume_allowance_bits", 0, 1_048_576),
            ("dns_volume_threshold_kib", 1, 65536),
            ("arp_rebind_seconds", 10, 86400),
            ("dhcp_window_seconds", 60, 86400),
            ("router_window_seconds", 60, 86400),
            ("distributed_syn_flood_requests", 100, 10_000_000),
            ("udp_reflection_packets", 50, 10_000_000),
            ("udp_flood_packets", 100, 10_000_000),
            ("shared_scan_distinct_ports", 20, 1000),
            ("distributed_brute_force_networks", 10, 1000),
            ("icmp_tunnel_kib", 16, 1_048_576),
            ("icmp_tunnel_pings", 600, 1_000_000),
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"threat_detection.{name} must be an integer")
            if not minimum <= value <= maximum:
                raise ValueError(
                    f"threat_detection.{name} must be between {minimum} and {maximum}"
                )
        if self.slow_brute_force_attack_per_hour <= self.slow_brute_force_normal_per_hour:
            raise ValueError("threat_detection.slow_brute_force_attack_per_hour must exceed "
                             "slow_brute_force_normal_per_hour")
        if self.beacon_min_interval_seconds > self.beacon_max_interval_seconds:
            raise ValueError(
                "threat_detection.beacon_min_interval_seconds must not exceed "
                "beacon_max_interval_seconds"
            )
        if not isinstance(self.enabled, bool):
            raise ValueError("threat_detection.enabled must be a boolean")
        object.__setattr__(self, "lookalike_domains", lookalike.protected_domains(self.lookalike_domains))
        if not isinstance(self.dns_names, bool):
            raise ValueError("threat_detection.dns_names must be a boolean")
        if not isinstance(self.tls_fingerprints, bool):
            raise ValueError("threat_detection.tls_fingerprints must be a boolean")
        if not isinstance(self.lan_integrity, bool):
            raise ValueError("threat_detection.lan_integrity must be a boolean")
        if not isinstance(self.dns_bypass, bool):
            raise ValueError("threat_detection.dns_bypass must be a boolean")
        if not isinstance(self.watchlist_path, str) or len(self.watchlist_path) > 1024:
            raise ValueError("threat_detection.watchlist_path must be text")

    def _validate_decoys(self) -> None:
        ports = self.decoy_ports
        if (not isinstance(ports, tuple) or len(ports) > MAX_DECOY_PORTS
                or any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535
                       for p in ports)
                or len(set(ports)) != len(ports)):
            raise ValueError(
                f"threat_detection.decoy_ports must be up to {MAX_DECOY_PORTS} distinct ports 1-65535"
            )
        addresses = self.decoy_addresses
        if (not isinstance(addresses, tuple) or len(addresses) > MAX_DECOY_ADDRESSES
                or not all(isinstance(a, str) for a in addresses)):
            raise ValueError(
                f"threat_detection.decoy_addresses must be up to {MAX_DECOY_ADDRESSES} addresses"
            )
        canonical = []
        for text in addresses:
            try:
                parsed = _canonical(text)
            except ValueError:
                raise ValueError("threat_detection.decoy_addresses contains an invalid address") from None
            if (parsed.is_multicast or parsed.is_unspecified or parsed.is_loopback
                    or parsed == _LIMITED_BROADCAST):
                raise ValueError(
                    "threat_detection.decoy_addresses must be unicast, non-loopback addresses"
                )
            canonical.append(str(parsed))
        if len(set(canonical)) != len(canonical):
            raise ValueError("threat_detection.decoy_addresses must be distinct")
        object.__setattr__(self, "decoy_addresses", tuple(canonical))


class _Journal:
    """Inverse operations recorded while staging; replayed in reverse on rollback."""

    def __init__(self) -> None:
        self.undo: list[Callable[[], None]] = []

    def rollback(self) -> None:
        while self.undo:
            self.undo.pop()()

    # -- primitive mutations, each registering its exact inverse -----------
    def get_or_create(self, mapping: dict, key: Any, factory: Callable[[], Any]) -> Any:
        if key in mapping:
            return mapping[key]
        value = factory()
        mapping[key] = value
        self.undo.append(lambda: mapping.pop(key, None))
        return value

    def append(self, window: deque, item: Any) -> None:
        window.append(item)
        self.undo.append(window.pop)

    def popleft(self, window: deque) -> Any:
        item = window.popleft()
        self.undo.append(lambda: window.appendleft(item))
        return item

    def set_item(self, mapping: dict, key: Any, value: Any) -> None:
        previous = mapping.get(key, _MISSING)
        mapping[key] = value
        if previous is _MISSING:
            self.undo.append(lambda: mapping.pop(key, None))
        else:
            self.undo.append(lambda: mapping.__setitem__(key, previous))

    def set_field(self, target: Any, name: str, value: Any) -> None:
        previous = getattr(target, name)
        setattr(target, name, value)
        self.undo.append(lambda: setattr(target, name, previous))

    def drop(self, mapping: dict, key: Any) -> Any:
        """Remove one key of a plain dict, whose order says nothing."""
        value = mapping.pop(key)
        self.undo.append(lambda: mapping.__setitem__(key, value))
        return value

    def drop_first(self, mapping: OrderedDict) -> Any:
        key, value = mapping.popitem(last=False)

        def restore() -> None:
            mapping[key] = value
            mapping.move_to_end(key, last=False)

        self.undo.append(restore)
        return value

    def count(self, buckets: deque, step: int, amounts: tuple[int, ...], width: int) -> None:
        """Add `amounts` to the bucket of `step`, the newest of `width` steps kept."""
        if buckets and buckets[-1][0] >= step:
            previous = buckets[-1]
            buckets[-1] = (previous[0], *(a + b for a, b in zip(previous[1:], amounts, strict=True)))
            self.undo.append(lambda: buckets.__setitem__(-1, previous))
        else:
            self.append(buckets, (step, *amounts))
        while buckets[0][0] <= buckets[-1][0] - width:
            self.popleft(buckets)

    def admit(self, table: OrderedDict, key: Any, value: tuple, window: int, limit: int) -> bool:
        """Remember `key` from its first sight in a window, `value[0]` being when, if there is room."""
        while table and next(iter(table.values()))[0] < value[0] - window:
            self.drop_first(table)
        if key in table or len(table) >= limit:
            return False
        self.set_item(table, key, value)
        return True

    def snapshot_ordered(self, mapping: OrderedDict) -> None:
        """For small threshold-bounded ordered maps, restore the whole order."""
        saved = list(mapping.items())

        def restore() -> None:
            mapping.clear()
            mapping.update(saved)

        self.undo.append(restore)


@dataclass
class PreparedThreatDetection:
    detector: "ThreatDetector"
    token: object
    results: tuple[DetectionResult, ...]
    journal: _Journal
    touched: tuple[tuple[str, Any], ...]
    _resolved: bool = field(default=False)

    def _check(self) -> None:
        pending = self.detector._pending
        if pending is None or pending[0] is not self.token:
            raise RuntimeError("threat detector preparation token mismatch")

    def commit(self) -> None:
        if self._resolved:
            return
        self._check()
        for item in self.touched:
            self.detector._touch(item)
        self.detector._pending = None
        self._resolved = True

    def rollback(self) -> None:
        if self._resolved:
            return
        self._check()
        self.journal.rollback()
        self.detector._pending = None
        self._resolved = True


class ThreatDetector:
    """Single-threaded; the service serializes prepare and resolve."""

    def __init__(
        self,
        settings: ThreatDetectionSettings | None = None,
        allowlist: tuple[ipaddress._BaseNetwork, ...] = (),
        watchlist: "Watchlist | None" = None,
        *,
        fast_scan: tuple[int, int] = (5, 20),
        lab_networks: LabNetworks | None = None,
    ) -> None:
        self.settings = settings or ThreatDetectionSettings()
        if self.settings.enabled and (self.settings.dns_names or self.settings.tls_fingerprints):
            public_suffix.load()         # refuse a selected name-review path with unqualified packaged data
        self.allowlist = allowlist
        self.watchlist = watchlist
        # The core PORT_SCAN rule's (window seconds, distinct ports): what it reports, SLOW_SCAN leaves to it.
        self._fast_window = fast_scan[0] * _US
        self._fast_ports = fast_scan[1]
        self._decoy_ports = frozenset(self.settings.decoy_ports)
        self._decoy_addresses = frozenset(self.settings.decoy_addresses)
        self._lateral_ports = frozenset(self.settings.lateral_ports)
        # rule-scoped state maps; every key is also tracked in one LRU.
        self.brute: dict[tuple[str, str, int], deque[int]] = {}
        self.sweep: dict[str, OrderedDict[str, int]] = {}
        # (source, destination) -> port -> when it was last tried.
        self.slow: dict[tuple[str, str], OrderedDict[int, int]] = {}
        self.exfil: dict[tuple[str, str], deque[list[int]]] = {}
        self.exfil_totals: dict[tuple[str, str], int] = {}
        # (source, destination) -> (excess bytes, last time, run start, bytes sent in the run).
        self.trickle: dict[tuple[str, str], tuple[int, int, int, int]] = {}
        # (source, host, auth port) -> (log-likelihood sum in nats, last start, run start, starts in the run).
        self.guess: dict[tuple[str, str, int], tuple[float, int, int, int]] = {}
        # Prober -> (target, port) -> (first contact time, outcome, prober's port); prober -> walk tally.
        self.walk: dict[str, OrderedDict[tuple[str, int], tuple[int, str, int | None]]] = {}
        self.walk_score: dict[str, tuple[int, int, int, int, int]] = {}
        # Address -> when the capture last saw it send TCP: whether its replies are visible.
        self.speakers: dict[str, int] = {}
        # (source, destination, port) -> last connection start on a remote-administration port;
        # source -> last such start it made; "since" -> when this detector began learning those edges.
        self.edges: dict[tuple[str, str, int], int] = {}
        self.admins: dict[str, int] = {}
        # (source, destination, port) -> admin-port starts counted for the pair; absent for a pair relearned
        # from history without a count (left out of the Good-Turing estimate).
        self.edge_starts: dict[tuple[str, str, int], int] = {}
        self.lateral_clock: dict[str, int] = {}
        # Address -> when a DNS answer last named it; host -> its last DNS query; "since"/"last" -> answers seen.
        self.answered: dict[str, int] = {}
        self.queriers: dict[str, int] = {}
        self.answer_clock: dict[str, int] = {}
        self.beacon: dict[tuple[str, str, int], deque[int]] = {}
        self.churn: dict[tuple[str, str], OrderedDict[str, int]] = {}
        # (source, domain) -> subdomains seen lately; -> (bits above allowance, last time, run start, names).
        self.carried: dict[tuple[str, str], OrderedDict[str, None]] = {}
        self.carried_bits: dict[tuple[str, str], tuple[int, int, int, int]] = {}
        # IPv4 address -> (sender MAC, last seen); DHCP server -> last reply seen.
        self.arp: dict[str, tuple[str, int]] = {}
        self.dhcp: OrderedDict[str, int] = OrderedDict()
        self._dhcp_servers = frozenset(self.settings.dhcp_servers)
        # IPv6 address -> (claimed MAC, last seen); router -> last advertisement seen.
        self.nd: dict[str, tuple[str, int]] = {}
        self.routers: OrderedDict[str, int] = OrderedDict()
        self._ipv6_routers = frozenset(self.settings.ipv6_routers)
        # Listed router -> (advertised MAC, last seen); -> (the two MACs NDP_SPOOFING last reported for it, when).
        # Both hold listed routers only, so MAX_IPV6_ROUTERS bounds them and a flood cannot push one out.
        self.router_macs: dict[str, tuple[str, int]] = {}
        self.router_rebinds: dict[str, tuple[frozenset[str], int]] = {}
        self._dns_resolvers = frozenset(self.settings.dns_resolvers)
        self._internal_networks = (internal_networks(self.settings.internal_networks) if lab_networks is None
                                   else lab_networks)
        # Host -> what everybody sends it; (host, server, service) -> the half minute it asked in; (internal, public) -> pings.
        self.victims: dict[str, _Victim] = {}
        self.asked: dict[tuple[str, str, int], int] = {}
        self.asked_slot = 0
        self.pings: dict[tuple[str, str], deque] = {}
        # When this capture last held any TCP packet but a request: without one, no request is seen to finish.
        self.last_emitted: dict[tuple[str, Any], int] = {}
        self.lru: OrderedDict[tuple[str, Any], None] = OrderedDict()
        # (token, journal) while a preparation is unresolved.
        self._pending: tuple[object, _Journal] | None = None

    def __deepcopy__(self, memo):
        """Copy mutable state only; settings, allowlist and watchlist are immutable
        and may be large (a watchlist holds up to 200 000 indicators)."""
        if self._pending is not None:
            raise RuntimeError("cannot copy a threat detector with a pending preparation")
        clone = ThreatDetector.__new__(ThreatDetector)
        for name, value in self.__dict__.items():
            if name in {"settings", "allowlist", "watchlist", "_decoy_ports", "_decoy_addresses", "_lateral_ports",
                        "_dhcp_servers", "_ipv6_routers", "_dns_resolvers", "_internal_networks"}:
                setattr(clone, name, value)
            else:
                setattr(clone, name, deepcopy(value, memo))
        return clone

    # ------------------------------------------------------------------ API
    def learn_lateral_history(self, earliest: datetime | None, edges) -> int:
        """Relearn admin-port pairs from stored history before any live event; returns pairs learned.

        `earliest` is the oldest stored event read (it restarts the learning clock there); `edges` holds
        (source, destination, port, last start) rows. Rows that are not internal pairs on a listed port are
        skipped, as the live rule would skip them. Learned pairs share the tracked-key limit, oldest first."""
        if self._pending is not None:
            raise RuntimeError("cannot relearn history with a pending preparation")
        if not self.settings.enabled or earliest is None:
            return 0
        rows = []
        for row in edges:
            try:
                raw_src, raw_dst, port, last = row[:4]
                starts = row[4] if len(row) > 4 else None
                src, dst = str(_canonical(raw_src)), str(_canonical(raw_dst))
                when = _microseconds(last)
            except (TypeError, ValueError, AttributeError):
                continue
            if (port not in self._lateral_ports or src == dst or not is_internal(src, self._internal_networks) or not is_internal(dst, self._internal_networks)
                    or dst in self._decoy_addresses or port in self._decoy_ports):
                continue
            if type(starts) is not int or starts < 1:
                starts = None
            rows.append((when, src, dst, port, starts))
        rows.sort(key=lambda row: row[:4])
        clock = _microseconds(earliest)
        self.lateral_clock["since"] = min(clock, self.lateral_clock.get("since", clock))
        for when, src, dst, port, starts in rows:
            key = (src, dst, port)
            if starts is None:
                self.edge_starts.pop(key, None)
            elif key not in self.edges or key in self.edge_starts:
                self.edge_starts[key] = self.edge_starts.get(key, 0) + starts
            self.edges[key] = max(when, self.edges.get(key, when))
            self.admins[src] = max(when, self.admins.get(src, when))
            self._touch(("edge", key))
            self._touch(("admin", src))
        return sum(1 for _, src, dst, port, _ in rows if (src, dst, port) in self.edges)

    def analyze(self, event: PacketEvent) -> list[DetectionResult]:
        prepared = self.prepare(event)
        prepared.commit()
        return list(prepared.results)

    def prepare(self, event: PacketEvent) -> PreparedThreatDetection:
        if self._pending is not None:
            raise RuntimeError("threat detector preparation already pending")
        token = object()
        journal = _Journal()
        touched: list[tuple[str, Any]] = []
        results: list[DetectionResult] = []
        self._pending = (token, journal)
        try:
            if self.settings.enabled:
                now = _microseconds(event.observed_at)
                src = str(_canonical(event.src_ip))
                dst = str(_canonical(event.dst_ip))
                rules = [self._decoy, self._ioc, self._brute_force, self._slow_brute_force, self._host_sweep,
                         self._slow_scan, self._scan_walk, self._exfiltration, self._slow_exfiltration,
                         self._beaconing, self._lateral_edge]
                if event.arp_opcode is None:
                    if self._flooding(event, src, dst, now):
                        # One more request of a flood: a table entry for each forged sender would push out what is
                        # remembered of everybody else, and hide a break-in behind the flood.
                        rules = [self._decoy, self._ioc]
                    rules += self._shared_rules(event, src, dst, now, journal, touched)
                if event.arp_opcode is not None:
                    # An ARP frame is not traffic between hosts: only binding
                    # checks, and decoys for ARP scans of unassigned addresses.
                    rules = [self._arp_spoofing] if self.settings.lan_integrity else []
                    if event.arp_opcode == 1:
                        rules.append(self._decoy)
                elif self.settings.lan_integrity and _is_dhcp_reply(event):
                    rules.append(self._rogue_dhcp)
                elif self.settings.lan_integrity and event.nd_type is not None:
                    rules.append(self._ndp_spoofing)
                    if event.nd_type == 134:
                        rules.append(self._rogue_router)
                if self.settings.dns_names:
                    rules.append(self._direct_ip)
                if self.settings.dns_names and event.dns_query_name:
                    rules += [self._domain_ioc, self._generated_domain, self._dns_churn, self._dns_volume,
                              self._oast_lookup, self._lookalike_lookup]
                if self.settings.tls_fingerprints and event.is_client_hello:
                    rules += [self._tls_ioc, self._sni_ioc, self._sni_generated,
                              self._tls_without_sni, self._oast_sni, self._lookalike_sni]
                # Scapy capture labels a port-53 packet with a DNS layer "DNS".
                if (self.settings.dns_bypass and event.protocol in {"TCP", "UDP", "DNS"}
                        and event.dst_port in _DNS_BYPASS_PORTS):
                    rules.append(self._dns_bypass)
                for rule in rules:
                    found = rule(event, src, dst, now, journal, touched)
                    if found is not None:
                        results.append(found)
            return PreparedThreatDetection(
                self, token, tuple(results), journal, tuple(touched)
            )
        except BaseException:
            journal.rollback()
            self._pending = None
            raise

    def rollback_pending(self) -> bool:
        """Unwind a preparation whose handle the caller lost (e.g. an interrupt)."""
        if self._pending is None:
            return False
        _, journal = self._pending
        journal.rollback()
        self._pending = None
        return True

    # ---------------------------------------------------------------- rules
    def _decoy(self, event, src, dst, now, journal, touched):
        if dst in self._decoy_addresses and src != dst:
            kind, decoy = "address", dst
        elif (event.dst_port in self._decoy_ports and src not in self._decoy_addresses
              and (event.protocol == "UDP" or _connection_start(event))):
            kind, decoy = "port", str(event.dst_port)
        else:
            return None
        key = ("DECOY_TOUCH", (src, kind, decoy))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        target = f"decoy address {dst}" if kind == "address" else f"decoy port {decoy}"
        return self._result(
            event, "DECOY_TOUCH", src,
            f"{src} contacted {target}; nothing legitimate should ever reach it",
            {
                "contacts": 1,
                "decoy_kind": kind,
                "decoy": decoy,
                "protocol": event.protocol,
            },
        )

    def _ioc(self, event, src, dst, now, journal, touched):
        if self.watchlist is None or not len(self.watchlist):
            return None
        flow = self._flow_ioc(event, dst, now, journal, touched) if self.watchlist.has_flows else None
        if flow is not None:
            return flow
        for direction, address in (("source", src), ("destination", dst)):
            hit = self.watchlist.match(address)
            if hit is None:
                continue
            key = ("IOC_MATCH", address)
            touched.append(key)
            if not self._can_emit(key, now, journal):
                # A cooled-down source must not hide a new destination match.
                continue
            indicator, label = hit
            evidence: dict[str, Any] = {
                "matches": 1,
                "matched_address": address,
                "matched_direction": direction,
                "indicator": indicator,
            }
            if label:
                evidence["indicator_label"] = label
            return self._result(
                event, "IOC_MATCH", address,
                f"{direction.capitalize()} {address} matched watchlist indicator {indicator}",
                evidence, severity=self.watchlist.severity,
            )
        return None

    def _flow_ioc(self, event, dst, now, journal, touched):
        """A flow: indicator: this destination address, port and protocol together, as a MISP ip-port object."""
        hit = self.watchlist.match_flow(dst, event.dst_port, event.protocol, event.tcp_flags)
        if hit is None:
            return None
        indicator, label = hit
        key = ("IOC_MATCH", ("flow", indicator))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        evidence: dict[str, Any] = {
            "matches": 1, "matched_address": dst, "matched_direction": "destination",
            "matched_port": event.dst_port, "matched_protocol": event.protocol, "indicator": indicator,
        }
        if label:
            evidence["indicator_label"] = label
        return self._result(
            event, "IOC_MATCH", dst,
            f"Destination {dst} port {event.dst_port}/{event.protocol} matched watchlist indicator {indicator}",
            evidence, severity=self.watchlist.severity,
        )

    def _brute_force(self, event, src, dst, now, journal, touched):
        port = event.dst_port
        if port not in AUTH_SERVICES or not _connection_start(event):
            return None
        settings = self.settings
        key = (src, dst, port)
        touched.append(("brute", key))
        window = journal.get_or_create(self.brute, key, deque)
        now = max(now, window[-1]) if window else now
        journal.append(window, now)
        cutoff = now - settings.brute_force_window_seconds * _US
        while window and window[0] < cutoff:
            journal.popleft(window)
        # Only the newest `threshold` attempts are needed to decide.
        while len(window) > settings.brute_force_attempts:
            journal.popleft(window)
        if len(window) < settings.brute_force_attempts:
            return None
        emit_key = ("BRUTE_FORCE", key)
        # Touched even when cooled down, so an attack still under way keeps its cooldown in the LRU.
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        service = AUTH_SERVICES[port]
        return self._result(
            event, "BRUTE_FORCE", src,
            f"{len(window)} connection attempts to {service}/{port} on one host "
            f"within {settings.brute_force_window_seconds}s",
            {
                "attempts": len(window),
                "threshold": settings.brute_force_attempts,
                "window_seconds": settings.brute_force_window_seconds,
                "service": service,
                "service_port": port,
            },
        )

    def _slow_brute_force(self, event, src, dst, now, journal, touched):
        """A sequential test of connection starts to one authentication service: Poisson `normal` or `attack`."""
        port = event.dst_port
        if port not in AUTH_SERVICES or not _connection_start(event):
            return None
        settings = self.settings
        normal = settings.slow_brute_force_normal_per_hour / 3600
        attack = settings.slow_brute_force_attack_per_hour / 3600
        key = (src, dst, port)
        touched.append(("guess", key))
        state = self.guess.get(key)
        if state is None:
            score, started, starts = 0.0, now, 0
        else:
            score, last, started, starts = state
            now = max(now, last)
            score -= (attack - normal) * (now - last) / _US
            if score <= 0:
                # Back under the normal rate: the evidence is gone, and a new run begins here.
                score, started, starts = 0.0, now, 0
        score += math.log(attack / normal)
        starts += 1
        journal.set_item(self.guess, key, (score, now, started, starts))
        if score < settings.slow_brute_force_threshold:
            return None
        if now - started < settings.brute_force_window_seconds * _US:
            return None     # Inside one window the fixed rule is the judge: a fast burst is its to report.
        burst = self.last_emitted.get(("BRUTE_FORCE", key))
        if burst is not None and burst >= started:
            return None     # The window rule already reported this run.
        emit_key = ("SLOW_BRUTE_FORCE", key)
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        journal.set_item(self.guess, key, (0.0, now, now, 0))
        service = AUTH_SERVICES[port]
        span = (now - started) // _US
        return self._result(
            event, "SLOW_BRUTE_FORCE", src,
            f"{starts} connection attempts to {service}/{port} on one host over {span}s, paced below the "
            f"{settings.brute_force_attempts}-in-{settings.brute_force_window_seconds}s rule but faster than "
            f"{settings.slow_brute_force_normal_per_hour} an hour for long enough to add up",
            {
                "attempts": starts,
                "span_seconds": span,
                "evidence_nats": round(score, 1),
                "threshold": settings.slow_brute_force_threshold,
                "normal_per_hour": settings.slow_brute_force_normal_per_hour,
                "attack_per_hour": settings.slow_brute_force_attack_per_hour,
                "service": service,
                "service_port": port,
            },
        )

    def _host_sweep(self, event, src, dst, now, journal, touched):
        if not is_internal(dst, self._internal_networks) or src == dst:
            return None
        if event.protocol == "UDP":
            if event.dst_port in _SWEEP_EXEMPT_UDP_PORTS:
                return None
        elif event.protocol not in {"ICMP", "ICMPV6"} and not _connection_start(event):
            return None
        settings = self.settings
        touched.append(("sweep", src))
        hosts = journal.get_or_create(self.sweep, src, OrderedDict)
        journal.snapshot_ordered(hosts)
        if hosts:
            now = max(now, next(reversed(hosts.values())))
        hosts[dst] = now
        hosts.move_to_end(dst)
        cutoff = now - settings.host_sweep_window_seconds * _US
        while hosts and next(iter(hosts.values())) < cutoff:
            hosts.popitem(last=False)
        while len(hosts) > settings.host_sweep_distinct_hosts:
            hosts.popitem(last=False)
        if len(hosts) < settings.host_sweep_distinct_hosts:
            return None
        emit_key = ("HOST_SWEEP", src)
        # Touched even when cooled down, so an attack still under way keeps its cooldown in the LRU.
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        return self._result(
            event, "HOST_SWEEP", src,
            f"{len(hosts)} distinct internal hosts contacted within "
            f"{settings.host_sweep_window_seconds}s",
            {
                "distinct_hosts": len(hosts),
                "threshold": settings.host_sweep_distinct_hosts,
                "window_seconds": settings.host_sweep_window_seconds,
            },
        )

    def _slow_scan(self, event, src, dst, now, journal, touched):
        if src == dst or not _port_probe(event):
            return None
        settings = self.settings
        key = (src, dst)
        touched.append(("slow", key))
        ports = journal.get_or_create(self.slow, key, OrderedDict)
        journal.snapshot_ordered(ports)
        if ports:
            now = max(now, next(reversed(ports.values())))
        ports[event.dst_port] = now
        ports.move_to_end(event.dst_port)
        cutoff = now - settings.slow_scan_window_seconds * _US
        while ports and next(iter(ports.values())) < cutoff:
            ports.popitem(last=False)
        while len(ports) > settings.slow_scan_distinct_ports:
            ports.popitem(last=False)
        if len(ports) < settings.slow_scan_distinct_ports:
            return None
        times = list(ports.values())
        if _densest(times, self._fast_window) >= self._fast_ports:
            # These ports hold a burst the core PORT_SCAN rule reports: one scan is not reported twice.
            return None
        emit_key = ("SLOW_SCAN", key)
        # Touched even when cooled down, so an attack still under way keeps its cooldown in the LRU.
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        span = (times[-1] - times[0]) // _US
        return self._result(
            event, "SLOW_SCAN", src,
            f"{len(ports)} distinct ports tried on one host over {span}s, "
            f"too slowly for the port-scan rule's {self._fast_window // _US}s window",
            {
                "distinct_ports": len(ports),
                "threshold": settings.slow_scan_distinct_ports,
                "window_seconds": settings.slow_scan_window_seconds,
                "span_seconds": span,
            },
        )

    def _exfiltration(self, event, src, dst, now, journal, touched):
        if event.byte_count <= 0 or not is_internal(src, self._internal_networks) or not is_public(dst, self._internal_networks):
            return None
        settings = self.settings
        key = (src, dst)
        touched.append(("exfil", key))
        buckets = journal.get_or_create(self.exfil, key, deque)
        total = self.exfil_totals.get(key, 0)
        second = now // _US
        if buckets and buckets[-1][0] >= second:
            # Same (or clamped earlier) second: add to the newest bucket.
            last = buckets[-1]
            previous = last[1]
            last[1] = previous + event.byte_count
            journal.undo.append(lambda: last.__setitem__(1, previous))
            second = last[0]
        else:
            journal.append(buckets, [second, event.byte_count])
        total += event.byte_count
        cutoff = second - settings.exfiltration_window_seconds + 1
        while buckets and buckets[0][0] < cutoff:
            total -= journal.popleft(buckets)[1]
        journal.set_item(self.exfil_totals, key, total)
        if total < settings.exfiltration_threshold_mib * _MIB:
            return None
        emit_key = ("DATA_EXFILTRATION", key)
        # Touched even when cooled down, so an attack still under way keeps its cooldown in the LRU.
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        mib = total // _MIB
        return self._result(
            event, "DATA_EXFILTRATION", dst,
            f"{mib} MiB of reported bytes sent from internal {src} to public {dst} "
            f"within {settings.exfiltration_window_seconds}s",
            {
                "mebibytes": mib,
                "bytes": str(total),
                "threshold": settings.exfiltration_threshold_mib,
                "window_seconds": settings.exfiltration_window_seconds,
            },
        )

    def _slow_exfiltration(self, event, src, dst, now, journal, touched):
        """Page's CUSUM on bytes sent: S = max(0, S - allowance * elapsed) + bytes, reported at S >= threshold."""
        if event.byte_count <= 0 or not is_internal(src, self._internal_networks) or not is_public(dst, self._internal_networks):
            return None
        settings = self.settings
        key = (src, dst)
        touched.append(("trickle", key))
        allowance = settings.slow_exfiltration_allowance_kib * 1024
        state = self.trickle.get(key)
        if state is None:
            excess, started, sent = 0, now, 0
        else:
            excess, last, started, sent = state
            now = max(now, last)
            drained = allowance * (now - last) // _US
            if drained >= excess:
                # The bucket emptied: the sender fell back under the allowance, so a new run begins.
                excess, started, sent = 0, now, 0
            else:
                excess -= drained
        excess += event.byte_count
        sent += event.byte_count
        journal.set_item(self.trickle, key, (excess, now, started, sent))
        if excess < settings.slow_exfiltration_threshold_mib * _MIB:
            return None
        burst = self.last_emitted.get(("DATA_EXFILTRATION", key))
        if burst is not None and burst >= started:
            # The window rule already reported this run; one transfer is not reported twice.
            return None
        emit_key = ("SLOW_EXFILTRATION", key)
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        # Restart the sum, so the next report needs another threshold of excess.
        journal.set_item(self.trickle, key, (0, now, now, 0))
        span = (now - started) // _US
        return self._result(
            event, "SLOW_EXFILTRATION", dst,
            f"{sent // _MIB} MiB of reported bytes sent from internal {src} to public {dst} over {span}s, "
            f"{excess // _MIB} MiB above a {settings.slow_exfiltration_allowance_kib} KiB/s allowance",
            {
                "excess_mebibytes": excess // _MIB,
                "sent_mebibytes": sent // _MIB,
                "bytes": str(sent),
                "threshold": settings.slow_exfiltration_threshold_mib,
                "allowance_kib_per_second": settings.slow_exfiltration_allowance_kib,
                "span_seconds": span,
            },
        )

    def _scan_walk(self, event, src, dst, now, journal, touched):
        """Threshold random walk (Jung et al., 2004) over each prober's first contacts, floored at zero."""
        if event.protocol != "TCP" or not event.tcp_flags:
            return None     # flow records carry no answer to read
        flags = event.tcp_flags
        settings = self.settings
        touched.append(("speaker", src))
        journal.set_item(self.speakers, src, max(now, self.speakers.get(src, now)))
        if "RST" in flags or ("SYN" in flags and "ACK" in flags):
            # A reply from `src` to the prober `dst` settles that prober's pending contact.
            contacts = self.walk.get(dst)
            if contacts is None or event.src_port is None:
                return None
            entry = contacts.get((src, event.src_port))
            # The reply must answer the probe's own socket, not another connection between the same hosts.
            if entry is None or entry[1] != "pending" or event.dst_port != entry[2]:
                return None
            outcome = "refused" if "RST" in flags else "answered"
            journal.snapshot_ordered(contacts)
            contacts[(src, event.src_port)] = (entry[0], outcome, entry[2])
            return self._walk_step(event, dst, outcome, now, journal, touched)
        if "SYN" not in flags or "ACK" in flags or event.dst_port is None or src == dst:
            return None
        if is_internal(src, self._internal_networks) and is_public(dst, self._internal_networks):
            return None     # outbound connections fail for many ordinary reasons (peers, captive portals)
        touched.append(("walk", src))
        contacts = journal.get_or_create(self.walk, src, OrderedDict)
        journal.snapshot_ordered(contacts)
        score, failed, answered, silent, last = self.walk_score.get(src, (0, 0, 0, 0, now))
        now = max(now, last)
        if now - last > settings.scan_walk_idle_seconds * _US:
            contacts.clear()
            score, failed, answered, silent = 0, 0, 0, 0
        # Contacts left unanswered past the reply window fail, if the target's own packets are visible here.
        reply = settings.scan_walk_reply_seconds * _US
        idle = settings.scan_walk_idle_seconds * _US
        for (target, port), (when, outcome, client) in list(contacts.items()):
            if outcome != "pending" or now - when <= reply:
                continue
            spoke = self.speakers.get(target)
            if spoke is not None and now - spoke <= idle:
                contacts[(target, port)] = (when, "silent", client)
                score, failed, silent = score + 1, failed + 1, silent + 1
            else:
                contacts[(target, port)] = (when, "unknown", client)
        contact = (dst, event.dst_port)
        if contact not in contacts:
            contacts[contact] = (now, "pending", event.src_port)
            while len(contacts) > MAX_WALK_CONTACTS:
                contacts.popitem(last=False)
        journal.set_item(self.walk_score, src, (score, failed, answered, silent, now))
        return self._walk_report(event, src, now, journal, touched)

    def _walk_step(self, event, prober, outcome, now, journal, touched):
        score, failed, answered, silent, last = self.walk_score.get(prober, (0, 0, 0, 0, now))
        if outcome == "refused":
            score, failed = score + 1, failed + 1
        else:
            score, answered = max(0, score - 1), answered + 1
        journal.set_item(self.walk_score, prober, (score, failed, answered, silent, max(now, last)))
        return self._walk_report(event, prober, now, journal, touched)

    def _walk_report(self, event, prober, now, journal, touched):
        score, failed, answered, silent, _ = self.walk_score[prober]
        threshold = self.settings.scan_walk_threshold
        if score < threshold:
            return None
        contacts = self.walk[prober]
        kept = sorted((when, port) for (_, port), (when, outcome, _) in contacts.items()
                      if outcome in {"refused", "silent"})
        failures = [when for when, _ in kept]
        # The score can outlive failures the bounded history has forgotten; judge bursts on what remains.
        if failures and failures[-1] - failures[0] <= self._fast_window:
            return None     # still inside one PORT_SCAN window: wait and see whether it reports a burst
        if _densest_ports(kept, self._fast_window) >= self._fast_ports:
            return None     # distinct ports in one window: a burst the core PORT_SCAN rule reports
        emit_key = ("SEQUENTIAL_SCAN", prober)
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        hosts = len({target for (target, _), (_, outcome, _) in contacts.items() if outcome in {"refused", "silent"}})
        span = (failures[-1] - failures[0]) // _US if failures else 0
        return self._result(
            event, "SEQUENTIAL_SCAN", prober,
            f"{prober}'s first contacts failed {score} more times than they succeeded "
            f"({failed} refused or unanswered, {answered} answered, {hosts} hosts, over {span}s)",
            {
                "net_failures": score,
                "threshold": threshold,
                "failed_contacts": failed,
                "unanswered_contacts": silent,
                "answered_contacts": answered,
                "distinct_hosts": hosts,
                "span_seconds": span,
                "reply_window_seconds": self.settings.scan_walk_reply_seconds,
            },
        )

    def _lateral_edge(self, event, src, dst, now, journal, touched):
        """A first-ever internal-to-internal connection start on a remote-administration port, after learning."""
        port = event.dst_port
        if (port not in self._lateral_ports or src == dst or not _connection_start(event)
                or not is_internal(src, self._internal_networks) or not is_internal(dst, self._internal_networks)):
            return None
        if dst in self._decoy_addresses or port in self._decoy_ports:
            return None     # DECOY_TOUCH reports a tripwire
        since = self.lateral_clock.get("since")
        if since is None:
            journal.set_item(self.lateral_clock, "since", now)
            since = now
        key = (src, dst, port)
        known = key in self.edges
        admin = self.admins.get(src)
        touched.append(("edge", key))
        touched.append(("admin", src))
        if not known or key in self.edge_starts:
            journal.set_item(self.edge_starts, key, self.edge_starts.get(key, 0) + 1)
        journal.set_item(self.edges, key, max(now, self.edges.get(key, now)))
        journal.set_item(self.admins, src, max(now, admin if admin is not None else now))
        if known or now - since < self.settings.lateral_learning_hours * 3600 * _US:
            return None
        emit_key = ("LATERAL_NEW_EDGE", key)
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        # A host that already opened admin connections (a jump box, an admin's laptop) reaching a new peer is
        # less surprising than a host that never did.
        seasoned = admin is not None
        # Good-Turing over the source's earlier counted pairs (this new one left out).
        counted = [n for (a, b, p), n in self.edge_starts.items() if a == src and (a, b, p) != key]
        starts = sum(counted)
        once = sum(1 for n in counted if n == 1)
        chance = once / starts if starts else None
        settled = seasoned and starts >= LATERAL_MIN_STARTS and chance < LATERAL_SURPRISE_MASS
        service = _LATERAL_SERVICES.get(port, "remote administration")
        return self._result(
            event, "LATERAL_NEW_EDGE", src,
            f"internal {src} opened {service} (TCP {port}) to internal {dst} for the first time since this "
            f"detector began learning {(now - since) // (3600 * _US)} hours ago"
            + ("" if seasoned else f"; {src} had made no admin-port connection before")
            + (f"; {src} had made {starts} admin-port starts and rarely reached a new peer" if settled else ""),
            {
                "new_edges": 1,
                "service": service,
                "learning_hours": self.settings.lateral_learning_hours,
                "hours_observed": (now - since) // (3600 * _US),
                "source_had_admin_connections": seasoned,
                "source_admin_starts": starts,
                "source_pairs_started_once": once,
                "new_peer_chance": None if chance is None else round(chance, 4),
                "tracked_edges": len(self.edges),
            },
            severity=None if not seasoned or settled else "LOW",
        )

    def _direct_ip(self, event, src, dst, now, journal, touched):
        """An internal host that uses visible DNS opens TCP to a public address no seen answer named."""
        settings = self.settings
        if event.dns_answers:
            # A response: learn every address it names. The answer clock says DNS is visible here.
            for address in event.dns_answers:
                canonical = str(_canonical(address))
                touched.append(("answered", canonical))
                journal.set_item(self.answered, canonical, max(now, self.answered.get(canonical, now)))
            if "since" not in self.answer_clock:
                journal.set_item(self.answer_clock, "since", now)
            journal.set_item(self.answer_clock, "last", max(now, self.answer_clock.get("last", now)))
            return None
        if event.dns_query_name:
            touched.append(("querier", src))
            journal.set_item(self.queriers, src, max(now, self.queriers.get(src, now)))
            return None
        if (event.dst_port is None or not _connection_start(event) or not event.tcp_flags
                or not is_internal(src, self._internal_networks) or not is_public(dst, self._internal_networks)):
            return None     # a flow record carries no start to judge, and the rule needs one
        since, last = self.answer_clock.get("since"), self.answer_clock.get("last")
        queried = self.queriers.get(src)
        window = settings.direct_ip_query_seconds * _US
        if (since is None or now - since < settings.direct_ip_learning_seconds * _US
                or now - last > window or queried is None or now - queried > window):
            return None     # still learning, DNS not visible lately, or this host's lookups are not seen
        if dst in self.answered:
            return None
        if dst in self._dns_resolvers or public_resolvers.provider_for_address(dst) is not None:
            return None     # DNS over TLS or HTTPS to a resolver: DNS_BYPASS's question
        emit_key = ("DIRECT_IP_CONNECT", (src, dst))
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        return self._result(
            event, "DIRECT_IP_CONNECT", dst,
            f"internal {src} opened TCP port {event.dst_port} to public {dst}, an address no DNS answer seen "
            f"here named, although {src} looked names up through visible DNS",
            {
                "connections": 1,
                "port": event.dst_port,
                "learning_seconds": settings.direct_ip_learning_seconds,
                "seconds_since_source_query": (now - queried) // _US,
                "answered_addresses_tracked": len(self.answered),
            },
        )

    def _beaconing(self, event, src, dst, now, journal, touched):
        if event.dst_port is None or not _connection_start(event):
            return None
        if not is_internal(src, self._internal_networks) or not is_public(dst, self._internal_networks):
            return None
        settings = self.settings
        key = (src, dst, event.dst_port)
        touched.append(("beacon", key))
        starts = journal.get_or_create(self.beacon, key, deque)
        minimum = settings.beacon_min_interval_seconds * _US
        if starts and now - starts[-1] < minimum:
            # Retransmitted SYNs and parallel sockets belong to the same contact.
            return None
        journal.append(starts, now)
        while len(starts) > settings.beacon_min_intervals + 1:
            journal.popleft(starts)
        if len(starts) <= settings.beacon_min_intervals:
            return None
        ordered = list(starts)
        intervals = sorted(b - a for a, b in zip(ordered, ordered[1:], strict=False))
        median = intervals[(len(intervals) - 1) // 2]
        if median > settings.beacon_max_interval_seconds * _US:
            return None
        deviation = max(abs(intervals[0] - median), abs(intervals[-1] - median))
        if deviation * 100 > settings.beacon_jitter_percent * median:
            return None
        emit_key = ("BEACONING", key)
        # Touched even when cooled down, so an attack still under way keeps its cooldown in the LRU.
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        median_seconds = max(1, min(3600, median // _US))
        return self._result(
            event, "BEACONING", dst,
            f"{len(intervals) + 1} connection starts to {dst}:{event.dst_port} repeated every "
            f"~{median_seconds}s (max deviation {deviation // 1000} ms)",
            {
                "intervals": len(intervals),
                "threshold": settings.beacon_min_intervals,
                "window_seconds": median_seconds,
                "median_interval_ms": median // 1000,
                "max_deviation_ms": deviation // 1000,
                "jitter_percent": settings.beacon_jitter_percent,
                "service_port": event.dst_port,
            },
        )

    # ------------------------------------------------------------ DNS names
    def _domain_ioc(self, event, src, dst, now, journal, touched):
        return self._named_ioc(event, event.dns_query_name, "dns_query", src, now, journal, touched)

    def _sni_ioc(self, event, src, dst, now, journal, touched):
        if event.tls_sni is None:
            return None
        return self._named_ioc(event, event.tls_sni, "tls_sni", src, now, journal, touched)

    def _named_ioc(self, event, name, via, src, now, journal, touched):
        if self.watchlist is None or not self.watchlist.has_domains:
            return None
        hit = self.watchlist.match_domain(name)
        if hit is None:
            return None
        indicator, label = hit
        key = ("IOC_MATCH", ("domain", src, indicator))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        evidence: dict[str, Any] = {
            "matches": 1, "matched_domain": name, "matched_direction": via,
            "indicator": indicator,
        }
        if label:
            evidence["indicator_label"] = label
        verb = "looked up" if via == "dns_query" else "opened a TLS session to"
        return self._result(
            event, "IOC_MATCH", src,
            f"{src} {verb} {name}, which matches watchlist domain {indicator}",
            evidence, severity=self.watchlist.severity,
        )

    def _generated_domain(self, event, src, dst, now, journal, touched):
        return self._generated_name(event, event.dns_query_name, "dns_query", src, now, journal, touched)

    def _sni_generated(self, event, src, dst, now, journal, touched):
        if event.tls_sni is None:
            return None
        return self._generated_name(event, event.tls_sni, "tls_sni", src, now, journal, touched)

    def _generated_name(self, event, name, via, src, now, journal, touched):
        if calls_home(name):        # OAST_CALLBACK tells of it, without the code and the server's name this would show
            return None
        review = domain_signals.assess(name)
        if review is None or review["level"] != "review":
            return None
        parent = registrable_domain(review["name"])
        if parent is None:
            return None
        key = ("DGA_DOMAIN", (src, parent))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        signals = [item["id"] for item in review["signals"]]
        verb = "looked up" if via == "dns_query" else "opened a TLS session to"
        return self._result(
            event, "DGA_DOMAIN", src,
            f"{src} {verb} {review['name']}, which reads like a machine-generated or "
            f"encoded name ({', '.join(signals)})",
            {
                "signals": len(signals), "threshold": 2, "domain": review["name"],
                "registrable_domain": parent, "signal_ids": signals, "name_source": via,
                **public_suffix.provenance(),
            },
        )

    def _oast_lookup(self, event, src, dst, now, journal, touched):
        return self._oast(event, event.dns_query_name, "dns_query", src, now, journal, touched)

    def _oast_sni(self, event, src, dst, now, journal, touched):
        if event.tls_sni is None:
            return None
        return self._oast(event, event.tls_sni, "tls_sni", src, now, journal, touched)

    def _oast(self, event, name, via, src, now, journal, touched):
        name = name.strip().lower().rstrip(".")
        service = oast_service(name)
        if service is None:
            return self._call_home(event, via, src, now, journal, touched) if calls_home(name) else None
        key = ("OAST_CALLBACK", (src, service))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        # The callback name is the payload's own token and can carry encoded data: only its shape is kept.
        labels = name[: -(len(service) + 1)].split(".")
        verb = "looked up" if via == "dns_query" else "opened a TLS session to"
        return self._result(
            event, "OAST_CALLBACK", src,
            f"{src} {verb} a name under {service}, a public out-of-band testing service: a scanner's or "
            f"attacker's payload ran on or through this host",
            {
                "lookups": 1, "threshold": 1, "service": service, "name_source": via,
                "callback_labels": len(labels), "longest_label_chars": max(len(label) for label in labels),
            },
        )

    def _call_home(self, event, via, src, now, journal, touched):
        key = ("OAST_CALLBACK", (src, "call-home"))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        verb = "looked up" if via == "dns_query" else "opened a TLS session to"
        # Neither the code nor the server it stands under is kept: both are the attacker's, and the code may be an answer.
        return self._result(
            event, "OAST_CALLBACK", src,
            f"{src} {verb} a name of the form ARTEX uses to be called back: an attack tool's payload probably ran on or "
            f"through this host. A test of your own looks the same",
            {"lookups": 1, "threshold": 1, "name_form": "call-home", "name_source": via},
        )

    def _lookalike_lookup(self, event, src, dst, now, journal, touched):
        return self._lookalike(event, event.dns_query_name, "dns_query", src, now, journal, touched)

    def _lookalike_sni(self, event, src, dst, now, journal, touched):
        if event.tls_sni is None:
            return None
        return self._lookalike(event, event.tls_sni, "tls_sni", src, now, journal, touched)

    def _lookalike(self, event, name, via, src, now, journal, touched):
        protected = self.settings.lookalike_domains
        if not protected:
            return None
        found = lookalike.match(name, protected)
        if found is None:
            return None
        key = ("LOOKALIKE_DOMAIN", (src, found["registrable_domain"]))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        kinds = {"homoglyph": "uses look-alike characters for", "typo": "is one or two letters off",
                 "combo": "joins a word to", "tld_swap": "uses another suffix than",
                 "subdomain": "spells out, in front of another domain,"}
        verb = "looked up" if via == "dns_query" else "opened a TLS session to"
        return self._result(
            event, "LOOKALIKE_DOMAIN", src,
            # A subdomain imitation is in the labels in front of the registrable domain, so the whole name is shown.
            f"{src} {verb} {found['hostname'] if found['kind'] == 'subdomain' else found['registrable_domain']}, "
            f"which {kinds[found['kind']]} {found['protected']}",
            {
                "lookups": 1, "threshold": 1, "kind": found["kind"], "imitates": found["protected"],
                "registrable_domain": found["registrable_domain"], "hostname": found["hostname"],
                "name_source": via,
                **public_suffix.provenance(),
            },
        )

    # ------------------------------------------------------ TLS fingerprints
    def _tls_ioc(self, event, src, dst, now, journal, touched):
        if self.watchlist is None or not self.watchlist.has_fingerprints:
            return None
        for kind, value in (("ja3", event.tls_ja3), ("ja4", event.tls_ja4)):
            hit = self.watchlist.match_fingerprint(kind, value)
            if hit is None:
                continue
            indicator, label = hit
            key = ("IOC_MATCH", ("tls", src, indicator))
            touched.append(key)
            if not self._can_emit(key, now, journal):
                continue
            evidence: dict[str, Any] = {
                "matches": 1, "matched_direction": "tls_client", "indicator": indicator,
                "fingerprint_kind": kind, "server": dst,
            }
            if event.tls_sni:
                evidence["server_name"] = event.tls_sni
            if label:
                evidence["indicator_label"] = label
            return self._result(
                event, "IOC_MATCH", src,
                f"{src} opened TLS to {dst} with client fingerprint {indicator}, which is on the watchlist",
                evidence, severity=self.watchlist.severity,
            )
        return None

    def _tls_without_sni(self, event, src, dst, now, journal, touched):
        if event.tls_sni is not None or not is_internal(src, self._internal_networks) or not is_public(dst, self._internal_networks):
            return None
        key = ("TLS_WITHOUT_SNI", (src, dst))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        evidence: dict[str, Any] = {"handshakes": 1, "server": dst,
                                    "service_port": event.dst_port or 0}
        if event.tls_ja3:
            evidence["ja3"] = event.tls_ja3
        if event.tls_ja4:
            evidence["ja4"] = event.tls_ja4
        return self._result(
            event, "TLS_WITHOUT_SNI", dst,
            f"{src} opened TLS directly to public address {dst}:{event.dst_port} without a "
            "server name, as many command-and-control clients do",
            evidence,
        )

    _DNS_METHODS: ClassVar[dict] = {"dns": "plain DNS", "dot": "DNS over TLS", "doq": "DNS over QUIC",
                    "doh": "DNS over HTTPS"}

    def _dns_bypass(self, event, src, dst, now, journal, touched):
        """Name resolution from an internal host that skips this network's resolvers."""
        resolvers = self._dns_resolvers
        target = _canonical(dst)
        if (not is_internal(src, self._internal_networks) or src in resolvers or dst in resolvers
                or target.is_multicast or target.is_loopback or target.is_unspecified):
            return None  # A listed resolver forwarding upstream, or not a lookup leaving a host.
        port = event.dst_port
        server_name = None
        if port == 443:
            provider = public_resolvers.provider_for_address(dst)
            if provider is None and self.settings.tls_fingerprints:
                # Server names are read only under their own opt-in, as for every SNI rule.
                provider = public_resolvers.provider_for_name(event.tls_sni)
                server_name = event.tls_sni if provider else None
            if provider is None:
                return None  # Ordinary HTTPS.
            method = "doh"
        else:
            if not resolvers and not is_public(dst, self._internal_networks):
                return None  # No resolvers listed: any internal resolver is fine.
            method = "dns" if port == 53 else ("dot" if event.protocol == "TCP" else "doq")
            provider = public_resolvers.provider_for_address(dst)
        key = ("DNS_BYPASS", (src, dst, method))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        evidence: dict[str, Any] = {
            "connections": 1,
            "resolver": dst,
            "method": method,
            "service_port": port,
            "configured_resolvers": sorted(resolvers)[:4],
        }
        if provider:
            evidence["provider"] = provider
        if server_name:
            evidence["server_name"] = server_name
        where = f"{provider} resolver {dst}" if provider else f"resolver {dst}"
        skipped = "the configured resolvers" if resolvers else "this network's own resolvers"
        return self._result(
            event, "DNS_BYPASS", dst,
            f"{src} used {self._DNS_METHODS[method]} to {where} on port {port}, skipping {skipped}; "
            "those lookups escape resolver filtering and MEGALODON's DNS rules",
            evidence,
        )

    def _arp_spoofing(self, event, src, dst, now, journal, touched):
        """A recently seen IPv4-to-MAC binding replaced by another MAC."""
        parsed = _canonical(src)
        if parsed.version != 4 or parsed.is_unspecified or parsed.is_multicast or parsed == _LIMITED_BROADCAST:
            return None  # ARP probes (sender 0.0.0.0) claim nothing.
        return self._rebinding(event, "ARP_SPOOFING", "arp", src, src, event.arp_sender_mac, now, journal, touched,
                               "as ARP cache poisoning does")

    def _ndp_spoofing(self, event, src, dst, now, journal, touched):
        """A recently seen IPv6-to-MAC binding replaced by another MAC.

        A neighbour advertisement claims its target address; a solicitation or
        router advertisement claims its sender's, through the link-layer
        address option it carries. Messages without one claim nothing."""
        if event.nd_mac is None:
            return None
        address = str(_canonical(event.nd_target)) if event.nd_type == 136 else src
        parsed = _canonical(address)
        if parsed.version != 6 or parsed.is_unspecified or parsed.is_multicast:
            return None  # Duplicate address detection (sender ::) claims nothing.
        found = self._rebinding(event, "NDP_SPOOFING", "nd", address, src, event.nd_mac, now, journal, touched,
                                "as neighbour-discovery spoofing does")
        if found is not None and found.suppressed_reason is None and address in self._ipv6_routers:
            pair = frozenset((found.evidence["previous_mac"], found.evidence["new_mac"]))
            journal.set_item(self.router_rebinds, address, (pair, now))
        return found

    def _rebinding(self, event, rule_id, kind, address, src, mac, now, journal, touched, how):
        """The claimed address keys the binding; the sender is the party a response targets."""
        table = getattr(self, self._STATE_MAPS[kind])
        touched.append((kind, address))
        previous = table.get(address)
        journal.set_item(table, address, (mac, max(now, previous[1]) if previous else now))
        if previous is None or previous[0] == mac:
            return None
        # Records merged from several sources can arrive out of order: the gap either way is the real one.
        elapsed = abs(now - previous[1])
        if elapsed > self.settings.arp_rebind_seconds * _US:
            return None  # An old binding: a replaced device or a new address lease.
        key = (rule_id, address)
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        return self._result(
            event, rule_id, src,
            f"{address} was claimed by {mac} {elapsed // _US}s after {previous[0]} answered for it, {how}",
            {
                "rebinds": 1,
                "claimed_address": address,
                "previous_mac": previous[0],
                "new_mac": mac,
                "seconds_since_previous": elapsed // _US,
                "window_seconds": self.settings.arp_rebind_seconds,
            },
        )

    def _unexpected(self, table, identity, expected, window_seconds, now, journal):
        """Record identity as active; the reason it is unexpected and the known set, else None.

        Configured identities of the same address family win; without them, a
        second identity active within the window is unexpected."""
        version = _canonical(identity).version
        expected = sorted(e for e in expected if _canonical(e).version == version)
        journal.snapshot_ordered(table)
        cutoff = now - window_seconds * _US
        # A late record leaves the table out of time order, so every entry is checked (at most MAX_DHCP_SERVERS).
        for stale in [k for k, seen in table.items() if seen < cutoff]:
            del table[stale]
        others = sorted(k for k in table if k != identity and _canonical(k).version == version)
        table[identity] = max(now, table.get(identity, now))
        table.move_to_end(identity)
        while len(table) > MAX_DHCP_SERVERS:
            table.popitem(last=False)
        if expected:
            return None if identity in expected else ("configured", expected)
        return ("learned", others) if others else None

    def _rogue_dhcp(self, event, src, dst, now, journal, touched):
        """A DHCP OFFER/ACK or DHCPv6 ADVERTISE/REPLY from a server outside the expected or learned set.

        The server address inside a DHCP reply is the sender's own claim, so with a configured list the address the
        reply came from must be on it too. A relay passes replies on under its own address and is listed the same way."""
        v6 = event.src_port == 547
        server = str(_canonical(event.dhcp_server_id or src))
        found = self._unexpected(self.dhcp, server, self._dhcp_servers,
                                 self.settings.dhcp_window_seconds, now, journal)
        # A server that passed a configured list is on it, so the list covers this address family.
        forged = found is None and server in self._dhcp_servers and src not in self._dhcp_servers
        if found is None and not forged:
            return None
        mode, known = ("configured", [server]) if forged else found
        label = "DHCPv6" if v6 else "DHCP"
        reason = (f"is not one of the configured {label} servers" if mode == "configured"
                  else f"answered while another {label} server was active")
        key = ("ROGUE_DHCP", src if forged else server)
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        kind = event.dhcp_message_type
        evidence: dict[str, Any] = {
            "replies": 1,
            "server": server,
            "message_type": ({2: "advertise", 7: "reply"} if v6 else {2: "offer", 5: "ack"})[kind],
            "known_servers": known[:4],
            "configured": mode == "configured",
        }
        if v6:
            evidence["protocol"] = "dhcpv6"
        if forged:
            # Not called a relay: the records cannot tell a relay from a machine that forges the server's address.
            evidence["reply_source"] = src
            return self._result(
                event, "ROGUE_DHCP", src,
                f"{label} reply names configured server {server} but came from {src}, which is not on the list: a "
                "rogue server that forges the address, or a DHCP relay. If it is your relay, add its address to "
                "dhcp_servers",
                evidence,
            )
        if event.dhcp_server_id and server != str(_canonical(src)):
            evidence["relay_address"] = src
        return self._result(
            event, "ROGUE_DHCP", src,
            f"{label} server {server} {reason} ({', '.join(known[:4])}); a rogue server can hand out "
            "its own gateway and DNS",
            evidence,
        )

    def _rogue_router(self, event, src, dst, now, journal, touched):
        """An IPv6 router advertisement from a router outside the expected or learned set, or from a listed router
        whose hardware address changed."""
        found = self._unexpected(self.routers, src, self._ipv6_routers,
                                 self.settings.router_window_seconds, now, journal)
        if found is None:
            return self._router_hardware(event, src, now, journal, touched)
        mode, known = found
        reason = ("is not one of the configured IPv6 routers" if mode == "configured"
                  else "advertised while another IPv6 router was active")
        key = ("ROGUE_IPV6_ROUTER", src)
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        lifetime = event.ra_router_lifetime
        effect = ("withdraws its default route" if lifetime == 0
                  else "can make itself the default gateway and hand out its own prefixes and DNS")
        return self._result(
            event, "ROGUE_IPV6_ROUTER", src,
            f"Router {src} {reason} ({', '.join(known[:4])}); a rogue router advertisement {effect}",
            {
                "advertisements": 1,
                "router": src,
                "router_lifetime_seconds": lifetime,
                "router_mac": event.nd_mac,
                "known_routers": known[:4],
                "configured": mode == "configured",
            },
        )

    def _router_hardware(self, event, src, now, journal, touched):
        """A listed router that advertises with another hardware address than it did within the window.

        An advertisement without the link-layer address option claims none. A change that NDP_SPOOFING reported for
        this address, in either direction, is the same event and raises no second alarm."""
        mac = event.nd_mac
        if mac is None or src not in self._ipv6_routers:
            return None
        previous = self.router_macs.get(src)
        journal.set_item(self.router_macs, src, (mac, max(now, previous[1]) if previous else now))
        if previous is None or previous[0] == mac:
            return None
        window = self.settings.router_window_seconds * _US
        elapsed = abs(now - previous[1])
        if elapsed > window:
            return None
        reported = self.router_rebinds.get(src)
        if reported is not None and reported[0] == {previous[0], mac} and abs(now - reported[1]) <= window:
            return None
        key = ("ROGUE_IPV6_ROUTER", src)
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        return self._result(
            event, "ROGUE_IPV6_ROUTER", src,
            f"Configured router {src} advertised with hardware address {mac} {elapsed // _US}s after using "
            f"{previous[0]}: another machine is using the router's address, or the router was replaced. The address "
            "is your router's own, so do not block it",
            {
                "advertisements": 1,
                "router": src,
                "router_lifetime_seconds": event.ra_router_lifetime,
                "router_mac": mac,
                "previous_mac": previous[0],
                "seconds_since_previous": elapsed // _US,
                "window_seconds": self.settings.router_window_seconds,
                "known_routers": [src],
                "configured": True,
            },
        )

    def _dns_churn(self, event, src, dst, now, journal, touched):
        name = event.dns_query_name
        parent = registrable_domain(name)
        if parent is None or name == parent or _churn_exempt(name):
            return None
        settings = self.settings
        key = (src, parent)
        touched.append(("churn", key))
        children = journal.get_or_create(self.churn, key, OrderedDict)
        journal.snapshot_ordered(children)
        if children:
            now = max(now, next(reversed(children.values())))
        child = name[: -(len(parent) + 1)]
        cutoff = now - settings.dns_churn_window_seconds * _US
        while children and next(iter(children.values())) < cutoff:
            children.popitem(last=False)
        if child not in children and _new_chars(child, children) < settings.dns_churn_min_new_chars:
            return None     # a near-copy of a name already counted (static1, static2 ...) carries no new data
        children[child] = now
        children.move_to_end(child)
        while len(children) > settings.dns_churn_distinct_subdomains:
            children.popitem(last=False)
        if len(children) < settings.dns_churn_distinct_subdomains:
            return None
        emit_key = ("DNS_TUNNEL_CHURN", key)
        # Touched even when cooled down, so an attack still under way keeps its cooldown in the LRU.
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        longest = max(len(label) for label in children)
        return self._result(
            event, "DNS_TUNNEL_CHURN", src,
            f"{src} queried {len(children)} distinct subdomains of {parent} within "
            f"{settings.dns_churn_window_seconds}s, as DNS tunnels and exfiltration do",
            {
                "distinct_subdomains": len(children),
                "threshold": settings.dns_churn_distinct_subdomains,
                "window_seconds": settings.dns_churn_window_seconds,
                "registrable_domain": parent,
                "longest_subdomain_chars": longest,
                "min_new_chars": settings.dns_churn_min_new_chars,
                **public_suffix.provenance(),
            },
        )

    def _dns_volume(self, event, src, dst, now, journal, touched):
        """CUSUM of the bits new subdomain names could carry: S = max(0, S - allowance * elapsed) + bits."""
        name = event.dns_query_name
        parent = registrable_domain(name)
        if parent is None or name == parent or _churn_exempt(name):
            return None
        settings = self.settings
        key = (src, parent)
        child = name[: -(len(parent) + 1)]
        touched.append(("carried", key))
        seen = journal.get_or_create(self.carried, key, OrderedDict)
        if child in seen:
            return None     # a repeated name carries nothing new
        # Recent sibling names, newest last: a templated name that repeats them carries little that is new.
        siblings = [sibling.replace(".", "") for sibling in islice(reversed(seen), domain_signals.LZ_CONTEXT_NAMES)][::-1]
        journal.snapshot_ordered(seen)
        seen[child] = None
        while len(seen) > MAX_CARRIED_NAMES:
            seen.popitem(last=False)
        bits = domain_signals.carried_bits(child.replace(".", ""), siblings)
        state = self.carried_bits.get(key)
        if state is None:
            excess, started, names = 0, now, 0
        else:
            excess, last, started, names = state
            now = max(now, last)
            drained = settings.dns_volume_allowance_bits * (now - last) // _US
            if drained >= excess:
                excess, started, names = 0, now, 0
            else:
                excess -= drained
        excess += bits
        names += 1
        journal.set_item(self.carried_bits, key, (excess, now, started, names))
        if excess < settings.dns_volume_threshold_kib * 8192:
            return None
        emit_key = ("DNS_TUNNEL_VOLUME", key)
        touched.append(emit_key)
        if not self._can_emit(emit_key, now, journal):
            return None
        journal.set_item(self.carried_bits, key, (0, now, now, 0))
        span = (now - started) // _US
        return self._result(
            event, "DNS_TUNNEL_VOLUME", src,
            f"{src} queried {names} new subdomains of {parent} over {span}s, names that could carry "
            f"about {excess // 8192} KiB beyond a {settings.dns_volume_allowance_bits} bit/s allowance",
            {
                "carried_kib": excess // 8192,
                "threshold": settings.dns_volume_threshold_kib,
                "allowance_bits_per_second": settings.dns_volume_allowance_bits,
                "new_subdomains": names,
                "span_seconds": span,
                "registrable_domain": parent,
                **public_suffix.provenance(),
            },
        )

    # ------------------------------------------------- by the host attacked
    def _shared_rules(self, event, src, dst, now, journal, touched):
        """Take down what this event says about the hosts at both ends, and the rules that can now judge it."""
        protocol, flags = event.protocol, event.tcp_flags
        udp = protocol in {"UDP", "DNS"} and not flags
        self._sent(event, src, dst, now, udp, journal)
        if protocol in {"ICMP", "ICMPV6"}:
            return [self._icmp_tunnel]
        request = protocol == "TCP" and "SYN" in flags and "ACK" not in flags
        if event.dst_port is None or src == dst or not (udp or request):
            return []
        address = _canonical(dst)
        if address.is_multicast or address == _LIMITED_BROADCAST or address.is_loopback:
            return []
        inside = is_internal(src, self._internal_networks)
        if udp:
            if event.dst_port in AMPLIFIERS:
                question = (src, dst, event.dst_port)
                slot = now // ASKED_US
                if slot > self.asked_slot or slot < self.asked_slot - 2:    # the latter after a line with a wrong clock
                    journal.set_field(self, "asked_slot", slot)
                    journal.set_field(self, "asked", {q: at for q, at in self.asked.items() if 0 <= slot - at <= 1})
                if self.asked.get(question) != slot and (question in self.asked or len(self.asked) < MAX_ASKED):
                    journal.set_item(self.asked, question, slot)
            if inside:
                return []
        elif inside and is_public(dst, self._internal_networks):
            return []
        if self.allowlist and self._allowlisted(src):
            return []
        victim = self.victims.get(dst)
        if victim is None or now < victim.last - 60 * _US:
            # A line far back in time follows one with a wrong clock: its counts would all fall into one second.
            victim = _Victim(now)
            journal.set_item(self.victims, dst, victim)
        elif now > victim.last:
            journal.set_field(victim, "last", now)
        touched.append(("victim", dst))
        if udp:
            return [self._udp_reflection, self._udp_flood]
        rules = [self._distributed_syn_flood, self._shared_port_scan]
        if event.dst_port in GUESSED_SERVICES:
            rules.append(self._distributed_brute_force)
        return rules

    def _sent(self, event, src, dst, now, udp, journal):
        """What a host under watch sends: an answer to a request, a reply to UDP, or only a sign that it is heard."""
        port = event.dst_port
        victim = self.victims.get(src)
        if victim is not None:
            if victim.spoke is None or now - victim.spoke >= _US:
                journal.set_field(victim, "spoke", now)
            if udp and dst in victim.udp:
                received, replied = victim.udp[dst]
                journal.set_item(victim.udp, dst, (received, replied + 1))
                journal.set_field(victim, "udp_all", (victim.udp_all[0], victim.udp_all[1] + 1))
            elif udp and victim.late_ports and (
                    event.src_port in victim.late_ports or len(victim.late_ports) >= MAX_LATE_PORTS):
                # It goes to a sender beyond those followed one by one, whose packets are in the sum too.
                journal.set_field(victim, "udp_all", (victim.udp_all[0], victim.udp_all[1] + 1))
            elif event.protocol == "TCP" and event.tcp_flags.intersection({"SYN", "RST"}):
                flags = event.tcp_flags
                opened = "SYN" in flags and "ACK" in flags
                if opened and event.src_port in victim.probes:
                    when, first, _ = victim.probes[event.src_port]
                    journal.set_item(victim.probes, event.src_port, (when, first, "answered"))
                elif "RST" in flags and victim.probes.get(event.src_port, ("",) * 3)[2] == "asked":
                    when, first, _ = victim.probes[event.src_port]
                    journal.set_item(victim.probes, event.src_port, (when, first, "refused"))
                watched = victim.ports.get(event.src_port)
                if watched is not None and (opened or "RST" in flags):
                    self._handshake(watched, (dst, port), "answered" if opened else "refused", journal)
        victim = self.victims.get(dst)
        if victim is not None and event.protocol == "TCP" and "ACK" in event.tcp_flags and "RST" not in event.tcp_flags:
            watched = victim.ports.get(port)
            if watched is not None:
                self._handshake(watched, (src, event.src_port), "finished", journal)
                if watched.crowded is not None:
                    journal.admit(watched.regulars, src, (now,), SHARED_LOGIN_US, MAX_FLOOD_REGULARS)

    @staticmethod
    def _handshake(watched, client, outcome, journal):
        entry = watched.followed.get(client)
        if entry is not None and entry[1] in {"asked", "answered"} and entry[1] != outcome:
            journal.set_item(watched.followed, client, (entry[0], outcome))

    def _flooding(self, event, src, dst, now):
        """Whether this event is one more of a crowd: a request to a crowded port from a source that only ever sent
        requests, an answer reflected at a flooded host, or UDP from more senders than are counted."""
        victim = self.victims.get(dst)
        if victim is None:
            return False
        if event.protocol in {"UDP", "DNS"}:
            if victim.reflecting is not None and now - victim.reflecting <= FLOOD_SECONDS * _US \
                    and event.src_port in AMPLIFIERS:
                return True
            return (victim.slot == now // (FLOOD_SECONDS * _US) and len(victim.udp) >= MAX_UDP_SENDERS
                    and victim.udp_all[0] >= self.settings.udp_flood_packets and src not in victim.udp)
        if event.protocol != "TCP" or "SYN" not in event.tcp_flags or "ACK" in event.tcp_flags:
            return False
        watched = victim.ports.get(event.dst_port)
        return (watched is not None and watched.crowded is not None
                and now - watched.crowded <= FLOOD_SECONDS * _US and src not in watched.regulars)

    def _heard(self, victim, host, now):
        """Whether this capture lately held packets the host sent: only then does a missing reply mean anything."""
        when = max(victim.spoke or 0, self.speakers.get(host, 0))
        return when > 0 and now - when <= VISIBLE_US

    def _emit_shared(self, event, rule, target, subject, seen, now, journal, touched, message, evidence, *,
                     attacked=True):
        """Report `rule` for `subject` once per cooldown; LOW and undecided when this capture shows one direction."""
        key = (rule, (subject, seen))
        touched.append(key)
        if not self._can_emit(key, now, journal):
            return None
        if not seen:
            message += "; undecided, because this capture shows nothing sent back"
        return self._result(event, rule, target, message, {**evidence, "undecided": not seen},
                            severity=None if seen else "LOW", attacked=attacked)

    def _distributed_syn_flood(self, event, src, dst, now, journal, touched):
        victim, port, threshold = self.victims[dst], event.dst_port, self.settings.distributed_syn_flood_requests
        now = victim.last
        second = now // _US
        journal.count(victim.requests, second, (1,), FLOOD_SECONDS)
        watched = victim.ports.get(port)
        if watched is None:
            # A port is watched only once its host is busy: a scan of 65,535 ports is no 65,535 tables.
            if 4 * sum(n for _, n in victim.requests) < threshold:
                return None
            if len(victim.ports) >= MAX_FLOOD_PORTS:
                def weight(item):
                    return sum(n[1] for n in item[1].counts if n[0] > second - FLOOD_SECONDS)
                journal.drop(victim.ports, min(victim.ports.items(), key=weight)[0])
            watched = _Port()
            journal.set_item(victim.ports, port, watched)
        judged = unfinished = answered = 0
        while watched.followed and next(iter(watched.followed.values()))[0] < now - HANDSHAKE_US:
            outcome = journal.drop_first(watched.followed)[1]
            judged += 1
            unfinished += outcome in {"asked", "answered"}
            answered += outcome == "answered"
        journal.admit(watched.sources, src, (now,), FLOOD_SECONDS * _US, MAX_FLOOD_SOURCES)
        journal.admit(watched.followed, (src, event.src_port), (now, "asked"), HANDSHAKE_US, MAX_HANDSHAKES)
        journal.count(watched.counts, second, (1, judged, unfinished, answered), FLOOD_SECONDS)
        requests = sum(bucket[1] for bucket in watched.counts)
        if 4 * requests >= threshold and watched.crowded != now:
            journal.set_field(watched, "crowded", now)
        if requests < threshold:
            return None
        judged, unfinished, answered = (sum(b[i] for b in watched.counts) for i in range(2, 5))
        if (len(watched.sources) < FLOOD_SOURCES or judged < FLOOD_JUDGED
                or 100 * unfinished < FLOOD_UNFINISHED_PERCENT * judged):
            return None
        if watched.flooded != now:
            journal.set_field(watched, "flooded", now)
        seen = self._heard(victim, dst, now)
        more = " or more" if len(watched.sources) >= MAX_FLOOD_SOURCES else ""
        return self._emit_shared(
            event, "DISTRIBUTED_SYN_FLOOD", dst, (dst, port), seen, now, journal, touched,
            f"{requests} connection requests from {len(watched.sources)}{more} addresses reached {dst} port {port} "
            f"within {FLOOD_SECONDS}s, and {100 * unfinished // judged}% of those followed were never finished: a "
            "flood of forged requests, or a service that stopped answering",
            {"count": requests, "threshold": threshold, "window_seconds": FLOOD_SECONDS,
             "sources_at_least": len(watched.sources), "followed": judged, "never_finished": unfinished,
             "answered_by_host": answered, "attacked_port": port})

    def _udp_reflection(self, event, src, dst, now, journal, touched):
        port = event.src_port
        if (port not in AMPLIFIERS or event.byte_count < REFLECTED_BYTES
                or now // ASKED_US - self.asked.get((dst, src, port), -2) <= 1):
            return None
        victim, threshold = self.victims[dst], self.settings.udp_reflection_packets
        now = victim.last
        journal.count(victim.reflected, now // _US, (1, event.byte_count), FLOOD_SECONDS)
        journal.admit(victim.reflectors, src, (now, port), FLOOD_SECONDS * _US, MAX_FLOOD_SOURCES)
        packets = sum(bucket[1] for bucket in victim.reflected)
        if packets < threshold or len(victim.reflectors) < REFLECTORS:
            return None
        if victim.reflecting != now:
            journal.set_field(victim, "reflecting", now)
        seen = self._heard(victim, dst, now)
        services = sorted({used for _, used in victim.reflectors.values()})
        more = " or more" if len(victim.reflectors) >= MAX_FLOOD_SOURCES else ""
        return self._emit_shared(
            event, "UDP_REFLECTION", dst, dst, seen, now, journal, touched,
            f"{packets} large answers from {len(victim.reflectors)}{more} servers (UDP port "
            f"{', '.join(map(str, services))}) reached {dst} within {FLOOD_SECONDS}s, and it asked none of them: "
            "somebody sends questions in its name to flood it",
            {"packets": packets, "threshold": threshold, "window_seconds": FLOOD_SECONDS,
             "bytes": str(sum(bucket[2] for bucket in victim.reflected)),
             "sources_at_least": len(victim.reflectors), "service_ports": services})

    def _udp_flood(self, event, src, dst, now, journal, touched):
        victim, threshold = self.victims[dst], self.settings.udp_flood_packets
        now = victim.last
        slot = now // (FLOOD_SECONDS * _US)
        if victim.slot != slot:
            journal.set_field(victim, "slot", slot)
            journal.set_field(victim, "udp", {})
            journal.set_field(victim, "udp_all", (0, 0))
            journal.set_field(victim, "late_ports", frozenset())
        received = replied = 0
        if src in victim.udp or len(victim.udp) < MAX_UDP_SENDERS:
            received, replied = victim.udp.get(src, (0, 0))
            received += 1
            journal.set_item(victim.udp, src, (received, replied))
        elif event.dst_port not in victim.late_ports and len(victim.late_ports) < MAX_LATE_PORTS:
            journal.set_field(victim, "late_ports", victim.late_ports | {event.dst_port})
        everything, answers = victim.udp_all
        if event.src_port not in AMPLIFIERS:        # answers nobody asked for are UDP_REFLECTION's to count
            everything += 1
            journal.set_field(victim, "udp_all", (everything, answers))
        seen = self._heard(victim, dst, now)
        if received >= threshold and 100 * replied < UDP_REPLY_PERCENT * received:
            return self._emit_shared(
                event, "UDP_FLOOD", src, (src, dst), seen, now, journal, touched,
                f"{received} UDP packets from {src} reached {dst} within {FLOOD_SECONDS}s, and it sent {replied} back",
                {"packets": received, "replies": replied, "threshold": threshold, "window_seconds": FLOOD_SECONDS,
                 "sources_at_least": 1, "attacked_port": event.dst_port}, attacked=False)
        if (everything >= 5 * threshold and len(victim.udp) >= REFLECTORS
                and 100 * answers < UDP_REPLY_PERCENT * everything):
            more = " or more" if len(victim.udp) >= MAX_UDP_SENDERS else ""
            return self._emit_shared(
                event, "UDP_FLOOD", dst, ("many", dst), seen, now, journal, touched,
                f"{everything} UDP packets from {len(victim.udp)}{more} addresses reached {dst} within "
                f"{FLOOD_SECONDS}s, and it sent {answers} back",
                {"packets": everything, "replies": answers, "threshold": 5 * threshold,
                 "window_seconds": FLOOD_SECONDS, "sources_at_least": len(victim.udp),
                 "attacked_port": event.dst_port})
        return None

    def _shared_port_scan(self, event, src, dst, now, journal, touched):
        victim, threshold = self.victims[dst], self.settings.shared_scan_distinct_ports
        now = victim.last
        if not journal.admit(victim.probes, event.dst_port, (now, src, "asked"), SHARED_SCAN_US, MAX_SHARED_PROBES):
            return None
        seen = self._heard(victim, dst, now)
        held = self.last_emitted.get(("SHARED_PORT_SCAN", (dst, seen)))
        if len(victim.probes) < threshold or (
                held is not None and now - held < self.settings.alert_cooldown_seconds * _US):
            return None
        # A request just sent may still be answered: it counts once refused, or left without an answer for a while.
        closed = [first for when, first, outcome in victim.probes.values()
                  if outcome == "refused" or (outcome == "asked" and when < now - HANDSHAKE_US)]
        shares: dict[str, int] = {}
        for first in closed:
            shares[first] = shares.get(first, 0) + 1
        # What one address does by itself is PORT_SCAN's, SLOW_SCAN's or SEQUENTIAL_SCAN's to report.
        if len(closed) < threshold or len(shares) < SHARED_SCAN_SOURCES or 4 * max(shares.values()) > len(closed):
            return None
        return self._emit_shared(
            event, "SHARED_PORT_SCAN", dst, dst, seen, now, journal, touched,
            f"{len(shares)} addresses together tried {len(closed)} different ports of {dst} within "
            f"{SHARED_SCAN_US // _US}s that did not open, none of them many: one scan shared between them",
            {"distinct_ports": len(closed), "threshold": threshold, "window_seconds": SHARED_SCAN_US // _US,
             "sources_at_least": len(shares), "most_by_one": max(shares.values())})

    def _distributed_brute_force(self, event, src, dst, now, journal, touched):
        if is_internal(src, self._internal_networks):
            return None
        victim, port, threshold = self.victims[dst], event.dst_port, self.settings.distributed_brute_force_networks
        now = victim.last
        networks = journal.get_or_create(victim.logins, port, OrderedDict)
        parsed = _canonical(src)
        network = int(parsed) >> (8 if parsed.version == 4 else 64)
        journal.admit(networks, (parsed.version, network), (now,), SHARED_LOGIN_US, MAX_LOGIN_NETWORKS)
        # Within the first seconds a flood of forged requests to this port looks the same: wait until it would show.
        if len(networks) < threshold or now - next(iter(networks.values()))[0] < FLOOD_SECONDS * _US:
            return None
        watched = victim.ports.get(port)
        if watched is not None and watched.flooded is not None and now - watched.flooded <= SHARED_LOGIN_US:
            return None
        service = AUTH_SERVICES[port]
        more = " or more" if len(networks) >= MAX_LOGIN_NETWORKS else ""
        return self._emit_shared(
            event, "DISTRIBUTED_BRUTE_FORCE", dst, (dst, port), True, now, journal, touched,
            f"{len(networks)}{more} different networks opened {service}/{port} on {dst} within "
            f"{SHARED_LOGIN_US // _US}s: passwords guessed from many addresses, or a service many people use",
            {"networks": len(networks), "threshold": threshold, "window_seconds": SHARED_LOGIN_US // _US,
             "service": service, "service_port": port})

    def _icmp_tunnel(self, event, src, dst, now, journal, touched):
        extra = self._internal_networks
        if is_internal(src, extra) and is_public(dst, extra):
            key, way = (src, dst), 0
        elif is_public(src, extra) and is_internal(dst, extra):
            key, way = (dst, src), 2
        else:
            return None
        settings, (inside, outside) = self.settings, key
        touched.append(("ping", key))
        minutes = journal.get_or_create(self.pings, key, deque)
        minute = now // (60 * _US)
        if minutes and minute < minutes[-1][0] - 1:
            minutes = deque()                       # it follows a line with a wrong clock
            journal.set_item(self.pings, key, minutes)
        amounts = [0, 0, 0, 0]
        amounts[way], amounts[way + 1] = 1, max(0, event.byte_count - PING_BYTES)
        journal.count(minutes, minute, tuple(amounts), PING_MINUTES)
        if len(minutes) < PING_BUSY_MINUTES:
            return None
        out, out_bytes, into, into_bytes = (sum(b[i] for b in minutes) for i in range(1, 5))
        pings, carried = max(out, into), max(out_bytes, into_bytes)
        if carried < settings.icmp_tunnel_kib * 1024 and pings < settings.icmp_tunnel_pings:
            return None
        kib = carried // 1024
        return self._emit_shared(
            event, "ICMP_TUNNEL", outside, key, True, now, journal, touched,
            f"{out} pings from internal {inside} to public {outside} and {into} back within "
            f"{60 * PING_MINUTES}s, one way carrying {kib} KiB more than ordinary pings do: data hidden in pings, or "
            "a line test left running",
            {"pings": pings, "threshold": settings.icmp_tunnel_pings, "carried_kib": kib,
             "threshold_kib": settings.icmp_tunnel_kib, "window_seconds": 60 * PING_MINUTES,
             "pings_out": out, "pings_in": into, "minutes": len(minutes)}, attacked=False)

    # -------------------------------------------------------------- helpers
    def _can_emit(self, key: tuple[str, Any], now: int, journal: _Journal) -> bool:
        previous = self.last_emitted.get(key)
        cooldown = self.settings.alert_cooldown_seconds * _US
        if previous is not None and now - previous < cooldown:
            return False
        journal.set_item(self.last_emitted, key, now)
        return True

    def _allowlisted(self, address: str) -> bool:
        parsed = _canonical(address)
        forms = [parsed]
        if parsed in _NAT64_WELL_KNOWN:
            # An IPv4 host reached through NAT64 is allowlisted by its IPv4 address, as the watchlist matches it
            # and as the core detector's allowlist reads a source.
            forms.append(ipaddress.IPv4Address(int(parsed) & 0xFFFFFFFF))
        return any(form in network for form in forms for network in self.allowlist
                   if network.version == form.version)

    def _result(self, event, rule_id, target, message, evidence, *, severity=None, attacked=False):
        """`attacked`: the target is the host under attack, so having it on the allowlist hides nothing."""
        description = BY_ID[rule_id]
        evidence = dict(evidence)
        # Record the event's own spelling so it compares equal to src_ip/dst_ip.
        is_source = target == str(_canonical(event.src_ip))
        evidence["response_target"] = event.src_ip if is_source else event.dst_ip
        evidence["detector_layer"] = description.layer
        suppressed = None
        if not attacked and self._allowlisted(target):
            suppressed = "source_allowlisted" if is_source else "target_allowlisted"
        return DetectionResult(
            detected_at=event.observed_at,
            rule_id=rule_id,
            severity=severity or description.severity,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            message=message,
            evidence=evidence,
            recommendation="ALERT",
            suppressed_reason=suppressed,
        )

    _STATE_MAPS: ClassVar[dict] = {"brute": "brute", "sweep": "sweep", "slow": "slow", "exfil": "exfil", "beacon": "beacon",
                   "churn": "churn", "arp": "arp", "nd": "nd", "trickle": "trickle", "walk": "walk",
                   "speaker": "speakers", "carried": "carried", "edge": "edges", "admin": "admins", "guess": "guess",
                   "answered": "answered", "querier": "queriers", "victim": "victims", "ping": "pings"}

    def _touch(self, item: tuple[str, Any]) -> None:
        lru = self.lru
        lru.pop(item, None)
        lru[item] = None
        while len(lru) > self.settings.max_tracked_keys:
            (kind, key), _ = lru.popitem(last=False)
            if kind in self._STATE_MAPS:
                getattr(self, self._STATE_MAPS[kind]).pop(key, None)
                if kind == "exfil":
                    self.exfil_totals.pop(key, None)
                elif kind == "walk":
                    self.walk_score.pop(key, None)
                elif kind == "carried":
                    self.carried_bits.pop(key, None)
                elif kind == "edge":
                    self.edge_starts.pop(key, None)
            else:
                self.last_emitted.pop((kind, key), None)

    def state_size(self) -> int:
        return (len(self.brute) + len(self.sweep) + len(self.slow) + len(self.exfil) + len(self.beacon)
                + len(self.churn) + len(self.trickle) + len(self.guess) + len(self.walk) + len(self.speakers) + len(self.carried)
                + len(self.edges) + len(self.admins) + len(self.answered) + len(self.queriers) + len(self.arp) + len(self.dhcp) + len(self.nd) + len(self.routers)
                + len(self.router_macs) + len(self.router_rebinds)
                + len(self.victims) + len(self.pings)
                + len(self.last_emitted))


def _is_dhcp_reply(event: PacketEvent) -> bool:
    """A DHCP OFFER/ACK from port 67, or a DHCPv6 ADVERTISE/REPLY from port 547."""
    if event.dhcp_message_type is None:
        return False
    # An IPv4-mapped IPv6 source is the IPv4 host, as every other check reads it.
    if event.src_port == 67:
        return event.dhcp_message_type in _DHCP_REPLIES and _canonical(event.src_ip).version == 4
    if event.src_port == 547:
        return event.dhcp_message_type in _DHCPV6_REPLIES and _canonical(event.src_ip).version == 6
    return False


def registry_document() -> dict[str, object]:
    """Describe the threat-signal layer; never a runtime dispatch table."""
    settings = ThreatDetectionSettings()
    return {
        "schema": "threat-signal-registry-v1",
        "layer": "threat-signals",
        "rules": [
            {
                "rule_id": rule_id,
                "severity": BY_ID[rule_id].severity,
                "measurement": BY_ID[rule_id].unit,
                "summary": BY_ID[rule_id].summary,
                "lookalikes": BY_ID[rule_id].lookalikes,
                "ruled_out_by": RULED_OUT_BY[rule_id],
                "attack": list(BY_ID[rule_id].attack),
                "response_party": BY_ID[rule_id].response_party,
            }
            for rule_id in THREAT_RULE_IDS
        ],
        "default_settings": {
            k: v for k, v in settings.__dict__.items()
            if k not in {"watchlist_path", "watchlist_severity", "decoy_ports", "decoy_addresses",
                         "dhcp_servers", "lateral_ports"}
            and not isinstance(v, tuple)
        },
        "auth_services": {str(port): name for port, name in sorted(AUTH_SERVICES.items())},
        "state": {
            "bound": "each key holds at most its rule threshold; one LRU caps all keys",
            "time": "exact integer microseconds; out-of-order times clamp to the key's newest",
            "atomicity": "staged behind an undo journal; rolled back unless the audit bundle commits",
        },
        "interpretation": "heuristic findings for review; no maliciousness or accuracy verdict",
        "network_access_performed": False,
        "action_status": "not_attempted",
    }


# Imported last to avoid a cycle; the watchlist module has no detector imports.
from .watchlist import Watchlist  # noqa: E402
