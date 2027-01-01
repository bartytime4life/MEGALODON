"""One closed catalog of every detector rule a stored finding may carry.

Projection, AI evidence and browser validators are fail-closed: an unknown
``rule_id`` makes them refuse the whole response. They therefore derive their
closed sets from this catalog instead of repeating literal rule lists. The
catalog describes rules; it never configures, dispatches or enables them.
"""

from __future__ import annotations

from dataclasses import dataclass
import json


@dataclass(frozen=True)
class RuleDescription:
    rule_id: str
    layer: str
    severity: str
    measurement_key: str
    unit: str
    windowed: bool
    summary: str
    lookalikes: str
    attack: tuple[str, ...]
    review_category: str
    response_party: str


CORE_LAYER = "core-specification"
THREAT_LAYER = "threat-signals"

RULES: tuple[RuleDescription, ...] = (
    RuleDescription(
        "SYN_FLOOD", CORE_LAYER, "HIGH", "count", "SYN events", True,
        "The recorded SYN_FLOOD rule identifies SYN activity for review.",
        "Legitimate load or authorized testing can produce similar patterns.",
        ("T1498",), "traffic_volume", "source",
    ),
    RuleDescription(
        "PORT_SCAN", CORE_LAYER, "MEDIUM", "distinct_ports", "distinct destination ports", True,
        "The recorded PORT_SCAN rule identifies a port-access pattern for review.",
        "Inventory work and authorized testing can produce similar patterns.",
        ("T1046",), "discovery", "source",
    ),
    RuleDescription(
        "DNS_TUNNELING", CORE_LAYER, "CRITICAL", "dns_query_length", "DNS query length", False,
        "The recorded DNS_TUNNELING rule identifies DNS metadata for review.",
        "A long DNS query can be legitimate; this finding does not prove tunneling.",
        ("T1071.004",), "dns", "source",
    ),
    RuleDescription(
        "BRUTE_FORCE", THREAT_LAYER, "HIGH", "attempts", "connection attempts", True,
        "Repeated connection attempts from one source reached one authentication service.",
        "Reconnecting clients, health checks and configuration tools can retry the same service.",
        ("T1110",), "credential_access", "source",
    ),
    RuleDescription(
        "HOST_SWEEP", THREAT_LAYER, "MEDIUM", "distinct_hosts", "distinct internal hosts", True,
        "One source contacted many distinct internal hosts in a short window.",
        "Inventory scanners, backup agents and network discovery features sweep subnets too.",
        ("T1018", "T1046"), "discovery", "source",
    ),
    RuleDescription(
        "DATA_EXFILTRATION", THREAT_LAYER, "HIGH", "mebibytes", "MiB sent outbound", True,
        "An internal host sent a large volume of reported bytes to one public address.",
        "Cloud backup, file sync, video calls and uploads can send the same volume.",
        ("T1041", "T1048"), "traffic_volume", "destination",
    ),
    RuleDescription(
        "BEACONING", THREAT_LAYER, "MEDIUM", "intervals", "regular intervals", True,
        "Connection starts from one host to one public service repeated at a near-constant interval.",
        "Update checks, telemetry, keep-alives and monitoring agents also poll on a schedule.",
        ("T1071", "T1573"), "command_and_control", "destination",
    ),
    RuleDescription(
        "DECOY_TOUCH", THREAT_LAYER, "CRITICAL", "contacts", "decoy contacts", False,
        "A source contacted a decoy port or unassigned decoy address that no legitimate client uses.",
        "A misconfigured client, a stale DNS record or an operator's own test can touch a decoy.",
        ("T1046", "T1018"), "discovery", "source",
    ),
    RuleDescription(
        "IOC_MATCH", THREAT_LAYER, "HIGH", "matches", "watchlist matches", False,
        "An address in this event matched an operator-supplied watchlist indicator.",
        "Indicator lists go stale; shared hosting and reassigned addresses cause false matches.",
        ("T1071",), "threat_intelligence", "matched",
    ),
    # Appended, never inserted: earlier HUD snapshot exports label by position.
    RuleDescription(
        "DGA_DOMAIN", THREAT_LAYER, "MEDIUM", "signals", "name signals", False,
        "A looked-up domain reads like a machine-generated or encoded name.",
        "CDNs, trackers, ad networks and some cloud services also use random-looking names.",
        ("T1568.002",), "dns", "source",
    ),
    RuleDescription(
        "DNS_TUNNEL_CHURN", THREAT_LAYER, "HIGH", "distinct_subdomains", "distinct subdomains", True,
        "One host queried many distinct subdomains of one domain in a short window.",
        "Some telemetry, anti-spam and CDN services encode data in subdomains on purpose.",
        ("T1071.004", "T1048.003"), "dns", "source",
    ),
    RuleDescription(
        "TLS_WITHOUT_SNI", THREAT_LAYER, "LOW", "handshakes", "handshakes without SNI", False,
        "An internal host opened TLS directly to a public address without naming a server.",
        "Some apps, VPNs, IoT devices and peer-to-peer software connect to bare addresses too.",
        ("T1573", "T1071.001"), "command_and_control", "destination",
    ),
    RuleDescription(
        "ARP_SPOOFING", THREAT_LAYER, "HIGH", "rebinds", "ARP address rebinds", False,
        "A local address was claimed by a different hardware address soon after another answered for it.",
        "Failover pairs, virtual machines, docking stations and a replaced device can rebind an address.",
        ("T1557.002",), "credential_access", "source",
    ),
    RuleDescription(
        "ROGUE_DHCP", THREAT_LAYER, "HIGH", "replies", "DHCP replies from an unexpected server", False,
        "A DHCP server outside the expected set offered or confirmed an address lease.",
        "Redundant DHCP servers, a DHCP relay, a new router, mesh Wi-Fi nodes and phone hotspots also answer DHCP.",
        ("T1557.003",), "credential_access", "source",
    ),
    RuleDescription(
        "NDP_SPOOFING", THREAT_LAYER, "HIGH", "rebinds", "IPv6 neighbour rebinds", False,
        "A local IPv6 address was claimed by a different hardware address soon after another answered for it.",
        "Failover pairs, virtual machines, docking stations and a replaced device can rebind an address.",
        ("T1557",), "credential_access", "source",
    ),
    RuleDescription(
        "ROGUE_IPV6_ROUTER", THREAT_LAYER, "HIGH", "advertisements",
        "Router advertisements from an unexpected router", False,
        "An IPv6 router advertisement came from a router outside the expected set, or an expected router's hardware "
        "address changed.",
        "A replaced router, a new router, mesh Wi-Fi nodes, phone hotspots and virtual machine hosts also advertise "
        "IPv6 routes.",
        ("T1557",), "credential_access", "source",
    ),
    RuleDescription(
        "DNS_BYPASS", THREAT_LAYER, "MEDIUM", "connections", "DNS connections that skip the local resolvers",
        False,
        "An internal host sent DNS, DNS over TLS or DNS over HTTPS to a resolver outside the expected set.",
        "Browsers with secure DNS turned on, VPN clients, some phones and smart TVs use public resolvers too.",
        ("T1071.004", "T1572"), "dns", "destination",
    ),
    RuleDescription(
        "SLOW_SCAN", THREAT_LAYER, "MEDIUM", "distinct_ports", "distinct destination ports", True,
        "One source tried many distinct ports on one host, paced too slowly for the port-scan rule's window.",
        "File-transfer data connections, service monitors and some peer-to-peer software also open many "
        "ports between two hosts.",
        ("T1046",), "discovery", "source",
    ),
    RuleDescription(
        "OAST_CALLBACK", THREAT_LAYER, "HIGH", "lookups", "lookups of an out-of-band testing domain", False,
        "A host looked up a name under a public out-of-band testing service: a test or attack payload ran on it.",
        "Your own authorized scanner's out-of-band checks, and security tools you run on this host, cause the "
        "same lookups.",
        ("T1071.004",), "dns", "source",
    ),
    RuleDescription(
        "SEQUENTIAL_SCAN", THREAT_LAYER, "MEDIUM", "net_failures", "net failed first contacts", False,
        "One source's first contacts to hosts and ports were refused or unanswered far more often than "
        "answered, however slowly they were made.",
        "Software looking for a service that has moved or stopped, or a misconfigured client, fails its first "
        "contacts too.",
        ("T1046", "T1018"), "discovery", "source",
    ),
    RuleDescription(
        "SLOW_EXFILTRATION", THREAT_LAYER, "MEDIUM", "excess_mebibytes", "MiB above the upload allowance", False,
        "An internal host kept sending one public address more than the upload allowance until the excess "
        "added up, even though no short window held a large volume.",
        "Cloud backup, photo and file sync, long video calls and large uploads keep a steady upload too.",
        ("T1041", "T1048"), "traffic_volume", "destination",
    ),
    RuleDescription(
        "DNS_TUNNEL_VOLUME", THREAT_LAYER, "HIGH", "carried_kib", "KiB new subdomain names could carry", False,
        "One host's new subdomains of one domain could carry more data than the allowance, however slowly "
        "they were looked up.",
        "Some telemetry, anti-spam, anti-malware and CDN services encode data in subdomains on purpose.",
        ("T1071.004", "T1048.003"), "dns", "source",
    ),
    RuleDescription(
        "LATERAL_NEW_EDGE", THREAT_LAYER, "MEDIUM", "new_edges", "new internal admin connections", False,
        "After the learning period, one internal host opened a remote-administration service (SSH, SMB, RPC, "
        "RDP, VNC or WinRM) on another internal host for the first time.",
        "A new computer, an administrator's new task, a backup or management agent, or a pair last used "
        "before the stored history a restart relearns from produces first connections too.",
        ("T1021",), "lateral_movement", "source",
    ),
    RuleDescription(
        "DIRECT_IP_CONNECT", THREAT_LAYER, "LOW", "connections", "connections to unnamed addresses", False,
        "An internal host that looks names up through visible DNS opened a connection to a public address "
        "that no DNS answer seen here had named.",
        "Browsers and apps using DNS over HTTPS, peer-to-peer and game clients, VPNs, apps with built-in "
        "addresses, and names looked up before capture or learning began connect to unnamed addresses too.",
        ("T1071",), "command_and_control", "destination",
    ),
    RuleDescription(
        "LOOKALIKE_DOMAIN", THREAT_LAYER, "MEDIUM", "lookups", "lookups of a look-alike domain", False,
        "A host looked up or connected to a name that imitates one of the domains you listed as worth "
        "imitating, by look-alike characters, a one-letter typo, an added word, another suffix or by spelling "
        "it in front of another domain.",
        "Brands register many of their own look-alikes, typing mistakes land on parked domains, and real "
        "companies have similar names.",
        ("T1071.001",), "dns", "source",
    ),
    RuleDescription(
        "SLOW_BRUTE_FORCE", THREAT_LAYER, "MEDIUM", "attempts", "connection attempts", False,
        "Connection attempts from one source to one authentication service came faster than a normal client's "
        "for long enough to add up, paced below the brute-force window.",
        "Scripts, backups and configuration tools that open a new SSH or mail connection every minute or two, "
        "and monitors that check a login service, add up the same way.",
        ("T1110",), "credential_access", "source",
    ),
    # A response party of "none": the finding names no address to act on. Its senders are many, or can be forged, and
    # the host it is about is the one attacked.
    RuleDescription(
        "DISTRIBUTED_SYN_FLOOD", THREAT_LAYER, "HIGH", "count", "SYN events", True,
        "Many addresses together sent one service far more connection requests than it can hold open, and most were "
        "never finished.",
        "A service that crashed or stopped answering leaves its real visitors' requests unfinished too.",
        ("T1498.001", "T1499.001"), "traffic_volume", "none",
    ),
    RuleDescription(
        "UDP_REFLECTION", THREAT_LAYER, "HIGH", "packets", "large UDP answers nobody asked for", True,
        "Many servers sent one host large UDP answers to questions it never asked.",
        "A name server or time server whose own questions this capture does not show receives such answers too.",
        ("T1498.002",), "traffic_volume", "none",
    ),
    RuleDescription(
        "UDP_FLOOD", THREAT_LAYER, "MEDIUM", "packets", "UDP packets", True,
        "One host received very many UDP packets and sent almost nothing back.",
        "A one-way video or radio stream, and some VPN and camera traffic, is hardly answered either.",
        ("T1498.001",), "traffic_volume", "none",
    ),
    RuleDescription(
        "SHARED_PORT_SCAN", THREAT_LAYER, "MEDIUM", "distinct_ports", "distinct destination ports", True,
        "Many addresses each tried a few ports of one host, and together a great many that did not open.",
        "A host open to the whole internet is tried by unrelated scanners all day, and a peer-to-peer program that "
        "stopped leaves others trying its old ports.",
        ("T1046", "T1595.001"), "discovery", "none",
    ),
    RuleDescription(
        "DISTRIBUTED_BRUTE_FORCE", THREAT_LAYER, "MEDIUM", "networks", "different networks", True,
        "Many different networks opened one sign-in service of one host within minutes.",
        "A code server, file server or remote desktop that many people use from many places looks the same.",
        ("T1110",), "credential_access", "none",
    ),
    RuleDescription(
        "ICMP_TUNNEL", THREAT_LAYER, "MEDIUM", "pings", "pings one way", True,
        "Pings between an internal host and one public address were so large or so frequent, minute after minute, "
        "that they could carry data.",
        "A line test with large packets, and a monitor that pings several times a second, look the same.",
        ("T1095", "T1572"), "command_and_control", "none",
    ),
)

BY_ID: dict[str, RuleDescription] = {rule.rule_id: rule for rule in RULES}
ALL_RULE_IDS: tuple[str, ...] = tuple(rule.rule_id for rule in RULES)
# The check that would show the usual innocent explanation is the right one, so the finding is a false alarm.
# Each names something an operator can look at, not a verdict MEGALODON reaches. A check that comes back
# negative does not prove an attack either; it only removes that one explanation.
RULED_OUT_BY: dict[str, str] = {
    "SYN_FLOOD": "The source is a load test or service you run, and its handshakes completed at the same rate.",
    "PORT_SCAN": "The source is a scanner or inventory tool you run, and its schedule matches the finding's time.",
    "DNS_TUNNELING": "The long name belongs to a service you use (a CDN, anti-spam or telemetry domain) and the "
                     "host's other lookups to it look the same.",
    "BRUTE_FORCE": "The attempts came from your own client, monitor or configuration tool, and the service log "
                   "shows them succeeding or retrying one known account.",
    "SLOW_BRUTE_FORCE": "The attempts came from your own script, backup, configuration tool or monitor on a fixed "
                        "schedule, and the service log shows them succeeding as one known account.",
    "HOST_SWEEP": "The source is an inventory, backup or discovery agent you run, on its usual schedule.",
    "DATA_EXFILTRATION": "The destination belongs to a backup, sync, video or upload service the host is set up "
                         "to use, and the volume matches a job or upload you know of.",
    "BEACONING": "The destination and interval belong to an update, telemetry or monitoring agent installed on "
                 "the host.",
    "DECOY_TOUCH": "The touch came from a client you can name whose setting or DNS record points at the decoy, "
                   "or from your own test.",
    "IOC_MATCH": "The indicator's source no longer lists it, or the address now belongs to shared hosting "
                 "serving a site the host meant to reach.",
    "DGA_DOMAIN": "The name resolves under a CDN, tracker or cloud service the host uses, and other hosts look "
                  "up names of the same shape.",
    "DNS_TUNNEL_CHURN": "The domain belongs to a telemetry, anti-spam or CDN service that encodes data in "
                        "subdomains on purpose.",
    "TLS_WITHOUT_SNI": "The address belongs to an app, VPN or device on the host that is known to connect to "
                       "bare addresses.",
    "ARP_SPOOFING": "Both hardware addresses belong to devices you can name: a failover pair, a virtual machine, "
                    "a dock or a replaced device.",
    "ROGUE_DHCP": "The server is a router, mesh node or hotspot you added, or the reply came through your own DHCP "
                  "relay; add its address to the expected set.",
    "NDP_SPOOFING": "Both hardware addresses belong to devices you can name: a failover pair, a virtual machine, "
                    "a dock or a replaced device.",
    "ROGUE_IPV6_ROUTER": "The router is one you added (a new router, mesh node, hotspot or VM host); add it to the "
                         "expected set. Or you replaced the expected router and know the new hardware address.",
    "DNS_BYPASS": "The host's browser, VPN or device is set to use that resolver on purpose.",
    "SLOW_SCAN": "The ports belong to a file transfer, monitor or peer-to-peer app running between the two hosts.",
    "OAST_CALLBACK": "An authorized scanner or security tool you ran was testing this host at that time.",
    "SEQUENTIAL_SCAN": "The source is looking for a service you moved or stopped; its failed contacts go to that "
                       "service's old address or port.",
    "SLOW_EXFILTRATION": "The destination belongs to a backup, sync, video or upload service the host uses, and "
                         "the sending matches a job or upload you know of.",
    "DNS_TUNNEL_VOLUME": "The domain belongs to a telemetry, anti-spam, anti-malware or CDN service that encodes "
                         "data in subdomains on purpose.",
    "LATERAL_NEW_EDGE": "An administrator, a new computer, or a backup or management agent you can name made the "
                        "connection, at a time that matches its task.",
    "LOOKALIKE_DOMAIN": "The domain belongs to the brand you listed (a regional or campaign domain it owns), or a "
                        "person mistyped the name and the lookup went nowhere.",
    "DIRECT_IP_CONNECT": "The host's browser or app uses DNS over HTTPS, or the app is known to connect to "
                         "built-in addresses, or the name was looked up before capture began.",
    "DISTRIBUTED_SYN_FLOOD": "The service was down or restarting at that time, and its own log or the operator says "
                             "why.",
    "UDP_REFLECTION": "The host is a name server or time server you run, and its own log shows it asked those servers.",
    "UDP_FLOOD": "The sender is a stream, camera, call or VPN the host was using at that time.",
    "SHARED_PORT_SCAN": "The host ran a peer-to-peer or file-transfer program that used those ports shortly before.",
    "DISTRIBUTED_BRUTE_FORCE": "The service's own log shows those networks signing in as people who use it.",
    "ICMP_TUNNEL": "The address is one you or a monitoring tool pings on purpose, with that size and pace.",
}

# The same finding for a home or small-office owner: what happened, in everyday words, and the first thing to do.
# Written for someone who does not know the rule names. Like RULED_OUT_BY it states what was seen, never a verdict.
PLAIN_WORDS: dict[str, tuple[str, str]] = {
    "SYN_FLOOD": ("One computer sent a flood of connection requests, enough to slow a service down.",
                  "Check whether a service was slow at that time and whether the sender is a device you know."),
    "PORT_SCAN": ("A computer knocked on many doors (ports) of one of your devices to see which are open.",
                  "If you do not know the sender, check that only the services you need are open."),
    "DNS_TUNNELING": ("A device asked for an unusually long internet name, a way data can be hidden in lookups.",
                      "Find which app on that device made the lookup and whether you trust it."),
    "BRUTE_FORCE": ("One computer connected to a sign-in service many times in a row, as password guessing does.",
                    "Make sure that service uses a strong password or a key, and that you know the sender."),
    "HOST_SWEEP": ("One computer contacted many of your devices in a short time, looking for what is there.",
                   "Check whether the sender is a tool you run, such as a network scanner or a backup app."),
    "DATA_EXFILTRATION": ("A device sent a large amount of data to one place in a short time.",
                          "Check whether a backup, upload or sync you know of was running then."),
    "BEACONING": ("A device contacted the same place on a steady timer, like a check-in.",
                  "Find which app makes those contacts; updaters and chat apps do this too."),
    "DECOY_TOUCH": ("Something touched a decoy you set up that nothing should use.",
                    "Treat it as worth a look now: find the device that touched it."),
    "IOC_MATCH": ("A device talked to an address or name on a list of known bad places.",
                  "Find which device and app made the contact, and check the list entry is current."),
    "DGA_DOMAIN": ("A device looked up a name that looks randomly made, as some unwanted software does.",
                   "Find which app made the lookup; some ad, tracking and cloud services use names like this."),
    "DNS_TUNNEL_CHURN": ("A device looked up many different names under one domain in a minute.",
                         "Check whether that domain belongs to a security, telemetry or content service."),
    "TLS_WITHOUT_SNI": ("A device opened an encrypted connection without saying which site it wanted.",
                        "Find which app made the connection; some VPNs and devices do this."),
    "ARP_SPOOFING": ("Two devices claimed the same local address, which can let one listen to another.",
                     "Check both devices; a router swap or a virtual machine can also do this."),
    "ROGUE_DHCP": ("A device you have not approved offered network settings to others.",
                   "Find it: a new router, mesh point or phone hotspot can do this."),
    "NDP_SPOOFING": ("Two devices claimed the same local IPv6 address, which can let one listen to another.",
                     "Check both devices; a router swap or a virtual machine can also do this."),
    "ROGUE_IPV6_ROUTER": ("A device you have not approved announced itself as a router.",
                          "Find it: a new router, mesh point or computer sharing its connection can do this."),
    "DNS_BYPASS": ("A device skipped your usual name lookup service and used another one.",
                   "Check whether that device or its browser is set to use a different service on purpose."),
    "SLOW_SCAN": ("A computer slowly checked many doors (ports) of one device over half an hour.",
                  "If you do not know the sender, check that only the services you need are open."),
    "OAST_CALLBACK": ("A device looked up a name used by security testing tools to confirm a weakness.",
                      "Check whether you or someone you hired ran a security test then."),
    "SEQUENTIAL_SCAN": ("A computer kept trying places on your network that did not answer, like someone "
                        "searching in the dark.",
                        "If you do not know the sender, find it; a stale setting can also do this."),
    "SLOW_EXFILTRATION": ("A device kept sending data out at a steady pace for a long time.",
                          "Check whether a backup, sync, video call or upload you know of was running."),
    "DNS_TUNNEL_VOLUME": ("A device sent a lot of information through name lookups to one domain.",
                          "Check whether that domain belongs to a security, telemetry or content service."),
    "LATERAL_NEW_EDGE": ("One of your devices connected to another for remote control for the first time.",
                         "Check whether you or an app you trust started that remote connection."),
    "DIRECT_IP_CONNECT": ("A device connected to an internet address without looking up its name first.",
                          "Find which app made the connection; some apps carry fixed addresses."),
    "LOOKALIKE_DOMAIN": ("A device looked up a name that imitates one of your own names.",
                         "Be careful with links or messages that led there, and find which app made the lookup."),
    "SLOW_BRUTE_FORCE": ("One computer kept connecting to a sign-in service, slowly, over a long time.",
                         "Make sure that service uses a strong password or a key, and that you know the sender."),
    "DISTRIBUTED_SYN_FLOOD": ("Many computers together started connections to one of your services and never finished "
                              "them, which can make it stop answering.",
                              "Check whether the service still works. If it does not, ask your internet provider or "
                              "host for help with a flood."),
    "UDP_REFLECTION": ("Many servers on the internet sent one of your devices large answers it never asked for.",
                       "Your device did nothing wrong. If your connection is slow, tell your internet provider."),
    "UDP_FLOOD": ("One of your devices received a great many packets and hardly answered any.",
                  "Check whether a stream, call or VPN was running. If not, tell your internet provider."),
    "SHARED_PORT_SCAN": ("Many computers together checked the doors (ports) of one of your devices.",
                         "Check that only the services you need are open to the internet."),
    "DISTRIBUTED_BRUTE_FORCE": ("Many different networks connected to one of your sign-in services within minutes.",
                                "Use a key instead of a password there, and check for sign-ins you do not know."),
    "ICMP_TUNNEL": ("One of your devices exchanged unusually many or large pings with one internet address.",
                    "Find the program that sends them. A line test left running can do this."),
}

CORE_RULE_IDS: tuple[str, ...] = tuple(r.rule_id for r in RULES if r.layer == CORE_LAYER)
THREAT_RULE_IDS: tuple[str, ...] = tuple(r.rule_id for r in RULES if r.layer == THREAT_LAYER)
MEASUREMENT_UNITS: dict[str, str] = {rule.rule_id: rule.unit for rule in RULES}
UNWINDOWED_RULES: frozenset[str] = frozenset(r.rule_id for r in RULES if not r.windowed)


def browser_constants() -> str:
    """Return a JS object literal for embedded validators; JSON is valid JS."""
    return json.dumps(
        {
            "rules": list(ALL_RULE_IDS),
            "units": MEASUREMENT_UNITS,
            "unwindowed": sorted(UNWINDOWED_RULES),
            "summaries": {r.rule_id: f"{r.summary} {r.lookalikes}" for r in RULES},
            "ruled_out_by": {r.rule_id: RULED_OUT_BY[r.rule_id] for r in RULES},
            "plain_words": {r.rule_id: list(PLAIN_WORDS[r.rule_id]) for r in RULES},
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
