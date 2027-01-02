# Threat-signal detection layer

MEGALODON's three **core specification rules** (`SYN_FLOOD`, `PORT_SCAN`,
`DNS_TUNNELING`) are a published, corpus-qualified contract and are unchanged.
The **threat-signal layer** runs beside them on every accepted `PacketEvent` and
adds the detections a defender most often expects from a network sensor:

| Rule | Default trigger | Severity | Response party | ATT&CK |
| --- | --- | --- | --- | --- |
| `BRUTE_FORCE` | 15 connection attempts from one source to **one host's authentication service** within 60 s | HIGH | source | T1110 |
| `SLOW_BRUTE_FORCE` | a sequential test finds connection starts from one source to **one host's authentication service** coming faster than 6 an hour for long enough (one a minute: 14 tries), paced below `BRUTE_FORCE` | MEDIUM | source | T1110 |
| `DISTRIBUTED_BRUTE_FORCE` | 60 different networks open **one sign-in service of one host** within 600 s (not mail or directory services) | MEDIUM | none | T1110 |
| `DISTRIBUTED_SYN_FLOOD` | 1,000 connection requests to **one port of one host** within 10 s, from 10 addresses or more, at least 80 % of those followed never finished | HIGH | none | T1498.001, T1499.001 |
| `UDP_REFLECTION` | 500 UDP packets of 200 bytes or more within 10 s from 20 or more DNS, NTP, SSDP, memcached and similar servers to a host that **asked none of them** | HIGH | none | T1498.002 |
| `UDP_FLOOD` | 2,000 UDP packets from one address to one host within 10 s, or 10,000 from many, with less than 1 % sent back | MEDIUM | none | T1498.001 |
| `SHARED_PORT_SCAN` | 20 or more addresses together try 100 distinct ports of **one host** within 300 s that do not open, none more than a quarter of them | MEDIUM | none | T1046, T1595.001 |
| `ICMP_TUNNEL` | pings between an internal host and one public address carry 1 MiB more than ordinary pings one way within 600 s, or number 2,400 one way, in at least 5 of those minutes | MEDIUM | none | T1095, T1572 |
| `HOST_SWEEP` | one source contacts 24 distinct **internal** hosts within 15 s | MEDIUM | source | T1018, T1046 |
| `SLOW_SCAN` | one source tries 40 distinct ports on **one host** within 1800 s, too slowly for the core `PORT_SCAN` rule | MEDIUM | source | T1046 |
| `SEQUENTIAL_SCAN` | one source's first contacts to hosts and TCP ports are refused or unanswered 8 more times than they are answered, at any pace (threshold random walk) | MEDIUM | source | T1046, T1018 |
| `DATA_EXFILTRATION` | an internal host sends ≥ 100 MiB of reported bytes to **one public address** within 300 s | HIGH | destination | T1041, T1048 |
| `SLOW_EXFILTRATION` | an internal host's upload to **one public address** stays above 128 KiB/s until 512 MiB of excess adds up, at any pace (CUSUM) | MEDIUM | destination | T1041, T1048 |
| `BEACONING` | 9 consecutive connection starts (8 intervals) from an internal host to one public `address:port` at a near-constant interval (≤ 10 % deviation from the median, 5 s – 3600 s) | MEDIUM | destination | T1071, T1573 |
| `LATERAL_NEW_EDGE` | after 24 hours of learning, an internal host starts its first connection to another internal host on a remote-administration port (SSH, RPC, SMB, RDP, VNC, WinRM) | MEDIUM (LOW from a host that already made admin connections, unless it made 30 or more and rarely reaches a new peer) | source | T1021 |
| `DECOY_TOUCH` | anything contacts a configured **decoy port** or **unassigned decoy address** | CRITICAL | source | T1046, T1018 |
| `IOC_MATCH` | the source or destination matches an operator-supplied **local watchlist** indicator (an address, or with `dns_names` a looked-up domain) | HIGH (configurable) | matched address, or the querying host | T1071 |
| `DGA_DOMAIN` | *(opt-in `dns_names`)* a looked-up domain has two or more machine-generated spelling signals | MEDIUM | querying host | T1568.002 |
| `DNS_TUNNEL_CHURN` | *(opt-in `dns_names`)* one host queries 30 distinct subdomains of one domain within 60 s, each with at least 8 new characters | HIGH | querying host | T1071.004, T1048.003 |
| `DNS_TUNNEL_VOLUME` | *(opt-in `dns_names`)* one host's new subdomains of one domain could carry 16 KiB above 2 bits/s, at any pace (CUSUM of each name's entropy or Lempel-Ziv cost after its siblings, whichever is shorter) | HIGH | querying host | T1071.004, T1048.003 |
| `LOOKALIKE_DOMAIN` | *(opt-in `dns_names` or `tls_fingerprints`, and `lookalike_domains`)* a looked-up or TLS server name imitates a domain you listed: look-alike characters, a one- or two-letter typo, an added word, another suffix, or the domain spelled in front of another one | MEDIUM | querying host | T1071.001 |
| `DIRECT_IP_CONNECT` | *(opt-in `dns_names`)* after an hour of learning, an internal host that sends visible DNS queries opens TCP to a public address no DNS answer seen here named | LOW | the unnamed address | T1071 |
| `TLS_WITHOUT_SNI` | *(opt-in `tls_fingerprints`)* an internal host opens TLS directly to a public address without a server name | LOW | the bare server | T1573, T1071.001 |
| `ARP_SPOOFING` | *(opt-in `lan_integrity`)* an IPv4 address claimed by a different hardware address soon after another | HIGH | source | T1557.002 |
| `ROGUE_DHCP` | *(opt-in `lan_integrity`)* a DHCP or DHCPv6 reply from a server outside the expected set, or a DHCP reply that names an expected server but came from an address not on the list | HIGH | source | T1557.003 |
| `NDP_SPOOFING` | *(opt-in `lan_integrity`)* an IPv6 address claimed by a different hardware address soon after another | HIGH | the advertising host | T1557 |
| `ROGUE_IPV6_ROUTER` | *(opt-in `lan_integrity`)* a router advertisement from a router outside the expected set, or from an expected router whose hardware address changed | HIGH | source | T1557 |
| `DNS_BYPASS` | *(opt-in `dns_bypass`)* an internal host sends DNS, DNS over TLS/QUIC or DNS over HTTPS to a resolver outside the expected set | MEDIUM | the outside resolver | T1071.004, T1572 |
| `OAST_CALLBACK` | *(opt-in `dns_names` or `tls_fingerprints`)* a host looks up, or opens TLS to, a name under a public out-of-band testing server (`oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`, `oast.me`, `oastify.com`, `burpcollaborator.net`), or a name of the form ARTEX uses on any server (`oob-` and 32 hex characters) | HIGH | querying host | T1071.004 |

Every finding is a **heuristic for human review**, not a malware verdict. Each
row in the table above has well-known legitimate look-alikes, which the
Findings view shows next to the finding:

* `BRUTE_FORCE` — reconnecting clients, health checks, configuration-management runs.
* `SLOW_BRUTE_FORCE` — a mail client or backup job that reconnects every minute or two, another mail server delivering to port 25, a monitoring probe of the SSH port.
* `DISTRIBUTED_BRUTE_FORCE` — a code, file or remote-desktop server that many people use from many places.
* `DISTRIBUTED_SYN_FLOOD` — a service that crashed or stopped answering while many people use it.
* `UDP_REFLECTION` — a name or time server whose own questions the capture does not show.
* `UDP_FLOOD` — a one-way video or radio stream, some cameras and VPNs.
* `SHARED_PORT_SCAN` — unrelated scanners trying a host that is open to the whole internet, or peers trying the old ports of a peer-to-peer program.
* `ICMP_TUNNEL` — a line test with large packets, or a monitor that pings several times a second.
* `HOST_SWEEP` — inventory scanners, backup agents, printer/NAS discovery.
* `SLOW_SCAN` — file-transfer data connections (FTP), service monitors, some peer-to-peer and game software.
* `SEQUENTIAL_SCAN` — software still looking for a service that moved or stopped, a misconfigured client, network discovery that tries closed ports.
* `DATA_EXFILTRATION` — cloud backup, file sync, video calls, large uploads.
* `SLOW_EXFILTRATION` — cloud backup, photo and file sync, long video calls, large uploads.
* `BEACONING` — update checks, telemetry, keep-alives, monitoring agents.
* `LATERAL_NEW_EDGE` — a new computer, an administrator's new task, backup or management agents, and a pair last used before the stored history a restart relearns from (`lateral_history_days`, 30).
* `DECOY_TOUCH` — a misconfigured client, a stale DNS or ARP entry, or your own test.
* `IOC_MATCH` — stale indicators, shared hosting, reassigned addresses.
* `DNS_TUNNEL_VOLUME` — telemetry, anti-spam and anti-malware lookups that encode data in subdomains.
* `LOOKALIKE_DOMAIN` — a regional or campaign domain the brand owns, a typing mistake that went nowhere, a real company with a similar name.
* `DIRECT_IP_CONNECT` — browsers and apps using DNS over HTTPS, peer-to-peer and game clients, VPNs, apps with built-in addresses, and names looked up before capture began.
* `DNS_BYPASS` — browsers with secure DNS turned on, VPN clients, phones and smart TVs with built-in resolvers.
* `OAST_CALLBACK` — your own authorized scanner's out-of-band checks (nuclei, Burp Suite, ARTEX), and security tools run on the host itself: Burp asks its callback service for results under a name of that service.

## Exact semantics

* **Connection attempt / start** — TCP with `SYN` and without `ACK`, or a
  flagless TCP flow record. Replies and established-session packets never count.
* **Authentication services** are a fixed code list (SSH 22/2222, Telnet, FTP,
  RDP, VNC, SMB/NetBIOS, Kerberos, LDAP/LDAPS, WinRM, SMTP/submission, POP3/IMAP
  and TLS variants, MySQL, PostgreSQL, MSSQL, Oracle, Redis, MongoDB, Winbox). A
  reference-data update can never widen it. `megalodon detectors` prints it.
* **Internal** means RFC 1918, carrier-grade NAT (100.64.0.0/10), IPv4/IPv6
  link-local and IPv6 unique-local (fc00::/7) unicast. Documentation ranges
  (RFC 5737/3849), loopback, multicast and broadcast are *not* internal.
  **Public** means globally routable unicast. Networks listed in
  `internal_networks` are internal too, and never public: see
  [your own networks](#your-own-networks-outside-private-space).
* `HOST_SWEEP` counts TCP connection attempts, ICMP/ICMPv6 and UDP. UDP to
  service-discovery ports (DNS, DHCP and DHCPv6, NTP, NetBIOS, SSDP, mDNS, LLMNR) is exempt.
* `SLOW_SCAN` counts what `PORT_SCAN` counts (TCP to a port without `ACK` or
  `RST`: SYN, FIN, Xmas and flagless probes), but for each pair of hosts and
  over `slow_scan_window_seconds`. A port tried again counts once. See
  [slow port scans](#slow-port-scans).
* `DATA_EXFILTRATION` counts only bytes whose **source** is internal and whose
  destination is public (upload direction), in exact one-second buckets.
* `BEACONING` collapses connection starts that arrive less than
  `beacon_min_interval_seconds` after the previous one, so SYN retransmissions
  and parallel sockets are one contact, not a fast beacon.
* Windows are event-time and inclusive; time is exact integer microseconds.
  A source/key cooldown (default 600 s) suppresses repeats.

## How a severity is raised

A rule with an innocent explanation starts at its lower severity. It is raised
only by a stated second fact. Some rules instead raise severity by what is at
stake. The table lists the rules that have a severity step and what moves
each step. A step that a person cannot trace to one of these facts is a
defect.

| Rule | Starts at | Raised to | What raises it |
| --- | --- | --- | --- |
| [Automated campaign](automated-campaigns.md) | HIGH | CRITICAL | Corroboration: a followed agent lure, several attack kinds, or a second sensor |
| [`NEW_LISTENER`, `LISTENER_PROGRAM_CHANGED`, `LISTENER_EXPOSED`](listener-watch.md) | LOW (a new loopback listener) or MEDIUM | HIGH | Corroboration: the owner is a shell, a relay tool, a script in a temporary folder, or a deleted program |
| [`SERVICE_SPAWNED_SHELL`, `SERVICE_SPAWNED_TOOL`](process-ancestry.md) | MEDIUM | HIGH | Stake: the parent is a web, database or local AI server rather than a mail or file-sharing server or an application |
| [`PACKAGE_MISMATCH`](binary-integrity.md) | HIGH | CRITICAL | Stake: sudo, PAM, the loader or a tool used to look at the system |
| `OAST_CALLBACK` and the other command-and-control rules | HIGH | none | No step. The response playbook acts only when a second, independent source agrees (`require_corroboration`) |

A response playbook never acts on severity alone where an innocent cause
is common. ARTEX made the same correction for unsigned tokens on public
routes in December 2026.

## Decoys (tripwires)

A decoy is something no legitimate client should ever touch, so a contact is
a high-confidence signal with very few false alarms. MEGALODON detects decoy
contact from captured metadata alone: **nothing listens, nothing answers and
no new attack surface is opened.**

* **Decoy ports** — pick ports that no real service on your network uses, for
  example `2222`, `3390` or `4455`. A TCP connection attempt (SYN without ACK, or
  a flagless flow record) or any UDP packet to that port on any host trips it.
* **Decoy addresses** — reserve a few unassigned internal addresses (outside
  your DHCP pool) and list them. Any packet to them trips it; this is a small
  "darknet" sensor for internal scanning and lateral movement.

```toml
[threat_detection]
decoy_ports = [2222, 3390, 4455]
decoy_addresses = ["192.168.1.250", "192.168.1.251"]
```

Up to 64 ports and 256 addresses; addresses must be unicast and non-loopback.
Each (source, decoy) pair alerts once per cooldown. Decoys only see what the
capture sees: put the sensor where the traffic to them flows.

A [bait note that names a decoy address](host-tripwires.md#a-note-that-names-a-decoy-address) tells you more than a
touch alone: that somebody read the note first, and how soon after that the address was tried.

For host-side tripwires (bait files) and authentication-log review, see
[host tripwires and login review](host-tripwires.md).

## Slow port scans

`PORT_SCAN` reports 20 distinct ports from one source within 5 seconds: four
new ports a second, or faster. A scanner told to go slower never fills that
window, however many ports it tries in the end. Scanners make that easy
(`nmap -T2`, `--max-rate`, `--scan-delay`), and tools that drive them set it
for you: the ARTEX penetration-testing agent gives its scanners a rate from
its noise profile, `nmap -T2 --max-rate 2 --max-retries 2` when `quiet`, 5
packets a second when `balanced` and 20 when `aggressive`.

`SLOW_SCAN` keeps, for each pair of hosts, when each port was last tried, and
reports when 40 distinct ports were tried on one host within 30 minutes:

| Pace of one source against one host | Reported by |
| --- | --- |
| 20 new ports a second (ARTEX `aggressive`, and an unpaced scan) | `PORT_SCAN` |
| 5 new ports a second (ARTEX `balanced`, against a host that answers) | `PORT_SCAN` |
| 5 packets a second, each port tried three times (`balanced` against a host that drops them) | `SLOW_SCAN` |
| 2 new ports a second (ARTEX `quiet`) | `SLOW_SCAN` |
| One new port every 45 seconds | `SLOW_SCAN` |
| Slower than that | neither, at the default window |

One scan is reported by one rule. `SLOW_SCAN` stays silent while the ports it
counts hold a burst that `PORT_SCAN` reports (`port_scan_distinct_ports`
within `port_scan_window_seconds`, as configured for the core rule), so a fast
scan is not reported again when its source later connects to a port it found.
No pace falls between the two: `tests/test_slow_scan.py` checks every pace
from 0.5 to 10 new ports a second.

Limits:

* **Slower still.** Raise `slow_scan_window_seconds` (up to a day) for a
  scanner that waits minutes between probes (`nmap -T0` waits five). A pair of
  hosts that has been quiet is the first to be forgotten when
  `max_tracked_keys` is reached.
* **One host.** It counts ports on one host. One port tried slowly across many
  hosts is not seen: `HOST_SWEEP` needs 24 hosts within 15 s.
* **One port.** Many requests to one port, as a web scanner makes to 443, are
  one port. That needs the web server's own log:
  [`WEB_PATH_SCAN`](host-tripwires.md#web-log-review-web-review) reads it for
  one address asking for many pages that are not there.
* **One source.** A scan shared among several addresses is counted for each
  on its own.
* **Look-alikes.** FTP opens a new port for every transfer and listing, and
  some monitoring, peer-to-peer and game software tries many ports on one
  host. Allow-list the address of a scanner or monitor you run yourself.

## DNS domain names (opt-in)

MEGALODON's capture **does not read DNS query names by default**: they are a
record of every site the computer visits. Turn it on only if you want
domain-based detection:

```toml
[threat_detection]
dns_names = true
dns_churn_window_seconds = 60
dns_churn_distinct_subdomains = 30
dns_churn_min_new_chars = 8          # 0 to 253; 0 counts every subdomain
dns_volume_allowance_bits = 2        # per second, 0 to 1048576
dns_volume_threshold_kib = 16        # 1 to 65536
direct_ip_learning_seconds = 3600    # 60 to 604800
direct_ip_query_seconds = 3600       # 60 to 86400
```

When enabled:

* **Where names come from.** The HUD's TShark capture and the saved-capture
  bridge (`python -m megalodon.offline.events --dns-names`) add
  `dns.flags.response`, `dns.qry.name`, `dns.a` and `dns.aaaa`, and
  `megalodon run --source scapy` reads the query name. Only *queries* count: responses echo the client's question, and rows
  with several questions are ambiguous, so neither yields a name. JSONL input
  may carry a `dns_query_name` field.
* **What you get and what it costs.** Without names on, no lookup is checked:
  not calls home (`OAST_CALLBACK`), generated names or DNS tunnels. With them on,
  expect some extra MEDIUM and HIGH findings to sort out: `DGA_DOMAIN` for the
  random-looking names of some apps and trackers, and the tunnel rules for
  anti-spam and telemetry lookups. How many depends on your network, and has not
  been measured on a real home one. Where devices ask your router, and it
  asks outside, a sensor on the outer side sees the router as the one asking.
  Encrypted DNS is not seen at all.
* **Whole packets.** With names on, the HUD capture keeps whole packets
  (snapshot length 65535 instead of the metadata-only 256 bytes), so a long
  query name is not cut off. Packets still go only through a pipe to TShark
  and are never written to disk.
* **What is kept.** Names stay in memory for detection. The events table
  never stores them. A domain is retained only when it triggers a finding,
  inside that finding's evidence. A test checks the raw database bytes for
  routine lookups.
* **`DGA_DOMAIN`** reuses the reviewed spelling scorer in `domain_signals.py`
  (entropy, length, digit mixing, consonant runs, rare letter pairs,
  hexadecimal, stacked or deep labels). It fires at its `review` level: two or
  more signals, and not under a provider that generates names by design
  (CloudFront, Akamai, Fastly, Azure, Google user content, reverse-lookup
  zones).
  The **rare letter pairs** signal (`unlikely_letter_pairs`) scores the
  longest letters-only run of a label of 8 or more letters with a letter-pair
  (bigram) Markov model. The model is learned, with add-one smoothing, from the
  labels of the bundled public suffix list (MPL 2.0, about 5,400 distinct words
  of 4 or more letters), so no extra data ships. A label whose mean log2
  probability per pair is below -5.0 bits carries the signal. Trained on half
  of those words and scored on the other half, that threshold marked 0.7% of
  real labels of 8 or more letters and 93% of random ones. With it, random
  8 to 11 letter names reach `review` about 37% of the time (none did before,
  since they rarely had two signals), and 12 to 20 letter names about 79%
  (32% before). The suffix list is a stand-in for real site names: names in
  languages it barely covers (Polish or Ukrainian place names, for example)
  and brands like `duckduckgo` carry the signal too, which on its own only
  makes a note. Dictionary-word generators are not caught.
* **`DNS_TUNNEL_CHURN`** counts distinct subdomains per (host, registrable
  domain), the pattern used by iodine and dnscat2 and by DNS exfiltration.
  Boundaries use the [packaged Public Suffix List](public-suffix-boundaries.md),
  including private tenants, longest rules, wildcards and exceptions. DGA
  cooldowns use the same boundary; both findings record its version and digest.
  Reverse lookups, `.local`, `.lan`, `.internal` and generated-name
  providers are exempt. A subdomain counts only when at least
  `dns_churn_min_new_chars` (8) of its characters are new, that is, not shared
  as a common prefix and suffix with a subdomain already counted in the window.
  A tunnel puts fresh encoded data in every name, while one busy page asks for
  `static1`, `static2` ... `static35`, which differ by a digit or two. Before
  Dec 17 2026 such a page load raised this rule. A tunnel that numbers short,
  empty chunks is now left to `DNS_TUNNEL_VOLUME`, which also carries little data.
* **`DNS_TUNNEL_VOLUME`** catches a tunnel paced below the churn window. A
  tunnel moves data in subdomain names, so for each *new* subdomain of a
  registrable domain it estimates what the name could carry. That is the
  shorter of two descriptions, plus one bit to say which: the name's
  characters times their Shannon entropy in bits per character (Shannon,
  1948), or a greedy Lempel-Ziv code (Ziv and Lempel, 1977) of the name after
  the 16 most recent sibling names, where a reused run costs a flag, a
  position and a length instead of its characters. A 52-character base32
  label is about 234 bits either way, because random encodings share only two
  or three characters with their siblings. A templated name such as
  `telemetry-session-000417.region-us-east-1` costs about 57 bits instead of
  about 158, so one every 4 seconds no longer reaches the threshold within
  80 minutes. A tunnel that wraps its data in a template is still charged for
  the new characters. A repeated name adds nothing. A
  CUSUM sum per (host, domain) drains `dns_volume_allowance_bits` (2) a second
  and reports when the excess reaches `dns_volume_threshold_kib` (16 KiB,
  131,072 bits), then starts again. One such name every 10 seconds (about 23
  bits/s) is reported after about 100 minutes. The churn rule needs 30 names a minute.
  Ordinary sites with a few dozen short subdomains an hour stay under the
  allowance. The same exemptions as `DNS_TUNNEL_CHURN` apply, and the newest
  512 subdomains per pair are remembered. The figure is an estimate of
  capacity from spelling, not decoded content: compressed or encrypted data
  looks the same as random-looking labels from telemetry and anti-malware
  lookups. Telemetry that puts a fresh random token in every name is still
  charged in full, since a random token is new information.
* **`OAST_CALLBACK`** matches names under the public default Interactsh
  servers ([ProjectDiscovery Interactsh](https://github.com/projectdiscovery/interactsh))
  and the two domains of the public Burp Collaborator server, `oastify.com` and
  `burpcollaborator.net` ([PortSwigger's Collaborator
  settings](https://portswigger.net/burp/documentation/desktop/settings/project/collaborator)).
  Scanners and attack payloads make a target resolve a unique name there to
  prove that a blind injection, server-side request forgery or prompt
  injection ran; ARTEX's AI testing guide calls such a hit proof of execution.
  GreyNoise tracks callbacks to these domains weekly and recommends alerting on
  them ([GreyNoise OAST report, January 31, 2026](https://www.labs.greynoise.io/grimoire/2026-01-31-weekly-oast-report/)).
  The callback name is the payload's own token and can carry encoded data, so
  only the service and the name's shape (label count, longest label) are kept,
  never the name. One finding per host and service per cooldown. A private
  callback server (Interactsh and Burp both offer one) and any other service
  are not matched, and neither is a lookup sent over DNS over HTTPS;
  the list is fixed in code. The same name usually also reads as generated, so
  `DGA_DOMAIN` may fire beside it.

  **ARTEX's own form.** Since 0.7.3 ARTEX can be called back at a server its
  user chooses ([`oob/oob.go`](https://github.com/BaaRai/ARTEX/blob/v0.7.3/oob/oob.go)),
  so no list of servers helps. Its DNS names start with `oob-` and exactly 32
  hex characters, as the whole first part. Such a name is matched on any server,
  and neither the code nor the server's name is kept; `DGA_DOMAIN` stays silent
  for it, as it would show both. ARTEX's web form is a path
  (`/oob/oob_...`), which a network sensor does not see: it shows only when the
  server's name has the DNS form. The form can be changed, so no finding does
  not mean no ARTEX. Your own test looks the same.
* **`DIRECT_IP_CONNECT`** looks for a host that skips DNS. Implants often
  call a hard-coded address; ordinary software usually looks a name up first.
  `megalodon run --source scapy`, the HUD's TShark capture, saved captures
  replayed with `python -m megalodon.offline.events --dns-names`, and JSONL
  input (`dns_answers`) report the A and AAAA addresses in each DNS response
  from port 53 (at most 32 per response, never stored), and the detector
  remembers every address they named. Multicast DNS and LLMNR answers name
  local hosts and are not read. After
  `direct_ip_learning_seconds` (an hour) from the first answer, a TCP
  connection start from an internal host to a public address no answer named
  is reported as LOW, once per host and address per cooldown. It stays quiet
  when no answer has been seen within `direct_ip_query_seconds` (an hour), so
  a network whose DNS has moved to an encrypted path is not flooded, and for
  a host that has not sent a visible query in that time. Connections to the
  configured `dns_resolvers` and to well-known public resolvers are left to
  `DNS_BYPASS`. Look-alikes are common: browsers and apps that resolve
  through DNS over HTTPS while the same host also uses plain DNS, peer-to-peer
  and game clients, VPNs, apps with built-in addresses, and answers cached
  before capture or learning began. Answers share `max_tracked_keys`, so an
  address forgotten there reads as unnamed. With names on, a TShark row may
  be up to 8 KiB, enough for several hundred addresses; a longer response row is
  skipped and counted, so it never stops a capture or replay.
* **Domain watchlist entries** (for example `evil.example`) match the name
  and every subdomain. A bare TLD is refused. `import-stix` converts
  `[domain-name:value = '…']` patterns too.
* **The core `DNS_TUNNELING` length rule** also receives the query length
  from TShark capture once names are enabled.

**Limits:**

* The packaged suffix snapshot is a versioned grouping reference, not proof of
  ownership, permission, reputation or domain existence. It is updated through
  reviewed source changes. Missing or corrupt data refuses an enabled name-review
  path explicitly; there is no network update or fallback approximation.
* DNS over HTTPS or TLS, and resolver caching, hide queries from the sensor.
* The sensor must see the client's queries: run it on that computer, or
  between it and its resolver.

## TLS client fingerprints (opt-in)

TLS ClientHellos travel in clear text. A **JA3** or **JA4** fingerprint
summarizes the client's TLS stack (versions, ciphers, extensions, ALPN), so a
malware family or offensive tool can be recognized even when it changes IP
addresses. The **server name (SNI)** names the site being visited, so this is
**off by default**:

```toml
[threat_detection]
tls_fingerprints = true
```

When enabled:

* **Capture.** The HUD's TShark capture reads `tls.handshake.type`,
  `tls.handshake.ja3`, `tls.handshake.ja4` and
  `tls.handshake.extensions_server_name`, from single ClientHellos only. It
  keeps whole packets (snapshot length 65535 instead of 256 bytes): a
  ClientHello is usually over 500 bytes, and when one is cut TShark computes no
  fingerprint at all. Packets go only through a pipe to TShark, never to disk.
* **Field probing.** TShark refuses to start on an unknown field, and JA4
  needs Wireshark 4.2 or later. Each capture therefore first probes which of
  these fields the installed TShark accepts, using a header-only pcap on stdin,
  and uses that subset. With JA3 only, everything except JA4 matching still
  works.
* **Other inputs.** JSONL input may carry `tls_ja3`, `tls_ja4` and `tls_sni`
  (for example exported from Zeek or Suricata). The Scapy source does not
  compute fingerprints.
* **What is kept.** Fingerprints and names stay in memory. Only one that
  triggers a finding is kept, in that finding's evidence. A test checks the
  raw database bytes.
* **Fingerprint watchlist.** Add lines such as
  `ja3:72a589da586844d7f0818ce684948eea # known C2 client` or
  `ja4:t13d1516h2_8daaf6152771_02713d6af862`. A match raises `IOC_MATCH`
  against the client host. Published fingerprint lists (for example
  abuse.ch SSLBL) go stale and collide with legitimate software, so verify
  before acting.
* **SNI checks.** The SNI goes through the same domain-watchlist and
  generated-name (`DGA_DOMAIN`) checks as DNS names. These still work when
  DNS itself is encrypted (DNS over HTTPS or TLS).
* **`TLS_WITHOUT_SNI`** (LOW) flags an internal host opening TLS straight to
  a public IP without naming a server, a common command-and-control trait.

**Limits:** Encrypted Client Hello (ECH) hides the real server name, and
QUIC/HTTP-3 handshakes are not fingerprinted. A fingerprint identifies a TLS
library and configuration, not a program.

## LAN integrity: ARP, neighbour discovery, rogue DHCP and routers (opt-in)

ARP, IPv6 neighbour discovery, DHCP and DHCPv6 have no authentication, so
any device on the LAN can claim to be the gateway or hand out its own gateway
and DNS server. That puts it in the middle of everyone's traffic. IPv6 is on
by default on most home and office networks, even where nobody uses it, so it
is an easy way in. MEGALODON can watch for all of these, **off by default**:

```toml
[threat_detection]
lan_integrity = true
arp_rebind_seconds = 300
dhcp_window_seconds = 3600
dhcp_servers = ["192.168.1.1"]   # optional; empty means learn them
ipv6_routers = ["fe80::1"]       # optional; empty means learn them
router_window_seconds = 3600
```

When enabled:

* **Capture.** The HUD's TShark capture adds `arp.opcode`,
  `arp.src.hw_mac`, `arp.src.proto_ipv4` and `arp.dst.proto_ipv4`, and the
  DHCP message type and server identifier (`dhcp.option.dhcp`,
  `dhcp.option.dhcp_server_id`). For IPv6 it adds the neighbour-discovery
  type, router lifetime, advertised target and link-layer address options
  (`icmpv6.type`, `icmpv6.nd.ra.router_lifetime`,
  `icmpv6.nd.na.target_address`, `icmpv6.opt.src_linkaddr`,
  `icmpv6.opt.target_linkaddr`) and the DHCPv6 message type
  (`dhcpv6.msgtype`). Each group is probed and used only when the
  installed TShark accepts all of its fields. The capture keeps whole
  packets, because DHCP options start after byte 256. Packets go only
  through a pipe to TShark.
* **ARP frames become events.** An ARP frame is recorded as an `OTHER` event
  from its sender address to its target address, so it is counted like any
  other packet. Only the binding checks and decoys run on it: an ARP request
  for a decoy address raises `DECOY_TOUCH`, which catches LAN ARP scans. ARP
  frames never count toward traffic rules such as host sweeps.
* **`ARP_SPOOFING`** (HIGH, ATT&CK T1557.002) fires when an IPv4 address is
  claimed by a different hardware address within `arp_rebind_seconds` of the
  previous one answering for it. Tools such as arpspoof, Ettercap and
  bettercap repeat their claims every few seconds, so they trip this
  immediately. ARP probes from `0.0.0.0` claim nothing and are ignored. A
  binding older than the window is treated as a replaced device or a new
  lease.
* **`NDP_SPOOFING`** (HIGH, ATT&CK T1557) is the IPv6 counterpart. A
  neighbour advertisement claims its target address, and a neighbour
  solicitation or router advertisement claims its sender's address, through
  the link-layer address option it carries. The rule fires when an IPv6
  address is claimed by a different hardware address within
  `arp_rebind_seconds` of the previous claim. Duplicate address detection
  (sender `::`) and messages without a link-layer address claim nothing.
* **`ROGUE_DHCP`** (HIGH, ATT&CK T1557.003) checks DHCP OFFER and ACK
  replies from port 67, and DHCPv6 ADVERTISE and REPLY messages from port
  547. With `dhcp_servers` set, any other server is flagged. Without it,
  MEGALODON learns the servers it sees and flags a server that answers while
  another was active within `dhcp_window_seconds`. IPv4 and IPv6 are checked
  separately: listing only IPv4 servers leaves DHCPv6 in learned mode. A
  DHCPv6 server is known by the address its replies come from, usually a
  link-local `fe80::` address. For DHCP, the server identifier option is
  preferred over the packet's source, and a relayed reply records the relay
  address. The sender writes that option itself, so with `dhcp_servers` set
  the address the reply came from must be on the list too. **A DHCP relay is
  therefore reported until you add its address to `dhcp_servers`.** The
  finding says so and names the address under `reply_source`. Without the
  list, a forged server address is not noticed. With it, a machine that also
  copies the server's address into the packet's sender is still missed. Rogue DHCPv6 replies are how tools such as mitm6 make themselves
  the DNS server for Windows hosts that never use IPv6 otherwise.
* **`ROGUE_IPV6_ROUTER`** (HIGH, ATT&CK T1557) checks every router
  advertisement. With `ipv6_routers` set, an advertisement from any other
  address is flagged. Without it, MEGALODON learns the routers it sees and
  flags one that advertises while another was active within
  `router_window_seconds`. A rogue advertisement can make its sender every
  IPv6 host's default gateway and hand out its own prefixes and DNS. An
  advertisement with a router lifetime of 0 withdraws a default route
  instead, which is how a router-advertisement flood cuts hosts off. The
  finding records the lifetime and the advertised hardware address.
  With `ipv6_routers` set, MEGALODON also remembers each listed router's
  hardware address for `router_window_seconds` after its last advertisement
  and flags a listed router that returns with another one. **Replacing your
  router is therefore reported once**, if the new one starts within that
  time. A change `NDP_SPOOFING` has already reported raises no second
  finding. The finding names your router's own address: do not block it.
  Still missed: a sender that copies the hardware address too or leaves it
  out of the message, and a router quiet for longer than the window.
* **What is kept.** Hardware addresses and server identities stay in memory.
  A binding or server is retained only inside a finding's evidence. A test
  checks every database file's raw bytes for a routine binding.
* **Other inputs.** JSONL may carry `arp_opcode`, `arp_sender_mac`,
  `dhcp_message_type`, `dhcp_server_id`, `nd_type` (134, 135 or 136),
  `nd_mac`, `nd_target` and `ra_router_lifetime`. The Scapy source does not
  read them.

**Limits:** The sensor sees only what reaches its interface. On a switched
network, that is broadcast ARP plus its own traffic, so run it on the
gateway or a mirror port for full coverage. Learned DHCP mode trusts the
first server it sees, and learned router mode the first router. Set
`dhcp_servers` and `ipv6_routers` if a rogue server or router could be present
when monitoring starts. Failover pairs, virtual machines, docking stations,
mesh Wi-Fi nodes and phone hotspots can produce look-alike findings. A router
advertisement that spoofs the real router's address passes the router check,
but its different hardware address raises `NDP_SPOOFING` when it carries one.
Neighbour-discovery messages are checked only without IPv6 extension headers.
Switch-level defences (RA Guard, DHCPv6 Guard, dynamic ARP inspection) stop
these attacks; MEGALODON only reports them.

## DNS bypass (opt-in)

MEGALODON's DNS rules, resolver blocklists and parental filters only see
lookups that go through this network's resolvers. Malware often skips them:
it sends plain DNS straight to a public resolver, or hides lookups in DNS over
TLS or DNS over HTTPS (ATT&CK T1071.004, T1572). `DNS_BYPASS` flags that.
It is **off by default**:

```toml
[threat_detection]
dns_bypass = true
dns_resolvers = ["192.168.1.2"]   # optional; empty means any internal resolver is fine
```

It uses addresses and ports only, so it needs no extra capture fields:

* **Plain DNS (port 53) and DNS over TLS or QUIC (port 853)** from an
  internal host are flagged when they go to a resolver outside the expected
  set. Without `dns_resolvers`, any internal resolver is expected and only
  public ones are flagged. With `dns_resolvers`, anything not listed is
  flagged, including a second internal resolver.
* **DNS over HTTPS** looks like ordinary HTTPS, so it is recognized by where
  it goes: port 443 (TCP or QUIC) to the published addresses of well-known
  public resolvers (Cloudflare, Google, Quad9, OpenDNS, AdGuard,
  CleanBrowsing, NextDNS, Mullvad; see `megalodon/public_resolvers.py`). With
  `tls_fingerprints` on, their DoH host names (such as
  `mozilla.cloudflare-dns.com` or `dns.google`) are recognized on any address
  too.
* **Forwarders pass.** A listed resolver is never flagged as a source, so a
  Pi-hole or router forwarding to an upstream resolver stays quiet. List it if
  the sensor sees its upstream traffic.
* **One finding** per host, resolver and method per `alert_cooldown_seconds`.
  The response party is the outside resolver; block planning stays plan-only.
  The finding records the method (`dns`, `dot`, `doq`, `doh`), port, provider
  and, for a name match, the server name.

**Limits:** DNS over HTTPS to a provider that is not on the built-in list,
or to a private DoH server, is indistinguishable from other HTTPS; add such
servers to the IOC watchlist if you know them. Only internal (private,
link-local, unique-local or CGNAT) sources are checked, so hosts with public
IPv6 addresses are not covered. Firefox turns on DNS over HTTPS to Cloudflare
by default in some countries, and Chrome upgrades to it when the system
resolver supports it. Expect these findings until secure DNS is configured,
or list the resolvers you accept.

## Saved captures

The opt-in fields above can also be read from a saved `.pcap`/`.pcapng`:
`python -m megalodon.offline.events` prints packet events for
`megalodon run --source jsonl`. See
[offline analysis](offline-analysis.md#saved-captures-as-packet-events).

## Slow attacks at any pace

The window rules above count to a number inside a fixed time. Anything paced
below the window never fills it: one new port a minute stays under
`SLOW_SCAN`, and an upload of 1 GiB an hour (about 0.28 MiB a second) stays
under `DATA_EXFILTRATION`'s 100 MiB in 300 s for as long as it runs. Two
rules measure accumulated evidence instead of a rate.

**`SEQUENTIAL_SCAN`** is a threshold random walk (Jung, Paxson, Berger and
Balakrishnan, *Fast Portscan Detection Using Sequential Hypothesis Testing*,
IEEE S&P 2004). A scanner's first contacts mostly fail, because it does not
know which hosts and ports are open; an ordinary client's mostly succeed. For
each source, the walk reads the outcome of each first contact to a host and
TCP port:

* the target answers `SYN-ACK`: one step down, never below zero;
* the target answers `RST`, or sends nothing for `scan_walk_reply_seconds`
  (5 s): one step up.

The finding is raised at `scan_walk_threshold` (8) steps. With the paper's
success probabilities (0.8 for a benign source, 0.2 for a scanner) every
outcome is worth the same likelihood ratio, 4, so 8 net failures is odds of
4⁸ ≈ 65,000 to 1 under that model. That number is a property of the model,
not a measured false-alert rate. The floor at zero (Page's CUSUM) keeps a
source that looked benign earlier under watch. Time between contacts does not
matter: a scan of one port a minute is reported after its eighth net failure.
A source silent for `scan_walk_idle_seconds` (6 hours) starts a new walk, and
each source remembers its newest 256 first contacts.

Limits: a contact left unanswered counts only when this capture has seen the
target send TCP within that idle time, so a capture that sees one direction
does not turn every contact into a failure. Contacts from an internal host to
public addresses are not counted (peer-to-peer and blocked sites fail
routinely), and flow records carry no answer, so the walk needs packets.
Failures that hold a burst `PORT_SCAN` reports are left to it, and the walk
waits until its failures span more than one `PORT_SCAN` window, so a fast
scan is not reported twice. A fast scan too small for `PORT_SCAN` is
reported only if the source fails again after that window.

**`SLOW_EXFILTRATION`** is Page's cumulative sum (CUSUM; Page, *Continuous
Inspection Schemes*, Biometrika 1954) over reported bytes from one internal
host to one public address. In exact integer bytes:

    S = max(0, S - slow_exfiltration_allowance_kib × 1024 × elapsed seconds) + bytes

It reports when `S` reaches `slow_exfiltration_threshold_mib` (512 MiB), then
starts the sum again, so a long transfer is reported once per 512 MiB of
excess. At the default 128 KiB/s allowance, 1 GiB an hour reaches the
threshold in about 56 minutes. A steady 128 KiB/s or less never does. A
transfer already reported by `DATA_EXFILTRATION` is not reported again.
Uploads that run for hours (backups, sync, long video calls) look the same:
allow-list a backup destination you trust, or raise the allowance.

## Slow password guessing

`BRUTE_FORCE` counts 15 tries in 60 seconds, so a guesser that waits a
minute between tries never fills its window. `SLOW_BRUTE_FORCE` runs Wald's
sequential probability ratio test on connection starts from one source to one
host's authentication service (SSH, FTP, Telnet, POP3, IMAP, RDP and the other
`AUTH_SERVICES` ports). It weighs two Poisson rates against each other:
`slow_brute_force_normal_per_hour` (6) and `slow_brute_force_attack_per_hour`
(60). In Page's CUSUM form the evidence is

    S = max(0, S - (attack - normal) × elapsed) + ln(attack / normal)

so each try adds ln 10 = 2.30 nats and each quiet second takes 0.015 away.
It reports when `S` reaches `slow_brute_force_threshold` (20 nats, odds of
about 5 × 10⁸ to 1 for the faster rate), then starts again. One try a minute
reports at the 14th, one every two minutes after about 40, one every 150
seconds after about 14 hours, and one every three minutes or slower never.
A run shorter than one `brute_force_window_seconds` window is left to
`BRUTE_FORCE`, and a run that rule already reported is not reported again.
Only connection starts are counted, not whether a login failed: the detector
sees traffic, not the server's log (`megalodon logins` reads that). Clients
that reconnect every minute look the same; allow-list them or raise
`slow_brute_force_normal_per_hour`.

## Floods and work shared between many addresses

Most rules above count what one sender does. An attack sent from a thousand
addresses, or with forged ones, gives each of them too little to count. Five
rules count by the **host attacked** instead:

* **`DISTRIBUTED_SYN_FLOOD`** asks whether connections are finished, not only
  how many are asked for. It follows up to 512 requests per port for three
  seconds each. A page that goes viral is asked for just as fast, but its
  visitors finish their connections.
* **`UDP_REFLECTION`** remembers for 30 to 60 seconds which servers each host
  asked, so the answers a busy name server gets are not counted.
* **`UDP_FLOOD`** compares what a host receives with what it sends back. A
  video call, a game, a VPN and a fast download all send something back.
* **`SHARED_PORT_SCAN`** leaves out ports that open, gives a port three seconds
  to answer unless it refuses, and leaves out what one address does
  mostly by itself, which the other scan rules report.
* **`DISTRIBUTED_BRUTE_FORCE`** counts networks (an IPv4 /24, an IPv6 /64). The
  network does not show whether a password was refused. When the same guessing is
  in this machine's login log
  ([`AUTH_DISTRIBUTED_GUESSING`](host-tripwires.md)), the response engine puts
  both in one incident.

`ICMP_TUNNEL` watches pings between one internal host and one public address
for data hidden in them, by size and number. It never reads what they hold.

**No address to block.** Senders can be forged, or be misused servers, and the
address in the finding is the host attacked. So the response party is `none`: automatic
block planning passes these findings over, the response engine blocks nobody
(playbooks `flood-brake` and `spread-network-attack`), and they never count toward an automated
campaign. For a flood of connection requests you can turn on
[a brake](enforcement.md#a-brake-for-floods) that slows new connections to a port
you list. Having the attacked host on your allowlist does not hide the finding.

**When only one direction is captured,** a missing answer proves nothing. What
counts is whether the attacked host itself was seen sending anything. If not, the
finding is then LOW and says it is undecided.

**A break-in behind a flood.** Forged senders would fill the detector's memory
and push out what it knows of everybody else. Once a port is crowded, a
sender that only ever sent connection requests gets no memory of its own, so
the other rules go on working. A sender that completes a connection is watched
as before. Packets the capture tool dropped are counted and shown with the
capture in the HUD; [`megalodon pressure check`](pressure-check.md) shows the same from the
kernel's side.

**Not seen:** a flood below these rates, a flood of TCP packets that are not
connection requests, a flood of pings, a UDP flood that the service answers, a shared
scan over UDP or slower than 100 ports in 5 minutes, and guessing from fewer
than 60 networks in 10 minutes. The rules were tried on synthetic packets only.

## Look-alike domains (opt-in)

`LOOKALIKE_DOMAIN` needs `dns_names` or `tls_fingerprints`, plus a list of
the domains worth imitating on your network: your own, your bank's, your mail
provider's. With no list it stays off. The list holds registrable domains
whose first label has four or more characters (`example.com`, not
`www.example.com`), at most 64. Internationalized names are stored in their
`xn--` form.

```toml
[threat_detection]
dns_names = true
lookalike_domains = ["example.com", "examplebank.com"]
```

A name's registrable domain, from the bundled Public Suffix List, is compared
with each listed domain. The name itself and its subdomains never match. The
first kind that fits is reported:

* `homoglyph` — the same once punycode is decoded, accents are removed and
  confusable characters are mapped to one form. The map is a small subset of
  [Unicode TS #39](https://www.unicode.org/reports/tr39/) confusables:
  Cyrillic and Greek letters that look Latin, `0 1 3 5` for `o l e s`, `rn`
  for `m` and `vv` for `w`.
* `typo` — the first label is within a Damerau–Levenshtein distance of 1 of
  the listed one, or 2 from ten characters up: one letter added, dropped,
  changed, or two neighbours swapped. Internationalized labels are compared
  as shown, with punycode decoded, here and for `combo`.
* `combo` — the listed label joined to a word with a hyphen
  (`example-login.com`).
* `tld_swap` — the same first label under another public suffix
  (`example.co`).
* `subdomain` — the listed domain spelled out in front of another
  registrable domain (`example.com.account-check.net`).

The evidence carries the whole `hostname` as well as its registrable domain,
and a `subdomain` finding names the whole hostname. Each source and look-alike
domain is reported once per cooldown. Nothing is
resolved or contacted. This is the lookup side of phishing (ATT&CK T1566.002)
and of domains acquired to imitate a brand (T1583.001). The bundled ATT&CK
starter carries neither, so the catalog cites web protocols (T1071.001).
Limits: brands own many of their look-alikes, a typo can be another real
company, the confusable map is not the whole TS #39 table, and a look-alike
under a different label (`examplesupport.com`) is not compared.

## First admin connections between internal hosts

Once an attacker holds one machine, the next one is usually reached over a
remote-administration service: SSH, SMB and RPC, RDP, VNC or WinRM (ATT&CK
T1021). On a home or small-office network the pairs of internal hosts that
use those services are few and stable, so a pair never seen before is worth a
look.

**`LATERAL_NEW_EDGE`** remembers each (source, destination, port) for which
it has seen a TCP connection start (`SYN` without `ACK`, or a flow record)
between two internal addresses on one of `lateral_ports`
(22, 135, 139, 445, 3389, 5900, 5985, 5986 by default). Learning starts with
the first such connection and lasts `lateral_learning_hours` (24). After that,
a pair not seen before is reported once, and is then known. A source that had
already made admin connections (a jump box, an administrator's laptop) gets
LOW instead of MEDIUM, because a new peer for it is less surprising than a
host that never made one.

Since December 20, 2026, that LOW is also checked with a Good–Turing estimate.
The detector counts each pair's connection starts. A source's chance that its
next admin start goes to a peer it never used is about `N1 / n`: the pairs it
started exactly once, over all its starts. When a source has made at least 30
admin starts and that chance is below 5%, it rarely reaches a new peer. A
backup box that only ever talks to one server is one example. A new peer from
such a source stays MEDIUM, and the message says so. The evidence carries
`source_admin_starts`, `source_pairs_started_once` and `new_peer_chance`.
A jump box that keeps reaching new hosts stays LOW.

When the service starts, it relearns these pairs from the audit store: the
newest connection start and the start count of each internal admin-port pair in the last
`lateral_history_days` (30) of stored events, up to `max_tracked_keys` pairs.
The learning clock restarts at the oldest stored event in that span, so a
restart after the first day does not open a new 24-hour learning period.
Stored events keep addresses, ports and flags only, so nothing new is written
for this. Set `lateral_history_days = 0` to start from an empty memory, as
before Dec 17 2026.

Limits: what it learned shares `max_tracked_keys` with every other rule, so a
pair forgotten under that limit, or last used before the stored history
(retention purges, or `lateral_history_days`), is reported again. Events
imported from another network's files count as history too. A connection start does not show that a login succeeded, and
traffic that never crosses the capture point (two hosts on the same switch,
seen from a router port) is not seen. Decoy addresses and ports are left to
`DECOY_TOUCH`. Admin services on other ports can be listed in
`lateral_ports`.

## Atomicity and bounds

The layer uses the same staged `prepare → commit / rollback` protocol as the core
detector. If the event's audit bundle does not commit, an undo journal restores
every window, byte total and cooldown exactly. Each key holds at most its own
threshold of entries (e.g. 15 attempt timestamps, 24 hosts, 40 ports, ≤
window-seconds byte buckets). What is counted by the host attacked is held in
tables of fixed size (at most 1,024 entries each, and 8,192 questions asked),
however many addresses take part. One LRU (`max_tracked_keys`, default 8192)
caps all keys.

## Response planning

Automatic block planning (still **plan-only** in this release) targets the
*response party* recorded as `evidence.response_target`: the attacking source
for brute force and sweeps, the remote public peer for exfiltration, beaconing
and destination watchlist hits. A finding whose response party is `none` is
never planned against: it names the host attacked, not an attacker. A finding whose response target is allowlisted
is still recorded, with `suppressed_reason` `source_allowlisted` or
`target_allowlisted`.

## Configuration

```toml
[threat_detection]
enabled = true
brute_force_window_seconds = 60
brute_force_attempts = 15
host_sweep_window_seconds = 15
host_sweep_distinct_hosts = 24
slow_scan_window_seconds = 1800      # 60 to 86400
slow_scan_distinct_ports = 40
exfiltration_window_seconds = 300
exfiltration_threshold_mib = 100
slow_exfiltration_allowance_kib = 128  # per second, 1 to 1048576
slow_exfiltration_threshold_mib = 512
scan_walk_threshold = 8              # net failed first contacts, 3 to 256
scan_walk_reply_seconds = 5          # 1 to 60
scan_walk_idle_seconds = 21600       # 300 to 604800
lateral_learning_hours = 24          # 1 to 720
lateral_history_days = 30            # 0 to 365; 0 = relearn nothing at start
lateral_ports = [22, 135, 139, 445, 3389, 5900, 5985, 5986]  # up to 64
beacon_min_intervals = 8
beacon_min_interval_seconds = 5
beacon_max_interval_seconds = 3600
beacon_jitter_percent = 10
distributed_syn_flood_requests = 1000  # to one port in 10 s, 100 to 10000000
udp_reflection_packets = 500         # in 10 s, 50 to 10000000
udp_flood_packets = 2000             # from one address in 10 s, 100 to 10000000
shared_scan_distinct_ports = 100     # in 5 minutes, 20 to 1000
distributed_brute_force_networks = 60  # in 10 minutes, 10 to 1000
icmp_tunnel_kib = 1024               # above ordinary pings in 10 minutes, 16 to 1048576
icmp_tunnel_pings = 2400             # one way in 10 minutes, 600 to 1000000
alert_cooldown_seconds = 600
max_tracked_keys = 8192
# Optional owner-private indicator file; empty disables IOC_MATCH.
watchlist_path = ""
watchlist_severity = "HIGH"
```

Every value is bounded and validated; out-of-range values refuse to load.

### Your own networks outside private space

The beacon, upload, lateral-movement, direct-address and DNS-bypass rules, and
the scheduled `megalodon rhythm check`, judge each end of a connection as
internal or public by the ranges above. A network numbered any other way, such
as a lab on 172.40.0.0/24 (outside 172.16.0.0/12) or a site on public addresses
it owns, is then invisible to them: its hosts are not internal sources, and
traffic to them looks like traffic to the internet. Name such networks:

```toml
[threat_detection]
internal_networks = ["172.40.0.0/24"]   # up to 64; no wider than /8 (IPv4) or /16 (IPv6)
```

Hosts in a listed network count as internal and never as public. Write each as
`ADDRESS/PREFIX` with no host bits; loopback, multicast, the whole address space
and duplicates are refused. The setting changes which traffic the rules judge,
not their thresholds. On the TQH-C2 lab data, whose testbed C uses 172.40.0.0/24,
no beacon rule saw any of its 12 cells without it ([public dataset
cases](public-dataset-cases.md#tqh-c2-results-21-dec-2026)).

Blocking treats listed networks as it treats private space. Under
`[blocking] public_only` (the default), `megalodon firewall-plan` and `block`
refuse an address in them, and so do the AI broker's block plan, the HUD's
containment target and the [response engine](response-engine.md#guards)
guards that `megalodon enforce` also applies. A host on your own network
needs switch-level controls, not a block on this machine.

## Local IOC watchlist

The watchlist is a plain text file you control. Detection never fetches anything. To keep it current
from threat feeds you choose, `megalodon feeds refresh` builds a labeled watchlist on a schedule
(see [threat-feed refresh](threat-feeds.md)).

```text
# one IP or CIDR per line; text after # is a label shown with the finding
203.0.113.66            # reported C2 host
198.51.100.0/24         # scanner range
2001:db8:bad::/48
```

Rules: the file must be an owner-owned regular file (symlinks refused), not
group- or world-writable, ≤ 8 MiB and ≤ 200 000 indicators. Networks broader
than IPv4 /8 or IPv6 /16 are refused so that `0.0.0.0/0` cannot flag everything.
IPv4-mapped IPv6 is folded to IPv4. Matching is longest-prefix first.
A line ends only at a line feed, a carriage return or both. Other
separators (such as U+2028 or a form feed) do not end a line, so the text after
`#` stays a label up to the line end.
An address in the NAT64 well-known prefix `64:ff9b::/96`, which is how an
IPv6-only network with DNS64 reaches an IPv4 host, also matches the IPv4
indicators for the host in its last 32 bits, after any IPv6 indicator for
the address itself. The local-use prefix `64:ff9b:1::/48` places the IPv4
host where its operator chose, so it is not unwrapped. The same NAT64
address is also suppressed as allowlisted when its IPv4 host is in
`[blocking] allowlist`.

A `flow:` line names one service rather than one address:

```text
flow:198.51.100.27,8443,tcp   # FLOW01 from a partner's ip-port object
```

It matches only a contact with that destination address, on that port, over
that protocol (`tcp` or `udp`; DNS counts as `udp` unless the packet carries
TCP flags, which marks DNS over TCP). The same address on another
port, another address on that port, or the same port over UDP is a near miss
and raises nothing, which is what a MISP `ip-port` object means. A bare
address line would flag all three. A match raises `IOC_MATCH` with
`matched_port` and `matched_protocol` in its evidence. One address only, not
a network; IPv4-mapped IPv6 is folded to IPv4, and on NAT64 an IPv4 flow
also matches `64:ff9b::a.b.c.d` on the same port and protocol. A MISP feed's `ip-port`
object with exactly one `ip-dst`, one `dst-port` and a `protocol` of `tcp` or
`udp` becomes a `flow:` line, and warninglists judge it by its address.
`tests/test_nacre_exercise.py` replays MISP's NACRE-02 exercise to show the
difference: R03 alerts, and the R04 to R06 near misses stay quiet.

```bash
megalodon watchlist check --path ~/.config/megalodon/watchlist.txt
```

```bash
megalodon watchlist match --path ~/.config/megalodon/watchlist.txt --address 203.0.113.66
```

### Importing from a STIX 2.1 bundle

```bash
megalodon watchlist import-stix --bundle intel.json --digest sha256:<hex> --output ~/.config/megalodon/watchlist.txt
```

The bundle is read by the existing bounded, digest-pinned STIX reader. Only
whole-pattern equality comparisons on IP/CIDR and domain-name values are
converted, alone or joined by `OR`, for example
`[ipv4-addr:value = '203.0.113.5' OR ipv4-addr:value = '198.51.100.0/24']` or
`[domain-name:value = 'evil.example']`. A converted domain indicator matches
the name and every subdomain, like any other domain watchlist entry, and needs
at least two labels. File, URL, compound `AND`/`FOLLOWEDBY` and every other
pattern is counted as *skipped* and never evaluated. Revoked and expired
indicators are skipped, and values the watchlist would refuse (a broad network,
a mismatched address family, a bare TLD) are counted as *invalid*. The output
is written atomically with mode 0600 and is never overwritten without
`--replace`.

The JSON receipt's `pattern_handling` field reads
`ip_equality_only_never_execute`. The value predates domain-name conversion and
is kept unchanged so that scripts reading the receipt keep working; it now
covers IP/CIDR and domain-name equality. No pattern is ever executed.

Sigma DNS and network-connection rules can be checked against saved packet
events with `megalodon sigma`. They are review-only and never become
detectors; see [Sigma rules](sigma-rules.md) for the supported subset.

## Trying it

```bash
megalodon run --source sample --demo-threat
```

The synthetic demo now also produces a brute-force burst, an internal host
sweep, an upload large enough for `DATA_EXFILTRATION` and a regular beacon.
`megalodon detectors` prints the threat-signal registry document.
[`megalodon drill`](self-test-drill.md) adds a port scan paced at two new
ports a second, which `SLOW_SCAN` must report and `PORT_SCAN` must not.

## Boundaries

* Packet metadata only: no payload, credential, TLS or DNS-name inspection.
* Byte counts are *reported* bytes; a sensor that drops packets under-counts.
* A NAT gateway can make many internal hosts look like one source.
* Thresholds are uncalibrated defaults; tune them to your network.
* Absence of findings does not establish that a host or network is safe.
