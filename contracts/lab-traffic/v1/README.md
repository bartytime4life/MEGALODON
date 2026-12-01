# M06 finite offline traffic corpus v1

Status: **synthetic-only / HOLD**. This packet prepares known inputs for the
[lab acceptance plan](../../../docs/lab-gateway-response.md) and
[#974](https://github.com/bartytime4life/MEGALODON/issues/974). It does not create
a VM, send packets, launch a sensor, create operator intent or accept M06.

## Inputs and known denominators

The [manifest](manifest.json) pins every PCAP's bytes, SHA-256, source control,
retained/omitted packet ordinals and complete/partial record counts. Its two
full controls have an ordered packet ledger with timestamps, direction,
addresses, ports, TCP flags, sequence/acknowledgement values and frame digests.

| File | Constructed source packets | Complete records | Purpose |
| --- | ---: | ---: | --- |
| [ordinary-tcp.pcap](ordinary-tcp.pcap) | 7 | 7 | One header-only TCP handshake and orderly close |
| [syn-fanout.pcap](syn-fanout.pcap) | 16 | 16 | Sixteen SYNs to distinct ports at one documentation address |
| [ordinary-source-only.pcap](ordinary-source-only.pcap) | 7 | 4 | Omit all three reverse-direction packets; retain ordinals 1, 3, 4 and 7 |
| [ordinary-tail-loss.pcap](ordinary-tail-loss.pcap) | 7 | 6 | Omit the final complete packet; the file remains structurally valid |
| [ordinary-truncated-record.pcap](ordinary-truncated-record.pcap) | 7 | 6 + one partial | Remove eight bytes from the last record's data while retaining its declared length |

There are **23 uniquely constructed source packets**. The three derived views
reuse the ordinary control; their counts are not independent trials. Omission
counts are known from construction, not measured capture loss. In particular,
an intact PCAP ending after six records cannot establish that a seventh source
packet existed without the separate ledger.

`truncated_record_refuse` is the proposed admission expectation. The test
oracle detects the partial record after six complete records; this does not
establish the behavior of a native producer or production consumer. Every
fixture's native sensor observation remains `NOT_RUN`.

## Packet profile and rights

Files use classic PCAP 2.4 with little-endian headers, microsecond timestamps,
Ethernet link type 1 and a 65,535-byte snapshot length. Each frame is 60 bytes:
Ethernet, IPv4, a 20-byte TCP header and six zero padding bytes, without FCS or
application payload. IPv4 and TCP checksums are populated. The fixed fixture
epoch is 1,700,000,000 seconds UTC; it is never an execution timestamp.

IP endpoints are `192.0.2.10` and `198.51.100.10`. The viewpoint is the proposed
source-side segment: the source MAC is `52:54:00:06:01:10` and the reverse
next-hop MAC is the gateway's left MAC, `52:54:00:06:01:01`. This is a
constructed viewpoint, not evidence of native routing or VM isolation.

The TCP and PCAP layouts follow [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html)
and the [libpcap savefile specification](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap-savefile.manfile.in).
All packet bytes and labels are project-generated and distributed under the
repository's Apache-2.0 license. No external capture, owner traffic, credential,
application message or owner evidence was used. Only these five named
synthetic PCAP files are exempted from the repository's capture-file ignore rule.

## Reproduce without a sensor

From the repository root:

```bash
python tools/build_lab_traffic_fixtures.py --check
python -m pytest tests/test_lab_traffic_fixtures.py
```

The generator uses only the Python standard library. Its default and `--check`
modes compare the six retained artifacts without writing. Explicit `--write`
regenerates the fixed files in this contract directory. There are no interface,
target, traffic-parameter, output-path or replay arguments. Linked/non-regular
targets, symlinked contract directories and unexpected PCAP files refuse before
any existing artifact is overwritten. These developer-file checks do not
constitute an OS containment boundary or protect against concurrent path races.

Protocol/count tests decode the retained bytes independently of the encoder,
check IPv4/TCP checksums and sequence/acknowledgement progression, verify exact
omission views, and distinguish a partial record from valid early ending.
Effect tripwires cover the in-memory renderer. Filesystem tests cover read-only
checking, drift and explicit regeneration. The packet bound is fixed: five
PCAPs, at most 1,240 bytes per PCAP, with a 1.15-second synthetic source span.

## Limits before any native experiment

This corpus supplies neither a live traffic generator nor a replay adapter.
Native replay must be separately reviewed and authorized; the proposed
Unix-stream VM topology is not a PCAP replay mechanism. The existing owner
installation must never consume these files as captured owner traffic.

The ordinary and fanout labels are controls, not native alert expectations or
evidence of an attack. No efficacy, false-positive, latency or reliability score
is supported. Coverage excludes application payload, DNS, ARP, IPv6,
retransmission, sustained load and physical/uplink traffic. Sensor profile
compatibility, source/observation accounting, resource enforcement, isolation,
owner intent, native prevention and rollback remain held under #974–#976.

The manifest binds bytes only. Its collector and rights declarations are
self-asserted project metadata; a later exact-head receipt must bind source and
artifacts, with independent/owner dispositions recorded separately.
