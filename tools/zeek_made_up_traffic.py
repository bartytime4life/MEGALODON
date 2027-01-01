#!/usr/bin/env python3
"""Write three small, made-up traffic files for offline Zeek conn.log tests.

Every address is from a documentation range (RFC 5737, RFC 3849). Each record
keeps the packet headers only: some length fields describe a payload, but no
payload byte is ever written. Zeek reads those packets as cut short. Output is byte-for-byte the same on every run.

Usage: python tools/zeek_made_up_traffic.py NEW_DIRECTORY
"""

from __future__ import annotations

import argparse
from ipaddress import ip_address
from pathlib import Path
import struct

BASE_US = 1_767_225_600_000_000  # 2026-01-01T00:00:00Z
ETHERNET = bytes.fromhex("020000000002" "020000000001")
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
TCP, UDP, ICMP, ICMP6, IGMP, IPIP, GRE, ESP, SCTP = 6, 17, 1, 58, 2, 4, 47, 50, 132
V4 = ("192.0.2.10", "198.51.100.20")
V6 = ("2001:db8:1::10", "2001:db8:2::20")


def _sum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip(src: str, dst: str, protocol: int, header: bytes, payload: int = 0, checksum_at: int | None = None) -> tuple[bytes, int]:
    """Return (headers, wire length). The checksum is the right one for a payload of zero bytes."""
    a, b = ip_address(src).packed, ip_address(dst).packed
    size = len(header) + payload
    if checksum_at is not None:
        pseudo = b"" if protocol in (ICMP, IGMP) else a + b + struct.pack("!II", size, protocol)
        value = _sum(pseudo + header + b"\0" * (len(header) % 2)) or 0xFFFF
        header = header[:checksum_at] + struct.pack("!H", value) + header[checksum_at + 2:]
    if len(a) == 4:
        outer = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + size, 1, 0, 64, protocol, 0, a, b)
        outer = outer[:10] + struct.pack("!H", _sum(outer)) + outer[12:]
    else:
        outer = struct.pack("!IHBB16s16s", 6 << 28, size, protocol, 64, a, b)
    return outer + header, len(outer) + size


def tcp(src, dst, sport, dport, seq, ack, flags, payload=0):
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    return ip(src, dst, TCP, header, payload, 16)


def udp(src, dst, sport, dport, payload):
    return ip(src, dst, UDP, struct.pack("!HHHH", sport, dport, 8 + payload, 0), payload, 6)


def icmp(src, dst, kind, code, payload):
    return ip(src, dst, ICMP6 if ":" in src else ICMP, struct.pack("!BBHHH", kind, code, 0, 7, 1), payload, 2)


def tunnelled(src, dst, packet):
    inner, length = packet
    header, _ = ip(src, dst, IPIP, b"", length)
    return header + inner, 20 + length


def session(at, sport, sizes, *, gap=0, src=V4[0], dst=V4[1]):
    """A complete TCP connection. ``sizes`` lists client payload sizes; the server answers each with 1000."""
    c, s, step = 1000, 5000, 10_000
    out = [(at, tcp(src, dst, sport, 443, c, 0, SYN)),
           (at + 1, tcp(dst, src, 443, sport, s, c + 1, SYN | ACK)),
           (at + 2, tcp(src, dst, sport, 443, c + 1, s + 1, ACK))]
    c, s, now = c + 1, s + 1, at + 2
    for size in sizes:
        out.append((now := now + step, tcp(src, dst, sport, 443, c, s, PSH | ACK, size)))
        c += size
        out.append((now := now + step, tcp(dst, src, 443, sport, s + gap, c, PSH | ACK, 1000)))
        s, gap = s + 1000 + gap, 0
        out.append((now := now + step, tcp(src, dst, sport, 443, c, s, ACK)))
    out.append((now := now + step, tcp(src, dst, sport, 443, c, s, FIN | ACK)))
    out.append((now := now + step, tcp(dst, src, 443, sport, s, c + 1, FIN | ACK)))
    out.append((now + 4567, tcp(src, dst, sport, 443, c + 1, s + 1, ACK)))
    return out


def supported() -> list:
    """Twelve flows of the three transports the profile covers."""
    second = 1_000_000
    t = [BASE_US + n * 10 * second for n in range(12)]
    client, server = V4
    c6, s6 = V6
    return [
        *session(t[0] + 123_456, 40001, [300, 200]),                                   # complete, two requests
        (t[1] + 1, tcp(client, server, 40002, 443, 1000, 0, SYN)),                      # no answer: no duration
        (t[2] + 999_999, tcp(client, server, 40003, 22, 1000, 0, SYN)),                 # refused
        (t[2] + 1_000_000, tcp(server, client, 22, 40003, 0, 1001, RST | ACK)),
        *session(t[3] + 500_000, 40004, [100], gap=700),                                # 700 bytes never seen
        (t[4] + 10, udp(c6, s6, 40005, 53, 40)),                                        # UDP over IPv6
        (t[4] + 20_010, udp(s6, c6, 53, 40005, 120)),
        (t[5] + 7, udp(client, server, 40006, 123, 48)),                                # one packet, no answer
        (t[6] + 250_000, udp(client, server, 40007, 123, 48)),                          # one microsecond long
        (t[6] + 250_001, udp(server, client, 123, 40007, 48)),
        (t[7] + 600_000, udp(client, server, 40008, 123, 48)),                          # zero long
        (t[7] + 600_000, udp(server, client, 123, 40008, 48)),
        (t[8] + 42, icmp(client, server, 8, 0, 0)),                                     # ping, IPv4
        (t[8] + 15_042, icmp(server, client, 0, 0, 0)),
        (t[9] + 43, icmp(c6, s6, 128, 0, 0)),                                           # ping, IPv6
        (t[9] + 15_043, icmp(s6, c6, 129, 0, 0)),
        (t[10] + 44, icmp(client, "198.51.100.21", 8, 0, 56)),                          # ping cut short by the capture
        (t[10] + 15_044, icmp("198.51.100.21", client, 0, 0, 56)),
        (t[11], tunnelled(client, server, udp("203.0.113.5", "203.0.113.6", 40009, 123, 0))),
        (t[11] + 30_000, tunnelled(server, client, udp("203.0.113.6", "203.0.113.5", 123, 40009, 0))),
    ]


def other() -> list:
    """Two transports outside the profile: SCTP and ESP."""
    at = BASE_US + 3_600_000_000
    client, server = V4
    return [
        (at, ip(client, server, SCTP, struct.pack("!HHII", 40010, 5000, 0, 0), 20)),
        (at + 10_000_000, ip(client, server, ESP, struct.pack("!II", 1, 1), 64)),
    ]


def home() -> list:
    """What a home network sends: three ordinary flows with an IGMP, an SCTP and an ESP flow between them."""
    at, second = BASE_US + 7_200_000_000, 1_000_000
    client, server = V4
    report = struct.pack("!BBH4s", 0x16, 0, 0, ip_address("224.0.0.251").packed)   # "I want this multicast group"
    return [
        *session(at, 40020, [300]),
        (at + 10 * second, ip(client, "224.0.0.251", IGMP, report, 0, 2)),
        (at + 20 * second, udp(client, server, 40021, 53, 40)),
        (at + 20 * second + 20_000, udp(server, client, 53, 40021, 120)),
        (at + 30 * second, ip(client, server, SCTP, struct.pack("!HHII", 40022, 5000, 0, 0), 20)),
        (at + 40 * second, icmp(client, server, 8, 0, 0)),
        (at + 40 * second + 15_000, icmp(server, client, 0, 0, 0)),
        (at + 50 * second, ip(client, server, ESP, struct.pack("!II", 1, 1), 64)),
    ]


def capture(packets: list) -> bytes:
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)]
    for time, (headers, length) in packets:
        frame = ETHERNET + (b"\x86\xdd" if headers[0] >> 4 == 6 else b"\x08\x00") + headers
        out.append(struct.pack("<IIII", time // 1_000_000, time % 1_000_000, len(frame), 14 + length) + frame)
    return b"".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("directory", type=Path, help="a new directory")
    directory = parser.parse_args(argv).directory
    directory.mkdir(mode=0o700)
    for name, packets in (("supported", supported()), ("other", other()), ("home", home())):
        (directory / f"{name}.pcap").write_bytes(capture(packets))
        print(f"{name}.pcap: {len(packets)} made-up packets, headers only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
