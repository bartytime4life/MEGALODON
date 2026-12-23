"""Limit TShark to the dissectors MEGALODON's fields need, and prove it is safe.

TShark ships thousands of protocol dissectors and runs whichever a packet
selects. MEGALODON reads a few dozen fields from about twenty protocols, so
every other dissector is attack surface with no benefit: the traffic is
untrusted by definition. ``--only-protocols`` (Wireshark 4.2 and later) turns
the rest off.

A restriction that silently dropped fields would be worse than none, so it is
never taken on trust. The installed TShark decodes one built-in synthetic
capture twice, with and without the restriction, and the restriction is used
only when both runs print the same rows. Anything else (an older TShark, a
renamed protocol, a differing row) leaves dissection as it was.
"""

from __future__ import annotations

import ipaddress
import struct
from typing import Callable

# run(arguments after the executable, stdin bytes or None, stdout cap) returns
# stdout on a zero exit and None on any failure. It never raises.
Runner = Callable[[tuple[str, ...], bytes | None, int], bytes | None]

FIELD_OPTIONS = ('-T', 'fields', '-E', 'header=n', '-E', 'separator=/t', '-E', 'quote=n',
                 '-E', 'occurrence=a', '-E', 'aggregator=,')
# The headers every row is read from. Without any one of these there is no
# restricted mode at all.
REQUIRED = ('frame', 'eth', 'ip', 'ipv6', 'tcp', 'udp')
# Other link layers, tags, tunnels and extension headers that carry the same
# IP packets. Used when the installed TShark knows the name.
CARRIERS = ('ethertype', 'sll', 'null', 'raw', 'vlan', 'llc', 'pppoes', 'ppp', 'icmp', 'icmpv6',
            'ipv6.hopopts', 'ipv6.dstopts', 'ipv6.routing', 'ipv6.fraghdr')
# Field prefix -> (protocols that must exist, protocols used when they exist).
OPTIONAL = {
    'dns.': (('dns',), ('mdns', 'llmnr')),
    'tls.': (('tls',), ('quic',)),
    'arp.': (('arp',), ()),
    'dhcp.': (('dhcp',), ()),
    'dhcpv6.': (('dhcpv6',), ()),
    'icmpv6.': (('icmpv6',), ()),
}
PROTOCOL_TABLE_BYTES = 2 * 1024 * 1024
PROBE_OUTPUT_BYTES = 64 * 1024

_MAC_A, _MAC_B = bytes.fromhex('020000000001'), bytes.fromhex('020000000002')
_V4_A, _V4_B = ipaddress.IPv4Address('192.0.2.10').packed, ipaddress.IPv4Address('198.51.100.20').packed
_V6_A, _V6_B = ipaddress.IPv6Address('fe80::1').packed, ipaddress.IPv6Address('fe80::2').packed


def _sum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _eth(ethertype: int, payload: bytes, vlan: int | None = None) -> bytes:
    tag = b'' if vlan is None else struct.pack('!HH', 0x8100, vlan)
    return _MAC_B + _MAC_A + tag + struct.pack('!H', ethertype) + payload


def _ipv4(protocol: int, payload: bytes) -> bytes:
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0, 64, protocol, 0, _V4_A, _V4_B)
    return header[:10] + struct.pack('!H', _sum(header)) + header[12:] + payload


def _ipv6(next_header: int, payload: bytes, hop_limit: int = 255) -> bytes:
    return struct.pack('!IHBB', 0x60000000, len(payload), next_header, hop_limit) + _V6_A + _V6_B + payload


def _checked6(next_header: int, body: bytes, offset: int) -> bytes:
    """Fill the 16-bit checksum at ``offset`` using the IPv6 pseudo-header."""
    pseudo = _V6_A + _V6_B + struct.pack('!II', len(body), next_header)
    return body[:offset] + struct.pack('!H', _sum(pseudo + body)) + body[offset + 2:]


def _udp(source: int, destination: int, payload: bytes) -> bytes:
    return struct.pack('!HHHH', source, destination, 8 + len(payload), 0) + payload


def _tcp(source: int, destination: int, flags: int, payload: bytes = b'') -> bytes:
    return struct.pack('!HHIIBBHHH', source, destination, 1, 1 if flags & 0x10 else 0,
                       5 << 4, flags, 64240, 0, 0) + payload


def _dns_query(name: str) -> bytes:
    labels = b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.'))
    return struct.pack('!HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + labels + b'\0' + struct.pack('!HH', 1, 1)


def _dns_response(name: str) -> bytes:
    """A response to ``_dns_query(name)`` with one A and one AAAA answer (compressed names)."""
    question = _dns_query(name)[12:]
    answers = (struct.pack('!HHHIH', 0xC00C, 1, 1, 300, 4) + _V4_B
               + struct.pack('!HHHIH', 0xC00C, 28, 1, 300, 16) + _V6_B)
    return struct.pack('!HHHHHH', 0x1234, 0x8180, 1, 2, 0, 0) + question + answers


def _client_hello(name: str) -> bytes:
    def extension(kind: int, body: bytes) -> bytes:
        return struct.pack('!HH', kind, len(body)) + body

    host = name.encode('ascii')
    extensions = b''.join((
        extension(0, struct.pack('!HBH', len(host) + 3, 0, len(host)) + host),
        extension(10, struct.pack('!HHH', 4, 29, 23)),
        extension(11, b'\x01\x00'),
        extension(13, struct.pack('!HHH', 4, 0x0403, 0x0804)),
        extension(16, struct.pack('!HB', 3, 2) + b'h2'),
        extension(43, struct.pack('!BHH', 4, 0x0304, 0x0303)),
    ))
    body = (b'\x03\x03' + bytes(range(32)) + b'\0' + struct.pack('!HHHH', 6, 0x1301, 0x1302, 0xC02F)
            + b'\x01\x00' + struct.pack('!H', len(extensions)) + extensions)
    handshake = b'\x01' + struct.pack('!I', len(body))[1:] + body
    return b'\x16\x03\x01' + struct.pack('!H', len(handshake)) + handshake


def _arp_reply() -> bytes:
    return struct.pack('!HHBBH', 1, 0x0800, 6, 4, 2) + _MAC_A + _V4_A + _MAC_B + _V4_B


def _dhcp_offer() -> bytes:
    bootp = struct.pack('!BBBBIHH', 2, 1, 6, 0, 0x1234, 0, 0) + b'\0' * 4 + _V4_B + _V4_A + b'\0' * 4
    bootp += _MAC_B + b'\0' * 10 + b'\0' * 192 + b'\x63\x82\x53\x63'
    return bootp + bytes([53, 1, 2, 54, 4]) + _V4_A + b'\xff'


def _router_advertisement() -> bytes:
    body = struct.pack('!BBHBBHII', 134, 0, 0, 64, 0, 1800, 0, 0) + b'\x01\x01' + _MAC_A
    return _checked6(58, body, 2)


def _neighbour_advertisement() -> bytes:
    body = struct.pack('!BBHI', 136, 0, 0, 0x60000000) + _V6_A + b'\x02\x01' + _MAC_A
    return _checked6(58, body, 2)


def _dhcpv6_solicit() -> bytes:
    return _checked6(17, _udp(546, 547, b'\x01\xab\xcd\xef' + struct.pack('!HHH', 8, 2, 0)), 6)


def probe_frames() -> tuple[bytes, ...]:
    """One frame for each kind of packet MEGALODON's fields are read from."""
    v6_dns = _checked6(17, _udp(40001, 53, _dns_query('six.probe.megalodon.test')), 6)
    extended = _checked6(17, _udp(40002, 40003, b'probe'), 6)
    return (
        _eth(0x0800, _ipv4(6, _tcp(50000, 443, 0x02))),
        _eth(0x0800, _ipv4(17, _udp(40000, 53, _dns_query('probe.megalodon.test')))),
        _eth(0x0800, _ipv4(17, _udp(40004, 53, _dns_query('tagged.megalodon.test'))), vlan=7),
        _eth(0x0800, _ipv4(1, struct.pack('!BBHHH', 8, 0, 0xF7FD, 1, 1))),
        _eth(0x0800, _ipv4(6, _tcp(50001, 443, 0x18, _client_hello('probe.megalodon.test')))),
        _eth(0x86DD, _ipv6(17, v6_dns)),
        # A hop-by-hop header (PadN) in front of UDP: ports must survive it.
        _eth(0x86DD, _ipv6(0, bytes([17, 0, 1, 4, 0, 0, 0, 0]) + extended)),
        _eth(0x0806, _arp_reply()),
        _eth(0x0800, _ipv4(17, _udp(67, 68, _dhcp_offer()))),
        _eth(0x86DD, _ipv6(58, _router_advertisement())),
        _eth(0x86DD, _ipv6(58, _neighbour_advertisement())),
        _eth(0x86DD, _ipv6(17, _dhcpv6_solicit())),
        # A unicast answer: the A and AAAA fields must survive the restriction.
        _eth(0x0800, _ipv4(17, _udp(53, 40000, _dns_response('probe.megalodon.test')))),
    )


def probe_capture() -> bytes:
    """The frames above as a little-endian Ethernet pcap with fixed timestamps."""
    out = [bytes.fromhex('d4c3b2a1020004000000000000000000ffff000001000000')]
    for index, frame in enumerate(probe_frames()):
        out.append(struct.pack('<IIII', 1795489200 + index, 0, len(frame), len(frame)) + frame)
    return b''.join(out)


def wanted_protocols(field_names: tuple[str, ...]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(protocols that must exist, protocols used when they exist) for these fields."""
    required, extra = list(REQUIRED), list(CARRIERS)
    for prefix, (needed, optional) in OPTIONAL.items():
        if any(name.startswith(prefix) for name in field_names):
            required.extend(needed)
            extra.extend(optional)
    required = list(dict.fromkeys(required))
    return tuple(required), tuple(name for name in dict.fromkeys(extra) if name not in required)


def known_protocols(table: bytes) -> frozenset[str]:
    """Filter names (third column) from ``tshark -G protocols``; nothing on odd output."""
    names = set()
    for line in table.split(b'\n'):
        columns = line.split(b'\t')
        if len(columns) >= 3:
            try:
                names.add(columns[2].decode('ascii'))
            except UnicodeDecodeError:
                return frozenset()
    return frozenset(names)


def restricted_protocols(field_names: tuple[str, ...], run: Runner) -> tuple[str, ...]:
    """Protocols to pass to ``--only-protocols``, or () to leave dissection alone.

    Non-empty only when the installed TShark has every required protocol and
    decodes the synthetic capture to identical rows with the restriction on.
    """
    required, extra = wanted_protocols(tuple(field_names))
    table = run(('-G', 'protocols'), None, PROTOCOL_TABLE_BYTES)
    if not table:
        return ()
    known = known_protocols(table)
    if not set(required) <= known:
        return ()
    protocols = required + tuple(name for name in extra if name in known)
    decode = ['-n', '-r', '-', *FIELD_OPTIONS]
    for name in field_names:
        decode.extend(('-e', name))
    capture = probe_capture()
    full = run(tuple(decode), capture, PROBE_OUTPUT_BYTES)
    if not full or full.count(b'\n') != len(probe_frames()) or b'192.0.2.10' not in full:
        return ()
    limited = run((*decode, '--only-protocols', ','.join(protocols)), capture, PROBE_OUTPUT_BYTES)
    return protocols if limited == full else ()


def popen_runner(popen, env: dict[str, str], executable: str, timeout: int = 10) -> Runner:
    """A Runner over a Popen-compatible callable, for the live capture path."""
    import subprocess

    def run(arguments: tuple[str, ...], stdin: bytes | None, cap: int) -> bytes | None:
        try:
            process = popen([executable, *arguments],
                            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
                            start_new_session=True)
        except OSError:
            return None
        try:
            output, _ = process.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            return None
        except (OSError, ValueError):
            return None
        if process.returncode != 0 or not isinstance(output, bytes) or len(output) > cap:
            return None
        return output

    return run
