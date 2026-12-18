"""Fixed-profile offline TShark adapter; never a general command runner."""

from __future__ import annotations

import errno
import os
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time

from ..models import MAX_DNS_ANSWERS, PacketEvent
from ..validation import ValidationError, parse_dns_name, parse_ip, parse_ja3, parse_ja4, parse_mac
from .common import (Batch, Limits, OfflineError, ip, open_input,
                     require_unprivileged_linux, timestamp, uint, version)
from .dissection import restricted_protocols

EXECUTABLE = '/usr/bin/tshark'
ADAPTER = 'tshark-fields-v1'
FIELDS = ('frame.time_epoch', 'ip.src', 'ip.dst', 'ipv6.src', 'ipv6.dst',
          'ip.proto', 'ipv6.nxt', 'tcp.srcport', 'tcp.dstport', 'udp.srcport',
          'udp.dstport', 'tcp.flags', 'frame.len')
# Read only when the operator opts in ([threat_detection] dns_names). By
# default no DNS name leaves the packet, and FIELDS never contains one.
# The A and AAAA addresses in a response from port 53 feed DIRECT_IP_CONNECT;
# they stay in memory like the names and are never stored.
DNS_NAME_FIELDS = ('dns.flags.response', 'dns.qry.name', 'dns.a', 'dns.aaaa')
# A row is one packet's fields. Without names it never needs 1 KiB. With names
# a response lists every A and AAAA address (an EDNS answer of 4096 bytes holds
# about 250 A records), so the bound is larger, and a longer row is skipped and
# counted instead of stopping the capture.
ROW_BYTES, DNS_ROW_BYTES = 1024, 8192


def row_limit(dns_names: bool = False) -> int:
    return DNS_ROW_BYTES if dns_names else ROW_BYTES


# Read only when the operator opts in ([threat_detection] tls_fingerprints).
# JA4 needs Wireshark 4.2+, and TShark refuses to start on an unknown field,
# so the available subset is probed first (see probe_fields).
TLS_FIELDS = ('tls.handshake.type', 'tls.handshake.ja3', 'tls.handshake.ja4',
              'tls.handshake.extensions_server_name')
# Read only when the operator opts in ([threat_detection] lan_integrity): ARP
# sender bindings and DHCP reply server identities, for spoofing and rogue
# server detection. Probed like TLS; DHCP fields need Wireshark 3.0+.
ARP_FIELDS = ('arp.opcode', 'arp.src.hw_mac', 'arp.src.proto_ipv4', 'arp.dst.proto_ipv4')
DHCP_FIELDS = ('dhcp.option.dhcp', 'dhcp.option.dhcp_server_id')
# The IPv6 counterparts: neighbour-discovery claims (router advertisements,
# neighbour solicitations and advertisements, with the link-layer address
# each carries) and DHCPv6 message types.
ND_FIELDS = ('icmpv6.type', 'icmpv6.nd.ra.router_lifetime', 'icmpv6.nd.na.target_address',
             'icmpv6.opt.src_linkaddr', 'icmpv6.opt.target_linkaddr')
DHCPV6_FIELDS = ('dhcpv6.msgtype',)
LAN_FIELDS = ARP_FIELDS + DHCP_FIELDS + ND_FIELDS + DHCPV6_FIELDS
LAN_GROUPS = (ARP_FIELDS, DHCP_FIELDS, ND_FIELDS, DHCPV6_FIELDS)
# Router advertisement, neighbour solicitation, neighbour advertisement.
ND_TYPES = frozenset({134, 135, 136})
# A header-only little-endian pcap (Ethernet): TShark validates -e fields
# before reading, and an empty capture yields no rows.
EMPTY_PCAP = bytes.fromhex('d4c3b2a1020004000000000000000000ffff000001000000')


def fields(dns_names: bool = False, tls: tuple[str, ...] = (),
           lan: tuple[str, ...] = ()) -> tuple[str, ...]:
    return FIELDS + (DNS_NAME_FIELDS if dns_names else ()) + tuple(tls) + tuple(lan)


def lan_subset(accepted: tuple[str, ...]) -> tuple[str, ...]:
    """ARP, DHCP, neighbour-discovery and DHCPv6 fields are used only as complete groups."""
    return tuple(name for group in LAN_GROUPS if set(group) <= set(accepted) for name in group)


def _arp(values: dict[str, str]) -> tuple[int, str, str, str] | None:
    """(opcode, sender MAC, sender IPv4, target IPv4) from one ARP frame, else None."""
    opcode, mac, sender, target = (values.get(name, '') for name in ARP_FIELDS)
    if not opcode or any(',' in v for v in (opcode, mac, sender, target)):
        return None
    try:
        return uint(opcode, 65535), parse_mac(mac), parse_ip(sender), parse_ip(target)
    except (ValidationError, OfflineError, ValueError):
        return None


def _dhcp(values: dict[str, str]) -> tuple[int | None, str | None]:
    """(message type, server identifier) from one DHCP message; anything odd yields none."""
    kind, server = (values.get(name, '') for name in DHCP_FIELDS)
    if not kind or ',' in kind or ',' in server:
        return None, None
    try:
        number = uint(kind, 255)
        return number, parse_ip(server) if server else None
    except (ValidationError, OfflineError, ValueError):
        return None, None


def _dhcpv6(kind: str) -> int | None:
    """One DHCPv6 message type; relayed or odd rows yield none."""
    try:
        return uint(kind, 255) if kind and ',' not in kind else None
    except (OfflineError, ValueError):
        return None


def _ndp(values: dict[str, str]) -> tuple[int | None, str | None, str | None, int | None]:
    """(type, claimed link-layer address, NA target, RA router lifetime) from one
    neighbour-discovery message; other ICMPv6 and anything odd yield none."""
    kind, lifetime, target, source_mac, target_mac = (values.get(name, '') for name in ND_FIELDS)
    if not kind or any(',' in v for v in (kind, lifetime, target, source_mac, target_mac)):
        return None, None, None, None
    try:
        number = uint(kind, 255)
        if number not in ND_TYPES:
            return None, None, None, None
        # A router advertisement or solicitation claims its sender's address;
        # an advertisement claims its target's.
        mac = target_mac if number == 136 else source_mac
        return (number, parse_mac(mac) if mac else None,
                parse_ip(target) if number == 136 else None,
                uint(lifetime, 65535) if number == 134 else None)
    except (ValidationError, OfflineError, ValueError):
        return None, None, None, None


def probe_fields(candidates: tuple[str, ...], popen, env: dict[str, str],
                 executable: str = EXECUTABLE) -> tuple[str, ...]:
    """The subset of optional fields this TShark accepts; never raises."""
    def accepted(names: tuple[str, ...]) -> bool:
        argv = [executable, '-n', '-r', '-', '-T', 'fields']
        for name in names:
            argv.extend(('-e', name))
        try:
            process = popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        except OSError:
            return False
        try:
            process.communicate(EMPTY_PCAP, timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            return False
        return process.returncode == 0

    if accepted(tuple(candidates)):
        return tuple(candidates)
    return tuple(name for name in candidates if accepted((name,)))


def _tls(values: dict[str, str]) -> tuple[str | None, str | None, str | None]:
    """JA3, JA4 and SNI from a single ClientHello; anything else yields none."""
    if values.get('tls.handshake.type') != '1':
        return None, None, None
    out = []
    for name, parse in (('tls.handshake.ja3', parse_ja3), ('tls.handshake.ja4', parse_ja4),
                        ('tls.handshake.extensions_server_name', parse_dns_name)):
        value = values.get(name, '')
        try:
            out.append(parse(value) if value and ',' not in value else None)
        except ValidationError:
            out.append(None)
    return out[0], out[1], out[2]


def _dns_answers(response: str, source_port: int | None, *values: str) -> tuple[str, ...] | None:
    """A and AAAA addresses of one unicast DNS response, at most MAX_DNS_ANSWERS.

    Only a single response from port 53 counts: multicast DNS and LLMNR answers
    name local hosts and say nothing about whether this network's DNS is visible.
    An address TShark printed oddly is skipped, never guessed.
    """
    if source_port != 53 or ',' in response or response not in {'1', 'True', 'true'}:
        return None
    found: list[str] = []
    for value in values:
        for text in value.split(',') if value else ():
            try:
                address = parse_ip(text)
            except ValidationError:
                continue
            if address not in found:
                found.append(address)
            if len(found) == MAX_DNS_ANSWERS:
                return tuple(found)
    return tuple(found) or None


def _dns_name(response: str, name: str) -> str | None:
    """One question name from a query; responses and multi-question rows yield none."""
    if not name or ',' in name or ',' in response or response not in {'0', 'False', 'false'}:
        return None
    try:
        return parse_dns_name(name)
    except ValidationError:
        return None


MAGIC = {b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1',
         b'\xa1\xb2\x3c\x4d', b'\x0a\x0d\x0d\x0a'}
FLAG_NAMES = ('FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR')


def fixed_argv(fd: int, limits: Limits, extra: tuple[str, ...] = (),
               protocols: tuple[str, ...] = ()) -> tuple[str, ...]:
    """The one replay command. ``extra`` holds opted-in fields from this module's
    own tuples; ``protocols`` a restriction ``restricted_protocols`` has proved."""
    uint(fd, 2**31 - 1)
    if not set(extra) <= set(DNS_NAME_FIELDS + TLS_FIELDS + LAN_FIELDS):
        raise OfflineError('INVALID_FIELD_SELECTION')
    args = [EXECUTABLE, '-n', '-l', '-r', f'/proc/self/fd/{fd}',
            '-c', str(limits.records + 1), '-T', 'fields',
            '-E', 'header=n', '-E', 'separator=/t', '-E', 'quote=n',
            '-E', 'occurrence=a', '-E', 'aggregator=,']
    for field in FIELDS + tuple(extra):
        args.extend(('-e', field))
    if protocols:
        args.extend(('--only-protocols', ','.join(protocols)))
    return tuple(args)


def _bounded_process(argv: tuple[str, ...], *, env: dict[str, str], cwd: str,
                     limits: Limits, pass_fds: tuple[int, ...] = (),
                     stdin_bytes: bytes | None = None) -> bytes:
    """Drain both pipes while enforcing caps; discard stderr, kill/reap on every exit.

    ``stdin_bytes`` (a built-in probe capture, never operator input) is handed over
    as an unnamed temporary file, so nothing has to be written while output drains.
    """
    from ..execution_boundary import require_effects_allowed
    require_effects_allowed()
    if stdin_bytes is None:
        return _bounded_run(argv, env=env, cwd=cwd, limits=limits, pass_fds=pass_fds,
                            stdin=subprocess.DEVNULL)
    try:
        with tempfile.TemporaryFile(dir=cwd) as source:
            source.write(stdin_bytes)
            source.flush()
            source.seek(0)
            return _bounded_run(argv, env=env, cwd=cwd, limits=limits, pass_fds=pass_fds,
                                stdin=source)
    except OSError:
        raise OfflineError('ANALYZER_IO_ERROR') from None


def _bounded_run(argv: tuple[str, ...], *, env: dict[str, str], cwd: str, limits: Limits,
                 pass_fds: tuple[int, ...], stdin) -> bytes:
    output = bytearray()
    stderr_size = 0
    process = None
    primary_error: BaseException | None = None
    deadline = time.monotonic() + limits.timeout_seconds
    try:
        try:
            process = subprocess.Popen(argv, stdin=stdin, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, shell=False, env=env, cwd=cwd,
                                       close_fds=True, pass_fds=pass_fds, start_new_session=True)
            with selectors.DefaultSelector() as selector:
                for stream in (process.stdout, process.stderr):
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, selectors.EVENT_READ)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise OfflineError('TIMEOUT')
                    for key, _ in selector.select(min(remaining, 0.1)):
                        is_stdout = key.fileobj is process.stdout
                        used = len(output) if is_stdout else stderr_size
                        cap = limits.stdout_bytes if is_stdout else limits.stderr_bytes
                        chunk = os.read(key.fd, min(4096, cap - used + 1))
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        if used + len(chunk) > cap:
                            raise OfflineError('STDOUT_LIMIT' if is_stdout else 'STDERR_LIMIT')
                        if is_stdout:
                            output.extend(chunk)
                        else:
                            stderr_size += len(chunk)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise OfflineError('TIMEOUT')
                if process.wait(timeout=remaining) != 0:
                    raise OfflineError('ANALYZER_FAILED')
            return bytes(output)
        except subprocess.TimeoutExpired:
            raise OfflineError('TIMEOUT') from None
        except OSError:
            raise OfflineError('ANALYZER_IO_ERROR') from None
    except BaseException as error:
        primary_error = error
        raise
    finally:
        if process is not None:
            cleanup_error: BaseException | None = None

            def cleanup(operation, ignored: tuple[type[BaseException], ...] = ()) -> None:
                nonlocal cleanup_error
                try:
                    operation()
                except ignored:
                    return
                except BaseException as error:
                    if cleanup_error is None:
                        cleanup_error = error

            cleanup(lambda: os.killpg(process.pid, signal.SIGKILL), (ProcessLookupError,))
            cleanup(lambda: process.wait(timeout=2))
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    cleanup(stream.close)
            if cleanup_error is not None:
                if primary_error is not None:
                    primary_error.add_note("offline analyzer cleanup failed; shutdown is unverified")
                elif isinstance(cleanup_error, Exception):
                    raise OfflineError('ANALYZER_CLEANUP_FAILED') from None
                else:
                    raise cleanup_error


def parse_fields(row: str, *, dns_names: bool = False,
                 tls: tuple[str, ...] = (), lan: tuple[str, ...] = ()) -> PacketEvent | None:
    """Reject multi-valued/tunnel ambiguity, never silently take the first field."""
    if len(row) > row_limit(dns_names) or any((ord(c) < 32 and c != '\t') or ord(c) > 126 for c in row):
        raise OfflineError('INVALID_FIELD_ROW')
    columns = row.split('\t')
    if len(columns) != len(fields(dns_names, tls, lan)):
        raise OfflineError('AMBIGUOUS_FIELD_ROW')
    optional = columns[len(FIELDS):]
    columns = columns[:len(FIELDS)]
    query_name = None
    dns_values: list[str] = []
    if dns_names:
        query_name = _dns_name(*optional[:2])
        dns_values = optional[:len(DNS_NAME_FIELDS)]
        optional = optional[len(DNS_NAME_FIELDS):]
    ja3, ja4, sni = _tls(dict(zip(tls, optional, strict=False))) if tls else (None, None, None)
    lan_values = dict(zip(lan, optional[len(tls):], strict=True))
    if any(',' in value for value in columns):
        raise OfflineError('AMBIGUOUS_FIELD_ROW')
    at, src4, dst4, src6, dst6, proto4, proto6, ts, td, us, ud, flags, size = columns
    observed = timestamp(at)
    length = uint(size, 262144)
    if not any((src4, dst4, src6, dst6, proto4, proto6)):
        if any((ts, td, us, ud, flags)):
            raise OfflineError('INVALID_FIELD_ROW')
        arp = _arp(lan_values) if 'arp.opcode' in lan_values else None
        if arp is None:
            return None  # Explicitly counted non-IP frame, not a fabricated event.
        # An opted-in ARP frame: its sender and target protocol addresses. Stored
        # as OTHER, so closed protocol sets elsewhere are unchanged.
        opcode, mac, sender, target = arp
        return PacketEvent(observed, sender, target, 'OTHER', byte_count=length,
                           metadata={'source_adapter': ADAPTER},
                           arp_opcode=opcode, arp_sender_mac=mac)
    if bool(src4 or dst4 or proto4) == bool(src6 or dst6 or proto6):
        raise OfflineError('AMBIGUOUS_FIELD_ROW')
    src, dst, proto = (src4, dst4, proto4) if src4 else (src6, dst6, proto6)
    src, dst = ip(src), ip(dst)
    number = uint(proto, 255)
    if (':' in src) != bool(src6) or (':' in dst) != bool(src6):
        raise OfflineError('INVALID_FIELD_ROW')
    source_port = destination_port = None
    tcp_flags = frozenset()
    if number in {6, 17}:
        a, b = (ts, td) if number == 6 else (us, ud)
        if (number == 6 and (us or ud)) or (number == 17 and (ts or td or flags)):
            raise OfflineError('AMBIGUOUS_FIELD_ROW')
        if not a and not b and not flags:
            return None  # Fragment/unsupported transport; not counted as a full packet event.
        source_port, destination_port = uint(a, 65535), uint(b, 65535)
        if number == 6:
            if not re.fullmatch(r'0x[0-9a-fA-F]{1,4}', flags):
                raise OfflineError('INVALID_TCP_FLAGS')
            bits = uint(int(flags, 16), 255)
            tcp_flags = frozenset(name for bit, name in enumerate(FLAG_NAMES) if bits & (1 << bit))
    elif any((ts, td, us, ud, flags)):
        raise OfflineError('UNSUPPORTED_TRANSPORT')
    protocol = {6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPV6'}.get(number, 'OTHER')
    answers = (_dns_answers(dns_values[0], source_port, *dns_values[2:])
               if dns_values and number in {6, 17} else None)
    dhcp_type = dhcp_server = None
    if number == 17 and 'dhcp.option.dhcp' in lan_values and {source_port, destination_port} <= {67, 68}:
        dhcp_type, dhcp_server = _dhcp(lan_values)
    elif number == 17 and 'dhcpv6.msgtype' in lan_values and {source_port, destination_port} <= {546, 547}:
        dhcp_type = _dhcpv6(lan_values['dhcpv6.msgtype'])
    nd_type = nd_mac = nd_target = ra_lifetime = None
    if number == 58 and 'icmpv6.type' in lan_values:
        nd_type, nd_mac, nd_target, ra_lifetime = _ndp(lan_values)
    return PacketEvent(observed, src, dst, protocol, source_port, destination_port,
                       tcp_flags=tcp_flags, byte_count=length,
                       metadata={'source_adapter': ADAPTER},
                       # With names opted in, the core length rule sees queries too.
                       dns_query_length=len(query_name) if query_name else None,
                       dns_query_name=query_name, dns_answers=answers, tls_ja3=ja3, tls_ja4=ja4, tls_sni=sni,
                       dhcp_message_type=dhcp_type, dhcp_server_id=dhcp_server,
                       nd_type=nd_type, nd_mac=nd_mac, nd_target=nd_target, ra_router_lifetime=ra_lifetime)


def _runner(env: dict[str, str], cwd: str):
    """Probe commands through the same bounded launcher; a failed probe is just None."""
    def run(arguments: tuple[str, ...], stdin: bytes | None, cap: int) -> bytes | None:
        try:
            return _bounded_process((EXECUTABLE, *arguments), env=env, cwd=cwd, stdin_bytes=stdin,
                                    limits=Limits(stdout_bytes=cap, stderr_bytes=32 * 1024, timeout_seconds=10))
        except OfflineError:
            return None
    return run


def _accepted(candidates: tuple[str, ...], run) -> tuple[str, ...]:
    """probe_fields for the offline launcher: the optional fields this TShark accepts."""
    def accepted(names: tuple[str, ...]) -> bool:
        arguments = ['-n', '-r', '-', '-T', 'fields']
        for name in names:
            arguments.extend(('-e', name))
        return run(tuple(arguments), EMPTY_PCAP, 4096) is not None
    if accepted(tuple(candidates)):
        return tuple(candidates)
    return tuple(name for name in candidates if accepted((name,)))


def replay(root: str, relative: str, limits: Limits = Limits(), *, dns_names: bool = False,
           tls_fingerprints: bool = False, lan_integrity: bool = False,
           details: dict | None = None) -> Batch:
    """Replay one saved capture. The three opt-ins read the same extra fields as the
    live capture and are off by default; ``details``, when given, receives which
    fields and which dissection mode this run actually used."""
    from ..execution_boundary import require_effects_allowed
    require_effects_allowed()
    require_unprivileged_linux()
    if not relative.endswith(('.pcap', '.pcapng')):
        raise OfflineError('UNSUPPORTED_CAPTURE_FORMAT')
    try:
        info = os.lstat(EXECUTABLE)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                info.st_mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID)):
            raise OfflineError('UNTRUSTED_ANALYZER')
    except OSError:
        raise OfflineError('TSHARK_UNAVAILABLE') from None
    try:
        if os.getxattr(EXECUTABLE, 'security.capability'):
            raise OfflineError('UNTRUSTED_ANALYZER')
    except OSError as exc:
        if exc.errno not in {errno.ENODATA, errno.ENOTSUP}:
            raise OfflineError('UNTRUSTED_ANALYZER') from None
    with open_input(root, relative, limits) as (fd, size), tempfile.TemporaryDirectory() as home:
        magic = os.pread(fd, 4, 0)
        if magic not in MAGIC or size < (28 if magic == b'\x0a\x0d\x0d\x0a' else 24):
            raise OfflineError('UNSUPPORTED_CAPTURE_FORMAT')
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'HOME': home,
               'XDG_CONFIG_HOME': home, 'XDG_CACHE_HOME': home, 'WIRESHARK_CONFIG_DIR': home}
        probe_limits = Limits(stdout_bytes=8192, stderr_bytes=4096, timeout_seconds=5)
        probe = _bounded_process((EXECUTABLE, '--version'), env=env, cwd=home, limits=probe_limits)
        # The version ends at whitespace, "(" or a sentence-ending full stop:
        # TShark 4.6.4 prints "TShark (Wireshark) 4.6.4." and then a newline.
        match = re.match(rb'TShark \(Wireshark\) ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(?:\s|\(|\.\s)', probe)
        if not match:
            raise OfflineError('UNRECOGNIZED_ANALYZER_VERSION')
        tool_version = version(match.group(1).decode('ascii'))
        run = _runner(env, home)
        tls = _accepted(TLS_FIELDS, run) if tls_fingerprints else ()
        if 'tls.handshake.type' not in tls or len(tls) < 2:
            tls = ()
        lan = lan_subset(_accepted(LAN_FIELDS, run)) if lan_integrity else ()
        extra = fields(bool(dns_names), tls, lan)[len(FIELDS):]
        protocols = restricted_protocols(FIELDS + extra, run)
        if details is not None:
            details.update(dns_names=bool(dns_names), tls_fields=tls, lan_fields=lan,
                           dissection='restricted' if protocols else 'full',
                           protocols=protocols)
        raw = _bounded_process(fixed_argv(fd, limits, extra, protocols), env=env, cwd=home,
                               limits=limits, pass_fds=(fd,))
        if raw and not raw.endswith(b'\n'):
            raise OfflineError('TRUNCATED_ANALYZER_OUTPUT')
        if raw.count(b'\n') > limits.records:
            raise OfflineError('RECORD_LIMIT')
        rows = raw.split(b'\n')[:-1] if raw else []
        records = []
        for row in rows:
            if len(row) > min(row_limit(bool(dns_names)), limits.line_bytes):
                if dns_names:
                    continue  # A response naming hundreds of addresses: counted as skipped.
                raise OfflineError('FIELD_LINE_LIMIT')
            try:
                event = parse_fields(row.decode('ascii'), dns_names=bool(dns_names), tls=tls, lan=lan)
            except UnicodeDecodeError:
                raise OfflineError('INVALID_ENCODING') from None
            if event is not None:
                records.append(event)
        result = Batch(ADAPTER, 'packet', tuple(records), len(rows), len(rows) - len(records),
                       size, tool_version, 'subprocess_version')
    return result  # Only after successful exit, full parse, and input stability check.
