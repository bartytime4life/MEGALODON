"""Names for outgoing connections: which name each address was looked up as, and which name a program asked for.

The egress watch sees addresses. An address alone says little: one cloud
address serves thousands of names, and an implant's server looks like any
other. This listener reads, passively, the two places a machine says the name
it means:

* DNS answers (UDP port 53), which map each address to the name that was
  looked up, for as long as the answer's time to live. An answer is taken
  only when this machine was seen asking that server that question, from
  that port, under that transaction ID, moments before: anyone can send a
  packet from port 53, and an answer nobody asked for must not name, or
  push out the name of, a connection;
* the server name in each TLS ClientHello a program sends, which names the
  service it asked that address for.

A classic BPF filter makes the kernel pass only those packets. Nothing is
sent, blocked or changed, and packet contents other than these names are
neither kept nor shown. Raw packet capture needs root (CAP_NET_RAW).
"""
from __future__ import annotations

from collections import OrderedDict
import ipaddress
import socket
import struct
import threading
import time

MAX_ENTRIES = 65536
MAX_NAMES = 4
MIN_TTL, MAX_TTL = 60, 86400
SNI_SECONDS = 3600
QUERY_SECONDS = 30                                        # how long a question waits for its answer
MAX_QUERIES = 4096
MAX_NAME = 253
ETH_P_ALL = 0x0003
ARPHRD_LOOPBACK = 772
SO_ATTACH_FILTER = 26

# Classic BPF over the network-layer packet (AF_PACKET, SOCK_DGRAM): accept UDP to or from port 53, and TCP whose
# payload starts with a TLS handshake record (0x16). Everything else stays in the kernel. IPv6 extension headers are
# not followed.
_SOURCE = (
    # (label, code, label if true, label if false, k); a jump to no label goes on to the next instruction.
    (None, 0x30, None, None, 0),               # ldb [0]
    (None, 0x74, None, None, 4),               # rsh 4: the IP version
    (None, 0x15, None, 'v6', 4),               # jeq 4
    (None, 0x30, None, None, 9),               # ldb [9]: the protocol
    (None, 0x15, None, 'tcp4', 17),            # jeq 17 (UDP)
    (None, 0xb1, None, None, 0),               # ldxb 4*([0]&0xf): the header's length
    (None, 0x48, None, None, 0),               # ldh [x+0]: the source port
    (None, 0x15, 'accept', None, 53),          # an answer
    (None, 0x48, None, None, 2),               # ldh [x+2]: the destination port
    (None, 0x15, 'accept', 'reject', 53),      # a question: answers are taken only for questions seen asked
    ('tcp4', 0x15, None, 'reject', 6),         # jeq 6 (TCP)
    (None, 0xb1, None, None, 0),               # ldxb 4*([0]&0xf)
    (None, 0x50, None, None, 12),              # ldb [x+12]: the TCP data offset
    (None, 0x74, None, None, 2),               # rsh 2
    (None, 0x54, None, None, 0x3c),            # and 0x3c
    (None, 0x0c, None, None, 0),               # add x
    (None, 0x07, None, None, 0),               # tax
    (None, 0x50, None, None, 0),               # ldb [x+0]: the payload's first byte
    (None, 0x15, 'accept', 'reject', 0x16),    # a TLS handshake record
    ('v6', 0x15, None, 'reject', 6),           # A is still the version: jeq 6
    (None, 0x30, None, None, 6),               # ldb [6]: the next header
    (None, 0x15, None, 'tcp6', 17),            # jeq 17 (UDP)
    (None, 0x28, None, None, 40),              # ldh [40]: the source port
    (None, 0x15, 'accept', None, 53),
    (None, 0x28, None, None, 42),              # ldh [42]: the destination port
    (None, 0x15, 'accept', 'reject', 53),
    ('tcp6', 0x15, None, 'reject', 6),         # jeq 6 (TCP)
    (None, 0x30, None, None, 52),              # ldb [52]: the TCP data offset
    (None, 0x74, None, None, 2),               # rsh 2
    (None, 0x54, None, None, 0x3c),            # and 0x3c
    (None, 0x07, None, None, 0),               # tax
    (None, 0x50, None, None, 40),              # ldb [x+40]: the payload's first byte
    (None, 0x15, 'accept', 'reject', 0x16),    # a TLS handshake record
    ('accept', 0x06, None, None, 0x40000),
    ('reject', 0x06, None, None, 0),
)


def _program():
    """The classic BPF program, one (code, jt, jf, k) per instruction, its jumps relative to the next one."""
    where = {row[0]: index for index, row in enumerate(_SOURCE) if row[0]}
    return [(code, where[yes] - index - 1 if yes else 0, where[no] - index - 1 if no else 0, k)
            for index, (_label, code, yes, no, k) in enumerate(_SOURCE)]


# ------------------------------------------------------------------ parsing

def _name(data, offset, depth=0):
    """(name, offset after it) for a DNS name at offset, following compression pointers."""
    labels, jumped, end = [], False, offset
    for _ in range(128):
        if offset >= len(data):
            return None, end
        length = data[offset]
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data) or depth > 16:
                return None, end
            pointer = (length & 0x3F) << 8 | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped, depth, offset = True, depth + 1, pointer
            continue
        if length > 63 or offset + 1 + length > len(data):
            return None, end
        labels.append(data[offset + 1:offset + 1 + length])
        offset += 1 + length
    else:
        return None, end
    try:
        name = b'.'.join(labels).decode('ascii').lower()
    except UnicodeDecodeError:
        return None, end
    return (name if 0 < len(name) <= MAX_NAME else None), end


def parse_question(data):
    """(transaction ID, name asked for, whether it is an answer) of a DNS message with one question, or None."""
    if len(data) < 12:
        return None
    identifier, flags, questions = struct.unpack_from('!HHH', data)
    asked, _ = _name(data, 12)
    return (identifier, asked, bool(flags & 0x8000)) if asked and questions == 1 else None


def parse_dns(data):
    """[(address, name, ttl)] from a DNS response: each A and AAAA answer, under the name that was asked for."""
    if len(data) < 12:
        return []
    flags, questions, answers = struct.unpack_from('!HHH', data, 2)
    if not flags & 0x8000 or flags & 0x000F or questions != 1:
        return []
    asked, offset = _name(data, 12)
    offset += 4
    if asked is None or offset > len(data):
        return []
    out = []
    for _ in range(min(answers, 64)):
        owner, offset = _name(data, offset)
        if offset + 10 > len(data):
            break
        kind, _class, ttl, length = struct.unpack_from('!HHIH', data, offset)
        offset += 10
        if offset + length > len(data):
            break                                         # the record's data was cut short
        value = data[offset:offset + length]
        offset += length
        if kind == 1 and length == 4:
            address = str(ipaddress.IPv4Address(value))
        elif kind == 28 and length == 16:
            address = str(ipaddress.IPv6Address(value))
        else:
            continue
        names = [asked] + ([owner] if owner and owner != asked else [])
        out += [(address, name, max(MIN_TTL, min(MAX_TTL, ttl))) for name in names]
    return out


def parse_client_hello(data):
    """The server name a TLS ClientHello asks for, or None."""
    if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
        return None
    offset = 9 + 2 + 32                                   # record and handshake headers, version, random
    try:
        offset += 1 + data[offset]                        # session id
        offset += 2 + struct.unpack_from('!H', data, offset)[0]   # cipher suites
        offset += 1 + data[offset]                        # compression methods
        end = offset + 2 + struct.unpack_from('!H', data, offset)[0]
        offset += 2
        while offset + 4 <= min(end, len(data)):
            kind, length = struct.unpack_from('!HH', data, offset)
            offset += 4
            if kind == 0:                                 # server_name: list length, type, name length, name
                if data[offset + 2] != 0:
                    return None
                size = struct.unpack_from('!H', data, offset + 3)[0]
                name = data[offset + 5:offset + 5 + size].decode('ascii').lower()
                if len(name) != size:
                    return None
                # A client may send the fully qualified name, root dot and all; it names the same server.
                name = name.removesuffix('.')
                return name if 0 < len(name) <= MAX_NAME else None
            offset += length
    except (IndexError, struct.error, UnicodeDecodeError):
        return None
    return None


def parse_packet(packet):
    """From a network-layer packet, one of:

    * ('query', question): a DNS query this machine's traffic carried;
    * ('dns', [(address, name, ttl)], question): a DNS answer;
    * ('sni', address, port, source port, name): a TLS ClientHello's server name;

    or None. A question is (server address, client port, transaction ID, name asked for), the same for a query
    and its answer."""
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4 and len(packet) >= 20:
        header = (packet[0] & 0x0F) * 4
        protocol, source, destination = packet[9], packet[12:16], packet[16:20]
    elif version == 6 and len(packet) >= 40:
        header, protocol, source, destination = 40, packet[6], packet[8:24], packet[24:40]
    else:
        return None
    if protocol == 17 and len(packet) >= header + 8:
        source_port, port = struct.unpack_from('!HH', packet, header)
        question = parse_question(packet[header + 8:])
        if question is None:
            return None
        identifier, asked, answer = question
        if answer and source_port == 53:
            found = parse_dns(packet[header + 8:])
            return ('dns', found, (str(ipaddress.ip_address(bytes(source))), port, identifier, asked)) \
                if found else None
        if not answer and port == 53:
            return 'query', (str(ipaddress.ip_address(bytes(destination))), source_port, identifier, asked)
        return None
    if protocol == 6 and len(packet) >= header + 20:
        source_port, port = struct.unpack_from('!HH', packet, header)
        offset = header + (packet[header + 12] >> 4) * 4
        name = parse_client_hello(packet[offset:])
        if name:
            return 'sni', str(ipaddress.ip_address(bytes(destination))), port, source_port, name
    return None


# ------------------------------------------------------------------ the cache and the listener

class Names:
    """Which names each address had, while the answers hold; thread-safe and bounded."""

    def __init__(self, clock=time.monotonic):
        self.clock, self.lock = clock, threading.Lock()
        self.dns, self.sni, self.queries = OrderedDict(), OrderedDict(), OrderedDict()

    def _put(self, table, key, value, until):
        entry = table.pop(key, {})
        entry[value] = until
        if len(entry) > MAX_NAMES:
            entry.pop(min(entry, key=entry.get))
        table[key] = entry
        while len(table) > MAX_ENTRIES:
            table.popitem(last=False)

    def learn(self, event):
        """Take in one parsed packet; False for an answer to no question this machine was seen asking."""
        now = self.clock()
        with self.lock:
            if event[0] == 'query':
                self.queries.pop(event[1], None)
                self.queries[event[1]] = now + QUERY_SECONDS
                while len(self.queries) > MAX_QUERIES or next(iter(self.queries.values())) < now:
                    self.queries.popitem(last=False)
            elif event[0] == 'dns':
                # One answer per question: a second one, or one to a question never asked, is someone else's.
                if self.queries.pop(event[2], -1) < now:
                    return False
                for address, name, ttl in event[1]:
                    self._put(self.dns, address, name, now + ttl)
            elif event[0] == 'sni':
                # One connection's server name, kept for that connection only: another program reaching the same
                # address and port may have asked for a different service.
                self._put(self.sni, (event[1], event[2], event[3]), event[4], now + SNI_SECONDS)
        return True

    def lookup(self, address, port=None, local_port=None):
        """Names for a connection: the server name it asked for first, then what the address was looked up as."""
        now, out = self.clock(), []
        with self.lock:
            for table, key in ((self.sni, (address, port, local_port)), (self.dns, address)):
                for name, until in sorted(table.get(key, {}).items(), key=lambda item: -item[1]):
                    if until >= now and name not in out:
                        out.append(name)
        return out[:MAX_NAMES]


class Listener:
    """Read DNS answers and TLS server names from every interface into `names` until stopped."""

    def __init__(self, names, *, open_socket=None):
        self.names, self.open_socket = names, open_socket or self._open
        self.stats = dict(packets=0, query=0, queries_received=0, dns=0, unasked=0, sni=0, hellos_received=0,
                          malformed=0)
        self.error = None

    @staticmethod
    def _open():
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
        program = b''.join(struct.pack('HBBI', *op) for op in _program())
        import ctypes
        buffer = ctypes.create_string_buffer(program)
        fprog = struct.pack('HP', len(program) // 8, ctypes.addressof(buffer))
        sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
        sock.settimeout(0.5)
        return sock

    def start(self):
        """Open the capture; False (with `error` set) when it cannot be opened."""
        try:
            self.sock = self.open_socket()
        except OSError as exc:
            self.error = ('names need root: raw packet capture (CAP_NET_RAW) was refused'
                          if isinstance(exc, PermissionError) else f'names are unavailable: {exc}')
            return False
        return True

    def handle(self, packet, *, sent=True):
        """Read one packet; `sent` says this machine sent it, as the capture's packet type tells."""
        self.stats['packets'] += 1
        try:
            event = parse_packet(packet)
        except Exception:                                 # noqa: BLE001 - one odd packet must not stop the listener
            self.stats['malformed'] += 1
            return
        if event and event[0] == 'query' and not sent:
            # A query sent to this machine is someone else's question: kept, a flood of them would push out this
            # machine's own, and their answers would then go unread.
            self.stats['queries_received'] += 1
        elif event and event[0] == 'sni' and not sent:
            # A ClientHello sent to this machine names a service it serves, not one it asked for. Kept, every
            # connection to a busy server here, or a flood of them, would push out the names of its own.
            self.stats['hellos_received'] += 1
        elif event:
            self.stats[event[0] if self.names.learn(event) else 'unasked'] += 1

    def run(self, stop):
        while not stop.is_set():
            try:
                packet, address = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if stop.is_set():
                    break
                continue
            sent = address[2] == socket.PACKET_OUTGOING
            if address[3] == ARPHRD_LOOPBACK and not sent:
                continue          # loopback shows each packet twice, as sent and as received: read it as sent
            self.handle(packet, sent=sent)
        self.sock.close()


def start(names=None):
    """A Names cache filled by a background listener; (names, listener, error)."""
    names = names or Names()
    listener = Listener(names)
    if not listener.start():
        return names, None, listener.error
    stop = threading.Event()
    thread = threading.Thread(target=listener.run, args=(stop,), daemon=True, name='megalodon-names')
    thread.start()
    listener.stop = stop
    return names, listener, None
