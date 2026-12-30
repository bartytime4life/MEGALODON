"""Closed protocol projections for explicit sessions, separate from #445 qualification."""
from collections import Counter
from ipaddress import ip_address
import json
import re

from .evidence_storage import utc
from .flow_ingestion import MAX_EPOCH, normalize_zeek
from .zeek_versions import SESSION_VERSIONS

MAX_LINE = 2048
MAX_ROWS = 50000
MAX_BYTES = 16 * 1024 * 1024

# Only projected values go to stdout. Veto *all* default writers before they can
# record URIs, credentials, certificate digests, file names or diagnostic text.
# This is a fixed policy, never a fragment supplied by an operator or sensor.
POLICY = r'''
@load policy/protocols/http/software
@load policy/protocols/conn/known-services

global mg_packets: count = 0;
event zeek_init() &priority=-100 {
    print to_json([$kind="start", $version=zeek_version()]);
    flush_all();
}
event raw_packet(p: raw_pkt_hdr) {
    ++mg_packets;
    if (mg_packets == 1 || mg_packets % 64 == 0) {
        print to_json([$kind="progress", $packets=mg_packets]);
        flush_all();
    }
}
event zeek_done() &priority=-100 {
    print to_json([$kind="end", $packets=mg_packets]);
    flush_all();
}
hook Log::log_stream_policy(rec: any, id: Log::ID) &priority=1000 {
    if (id == Conn::LOG) {
        local c = rec as Conn::Info;
        print to_json([$kind="conn", $ts=time_to_double(c$ts), $uid=c$uid,
            $src=cat(c$id$orig_h), $dst=cat(c$id$resp_h), $sport=port_to_count(c$id$orig_p),
            $dport=port_to_count(c$id$resp_p), $proto=cat(c$proto),
            $duration=(c?$duration ? interval_to_double(c$duration) : 0.0),
            $orig_pkts=c$orig_pkts, $resp_pkts=c$resp_pkts,
            $orig_ip_bytes=c$orig_ip_bytes, $resp_ip_bytes=c$resp_ip_bytes]);
    } else if (id == DNS::LOG) {
        local d = rec as DNS::Info;
        print to_json([$kind="dns", $ts=time_to_double(d$ts), $uid=d$uid,
            $qtype=(d?$qtype ? d$qtype : 65536)]);
    } else if (id == HTTP::LOG) {
        local h = rec as HTTP::Info;
        print to_json([$kind="http", $ts=time_to_double(h$ts), $uid=h$uid, $trans_depth=h$trans_depth]);
    } else if (id == SSL::LOG) {
        local s = rec as SSL::Info;
        print to_json([$kind="ssl", $ts=time_to_double(s$ts), $uid=s$uid, $established=s$established]);
    } else if (id == X509::LOG) {
        local x = rec as X509::Info;
        print to_json([$kind="x509", $ts=time_to_double(x$ts), $host_cert=x$host_cert, $client_cert=x$client_cert]);
    } else if (id == Files::LOG) {
        local f = rec as Files::Info;
        print to_json([$kind="files", $ts=time_to_double(f$ts), $seen_bytes=f$seen_bytes, $missing_bytes=f$missing_bytes]);
    } else if (id == Weird::LOG) {
        local w = rec as Weird::Info;
        print to_json([$kind="weird", $ts=time_to_double(w$ts), $notice=w$notice]);
    } else if (id == Notice::LOG) {
        local n = rec as Notice::Info;
        print to_json([$kind="notice", $ts=time_to_double(n$ts), $note=cat(n$note)]);
    } else if (id == Software::LOG) {
        local a = rec as Software::Info;
        print to_json([$kind="software", $ts=time_to_double(a$ts), $host=cat(a$host), $software_type=cat(a$software_type)]);
    } else if (id == Known::SERVICES_LOG) {
        local k = rec as Known::ServicesInfo;
        print to_json([$kind="known_services", $ts=time_to_double(k$ts), $host=cat(k$host),
            $port_num=port_to_count(k$port_num), $port_proto=cat(k$port_proto)]);
    }
    break;
}
'''


def _unique(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError
    return result


def _ip(value):
    return (type(value) is str and len(value) <= 45 and '%' not in value
            and ip_address(value).compressed == value)


def _integer(limit):
    return lambda value: type(value) is int and 0 <= value <= limit


def _label(value):
    return type(value) is str and bool(re.fullmatch(r'[a-zA-Z0-9_:]{1,96}', value))


def _uid(value):
    return type(value) is str and bool(re.fullmatch('[a-zA-Z0-9]{1,64}', value))


def _boolean(value):
    return type(value) is bool


def _protocol(value):
    return value in ('tcp', 'udp', 'icmp', 'icmp6', 'icmpv6', 'unknown_transport')


def _duration(value):
    return type(value) in (int, float) and 0 <= value <= 900


_COUNT = _integer(2**53 - 1)
_PORT = _integer(65535)
_FIELDS = {
    'conn': dict(src=_ip, dst=_ip, sport=_PORT, dport=_PORT, uid=_uid, proto=_protocol,
                 duration=_duration, orig_pkts=_COUNT, resp_pkts=_COUNT, orig_ip_bytes=_COUNT,
                 resp_ip_bytes=_COUNT),
    'dns': dict(uid=_uid, qtype=_integer(65536)),
    'http': dict(uid=_uid, trans_depth=_COUNT),
    'ssl': dict(uid=_uid, established=_boolean),
    'x509': dict(host_cert=_boolean, client_cert=_boolean),
    'files': dict(seen_bytes=_COUNT, missing_bytes=_COUNT),
    'notice': dict(note=_label),
    'weird': dict(notice=_boolean),
    'software': dict(host=_ip, software_type=_label),
    'known_services': dict(host=_ip, port_num=_PORT, port_proto=_protocol),
}


class Projection:
    """Accumulate one finite stream. A bad suffix invalidates the whole batch."""

    def __init__(self, session, started, limit):
        self.session, self.started, self.limit = session, started, limit
        self.rows = []
        self.packets = None
        self.producer = None
        self.ended = False
        self.counts = Counter()
        self.talkers = Counter()
        self.addresses = set()
        self.pending = b''
        self.size = 0

    def feed(self, chunk):
        self.size += len(chunk)
        if self.size > MAX_BYTES:
            raise ValueError
        lines = (self.pending + chunk).split(b'\n')
        self.pending = lines.pop()
        if len(self.pending) > MAX_LINE:
            raise ValueError
        for line in lines:
            if self.ended or not 0 < len(line) <= MAX_LINE:
                raise ValueError
            row = json.loads(line.decode('utf8'), object_pairs_hook=_unique)
            if type(row) is not dict:
                raise ValueError
            if self.packets is None:
                version = row.get('version')
                if version not in SESSION_VERSIONS or row != {'kind': 'start', 'version': version}:
                    raise ValueError
                self.producer = f'Zeek {version}, unqualified producer (#445)'
                self.packets = 0
                continue
            kind = row.pop('kind', None)
            if type(kind) is not str:
                raise ValueError
            if kind in ('progress', 'end'):
                if set(row) != {'packets'} or not _integer(self.limit)(row['packets']) or row['packets'] < self.packets:
                    raise ValueError
                self.ended = kind == 'end'
                self.packets = row['packets']
                continue
            self._record(kind, row)

    def _record(self, kind, row):
        stamp = row.pop('ts', None)
        if (len(self.rows) >= MAX_ROWS or type(stamp) not in (int, float)
                or not self.started - 2 <= stamp <= min(MAX_EPOCH, self.started + 902)):
            raise ValueError
        if kind not in _FIELDS:
            raise ValueError
        fields = _FIELDS[kind]
        if row.keys() != fields.keys() or not all(check(row[k]) for k, check in fields.items()):
            raise ValueError
        if kind == 'dns' and row['qtype'] == 65536:
            del row['qtype']  # no question type was recorded
        if kind == 'conn':
            for src, dst in [('src', 'id.orig_h'), ('dst', 'id.resp_h'), ('sport', 'id.orig_p'), ('dport', 'id.resp_p')]:
                row[dst] = row.pop(src)
            if row['proto'] == 'icmp6':
                row['proto'] = 'icmpv6'
            if row['proto'] not in ('tcp', 'udp'):
                del row['id.orig_p'], row['id.resp_p']
            _, flow = normalize_zeek(dict(row, ts=stamp))
            row = flow['data']
            row['completed'] = False  # shutdown can flush still-open connections
            self.talkers[row['src_ip']] += 1
            self.addresses.update([row['src_ip'], row['dst_ip']])
        self.counts[kind] += 1
        self.rows.append(dict(observed_at=utc(stamp), source='zeek-session',
                              data=dict(session=self.session, kind=kind, producer=self.producer, fields=row)))

    def finish(self, ended):
        if (not self.ended or self.pending or (self.rows and not self.packets)
                or any(r['data']['fields'].get('last_seen', r['observed_at']) > utc(ended + 2)
                       for r in self.rows)):
            raise ValueError
        return dict(protocols=dict(self.counts), addresses=len(self.addresses),
                    talkers=[dict(address=k, flows=n) for k, n in self.talkers.most_common(3)])
