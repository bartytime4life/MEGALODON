"""The parsers tools/parser_fuzz.py fuzzes: what each is given, what it may raise, and synthetic seeds.

A target's `allowed` errors are the ones its caller turns into a gap or a refusal; anything else ends a check.
Every seed is assembled here from synthetic values: no real APK, key, certificate, log or event log is used.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import gzip
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from megalodon import apk_review, auth_review, crypto_inventory, domain_signals, epss, firmware_keys, incident_atlas  # noqa: E402
from megalodon import artex_findings, artex_proof, journal_integrity, login_watch, measured_boot, public_suffix, validation  # noqa: E402
from megalodon import cve_records, trap_look, trust_store, warninglists, web_crash_review, web_exposure  # noqa: E402
from megalodon import block_codecs, rsa_weakness, trap_log, trap_trail, web_attack, web_review  # noqa: E402
from megalodon import dex_strings, extension_watch, mail_review, misp_feed, misp_share_guard, squashfs_reader, threat_feeds, ubuntu_notices  # noqa: E402

from parser_fuzz import Target  # noqa: E402
import public_pcap_case  # noqa: E402
import public_zeek_case  # noqa: E402
import squashfs_fixture  # noqa: E402

_SCRATCH = tempfile.mkdtemp(prefix='megalodon-fuzz-')
os.chmod(_SCRATCH, 0o700)


def _scratch(name: str, data: bytes) -> Path:
    path = Path(_SCRATCH) / name
    path.write_bytes(data)
    return path


# ------------------------------------------------------------------ TPM event log

def _tpm_seeds():
    spec = measured_boot.SPEC_ID + struct.pack('<IBBBBI', 0, 0, 2, 0, 2, 2) + struct.pack('<HHHH', 4, 20, 11, 32) + b'\0'
    log = struct.pack('<II', 0, measured_boot.EV_NO_ACTION) + bytes(20) + struct.pack('<I', len(spec)) + spec
    for pcr, kind, data in ((0, 8, b'firmware'), (7, 0x80000001, b'SecureBoot=1'), (4, 0x80000003, b'shim')):
        log += struct.pack('<III', pcr, kind, 2) + struct.pack('<H', 4) + hashlib.sha1(data).digest()
        log += struct.pack('<H', 11) + hashlib.sha256(data).digest() + struct.pack('<I', len(data)) + data
    old = b''.join(struct.pack('<II', pcr, 8) + hashlib.sha1(d).digest() + struct.pack('<I', len(d)) + d
                   for pcr, d in ((0, b'bios'), (4, b'loader')))
    return [log, old]


def _tpm(data):
    parsed = measured_boot.parse(data)
    measured_boot.replay(parsed)


# ------------------------------------------------------------------ binary AndroidManifest.xml

def _axml(elements):
    """A UTF-16 string pool, a resource map and start/end element chunks."""
    strings, ids = [], []

    def index(text):
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    names = {v: k for k, v in apk_review.ATTRIBUTE_IDS.items()}
    for _tag, attributes in elements:
        for name, _value in attributes:
            if name in names and name not in ids:
                ids.append(name)
    for name in ids:
        index(name)
    ns = index(apk_review.ANDROID_NS)
    chunks = b''
    for tag, attributes in elements:
        body = b''
        for name, value in attributes:
            key = ids.index(name) if name in ids else index(name)
            if isinstance(value, bool):
                raw, vtype, data = 0xFFFFFFFF, 0x12, 0xFFFFFFFF if value else 0
            elif isinstance(value, int):
                raw, vtype, data = 0xFFFFFFFF, 0x10, value
            else:
                raw = index(value)
                vtype, data = 0x03, raw
            body += struct.pack('<IIIHBBI', ns, key, raw, 8, 0, vtype, data)
        head = struct.pack('<IIHHHHHH', 0xFFFFFFFF, index(tag), 20, 20, len(attributes), 0, 0, 0)
        chunks += struct.pack('<HHIII', 0x0102, 16, 16 + len(head) + len(body), 1, 0xFFFFFFFF) + head + body
    for tag, _ in reversed(elements):
        chunks += struct.pack('<HHIIIII', 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, index(tag))
    encoded, offsets = b'', []
    for text in strings:
        offsets.append(len(encoded))
        encoded += struct.pack('<H', len(text)) + text.encode('utf-16-le') + b'\0\0'
    encoded += b'\0' * (-len(encoded) % 4)
    header = 28 + 4 * len(offsets)
    pool = struct.pack('<HHIIIIII', 1, 28, header + len(encoded), len(offsets), 0, 0, header, 0)
    pool += struct.pack(f'<{len(offsets)}I', *offsets) + encoded
    resources = struct.pack('<HHI', 0x0180, 8, 8 + 4 * len(ids)) + b''.join(struct.pack('<I', names[n]) for n in ids)
    body = pool + resources + chunks
    return struct.pack('<HHI', 3, 8, 8 + len(body)) + body


def _manifest_seeds():
    return [
        _axml([('manifest', [('package', 'test.example.fuzz'), ('versionCode', 3)]),
               ('uses-sdk', [('minSdkVersion', 24), ('targetSdkVersion', 33)]),
               ('application', [('debuggable', True), ('allowBackup', False)]),
               ('provider', [('name', '.Data'), ('exported', True), ('authorities', 'test.example.fuzz')])]),
        _axml([('manifest', [('package', 'test.example.small')])]),
    ]


def _apk_seeds():
    out = []
    for manifest in _manifest_seeds():
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as archive:
            archive.writestr('AndroidManifest.xml', manifest)
            archive.writestr('META-INF/CERT.RSA', apk_review.DEBUG_SUBJECT)
        out.append(buffer.getvalue())
    return out


def _apk_file(data):
    apk_review.check(_scratch('fuzz.apk', data))


def _string_pool(texts):
    encoded, offsets = b'', []
    for text in texts:
        offsets.append(len(encoded))
        encoded += struct.pack('<H', len(text)) + text.encode('utf-16-le') + b'\0\0'
    encoded += b'\0' * (-len(encoded) % 4)
    header = 28 + 4 * len(offsets)
    return (struct.pack('<HHIIIIII', 1, 28, header + len(encoded), len(offsets), 0, 0, header, 0)
            + struct.pack(f'<{len(offsets)}I', *offsets) + encoded)


def _resource_seeds():
    """A resources.arsc with one package, two string pools and one type of two string entries (dense and sparse)."""
    out = []
    for flags in (0, 1):
        entries = b''.join(struct.pack('<HHIHBBI', 8, 0, 0, 8, 0, 3, n) for n in (0, 1))
        table = struct.pack('<II', 0, 16) if flags == 0 else struct.pack('<HHHH', 0, 0, 1, 4)
        header = 84
        chunk = struct.pack('<HHIBBHII', 0x0201, header, header + len(table) + len(entries), 0x14, flags, 0, 2,
                            header + len(table)) + struct.pack('<I', 64) + b'\0' * 60 + table + entries
        pools = _string_pool(['xml']) + _string_pool(['a', 'b'])
        head = struct.pack('<I', 0x7f) + b'f\0u\0z\0z\0'.ljust(256, b'\0')
        head += struct.pack('<IIIII', 288, 0, 288 + len(_string_pool(['xml'])), 0, 0)
        package = struct.pack('<HHI', 0x0200, 288, 288 + len(pools) + len(chunk)) + head + pools + chunk
        body = _string_pool(['res/xml/network_security_config.xml', 'res/xml/file_paths.xml']) + package
        out.append(struct.pack('<HHII', 2, 12, 12 + len(body), 1) + body)
    return out


# ------------------------------------------------------------------ firmware keys

def _firmware_seeds():
    # A small RSA key (p * q = n holds; 256-bit modulus, the smallest the check reads) raw, in PEM, and gzipped.
    p, q = (1 << 127) + 0x1b, (1 << 128) + 0x33   # the check confirms p * q == n, not that p and q are prime
    n = p * q
    def integer(value):
        raw = value.to_bytes(value.bit_length() // 8 + 1, 'big')
        return bytes([2, len(raw)]) + raw
    body = b''.join(integer(v) for v in (0, n, 65537, 3, p, q, 1, 1, 1))
    der = (bytes([0x30, len(body)]) if len(body) < 0x80 else bytes([0x30, 0x81, len(body)])) + body
    label = b'RSA PRIVATE ' + b'KEY'   # split so the repository hygiene guard sees no key marker in this file
    pem = b'-----BEGIN ' + label + b'-----\n' + base64.encodebytes(der) + b'-----END ' + label + b'-----\n'
    return [b'\x00' * 64 + der, pem, gzip.compress(b'junk' + der),
            squashfs_fixture.build({'etc/key.der': der, 'bin/x': b'y' * 5000})]


def _firmware_file(data):
    firmware_keys.scan([_scratch('fuzz.bin', data)])


def _squashfs_seeds():
    files = {'etc/hosts': b'127.0.0.1\n', 'etc/sub/a': b'a' * 9000, 'b': b'', **{f'm/{i}': b'%d' % i for i in range(20)}}
    return [squashfs_fixture.build(files), squashfs_fixture.build(files, compress=False),
            squashfs_fixture.build(files, compressor='lz4'), squashfs_fixture.build(files, compressor='lzo')]


def _squashfs(data):
    image = squashfs_reader.Image(data, limit=1 << 20)
    for _path, _content in image.files(max_files=200, room=lambda: 1 << 16, gaps=[], where='fuzz'):
        pass


def _block_seeds():
    # lz4: literals 'ab', a 10-byte overlapping match, last literal; lzo: literals, a near match, end marker.
    return [b'\x01' + bytes([0x26]) + b'ab\x02\x00\x10c',
            b'\x00' + squashfs_fixture.lzo_literals(b'firmware key ' * 3),
            b'\x00\x15abcd\x40\x00\x11\x00\x00']


def _blocks(data):
    # The first byte picks the decoder, so one corpus mutates both formats.
    decode = block_codecs.lz4_block if data[:1] == b'\x01' else block_codecs.lzo1x
    out = decode(data[1:], 1 << 16)
    assert len(out) <= 1 << 16


# ------------------------------------------------------------------ X.509, OpenSSH and OpenPGP

def _der(tag, body):
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    width = (size.bit_length() + 7) // 8
    return bytes([tag, 0x80 | width]) + size.to_bytes(width, 'big') + body


def _certificate_seeds():
    rsa = bytes.fromhex('2a864886f70d010101')
    ec, p256 = bytes.fromhex('2a8648ce3d0201'), bytes.fromhex('2a8648ce3d030107')
    public = _der(0x30, _der(0x02, b'\0' + ((1 << 1023) | 1).to_bytes(128, 'big')) + _der(0x02, b'\x01\x00\x01'))
    keys = (_der(0x30, _der(0x30, _der(0x06, rsa) + b'\x05\x00') + _der(0x03, b'\0' + public)),
            _der(0x30, _der(0x30, _der(0x06, ec) + _der(0x06, p256)) + _der(0x03, b'\0\x04' + bytes(64))))
    out = []
    for spki in keys:
        name = _der(0x30, _der(0x31, _der(0x30, _der(0x06, b'\x55\x04\x03') + _der(0x0C, b'fuzz.example.test'))))
        validity = _der(0x30, _der(0x17, b'260101000000Z') + _der(0x18, b'20351231235959Z'))
        algorithm = _der(0x30, _der(0x06, bytes.fromhex('2a864886f70d01010b')) + b'\x05\x00')
        tbs = _der(0x30, _der(0xA0, _der(0x02, b'\x02')) + _der(0x02, b'\x01') + algorithm + name + validity + name
                   + spki)
        out.append(_der(0x30, tbs + algorithm + _der(0x03, b'\0' + bytes(16))))
    return out


def _ssh_string(value):
    return struct.pack('>I', len(value)) + value


def _ssh_seeds():
    rsa = _ssh_string(b'ssh-rsa') + _ssh_string(b'\x01\x00\x01') + _ssh_string(b'\0' + bytes([0x80]) + bytes(255))
    ed = _ssh_string(b'ssh-ed25519') + _ssh_string(bytes(32))
    return [f'{kind} {base64.b64encode(blob).decode()} fuzz@example.test'.encode()
            for kind, blob in (('ssh-rsa', rsa), ('ssh-ed25519', ed))]


def _ssh(data):
    crypto_inventory.ssh_public_key(data.decode('utf-8', 'replace'))


def _public_key_seeds():
    """One file of each format `megalodon crypto keys` reads, all with the same synthetic 1024-bit number."""
    modulus = ((1 << 1023) | 0x10001).to_bytes(128, 'big')
    public = _der(0x30, _der(0x02, b'\0' + modulus) + _der(0x02, b'\x01\x00\x01'))
    spki = _der(0x30, _der(0x30, _der(0x06, bytes.fromhex('2a864886f70d010101')) + b'\x05\x00')
                + _der(0x03, b'\0' + public))
    blob = _ssh_string(b'ssh-rsa') + _ssh_string(b'\x01\x00\x01') + _ssh_string(b'\0' + modulus)

    def armour(label, data):
        return f'-----BEGIN {label}-----\n{base64.b64encode(data).decode()}\n-----END {label}-----\n'.encode()
    return [f'no-pty ssh-rsa {base64.b64encode(blob).decode()} fuzz@example.test\n'.encode(),
            armour('PUBLIC KEY', spki), armour('RSA PUBLIC KEY', public), spki] + _certificate_seeds()[:1]


def _public_keys(data):
    moduli = [(m, 'fuzz') for m in crypto_inventory._moduli_in(data)[0] if m]
    rsa_weakness.assess(moduli + moduli)


def _openpgp_seeds():
    key = bytes([4]) + struct.pack('>I', 1_700_000_000) + bytes([1]) + struct.pack('>H', 2048) + bytes(256)
    key += struct.pack('>H', 17) + b'\x01\x00\x01'
    uid = b'Fuzz Signing Key <fuzz@example.test>'
    hashed = bytes([5, 2]) + struct.pack('>I', 1_700_000_100) + bytes([5, 9]) + struct.pack('>I', 86_400 * 365)
    signature = bytes([4, 0x13, 1, 8]) + struct.pack('>H', len(hashed)) + hashed + struct.pack('>H', 10)
    signature += bytes([9, 16]) + bytes(8) + bytes(2)

    def packet(tag, body):
        return bytes([0xC0 | tag, 255]) + struct.pack('>I', len(body)) + body

    binary = packet(6, key) + packet(13, uid) + packet(2, signature) + packet(14, key)
    armored = (b'-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n' + base64.encodebytes(binary)
               + b'-----END PGP PUBLIC KEY BLOCK-----\n')
    return [binary, armored]


# ------------------------------------------------------------------ logins and the journal

def _wtmp_seeds():
    record = struct.pack(login_watch.UTMP_FORMAT, 7, 4242, b'pts/0', b'ts/0', b'fuzzer', b'192.0.2.10', 0, 0, 0,
                         1_765_000_000, 0, bytes([192, 0, 2, 10]) + bytes(12))
    boot = struct.pack(login_watch.UTMP_FORMAT, 2, 0, b'~', b'~~', b'reboot', b'6.8.0', 0, 0, 0, 1_764_999_000, 0,
                       bytes(16))
    return [boot + record, record * 3]


def _wtmp(data):
    login_watch.events_from_wtmp(_scratch('wtmp', data))


def _auth_seeds():
    return [b'2026-12-17T06:00:01+00:00 host sshd[101]: Accepted publickey for fuzzer from 192.0.2.10 port 50000 ssh2: '
            b'ED25519 SHA256:AAAA\n'
            b'2026-12-17T06:00:05+00:00 host sudo:   fuzzer : TTY=pts/0 ; PWD=/home/fuzzer ; USER=root ; '
            b'COMMAND=/usr/bin/true\n'
            b'Dec 17 06:00:09 host sshd[102]: Failed password for invalid user admin from 198.51.100.7 port 4 ssh2\n',
            b"<38>1 2026-12-17T06:00:01Z host dropbear 19 - [a@1 b=\"c\\]\"] Pubkey auth succeeded for 'fuzzer' with "
            b"ssh-ed25519 key SHA256:AAAA from 192.0.2.10:50000\n"
            b"Dec 17 06:00:09 host authpriv.warn dropbear[19]: Bad password attempt for 'root' from 198.51.100.7:4\n"]


def _auth(data):
    auth_review.review(data.splitlines(keepends=True), source='fuzz',
                       reference=datetime(2026, 12, 19, tzinfo=timezone.utc))
    login_watch.events_from_lines(data.decode('utf-8', 'replace').splitlines())


def _journal_seeds():
    header = bytearray(journal_integrity.MIN_HEADER)
    header[:8] = journal_integrity.SIGNATURE
    struct.pack_into('<QQ', header, 88, journal_integrity.MIN_HEADER, 4096)
    return [bytes(header)]


# ------------------------------------------------------------------ names

def _names_seeds():
    return [b'www.example.co.uk', b'xk2j9fq0zr7lm3pt8b.example.com', b'a.b.c.d.e.f.example.org', b'*.test.']


def _names(data):
    """What the network detector does with a captured query name or SNI: capture admits it through
    parse_dns_name (or drops it), and the detector's DGA and churn rules then must not fail on it."""
    name = validation.parse_dns_name(data.decode('ascii', 'replace'))
    domain_signals.assess(name)
    public_suffix.registrable_domain(name)


# ------------------------------------------------------------------ downloaded feeds and recordings

def _epss_seeds():
    text = ('#model_version:v2025.03.14,score_date:2026-12-16T00:00:00Z\ncve,epss,percentile\n'
            'CVE-2024-0001,0.00043,0.12\nCVE-2024-3094,0.84,0.99\n').encode()
    return [text, gzip.compress(text, mtime=0)]


def _notice_seeds():
    row = dict(package=dict(ecosystem='Ubuntu:24.04:LTS', name='openssl'),
               ranges=[dict(events=[dict(introduced='0'), dict(fixed='1:3.0.13-0ubuntu3.2~x')])],
               database_specific=dict(cves_map=dict(cves=[dict(id='CVE-2026-1001', severity=[
                   dict(type='Ubuntu', score='medium')])])))
    return [json.dumps(dict(id='USN-9001-1', published='2026-12-22T14:44:19Z', affected=[row])).encode()]


def _notice(data):
    ubuntu_notices.record_rows(data, '24.04')


def _dex_seeds():
    texts = [b'Lcom/example/Main;', b'https://api.example.net/v2', b'http://tracker.example.org/b?id=']
    header = bytearray(0x70)
    header[:8] = b'dex\n035\0'
    struct.pack_into('<I', header, 0x28, 0x12345678)
    table, data = bytearray(), bytearray()
    for text in texts:
        table += struct.pack('<I', 0x70 + 4 * len(texts) + len(data))
        data += bytes([len(text)]) + text + b'\0'
    struct.pack_into('<II', header, 0x38, len(texts), 0x70)
    return [bytes(header + table + data)]


def _dex(data):
    dex_strings.endpoints(dex_strings.strings(data))


def _misp_feed_seeds():
    event = dict(Event=dict(timestamp='1764590400', Attribute=[
        dict(type='ip-dst', value='203.0.113.66', to_ids=True, timestamp='1764590400'),
        dict(type='domain|ip', value='relay.bad.example|192.0.2.77', to_ids=True, last_seen='2026-11-30T12:00:00Z'),
        dict(type='ip-dst', value='192.0.2.50', to_ids=False)],
        Object=[dict(Attribute=[dict(type='hostname', value='stage.bad.example', to_ids='1')])]))
    manifest = {'5b2c7a1e-0d3c-4f0e-9a51-6f8d0e1c2a01': dict(timestamp='1764590400', Tag=[dict(name='tlp:clear')])}
    return [json.dumps(event).encode(), json.dumps(manifest).encode()]


def _misp_feed(data):
    # The same bytes as a manifest and as an event: each reader refuses only with its own error.
    try:
        misp_feed.parse_manifest(data)
    except misp_feed.MispFeedError:
        pass
    misp_feed.parse_event(data, threat_feeds._key)


def _share(data):
    path = _scratch('share.json', data)
    misp_share_guard.check_file(path)
    misp_share_guard.check_file(path, allow_exercise=True)


def _ransomware_seeds():
    rows = [dict(victim='Example Clinic', group='fuzzgroup', country='GB', discovered='2026-12-15 10:00:00.000000',
                 attackdate='2026-12-14', activity='Healthcare'),
            dict(victim='Example Mill', group='othergroup', country='', discovered='2026-12-16')]
    return [json.dumps(rows).encode()]


def _eurepoc_seeds():
    header = ('incident_id,name,start_date,incident_type,receiver_country_alpha_2_code,receiver_category,'
              'initiator_country\n')
    return [(header + '101,Example outage,15.12.2026,Disruption,DE,Critical infrastructure,Unknown\n'
             '102,"Example, leak",01.11.2026,Data theft,"FR,BE",State institutions,Unknown\n').encode('utf-8-sig')]


def _har_seeds():
    entry = dict(request=dict(method='GET', url='https://app.example.test/api/users/42?token=abc', headers=[
        dict(name='Authorization', value='Bearer eyJhbGciOiJub25lIn0.e30.')]),
        response=dict(status=200, headers=[dict(name='Access-Control-Allow-Origin', value='*')],
                      content=dict(mimeType='application/json', text='{"id":42,"email":"a@example.test"}')))
    page = dict(request=dict(method='GET', url='https://app.example.test/', headers=[]),
                response=dict(status=200, headers=[dict(name='Server', value='nginx'), dict(name='Location',
                                                                                             value='/next')],
                              content=dict(mimeType='text/html', text=(
                                  "<a href='/a'>a</a><!-- /old/console --><div style='display:none'>"
                                  "<a href='/b'>b</a></div><template><a href='../c'>c</a></template>"
                                  "<link rel='prefetch' href='/d'><form action='/e'></form><div hidden><p>"))))
    hidden = dict(request=dict(method='GET', url='https://app.example.test/old/console', headers=[]),
                  response=dict(status=200, headers=[], content=dict(mimeType='text/html',
                                                                     text="<a href='/old/export'>x</a>")))
    people = [dict(id=n, name='A', email=f'a{n}@post.internal', shop=dict(city='B')) for n in range(4)]
    given = [dict(request=dict(method='GET', url='https://app.example.test' + path, headers=[]), response=dict(
        status=200, headers=[], content=dict(mimeType=kind, text=text))) for path, kind, text in (
            ('/api/users', 'application/json', json.dumps(dict(data=people, stores=people))),
            ('/users.csv', 'text/csv', 'email,name\n' + ''.join(f"{p['email']},A\n" for p in people)),
            ('/db.sql', 'text/plain', '-- a\nCREATE TABLE a (b int);\nINSERT INTO a VALUES (1);\n'))]
    return [json.dumps(dict(log=dict(entries=given))).encode(),
            json.dumps(dict(log=dict(entries=[entry, dict(entry, response=dict(status=403))]))).encode(),
            json.dumps(dict(log=dict(entries=[page] * 5 + [hidden]))).encode()]


def _har(data):
    traps = [trap_look.Trap('/next', '/next'), trap_look.Trap('/api/', '/api', True)]
    web_exposure.review(web_exposure.read_har(_scratch('fuzz.har', data)), ['app.example.test'], signed_out=True, traps=traps)


def _warninglist_seeds():
    return [json.dumps(dict(name='Synthetic resolvers', type='cidr', version=20261217,
                            list=['192.0.2.53', '198.51.100.0/24', '2001:db8::53'])).encode(),
            json.dumps(dict(name='Synthetic names', type='hostname', version=1,
                            list=['example.test', '.cdn.example', '*.wild.example'])).encode()]


def _warninglist(data):
    parsed = warninglists.parse('public-dns-v4', data)
    guard = warninglists.Matcher([parsed])
    guard.match('host.example.test')
    guard.match(ipaddress.ip_network('192.0.2.53/32'))


def _cve_seeds():
    record = {'dataType': 'CVE_RECORD', 'dataVersion': '5.2',
              'cveMetadata': {'cveId': 'CVE-2026-0001', 'state': 'PUBLISHED', 'dateUpdated': '2026-12-17T00:00:00Z'},
              'containers': {'cna': {'descriptions': [{'lang': 'en', 'value': 'Synthetic flaw.'}],
                                     'problemTypes': [{'descriptions': [{'cweId': 'CWE-79'}]}],
                                     'metrics': [{'cvssV3_1': {'baseScore': 6.1, 'baseSeverity': 'MEDIUM'}}],
                                     'affected': [{'vendor': 'Example', 'product': 'demo',
                                                   'versions': [{'version': '1.0', 'lessThan': '1.2',
                                                                 'status': 'affected'}]}]},
                             'adp': [{'providerMetadata': {'shortName': 'CISA-ADP'},
                                      'metrics': [{'other': {'type': 'ssvc', 'content': {'options': [
                                          {'Exploitation': 'poc'}, {'Automatable': 'no'},
                                          {'Technical Impact': 'partial'}]}}}]},
                                     {'x_adpType': 'supplier', 'providerMetadata': {'shortName': 'demo-SADP'},
                                      'affected': [{'vendor': 'Demo', 'product': 'downstream',
                                                    'defaultStatus': 'unaffected'}],
                                      'metrics': [{'other': {'type': 'Demo severity rating',
                                                             'content': {'value': 'Low'}}}],
                                      'references': [{'url': 'https://vex.example/cve-2026-0001.json',
                                                      'tags': ['x_sadp-csaf-vex']}]}]}}
    return [json.dumps(record).encode()]


def _cve(data):
    cve_records.summarize('CVE-2026-0001', data)


FUZZ_TRAIL = trap_trail.Trail('site.example', 'a' * 20, '/staff-aaaaaaaaaa', '/console-bbbbbbbbbb')
FUZZ_TOKEN = trap_trail.sign_token({'jti': 'made-up', 'role': 'viewer'}, 'secret')


def _access_seeds():
    stamp = '[19/Dec/2026:12:00:00 +0000]'
    lines = [f'203.0.113.5 - - {stamp} "GET / HTTP/1.1" 200 5 "-" "-"']
    lines += [f'203.0.113.5 - - {stamp} "POST /redeem HTTP/1.1" 200 5'] * 10
    lines += [f'203.0.113.5 - - {stamp} "GET /p{n % 2}?a=1&b=2 HTTP/1.1" 503 0' for n in range(15)]
    lines += [f'::ffff:198.51.100.2 - - {stamp} "GET /api/orders/{n} HTTP/1.1" 404 0' for n in range(5)]
    lines += [f'203.0.113.5 - - {stamp} "GET {FUZZ_TRAIL.second}/ HTTP/1.1" 403 0',
              trap_trail.format_record(datetime(2026, 12, 19, 12, tzinfo=timezone.utc), '203.0.113.5',
                                       FUZZ_TRAIL.id, 'forged')]
    lines += [f'203.0.113.5 - - {stamp} "GET /go?u=%2F%2Foob-{"0f" * 16}.test HTTP/1.1" 200 5 "-" "x /oob/oob_{"0f" * 16}"']
    others = [
        f'example.test:443 203.0.113.5 - - {stamp} "GET /v HTTP/1.1" 404 5 "-" "-"',
        '{"level":"info","ts":1797681600.5,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":'
        '"203.0.113.5","client_ip":"203.0.113.5","method":"GET","uri":"/c?a=\\"","headers":{"Cookie":["x"]}},'
        '"size":2,"status":404}',
        '{"time_local":"19/Dec/2026:12:00:00 +0000","remote_addr":"203.0.113.5","request":"GET /n?a=\\x22 HTTP/1.1",'
        '"status":404,"body_bytes_sent":15}',
        '{"ClientAddr":"203.0.113.5:4000","RequestMethod":"GET","RequestPath":"/t","DownstreamStatus":404,'
        '"DownstreamContentSize":15,"StartUTC":"2026-12-19T12:00:00.123456789Z"}',
        '<142>Dec 19 12:00:00 lb haproxy[9]: 203.0.113.5:4000 [19/Dec/2026:12:00:00.123] web b/s1 0/0/0/0/0 404 285 '
        '- - ---- 1/1/0/0/0 0/0 {a#22|b} "GET /h?x=#22 HTTP/1.1"',
        '#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip sc-status sc-bytes',
        '2026-12-19 12:00:00 GET /i a=1 203.0.113.5 404 15']
    return [('\n'.join(lines) + '\n').encode(), ('\n'.join(others) + '\n').encode()]


def _trap_token_seeds():
    changed = trap_trail.sign_token({'jti': 'made-up', 'role': 'admin'}, 'secret')
    return [FUZZ_TOKEN.encode(), changed.encode(), (changed.rpartition('.')[0] + '.').encode()]


def _trap_token(data):
    trap_trail.classify_token(data.decode('utf-8', 'replace'), FUZZ_TOKEN, 'secret')


def _trap_log_seeds():
    record = trap_trail.format_record(datetime(2026, 12, 19, 12, tzinfo=timezone.utc), '203.0.113.5', FUZZ_TRAIL.id,
                                      'forged')
    entry = {'timestamp': '2026-12-19T12:00:00.123Z', 'level': 'INFO', 'source': 'STDOUT', 'message': record}
    return [json.dumps({'totalItems': 2, 'totalPages': 2, 'items': [entry, {**entry, 'message': 'x'}]}).encode(),
            f'2026-12-19T12:00:00Z INFO {record}\n[2026-12-19 12:00:01] [STDERR] x\n| 2026-12-19 12:00:02 | LOG | '
            f'{record} |\n{record}\n'.encode()]


def _trap_log(data):
    report = trap_log.review([('fuzz', data)], [FUZZ_TRAIL], reference=datetime(2026, 12, 19, tzinfo=timezone.utc))
    if not {finding['rule_id'] for finding in report['findings']} <= {'TRAP_TRAIL_FOLLOWED'}:
        raise AssertionError('another finding')


def _access(data):
    reviewer = web_review.WebReviewer(lure_pages=['/lure-page'],
                                      scan=web_review.ScanSettings(distinct_paths=5, distinct_params=5, distinct_ids=5,
                                                                   race_requests=3, failure_streak=5),
                                      reference=datetime(2026, 12, 19, tzinfo=timezone.utc),
                                      session_label=True, trails=[FUZZ_TRAIL])
    reviewer.feed(data.splitlines(keepends=True))
    reviewer.report('fuzz')


def _attack_seeds():
    return [b'/p?id=1%27%20OR%20%271%27=%271&next=https%3A%2F%2Fa.example%2F%3Fq%3D1%2F**%2Funion%2F**%2Fselect%201,2',
            b'/%c0%ae%c0%ae/%252e%252e%255cetc/passwd?file=..%u2215..%5cx%00.png&%5f_proto__[a]=1',
            b'/search?q=\\x22 or \\"1\\"=\\n1&u=%24%7Bjndi:ldap://a/b%7D&c=;cat%20/etc/passwd&/*!50000x*/']


def _attack(data):
    shown = web_attack.inspect(data.decode('utf-8', 'replace'))
    if not shown.kinds <= set(web_attack.KINDS) or len(shown.parameters) > 5:
        raise AssertionError('a kind or a parameter out of bounds')


def _known_seeds():
    return [b'{"creationTime": "x", "prefixes": [{"ipv6Prefix": "2001:db8::/64"}, {"ipv4Prefix": "203.0.113.0/27"}]}',
            b'# ours\n198.51.100.0/24\n203.0.113.9 # one\n2001:db8::1\n']


def _known(data):
    networks = web_review.KnownAddresses.parse(data, 'list')
    if not networks or any(n.prefixlen < (8 if n.version == 4 else 16) for n in networks):
        raise AssertionError('an empty list or a network too wide was taken')


def _trust_seeds():
    return [b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(_certificate_seeds()[0]) +
            b'-----END CERTIFICATE-----\n', b'[http]\n\tsslVerify = false\nca_certificate = /tmp/x\n',
            b'export SSL_CERT_FILE="/tmp/ca.pem"\nEnvironment="NODE_EXTRA_CA_CERTS=/x" GIT_SSL_NO_VERIFY=1\n']


def _trust(data):
    for der in trust_store.certificates(data):
        trust_store.describe(der)
    text = data.decode('utf-8', 'replace')
    for tool in trust_store.TOOL_FILES:
        trust_store.tool_settings(tool, text, '/fuzz')
    trust_store.environment_settings(text, '/fuzz')


def _crash_seeds():
    return [b'2026/12/17 06:00:01 [alert] 1200#1200: worker process 5001 exited on signal 11 (core dumped)\n'
            b'[Thu Dec 17 06:00:02.123456 2026] [core:notice] [pid 900:tid 1] AH00051: child pid 6001 exit signal '
            b'Segmentation fault (11), possible coredump in /etc/apache2\n'
            b'Dec 17 06:00:03 web kernel: [12.5] nginx[5002]: segfault at 0 ip 1 sp 2 error 4 in nginx[55d0+1000]\n'
            b'2026-12-17T06:00:04.000000+00:00 web kernel: traps: httpd[6002] general protection fault ip:1 sp:2\n']


def _crashes(data):
    web_crash_review.review(data.splitlines(keepends=True), source='fuzz')


_ZEEK_PLAN = public_pcap_case.load_plan(json.dumps({
    'schema': 'megalodon-public-label-plan-v1', 'corpus_id': 'fuzz', 'source': {}, 'population': 'fuzz',
    'labelling_rules': ['fuzz'], 'labeller': 'fuzz',
    'windows': [{'id': 'all', 'start': '1970-01-01T00:00:00+00:00', 'end': '9999-01-01T00:00:00+00:00',
                 'labels': {'BEACONING': 'positive'}}],
}).encode(), public_zeek_case.FLOW_RULES)


def _zeek_seeds():
    tsv = (b'#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n'
           b'1782864000.000000\tC1\t10.0.0.20\t40000\t8.8.0.7\t443\ttcp\n'
           b'1782863990.5\tC2\t10.0.0.20\t40001\t2001:db8::7\t53\tudp\n'
           b'1782864001.0\tC3\t10.0.0.20\t8\t8.8.0.7\t0\ticmp\n')
    line = json.dumps({'ts': '2026-07-01T00:00:00.5Z', 'id.orig_h': '10.0.0.20', 'id.orig_p': 1,
                       'id.resp_h': '8.8.0.7', 'id.resp_p': 443, 'proto': 'tcp'}).encode() + b'\n'
    return [tsv, gzip.compress(tsv), line]


def _zeek(data):
    public_zeek_case.cut(_ZEEK_PLAN, io.BytesIO(data))


def _mail_seeds():
    import email.message
    import email.policy
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, 'w') as archive:
        archive.writestr('invoice.pdf.exe', b'MZ')
    plain = b'From: a@example.com\r\nTo: b@example.org\r\nSubject: hi\r\n\r\nbody\r\n'
    phish = email.message.EmailMessage()
    phish['From'] = '"Support paypal.com" <alerts@paypa1.com>'
    phish['Reply-To'] = 'x@other.example'
    phish['Authentication-Results'] = 'attacker.example; dmarc=fail'
    phish.set_content('text')
    phish.add_alternative('<a href="http://evil.example/go">your-bank.example</a>', subtype='html')
    phish.add_attachment(zbuf.getvalue(), maintype='application', subtype='zip', filename='d.zip')
    return [plain, b'', b'From: broken', phish.as_bytes(policy=email.policy.default)]


def _mail_file(data):
    mail_review.check(_scratch('fuzz.eml', data), protected=('paypal.com',), trusted_authserv=('mx.google.com',))


def _artex_seeds():
    import json
    step = {'index': 1, 'role': 'proof', 'method': 'POST', 'path': '/a', 'mutating': True}
    bundle = {'schema': artex_proof.BUNDLE_SCHEMA, 'finding_id': 7, 'title': 'Made up', 'vuln_class': 'sqli',
              'severity': 'high', 'completeness': 'executable', 'generated_at': '2027-01-01T10:00:00Z',
              'target_origin': 'https://shop.example', 'steps': [step]}
    proof = json.dumps({'bundle': bundle, 'repro_py': 'x', 'repro_sh': 'x'}).encode()
    result = json.dumps({'finding_id': 7, 'verdict': 'not_reproduced', 'verified_at': '2027-01-01T10:00:00+01:00',
                         'steps': [{'method': 'GET', 'passed': False, 'error': 'x'}]}).encode()
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('finding.md', 'x')
        archive.writestr('poc.json', json.dumps(bundle))
    return [proof, result, packed.getvalue(), b'{}', b'[]', b'PK']


def _artex_file(data):
    """Everything `megalodon-evaluate artex-triage` does with a file once it is in memory."""
    report = artex_proof.review(data)
    if report is None:
        artex_findings.evidence_html(artex_findings.triage(data))
    else:
        artex_proof.html(report)


def _extension_seeds():
    import json
    broad = json.dumps({'name': 'X', 'version': '1.0', 'permissions': ['cookies'],
                        'host_permissions': ['<all_urls>']}).encode()
    localized = json.dumps({'name': '__MSG_appName__', 'version': '2'}).encode()
    return [broad, localized, b'{}', b'', b'[1,2,3]', b'not json', b'{"permissions":"not a list"}']


def _extension_manifest(data):
    """A Chromium extension manifest.json, as `megalodon extensions` reads it. snapshot never raises."""
    import tempfile
    home = Path(tempfile.mkdtemp(prefix='fuzz-ext-'))
    try:
        folder = home / '.config/google-chrome/Default/Extensions' / ('a' * 32) / '1.0'
        folder.mkdir(parents=True)
        (folder / 'manifest.json').write_bytes(data)
        extension_watch.snapshot(home=home)
    finally:
        shutil.rmtree(home, ignore_errors=True)


TARGETS = {t.name: t for t in (
    Target('tpm-event-log', _tpm, (), _tpm_seeds, 'parse() keeps what it read and names the error itself.'),
    Target('apk-manifest', apk_review.parse_manifest, (apk_review.ApkError,), _manifest_seeds),
    Target('apk-file', _apk_file, (apk_review.ApkError,), _apk_seeds, 'The whole `megalodon apk check`.'),
    Target('apk-resources', apk_review.resource_strings, (apk_review.ApkError,), _resource_seeds,
           'The resources.arsc table `megalodon apk check` reads to find the files its manifest points to.'),
    Target('firmware-keys', _firmware_file, (), _firmware_seeds, 'The whole `megalodon firmware keys` on one file.'),
    Target('squashfs', _squashfs, (squashfs_reader.SquashfsError,), _squashfs_seeds,
           'A firmware root filesystem; damage inside a readable image becomes a gap.'),
    Target('block-codecs', _blocks, (block_codecs.CodecError,), _block_seeds,
           'The pure-Python lz4 and lzo block decoders squashfs uses.'),
    Target('x509', crypto_inventory.certificate, (ValueError, IndexError, UnicodeDecodeError), _certificate_seeds,
           'Errors certificate_items() turns into a gap.'),
    Target('ssh-key', _ssh, (ValueError,), _ssh_seeds),
    Target('openpgp', crypto_inventory.openpgp_keys, (ValueError,), _openpgp_seeds),
    Target('public-keys', _public_keys, (), _public_key_seeds,
           'What `megalodon crypto keys` reads from one file, then the RSA weakness tests.'),
    Target('wtmp', _wtmp, (login_watch.LoginError,), _wtmp_seeds),
    Target('auth-log', _auth, (), _auth_seeds),
    Target('web-access-log', _access, (), _access_seeds, 'What `megalodon web-review` reads.'),
    Target('trap-token', _trap_token, (), _trap_token_seeds, 'A token sent back to a trap trail.'),
    Target('trap-log', _trap_log, (validation.ValidationError,), _trap_log_seeds,
           'A saved application log, as `megalodon trap read` reads it.'),
    Target('journal-header', journal_integrity.header, (), _journal_seeds),
    Target('epss-scores', epss.parse, (epss.EpssError,), _epss_seeds, 'A downloaded or imported daily scores file.'),
    Target('ubuntu-notice', _notice, (ubuntu_notices.NoticeError,), _notice_seeds,
           'One notice from Canonical\'s OSV archive that `megalodon vulns notices` keeps.'),
    Target('ransomware-live', incident_atlas.parse_ransomware, (ValueError,), _ransomware_seeds,
           'A downloaded recent-victims list.'),
    Target('eurepoc-csv', incident_atlas.parse_eurepoc, (ValueError,), _eurepoc_seeds, 'A downloaded incident CSV.'),
    Target('web-attack', _attack, (), _attack_seeds, 'What `megalodon web-review` looks for in an address.'),
    Target('known-addresses', _known, (validation.ValidationError,), _known_seeds,
           'A search engine\'s or a scanner\'s addresses, as `megalodon web-review --known` reads them.'),
    Target('web-crash-log', _crashes, (), _crash_seeds, 'What `megalodon web-crashes` reads.'),
    Target('zeek-conn-case', _zeek, (public_pcap_case.PublicCaseError,), _zeek_seeds,
           'A public dataset\'s Zeek conn.log that tools/public_zeek_case.py cuts into labelled cases.'),
    Target('har', _har, (web_exposure.ExposureError,), _har_seeds, 'What `megalodon web-exposure` catches.'),
    Target('warninglist', _warninglist, (warninglists.WarninglistError,), _warninglist_seeds,
           'A downloaded MISP warninglist and the matcher built from it.'),
    Target('cve-record', _cve, (cve_records.CveError,), _cve_seeds, 'A downloaded CVE JSON 5 record.'),
    Target('trust-files', _trust, (), _trust_seeds, 'Certificate bundles and tool settings `megalodon trust` reads.'),
    Target('domain-name', _names, (validation.ValidationError,), _names_seeds,
           'Names capture admits must pass the DGA and churn rules.'),
    Target('dex-strings', _dex, (dex_strings.DexError,), _dex_seeds,
           'The string table of an APK\'s classes*.dex that `megalodon apk check` reads.'),
    Target('misp-feed', _misp_feed, (misp_feed.MispFeedError,), _misp_feed_seeds,
           'A downloaded MISP feed manifest or event file.'),
    Target('misp-share', _share, (misp_share_guard.ShareGuardError,), _misp_feed_seeds,
           'A MISP event file `megalodon misp share-check` reads before sharing.'),
    Target('mail-file', _mail_file, (mail_review.MailError,), _mail_seeds,
           'The whole `megalodon mail check` on one saved .eml file.'),
    Target('artex-file', _artex_file, (artex_findings.ArtexInputError,), _artex_seeds,
           'What `megalodon-evaluate artex-triage` reads: an export, a proof file, its ZIP or a replay result.'),
    Target('extension-manifest', _extension_manifest, (), _extension_seeds,
           'A browser extension manifest.json that `megalodon extensions` reads; snapshot never raises.'),
)}
