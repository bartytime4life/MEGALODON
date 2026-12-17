"""APK review: synthetic APKs built here (a binary manifest, fake signature bytes, an APK Signing Block). No real app,
key or certificate is used, and nothing is installed or run."""
from __future__ import annotations

import json
import struct
import zipfile

import pytest

from megalodon import apk_review as ar
from megalodon import cli

ANDROID = ar.ANDROID_NS
IDS = {name: rid for rid, name in ar.ATTRIBUTE_IDS.items()}


class Manifest:
    """A tiny binary AndroidManifest.xml writer: UTF-16 string pool, resource map, elements."""

    def __init__(self, strip_names=False):
        # Attribute names with resource IDs come first, as aapt2 lays them out.
        self.strings, self.ids, self.body, self.strip = [], [], b'', strip_names

    def string(self, text):
        if text not in self.strings:
            self.strings.append(text)
        return self.strings.index(text)

    def attribute_name(self, name):
        if name in IDS:
            if name not in [n for n, _ in self.ids]:
                self.ids.append((name, IDS[name]))
            return [n for n, _ in self.ids].index(name)
        return None

    def start(self, tag, attributes=()):
        encoded = []
        for name, value in attributes:
            plain = name == 'package'
            index = None if plain else self.attribute_name(name)
            encoded.append((plain, name, index, value))
        self._pending = (tag, encoded)
        self.body_parts = getattr(self, 'body_parts', [])
        self.body_parts.append(('start', tag, encoded))
        return self

    def end(self, tag):
        self.body_parts.append(('end', tag, None))
        return self

    def build(self):
        # Reserve resource-mapped attribute names at the front of the pool.
        for name, _ in self.ids:
            self.string('' if self.strip else name)
        ns = self.string(ANDROID)
        chunks = b''
        for kind, tag, encoded in self.body_parts:
            name = self.string(tag)
            if kind == 'end':
                chunks += struct.pack('<HHIIIII', 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, name)
                continue
            attrs = b''
            for plain, attr, index, value in encoded:
                key = self.string(attr) if index is None else index
                if isinstance(value, bool):
                    raw, vtype, data = 0xFFFFFFFF, 0x12, 0xFFFFFFFF if value else 0
                elif isinstance(value, int):
                    raw, vtype, data = 0xFFFFFFFF, 0x10, value
                elif isinstance(value, tuple):
                    raw, vtype, data = 0xFFFFFFFF, 0x01, value[1]
                else:
                    raw = self.string(value)
                    vtype, data = 0x03, raw
                attrs += struct.pack('<IIIHBBI', 0xFFFFFFFF if plain else ns, key, raw, 8, 0, vtype, data)
            head = struct.pack('<IIHHHHHH', 0xFFFFFFFF, name, 20, 20, len(encoded), 0, 0, 0)
            chunks += struct.pack('<HHIII', 0x0102, 16, 16 + len(head) + len(attrs), 1, 0xFFFFFFFF) + head + attrs
        encoded_strings = b''
        offsets = []
        for text in self.strings:
            offsets.append(len(encoded_strings))
            encoded_strings += struct.pack('<H', len(text)) + text.encode('utf-16-le') + b'\0\0'
        while len(encoded_strings) % 4:
            encoded_strings += b'\0'
        header = 28 + 4 * len(offsets)
        pool = struct.pack('<HHIIIIII', 0x0001, 28, header + len(encoded_strings), len(offsets), 0, 0, header, 0)
        pool += struct.pack(f'<{len(offsets)}I', *offsets) + encoded_strings
        resource_map = struct.pack('<HHI', 0x0180, 8, 8 + 4 * len(self.ids)) + b''.join(
            struct.pack('<I', rid) for _, rid in self.ids)
        body = pool + resource_map + chunks
        return struct.pack('<HHI', 0x0003, 8, 8 + len(body)) + body


def manifest(*, application=(), components=(), target=33, strip=False, minimum=24):
    m = Manifest(strip_names=strip)
    m.start('manifest', [('package', 'test.example.household'), ('versionCode', 7), ('versionName', '1.2')])
    m.start('uses-sdk', [('minSdkVersion', minimum), ('targetSdkVersion', target)]).end('uses-sdk')
    for permission in ('android.permission.READ_SMS', 'android.permission.INTERNET'):
        m.start('uses-permission', [('name', permission)]).end('uses-permission')
    m.start('application', list(application))
    for tag, attributes, filtered in components:
        m.start(tag, list(attributes))
        if filtered:
            m.start('intent-filter').start('action', [('name', 'test.example.ACTION')]).end('action')
            m.end('intent-filter')
        m.end(tag)
    m.end('application').end('manifest')
    return m.build()


def write_apk(path, axml, *, v1=None, v2=None):
    with zipfile.ZipFile(path, 'w') as archive:
        archive.writestr('AndroidManifest.xml', axml)
        archive.writestr('classes.dex', b'dex\n035\0')
        if v1 is not None:
            archive.writestr('META-INF/CERT.RSA', v1)
    if v2 is not None:
        _insert_signing_block(path, v2)
    return path


def _insert_signing_block(path, certificate):
    data = path.read_bytes()
    end = data.rfind(b'PK\x05\x06')
    directory = struct.unpack_from('<I', data, end + 16)[0]
    pair = struct.pack('<QI', 4 + len(certificate), 0x7109871a) + certificate
    size = len(pair) + 8 + 16
    block = struct.pack('<Q', size) + pair + struct.pack('<Q', size) + ar.SIGNING_BLOCK_MAGIC
    eocd = bytearray(data[end:])
    struct.pack_into('<I', eocd, 16, directory + len(block))
    path.write_bytes(data[:directory] + block + data[directory:end] + bytes(eocd))


RELEASE_CERT = bytes.fromhex('0603550403') + b'\x0c\x0cHousehold CA'


def rules(result):
    return sorted((f['rule_id'], f['severity']) for f in result['findings'])


def test_a_careful_app_has_no_findings(tmp_path):
    apk = write_apk(tmp_path / 'careful.apk', manifest(
        application=[('allowBackup', False), ('usesCleartextTraffic', False)],
        components=[('activity', [('name', '.Main'), ('exported', True)], True),
                    ('provider', [('name', '.Files'), ('exported', True), ('readPermission', 'test.READ'),
                                  ('writePermission', 'test.WRITE')], False),
                    ('service', [('name', '.Sync'), ('exported', False)], True)]), v1=RELEASE_CERT, v2=RELEASE_CERT)
    result = ar.check(apk)
    assert result['findings'] == [] and result['signing_schemes'] == ['v1', 'v2']
    assert (result['package'], result['version_code'], result['version_name']) == ('test.example.household', 7, '1.2')
    assert (result['min_sdk'], result['target_sdk']) == (24, 33)
    assert result['sensitive_permissions'] == ['android.permission.READ_SMS']
    assert {c['name']: c['exported'] for c in result['components']} == {'.Main': True, '.Files': True, '.Sync': False}


def test_a_risky_app_is_found_on_every_count(tmp_path):
    apk = write_apk(tmp_path / 'risky.apk', manifest(
        application=[('debuggable', True), ('allowBackup', True), ('usesCleartextTraffic', True)],
        components=[('provider', [('name', '.Open'), ('exported', True), ('grantUriPermissions', True)], False),
                    ('service', [('name', '.Remote'), ('exported', True)], False),
                    ('receiver', [('name', '.Boot'), ('exported', True)], True)]),
        v2=bytes.fromhex('0603550403') + b'\x0c\x0dAndroid Debug')
    result = ar.check(apk)
    assert rules(result) == [('APK_ALLOW_BACKUP', 'MEDIUM'), ('APK_CLEARTEXT_TRAFFIC', 'LOW'),
                             ('APK_DEBUGGABLE', 'HIGH'), ('APK_DEBUG_SIGNED', 'MEDIUM'),
                             ('APK_EXPORTED_PROVIDER', 'HIGH'), ('APK_EXPORTED_RECEIVER', 'MEDIUM'),
                             ('APK_EXPORTED_SERVICE', 'MEDIUM')]
    provider = next(f for f in result['findings'] if f['rule_id'] == 'APK_EXPORTED_PROVIDER')
    assert provider['detail'].endswith('grants URI permissions') and result['debug_certificate'] is True


def test_defaults_follow_the_target_sdk(tmp_path):
    old = write_apk(tmp_path / 'old.apk', manifest(target=16, components=[
        ('provider', [('name', '.Legacy')], False), ('receiver', [('name', '.Implicit')], True)]), v1=RELEASE_CERT)
    found = ar.check(old)
    assert rules(found) == [('APK_ALLOW_BACKUP', 'LOW'), ('APK_CLEARTEXT_TRAFFIC', 'LOW'),
                            ('APK_EXPORTED_PROVIDER', 'HIGH'), ('APK_EXPORTED_RECEIVER', 'MEDIUM')]
    assert 'exported by default' in next(f for f in found['findings'] if f['rule_id'] == 'APK_EXPORTED_PROVIDER')['detail']
    new = write_apk(tmp_path / 'new.apk', manifest(target=34, components=[
        ('provider', [('name', '.Legacy')], False), ('receiver', [('name', '.Implicit')], True)]), v1=RELEASE_CERT)
    assert rules(ar.check(new)) == [('APK_ALLOW_BACKUP', 'LOW')]


def test_stripped_attribute_names_are_read_by_resource_id(tmp_path):
    apk = write_apk(tmp_path / 'obfuscated.apk', manifest(application=[('debuggable', True), ('allowBackup', False)],
                                                          strip=True), v1=RELEASE_CERT)
    assert rules(ar.check(apk)) == [('APK_DEBUGGABLE', 'HIGH')]


def test_references_and_network_config_are_gaps_not_passes(tmp_path):
    apk = write_apk(tmp_path / 'refs.apk', manifest(
        application=[('allowBackup', False), ('networkSecurityConfig', ('reference', 0x7f140001))],
        components=[('service', [('name', '.Maybe'), ('exported', ('reference', 0x7f050001))], True)]), v1=RELEASE_CERT)
    result = ar.check(apk)
    assert result['findings'] == []
    gaps = ' | '.join(result['gaps'])
    assert 'network security configuration file, which is not read' in gaps
    assert '.Maybe: android:exported is a resource reference' in gaps
    assert 'resources.arsc is not read' in gaps


def test_provider_read_and_write_guards_are_judged_apart(tmp_path):
    apk = write_apk(tmp_path / 'half.apk', manifest(application=[('allowBackup', False)], components=[
        ('provider', [('name', '.ReadOnly'), ('exported', True), ('readPermission', 'test.READ')], False),
        ('provider', [('name', '.WriteOnly'), ('exported', True), ('writePermission', 'test.WRITE')], False)]),
        v1=RELEASE_CERT)
    details = sorted(f['detail'] for f in ar.check(apk)['findings'])
    assert details == ['provider .ReadOnly is android:exported="true" with no permission guarding write access',
                       'provider .WriteOnly is android:exported="true" with no permission guarding read access']


def test_the_application_permission_guards_components_that_name_none(tmp_path):
    apk = write_apk(tmp_path / 'app.apk', manifest(
        application=[('allowBackup', False), ('permission', 'test.APP')],
        components=[('service', [('name', '.Inherits'), ('exported', True)], False),
                    ('provider', [('name', '.Inherits'), ('exported', True)], False),
                    ('receiver', [('name', '.Overrides'), ('exported', True), ('permission', '')], False)]),
        v1=RELEASE_CERT)
    result = ar.check(apk)
    assert [(f['rule_id'], f['subject'].rsplit(':', 1)[1]) for f in result['findings']] == \
        [('APK_EXPORTED_RECEIVER', '.Overrides')]
    assert {c['kind']: c['permission'] for c in result['components']} == dict(service='test.APP', provider='test.APP',
                                                                              receiver=None)


@pytest.mark.parametrize('minimum, found', [(24, False), (21, True)])
def test_a_network_config_overrides_the_cleartext_flag_from_android_7(tmp_path, minimum, found):
    apk = write_apk(tmp_path / 'nsc.apk', manifest(minimum=minimum, application=[
        ('allowBackup', False), ('usesCleartextTraffic', True), ('networkSecurityConfig', ('reference', 0x7f140001))]),
        v1=RELEASE_CERT)
    result = ar.check(apk)
    assert bool(result['findings']) is found
    if found:
        assert 'before 7.0' in result['findings'][0]['detail']
    assert any('network security configuration file, which is not read' in g for g in result['gaps'])


def test_a_damaged_member_is_refused_without_ending_the_batch(tmp_path, capsys):
    damaged = write_apk(tmp_path / 'crc.apk', manifest(application=[('allowBackup', False)]), v1=RELEASE_CERT)
    data = bytearray(damaged.read_bytes())
    data[data.index(b'AndroidManifest.xml') + len('AndroidManifest.xml') + 40] ^= 0xFF
    damaged.write_bytes(bytes(data))
    with pytest.raises(ar.ApkError, match='cannot be read from the archive'):
        ar.check(damaged)
    good = write_apk(tmp_path / 'good.apk', manifest(application=[('allowBackup', False)]), v1=RELEASE_CERT)
    with pytest.raises(SystemExit) as done:
        cli.entry(['apk', 'check', str(damaged), str(good)])
    captured = capsys.readouterr()
    assert done.value.code == 2 and len(json.loads(captured.out)) == 1 and 'crc.apk' in captured.err


def test_an_unsigned_apk_is_found(tmp_path):
    apk = write_apk(tmp_path / 'unsigned.apk', manifest(application=[('allowBackup', False)]))
    assert rules(ar.check(apk)) == [('APK_UNSIGNED', 'MEDIUM')]


@pytest.mark.parametrize('content, message', [
    (None, 'not a readable APK'),
    (b'<?xml version="1.0"?><manifest/>', 'not binary Android XML'),
    (b'\x03\x00\x08\x00\xff\xff\x00\x00', 'truncated'),
    ('truncate', 'truncated|runs past|malformed|no <manifest>'),
    ('missing', 'no AndroidManifest.xml'),
])
def test_malformed_files_are_refused(tmp_path, content, message):
    path = tmp_path / 'bad.apk'
    if content is None:
        path.write_bytes(b'not a zip')
    elif content == 'missing':
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr('classes.dex', b'x')
    elif content == 'truncate':
        write_apk(path, manifest()[:300])
    else:
        write_apk(path, content)
    with pytest.raises(ar.ApkError, match=message):
        ar.check(path)


def test_the_command_line_exits_1_on_findings_and_2_on_a_bad_file(tmp_path, capsys):
    risky = write_apk(tmp_path / 'r.apk', manifest(application=[('debuggable', True), ('allowBackup', False)]),
                      v1=RELEASE_CERT)
    with pytest.raises(SystemExit) as done:
        cli.entry(['apk', 'check', str(risky)])
    assert done.value.code == 1 and json.loads(capsys.readouterr().out)['findings'][0]['rule_id'] == 'APK_DEBUGGABLE'
    (tmp_path / 'junk.apk').write_bytes(b'junk')
    with pytest.raises(SystemExit) as done:
        cli.entry(['apk', 'check', str(risky), str(tmp_path / 'junk.apk')])
    captured = capsys.readouterr()
    assert done.value.code == 2 and 'not a readable APK' in captured.err and len(json.loads(captured.out)) == 1


@pytest.mark.parametrize('application, component', [([('enabled', False)], []), ([], [('enabled', False)])])
def test_a_disabled_component_is_listed_but_not_found_open(tmp_path, application, component):
    apk = write_apk(tmp_path / 'off.apk', manifest(application=[('allowBackup', False)] + application, components=[
        ('service', [('name', '.Off'), ('exported', True)] + component, False)]), v1=RELEASE_CERT)
    result = ar.check(apk)
    assert result['findings'] == []
    assert result['components'] == [dict(kind='service', name='.Off', exported=True, implicit=False, enabled=False,
                                          permission=None)]


def test_an_unresolved_enabled_switch_is_a_gap_and_still_found(tmp_path):
    apk = write_apk(tmp_path / 'ref.apk', manifest(application=[('allowBackup', False)], components=[
        ('service', [('name', '.Maybe'), ('exported', True), ('enabled', ('reference', 0x7f050002))], False)]),
        v1=RELEASE_CERT)
    result = ar.check(apk)
    assert rules(result) == [('APK_EXPORTED_SERVICE', 'MEDIUM')]
    assert any('.Maybe: android:enabled is a resource reference' in g for g in result['gaps'])
