"""Real public/private boundaries, independent wildcard cases and fail-closed packaged data."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import tarfile
import zipfile

import pytest

from megalodon import public_suffix as psl
from megalodon.models import PacketEvent
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector, registrable_domain

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'megalodon/reference/psl-v1'
NOW = datetime(2026, 12, 3, 18, tzinfo=timezone.utc)
HOST = '192.168.1.20'


@pytest.fixture(autouse=True)
def clear_snapshot_cache():
    psl.load.cache_clear()
    yield
    psl.load.cache_clear()


@pytest.mark.parametrize('name,expected', [
    ('tenant-a.github.io', 'tenant-a.github.io'), ('tenant-b.github.io', 'tenant-b.github.io'),
    ('x.tenant-a.github.io', 'tenant-a.github.io'), ('x.tenant.blogspot.com', 'tenant.blogspot.com'),
    ('WWW.Example.COM.', 'example.com'), ('a.b.example.co.uk', 'example.co.uk'),
    ('a.www.ck', 'www.ck'), ('www.ck', 'www.ck'), ('x.a.ck', 'x.a.ck'), ('a.ck', None),
    ('a.city.kawasaki.jp', 'city.kawasaki.jp'), ('a.foo.kawasaki.jp', 'a.foo.kawasaki.jp'),
    ('github.io', None), ('co.uk', None), ('com', None), ('localhost', None),
    ('x.unlisted-suffix', 'x.unlisted-suffix'), ('_service._tcp.example.com', 'example.com'),
    ('bücher.de', 'xn--bcher-kva.de'), ('XN--BCHER-KVA.DE.', 'xn--bcher-kva.de'),
    ('xn--fa-hia.de', 'xn--fa-hia.de'),
])
def test_public_private_longest_wildcard_exception_and_canonical_names(name, expected):
    assert registrable_domain(name) == expected


@pytest.mark.parametrize('name', [None, '', '.', '.com', 'x..com', 'x.com..', 'x com', '-x.com',
                                 'x-.com', 'x' * 64 + '.com', 'x.\u3002com', 'faß.de'])
def test_invalid_or_lossily_mapped_names_are_explicitly_refused(name):
    with pytest.raises(psl.InvalidDomain):
        registrable_domain(name)


def test_unicode_and_alabel_spellings_have_the_same_lossless_boundary():
    name = 'www.食狮.公司.cn'
    assert registrable_domain(name) == registrable_domain(name.encode('idna').decode('ascii'))


def test_snapshot_is_pinned_and_never_downloaded(monkeypatch):
    def no_network(*args, **kwargs):
        pytest.fail('suffix lookup tried to open a network socket')
    monkeypatch.setattr(socket, 'socket', no_network)
    data = psl.load()
    assert (data.icann_rules, data.private_rules) == (6953, 3583)
    assert hashlib.sha256((DATA / 'public_suffix_list.dat').read_bytes()).hexdigest() == psl.SHA256
    assert psl.provenance() == dict(public_suffix_version=psl.VERSION, public_suffix_sha256=psl.SHA256)


@pytest.mark.parametrize('fault', ['missing', 'changed', 'oversized', 'bad-json', 'wrong-count', 'wrong-pin'])
def test_missing_or_corrupt_packaged_data_never_falls_back(tmp_path, monkeypatch, fault):
    folder = tmp_path / 'psl-v1'
    folder.mkdir()
    raw = (DATA / 'public_suffix_list.dat').read_bytes()
    metadata = json.loads((DATA / 'metadata.json').read_text())
    if fault != 'missing':
        (folder / 'public_suffix_list.dat').write_bytes(raw + b'\n' if fault == 'changed' else
            b'x' * (psl.MAX_BYTES + 1) if fault == 'oversized' else raw)
    if fault == 'wrong-count':
        metadata['private_rules'] -= 1
    if fault == 'wrong-pin':
        metadata['sha256'] = '0' * 64
    (folder / 'metadata.json').write_text('not json' if fault == 'bad-json' else json.dumps(metadata))
    monkeypatch.setattr(psl.resources, 'files', lambda package: tmp_path)
    with pytest.raises(psl.PublicSuffixError):
        registrable_domain('tenant.github.io')


_SMALL = b'// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n!www.ck\n// ===END ICANN DOMAINS===\n' \
         b'// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n'


@pytest.mark.parametrize('bad', [
    _SMALL.replace(b'*.ck', b'*.*.ck'), _SMALL.replace(b'!www.ck', b'!www.xyz'),
    _SMALL.replace(b'com\n', b'com\nCOM\n'), _SMALL.replace(b'github.io', b'.github.io'),
    _SMALL.replace(b'// ===END PRIVATE DOMAINS===', b''), b'com\n' + _SMALL, b'\xff',
])
def test_malformed_rule_packets_refuse_atomically(bad):
    with pytest.raises(psl.PublicSuffixError):
        psl.parse(bad)


def query(name, second):
    return PacketEvent(NOW + timedelta(seconds=second), HOST, '192.168.1.1', 'UDP', src_port=53000,
                       dst_port=53, dns_query_name=name)


def test_many_private_tenants_do_not_become_one_churn_campaign():
    detector = ThreatDetector(ThreatDetectionSettings(dns_names=True, dns_churn_distinct_subdomains=4,
                                                        dns_churn_min_new_chars=0))
    findings = [finding for i in range(8) for finding in detector.analyze(query(f'n{i}.tenant-{i}.github.io', i))]
    assert not any(f.rule_id == 'DNS_TUNNEL_CHURN' for f in findings)
    findings = [finding for i in range(4) for finding in detector.analyze(query(f'n{i}.one-tenant.github.io', 10 + i))]
    [churn] = [f for f in findings if f.rule_id == 'DNS_TUNNEL_CHURN']
    assert churn.evidence['registrable_domain'] == 'one-tenant.github.io'
    assert churn.evidence['public_suffix_sha256'] == psl.SHA256
    assert churn.evidence['public_suffix_version'] == psl.VERSION


@pytest.mark.parametrize('via', ['dns', 'tls'])
def test_dga_cooldown_keeps_private_tenants_separate_and_pins_its_boundary_data(via):
    detector = ThreatDetector(ThreatDetectionSettings(dns_names=via == 'dns', tls_fingerprints=via == 'tls'))
    domains = ['qzxjkvbnpqrst.github.io', 'zxcvbnmkjhgfds.github.io']
    findings = []
    for i, name in enumerate(domains):
        event = query(name, i) if via == 'dns' else PacketEvent(NOW + timedelta(seconds=i), HOST,
                        '93.184.216.250', 'TCP', src_port=53000, dst_port=443,
                        tcp_flags={'ACK', 'PSH'}, tls_ja3='a' * 32, tls_sni=name)
        findings += detector.analyze(event)
    dga = [f for f in findings if f.rule_id == 'DGA_DOMAIN']
    assert [f.evidence['registrable_domain'] for f in dga] == domains
    assert all(f.evidence['public_suffix_sha256'] == psl.SHA256 for f in dga)


def test_boundary_data_failure_refuses_only_enabled_name_review_paths(monkeypatch):
    def unavailable():
        raise psl.PublicSuffixError('snapshot unavailable')
    monkeypatch.setattr(psl, 'load', unavailable)
    ThreatDetector()
    ThreatDetector(ThreatDetectionSettings(enabled=False, dns_names=True))
    for settings in (ThreatDetectionSettings(dns_names=True), ThreatDetectionSettings(tls_fingerprints=True)):
        with pytest.raises(psl.PublicSuffixError, match='snapshot unavailable'):
            ThreatDetector(settings)


def test_snapshot_notices_are_kept_separate_from_project_source_license():
    assert b'Mozilla Public License Version 2.0' in (DATA / 'LICENSE-MPL-2.0.txt').read_bytes()
    assert 'MPL-2.0' in (DATA / 'NOTICE.txt').read_text()
    assert b'Mozilla Public' in (DATA / 'public_suffix_list.dat').read_bytes()[:100]


def _upstream_cases():
    path = ROOT / 'tests/fixtures/public_suffix_test_psl.txt'
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == '8f50ad958916d6a8f79fba2363501475571acce752757f9126fe9d2f17dd920d'
    cases = []
    for line in raw.decode('utf-8').splitlines():
        if line.startswith('checkPublicSuffix('):
            match = re.fullmatch(r"checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);", line)
            assert match, line
            name = None if match[1] == 'null' else match[1][1:-1]
            expected = None if match[2] == 'null' else match[2][1:-1].encode('idna').decode('ascii')
            cases.append((name, expected))
    assert len(cases) == 78
    return cases


@pytest.mark.parametrize('name,expected', _upstream_cases())
def test_upstream_public_domain_conformance_cases(name, expected):
    try:
        actual = registrable_domain(name)
    except psl.InvalidDomain:
        actual = None
    assert actual == expected


@pytest.mark.parametrize('variable', ['MEGALODON_TEST_WHEEL', 'MEGALODON_TEST_SDIST'])
def test_built_distributions_include_exact_snapshot_metadata_and_notices(variable):
    value = os.environ.get(variable)
    if not value:
        pytest.skip('requires explicit built-artifact paths')
    with zipfile.ZipFile(value) if variable.endswith('WHEEL') else tarfile.open(value) as archive:
        names = archive.namelist() if variable.endswith('WHEEL') else archive.getnames()
        for filename in ('public_suffix_list.dat', 'metadata.json', 'NOTICE.txt', 'LICENSE-MPL-2.0.txt'):
            name = next(n for n in names if n.endswith('megalodon/reference/psl-v1/' + filename))
            if variable.endswith('WHEEL'):
                raw = archive.read(name)
            else:
                with archive.extractfile(name) as stream:
                    raw = stream.read()
            assert raw == (DATA / filename).read_bytes()


@pytest.mark.parametrize('name', ['Kexample.com', 'www.example.KZ', 'a.K.example.com'])
def test_a_letter_that_lowercases_to_ascii_is_a_lossy_mapping_and_refused(name):
    # U+212A KELVIN SIGN lowercases to "k": merging it with "k" would join two spellings into one identity.
    with pytest.raises(psl.InvalidDomain):
        registrable_domain(name)
    with pytest.raises(psl.InvalidDomain):
        psl.normalize(name)
