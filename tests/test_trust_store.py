"""Trusted roots, browser certificate databases and certificate overrides: read-only baseline and check."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3

import pytest

from megalodon import trust_store
from megalodon.trust_store import TrustStoreError

# Synthetic self-signed test roots (public certificates only; their keys were discarded when they were made).
PKG = """-----BEGIN CERTIFICATE-----
MIIBwDCCAWegAwIBAgIUaGpV9i4eKAKIVNh4GB6PzYBNOUwwCgYIKoZIzj0EAwIw
NjEbMBkGA1UEAwwSU3ludGhldGljIHBrZyByb290MRcwFQYDVQQKDA5NRUdBTE9E
T04gdGVzdDAeFw0yNjEyMTcxODQwMTNaFw0zNjEyMTQxODQwMTNaMDYxGzAZBgNV
BAMMElN5bnRoZXRpYyBwa2cgcm9vdDEXMBUGA1UECgwOTUVHQUxPRE9OIHRlc3Qw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASoeOpq+ekyk8F0MvrLJctpVFCISU7V
6eUev1ZO3JmCanbaTkVbupoj+cNOdH1ZQeYj1UIOLeQHBpTvzRhzJAIpo1MwUTAd
BgNVHQ4EFgQUwn/j/rFiy7k93CCte8g26QEREgkwHwYDVR0jBBgwFoAUwn/j/rFi
y7k93CCte8g26QEREgkwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBE
AiBDZoVz2tPOFEEKw3mRFqbtNmPnP1Sa0j46VfRyp+wtvwIgC+zcwWjW41xpIYtp
QvR2nUaR/wyEMpgMW2eCBZora98=
-----END CERTIFICATE-----"""
LOCAL = """-----BEGIN CERTIFICATE-----
MIIBxDCCAWugAwIBAgIUS463Tbl4IqOIGZ7LoSiphQKsTIEwCgYIKoZIzj0EAwIw
ODEdMBsGA1UEAwwUU3ludGhldGljIGxvY2FsIHJvb3QxFzAVBgNVBAoMDk1FR0FM
T0RPTiB0ZXN0MB4XDTI2MTIxNzE4NDAxM1oXDTM2MTIxNDE4NDAxM1owODEdMBsG
A1UEAwwUU3ludGhldGljIGxvY2FsIHJvb3QxFzAVBgNVBAoMDk1FR0FMT0RPTiB0
ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEe3KOZW8YYt2TJSEfYhHplllO
5oY82RHtMSbW5aybVbj+bwWDcGbMMEePtcqwrzJ+K0TkIiBAg81gxuIhCBqVcKNT
MFEwHQYDVR0OBBYEFManVOS57QODfoqMLTX3FcDinNudMB8GA1UdIwQYMBaAFMan
VOS57QODfoqMLTX3FcDinNudMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwID
RwAwRAIgFwwOgHzksrASW1nbAyOeh6MTi9CSlG1h1LKJiRYzkZkCIB6kaLjFR6I/
hCEie3JhxQ4nk1QJGlS4cASwmCu6lVpR
-----END CERTIFICATE-----"""
EDIT = """-----BEGIN CERTIFICATE-----
MIIBwzCCAWmgAwIBAgIUIUQ7msRsPln6G9ZjyWJba0vSw98wCgYIKoZIzj0EAwIw
NzEcMBoGA1UEAwwTU3ludGhldGljIGVkaXQgcm9vdDEXMBUGA1UECgwOTUVHQUxP
RE9OIHRlc3QwHhcNMjYxMjE3MTg0MDEzWhcNMzYxMjE0MTg0MDEzWjA3MRwwGgYD
VQQDDBNTeW50aGV0aWMgZWRpdCByb290MRcwFQYDVQQKDA5NRUdBTE9ET04gdGVz
dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFtfSTB3gWvdDJsNQ8qEnRKyErgY
IbwJUe57B32Rm6cZFUFvgEiqzINqywVmHGEc3hTLD3LtANAjCuMbfER+FuejUzBR
MB0GA1UdDgQWBBTIFwx5o5fmkIOojuBqOlEt2YulEjAfBgNVHSMEGDAWgBTIFwx5
o5fmkIOojuBqOlEt2YulEjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gA
MEUCIGevhELPLIXASDiv7fzPHl6uZlkUkzUD54Ha7CIg1iBFAiEAj8xZpr3a889H
HdJrTX9FfIpMsDquKtMcZ4z2ucXgiDA=
-----END CERTIFICATE-----"""
BROWSER = """-----BEGIN CERTIFICATE-----
MIIByTCCAW+gAwIBAgIUMFsClA5s+QFfu6M6swWYn8+ny84wCgYIKoZIzj0EAwIw
OjEfMB0GA1UEAwwWU3ludGhldGljIGJyb3dzZXIgcm9vdDEXMBUGA1UECgwOTUVH
QUxPRE9OIHRlc3QwHhcNMjYxMjE3MTg0MDEzWhcNMzYxMjE0MTg0MDEzWjA6MR8w
HQYDVQQDDBZTeW50aGV0aWMgYnJvd3NlciByb290MRcwFQYDVQQKDA5NRUdBTE9E
T04gdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEVNCAzuJJAqirfcYB7S
bDM5UjYO7GS2VrpzaC4KAkAnrOH1tl0/nTcMRRIhb2TNfw31XXknUjNpaEi9JXth
pAqjUzBRMB0GA1UdDgQWBBQ/2po0Wl4hmkZ0pb64kiQBXbG1qjAfBgNVHSMEGDAW
gBQ/2po0Wl4hmkZ0pb64kiQBXbG1qjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0gAMEUCIQC1qhWapGuPDzBfBvb8oB2fsDG3skFZWfo5KjKDgHhzWQIgSSxP
rhOscdhWdBXS6nmi7aOVxR0BIvVhy9DZHC6ufio=
-----END CERTIFICATE-----"""


def der(pem):
    return base64.b64decode(''.join(pem.strip().splitlines()[1:-1]))


def fingerprint(pem):
    return hashlib.sha256(der(pem)).hexdigest()


def put(root, path, text, mode=0o644):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding='utf-8')
    target.chmod(mode)
    return target


def nss(path, *pems, trusted=()):
    """A minimal NSS cert9.db: certificate objects and their server-auth trust records, as NSS lays them out."""
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute('CREATE TABLE nssPublic (id PRIMARY KEY UNIQUE ON CONFLICT ABORT, a0, a11, ace536358, ace5363b4)')
    for number, pem in enumerate(pems):
        value = der(pem)
        db.execute('INSERT INTO nssPublic VALUES (?, ?, ?, NULL, NULL)', (number * 2, trust_store.CKO_CERTIFICATE, value))
        trust = trust_store.CKT_NSS_TRUSTED_DELEGATOR if pem in trusted else bytes.fromhex('ce534360')
        db.execute('INSERT INTO nssPublic VALUES (?, ?, NULL, ?, ?)',
                   (number * 2 + 1, trust_store.CKO_NSS_TRUST, trust, hashlib.sha1(value).digest()))
    db.commit()
    db.close()


@pytest.fixture
def root(tmp_path):
    base = tmp_path / 'root'
    put(base, 'usr/share/ca-certificates/mozilla/Synthetic_pkg.crt', PKG)
    put(base, 'etc/ssl/certs/ca-certificates.crt', PKG + '\n')
    (base / 'home/alice').mkdir(parents=True)
    return base


def rules(result):
    return sorted((f['rule_id'], f['severity']) for f in result['findings'])


def test_describe_reads_the_subject_and_survives_garbage():
    info = trust_store.describe(der(LOCAL))
    assert info['subject'] == 'Synthetic local root, MEGALODON test' and info['sha256'] == fingerprint(LOCAL)
    assert trust_store.describe(b'\x30\x82\xff\xff')['subject'] == '(certificate could not be parsed)'
    assert len(trust_store.certificates((PKG + '\n' + LOCAL + '\n-----BEGIN CERTIFICATE-----\n!!\n'
                                         '-----END CERTIFICATE-----').encode())) == 2


def test_a_clean_baseline_has_no_findings_then_each_change_is_reported(root, tmp_path):
    manifest = tmp_path / 'trust.json'
    first = trust_store.baseline(manifest, root=str(root))
    assert first['findings'] == [] and first['roots'] == 1 and first['gaps'] == []
    assert manifest.stat().st_mode & 0o777 == 0o600
    assert trust_store.check(manifest)['findings'] == []
    # A distribution update, a local addition, and a root pasted straight into the bundle.
    put(root, 'usr/share/ca-certificates/mozilla/Synthetic_browser.crt', BROWSER)
    put(root, 'usr/local/share/ca-certificates/corp.crt', LOCAL)
    put(root, 'etc/ssl/certs/ca-certificates.crt', '\n'.join((PKG, BROWSER, LOCAL, EDIT)))
    # A program pointed at its own bundle, as a WGETRC recording authority does, and checks turned off.
    put(root, 'home/alice/.wgetrc', 'ca_certificate = /tmp/recorder-ca.pem\n')
    put(root, 'etc/environment', 'NODE_TLS_REJECT_UNAUTHORIZED=0\nPATH=/usr/bin\n')
    put(root, 'home/alice/.gitconfig', '[http]\n\tsslVerify = false\n')
    nss(root / 'home/alice/.pki/nssdb/cert9.db', LOCAL, PKG, trusted=(LOCAL,))
    result = trust_store.check(manifest)
    assert rules(result) == [('TLS_VERIFY_OFF', 'HIGH'), ('TLS_VERIFY_OFF', 'HIGH'),
                             ('TRUST_BROWSER_ROOT_ADDED', 'HIGH'), ('TRUST_OVERRIDE_SET', 'MEDIUM'),
                             ('TRUST_ROOT_ADDED', 'HIGH'), ('TRUST_ROOT_ADDED', 'HIGH'), ('TRUST_ROOT_ADDED', 'LOW')]
    details = ' | '.join(f['detail'] for f in result['findings'])
    assert 'Synthetic edit root, MEGALODON test' in details and 'the bundle itself was edited' in details
    assert 'added locally (/usr/local/share/ca-certificates/corp.crt)' in details
    assert 'shipped by the distribution' in details
    assert 'wget:ca_certificate = /tmp/recorder-ca.pem' in details
    assert all('T1553.004' in f['techniques'] for f in result['findings'])
    accepted = trust_store.accept(manifest)
    assert accepted['action'] == 'accept'
    assert trust_store.check(manifest)['findings'] == []
    # Removals are listed, not alarmed on.
    put(root, 'etc/ssl/certs/ca-certificates.crt', PKG)
    again = trust_store.check(manifest)
    assert again['findings'] == [] and len(again['removed']['roots']) == 3


def test_a_first_baseline_reports_what_is_already_worth_a_look(root, tmp_path):
    put(root, 'usr/local/share/ca-certificates/corp.crt', LOCAL)
    put(root, 'usr/local/share/ca-certificates/not-yet.crt', BROWSER)
    put(root, 'etc/ssl/certs/ca-certificates.crt', '\n'.join((PKG, LOCAL, EDIT)))
    put(root, 'etc/profile.d/proxy.sh', 'export REQUESTS_CA_BUNDLE="/etc/corp/ca.pem"\n# export CURL_CA_BUNDLE=/x\n')
    put(root, 'home/alice/.curlrc', 'insecure\n')
    nss(root / 'home/alice/.mozilla/firefox/abc.default/cert9.db', EDIT, PKG, trusted=(EDIT,))
    result = trust_store.baseline(tmp_path / 'trust.json', root=str(root))
    assert rules(result) == [('TLS_VERIFY_OFF', 'HIGH'), ('TRUST_LOCAL_ROOT_PRESENT', 'HIGH'),
                             ('TRUST_LOCAL_ROOT_PRESENT', 'MEDIUM'), ('TRUST_LOCAL_ROOT_PRESENT', 'MEDIUM'),
                             ('TRUST_LOCAL_ROOT_PRESENT', 'MEDIUM'), ('TRUST_OVERRIDE_SET', 'LOW')]
    assert result['local_roots'] == 1 and result['unknown_roots'] == 1 and result['browser_roots'] == 1
    assert any('not yet in a bundle' in f['detail'] for f in result['findings'])


@pytest.mark.parametrize('tool, text, kind', [
    ('curl', '--insecure\n', 'verify_off'), ('curl', 'cacert = "/tmp/x.pem"\n', 'ca'), ('curl', '# insecure\n', None),
    ('wget', 'check_certificate = off\n', 'verify_off'), ('wget', 'check_certificate = on\n', None),
    ('pip', '[global]\ntrusted-host = pypi.lan\n', None), ('pip', '[global]\ncert = /x.pem\n', 'ca'),
    ('npm', 'cafile=/x.pem\n', 'ca'), ('npm', 'strict-ssl=false\n', None),
    ('git', '[http]\n\tsslCAInfo = /x.pem\n', 'ca'), ('git', '[core]\n\tsslVerify = false\n', None),
])
def test_tool_settings(tool, text, kind):
    found = trust_store.tool_settings(tool, text, '/f')
    assert [f['kind'] for f in found] == ([kind] if kind else [])


@pytest.mark.parametrize('line, expected', [
    ('export SSL_CERT_FILE=/tmp/ca.pem', [('ca', 'SSL_CERT_FILE', '/tmp/ca.pem')]),
    ('Environment="NODE_EXTRA_CA_CERTS=/x.pem" GIT_SSL_NO_VERIFY=true',
     [('ca', 'NODE_EXTRA_CA_CERTS', '/x.pem'), ('verify_off', 'GIT_SSL_NO_VERIFY', 'true')]),
    ('SSL_CERT_DIR DEFAULT=/etc/ca', [('ca', 'SSL_CERT_DIR', '/etc/ca')]),
    ('set -gx WGETRC /tmp/wgetrc', [('ca', 'WGETRC', '/tmp/wgetrc')]),
    ('NODE_TLS_REJECT_UNAUTHORIZED=1', []), ('GIT_SSL_NO_VERIFY=0', []), ('# export SSL_CERT_FILE=/x', []),
    ('PATH=/usr/bin', []),
    ('Environment="OTHER=1" "NODE_TLS_REJECT_UNAUTHORIZED=0"',
     [('verify_off', 'NODE_TLS_REJECT_UNAUTHORIZED', '0')]),
    ('Environment="NODE_TLS_REJECT_UNAUTHORIZED=0" "OTHER=1"',
     [('verify_off', 'NODE_TLS_REJECT_UNAUTHORIZED', '0')]),
    ("Environment='SSL_CERT_FILE=/a b.pem' PYTHONHTTPSVERIFY=0",
     [('ca', 'SSL_CERT_FILE', '/a b.pem'), ('verify_off', 'PYTHONHTTPSVERIFY', '0')]),
])
def test_environment_settings(line, expected):
    found = trust_store.environment_settings(line + '\n', '/etc/environment')
    assert [(f['kind'], f['name'], f['value']) for f in found] == expected


def test_a_root_newly_trusted_in_a_second_browser_database_is_reported(root, tmp_path):
    nss(root / 'home/alice/.pki/nssdb/cert9.db', BROWSER, trusted=(BROWSER,))
    manifest = tmp_path / 'trust.json'
    trust_store.baseline(manifest, root=str(root))
    assert trust_store.check(manifest)['findings'] == []
    nss(root / 'home/alice/.mozilla/firefox/abc.default/cert9.db', BROWSER, trusted=(BROWSER,))
    result = trust_store.check(manifest)
    assert rules(result) == [('TRUST_BROWSER_ROOT_ADDED', 'HIGH')]
    assert 'abc.default' in result['findings'][0]['detail'] and '.pki' not in result['findings'][0]['detail']


def test_firefox_policies_that_add_roots_are_overrides(root, tmp_path):
    put(root, 'etc/firefox/policies/policies.json',
        json.dumps({'policies': {'Certificates': {'ImportEnterpriseRoots': True, 'Install': ['/etc/corp.crt']}}}))
    put(root, 'usr/lib/firefox/distribution/policies.json', '{not json')
    result = trust_store.baseline(tmp_path / 'trust.json', root=str(root))
    names = sorted(f['detail'].split(' = ')[0] for f in result['findings'])
    assert names == ['firefox:Certificates.Install', 'firefox:ImportEnterpriseRoots']
    assert any('policies.json is not valid JSON' in g for g in result['gaps'])


def test_unreadable_inputs_are_gaps_not_passes(root, tmp_path):
    (root / 'etc/ssl/certs/ca-certificates.crt').unlink()
    put(root, 'home/alice/.pki/nssdb/cert9.db', 'not a database')
    result = trust_store.baseline(tmp_path / 'trust.json', root=str(root))
    assert any('no system certificate bundle' in g for g in result['gaps'])
    assert any('cert9.db' in g for g in result['gaps'])
    os.mkfifo(root / 'home/alice/.curlrc')
    trust_store.accept(tmp_path / 'trust.json')         # a named pipe is skipped, never waited on


def test_baselines_are_private_and_typed(root, tmp_path):
    manifest = tmp_path / 'trust.json'
    with pytest.raises(TrustStoreError, match='run megalodon trust baseline'):
        trust_store.check(manifest)
    trust_store.baseline(manifest, root=str(root))
    with pytest.raises(TrustStoreError, match='exists'):
        trust_store.baseline(manifest, root=str(root))
    manifest.chmod(0o644)
    with pytest.raises(TrustStoreError, match='mode-600'):
        trust_store.check(manifest)
    manifest.chmod(0o600)
    manifest.write_text(json.dumps({'schema': trust_store.SCHEMA, 'roots': []}))
    with pytest.raises(TrustStoreError, match='unsupported format'):
        trust_store.check(manifest)


def test_cli_check_exit_codes(root, tmp_path, monkeypatch, capsys):
    from megalodon.cli import main
    manifest = tmp_path / 'trust.json'

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    trust_store.baseline(manifest, root=str(root))
    assert code('trust', 'check', '--manifest', str(manifest)) == 0
    capsys.readouterr()
    put(root, 'home/alice/.curlrc', '-k\n')
    assert code('trust', 'check', '--manifest', str(manifest)) == 1
    assert json.loads(capsys.readouterr().out)['findings'][0]['rule_id'] == 'TLS_VERIFY_OFF'


@pytest.mark.parametrize("catalog,anchors", [
    ("usr/share/pki/ca-trust-source/ca-bundle.trust.p11-kit", "etc/pki/ca-trust/source/anchors"),
    ("usr/share/pki/trust/ca-certificates-mozilla.trust.p11-kit", "etc/pki/trust/anchors"),
    ("usr/share/ca-certificates/trust-source/mozilla.trust.p11-kit", "etc/ca-certificates/trust-source/anchors"),
])
def test_packaged_pem_and_one_local_root(tmp_path, catalog, anchors):
    base = tmp_path / "tree"
    source = put(base, catalog, "[p11-kit-object-v1]\nclass: certificate\n" + PKG + "\n")
    bundle = put(base, "etc/ssl/certs/ca-certificates.crt", PKG + "\n")
    assert not trust_store.baseline(tmp_path / "stock.json", root=str(base))["findings"]
    put(base, anchors + "/office.pem", LOCAL)
    bundle.write_text(PKG + "\n" + LOCAL + "\n")
    added = trust_store.baseline(tmp_path / "local.json", root=str(base))
    assert rules(added) == [("TRUST_LOCAL_ROOT_PRESENT", "MEDIUM")]
    assert added["local_roots"] == 1 and not added["gaps"]
    source.write_text("not readable as a certificate catalog")
    broken = trust_store.baseline(tmp_path / "broken.json", root=str(base))
    assert len(broken["gaps"]) == 1 and broken["unknown_roots"] == 1
    assert rules(broken) == [("TRUST_LOCAL_ROOT_PRESENT", "MEDIUM")]


def test_catalog_failure_does_not_permanently_hide_an_unmatched_root(tmp_path):
    base = tmp_path / "tree"
    catalog = put(base, trust_store.P11_CATALOGS[0], "[p11-kit-object-v1]\n" + PKG + "\n")
    put(base, "etc/ssl/certs/ca-certificates.crt", PKG + "\n" + EDIT + "\n")
    manifest = tmp_path / "baseline.json"
    with pytest.MonkeyPatch.context() as patch:
        read = trust_store._read

        def denied(root, path, gaps, *args):
            if path == trust_store.P11_CATALOGS[0]:
                raise PermissionError
            return read(root, path, gaps, *args)

        patch.setattr(trust_store, "_read", denied)
        result = trust_store.baseline(manifest, root=str(base))
    assert len(result["gaps"]) == 1 and result["unknown_roots"] == 2
    assert not result["findings"] and catalog.is_file()
    restored = trust_store.check(manifest)
    assert not restored["gaps"] and rules(restored) == [("TRUST_LOCAL_ROOT_PRESENT", "HIGH")]


@pytest.mark.parametrize("path", trust_store.P11_CATALOGS)
def test_new_bundle_member_still_reported_during_catalog_gap(tmp_path, path):
    base = tmp_path / "tree"
    original = "[p11-kit-object-v1]\n" + PKG + "\n"
    catalog = put(base, path, original)
    bundle = put(base, "etc/ssl/certs/ca-certificates.crt", PKG + "\n")
    manifest = tmp_path / "baseline.json"
    assert not trust_store.baseline(manifest, root=str(base))["findings"]
    catalog.write_text("incomplete")
    assert not trust_store.check(manifest)["findings"]
    bundle.write_text(PKG + "\n" + EDIT + "\n")
    result = trust_store.check(manifest)
    assert len(result["gaps"]) == 1
    assert rules(result) == [("TRUST_ROOT_ADDED", "HIGH")]
    detail = result["findings"][0]["detail"]
    assert "origin unknown" in detail and "edited" not in detail
    catalog.write_text(original + EDIT + "\n")
    restored = trust_store.check(manifest)
    assert not restored["gaps"] and rules(restored) == [("TRUST_ROOT_ADDED", "LOW")]
