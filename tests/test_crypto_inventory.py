"""Crypto inventory (#1422): public-only fixtures for each source, unreadable and malformed inputs reported as gaps,
and a certificate whose algorithm is known but whose use is not, which abstains from a transition label. Every key
and certificate here is assembled from synthetic numbers; none is a real key and no private key exists."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import struct

import pytest

from megalodon import crypto_inventory as ci

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)


# ------------------------------------------------------------------ fixture builders

def ssh_string(value):
    return struct.pack('>I', len(value)) + value


def ssh_rsa_line(bits):
    modulus = (1 << (bits - 1)) | 1
    blob = ssh_string(b'ssh-rsa') + ssh_string(b'\x01\x00\x01') + ssh_string(b'\0' + modulus.to_bytes(bits // 8, 'big'))
    return f"ssh-rsa {base64.b64encode(blob).decode()} root@fixture\n"


def ssh_ed25519_line():
    blob = ssh_string(b'ssh-ed25519') + ssh_string(bytes(32))
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} root@fixture\n"


def der(tag, body):
    size = len(body)
    length = bytes([size]) if size < 128 else bytes([0x80 | ((size.bit_length() + 7) // 8)]) + \
        size.to_bytes((size.bit_length() + 7) // 8, 'big')
    return bytes([tag]) + length + body


def oid(text):
    parts = [int(p) for p in text.split('.')]
    out = bytes([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk, rest = [part & 0x7F], part >> 7
        while rest:
            chunk.insert(0, 0x80 | (rest & 0x7F))
            rest >>= 7
        out += bytes(chunk)
    return der(0x06, out)


def certificate_der(key='rsa', not_after='351231235959Z', cn='fixture.example.test'):
    if key == 'rsa':
        modulus = (1 << 2047) | 1
        public = der(0x30, der(0x02, b'\0' + modulus.to_bytes(256, 'big')) + der(0x02, b'\x01\x00\x01'))
        spki = der(0x30, der(0x30, oid('1.2.840.113549.1.1.1') + b'\x05\x00') + der(0x03, b'\0' + public))
        signature = der(0x30, oid('1.2.840.113549.1.1.11') + b'\x05\x00')
    else:
        spki = der(0x30, der(0x30, oid('1.2.840.10045.2.1') + oid('1.2.840.10045.3.1.7'))
                   + der(0x03, b'\0\x04' + bytes(64)))
        signature = der(0x30, oid('1.2.840.10045.4.3.2'))
    name = der(0x30, der(0x31, der(0x30, oid('2.5.4.3') + der(0x0C, cn.encode()))))
    validity = der(0x30, der(0x17, b'250101000000Z') + der(0x17, not_after.encode()))
    tbs = der(0x30, der(0xA0, der(0x02, b'\x02')) + der(0x02, b'\x01') + signature + name + validity + name + spki)
    return der(0x30, tbs + signature + der(0x03, b'\0' + bytes(16)))


def pem(data):
    text = base64.b64encode(data).decode()
    return ('-----BEGIN CERTIFICATE-----\n' + '\n'.join(text[i:i + 64] for i in range(0, len(text), 64))
            + '\n-----END CERTIFICATE-----\n')


def pgp_packet(tag, body):
    return bytes([0xC0 | tag, 0xFF]) + struct.pack('>I', len(body)) + body


def pgp_keyring(bits=3072, expires_after=None, algorithm=1):
    created = int(datetime(2025, 1, 1, tzinfo=timezone.utc).timestamp())
    modulus = (1 << (bits - 1)) | 1
    material = struct.pack('>H', bits) + modulus.to_bytes((bits + 7) // 8, 'big') + struct.pack('>H', 17) + \
        (65537).to_bytes(3, 'big')
    key = bytes([4]) + struct.pack('>I', created) + bytes([algorithm]) + material
    subpackets = bytes([5, 2]) + struct.pack('>I', created)
    if expires_after:
        subpackets += bytes([5, 9]) + struct.pack('>I', expires_after)
    signature = bytes([4, 0x13, algorithm, 8]) + struct.pack('>H', len(subpackets)) + subpackets + b'\0\0' + bytes(2)
    return pgp_packet(6, key) + pgp_packet(13, b'Fixture Signing Key <keys@example.test>') + pgp_packet(2, signature)


@pytest.fixture
def root(tmp_path):
    base = tmp_path / 'root'
    (base / 'etc/ssh').mkdir(parents=True)
    (base / 'etc/ssh/ssh_host_rsa_key.pub').write_text(ssh_rsa_line(3072))
    (base / 'etc/ssh/ssh_host_ed25519_key.pub').write_text(ssh_ed25519_line())
    (base / 'etc/ssh/ssh_host_rsa_key').write_text('this private key file must never be opened\n')
    (base / 'etc/ssh/sshd_config').write_text(
        'KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group1-sha1\n'
        'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,3des-cbc\n'
        'MACs +hmac-sha2-512\n')
    (base / 'etc/crypto-policies/state').mkdir(parents=True)
    (base / 'etc/crypto-policies/config').write_text('# set by update-crypto-policies\nDEFAULT:PQ\n')
    (base / 'etc/crypto-policies/state/current').write_text('DEFAULT:PQ\n')
    (base / 'etc/apt/keyrings').mkdir(parents=True)
    (base / 'etc/apt/keyrings/fixture.gpg').write_bytes(pgp_keyring(expires_after=86400 * 365))
    (base / 'etc/apt/keyrings/broken.gpg').write_bytes(b'\x00not a keyring')
    (base / 'etc/pki/rpm-gpg').mkdir(parents=True)
    (base / 'etc/pki/rpm-gpg/RPM-GPG-KEY-fixture').write_bytes(pgp_keyring(bits=1024))
    (base / 'etc/nginx/sites-enabled').mkdir(parents=True)
    (base / 'etc/ssl').mkdir(parents=True)
    (base / 'etc/ssl/site.pem').write_text(pem(certificate_der()) + pem(certificate_der(cn='Fixture CA')))
    (base / 'etc/nginx/sites-enabled/site').write_text(
        'server {\n  ssl_certificate /etc/ssl/site.pem;\n  ssl_certificate_key /etc/ssl/site.key;\n'
        '  ssl_certificate /etc/ssl/missing.pem;\n}\n')
    return base


def by(result, **match):
    return [i for i in result['items'] if all(i.get(k) == v for k, v in match.items())]


def test_ssh_host_keys_and_effective_algorithms_are_labelled(root):
    result = ci.inventory(str(root), now=NOW)
    rsa = by(result, source='/etc/ssh/ssh_host_rsa_key.pub')[0]
    assert (rsa['algorithm'], rsa['bits'], rsa['era']) == ('ssh-rsa', 3072, 'deprecated_2030_disallowed_2035')
    assert by(result, source='/etc/ssh/ssh_host_ed25519_key.pub')[0]['era'] == 'deprecated_2030_disallowed_2035'
    kex = {i['algorithm']: i['era'] for i in by(result, setting='kexalgorithms')}
    assert kex == {'mlkem768x25519-sha256': 'post_quantum_hybrid', 'curve25519-sha256': 'deprecated_2030_disallowed_2035',
                   'diffie-hellman-group1-sha1': 'below_112_bits'}
    ciphers = {i['algorithm']: i['era'] for i in by(result, setting='ciphers')}
    assert ciphers['aes256-gcm@openssh.com'] == 'not_affected' and ciphers['3des-cbc'] == 'unknown'
    [mac] = by(result, setting='macs')
    assert mac['era'] == 'not_affected' and "changes OpenSSH's default list" in mac['note']
    [unset] = by(result, setting='hostkeyalgorithms')
    assert unset['era'] == 'abstained' and 'built-in default' in unset['note']
    # Only .pub files are read: the private key file is never listed or opened.
    assert not any(str(i.get('source', '')).endswith('_key') for i in result['items'])


def test_crypto_policy_is_recorded_without_a_label(root):
    [policy] = by(ci.inventory(str(root), now=NOW), component='crypto-policies')
    assert policy['policy'] == 'DEFAULT:PQ' and policy['applied'] == 'DEFAULT:PQ' and policy['era'] == 'abstained'


def test_signing_keys_carry_size_and_expiry_separately_from_the_era(root):
    result = ci.inventory(str(root), now=NOW)
    [apt] = by(result, component='apt signing keys')
    assert (apt['algorithm'], apt['bits'], apt['era']) == ('RSA', 3072, 'deprecated_2030_disallowed_2035')
    assert apt['expires'] == '2026-01-01T00:00:00Z' and apt['expired'] is True
    [rpm] = by(result, component='rpm signing keys')
    assert rpm['bits'] == 1024 and rpm['era'] == 'below_112_bits' and rpm['expires'] is None
    assert any('broken.gpg could not be read as an OpenPGP keyring' in g for g in result['gaps'])


def test_service_certificates_from_configuration_and_their_gaps(root):
    result = ci.inventory(str(root), now=NOW)
    [cert] = by(result, component='nginx')
    assert (cert['algorithm'], cert['bits'], cert['signature_algorithm']) == ('RSA', 2048, 'sha256WithRSAEncryption')
    assert cert['subject_cn'] == 'fixture.example.test' and cert['chain_certificates'] == 2
    assert cert['expires'] == '2035-12-31T23:59:59Z' and cert['expired'] is False
    assert cert['use'].startswith('TLS server authentication') and cert['era'] == 'deprecated_2030_disallowed_2035'
    # The key file named by ssl_certificate_key is not a certificate source and is never read.
    assert not any('site.key' in g for g in result['gaps'])
    assert not any('missing.pem' in str(i.get('source')) for i in result['items'])
    assert '/etc/ssl/missing.pem does not exist (named by nginx configuration)' in result['gaps']
    assert any('what a running service presents is not checked' in g for g in result['gaps'])


def test_a_known_algorithm_with_an_unknown_use_abstains(root, tmp_path):
    loose = tmp_path / 'loose.der'
    loose.write_bytes(certificate_der(key='ec'))
    result = ci.inventory(str(root), certificates=[str(loose)], now=NOW)
    [item] = by(result, component='given with --cert')
    assert item['algorithm'] == 'ECDSA P-256' and item['bits'] == 256
    assert item['use'] is None and item['era'] == 'abstained' and item['era_source'] is None
    assert item['expires'] == '2035-12-31T23:59:59Z'


def test_malformed_unreadable_and_private_looking_certificates_are_gaps(root, tmp_path):
    bad = tmp_path / 'bad.pem'
    bad.write_text('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n')
    key = tmp_path / 'server.key'
    key.write_text('never read')
    result = ci.inventory(str(root), certificates=[str(bad), str(key), str(tmp_path / 'absent.pem')], now=NOW)
    gaps = ' | '.join(result['gaps'])
    assert 'bad.pem could not be read as a certificate' in gaps
    assert 'server.key looks like a private key file and was not read' in gaps
    assert 'absent.pem does not exist' in gaps


def test_eras_are_a_closed_set_and_cite_the_final_report():
    assert set(ci.ERAS) == {'deprecated_2030_disallowed_2035', 'below_112_bits', 'post_quantum_hybrid',
                            'not_affected', 'unknown', 'abstained'}
    assert ci.REFERENCE['url'] == 'https://csrc.nist.gov/pubs/ir/8547/final'
    assert ci.era('RSA', 2048) == ci.era('ECDSA P-256', 256) == ci.era('Ed25519') == 'deprecated_2030_disallowed_2035'
    assert ci.era('RSA', 1024) == ci.era('ECDSA P-192', 192) == 'below_112_bits'
    assert ci.era('ML-DSA-65') == 'not_affected' and ci.era('something new') == 'unknown'


def test_an_empty_machine_inventories_nothing_and_claims_nothing(tmp_path):
    result = ci.inventory(str(tmp_path), now=NOW)
    assert result['items'] == [] and result['counts'] == {}
    assert 'does not establish compliance' in result['note']


def test_linked_certificates_and_site_files_are_followed_inside_the_root(root, tmp_path):
    """Let's Encrypt's live/ certificates and sites-enabled entries are links by design."""
    archive = root / 'etc/letsencrypt/archive/home.example.test'
    archive.mkdir(parents=True)
    (archive / 'cert1.pem').write_text(pem(certificate_der(cn='home.example.test')))
    live = root / 'etc/letsencrypt/live/home.example.test'
    live.mkdir(parents=True)
    (live / 'cert.pem').symlink_to('../../archive/home.example.test/cert1.pem')
    (root / 'etc/nginx/sites-available').mkdir(parents=True)
    (root / 'etc/nginx/sites-available/linked').write_text('ssl_certificate /etc/ssl/linked.pem;\n')
    (root / 'etc/ssl/linked.pem').write_text(pem(certificate_der(key='ec', cn='linked.example.test')))
    (root / 'etc/nginx/sites-enabled/linked').symlink_to('../sites-available/linked')
    outside = tmp_path / 'outside.pem'
    outside.write_text(pem(certificate_der()))
    (root / 'etc/ssl/escape.pem').symlink_to(outside)
    (root / 'etc/nginx/sites-enabled/escape').write_text('ssl_certificate /etc/ssl/escape.pem;\n')
    result = ci.inventory(str(root), now=NOW)
    assert by(result, component='letsencrypt')[0]['subject_cn'] == 'home.example.test'
    assert {i['subject_cn'] for i in by(result, component='nginx')} == {'fixture.example.test', 'linked.example.test'}
    assert '/etc/ssl/escape.pem links outside the inspected root and was not read' in result['gaps']


def test_a_relative_cert_argument_is_read_from_the_working_folder(root, tmp_path, monkeypatch):
    (tmp_path / 'leaf.der').write_bytes(certificate_der(key='ec'))
    monkeypatch.chdir(tmp_path)
    [item] = by(ci.inventory(str(root), certificates=['leaf.der'], now=NOW), component='given with --cert')
    assert item['source'] == str(tmp_path / 'leaf.der') and item['algorithm'] == 'ECDSA P-256'


def test_a_newer_certification_by_another_key_keeps_the_self_signed_expiry():
    ring = pgp_keyring(expires_after=86400 * 365)
    later = int(datetime(2025, 6, 1, tzinfo=timezone.utc).timestamp())
    hashed = bytes([5, 2]) + struct.pack('>I', later)
    other = bytes([9, 16]) + bytes.fromhex('0123456789ABCDEF')
    certification = bytes([4, 0x10, 1, 8]) + struct.pack('>H', len(hashed)) + hashed + \
        struct.pack('>H', len(other)) + other + bytes(2)
    [key] = ci.openpgp_keys(ring + pgp_packet(2, certification))
    assert key['expires'] is not None and key['expires'].year == 2026
    own = bytes([9, 16]) + bytes.fromhex(key['fingerprint'][-16:])
    renewal = bytes([4, 0x13, 1, 8]) + struct.pack('>H', len(hashed)) + hashed + \
        struct.pack('>H', len(own)) + own + bytes(2)
    [renewed] = ci.openpgp_keys(ring + pgp_packet(2, renewal))
    assert renewed['expires'] is None
