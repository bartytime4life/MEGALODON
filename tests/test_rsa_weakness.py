"""Weak RSA moduli: each test builds keys with one deliberate flaw from seeded random primes and checks that only
that flaw is reported, that sound keys report nothing, and that no factor ever appears in a result. Every key here
is generated for the test; none is a real key."""
from __future__ import annotations

import base64
import json
import math
import random
import struct

import pytest

from megalodon import crypto_inventory as ci
from megalodon import rsa_weakness as rw
from megalodon.cli import main

from test_crypto_inventory import der, oid, root  # noqa: F401  (root is a fixture)


def is_prime(n, rng):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(20):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits, rng):
    while True:
        candidate = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if is_prime(candidate, rng):
            return candidate


def next_prime(value, rng):
    value |= 1
    while not is_prime(value, rng):
        value += 2
    return value


def roca_prime(bits, rng):
    """A prime of the RSALib form k * M + (65537^a mod M), M the product of the ROCA primes."""
    modulus = math.prod(rw.ROCA_PRIMES)
    while True:
        k = rng.getrandbits(bits - modulus.bit_length()) | (1 << (bits - modulus.bit_length() - 1))
        candidate = k * modulus + pow(rw.ROCA_GENERATOR, rng.randrange(1, 1 << 20), modulus)
        if is_prime(candidate, rng):
            return candidate


@pytest.fixture(scope='module')
def primes():
    rng = random.Random(20261219)
    return rng, [prime(512, rng) for _ in range(12)]


def rules(result):
    return sorted((f['rule_id'], tuple(f['sources'])) for f in result['findings'])


def test_sound_keys_report_nothing(primes):
    _rng, p = primes
    keys = [(p[i] * p[i + 1], f'key{i}') for i in range(0, 12, 2)]
    result = rw.assess(keys + keys[:2])      # the same key read twice is one key, not a shared prime
    assert result == dict(findings=[], checked=6, gaps=[])


def test_a_prime_shared_by_two_keys_is_found_without_showing_it(primes):
    _rng, p = primes
    result = rw.assess([(p[0] * p[1], 'a.pub'), (p[0] * p[2], 'b.pub'), (p[3] * p[4], 'c.pub')])
    assert rules(result) == [('RSA_SHARED_PRIME', ('a.pub',)), ('RSA_SHARED_PRIME', ('b.pub',))]
    [first, second] = result['findings']
    assert first['shares_with'] == [rw.key_id(p[0] * p[2]) if first['key'] == rw.key_id(p[0] * p[1])
                                    else rw.key_id(p[0] * p[1])]
    assert second['severity'] == 'CRITICAL' and second['bits'] == 1024
    shown = json.dumps(result)
    for factor in p[:3]:
        assert str(factor) not in shown and f'{factor:x}' not in shown


def test_a_modulus_whose_two_primes_are_both_shared_is_separated(primes):
    _rng, p = primes
    # The batch GCD of p0*p1 is the whole modulus; exact pairing still names each partner.
    keys = [(p[0] * p[1], 'both'), (p[0] * p[2], 'first'), (p[1] * p[3], 'second'), (p[4] * p[5], 'clean')]
    result = rw.assess(keys)
    assert [s for _r, (s,) in rules(result)] == ['both', 'first', 'second']
    both = next(f for f in result['findings'] if f['sources'] == ['both'])
    assert len(both['shares_with']) == 2


def test_close_primes_are_factored_by_fermat_and_far_ones_are_not(primes):
    rng, p = primes
    close = p[0] * next_prime(p[0] + (1 << 200), rng)
    assert rw.close_primes(close)
    assert not rw.close_primes(p[0] * p[1])
    assert not rw.close_primes(p[0] * next_prime(p[0] + (1 << 400), rng))     # outside the bounded walk
    assert rules(rw.assess([(close, 'close.pem')])) == [('RSA_CLOSE_PRIMES', ('close.pem',))]


def test_a_small_factor_is_reported_and_kept_out_of_the_batch(primes):
    _rng, p = primes
    damaged = 257 * p[0] * p[1]
    result = rw.assess([(damaged, 'damaged'), (p[0] * p[2], 'other')])
    # The damaged modulus shares p0 with the other key, but it is reported once, for its small factor.
    assert rules(result) == [('RSA_SMALL_FACTOR', ('damaged',))]
    assert rw.small_factor(2 * p[0]) and not rw.small_factor(p[0] * p[1])


def test_the_roca_fingerprint_matches_rsalib_style_primes_only(primes):
    rng, p = primes
    weak = roca_prime(512, rng) * roca_prime(512, rng)
    assert rw.roca(weak)
    assert rules(rw.assess([(weak, 'token.pub')])) == [('RSA_ROCA', ('token.pub',))]
    assert not any(rw.roca(p[i] * p[i + 1]) for i in range(0, 12, 2))
    control = random.Random(5)
    assert not any(rw.roca(control.getrandbits(2048) | 1) for _ in range(2000))


def test_recursive_division_agrees_with_python(primes):
    rng, _p = primes
    for a_bits, b_bits in ((300_000, 150_000), (90_001, 45_003), (8000, 7999), (5000, 300)):
        a, b = rng.getrandbits(a_bits), rng.getrandbits(b_bits) | (1 << (b_bits - 1))
        assert rw._mod(a, b) == a % b


def test_too_many_moduli_is_a_gap(primes, monkeypatch):
    _rng, p = primes
    monkeypatch.setattr(rw, 'MAX_MODULI', 2)
    result = rw.assess([(p[0] * p[1], 'a'), (p[2] * p[3], 'b'), (p[0] * p[4], 'c')])
    assert result['gaps'] == ['3 distinct RSA moduli: only the first 2 were compared with each other']


# ------------------------------------------------------------------ the inventory and `crypto keys`

def ssh_string(value):
    return struct.pack('>I', len(value)) + value


def ssh_rsa_blob(modulus):
    return ssh_string(b'ssh-rsa') + ssh_string(b'\x01\x00\x01') + ssh_string(
        b'\0' + modulus.to_bytes((modulus.bit_length() + 7) // 8, 'big'))


def rsa_public(modulus):
    return der(0x30, der(0x02, b'\0' + modulus.to_bytes((modulus.bit_length() + 7) // 8, 'big'))
               + der(0x02, b'\x01\x00\x01'))


def spki(modulus):
    return der(0x30, der(0x30, oid('1.2.840.113549.1.1.1') + b'\x05\x00') + der(0x03, b'\0' + rsa_public(modulus)))


def armour(label, data):
    text = base64.b64encode(data).decode()
    return f'-----BEGIN {label}-----\n' + '\n'.join(text[i:i + 64] for i in range(0, len(text), 64)) + \
        f'\n-----END {label}-----\n'


def run(argv):
    with pytest.raises(SystemExit) as stopped:
        main(argv)
    return stopped.value.code


def test_inventory_tests_host_keys_and_the_fixture_numbers_are_caught(root):  # noqa: F811
    # The shared inventory fixtures use 2^k + 1 as a stand-in modulus, which 3 divides: the tests see that.
    result = ci.inventory(root=str(root), now=None)
    assert {f['rule_id'] for f in result['findings']} == {'RSA_SMALL_FACTOR'}
    sources = {s for f in result['findings'] for s in f['sources']}
    assert '/etc/ssh/ssh_host_rsa_key.pub' in sources and '/etc/ssl/site.pem' in sources
    assert result['rsa_moduli_checked'] >= 3
    assert not any(k.startswith('_') for item in result['items'] for k in item)


def test_inventory_finds_a_prime_shared_between_ssh_host_key_and_certificate(root, primes):  # noqa: F811
    _rng, p = primes
    (root / 'etc/ssh/ssh_host_rsa_key.pub').write_text(
        f'ssh-rsa {base64.b64encode(ssh_rsa_blob(p[0] * p[1])).decode()} root@fixture\n')
    (root / 'etc/ssl/site.pem').write_text(armour('CERTIFICATE', _certificate(p[0] * p[2])))
    for name in ('etc/apt/keyrings/fixture.gpg', 'etc/pki/rpm-gpg/RPM-GPG-KEY-fixture'):
        (root / name).unlink()
    result = ci.inventory(root=str(root))
    assert rules(result) == [('RSA_SHARED_PRIME', ('/etc/ssh/ssh_host_rsa_key.pub',)),
                             ('RSA_SHARED_PRIME', ('/etc/ssl/site.pem',))]


def _certificate(modulus):
    name = der(0x30, der(0x31, der(0x30, oid('2.5.4.3') + der(0x0C, b'shared.example.test'))))
    signature = der(0x30, oid('1.2.840.113549.1.1.11') + b'\x05\x00')
    validity = der(0x30, der(0x17, b'250101000000Z') + der(0x17, b'351231235959Z'))
    tbs = der(0x30, der(0xA0, der(0x02, b'\x02')) + der(0x02, b'\x01') + signature + name + validity + name
              + spki(modulus))
    return der(0x30, tbs + signature + der(0x03, b'\0' + bytes(16)))


def test_crypto_keys_reads_every_public_format_and_skips_private_keys(tmp_path, primes, capsys):
    rng, p = primes
    folder = tmp_path / 'collected'
    (folder / 'nested').mkdir(parents=True)
    line = base64.b64encode(ssh_rsa_blob(p[0] * p[1])).decode()
    (folder / 'authorized_keys').write_text(f'from="10.0.0.0/8",no-pty ssh-rsa {line} admin@fixture\n')
    (folder / 'known_hosts').write_text(
        f'device.example.test ssh-rsa {base64.b64encode(ssh_rsa_blob(p[0] * p[2])).decode()}\n')
    (folder / 'nested/spki.pem').write_text(armour('PUBLIC KEY', spki(p[3] * next_prime(p[3] + (1 << 64), rng))))
    (folder / 'nested/pkcs1.pem').write_text(armour('RSA PUBLIC KEY', rsa_public(p[4] * p[5])))
    (folder / 'nested/device.der').write_bytes(_certificate(p[6] * p[7]))
    private_label = 'OPENSSH ' + 'PRIVATE KEY'
    (folder / 'id_rsa').write_text(armour(private_label, ssh_rsa_blob(p[8] * p[8])))
    (folder / 'server.key').write_text('never read\n')

    assert run(['crypto', 'keys', str(folder), str(tmp_path / 'missing.pem')]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result['schema'] == 'megalodon-rsa-keys-v1' and result['network_access_performed'] is False
    assert result['rsa_keys'] == 5 and result['rsa_moduli_checked'] == 5
    assert [(r, tuple(s.rsplit('collected/', 1)[1] for s in sources)) for r, sources in rules(result)] == [
        ('RSA_CLOSE_PRIMES', ('nested/spki.pem',)),
        ('RSA_SHARED_PRIME', ('authorized_keys',)),
        ('RSA_SHARED_PRIME', ('known_hosts',)),
    ]
    gaps = ' | '.join(result['gaps'])
    assert 'id_rsa holds a private key and was not read further' in gaps
    assert 'server.key looks like a private key file and was not read' in gaps
    assert 'missing.pem does not exist' in gaps
    assert str(p[8]) not in json.dumps(result)


def test_crypto_keys_exits_zero_when_nothing_applies(tmp_path, primes, capsys):
    _rng, p = primes
    (tmp_path / 'a.pub').write_text(f'ssh-rsa {base64.b64encode(ssh_rsa_blob(p[0] * p[1])).decode()} a\n')
    (tmp_path / 'b.pem').write_text(armour('PUBLIC KEY', spki(p[2] * p[3])))
    assert run(['crypto', 'keys', str(tmp_path / 'a.pub'), str(tmp_path / 'b.pem')]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result['findings'] == [] and result['rsa_keys'] == 2


# ------------------------------------------------------------------ review fixes: nothing read is silently passed

def pgp_rsa_key(modulus, tag=6, old_format=True):
    material = struct.pack('>H', modulus.bit_length()) + modulus.to_bytes((modulus.bit_length() + 7) // 8, 'big')
    body = bytes([4]) + struct.pack('>I', 1_700_000_000) + bytes([1]) + material + struct.pack('>H', 17) + \
        b'\x01\x00\x01'
    if old_format and len(body) < 256:
        return bytes([0x80 | (tag << 2), len(body)]) + body
    return bytes([0xC0 | tag, 0xFF]) + struct.pack('>I', len(body)) + body


def test_an_oversized_or_tiny_number_is_a_gap_not_a_stall():
    result = rw.assess([((1 << 20000) | 1, 'huge.pub'), ((1 << 60) | 1, 'tiny.pub')])
    assert result['findings'] == [] and result['checked'] == 0
    assert result['gaps'] == ['RSA numbers under 64 bits are not keys and were not tested: in tiny.pub',
                              'RSA numbers over 16384 bits were not tested: in huge.pub']


def test_the_remainder_tree_agrees_when_every_level_uses_recursive_division(primes, monkeypatch):
    _rng, p = primes
    keys = [p[0] * p[1], p[0] * p[2], p[3] * p[4], p[5] * p[6], p[7] * p[8], p[1] * p[9], p[10] * p[11]]
    expected = rw.shared_primes(keys)
    monkeypatch.setattr(rw, '_DIVISION_LIMIT', 64)
    assert rw.shared_primes(keys) == expected and len(expected) == 3     # p0: keys 0, 1; p1: keys 0, 5


def test_undecodable_keys_and_files_with_no_key_are_gaps(tmp_path):
    (tmp_path / 'broken.pem').write_text('-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq\n-----END PUBLIC KEY-----\n')
    (tmp_path / 'garbage.pub').write_text('ssh-rsa ' + 'A' * 80 + ' cut@fixture\n')
    (tmp_path / 'notes.txt').write_text('nothing here\n')
    result = ci.key_scan([tmp_path])
    gaps = ' | '.join(result['gaps'])
    assert result['rsa_keys'] == 0
    assert 'broken.pem: 1 public key block(s) or line(s) could not be decoded' in gaps
    assert 'garbage.pub: 1 public key block(s)' in gaps
    assert '1 file(s) read held no public key' in gaps


def test_short_binary_keyrings_subkeys_and_late_armour_are_read(tmp_path, primes):
    _rng, p = primes
    weak = 3 * p[0] * p[1]
    (tmp_path / 'old.gpg').write_bytes(pgp_rsa_key(weak))            # 0x98: old format, 1-octet length
    assert (tmp_path / 'old.gpg').read_bytes()[0] == 0x98
    ed25519 = bytes([0xC6, 43]) + bytes([4]) + struct.pack('>I', 1_700_000_000) + bytes([22]) + bytes(37)
    (tmp_path / 'subkey.gpg').write_bytes(ed25519 + pgp_rsa_key(5 * p[2] * p[3], tag=14, old_format=False))
    armoured = armour('PGP PUBLIC KEY BLOCK', pgp_rsa_key(7 * p[4] * p[5], old_format=False))
    (tmp_path / 'late.asc').write_text('#' * 5000 + '\n' + armoured)
    result = ci.key_scan([tmp_path])
    assert sorted(s.rsplit('/', 1)[1] for f in result['findings'] for s in f['sources']) == [
        'late.asc', 'old.gpg', 'subkey.gpg']
    assert {f['rule_id'] for f in result['findings']} == {'RSA_SMALL_FACTOR'} and result['gaps'] == []


def test_a_link_to_a_private_key_name_is_not_opened(tmp_path):
    (tmp_path / 'bundle.p12').write_bytes(b'\x30\x03\x02\x01\x03')
    (tmp_path / 'innocent.pem').symlink_to(tmp_path / 'bundle.p12')
    gaps = ' | '.join(ci.key_scan([tmp_path / 'innocent.pem'])['gaps'])
    assert 'looks like a private key file and was not read' in gaps
