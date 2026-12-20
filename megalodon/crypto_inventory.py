"""Crypto inventory: the host's public-key and protocol cryptography, each item labelled with its NIST IR 8547 era.

Hardening review checks how SSH logins are allowed and package sources checks that signing keys exist. Neither
says which algorithms and key sizes the host relies on, when they expire, or where each stands in the move away
from quantum-vulnerable public-key cryptography. `megalodon crypto inventory` lists, read-only:

* SSH host public keys (``/etc/ssh/ssh_host_*_key.pub``): type and size;
* the effective sshd key exchange, cipher, MAC, host key and public key algorithm settings, through the same
  sshd_config reader hardening review uses (an unset keyword is OpenSSH's built-in default, which is not read);
* the system crypto policy (``/etc/crypto-policies``) where there is one;
* APT and RPM package signing keys: algorithm, size, creation and expiry;
* certificates named by web server configuration (nginx ``ssl_certificate``, Apache ``SSLCertificateFile``) and
  Let's Encrypt, and any given with ``--cert``: key algorithm and size, signature algorithm, subject and expiry.

Each item records the supplying component, its observed use, the algorithm and parameters, the era label and its
source edition, and expiry, each separately. The era labels are a closed set (``ERAS``) taken from the final NIST
IR 8547 (October 2026), where every approved strength of RSA, ECDSA, EdDSA and (EC)DH is deprecated after 2030
and disallowed after 2035. Where the algorithm is known but its use is not, the item abstains from a label. A
label describes what was read; it does not establish compliance.

Every RSA modulus read (SSH host keys, signing keys, and each certificate in a file) is also tested with the number
theory in ``rsa_weakness``: shared primes across all moduli at once (batch GCD), primes close enough for Fermat's
method, small factors, and the ROCA fingerprint. Those are ``findings``; a factor is never shown. ``megalodon crypto
keys PATH...`` runs the same tests on any public key, certificate or keyring files and folders.

No private key is opened: only ``.pub`` files, keyrings and certificate files are read, and of a certificate file
only its CERTIFICATE blocks are decoded. What a running service actually presents is not checked.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import glob
import os
import re
import stat
import struct

from . import hardening_review, package_sources, rsa_weakness

SCHEMA = 'megalodon-crypto-inventory-v1'
REFERENCE = dict(name='NIST IR 8547 (final), Transition to Post-Quantum Cryptography Standards',
                 published='2026-10-27', url='https://csrc.nist.gov/pubs/ir/8547/final')
ERAS = {
    'deprecated_2030_disallowed_2035': 'quantum-vulnerable public-key algorithm: deprecated after 2030 and '
                                       'disallowed after 2035',
    'below_112_bits': 'quantum-vulnerable and below 112-bit classical strength: outside the transition tables, '
                      'already not approved',
    'post_quantum_hybrid': 'a hybrid with a post-quantum algorithm',
    'not_affected': 'not a quantum-vulnerable public-key algorithm (symmetric, hash or post-quantum)',
    'unknown': 'the algorithm is not recognised: no label',
    'abstained': 'the use is unknown: no transition label is given',
}
MAX_FILE_BYTES = 1024 * 1024
MAX_ITEMS = 2000
MAX_CONFIG_FILES = 256
SSH_KEYWORDS = (('kexalgorithms', 'key exchange'), ('ciphers', 'encryption'), ('macs', 'integrity'),
                ('hostkeyalgorithms', 'host authentication'),
                ('pubkeyacceptedalgorithms', 'user authentication'))
PQ_HYBRID = ('sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com', 'mlkem768x25519-sha256',
             'mlkem768nistp256-sha256', 'mlkem1024nistp384-sha384')
SSH_KEX = {'curve25519-sha256': ('X25519', 256), 'curve25519-sha256@libssh.org': ('X25519', 256),
           'ecdh-sha2-nistp256': ('ECDH P-256', 256), 'ecdh-sha2-nistp384': ('ECDH P-384', 384),
           'ecdh-sha2-nistp521': ('ECDH P-521', 521), 'diffie-hellman-group1-sha1': ('DH', 1024),
           'diffie-hellman-group14-sha1': ('DH', 2048), 'diffie-hellman-group14-sha256': ('DH', 2048),
           'diffie-hellman-group16-sha512': ('DH', 4096), 'diffie-hellman-group18-sha512': ('DH', 8192),
           'diffie-hellman-group-exchange-sha1': ('DH group exchange', None),
           'diffie-hellman-group-exchange-sha256': ('DH group exchange', None)}
SSH_SIGNATURES = {'ssh-ed25519': ('Ed25519', 256), 'ssh-ed448': ('Ed448', 448),
                  'ecdsa-sha2-nistp256': ('ECDSA P-256', 256), 'ecdsa-sha2-nistp384': ('ECDSA P-384', 384),
                  'ecdsa-sha2-nistp521': ('ECDSA P-521', 521), 'ssh-rsa': ('RSA', None),
                  'rsa-sha2-256': ('RSA', None), 'rsa-sha2-512': ('RSA', None), 'ssh-dss': ('DSA', 1024),
                  'sk-ssh-ed25519@openssh.com': ('Ed25519 (security key)', 256),
                  'sk-ecdsa-sha2-nistp256@openssh.com': ('ECDSA P-256 (security key)', 256)}
SYMMETRIC = re.compile(r'^(aes(128|192|256)-(ctr|cbc|gcm@openssh\.com)|chacha20-poly1305@openssh\.com|'
                       r'hmac-sha2-(256|512)(-etm@openssh\.com)?|umac-128(-etm)?@openssh\.com)$')
# X.509 SubjectPublicKeyInfo and signature algorithm OIDs.
OIDS = {'1.2.840.113549.1.1.1': 'RSA', '1.2.840.10045.2.1': 'EC', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
        '1.3.101.110': 'X25519', '1.3.101.111': 'X448', '1.2.840.10040.4.1': 'DSA',
        '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
        '2.16.840.1.101.3.4.3.19': 'ML-DSA-87', '2.16.840.1.101.3.4.4.1': 'ML-KEM-512',
        '2.16.840.1.101.3.4.4.2': 'ML-KEM-768', '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024',
        '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
        '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption', '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
        '1.2.840.113549.1.1.10': 'RSASSA-PSS', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
        '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512'}
CURVES = {'1.2.840.10045.3.1.7': ('P-256', 256), '1.3.132.0.34': ('P-384', 384), '1.3.132.0.35': ('P-521', 521),
          '1.3.132.0.33': ('P-224', 224), '1.2.840.10045.3.1.1': ('P-192', 192)}
POST_QUANTUM = ('ML-DSA', 'ML-KEM', 'SLH-DSA')
COMMON_NAME = '2.5.4.3'


class InventoryError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ') if moment else None


def era(family, bits=None):
    """The ERAS label for a public-key algorithm family and its size in bits (None when not known)."""
    if family is None:
        return 'unknown'
    if family.startswith(POST_QUANTUM):
        return 'not_affected'
    base = family.split()[0]
    if base in ('RSA', 'DH', 'ElGamal'):
        if bits is not None and bits < 2048:
            return 'below_112_bits'
        return 'deprecated_2030_disallowed_2035'
    if base == 'DSA':
        return 'below_112_bits' if bits is None or bits < 2048 else 'deprecated_2030_disallowed_2035'
    if base in ('ECDSA', 'ECDH', 'EC'):
        return 'below_112_bits' if bits is not None and bits < 224 else 'deprecated_2030_disallowed_2035'
    if base in ('Ed25519', 'Ed448', 'EdDSA', 'X25519', 'X448'):
        return 'deprecated_2030_disallowed_2035'
    return 'unknown'


def _item(component, use, algorithm, *, bits=None, family=None, label=None, expires=None, now=None, **extra):
    chosen = label or era(family or algorithm, bits)
    if use is None:
        chosen = 'abstained'
    item = dict(component=component, use=use, algorithm=algorithm, bits=bits, era=chosen,
                era_source=REFERENCE['name'] if chosen not in ('unknown', 'abstained') else None,
                expires=_iso(expires), expired=None if expires is None else expires <= (now or _now()))
    item.update(extra)
    return item


def _resolved(root, path):
    """`path` under `root` with its links followed, or None when they lead outside `root`. Let's Encrypt's live
    certificates and sites-enabled entries are links by design."""
    full = os.path.realpath(os.path.join(root, path.lstrip('/')))
    base = os.path.realpath(root)
    if base != os.sep and os.path.commonpath([base, full]) != base:
        return None
    return full


def _read(root, path, gaps, limit=MAX_FILE_BYTES, *, follow=False):
    full = os.path.join(root, path.lstrip('/'))
    if follow:
        full = _resolved(root, path)
        if full is None:
            gaps.append(f'{path} links outside the inspected root and was not read')
            return None
    try:
        fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        gaps.append(f'{path} could not be read: {exc.strerror}')
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            gaps.append(f'{path} is not a regular file and was not read')
            return None
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        gaps.append(f'{path} is larger than {limit // 1024} KiB and was not read')
        return None
    return data


def _glob(root, pattern):
    base = os.path.join(root, pattern.lstrip('/'))
    found = sorted(glob.glob(base))[:MAX_CONFIG_FILES]
    return ['/' + os.path.relpath(p, root) if root != '/' else p for p in found]


# ------------------------------------------------------------------ SSH

def _ssh_string(blob, at):
    if at + 4 > len(blob):
        raise ValueError('truncated')
    size = struct.unpack_from('>I', blob, at)[0]
    if at + 4 + size > len(blob):
        raise ValueError('truncated')
    return blob[at + 4:at + 4 + size], at + 4 + size


def ssh_public_key(text):
    """(type, family, bits) of one OpenSSH public key line; raises ValueError when it cannot be read."""
    return _ssh_key(text)[:3]


def _ssh_key(text):
    """(type, family, bits, RSA modulus or None) of one OpenSSH public key line."""
    fields = text.strip().split()
    if len(fields) < 2:
        raise ValueError('not an OpenSSH public key line')
    return _ssh_blob(base64.b64decode(fields[1], validate=True))


def _ssh_blob(blob):
    kind, at = _ssh_string(blob, 0)
    kind = kind.decode('ascii', 'replace')
    base = kind.replace('-cert-v01@openssh.com', '')
    if base.startswith('ssh-rsa'):
        if kind.endswith('-cert-v01@openssh.com'):
            _nonce, at = _ssh_string(blob, at)
        _exponent, at = _ssh_string(blob, at)
        modulus, at = _ssh_string(blob, at)
        number = int.from_bytes(modulus, 'big')
        return kind, 'RSA', number.bit_length(), number
    family, bits = SSH_SIGNATURES.get(base, (None, None))
    return kind, family, bits, None


def ssh_items(root, gaps, now):
    items = []
    for path in _glob(root, '/etc/ssh/ssh_host_*_key.pub') + _glob(root, '/etc/ssh/ssh_host_*_key-cert.pub'):
        raw = _read(root, path, gaps)
        if raw is None:
            continue
        try:
            kind, family, bits, modulus = _ssh_key(raw.decode('ascii', 'replace'))
        except ValueError:
            gaps.append(f'{path} is not a readable OpenSSH public key')
            continue
        items.append(_item('openssh-server', 'host authentication (signature)', kind, bits=bits, family=family,
                           now=now, source=path, **_held(modulus)))
    if not os.path.exists(os.path.join(root, 'etc/ssh/sshd_config')):
        return items
    try:
        settings, notes, complete = hardening_review._ssh_settings(root)
    except (OSError, ValueError) as exc:
        gaps.append(f'/etc/ssh/sshd_config could not be read: {exc}')
        return items
    gaps += [f'sshd_config: {n}' for n in notes]
    for keyword, use in SSH_KEYWORDS:
        value = settings.get(keyword)
        if value is None:
            items.append(dict(component='openssh-server', use=use, algorithm=None, bits=None, era='abstained',
                              era_source=None, expires=None, expired=None, setting=keyword,
                              note="not set: OpenSSH's built-in default applies, which depends on its version and "
                                   "is not read here" + ('' if complete else '; some configuration was not read')))
            continue
        text, certain = value
        prefix = text[0] if text[:1] in '+-^' else ''
        for name in [n for n in text.lstrip('+-^').split(',') if n][:64]:
            items.append(dict(_ssh_algorithm(name, use, now), setting=keyword, certain=certain,
                              **({'note': f"listed with '{prefix}': changes OpenSSH's default list, which is not "
                                          'read here'} if prefix else {})))
    return items


def _ssh_algorithm(name, use, now):
    if name in PQ_HYBRID:
        return _item('openssh-server', use, name, label='post_quantum_hybrid', now=now)
    if name in SSH_KEX:
        family, bits = SSH_KEX[name]
        return _item('openssh-server', use, name, bits=bits, family=family, now=now)
    base = name.replace('-cert-v01@openssh.com', '')
    if base in SSH_SIGNATURES:
        family, bits = SSH_SIGNATURES[base]
        return _item('openssh-server', use, name, bits=bits, family=family, now=now)
    if SYMMETRIC.match(name):
        return _item('openssh-server', use, name, label='not_affected', now=now)
    return _item('openssh-server', use, name, label='unknown', now=now)


# ------------------------------------------------------------------ system crypto policy

def policy_items(root, gaps):
    raw = _read(root, '/etc/crypto-policies/config', gaps, 4096)
    if raw is None:
        return []
    lines = [line.strip() for line in raw.decode('utf-8', 'replace').splitlines()
             if line.strip() and not line.strip().startswith('#')]
    current = _read(root, '/etc/crypto-policies/state/current', gaps, 4096)
    item = dict(component='crypto-policies', use='system-wide default for TLS, SSH, IPsec and Kerberos libraries',
                algorithm=None, bits=None, era='abstained', era_source=None, expires=None, expired=None,
                policy=lines[0] if lines else None,
                applied=current.decode('utf-8', 'replace').strip() if current else None,
                note='a policy names allowed algorithm sets; each program that follows it is not read separately')
    return [item]


# ------------------------------------------------------------------ OpenPGP signing keys

def _subpackets(data):
    at = 0
    while at < len(data):
        first = data[at]
        if first < 192:
            length, at = first, at + 1
        elif first < 255:
            if at + 1 >= len(data):
                return
            length, at = ((first - 192) << 8) + data[at + 1] + 192, at + 2
        else:
            if at + 5 > len(data):
                return
            length, at = struct.unpack_from('>I', data, at + 1)[0], at + 5
        if length < 1 or at + length > len(data):
            return
        yield data[at] & 0x7F, data[at + 1:at + length]
        at += length


def _signature_times(body):
    """(kind, created, key_expires_after_seconds, issuers) from a version 4 or 6 signature. Times come from the
    hashed subpackets; issuers (key IDs and fingerprints, upper-case hex) from either area."""
    if not body or body[0] not in (4, 6) or len(body) < 6:
        return None, None, None, set()
    kind, wide = body[1], body[0] == 6
    if wide and len(body) < 8:
        return None, None, None, set()
    width = 4 if wide else 2
    size = int.from_bytes(body[4:4 + width], 'big')
    start = 4 + width
    hashed = body[start:start + size]
    unhashed_at = start + size
    unhashed_size = int.from_bytes(body[unhashed_at:unhashed_at + width], 'big')
    unhashed = body[unhashed_at + width:unhashed_at + width + unhashed_size]
    created = expires = None
    issuers = set()
    for area, data in (('hashed', hashed), ('unhashed', unhashed)):
        for tag, value in _subpackets(data):
            if tag == 16 and len(value) == 8:
                issuers.add(value.hex().upper())
            elif tag == 33 and len(value) > 1:
                issuers.add(value[1:].hex().upper())
            elif area == 'hashed' and tag == 2 and len(value) == 4:
                created = struct.unpack('>I', value)[0]
            elif area == 'hashed' and tag == 9 and len(value) == 4:
                expires = struct.unpack('>I', value)[0]
    return kind, created, expires, issuers


def _names_key(issuers, fingerprint, version):
    """Whether a signature's issuers are this key: true when it names none (it cannot then be told apart)."""
    if not issuers:
        return True
    key_id = fingerprint[:16] if version == 6 else fingerprint[-16:]
    return fingerprint in issuers or key_id in issuers


def openpgp_keys(raw):
    """Primary keys with algorithm, size, creation, user ID and expiry (from the newest self-certification before
    the first subkey; signatures are not verified)."""
    if raw[:6] == b'-----B' or b'-----BEGIN PGP PUBLIC KEY BLOCK-----' in raw:
        blocks = package_sources._dearmor(raw.decode('ascii', 'replace'))
    elif raw[8:12] == b'KBXf':
        raise ValueError('a GnuPG keybox')
    else:
        blocks = [raw]
    keys, current, in_subkeys, best = [], None, False, None
    for block in blocks:
        for tag, body in package_sources._packets(block):
            if tag == 6:
                current = dict(package_sources._key(body), uid='', expires=None,
                               rsa_modulus=_openpgp_rsa_modulus(body), rsa_subkeys=[])
                keys.append(current)
                in_subkeys, best = False, None
            elif current is None:
                continue
            elif tag == 14:
                in_subkeys = True
                if (subkey := _openpgp_rsa_modulus(body)) and len(current['rsa_subkeys']) < 64:
                    current['rsa_subkeys'].append(subkey)
            elif tag == 13 and not current['uid']:
                current['uid'] = body[:256].decode('utf-8', 'replace')
            elif tag == 2 and not in_subkeys:
                kind, created, expires, issuers = _signature_times(body)
                # Key expiry belongs to the key's own self-signatures (RFC 9580 5.2.3.13): a newer certification
                # by someone else, which carries none, must not erase it.
                if kind in (0x10, 0x11, 0x12, 0x13, 0x1F) and created is not None and (best is None or created >= best) \
                        and _names_key(issuers, current['fingerprint'], current['version']):
                    best = created
                    key_created = datetime.fromisoformat(current['created'].replace('Z', '+00:00'))
                    current['expires'] = (datetime.fromtimestamp(key_created.timestamp() + expires, timezone.utc)
                                          if expires else None)
    return keys


def _openpgp_rsa_modulus(body):
    """The modulus of an RSA public key packet (algorithms 1-3), or None: the first MPI of its key material."""
    version = body[0] if body else 0
    algorithm, offset = {4: (5, 6), 5: (5, 10), 6: (5, 10), 2: (7, 8), 3: (7, 8)}.get(version, (None, None))
    if offset is None or len(body) < offset + 2 or body[algorithm] not in (1, 2, 3):
        return None
    count = (int.from_bytes(body[offset:offset + 2], 'big') + 7) // 8
    if len(body) < offset + 2 + count:
        return None
    return int.from_bytes(body[offset + 2:offset + 2 + count], 'big') or None


def signing_key_items(root, gaps, now):
    paths = []
    for folder in (package_sources.APT_GLOBAL_KEY_FOLDERS + package_sources.APT_NAMED_KEY_FOLDERS):
        paths += [p for p in _glob(root, f'/{folder}/*') if p.endswith(('.gpg', '.asc', '.pgp'))]
    paths = [f'/{p}' for p in package_sources.APT_GLOBAL_KEYRINGS] + paths + _glob(root, '/etc/pki/rpm-gpg/*')
    items = []
    for path in paths:
        raw = _read(root, path, gaps)
        if raw is None:
            continue
        manager = 'rpm' if '/rpm-gpg/' in path else 'apt'
        try:
            keys = openpgp_keys(raw)
        except ValueError as exc:
            gaps.append(f'{path} could not be read as an OpenPGP keyring: {exc}')
            continue
        for key in keys:
            items.append(_item(f'{manager} signing keys', 'package signature verification', key['algorithm'],
                               bits=key['bits'], expires=key['expires'], now=now, source=path,
                               fingerprint=key['fingerprint'], uid=key['uid'], created=key['created'],
                               key_version=key['version'], **_held(key['rsa_modulus'], key['rsa_subkeys'])))
            if len(items) >= MAX_ITEMS:
                gaps.append(f'more than {MAX_ITEMS} signing keys: the rest were not read')
                return items
    return items


# ------------------------------------------------------------------ X.509

def _tlv(data, at):
    """(tag, value start, value end) of the DER element at `at`."""
    if at + 2 > len(data):
        raise ValueError('truncated DER')
    tag, length, at = data[at], data[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or at + count > len(data):
            raise ValueError('bad DER length')
        length, at = int.from_bytes(data[at:at + count], 'big'), at + count
    if at + length > len(data):
        raise ValueError('truncated DER')
    return tag, at, at + length


def _children(data, start, end):
    at, found = start, []
    while at < end:
        tag, value, after = _tlv(data, at)
        found.append((tag, value, after))
        at = after
    return found


def _oid(raw):
    if not raw:
        raise ValueError('empty OID')
    parts = [raw[0] // 40, raw[0] % 40]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return '.'.join(map(str, parts))


def _time(tag, raw):
    text = raw.decode('ascii')
    if tag == 0x17:                         # UTCTime: two-digit year, 50 and later are 19xx
        year = int(text[:2])
        text = ('19' if year >= 50 else '20') + text
    return datetime.strptime(text.rstrip('Z')[:14], '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc)


def certificate(der):
    """dict(key_algorithm, bits, signature_algorithm, subject_cn, not_before, not_after) from a DER certificate."""
    tag, start, end = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError('not a certificate')
    parts = _children(der, start, end)
    if len(parts) < 3 or parts[0][0] != 0x30:
        raise ValueError('not a certificate')
    tbs = _children(der, parts[0][1], parts[0][2])
    if tbs and tbs[0][0] == 0xA0:
        tbs = tbs[1:]
    if len(tbs) < 6:
        raise ValueError('a certificate missing its fields')
    _serial, _signature, _issuer, validity, subject, spki = tbs[:6]
    times = _children(der, validity[1], validity[2])
    not_before, not_after = (_time(t, der[s:e]) for t, s, e in times[:2])
    algorithm_part, key_part = _children(der, spki[1], spki[2])[:2]
    algorithm_items = _children(der, algorithm_part[1], algorithm_part[2])
    key_oid = _oid(der[algorithm_items[0][1]:algorithm_items[0][2]])
    family, bits, rsa_modulus = OIDS.get(key_oid, key_oid), None, None
    if family == 'RSA':
        rsa_modulus = _pkcs1_modulus(der[key_part[1] + 1:key_part[2]])     # past the BIT STRING's unused-bits byte
        bits = rsa_modulus.bit_length()
    elif family == 'EC' and len(algorithm_items) > 1:
        curve = _oid(der[algorithm_items[1][1]:algorithm_items[1][2]])
        name, bits = CURVES.get(curve, (curve, None))
        family = f'ECDSA {name}'
    elif family in ('Ed25519', 'X25519'):
        bits = 256
    elif family in ('Ed448', 'X448'):
        bits = 448
    signature = _children(der, parts[1][1], parts[1][2])
    signature_oid = _oid(der[signature[0][1]:signature[0][2]])
    common_name = None
    for rdn in _children(der, subject[1], subject[2]):
        for attribute in _children(der, rdn[1], rdn[2]):
            pair = _children(der, attribute[1], attribute[2])
            if len(pair) == 2 and _oid(der[pair[0][1]:pair[0][2]]) == COMMON_NAME:
                common_name = der[pair[1][1]:pair[1][2]].decode('utf-8', 'replace')[:256]
    return dict(key_algorithm=family, bits=bits, signature_algorithm=OIDS.get(signature_oid, signature_oid),
                subject_cn=common_name, not_before=not_before, not_after=not_after, rsa_modulus=rsa_modulus)


def _pkcs1_modulus(key):
    """The modulus of a PKCS #1 RSAPublicKey (SEQUENCE { modulus, exponent })."""
    tag, s, e = _tlv(key, 0)
    parts = _children(key, s, e)
    if tag != 0x30 or not parts or parts[0][0] != 0x02:
        raise ValueError('not an RSA public key')
    return int.from_bytes(key[parts[0][1]:parts[0][2]], 'big')


def _spki_rsa_modulus(der):
    """The modulus of a SubjectPublicKeyInfo (a PEM PUBLIC KEY block), or None when its key is not RSA."""
    tag, s, e = _tlv(der, 0)
    parts = _children(der, s, e)
    if tag != 0x30 or len(parts) < 2 or parts[1][0] != 0x03:
        raise ValueError('not a public key')
    algorithm = _children(der, parts[0][1], parts[0][2])
    if not algorithm or OIDS.get(_oid(der[algorithm[0][1]:algorithm[0][2]])) != 'RSA':
        return None
    return _pkcs1_modulus(der[parts[1][1] + 1:parts[1][2]])


def _certificate_blocks(raw):
    if raw[:1] == b'\x30':
        return [raw]
    text = raw.decode('ascii', 'replace')
    blocks = []
    for match in re.finditer(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', text, re.S):
        blocks.append(base64.b64decode(''.join(match.group(1).split()), validate=True))
    return blocks


def service_certificates(root, gaps):
    """(path, component) of certificates web server configuration names, and Let's Encrypt's."""
    found = []
    configs = (_glob(root, '/etc/nginx/nginx.conf') + _glob(root, '/etc/nginx/conf.d/*.conf')
               + _glob(root, '/etc/nginx/sites-enabled/*'))
    for path in configs:
        raw = _read(root, path, gaps, follow=True)
        for match in re.finditer(r'^\s*ssl_certificate\s+("?)([^;"\s]+)\1\s*;', (raw or b'').decode('utf-8', 'replace'),
                                 re.M):
            found.append((match.group(2), 'nginx'))
    configs = (_glob(root, '/etc/apache2/sites-enabled/*') + _glob(root, '/etc/apache2/mods-enabled/ssl.conf')
               + _glob(root, '/etc/httpd/conf.d/*.conf'))
    for path in configs:
        raw = _read(root, path, gaps, follow=True)
        for match in re.finditer(r'^\s*SSLCertificateFile\s+("?)([^"\s]+)\1', (raw or b'').decode('utf-8', 'replace'),
                                 re.M | re.I):
            found.append((match.group(2), 'apache'))
    found += [(p, 'letsencrypt') for p in _glob(root, '/etc/letsencrypt/live/*/cert.pem')]
    return list(dict.fromkeys(found))


def _held(modulus, others=()):
    """The RSA moduli an item carries for the weakness tests; inventory() takes them out before anything is shown."""
    moduli = [m for m in (modulus, *others) if m]
    return {'_rsa_moduli': moduli} if moduli else {}


def certificate_items(root, gaps, now, extra=()):
    items = []
    wanted = [(p, c, 'TLS server authentication (from configuration)') for p, c in service_certificates(root, gaps)]
    wanted += [(os.path.abspath(p), 'given with --cert', None) for p in extra]
    for path, component, use in wanted:
        if path.endswith('.key') or 'PRIVATE' in os.path.basename(path).upper():
            gaps.append(f'{path} looks like a private key file and was not read')
            continue
        base = root if component != 'given with --cert' else '/'
        raw = _read(base, path, gaps, follow=True)
        if raw is None:
            if not os.path.exists(os.path.join(base, path.lstrip('/'))):
                gaps.append(f'{path} does not exist' + ('' if component == 'given with --cert'
                                                        else f' (named by {component} configuration)'))
            continue
        try:
            blocks = _certificate_blocks(raw)
            if not blocks:
                raise ValueError('no CERTIFICATE block')
            leaf = certificate(blocks[0])
        except (ValueError, IndexError, UnicodeDecodeError) as exc:
            gaps.append(f'{path} could not be read as a certificate: {exc}')
            continue
        # The rest of the chain is described by nobody here, but its RSA keys are tested too.
        chain = []
        for number, block in enumerate(blocks[1:MAX_ITEMS], 2):
            try:
                chain.append(certificate(block)['rsa_modulus'])
            except (ValueError, IndexError):
                gaps.append(f'{path}: certificate {number} could not be read, so its key was not tested')
        items.append(_item(component, use, leaf['key_algorithm'], bits=leaf['bits'], expires=leaf['not_after'],
                           now=now, source=path, subject_cn=leaf['subject_cn'],
                           signature_algorithm=leaf['signature_algorithm'], not_before=_iso(leaf['not_before']),
                           chain_certificates=len(blocks), **_held(leaf['rsa_modulus'], chain)))
    if wanted:
        gaps.append('certificates are read from configuration files: what a running service presents is not checked')
    return items


# ------------------------------------------------------------------ inventory

def inventory(root='/', *, certificates=(), now=None):
    now = now or _now()
    gaps = []
    items = (ssh_items(root, gaps, now) + policy_items(root, gaps) + signing_key_items(root, gaps, now)
             + certificate_items(root, gaps, now, certificates))
    counts, moduli = {}, []
    for item in items:
        counts[item['era']] = counts.get(item['era'], 0) + 1
        moduli += [(m, item.get('source') or item['component']) for m in item.pop('_rsa_moduli', ())]
    weakness = rsa_weakness.assess(moduli)
    return dict(schema=SCHEMA, action='inventory', inventoried_at=_iso(now), reference=REFERENCE, eras=ERAS,
                counts=counts, items=items, findings=weakness['findings'], rsa_moduli_checked=weakness['checked'],
                gaps=list(dict.fromkeys(gaps + weakness['gaps'])),
                note='An era label describes the algorithm and use read here. It does not establish compliance, '
                     'and expiry is reported separately from it. Findings come from number-theory tests on the '
                     'public RSA moduli read (shared primes, close primes, small factors, ROCA); no factor is shown, '
                     'and a clean result does not prove a key was well generated. No private key was opened.')


# ------------------------------------------------------------------ crypto keys PATH...

KEYS_SCHEMA = 'megalodon-rsa-keys-v1'
MAX_KEY_FILES = 20000
_SSH_RSA = re.compile(r'(?<![\w@.-])(ssh-rsa(?:-cert-v01@openssh\.com)?)\s+([A-Za-z0-9+/]{64,}={0,2})(?![A-Za-z0-9+/=])')
_PUBLIC_PEM = re.compile(r'-----BEGIN (CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY)-----(.*?)-----END \1-----', re.S)
_PRIVATE_MARK = re.compile(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|openssh-key-v1\x00')


def _key_files(paths, gaps):
    for path in paths:
        if os.path.isdir(path) and not os.path.islink(path):
            def failed(exc, gaps=gaps):
                gaps.append(f'{exc.filename} could not be listed: {exc.strerror}')
            for folder, names, files in os.walk(path, onerror=failed):
                names.sort()
                for name in sorted(files):
                    yield os.path.join(folder, name)
        else:
            yield path


def _openpgp_binary(raw):
    """Whether bytes start with an OpenPGP public key packet (tag 6), in the old or the new packet format."""
    first = raw[0] if raw else 0
    if not first & 0x80:
        return False
    return (first & 0x3F if first & 0x40 else (first >> 2) & 0x0F) == 6


def _moduli_in(raw):
    """(RSA moduli, blocks or lines that could not be decoded) in one file's bytes: OpenSSH public key lines
    (authorized_keys and known_hosts included), PEM CERTIFICATE, PUBLIC KEY and RSA PUBLIC KEY blocks, a DER
    certificate or public key, and OpenPGP public keyrings, subkeys included."""
    found, broken = [], 0
    if raw[:1] == b'\x30':
        try:
            return [certificate(raw)['rsa_modulus']], 0
        except (ValueError, IndexError):
            try:
                return [_spki_rsa_modulus(raw)], 0
            except (ValueError, IndexError):
                return [], 1
    if b'-----BEGIN PGP PUBLIC KEY BLOCK-----' in raw or _openpgp_binary(raw):
        try:
            for key in openpgp_keys(raw):
                found += [key['rsa_modulus'], *key['rsa_subkeys']]
        except (ValueError, IndexError):
            broken += 1
    text = raw.decode('ascii', 'replace')
    for match in _SSH_RSA.finditer(text):
        try:
            kind, _family, _bits, modulus = _ssh_blob(base64.b64decode(match.group(2), validate=True))
        except (ValueError, IndexError):
            broken += 1
            continue
        if modulus and kind == match.group(1):
            found.append(modulus)
        else:
            broken += 1          # the text says ssh-rsa, but the key inside is not an RSA key
    for match in _PUBLIC_PEM.finditer(text):
        try:
            der = base64.b64decode(''.join(match.group(2).split()), validate=True)
            found.append(certificate(der)['rsa_modulus'] if match.group(1) == 'CERTIFICATE'
                         else _spki_rsa_modulus(der) if match.group(1) == 'PUBLIC KEY' else _pkcs1_modulus(der))
        except (ValueError, IndexError):
            broken += 1
    return found, broken


_PRIVATE_NAMES = ('.key', '.p12', '.pfx', '.p8', '.pk8')


def _private_name(path):
    """A name, or a link target's name, that says private key: such a file is not opened."""
    names = {os.path.basename(path), os.path.basename(os.path.realpath(path))}
    return any(n.lower().endswith(_PRIVATE_NAMES) or 'PRIVATE' in n.upper() for n in names)


def key_scan(paths) -> dict:
    """Test every RSA public modulus in the named files and folders with rsa_weakness, all against each other."""
    gaps, moduli, files, empty = [], [], 0, 0
    for path in _key_files([os.path.abspath(str(p)) for p in paths], gaps):
        if files >= MAX_KEY_FILES:
            gaps.append(f'more than {MAX_KEY_FILES} files: the rest were not read')
            break
        if _private_name(path):
            gaps.append(f'{path} looks like a private key file and was not read')
            continue
        raw = _read('/', path, gaps, follow=True)
        if raw is None:
            if not os.path.lexists(path):
                gaps.append(f'{path} does not exist')
            continue
        files += 1
        if _PRIVATE_MARK.search(raw):
            # Only the marker was looked at: nothing in a file holding a private key is decoded.
            gaps.append(f'{path} holds a private key and was not read further')
            continue
        found, broken = _moduli_in(raw)
        if broken:
            gaps.append(f'{path}: {broken} public key block(s) or line(s) could not be decoded and were not tested')
        if not found and not broken:
            empty += 1
        moduli += [(m, path) for m in found if m]
    if empty:
        gaps.append(f'{empty} file(s) read held no public key that is read here')
    weakness = rsa_weakness.assess(moduli)
    return dict(schema=KEYS_SCHEMA, files=files, rsa_keys=len(moduli), rsa_moduli_checked=weakness['checked'],
                findings=weakness['findings'], gaps=list(dict.fromkeys(gaps + weakness['gaps'])),
                note='Only public keys are decoded and no factor is shown. Shared primes are found across every key '
                     'read in this run, so read related keys together. A clean result means none of the four tests '
                     'applies; it does not prove a key was well generated.',
                network_access_performed=False)
