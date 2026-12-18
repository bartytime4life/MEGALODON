"""Firmware key check: private keys left inside downloadable firmware and update packages, and keys shared by many.

In December 2026 a researcher's AI agent swept 814 public monitor firmware images and recovered 12 HDCP 2.x
receiver private keys, reused across 303 models from 31 brands. One download exposed the key of every product that
shared it, and revoking a shared key would break them all. An attacker's agent can run the same sweep over any
vendor's downloads, so the owner should know first what the files they keep, mirror or ship give away.

`megalodon firmware keys PATH...` reads firmware images, update bundles and archives offline and reports:

* ``FIRMWARE_PRIVATE_KEY`` (HIGH; MEDIUM when the key is itself encrypted): a private key in the file. RSA keys
  are confirmed by arithmetic (the two primes multiply to the modulus); an OpenSSH or SEC1 EC key by its structure.
* ``FIRMWARE_KEY_REUSED`` (CRITICAL): the same key in two or more different files, as the HDCP keys were. Anyone
  holding one file holds the key of everything that carries it.
* ``FIRMWARE_WEAK_KEY`` (MEDIUM): an RSA key under 2048 bits (HDCP 2.x receivers use RSA-1024).

Layers are opened as they are found, to a depth of three: squashfs 4.0 root filesystems (gzip, xz or lzma), zip
and tar archives, and gzip, bzip2 and xz streams, whole or embedded anywhere in an image. PEM blocks are decoded, and the bytes are also searched for DER keys
directly, so a key stored raw in a flash region is found as well as a key file. Every read and every expansion is
bounded, and what a bound cut short is reported as a gap.

A key's bytes never appear in a report. A key is named by a public fingerprint: SHA-256 of the RSA modulus, of the
OpenSSH public key blob (as `ssh-keygen -l` prints it), or of an EC key's public point. An EC key with no public
point is named by a keyed hash that holds for one run only. Nothing is installed, run, mounted or sent.

What it cannot see is a gap, never a clean result: keys stored without any structure (the HDCP keys sat in an
encrypted vendor record and as raw CRT numbers), formats it does not unpack (UBI, JFFS2, vendor containers, squashfs
with lzo/lz4/zstd), and encrypted layers.
"""
from __future__ import annotations

import base64
import binascii
import bz2
from collections import defaultdict
import hashlib
import hmac
import io
from itertools import islice
import lzma
import os
from pathlib import Path
import re
import secrets
import stat
import tarfile
import zipfile
import zlib

from megalodon import squashfs_reader

SCHEMA = 'megalodon-firmware-keys-v1'
MAX_FILE_BYTES = 512 * 1024 * 1024       # one image read
MAX_LAYER_BYTES = 256 * 1024 * 1024      # one decompressed stream or archive member
MAX_EXPANDED_BYTES = 1024 * 1024 * 1024  # everything unpacked from one image
MAX_DEPTH = 3
MAX_MEMBERS = 20_000
MAX_EMBEDDED = 64                        # embedded compressed streams tried per layer
MAX_CANDIDATES = 20_000                  # DER key starts tried per layer
MAX_FILES = 10_000
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
WEAK_RSA_BITS = 2048

RULES = {
    'FIRMWARE_KEY_REUSED': ('CRITICAL', ['T1552.004'],
                            'The same private key is inside two or more different files: whoever holds one holds '
                            'the key of everything that carries it.'),
    'FIRMWARE_PRIVATE_KEY': ('HIGH', ['T1552.004'],
                             'A private key is inside a firmware image or package that can be downloaded or copied.'),
    'FIRMWARE_WEAK_KEY': ('MEDIUM', ['T1552.004'], 'An RSA private key shorter than 2048 bits.'),
}

_PEM = re.compile(rb'-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----([A-Za-z0-9+/=\s:,\-]{16,'
                  rb'65536}?)-----END \1-----')
_OPENSSH_MAGIC = b'openssh-key-v1\x00'
_EC_OIDS = {
    bytes.fromhex('2a8648ce3d030107'): ('nistp256', 32),
    bytes.fromhex('2b81040022'): ('nistp384', 48),
    bytes.fromhex('2b81040023'): ('nistp521', 66),
    bytes.fromhex('2b8104000a'): ('secp256k1', 32),
}
_GZIP = b'\x1f\x8b\x08'
_XZ = b'\xfd7zXZ\x00'
_BZIP2 = re.compile(rb'BZh[1-9]1AY&SY')


class FirmwareKeyError(ValueError):
    pass


# ------------------------------------------------------------------ DER

def _tlv(data: bytes, at: int, end: int):
    """(tag, value start, value end) of the DER element at `at`, or None when it does not fit before `end`."""
    if at + 2 > end:
        return None
    tag, first = data[at], data[at + 1]
    at += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7f
        if not 1 <= count <= 3 or at + count > end:
            return None
        length = int.from_bytes(data[at:at + count], 'big')
        if length < 0x80 or (count > 1 and data[at] == 0):
            return None     # not the shortest form: not DER
        at += count
    if at + length > end:
        return None
    return tag, at, at + length


def _integers(data: bytes, start: int, end: int, count: int) -> list[int] | None:
    values, at = [], start
    for _ in range(count):
        item = _tlv(data, at, end)
        if item is None or item[0] != 0x02 or item[1] == item[2]:
            return None
        values.append(int.from_bytes(data[item[1]:item[2]], 'big', signed=True))
        at = item[2]
    return values


def rsa_private_key(data: bytes, at: int):
    """An RSAPrivateKey (PKCS #1) starting at `at`, confirmed by p * q == n; (modulus, bits, end) or None."""
    head = _tlv(data, at, len(data))
    if head is None or head[0] != 0x30:
        return None
    values = _integers(data, head[1], head[2], 9)
    if values is None or values[0] != 0:
        return None
    _version, n, e, d, p, q = values[:6]
    if n < (1 << 255) or e < 3 or d <= 0 or p <= 1 or q <= 1 or p * q != n:
        return None
    return n, n.bit_length(), head[2]


def ec_private_key(data: bytes, at: int, curve=None, end=None):
    """A SEC1 ECPrivateKey starting at `at`: (curve, public point or None, private scalar, end) or None.

    `curve` is the named curve a PKCS #8 wrapper gave, for keys that do not repeat it inside."""
    head = _tlv(data, at, len(data) if end is None else end)
    if head is None or head[0] != 0x30:
        return None
    version = _tlv(data, head[1], head[2])
    if version is None or data[version[1]:version[2]] != b'\x01':
        return None
    scalar = _tlv(data, version[2], head[2])
    if scalar is None or scalar[0] != 0x04:
        return None
    outer, point, rest = curve, None, scalar[2]
    while rest < head[2]:
        item = _tlv(data, rest, head[2])
        if item is None:
            return None
        inner = _tlv(data, item[1], item[2])
        if item[0] == 0xa0 and inner and inner[0] == 0x06:
            curve = _EC_OIDS.get(data[inner[1]:inner[2]])
            if outer is not None and curve != outer:
                return None
        elif item[0] == 0xa1 and inner and inner[0] == 0x03 and inner[2] - inner[1] > 1:
            point = data[inner[1] + 1:inner[2]]
        rest = item[2]
    if curve is None or scalar[2] - scalar[1] != curve[1]:
        return None
    return curve[0], point, data[scalar[1]:scalar[2]], head[2]


_EC_PUBLIC_KEY = bytes.fromhex('2a8648ce3d0201')


def pkcs8_ec_private_key(data: bytes, at: int):
    """A PKCS #8 PrivateKeyInfo holding an EC key, starting at `at`; the curve is read from its
    AlgorithmIdentifier. (curve, point or None, scalar, end) or None."""
    head = _tlv(data, at, len(data))
    if head is None or head[0] != 0x30:
        return None
    version = _tlv(data, head[1], head[2])
    if version is None or version[0] != 0x02 or data[version[1]:version[2]] != b'\x00':
        return None
    algorithm = _tlv(data, version[2], head[2])
    if algorithm is None or algorithm[0] != 0x30:
        return None
    kind = _tlv(data, algorithm[1], algorithm[2])
    if kind is None or kind[0] != 0x06 or data[kind[1]:kind[2]] != _EC_PUBLIC_KEY:
        return None
    named = _tlv(data, kind[2], algorithm[2])
    if named is None or named[0] != 0x06 or named[2] != algorithm[2]:
        return None
    curve = _EC_OIDS.get(data[named[1]:named[2]])
    body = _tlv(data, algorithm[2], head[2])
    if curve is None or body is None or body[0] != 0x04:
        return None
    key = ec_private_key(data, body[1], curve, body[2])
    if key is None or key[3] != body[2]:
        return None
    return key[0], key[1], key[2], head[2]


def openssh_private_key(blob: bytes):
    """(key type, public blob, encrypted) of an openssh-key-v1 container, or None."""
    if not blob.startswith(_OPENSSH_MAGIC):
        return None
    at = len(_OPENSSH_MAGIC)
    fields = []
    for _ in range(3):  # cipher, kdf, kdf options
        if at + 4 > len(blob):
            return None
        size = int.from_bytes(blob[at:at + 4], 'big')
        if at + 4 + size > len(blob):
            return None
        fields.append(blob[at + 4:at + 4 + size])
        at += 4 + size
    if at + 8 > len(blob) or int.from_bytes(blob[at:at + 4], 'big') != 1:
        return None
    size = int.from_bytes(blob[at + 4:at + 8], 'big')
    public = blob[at + 8:at + 8 + size]
    if len(public) != size or len(public) < 4:
        return None
    name_size = int.from_bytes(public[:4], 'big')
    kind_bytes = public[4:4 + name_size]
    kind = kind_bytes.decode('ascii', 'replace')
    # The private section must be there: a header and public key alone are not a private key.
    at += 8 + size
    if at + 4 > len(blob):
        return None
    size = int.from_bytes(blob[at:at + 4], 'big')
    private = blob[at + 4:at + 4 + size]
    if len(private) != size or size == 0 or size % 8:
        return None
    encrypted = fields[0] != b'none'
    if not encrypted:
        # Unencrypted: two equal check numbers, then the same key type as the public part, then its numbers.
        if size < 12 or private[:4] != private[4:8]:
            return None
        inner = int.from_bytes(private[8:12], 'big')
        if private[12:12 + inner] != kind_bytes or len(private) < 12 + inner + 4:
            return None
    return kind, public, encrypted


# ------------------------------------------------------------------ keys in one layer

def _fingerprint(raw: bytes) -> str:
    return 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')


def _rsa_key(modulus: int, bits: int, encrypted=False):
    raw = modulus.to_bytes((bits + 7) // 8, 'big')
    return dict(kind='RSA', bits=bits, fingerprint=_fingerprint(raw), fingerprint_basis='rsa_modulus',
                encrypted=encrypted)


def _ec_key(curve, point, scalar, run_key):
    if point:
        return dict(kind=f'EC {curve}', bits=None, fingerprint=_fingerprint(point), fingerprint_basis='ec_public_point',
                    encrypted=False)
    keyed = hmac.new(run_key, scalar, hashlib.sha256).digest()
    return dict(kind=f'EC {curve}', bits=None, fingerprint='HMAC:' + base64.b64encode(keyed).decode().rstrip('='),
                fingerprint_basis='keyed_this_run', encrypted=False)


def _ssh_strings(blob: bytes) -> list[bytes]:
    items, at = [], 0
    while at + 4 <= len(blob):
        size = int.from_bytes(blob[at:at + 4], 'big')
        if at + 4 + size > len(blob):
            break
        items.append(blob[at + 4:at + 4 + size])
        at += 4 + size
    return items


def _openssh_key(kind: str, public: bytes, encrypted: bool) -> dict:
    """An OpenSSH key named as the same key in any other container would be: by its RSA modulus or EC point."""
    items = _ssh_strings(public)
    ssh = _fingerprint(public)
    if kind == 'ssh-rsa' and len(items) == 3:
        modulus = int.from_bytes(items[2], 'big')
        if modulus:
            return {**_rsa_key(modulus, modulus.bit_length(), encrypted), 'ssh_fingerprint': ssh}
    if kind.startswith('ecdsa-sha2-') and len(items) == 3:
        return dict(kind=f'EC {items[1].decode("ascii", "replace")}', bits=None, fingerprint=_fingerprint(items[2]),
                    fingerprint_basis='ec_public_point', encrypted=encrypted, ssh_fingerprint=ssh)
    return dict(kind=kind, bits=None, fingerprint=ssh, fingerprint_basis='openssh_public', encrypted=encrypted)


def keys_in(data: bytes, run_key: bytes, gaps: list[str], where: str) -> list[tuple[int, dict]]:
    """(offset, key) for each private key found in `data`; a key found twice at one offset is kept once."""
    found: dict[int, dict] = {}
    pem_spans = []
    for match in _PEM.finditer(data):
        label, body = match.group(1).decode(), match.group(2)
        pem_spans.append((match.start(), match.end()))
        if b'Proc-Type: 4,ENCRYPTED' in body or label == 'ENCRYPTED PRIVATE KEY':
            # The key is itself encrypted: its kind is not readable, but the material is there.
            found[match.start()] = dict(kind='encrypted', bits=None, fingerprint=_fingerprint(re.sub(rb'\s', b'', body)),
                                        fingerprint_basis='encrypted_pem_body', encrypted=True)
            continue
        lines = [line for line in body.split(b'\n') if line.strip() and b':' not in line]
        try:
            der = base64.b64decode(b''.join(line.strip() for line in lines), validate=True)
        except (binascii.Error, ValueError):
            gaps.append(f'{where}: a PEM private key block at {match.start()} could not be decoded')
            continue
        key = None
        if label == 'OPENSSH PRIVATE KEY':
            parsed = openssh_private_key(der)
            if parsed:
                key = _openssh_key(*parsed)
        else:
            for _offset, inner in keys_in(der, run_key, gaps, where):
                key = inner
                break
        if key is None:
            gaps.append(f'{where}: a PEM {label} block at {match.start()} was not a key this check can read')
        else:
            found[match.start()] = key
    tried = 0
    spans = list(pem_spans)
    # PKCS #8 (version 0 then an AlgorithmIdentifier) first, so the SEC1 key inside it is not tried alone.
    for pattern in (b'\x02\x01\x00\x30', b'\x02\x01\x00\x02', b'\x02\x01\x01\x04'):
        at = data.find(pattern)
        while at != -1:
            if any(start <= at < end for start, end in spans):
                at = data.find(pattern, at + 1)
                continue
            tried += 1
            if tried > MAX_CANDIDATES:
                gaps.append(f'{where}: more than {MAX_CANDIDATES} possible DER key starts; the rest were not tried')
                return sorted(found.items())
            # The SEQUENCE header is 2 to 5 bytes before the version INTEGER.
            for back in (2, 3, 4, 5):
                start = at - back
                if start < 0 or start in found:
                    continue
                if pattern[3] == 0x30:
                    ec = pkcs8_ec_private_key(data, start)
                    if ec:
                        found[start] = _ec_key(ec[0], ec[1], ec[2], run_key)
                        spans.append((start, ec[3]))
                        break
                elif pattern[2] == 0:
                    rsa = rsa_private_key(data, start)
                    if rsa:
                        found[start] = _rsa_key(rsa[0], rsa[1])
                        break
                else:
                    ec = ec_private_key(data, start)
                    if ec:
                        found[start] = _ec_key(ec[0], ec[1], ec[2], run_key)
                        break
            at = data.find(pattern, at + 1)
    return sorted(found.items())


# ------------------------------------------------------------------ layers

class _Budget:
    def __init__(self):
        self.expanded = 0


def _inflate(make, data: bytes, budget: _Budget, gaps, where):
    """Decompress one stream from the start of `data`, bounded; None when it is not one."""
    room = min(MAX_LAYER_BYTES, MAX_EXPANDED_BYTES - budget.expanded)
    if room <= 0:
        gaps.append(f'{where}: the {MAX_EXPANDED_BYTES // (1024 * 1024)} MiB unpacking budget was spent')
        return None
    decompressor = make()
    try:
        out = decompressor.decompress(data, room + 1)
    except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError):
        return None
    if not out:
        return None
    if len(out) > room:
        gaps.append(f'{where}: a compressed stream expands past {room} bytes; its first {room} were read')
        out = out[:room]
    budget.expanded += len(out)
    return out


def _streams(data: bytes, budget, gaps, where, skip=()):
    """Compressed streams in `data`, whole or embedded: (label, bytes). Starts inside `skip` spans (squashfs images
    already read, whose xz blocks are its files' pieces) are not tried."""
    starts = []
    allowance = MAX_EMBEDDED * 4      # each format has its own, so one cannot crowd out another
    for magic, label in ((_GZIP, 'gzip'), (_XZ, 'xz')):
        at, count = data.find(magic), 0
        while at != -1:
            if count >= allowance:
                gaps.append(f'{where}: more than {allowance} possible {label} starts; the rest were not tried')
                break
            starts.append((at, label))
            count += 1
            at = data.find(magic, at + 1)
    bzip2 = list(islice(_BZIP2.finditer(data), allowance + 1))
    if len(bzip2) > allowance:
        gaps.append(f'{where}: more than {allowance} possible bzip2 starts; the rest were not tried')
    starts += [(match.start(), 'bzip2') for match in bzip2[:allowance]]
    starts = sorted(start for start in starts if not any(low <= start[0] < high for low, high in skip))
    makers = {'gzip': lambda: zlib.decompressobj(31), 'xz': lzma.LZMADecompressor, 'bzip2': bz2.BZ2Decompressor}
    opened = 0
    for at, label in starts:
        if opened >= MAX_EMBEDDED:
            gaps.append(f'{where}: more than {MAX_EMBEDDED} compressed streams; the rest were not opened')
            break
        out = _inflate(makers[label], memoryview(data)[at:], budget, gaps, where)
        if out is not None:
            opened += 1
            yield f'{label}@{at}', out


_EOCD = b'PK\x05\x06'


def _zip_sources(data: bytes, gaps, where):
    """The zip archives in `data`: one at its start, or ones found by their end record after a firmware prefix."""
    if data[:4] == b'PK\x03\x04':
        return [data]
    if b'PK\x03\x04' not in data:
        return []
    sources, at = [], data.rfind(_EOCD)
    while at != -1:
        if len(sources) >= MAX_EMBEDDED // 8:
            gaps.append(f'{where}: more than {MAX_EMBEDDED // 8} zip end records; the rest were not opened')
            break
        if at + 22 <= len(data):
            stop = at + 22 + int.from_bytes(data[at + 20:at + 22], 'little')
            if stop <= len(data):
                # ZipFile finds the end record at the end and works out where a prefixed archive starts.
                sources.append(data if stop == len(data) else data[:stop])
        at = data.rfind(_EOCD, 0, at)
    return sources


def _zip_members(source: bytes, budget, gaps, where):
    try:
        archive = zipfile.ZipFile(io.BytesIO(source))
        infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        return
    for count, info in enumerate(infos):
        if count >= MAX_MEMBERS:
            gaps.append(f'{where}: more than {MAX_MEMBERS} archive members; the rest were not read')
            return
        if info.is_dir():
            continue
        if info.flag_bits & 0x1:
            gaps.append(f'{where}: {info.filename} is encrypted and was not read')
            continue
        room = min(MAX_LAYER_BYTES, MAX_EXPANDED_BYTES - budget.expanded)
        try:
            with archive.open(info) as handle:
                out = handle.read(room + 1)
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError, zlib.error,
                lzma.LZMAError, RuntimeError):
            gaps.append(f'{where}: {info.filename} could not be read')
            continue
        if len(out) > room:
            gaps.append(f'{where}: {info.filename} is larger than {room} bytes; its first {room} were read')
            out = out[:room]
        budget.expanded += len(out)
        yield info.filename, out


def _tar_members(data: bytes, budget, gaps, where):
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode='r:')
    except (tarfile.TarError, OSError, ValueError, EOFError):
        gaps.append(f'{where}: a tar archive could not be opened')
        return
    with archive:
        members, count = iter(archive), 0
        while True:
            try:
                member = next(members)
            except StopIteration:
                return
            except (tarfile.TarError, OSError, ValueError, EOFError):
                gaps.append(f'{where}: the tar archive is damaged after {count} members; the rest were not read')
                return
            if count >= MAX_MEMBERS:
                gaps.append(f'{where}: more than {MAX_MEMBERS} archive members; the rest were not read')
                return
            count += 1
            if not member.isreg():
                continue
            room = min(MAX_LAYER_BYTES, MAX_EXPANDED_BYTES - budget.expanded)
            try:
                handle = archive.extractfile(member)
                out = handle.read(room + 1) if handle else b''
            except (tarfile.TarError, OSError, ValueError, EOFError):
                gaps.append(f'{where}: {member.name} could not be read')
                continue
            if len(out) > room:
                gaps.append(f'{where}: {member.name} is larger than {room} bytes; its first {room} were read')
                out = out[:room]
            budget.expanded += len(out)
            yield member.name, out


def _squashfs_members(data: bytes, budget, gaps, where, spans):
    """Files inside squashfs images, at the start of `data` or embedded in it; each image read is added to `spans`."""
    at, images = data.find(squashfs_reader.MAGIC), 0
    while at != -1:
        if squashfs_reader.looks_like(data, at):
            images += 1
            if images > MAX_EMBEDDED // 8:
                gaps.append(f'{where}: more than {MAX_EMBEDDED // 8} squashfs images; the rest were not read')
                return
            label = '' if at == 0 else f'squashfs@{at}:'
            try:
                image = squashfs_reader.Image(data, at, limit=min(MAX_LAYER_BYTES, MAX_EXPANDED_BYTES - budget.expanded))
            except squashfs_reader.SquashfsError as exc:
                gaps.append(f'{where}: a squashfs image at {at} was not read ({exc})')
            else:
                spans.append((at, at + image.bytes_used))
                budget.expanded += image.metadata_read

                def room():
                    return min(MAX_LAYER_BYTES, MAX_EXPANDED_BYTES - budget.expanded)

                for path, out in image.files(max_files=MAX_MEMBERS, room=room, gaps=gaps, where=where):
                    budget.expanded += len(out)
                    yield f'{label}/{path}', out
                at = max(at + 1, at + image.bytes_used)
                at = data.find(squashfs_reader.MAGIC, at)
                continue
        at = data.find(squashfs_reader.MAGIC, at + 1)


def _members(data: bytes, budget, gaps, where, spans=None):
    """Regular files inside a zip or tar archive or squashfs images: (name, bytes)."""
    if spans is not None:
        yield from _squashfs_members(data, budget, gaps, where, spans)
    sources = _zip_sources(data, gaps, where)
    if sources:
        for source in sources:
            yield from _zip_members(source, budget, gaps, where)
        return
    if len(data) > 262 and data[257:262] == b'ustar':
        yield from _tar_members(data, budget, gaps, where)


def _walk(data: bytes, chain: tuple[str, ...], depth: int, budget, gaps, run_key, out):
    where = ' > '.join(chain)
    for offset, key in keys_in(data, run_key, gaps, where):
        out.append((chain, offset, key))
    if depth >= MAX_DEPTH:
        if (b'PK\x03\x04' in data or squashfs_reader.MAGIC in data or data[:3] == _GZIP or data[:6] == _XZ
                or data[257:262] == b'ustar'):
            gaps.append(f'{where}: nested deeper than {MAX_DEPTH} layers; not opened')
        return
    spans: list[tuple[int, int]] = []
    for name, inner in _members(data, budget, gaps, where, spans):
        _walk(inner, chain + (name,), depth + 1, budget, gaps, run_key, out)
    for label, inner in _streams(data, budget, gaps, where, spans):
        _walk(inner, chain + (label,), depth + 1, budget, gaps, run_key, out)


# ------------------------------------------------------------------ files and findings

def _files(paths, gaps: list[str]) -> list[Path]:
    found: list[Path] = []

    def unreadable(error: OSError):
        # A folder that cannot be listed is part of the scan that was not done: say so.
        gaps.append(f'{error.filename}: folder not listed ({error.strerror}); its files were not read')

    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            for folder, dirs, names in os.walk(path, followlinks=False, onerror=unreadable):
                dirs.sort()
                for name in sorted(names):
                    candidate = Path(folder) / name
                    if candidate.is_file() and not candidate.is_symlink():
                        found.append(candidate)
        elif path.is_file():
            found.append(path)
        else:
            raise FirmwareKeyError(f'{path}: no such file or folder')
        if len(found) > MAX_FILES:
            raise FirmwareKeyError(f'more than {MAX_FILES} files named; name fewer at a time')
    return found


def _read(path: Path, gaps: list[str]) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except OSError as exc:
        gaps.append(f'{path}: not read ({exc.strerror})')
        return None
    with os.fdopen(fd, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            gaps.append(f'{path}: not a regular file')
            return None
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        gaps.append(f'{path}: larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB; its first part was read')
        data = data[:MAX_FILE_BYTES]
    return data


def _finding(rule, detail, **extra):
    severity, techniques, summary = RULES[rule]
    if rule == 'FIRMWARE_PRIVATE_KEY' and extra.get('encrypted'):
        severity = 'MEDIUM'
    return dict(rule_id=rule, severity=severity, techniques=techniques, summary=summary, detail=detail, **extra)


def scan(paths) -> dict[str, object]:
    """Read every named file (folders are walked) and report private keys, shared keys and weak keys."""
    run_key = secrets.token_bytes(32)
    gaps: list[str] = []
    images, located = [], []
    for path in _files(paths, gaps):
        data = _read(path, gaps)
        if data is None:
            continue
        digest = hashlib.sha256(data).hexdigest()
        budget = _Budget()
        out: list = []
        _walk(data, (str(path),), 0, budget, gaps, run_key, out)
        images.append(dict(path=str(path), sha256=digest, bytes=len(data), expanded_bytes=budget.expanded,
                           keys=len({key['fingerprint'] for _chain, _offset, key in out})))
        for chain, offset, key in out:
            located.append((str(path), digest, ' > '.join(chain), offset, key))
    by_key = defaultdict(list)
    for path, digest, where, offset, key in located:
        by_key[key['fingerprint']].append((path, digest, where, offset, key))
    findings = []
    for fingerprint, places in sorted(by_key.items()):
        key = places[0][4]
        shown = {k: v for k, v in key.items() if v is not None}
        per_image = defaultdict(list)
        seen_as = {}
        for path, digest, where, offset, found in places:
            per_image[(path, digest)].append((where, offset))
            seen_as.setdefault((path, digest), found)
        for image, spots in per_image.items():
            # A key seen in a layer and again in what that layer unpacks to is one place: keep the innermost.
            chains = {where for where, _offset in spots}
            per_image[image] = [f'{where} @ {offset}' for where, offset in spots
                                if not any(other != where and other.startswith(where + ' > ') for other in chains)]
        for (path, digest), wheres in sorted(per_image.items()):
            # Each file's finding says how the key was stored there (an OpenSSH file keeps its ssh fingerprint).
            here = {k: v for k, v in seen_as[(path, digest)].items() if v is not None}
            findings.append(_finding('FIRMWARE_PRIVATE_KEY', f'{here["kind"]} private key {fingerprint} in {path}'
                                     + (f' ({len(wheres)} places)' if len(wheres) > 1 else ''),
                                     file=path, locations=wheres[:20], **here))
        if key['kind'] == 'RSA' and key['bits'] < WEAK_RSA_BITS:
            findings.append(_finding('FIRMWARE_WEAK_KEY', f'RSA-{key["bits"]} private key {fingerprint}',
                                     files=sorted(path for path, _digest in per_image), **shown))
        contents = {digest for _path, digest in per_image}
        if len(contents) > 1:
            files = sorted(path for path, _digest in per_image)
            findings.append(_finding('FIRMWARE_KEY_REUSED', f'{shown["kind"]} private key {fingerprint} is in '
                                     f'{len(contents)} different files', files=files, **shown))
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['rule_id'], f['detail']))
    return dict(schema=SCHEMA, files=len(images), images=images, findings=findings, gaps=gaps,
                note='Key bytes are never shown. RSA keys are confirmed by p * q = n. Keys with no structure '
                     '(raw numbers, vendor-encrypted records) and unopened formats (UBI, JFFS2, squashfs with lzo, lz4 or '
                     'zstd) are not seen: '
                     'a clean result covers only what was read.',
                network_access_performed=False)
