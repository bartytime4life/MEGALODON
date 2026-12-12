"""Offline domain boundaries from a digest-pinned Public Suffix List, including PRIVATE rules.

Grouping is not domain validation, ownership, authorization or a reputation verdict.
"""
from dataclasses import dataclass
from functools import lru_cache
import hashlib
from importlib import resources
import json
import re
import unicodedata

VERSION = '2026-12-02_10-00-59_UTC'
COMMIT = 'bbe3e322e3f50c1dac7c7c9cff740fe2a319467f'
SHA256 = '37a3594101a4be044f222a47643b451ec6453cc511264fd58f145e1a9746657d'
SOURCE = 'https://publicsuffix.org/list/public_suffix_list.dat'
MAX_BYTES = 2 * 1024 * 1024
MAX_RULES = 40000
_LABEL = re.compile(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?')


class PublicSuffixError(ValueError):
    """The packaged boundary data could not be qualified; never fall back to two labels."""


class InvalidDomain(ValueError):
    pass


def normalize(name):
    """Canonical ASCII DNS spelling; reject lossy Unicode mappings instead of merging identities.

    Capture already supplies ASCII names. Non-ASCII helper input uses the standard
    library IDNA codec only if its round trip preserves the NFC lowercase labels.
    This is a conservative subset, not full UTS #46 / IDNA2008 validation.
    """
    if not isinstance(name, str) or not 0 < len(name) <= 254:
        raise InvalidDomain('invalid domain name')
    # A character that lowercases to ASCII (U+212A KELVIN SIGN to "k") would merge two spellings into one.
    if any(not ch.isascii() and ch.lower().isascii() for ch in name):
        raise InvalidDomain('unsupported lossy Unicode mapping')
    name = unicodedata.normalize('NFC', name.lower())
    if name.endswith('.'):
        name = name[:-1]
    labels = []
    for raw_label in name.split('.'):
        label = raw_label
        if not label.isascii():
            try:
                encoded = label.encode('idna').decode('ascii')
                if encoded.encode('ascii').decode('idna') != label:
                    raise InvalidDomain('unsupported lossy IDNA mapping')
                label = encoded
            except UnicodeError:
                raise InvalidDomain('invalid international domain name') from None
        if not _LABEL.fullmatch(label):
            raise InvalidDomain('invalid DNS label')
        labels.append(label)
    shown = '.'.join(labels)
    if len(shown) > 253:
        raise InvalidDomain('domain name is too long')
    return shown


@dataclass(frozen=True)
class PublicSuffixList:
    exact: frozenset
    wildcard: frozenset
    exceptions: frozenset
    icann_rules: int
    private_rules: int

    def registrable_domain(self, name):
        labels = normalize(name).split('.')
        suffix = 1                         # the PSL's implicit wildcard for an unmatched suffix
        for i in range(len(labels)):
            candidate = '.'.join(labels[i:])
            if candidate in self.exceptions:
                suffix = len(labels) - i - 1
                break
            if candidate in self.exact:
                suffix = max(suffix, len(labels) - i)
            if i and candidate in self.wildcard:
                suffix = max(suffix, len(labels) - i + 1)
        return '.'.join(labels[-suffix - 1:]) if len(labels) > suffix else None


def parse(raw):
    """Parse a finite UTF-8 PSL with its two explicit sections. Used by the pinned loader and pure tests."""
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        raise PublicSuffixError('public suffix data exceeds its byte limit')
    try:
        lines = raw.decode('utf-8').splitlines()
    except UnicodeError:
        raise PublicSuffixError('public suffix data is not UTF-8') from None
    sets = {'exact': set(), 'wildcard': set(), 'exceptions': set()}
    counts = {'ICANN': 0, 'PRIVATE': 0}
    markers = ['// ===BEGIN ICANN DOMAINS===', '// ===END ICANN DOMAINS===',
               '// ===BEGIN PRIVATE DOMAINS===', '// ===END PRIVATE DOMAINS===']
    marker, section = 0, None
    for raw_line in lines:
        line = raw_line.strip()
        if line in markers:
            if marker >= len(markers) or line != markers[marker]:
                raise PublicSuffixError('public suffix sections are invalid')
            section = ('ICANN' if marker == 0 else 'PRIVATE') if marker % 2 == 0 else None
            marker += 1
            continue
        if not line or line.startswith('//'):
            continue
        if section is None:
            raise PublicSuffixError('public suffix rule is outside its section')
        token = line.split()[0]
        kind = 'exceptions' if token.startswith('!') else 'wildcard' if token.startswith('*.') else 'exact'
        rule = token[1:] if kind == 'exceptions' else token[2:] if kind == 'wildcard' else token
        try:
            canonical = normalize(rule)
            if '_' in canonical or rule.endswith('.') or (kind == 'exceptions' and '.' not in canonical):
                raise InvalidDomain('invalid public suffix rule')
        except InvalidDomain:
            raise PublicSuffixError('public suffix rule is invalid') from None
        if canonical in sets[kind]:
            raise PublicSuffixError('duplicate public suffix rule')
        sets[kind].add(canonical)
        counts[section] += 1
        if sum(counts.values()) > MAX_RULES:
            raise PublicSuffixError('public suffix data exceeds its rule limit')
    if marker != 4 or not all(counts.values()):
        raise PublicSuffixError('public suffix data is incomplete')
    for rule in sets['exceptions']:
        if rule.split('.', 1)[1] not in sets['wildcard']:
            raise PublicSuffixError('public suffix exception has no wildcard')
    return PublicSuffixList(*(frozenset(sets[k]) for k in ('exact', 'wildcard', 'exceptions')),
                            counts['ICANN'], counts['PRIVATE'])


def _read(name, limit):
    try:
        with resources.files('megalodon.reference').joinpath('psl-v1', name).open('rb') as stream:
            raw = stream.read(limit + 1)
    except (OSError, ModuleNotFoundError):
        raise PublicSuffixError('packaged public suffix snapshot is missing or unreadable') from None
    if len(raw) > limit:
        raise PublicSuffixError('packaged public suffix resource exceeds its byte limit')
    return raw


@lru_cache(maxsize=1)
def load():
    """Validate one packaged snapshot, then retain the immutable parsed value. No network or owner writes."""
    raw = _read('public_suffix_list.dat', MAX_BYTES)
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise PublicSuffixError('packaged public suffix snapshot failed its digest check')
    try:
        metadata = json.loads(_read('metadata.json', 4096))
    except (ValueError, UnicodeError):
        raise PublicSuffixError('packaged public suffix metadata is invalid') from None
    expected = dict(source=SOURCE, version=VERSION, commit=COMMIT, sha256=SHA256,
                    bytes=348264, icann_rules=6953, private_rules=3583, license='MPL-2.0')
    if metadata != expected:
        raise PublicSuffixError('packaged public suffix metadata does not match the pinned profile')
    parsed = parse(raw)
    if (len(raw), parsed.icann_rules, parsed.private_rules) != (metadata['bytes'], metadata['icann_rules'],
                                                             metadata['private_rules']):
        raise PublicSuffixError('packaged public suffix counts do not match the pinned profile')
    return parsed


def registrable_domain(name):
    return load().registrable_domain(name)


def provenance():
    load()
    return dict(public_suffix_version=VERSION, public_suffix_sha256=SHA256)
