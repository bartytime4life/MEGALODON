"""Web addresses an Android app's code holds, read from the string table of its classes*.dex files.

A DEX file lists every string its code uses once, in `string_ids`: each entry is the offset of a
`string_data_item`, a ULEB128 length in UTF-16 units and then the text in Modified UTF-8, ended by a zero byte
(dex-format, "string_id_item" and "string_data_item"). Only that table is read: no code is decoded, run or
followed, and a string is only text that the app *may* use.

Everything in the file is untrusted: offsets are bounds-checked, counts are capped, and a damaged file is a
DexError for that file only.
"""
from __future__ import annotations

import ipaddress
import re
import struct
import urllib.parse

from . import public_suffix

MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_STRINGS = 500_000
MAX_STRING_BYTES = 4096
MAX_HOSTS = 200
MAGIC = re.compile(rb'dex\n0[0-9]{2}\0')
URL = re.compile(r'\bhttps?://[A-Za-z0-9._~%!$&\'()*+,;=:@\[\]-]+(?:/[^\s"\'<>\\^`{|}]*)?')
# XML namespaces, licence and schema addresses that libraries carry as text and never fetch.
NAMESPACE_HOSTS = frozenset({
    'schemas.android.com', 'www.w3.org', 'ns.adobe.com', 'xmlpull.org', 'www.apache.org', 'apache.org',
    'xml.org', 'www.xml.org', 'purl.org', 'schemas.xmlsoap.org', 'schemas.microsoft.com', 'json-schema.org',
    'www.opengis.net', 'xmlns.com', 'java.sun.com', 'xml.apache.org', 'www.gnu.org', 'opensource.org',
    'www.example.com', 'example.com', 'localhost',
})


class DexError(ValueError):
    pass


def _uleb128(data, at):
    value, shift = 0, 0
    for index in range(5):
        if at + index >= len(data):
            raise DexError('a string length runs past the end of the file')
        byte = data[at + index]
        value |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return value, at + index + 1
        shift += 7
    raise DexError('a string length is longer than five bytes')


def strings(data):
    """Every string in one DEX file's string table, in table order (text past MAX_STRING_BYTES is cut)."""
    if len(data) < 0x70 or not MAGIC.fullmatch(data[:8]):
        raise DexError('not a DEX file')
    if len(data) > MAX_DEX_BYTES:
        raise DexError(f'larger than {MAX_DEX_BYTES // 1024 ** 2} MiB')
    endian, = struct.unpack_from('<I', data, 0x28)
    if endian != 0x12345678:
        raise DexError('not a little-endian DEX file')
    count, offset = struct.unpack_from('<II', data, 0x38)
    if count > MAX_STRINGS:
        raise DexError(f'more than {MAX_STRINGS} strings')
    if count and (offset < 0x70 or offset + 4 * count > len(data)):
        raise DexError('the string table lies outside the file')
    out = []
    for item in struct.unpack_from(f'<{count}I', data, offset) if count else ():
        if item >= len(data):
            raise DexError('a string lies outside the file')
        _length, start = _uleb128(data, item)
        end = data.find(b'\0', start, start + MAX_STRING_BYTES + 1)
        raw = data[start:end if end >= 0 else min(len(data), start + MAX_STRING_BYTES)]
        # Modified UTF-8 differs from UTF-8 only for NUL and characters past U+FFFF: web addresses are ASCII.
        out.append(raw.decode('utf-8', 'replace'))
    return out


def _host(url):
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None, None
    if not host or len(host) > 253:
        return None, None
    return parts.scheme, host.lower().rstrip('.')


def _local(host):
    return (host in NAMESPACE_HOSTS or host.endswith(('.local', '.localhost', '.invalid', '.test', '.example'))
            or host.startswith(('127.', '10.0.2.')) or host in ('0.0.0.0', '::1', '[::1]') or not _on_the_web(host))


def _on_the_web(host):
    """Whether a host could be on the internet: an address, or a name whose last label is a top-level domain in the
    bundled public suffix list. Java feature names written as URLs (http://javax.xml.transform.dom.DOMSource/feature)
    end in a class name, not a TLD. If the list cannot be read, every name counts."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    try:
        suffixes = public_suffix.load()
    except public_suffix.PublicSuffixError:
        return True
    return host.rsplit('.', 1)[-1] in suffixes.exact


def endpoints(texts):
    """{'https': [hosts], 'http': [hosts], 'urls_found': n}: hosts the strings name in web addresses, sorted,
    namespace and local hosts left out, each list at most MAX_HOSTS (with `more` counting the rest)."""
    found = {'https': set(), 'http': set()}
    total = 0
    for text in texts:
        if 'http' not in text:
            continue
        for match in URL.finditer(text):
            scheme, host = _host(match.group(0))
            if host is None:
                continue
            total += 1
            if not _local(host):
                found[scheme].add(host)
    out = dict(urls_found=total)
    for scheme in ('https', 'http'):
        hosts = sorted(found[scheme])
        out[scheme] = hosts[:MAX_HOSTS]
        out[f'{scheme}_more'] = max(0, len(hosts) - MAX_HOSTS)
    return out
