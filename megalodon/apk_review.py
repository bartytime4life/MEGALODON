"""APK review: offline checks of an Android app file for settings that expose a household phone's data.

Phones in the house run apps from many places: side-loaded installers, a relative's build, a "mod" from a forum.
`megalodon apk check FILE.apk` opens the file as an archive and reads, without installing or running anything:

* the binary AndroidManifest.xml: package, version, SDK levels, permissions, and each component's exported state;
* the signature data: which signing schemes are present (v1 JAR files, the v2/v3 APK Signing Block) and whether
  the certificate is the Android SDK's public debug certificate (subject CN=Android Debug), which anyone can sign
  with, so an update signed by anyone else could replace the app.

It reports:

* ``APK_DEBUG_SIGNED`` (HIGH): signed with the SDK debug certificate;
* ``APK_DEBUGGABLE`` (HIGH): ``android:debuggable`` is true, so anything with USB debugging can run code as the
  app and read its data;
* ``APK_EXPORTED_PROVIDER`` (HIGH): a content provider other apps can query, with no permission guarding it;
* ``APK_EXPORTED_SERVICE`` / ``APK_EXPORTED_RECEIVER`` (MEDIUM): a service or broadcast receiver other apps can
  start, with no permission guarding it (activities, which apps export to be opened, are listed, not found);
* ``APK_ALLOW_BACKUP`` (MEDIUM when set, LOW when left to its default of true): the app's data can be copied out
  by backup;
* ``APK_CLEARTEXT_TRAFFIC`` (LOW): unencrypted HTTP is allowed;
* ``APK_UNSIGNED`` (MEDIUM): no signature data at all;
* ``APK_TRUSTS_USER_CA`` (MEDIUM): the network security configuration trusts user-installed certificates;
* ``APK_FILEPROVIDER_BROAD`` (MEDIUM, LOW for shared storage): a FileProvider reaches past one folder;
* ``APK_WEAK_PERMISSION`` (MEDIUM): an exported part guarded by a permission declared at level "normal";
* ``APK_FOREIGN_TASK_AFFINITY`` (LOW, MEDIUM with task reparenting): a screen claims another app's task;
* ``APK_TEST_ONLY`` (LOW) and ``APK_EMBEDDED_SECRET`` (MEDIUM, kinds and counts only).

resources.arsc is read only to find the compiled XML files the manifest points to (the network security
configuration, FileProvider paths). What it cannot read is a gap: a value given as a resource reference, a file
the table does not lead to, or a manifest it cannot parse. Signatures are not verified: the check reads which
certificate is named, not whether the signature over the file is valid. Nothing is installed, run or sent. The
second pass follows what ARTEX's android package reads (AGPL-3.0; only the behaviour was taken).
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import struct
import zipfile
import zlib

from . import dex_strings, exposed_secrets

SCHEMA = 'megalodon-apk-review-v1'
SECRET_KINDS = ('private key', 'encrypted private key') + tuple(
    kind for kind, _pattern in exposed_secrets.TOKENS if kind not in exposed_secrets.LOOSE)
MAX_APK_BYTES = 2 * 1024 * 1024 * 1024
MAX_ENTRIES = 200_000
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_SIGNATURE_BYTES = 4 * 1024 * 1024
MAX_SIGNING_BLOCK = 64 * 1024 * 1024
MAX_STRINGS = 200_000
MAX_ELEMENTS = 100_000
ANDROID_NS = 'http://schemas.android.com/apk/res/android'
# android.R.attr resource IDs: names can be stripped from an obfuscated manifest, the IDs cannot.
ATTRIBUTE_IDS = {0x01010003: 'name', 0x01010006: 'permission', 0x01010007: 'readPermission',
                 0x01010008: 'writePermission', 0x01010010: 'exported', 0x0101000f: 'debuggable',
                 0x0101001b: 'grantUriPermissions', 0x01010280: 'allowBackup', 0x0101020c: 'minSdkVersion',
                 0x01010270: 'targetSdkVersion', 0x010104ec: 'usesCleartextTraffic',
                 0x01010527: 'networkSecurityConfig', 0x0101021b: 'versionCode', 0x0101021c: 'versionName',
                 0x01010018: 'authorities', 0x0101000e: 'enabled', 0x01010009: 'protectionLevel',
                 0x01010012: 'taskAffinity', 0x0101001d: 'launchMode', 0x01010024: 'value', 0x01010025: 'resource',
                 0x01010204: 'allowTaskReparenting', 0x01010272: 'testOnly'}
COMPONENTS = ('activity', 'activity-alias', 'service', 'receiver', 'provider')
# The SDK debug keystore's certificate subject: DER for the attribute CN=Android Debug.
DEBUG_SUBJECT = bytes.fromhex('0603550403') + b'\x0c\x0dAndroid Debug'
DEBUG_SUBJECT_PRINTABLE = bytes.fromhex('0603550403') + b'\x13\x0dAndroid Debug'
SIGNING_BLOCK_MAGIC = b'APK Sig Block 42'
SCHEMES = {0x7109871a: 'v2', 0xf05368c0: 'v3', 0x1b93ad61: 'v3.1'}
DANGEROUS = frozenset({
    'READ_CONTACTS', 'WRITE_CONTACTS', 'READ_CALL_LOG', 'WRITE_CALL_LOG', 'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS',
    'READ_PHONE_STATE', 'CALL_PHONE', 'RECORD_AUDIO', 'CAMERA', 'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION',
    'ACCESS_BACKGROUND_LOCATION', 'READ_EXTERNAL_STORAGE', 'WRITE_EXTERNAL_STORAGE', 'READ_MEDIA_IMAGES',
    'READ_MEDIA_VIDEO', 'READ_MEDIA_AUDIO', 'BODY_SENSORS', 'GET_ACCOUNTS', 'READ_CALENDAR', 'WRITE_CALENDAR',
    'BIND_ACCESSIBILITY_SERVICE', 'BIND_DEVICE_ADMIN', 'REQUEST_INSTALL_PACKAGES', 'SYSTEM_ALERT_WINDOW',
    'MANAGE_EXTERNAL_STORAGE', 'QUERY_ALL_PACKAGES', 'BIND_NOTIFICATION_LISTENER_SERVICE'})

RULES = {
    'APK_DEBUG_SIGNED': ('MEDIUM', [], 'The app is signed with an Android SDK debug certificate (CN=Android Debug): '
                                       'it is a development build, not a release. Debug keys use a well-known '
                                       'keystore password and are often shared between build machines, so the '
                                       'signer is weakly protected.'),
    'APK_DEBUGGABLE': ('HIGH', [], 'The app is marked debuggable: with USB debugging on, a connected computer or '
                                   'app can run code as this app and read its private data.'),
    'APK_EXPORTED_PROVIDER': ('HIGH', [], 'A content provider is open to every other app on the phone with no '
                                          'permission guarding it: they may read or change the data it serves.'),
    'APK_EXPORTED_SERVICE': ('MEDIUM', [], 'A service any other app can start or bind to, with no permission '
                                           'guarding it.'),
    'APK_EXPORTED_RECEIVER': ('MEDIUM', [], 'A broadcast receiver any other app can send to, with no permission '
                                            'guarding it.'),
    'APK_ALLOW_BACKUP': ('MEDIUM', [], 'The app\'s private data can be copied out through backup, including to a '
                                       'computer over USB on older Android versions.'),
    'APK_CLEARTEXT_TRAFFIC': ('LOW', [], 'The app may send and receive unencrypted HTTP, which anyone on the same '
                                         'network can read or change.'),
    'APK_UNSIGNED': ('MEDIUM', [], 'The file carries no signature data: Android will not install it as it is, and '
                                   'where it came from cannot be told.'),
    'APK_CLEARTEXT_ENDPOINT': ('LOW', [], 'The app\'s code names plain http:// addresses: what it sends there '
                                         'crosses the network unencrypted, if the app uses them and the network '
                                         'security rules allow it.'),
    'APK_TRUSTS_USER_CA': ('MEDIUM', ['T1557'], 'The app trusts certificates that the phone\'s user installed. '
                                                'Whoever gets a certificate added to the phone (a "monitoring" '
                                                'profile, a network that asks for one) can read and change its '
                                                'encrypted traffic.'),
    'APK_FILEPROVIDER_BROAD': ('MEDIUM', [], 'The app\'s file sharing (a FileProvider) is set up to hand out files '
                                             'from far more of the phone than one folder: a link it is tricked into '
                                             'granting can reach other files.'),
    'APK_WEAK_PERMISSION': ('MEDIUM', [], 'A part other apps can reach is guarded only by a permission this app '
                                          'declares at protection level "normal": any app that asks for it gets it '
                                          'at install, without the user being asked.'),
    'APK_FOREIGN_TASK_AFFINITY': ('LOW', [], 'A screen of this app claims another app\'s task: it can appear in '
                                             'that app\'s place when the user switches to it, the way StrandHogg '
                                             'malware shows a fake login. Some apps from one maker share tasks '
                                             'on purpose.'),
    'APK_TEST_ONLY': ('LOW', [], 'The app is a test build (android:testOnly): it is not meant to be installed '
                                 'outside development, and Android installs it only when told to accept test '
                                 'packages.'),
    'APK_EMBEDDED_SECRET': ('MEDIUM', [], 'The app\'s code holds what looks like a private key or an access token: '
                                          'anyone with the file can read it out and use it.'),
}
MAX_RESOURCES_BYTES = 64 * 1024 * 1024
MAX_RESOURCE_ENTRIES = 1_000_000
MAX_XML_RESOURCE_BYTES = 1024 * 1024
FILE_PROVIDER_PATHS = frozenset({'android.support.FILE_PROVIDER_PATHS', 'androidx.core.content.FILE_PROVIDER_PATHS'})
SHOWN_DOMAINS = 10
MAX_DEX_FILES = 64
DEX_NAME = re.compile(r'classes[0-9]*\.dex')


class ApkError(ValueError):
    pass


def _finding(rule, subject, detail, severity=None, **extra):
    default, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity or default, techniques=list(techniques), subject=subject,
                detail=detail, summary=summary, **extra)


# ------------------------------------------------------------------ binary XML

def _string_pool(data, at):
    kind, header, size = struct.unpack_from('<HHI', data, at)
    if kind != 0x0001 or size < 28 or at + size > len(data):
        raise ApkError('a string pool is malformed')
    count, _styles, flags, strings_start, _styles_start = struct.unpack_from('<IIIII', data, at + 8)
    if count > MAX_STRINGS or at + header + 4 * count > at + size:
        raise ApkError('a string pool is malformed')
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f'<{count}I', data, at + header)
    base = at + strings_start
    strings = []
    for offset in offsets:
        position = base + offset
        try:
            if utf8:
                position += 2 if data[position] & 0x80 else 1           # length in characters
                length = data[position]
                if length & 0x80:
                    length = ((length & 0x7F) << 8) | data[position + 1]
                    position += 1
                position += 1
                strings.append(data[position:position + length].decode('utf-8', 'replace'))
            else:
                length = struct.unpack_from('<H', data, position)[0]
                if length & 0x8000:
                    length = ((length & 0x7FFF) << 16) | struct.unpack_from('<H', data, position + 2)[0]
                    position += 2
                position += 2
                strings.append(data[position:position + 2 * length].decode('utf-16-le', 'replace'))
        except (IndexError, struct.error):
            raise ApkError('a string runs past its string pool') from None
    return strings, at + size


def parse_manifest(data):
    """[(depth, tag, {attribute: value})] for each element of a binary AndroidManifest.xml.

    A value is a bool, an int, a str, or ('reference', 0xID) for a resource the manifest only points to."""
    elements = parse_xml(data, 'manifest')
    if not elements or elements[0][1] != 'manifest':
        raise ApkError('the manifest has no <manifest> element')
    return elements


def parse_xml(data, what='file'):
    """[(depth, tag, {attribute: value})] for each element of a compiled (binary) Android XML file. An element's
    text, such as a domain name in a network security configuration, is kept under the key '#text'."""
    if len(data) < 8:
        raise ApkError(f'the {what} is empty')
    kind, header, size = struct.unpack_from('<HHI', data, 0)
    if kind != 0x0003 or size < 8:
        raise ApkError(f'the {what} is not binary Android XML (it may be plain text or protected)')
    if size > len(data):
        raise ApkError(f'the {what} is truncated')
    at, strings, resource_ids, elements, depth = header, [], [], [], 0
    try:
        while at + 8 <= size:
            kind, header, chunk = struct.unpack_from('<HHI', data, at)
            if chunk < 8 or at + chunk > size:
                raise ApkError(f'a {what} chunk runs past the end of the file')
            if kind == 0x0001:
                strings, _ = _string_pool(data, at)
            elif kind == 0x0180:
                resource_ids = list(struct.unpack_from(f'<{(chunk - header) // 4}I', data, at + header))
            elif kind == 0x0102:
                if len(elements) >= MAX_ELEMENTS:
                    raise ApkError(f'the {what} has more than {MAX_ELEMENTS} elements')
                _ns, name, attr_start, attr_size, attr_count = struct.unpack_from('<IIHHH', data, at + 16)
                # Each attribute is 20 bytes and every one lies inside its element's chunk. Without this, a
                # 36-byte element claiming 65,535 zero-width attributes made the loop below re-read one record
                # 65,535 times: a few KiB of manifest held the check for seconds, 8 MiB for over half an hour.
                if attr_count and (attr_size < 20 or 16 + attr_start + attr_count * attr_size > chunk):
                    raise ApkError(f'a {what} element claims attributes outside itself')
                attributes = {}
                for index in range(attr_count):
                    base = at + 16 + attr_start + index * attr_size
                    a_ns, a_name, raw, _vsize, _res0, vtype, value = struct.unpack_from('<IIIHBBI', data, base)
                    key = ATTRIBUTE_IDS.get(resource_ids[a_name]) if a_name < len(resource_ids) else None
                    if key is None:
                        key = strings[a_name] if a_name < len(strings) else f'#{a_name}'
                        if a_ns < len(strings) and strings[a_ns] != ANDROID_NS:
                            key = key if not strings[a_ns] else f'{{{strings[a_ns]}}}{key}'
                    if vtype == 0x12:
                        attributes[key] = value != 0
                    elif vtype in (0x10, 0x11):
                        attributes[key] = value
                    elif vtype == 0x03:
                        attributes[key] = strings[value] if value < len(strings) else ''
                    elif vtype == 0x01:
                        attributes[key] = ('reference', value)
                    else:
                        attributes[key] = strings[raw] if raw < len(strings) else value
                elements.append((depth, strings[name] if name < len(strings) else '', attributes))
                depth += 1
            elif kind == 0x0103:
                depth = max(0, depth - 1)
            elif kind == 0x0104 and elements:
                # Text inside an element: the string index follows the 16-byte node header.
                text = struct.unpack_from('<I', data, at + 16)[0]
                if text < len(strings):
                    elements[-1][2]['#text'] = elements[-1][2].get('#text', '') + strings[text]
            at += chunk
    except struct.error:
        raise ApkError(f'the {what} is truncated') from None
    return elements


# ------------------------------------------------------------------ resources.arsc

def resource_strings(data):
    """{resource ID: string} for every resource whose value (in the first configuration that has it) is a string,
    from a compiled resource table (resources.arsc). A file resource such as @xml/network_security_config is a
    string: the path of the compiled file in the archive, res/xml/network_security_config.xml or a shortened name.
    Values of other types (numbers, colours, styles) are left out."""
    if len(data) < 12:
        raise ApkError('the resource table is empty')
    kind, header, size, _packages = struct.unpack_from('<HHII', data, 0)
    if kind != 0x0002 or header < 12 or size > len(data):
        raise ApkError('the resource table is not a compiled Android resource table')
    found, values, at = {}, [], header
    try:
        while at + 8 <= size:
            kind, chunk_header, chunk = struct.unpack_from('<HHI', data, at)
            if chunk < 8 or at + chunk > size:
                raise ApkError('a resource table chunk runs past the end of the file')
            if kind == 0x0001 and not values:
                values, _ = _string_pool(data, at)
            elif kind == 0x0200:
                _package(data, at, chunk_header, chunk, values, found)
            at += chunk
    except struct.error:
        raise ApkError('the resource table is truncated') from None
    return found


def _package(data, start, header, size, values, found):
    package = struct.unpack_from('<I', data, start + 8)[0] & 0xFF
    at = start + header
    while at + 8 <= start + size:
        kind, chunk_header, chunk = struct.unpack_from('<HHI', data, at)
        if chunk < 8 or at + chunk > start + size:
            raise ApkError('a resource package chunk runs past its package')
        if kind == 0x0201:
            type_id, flags = struct.unpack_from('<BB', data, at + 8)
            count, entries_start = struct.unpack_from('<II', data, at + 12)
            width = 2 if flags & 0x02 and not flags & 0x01 else 4
            # The offsets table lies inside the type chunk: a count it cannot hold is refused before the loop.
            if count > MAX_RESOURCE_ENTRIES or chunk_header > chunk or chunk_header + width * count > chunk:
                raise ApkError('a resource type claims more entries than it holds')
            offsets = at + chunk_header
            for index in range(count):
                if flags & 0x01:                                    # sparse: (entry index, offset / 4) pairs
                    entry, offset = struct.unpack_from('<HH', data, offsets + 4 * index)
                    offset *= 4
                elif flags & 0x02:                                  # 16-bit offsets, in units of 4 bytes
                    entry, offset = index, struct.unpack_from('<H', data, offsets + 2 * index)[0]
                    if offset == 0xFFFF:
                        continue
                    offset *= 4
                else:
                    entry, offset = index, struct.unpack_from('<I', data, offsets + 4 * index)[0]
                    if offset == 0xFFFFFFFF:
                        continue
                position = at + entries_start + offset
                if position + 8 > at + chunk:
                    raise ApkError('a resource entry lies outside its type')
                entry_size, entry_flags = struct.unpack_from('<HH', data, position)
                if entry_flags & 0x08:                              # compact: key, flags (type in the high byte), data
                    value_type, value = entry_flags >> 8, struct.unpack_from('<I', data, position + 4)[0]
                elif entry_flags & 0x01:                            # a style or other bag: not a single value
                    continue
                else:
                    if position + entry_size + 8 > at + chunk:
                        raise ApkError('a resource value lies outside its type')
                    value_type, value = struct.unpack_from('<xxxBI', data, position + entry_size)
                ident = (package << 24) | (type_id << 16) | entry
                if value_type == 0x03 and value < len(values) and ident not in found:
                    if len(found) >= MAX_RESOURCE_ENTRIES:
                        raise ApkError('the resource table has too many entries')
                    found[ident] = values[value]
        at += chunk


# ------------------------------------------------------------------ signatures

def signing_block_schemes(handle, size, central_directory):
    """Signing schemes in the APK Signing Block just before the central directory, and its bytes."""
    if central_directory < 32:
        return [], b''
    handle.seek(central_directory - 24)
    tail = handle.read(24)
    if tail[8:] != SIGNING_BLOCK_MAGIC:
        return [], b''
    block_size = struct.unpack_from('<Q', tail, 0)[0]
    start = central_directory - block_size - 8
    if block_size > MAX_SIGNING_BLOCK or start < 0:
        raise ApkError('the APK Signing Block claims an impossible size')
    handle.seek(start)
    block = handle.read(block_size + 8)
    schemes, at = [], 8
    while at + 12 <= len(block) - 24:
        length, ident = struct.unpack_from('<QI', block, at)
        if length < 4 or at + 8 + length > len(block) - 24:
            break
        if ident in SCHEMES:
            schemes.append(SCHEMES[ident])
        at += 8 + length
    return schemes, block


def _central_directory(handle, size):
    """The central directory's offset, from the end-of-central-directory record."""
    handle.seek(max(0, size - 65557))
    tail = handle.read()
    found = tail.rfind(b'PK\x05\x06')
    if found < 0 or found + 22 > len(tail):
        raise ApkError('not a ZIP archive: no end-of-central-directory record')
    return struct.unpack_from('<I', tail, found + 16)[0]


# ------------------------------------------------------------------ the check

def _bool(value):
    return value if isinstance(value, bool) else None


def _member(archive, member):
    """One archive member's bytes; a damaged member is an ApkError, never an escape from the per-file boundary."""
    try:
        return archive.read(member)
    # OSError: a local header offset before the start of the file. ValueError (UnicodeDecodeError among them): a
    # member name flagged UTF-8 that is not.
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError, OSError, ValueError) as exc:
        raise ApkError(f'{member.filename} cannot be read from the archive: {exc}') from None


BROAD_PLACES = {'root-path': 'the whole device (root-path)',
                'external-path': 'all of shared storage (external-path with no folder)'}


def _leak_counts(texts):
    """{kind: count} of private keys and access tokens among the DEX strings. Only kinds and counts leave here."""
    found = [kind for kind, _shown, _fingerprint, _line in exposed_secrets.secrets_in('\n'.join(texts),
                                                                                        passwords=False)]
    # Keys come from the fixed list of kind names, never from the scanned text.
    counts = {name: sum(1 for kind in found if kind == name) for name in SECRET_KINDS}
    return {name: count for name, count in counts.items() if count}


def _xml_resources(archive, names, elements, gaps):
    """{resource ID: parsed elements} for the XML files the manifest points to that the checks read."""
    wanted = set()
    for _depth, tag, attributes in elements:
        ref = attributes.get('networkSecurityConfig') if tag == 'application' else (
            attributes.get('resource') if tag == 'meta-data' and attributes.get('name') in FILE_PROVIDER_PATHS
            else None)
        if isinstance(ref, tuple):
            wanted.add(ref[1])
    if not wanted:
        return {}
    table = names.get('resources.arsc')
    if table is None:
        gaps.append('the app has no resources.arsc: the files its manifest points to cannot be found')
        return {}
    if table.file_size > MAX_RESOURCES_BYTES:
        gaps.append('resources.arsc is larger than 64 MiB and was not read')
        return {}
    try:
        paths = resource_strings(_member(archive, table))
    except ApkError as exc:
        gaps.append(f'resources.arsc could not be read: {exc}')
        return {}
    documents = {}
    for ident in sorted(wanted):
        member = names.get(paths.get(ident, ''))
        if member is None or member.file_size > MAX_XML_RESOURCE_BYTES:
            continue
        try:
            documents[ident] = parse_xml(_member(archive, member), member.filename)
        except ApkError as exc:
            gaps.append(f'{member.filename} could not be read: {exc}')
    return documents


def _ancestors(elements):
    """For each element, the tags of the elements around it, outermost first."""
    stack = []
    for depth, tag, attributes in elements:
        del stack[depth:]
        yield list(stack), tag, attributes
        stack.append(tag)


def _network_config(elements):
    """(where user certificates are trusted, domains allowed cleartext, the base cleartext setting) from a network
    security configuration. Debug overrides apply only to a debuggable build, which APK_DEBUGGABLE reports."""
    user_ca, cleartext, base, domains = set(), [], None, []
    for outer, tag, attributes in _ancestors(elements):
        if 'debug-overrides' in outer or tag == 'debug-overrides':
            continue
        if tag == 'domain-config':
            domains.append(dict(names=[], cleartext=attributes.get('cleartextTrafficPermitted')))
        elif tag == 'domain' and outer and outer[-1] == 'domain-config' and domains:
            text = attributes.get('#text')
            if isinstance(text, str) and text.strip():
                domains[-1]['names'].append(text.strip()[:253])
        elif tag == 'base-config':
            base = attributes.get('cleartextTrafficPermitted')
            base = base if isinstance(base, bool) else _flag(base)
        elif tag == 'certificates' and str(attributes.get('src', '')).strip() == 'user' and 'trust-anchors' in outer:
            if 'base-config' in outer:
                user_ca.add('base')
            elif 'domain-config' in outer and domains:
                user_ca.update(domains[-1]['names'] or ['(no domain named)'])
    for entry in domains:
        if entry['cleartext'] is True or _flag(entry['cleartext']) is True:
            cleartext.extend(entry['names'])
    return sorted(user_ca), sorted(set(cleartext)), base


def _flag(value):
    return {'true': True, 'false': False}.get(value.strip().lower()) if isinstance(value, str) else None


def _domains(names):
    names = [n for n in names if n != 'base']
    shown = ', '.join(names[:SHOWN_DOMAINS])
    return shown + (f' and {len(names) - SHOWN_DOMAINS} more' if len(names) > SHOWN_DOMAINS else '')


def _broad_paths(elements):
    """The FileProvider path kinds that reach past one folder: root-path, or external-path naming no folder."""
    broad = []
    for _depth, tag, attributes in elements:
        folder = attributes.get('path')
        whole = folder is None or (isinstance(folder, str) and folder.strip() in ('', '.', '/', './'))
        if tag == 'root-path' or (tag == 'external-path' and whole):
            if tag not in broad:
                broad.append(tag)
    return broad


def _foreign(affinity, package):
    """Whether a task affinity names another app: dotted, and neither this package nor a name under it. An empty
    affinity (no task) or a bare name is not."""
    if not isinstance(affinity, str) or '.' not in affinity or not isinstance(package, str):
        return False
    return affinity != package and not affinity.startswith((package + '.', package + ':'))


def check(path):
    path = Path(path).expanduser()
    gaps = []
    try:
        size = os.stat(path).st_size
    except OSError as exc:
        raise ApkError(f'{path} cannot be read: {exc.strerror}') from None
    if size > MAX_APK_BYTES:
        raise ApkError(f'{path} is larger than {MAX_APK_BYTES // 1024 ** 3} GiB')
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
        try:
            schemes, block = signing_block_schemes(handle, size, _central_directory(handle, size))
        except (struct.error, ApkError) as exc:
            schemes, block = [], b''
            gaps.append(f'the APK Signing Block could not be read: {exc}')
    try:
        archive = zipfile.ZipFile(path)
    # NotImplementedError: a central directory entry that claims a ZIP version newer than zipfile reads.
    # ValueError (UnicodeDecodeError among them): a member name flagged UTF-8 that is not.
    except (zipfile.BadZipFile, OSError, NotImplementedError, ValueError) as exc:
        raise ApkError(f'{path.name} is not a readable APK (ZIP) file: {exc}') from None
    with archive:
        members = archive.infolist()
        if len(members) > MAX_ENTRIES:
            raise ApkError(f'{path.name} has more than {MAX_ENTRIES} entries')
        names = {m.filename: m for m in members}
        manifest = names.get('AndroidManifest.xml')
        if manifest is None:
            raise ApkError(f'{path.name} has no AndroidManifest.xml: it is not an APK')
        if manifest.file_size > MAX_MANIFEST_BYTES:
            raise ApkError('the manifest is larger than 8 MiB')
        elements = parse_manifest(_member(archive, manifest))
        signature_files = [m for m in members if m.filename.upper().startswith('META-INF/')
                           and m.filename.upper().endswith(('.RSA', '.DSA', '.EC'))]
        v1_bytes = b''
        for member in signature_files[:16]:
            if member.file_size <= MAX_SIGNATURE_BYTES:
                v1_bytes += _member(archive, member)
            else:
                gaps.append(f'{member.filename} is larger than 4 MiB and was not read')
        if signature_files:
            schemes = ['v1'] + schemes
        texts, dex_read = [], 0
        dex_files = sorted((m for m in members if DEX_NAME.fullmatch(m.filename)), key=lambda m: m.filename)
        for member in dex_files[:MAX_DEX_FILES]:
            if member.file_size > dex_strings.MAX_DEX_BYTES:
                gaps.append(f'{member.filename} is larger than 64 MiB and its strings were not read')
                continue
            try:
                texts += dex_strings.strings(_member(archive, member))
                dex_read += 1
            except dex_strings.DexError as exc:
                gaps.append(f'{member.filename} could not be read as DEX: {exc}')
        if len(dex_files) > MAX_DEX_FILES:
            gaps.append(f'{len(dex_files) - MAX_DEX_FILES} more classes*.dex files were not read')
        web = dict(dex_strings.endpoints(texts), dex_files=dex_read)
        leak_counts = _leak_counts(texts)
        documents = _xml_resources(archive, names, elements, gaps)
    root = elements[0][2]
    application = next((a for _d, t, a in elements if t == 'application'), {})
    sdk = next((a for _d, t, a in elements if t == 'uses-sdk'), {})
    target = sdk.get('targetSdkVersion') if isinstance(sdk.get('targetSdkVersion'), int) else None
    minimum = sdk.get('minSdkVersion') if isinstance(sdk.get('minSdkVersion'), int) else None
    package = root.get('package') if isinstance(root.get('package'), str) else None
    subject = f'apk:{package or path.name}'
    findings = []
    debug_signed = DEBUG_SUBJECT in v1_bytes + block or DEBUG_SUBJECT_PRINTABLE in v1_bytes + block
    if not schemes:
        findings.append(_finding('APK_UNSIGNED', subject, f'{path.name} has no v1 signature files and no APK '
                                                          'Signing Block'))
    elif debug_signed:
        findings.append(_finding('APK_DEBUG_SIGNED', subject, f'{path.name} is signed with the SDK debug '
                                                              'certificate (CN=Android Debug)'))
    if _bool(application.get('debuggable')):
        findings.append(_finding('APK_DEBUGGABLE', subject, 'android:debuggable="true"'))
    backup = application.get('allowBackup')
    if backup is True:
        findings.append(_finding('APK_ALLOW_BACKUP', subject, 'android:allowBackup="true"'))
    elif backup is None:
        findings.append(_finding('APK_ALLOW_BACKUP', subject, 'android:allowBackup is not set, and defaults to true',
                                 severity='LOW'))
    cleartext = application.get('usesCleartextTraffic')
    network_config = application.get('networkSecurityConfig') is not None
    if cleartext is True and not network_config:
        findings.append(_finding('APK_CLEARTEXT_TRAFFIC', subject, 'android:usesCleartextTraffic="true"'))
    elif cleartext is True and (minimum is None or minimum < 24):
        # From Android 7.0 (SDK 24) a network security configuration overrides the manifest flag.
        findings.append(_finding('APK_CLEARTEXT_TRAFFIC', subject, 'android:usesCleartextTraffic="true" on Android '
                                 'before 7.0, where the network security configuration does not apply'))
    elif cleartext is None and application.get('networkSecurityConfig') is None and target is not None and target < 28:
        findings.append(_finding('APK_CLEARTEXT_TRAFFIC', subject, f'targets SDK {target}, below 28, with no '
                                 'network security configuration: cleartext HTTP is allowed by default'))
    if web['http']:
        shown = ', '.join(web['http'][:10])
        more = len(web['http']) - 10 + web['http_more']
        findings.append(_finding('APK_CLEARTEXT_ENDPOINT', subject,
                                 f'its code names http:// addresses on {len(web["http"]) + web["http_more"]} '
                                 f'host{"s" if len(web["http"]) + web["http_more"] != 1 else ""}: {shown}'
                                 + (f' and {more} more' if more > 0 else '')))
    config_ref = application.get('networkSecurityConfig')
    config = documents.get(config_ref[1]) if isinstance(config_ref, tuple) else None
    if config_ref is not None and config is None:
        gaps.append('the app names a network security configuration file, which is not read: whether it allows '
                    'cleartext traffic or user-added certificates is not known')
    elif config is not None:
        user_ca, cleartext_domains, base_cleartext = _network_config(config)
        if user_ca:
            where = 'for every host' if 'base' in user_ca else 'for ' + _domains(user_ca)
            findings.append(_finding('APK_TRUSTS_USER_CA', subject, 'its network security configuration trusts '
                                     f'user-installed certificates {where}'))
        # One cleartext finding: the manifest flag on Android before 7.0 (above) already names one.
        reasons = []
        if base_cleartext is True:
            reasons.append('its network security configuration allows cleartext HTTP to every host')
        elif base_cleartext is None and target is not None and target < 28:
            reasons.append(f'its network security configuration leaves cleartext to the default, which allows it '
                           f'when the app targets SDK {target}, below 28')
        if cleartext_domains:
            reasons.append(f'cleartext HTTP is allowed to {_domains(cleartext_domains)}')
        if reasons and not any(f['rule_id'] == 'APK_CLEARTEXT_TRAFFIC' for f in findings):
            findings.append(_finding('APK_CLEARTEXT_TRAFFIC', subject, '; '.join(reasons)))
    if _bool(application.get('testOnly')):
        findings.append(_finding('APK_TEST_ONLY', subject, 'android:testOnly="true"'))
    if leak_counts:
        listed = ', '.join(f'{count} {kind}' for kind, count in sorted(leak_counts.items()))
        findings.append(_finding('APK_EMBEDDED_SECRET', subject, f'its code holds {listed} (values not shown)'))
    # Permissions this app declares, with the protection level a component's guard would need. "normal" (0, also
    # the default) is granted to any app that asks; "dangerous" asks the user; "signature" needs the same signer.
    declared = {a['name']: a.get('protectionLevel', 0) for _d, t, a in elements
                if t == 'permission' and isinstance(a.get('name'), str)}
    weak = {name for name, level in declared.items() if isinstance(level, int) and level & 0xF == 0}
    components = []
    for index, (depth, tag, attributes) in enumerate(elements):
        if tag not in COMPONENTS:
            continue
        children = []
        for d, t, a in elements[index + 1:]:
            if d <= depth:
                break
            children.append((t, a))
        filtered = any(t == 'intent-filter' for t, _a in children)
        exported = attributes.get('exported')
        if isinstance(exported, tuple):
            gaps.append(f"{attributes.get('name') or tag}: android:exported is a resource reference, not resolved")
            exported = None
        if exported is None:
            # Before Android 12 (SDK 31) a component with an intent filter, and before 4.2 (SDK 17) a provider,
            # was exported when nothing said otherwise.
            if tag == 'provider':
                exported = target is not None and target < 17
            else:
                exported = filtered and (target is None or target < 31)
            implicit = True
        else:
            implicit = False
        # A component's own permission overrides the application's, which is the default for every component. A
        # provider's read and write permissions override that again, each for its own direction.
        base = attributes['permission'] if 'permission' in attributes else application.get('permission')
        guards = dict(any=base)
        if tag == 'provider':
            guards = {way: attributes[f'{way}Permission'] if f'{way}Permission' in attributes else base
                      for way in ('read', 'write')}
        if any(isinstance(g, tuple) for g in guards.values()):
            gaps.append(f"{attributes.get('name') or tag}: a permission is a resource reference, not resolved")
        open_ways = [way for way, g in guards.items() if not g]
        name = attributes.get('name') if isinstance(attributes.get('name'), str) else '?'
        shown = sorted({g for g in guards.values() if isinstance(g, str) and g})
        # A component runs only when both its own and the application's android:enabled allow it (default true).
        switches = (application.get('enabled'), attributes.get('enabled'))
        if any(isinstance(v, tuple) for v in switches):
            gaps.append(f"{attributes.get('name') or tag}: android:enabled is a resource reference, not resolved")
        enabled = not any(v is False for v in switches)
        components.append(dict(kind=tag, name=name, exported=bool(exported), implicit=implicit and bool(exported),
                               enabled=enabled, permission=', '.join(shown) or None))
        affinity = attributes.get('taskAffinity')
        if tag in ('activity', 'activity-alias') and _foreign(affinity, package):
            reparent = attributes.get('allowTaskReparenting') is True
            findings.append(_finding('APK_FOREIGN_TASK_AFFINITY', f'{subject}:{name}',
                                     f'{tag} {name} sets android:taskAffinity="{affinity[:120]}", another app\'s name'
                                     + (', and may move into that app\'s task (allowTaskReparenting)' if reparent
                                        else ''), severity='MEDIUM' if reparent else None))
        if tag == 'provider':
            for child, values in children:
                ref = values.get('resource')
                if child != 'meta-data' or values.get('name') not in FILE_PROVIDER_PATHS or not isinstance(ref, tuple):
                    continue
                paths = documents.get(ref[1])
                if paths is None:
                    gaps.append(f'provider {name}: its FileProvider paths file is not read')
                    continue
                broad = _broad_paths(paths)
                if broad:
                    root_path = any(kind == 'root-path' for kind in broad)
                    findings.append(_finding('APK_FILEPROVIDER_BROAD', f'{subject}:{name}',
                                             f'provider {name} can share files from ' + ', '.join(
                                                 BROAD_PLACES[kind] for kind in broad),
                                             severity=None if root_path else 'LOW'))
        if exported and enabled and not open_ways and tag in ('provider', 'service', 'receiver'):
            guards_weak = sorted({g for g in guards.values() if isinstance(g, str) and g in weak})
            if guards_weak:
                findings.append(_finding('APK_WEAK_PERMISSION', f'{subject}:{name}',
                                         f'{tag} {name} is guarded only by {", ".join(guards_weak)}, which this app '
                                         'declares at protection level "normal"'))
        if not exported or not open_ways or not enabled:
            continue
        how = 'exported by default' if implicit else 'android:exported="true"'
        rule = {'provider': 'APK_EXPORTED_PROVIDER', 'service': 'APK_EXPORTED_SERVICE',
                'receiver': 'APK_EXPORTED_RECEIVER'}.get(tag)
        if rule:
            detail = f'{tag} {name} is {how} with no permission'
            if open_ways != ['any'] and len(open_ways) == 1:
                detail += f' guarding {open_ways[0]} access'
            if tag == 'provider' and attributes.get('grantUriPermissions') is True:
                detail += ', and grants URI permissions'
            findings.append(_finding(rule, f'{subject}:{name}', detail))
    permissions = sorted({a.get('name') for _d, t, a in elements
                          if t in ('uses-permission', 'uses-permission-sdk-23') and isinstance(a.get('name'), str)})
    sensitive = [p for p in permissions if p.rsplit('.', 1)[-1] in DANGEROUS]
    if any(isinstance(v, tuple) for k, v in application.items() if k != 'networkSecurityConfig'):
        gaps.append('some application settings are resource references to values, which are not resolved')
    if target is None:
        gaps.append('no targetSdkVersion is readable: defaults that depend on it are not judged')
    return dict(schema=SCHEMA, action='check', file=path.name, sha256=digest.hexdigest(), bytes=size,
                package=package, version_name=root.get('versionName') if isinstance(root.get('versionName'), str)
                else None, version_code=root.get('versionCode') if isinstance(root.get('versionCode'), int) else None,
                min_sdk=minimum, target_sdk=target, signing_schemes=schemes, debug_certificate=debug_signed,
                permissions=permissions, sensitive_permissions=sensitive, components=components,
                declared_permissions=dict(sorted(declared.items())) if all(
                    isinstance(v, int) for v in declared.values()) else sorted(declared),
                web_addresses=web, embedded_secrets=dict(sorted(leak_counts.items())), findings=findings, gaps=gaps,
                note='Read offline. Signatures are not verified, only file resources (the network security '
                     'configuration, FileProvider paths) are resolved, code is not decoded (web addresses and secrets '
                     'come from the DEX string tables only), and nothing was installed or run. A clean result does not '
                     'establish that the app is safe.')
