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
* ``APK_UNSIGNED`` (MEDIUM): no signature data at all.

What it cannot read is a gap: a value given as a resource reference (resources.arsc is not resolved), a network
security configuration file, or a manifest it cannot parse. Signatures are not verified: the check reads which
certificate is named, not whether the signature over the file is valid. Nothing is installed, run or sent.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import struct
import zipfile
import zlib

from . import dex_strings

SCHEMA = 'megalodon-apk-review-v1'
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
                 0x01010018: 'authorities', 0x0101000e: 'enabled'}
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
}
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
        raise ApkError('the manifest string pool is malformed')
    count, _styles, flags, strings_start, _styles_start = struct.unpack_from('<IIIII', data, at + 8)
    if count > MAX_STRINGS or at + header + 4 * count > at + size:
        raise ApkError('the manifest string pool is malformed')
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
            raise ApkError('a manifest string runs past the string pool') from None
    return strings, at + size


def parse_manifest(data):
    """[(depth, tag, {attribute: value})] for each element of a binary AndroidManifest.xml.

    A value is a bool, an int, a str, or ('reference', 0xID) for a resource the manifest only points to."""
    if len(data) < 8:
        raise ApkError('the manifest is empty')
    kind, header, size = struct.unpack_from('<HHI', data, 0)
    if kind != 0x0003 or size < 8:
        raise ApkError('the manifest is not binary Android XML (it may be plain text or protected)')
    if size > len(data):
        raise ApkError('the manifest is truncated')
    at, strings, resource_ids, elements, depth = header, [], [], [], 0
    try:
        while at + 8 <= size:
            kind, header, chunk = struct.unpack_from('<HHI', data, at)
            if chunk < 8 or at + chunk > size:
                raise ApkError('a manifest chunk runs past the end of the file')
            if kind == 0x0001:
                strings, _ = _string_pool(data, at)
            elif kind == 0x0180:
                resource_ids = list(struct.unpack_from(f'<{(chunk - header) // 4}I', data, at + header))
            elif kind == 0x0102:
                if len(elements) >= MAX_ELEMENTS:
                    raise ApkError(f'the manifest has more than {MAX_ELEMENTS} elements')
                _ns, name, attr_start, attr_size, attr_count = struct.unpack_from('<IIHHH', data, at + 16)
                # Each attribute is 20 bytes and every one lies inside its element's chunk. Without this, a
                # 36-byte element claiming 65,535 zero-width attributes made the loop below re-read one record
                # 65,535 times: a few KiB of manifest held the check for seconds, 8 MiB for over half an hour.
                if attr_count and (attr_size < 20 or 16 + attr_start + attr_count * attr_size > chunk):
                    raise ApkError('a manifest element claims attributes outside itself')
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
            at += chunk
    except struct.error:
        raise ApkError('the manifest is truncated') from None
    if not elements or elements[0][1] != 'manifest':
        raise ApkError('the manifest has no <manifest> element')
    return elements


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
    if application.get('networkSecurityConfig') is not None:
        gaps.append('the app names a network security configuration file, which is not read: whether it allows '
                    'cleartext traffic or user-added certificates is not known')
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
    if any(isinstance(v, tuple) for v in application.values()):
        gaps.append('some application settings are resource references (resources.arsc is not read)')
    if target is None:
        gaps.append('no targetSdkVersion is readable: defaults that depend on it are not judged')
    return dict(schema=SCHEMA, action='check', file=path.name, sha256=digest.hexdigest(), bytes=size,
                package=package, version_name=root.get('versionName') if isinstance(root.get('versionName'), str)
                else None, version_code=root.get('versionCode') if isinstance(root.get('versionCode'), int) else None,
                min_sdk=minimum, target_sdk=target, signing_schemes=schemes, debug_certificate=debug_signed,
                permissions=permissions, sensitive_permissions=sensitive, components=components,
                web_addresses=web, findings=findings, gaps=gaps,
                note='Read offline. Signatures are not verified, resources are not resolved, code is not decoded '
                     '(web addresses come from the DEX string tables only), and nothing was installed or run. A '
                     'clean result does not establish that the app is safe.')
