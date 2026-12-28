"""Baseline and check the browser and editor extensions installed for your account.

Extensions are code that runs inside your browser or editor with the access you
granted it: a browser extension with the ``cookies`` or ``webRequest`` permission
can read what you are signed in to, and an editor extension runs with your files.
A silent update can widen what an extension already there may do. The operating
system's own autoruns are covered by ``megalodon persistence``; this is the gap
beside it (ATT&CK T1176 Browser Extensions, T1176.002 IDE Extensions).

``megalodon extensions baseline`` records, into an owner-private manifest, every
extension installed now: its id, name, version and, for a browser, the
permissions it declares. ``megalodon extensions check`` reports what was added,
what gained permissions, and what was removed since the baseline. ``accept``
records the reviewed state as the new baseline.

Only metadata is kept: ids, names, versions and the names of declared
permissions. An extension's own files, its stored data and the pages it can see
are never read. A browser auto-updating an extension to a new version, with no
new permission, is not a finding; only a new extension, or a permission that
grew, is. The check reads the local profile directories and nothing else, opens
no network, and changes nothing.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile

SCHEMA = 'megalodon-extension-manifest-v1'
REPORT_SCHEMA = 'megalodon-extension-check-v1'

DEFAULT_MANIFEST = '~/.config/megalodon/extensions.json'

MAX_EXTENSIONS = 5000           # entries recorded in all; beyond this a gap is reported
MAX_PROFILES = 200              # browser profiles read per family
MAX_MANIFEST_READ = 4 * 1024 * 1024   # one extension manifest.json / messages.json
MAX_INVENTORY_READ = 64 * 1024 * 1024  # one browser/editor inventory file (Firefox, VS Code)
MAX_BASELINE_BYTES = 32 * 1024 * 1024  # our own baseline file
MAX_PERMISSIONS = 300           # declared permissions kept per extension
MAX_STRING = 200                # a name, version or permission is clipped to this
MAX_FINDINGS = 2000

RANK = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}

# Plain meanings for `megalodon report` and the Host checks panel (security_report._MODULES points here).
RULES = {
    'BROWSER_EXTENSION_ADDED': 'A browser extension is installed that was not in the reviewed baseline.',
    'EDITOR_EXTENSION_ADDED': 'An editor (IDE) extension is installed that was not in the reviewed baseline.',
    'EXTENSION_PERMISSIONS_GREW': 'An extension already installed now declares permissions it did not before, '
                                  'which a silent update can do.',
    'EXTENSION_REMOVED': 'An extension in the reviewed baseline is no longer installed.',
}

# Chromium family: directory under ~/.config, and whether it is Chromium-shaped.
CHROMIUM_FAMILIES = (
    ('chrome', '.config/google-chrome'),
    ('chromium', '.config/chromium'),
    ('edge', '.config/microsoft-edge'),
    ('brave', '.config/BraveSoftware/Brave-Browser'),
)
# Firefox inventory files: <profile>/extensions.json under these roots.
FIREFOX_ROOTS = ('.mozilla/firefox',)
# Editors: an extensions.json inventory array under these roots.
EDITOR_FAMILIES = (
    ('vscode', '.vscode/extensions'),
    ('vscodium', '.vscode-oss/extensions'),
)

# A Chromium extension id is 32 letters a-p. A Firefox id is an email-like or GUID string.
_CHROME_ID = re.compile(r'^[a-p]{32}$')
_MSG_NAME = re.compile(r'^__MSG_(.+)__$')

# Permissions that let an extension reach far beyond one page. A browser extension that
# declares any of these, or a host pattern that matches every site, is "broad".
BROWSER_BROAD_PERMISSIONS = frozenset((
    'webRequest', 'webRequestBlocking', 'webRequestAuthProvider', 'cookies', 'debugger',
    'proxy', 'nativeMessaging', 'management', 'declarativeNetRequest',
    'declarativeNetRequestWithHostAccess', 'declarativeNetRequestFeedback', 'history',
    'clipboardRead', 'downloads', 'privacy', 'browsingData', 'scripting', 'tabs',
    'desktopCapture', 'pageCapture', 'contentSettings',
))
_BROAD_HOST = re.compile(r'(<all_urls>|^\*://\*/|^(https?|\*)://\*/\*|^file://)')


class ExtensionError(ValueError):
    """A baseline that cannot be read, or an argument that cannot be met."""


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _clip(value):
    text = str(value)
    return text if len(text) <= MAX_STRING else text[:MAX_STRING] + '…'


def _read_json(path, limit):
    """Parse a JSON file up to ``limit`` bytes, following no symlink. None on any trouble."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        raw = os.read(fd, limit + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(raw) > limit:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _entry(kind, source, profile, ext_id, name, version, permissions=None):
    item = dict(kind=kind, source=source, profile=profile, id=_clip(ext_id),
                name=_clip(name) if name else _clip(ext_id), version=_clip(version) if version else '')
    if permissions is not None:
        kept = sorted({_clip(p) for p in permissions if isinstance(p, str)})[:MAX_PERMISSIONS]
        item['permissions'] = kept
        item['broad'] = _is_broad(kept)
    return item


def _is_broad(permissions):
    for perm in permissions:
        if perm in BROWSER_BROAD_PERMISSIONS or _BROAD_HOST.search(perm):
            return True
    return False


def _resolve_name(name, version_dir):
    """A Chromium name may be ``__MSG_key__``; resolve it from the extension's default locale."""
    if not isinstance(name, str):
        return None
    match = _MSG_NAME.match(name)
    if not match:
        return name
    key = match.group(1)
    messages_root = version_dir / '_locales'
    try:
        locales = sorted(p.name for p in messages_root.iterdir() if p.is_dir())
    except OSError:
        return name
    # Prefer English; otherwise the first locale that has the key.
    for locale in sorted(locales, key=lambda loc: (not loc.lower().startswith('en'), loc)):
        messages = _read_json(messages_root / locale / 'messages.json', MAX_MANIFEST_READ)
        if isinstance(messages, dict):
            entry = messages.get(key) or messages.get(key.lower())
            if isinstance(entry, dict) and isinstance(entry.get('message'), str):
                return entry['message']
    return name


def _version_key(dir_name):
    """The version a Chromium extension directory holds, as a comparable tuple. A directory is
    ``<version>_<serial>`` (the ``_0`` is Chromium's install serial, not part of the version), so the serial is
    stripped before the dotted version is read: ``1.0.10_0`` sorts above ``1.0.2_0``, not below it."""
    version = dir_name.rpartition('_')[0] or dir_name
    return tuple(int(p) if p.isdigit() else -1 for p in version.split('.')[:8])


def _highest_version_dir(ext_dir):
    """The version subdirectory a Chromium extension is loaded from (the greatest by version order)."""
    best, best_key = None, None
    try:
        children = list(ext_dir.iterdir())
    except OSError:
        return None
    for child in children:
        if not child.is_dir():
            continue
        parts = _version_key(child.name)
        if best_key is None or parts > best_key:
            best, best_key = child, parts
    return best


def _chromium_profiles(root):
    """Profile directories under a Chromium family root (those that hold an Extensions folder)."""
    profiles = []
    try:
        children = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        return profiles
    for child in children:
        if child.is_dir() and (child / 'Extensions').is_dir():
            profiles.append(child)
    return profiles[:MAX_PROFILES]


def _read_chromium(home, source, subpath, entries, gaps, unreadable):
    root = home / subpath
    if not root.exists():
        return
    for profile_dir in _chromium_profiles(root):
        profile = profile_dir.name
        extensions_dir = profile_dir / 'Extensions'
        try:
            ids = sorted(p.name for p in extensions_dir.iterdir() if p.is_dir())
        except OSError:
            # The folder is there (the profile was listed because it holds one) but cannot be read: its extensions
            # are unknown now, not removed.
            gaps.append(f'{source} profile {profile}: extensions folder could not be read, so its extensions '
                        'are not checked')
            unreadable.append(f'browser:{source}:{profile}:')
            continue
        for ext_id in ids:
            if ext_id == 'Temp' or not _CHROME_ID.match(ext_id):
                continue
            version_dir = _highest_version_dir(extensions_dir / ext_id)
            if version_dir is None:
                continue
            key = f'browser:{source}:{profile}:{ext_id}'
            manifest = _read_json(version_dir / 'manifest.json', MAX_MANIFEST_READ)
            if not isinstance(manifest, dict):
                gaps.append(f'{source} profile {profile}: an extension manifest could not be read, so that '
                            'extension is not checked')
                unreadable.append(key)   # this one extension is unknown now, not removed
                continue
            permissions = []
            for field in ('permissions', 'optional_permissions', 'host_permissions', 'optional_host_permissions'):
                value = manifest.get(field)
                if isinstance(value, list):
                    permissions.extend(value)
            # A content script's `matches` authorize injection into those sites with no host permission, so an
            # extension that widens one match to `<all_urls>` has widened its access: count these patterns too.
            scripts = manifest.get('content_scripts')
            if isinstance(scripts, list):
                for script in scripts:
                    matches = script.get('matches') if isinstance(script, dict) else None
                    if isinstance(matches, list):
                        permissions.extend(pattern for pattern in matches if isinstance(pattern, str))
            name = _resolve_name(manifest.get('name'), version_dir)
            entries[key] = _entry('browser', source, profile, ext_id, name, version_dir.name, permissions)


def _read_firefox(home, entries, gaps, unreadable):
    for sub in FIREFOX_ROOTS:
        root = home / sub
        if not root.exists():
            continue
        try:
            profiles = sorted(p for p in root.iterdir() if p.is_dir())
        except OSError:
            gaps.append('firefox: the profiles folder could not be read, so its extensions are not checked')
            unreadable.append('browser:firefox:')
            continue
        for profile_dir in profiles[:MAX_PROFILES]:
            inventory_path = profile_dir / 'extensions.json'
            if not inventory_path.exists():
                continue                                  # no inventory here: nothing installed, not unreadable
            inventory = _read_json(inventory_path, MAX_INVENTORY_READ)
            addons = inventory.get('addons') if isinstance(inventory, dict) else None
            if not isinstance(addons, list):
                # The inventory is there but cannot be read or parsed: its extensions are unknown now, not removed.
                gaps.append(f'firefox profile {profile_dir.name}: the extensions inventory could not be read, so '
                            'its extensions are not checked')
                unreadable.append(f'browser:firefox:{profile_dir.name}:')
                continue
            for addon in addons:
                if not isinstance(addon, dict):
                    continue
                if addon.get('type') not in (None, 'extension'):
                    continue  # themes, dictionaries and langpacks are not code with permissions
                if addon.get('location') not in (None, 'app-profile', 'app-system-defaults'):
                    pass
                ext_id = addon.get('id')
                if not isinstance(ext_id, str) or not ext_id:
                    continue
                name = None
                locale = addon.get('defaultLocale')
                if isinstance(locale, dict) and isinstance(locale.get('name'), str):
                    name = locale['name']
                permissions = []
                user = addon.get('userPermissions')
                if isinstance(user, dict):
                    for field in ('permissions', 'origins'):
                        value = user.get(field)
                        if isinstance(value, list):
                            permissions.extend(value)
                profile = profile_dir.name
                key = f'browser:firefox:{profile}:{ext_id}'
                entries[key] = _entry('browser', 'firefox', profile, ext_id, name, addon.get('version'), permissions)


def _read_editor(home, source, subpath, entries, gaps, unreadable):
    inventory_path = home / subpath / 'extensions.json'
    if not inventory_path.exists():
        return                                            # editor not installed, or no extensions: not unreadable
    inventory = _read_json(inventory_path, MAX_INVENTORY_READ)
    if not isinstance(inventory, list):
        # The inventory is there but cannot be read or parsed: its extensions are unknown now, not removed.
        gaps.append(f'{source}: the extensions inventory could not be read, so its extensions are not checked')
        unreadable.append(f'editor:{source}:')
        return
    for installed in inventory:
        if not isinstance(installed, dict):
            continue
        identifier = installed.get('identifier')
        ext_id = identifier.get('id') if isinstance(identifier, dict) else None
        if not isinstance(ext_id, str) or not ext_id:
            continue
        name = None
        metadata = installed.get('metadata')
        if isinstance(metadata, dict) and isinstance(metadata.get('displayName'), str):
            name = metadata['displayName']
        # An editor extension declares no browser-style permission set, so none is recorded.
        key = f'editor:{source}::{ext_id}'
        entries[key] = _entry('editor', source, '', ext_id, name, installed.get('version'))


def snapshot(*, home=None):
    """Every browser and editor extension installed for this account, keyed by kind:source:profile:id."""
    home = Path(home).expanduser() if home is not None else Path.home()
    entries: dict = {}
    gaps: list = []
    # Key prefixes (and exact keys) whose source was present but could not be read: its extensions are unknown this
    # run, so `compare` must not report them removed.
    unreadable: list = []
    for source, subpath in CHROMIUM_FAMILIES:
        _read_chromium(home, source, subpath, entries, gaps, unreadable)
    _read_firefox(home, entries, gaps, unreadable)
    for source, subpath in EDITOR_FAMILIES:
        _read_editor(home, source, subpath, entries, gaps, unreadable)
    # Scope: what this check structurally never reads, on every machine or wherever these installs exist. It is not a
    # per-run coverage loss, so it is kept apart from `gaps`: a run that read everything it can read still counts as
    # complete, so a settled finding clears, while a run with an unreadable source (a real `gaps` entry) stays
    # incomplete and keeps an earlier finding open.
    coverage_scope = ['managed or policy-installed extensions, disabled profiles and other accounts are not read']
    # Snap and Flatpak browsers keep profiles elsewhere; say so rather than imply they were seen.
    for flagged, where in (('firefox', '.var/app/org.mozilla.firefox'), ('firefox', 'snap/firefox')):
        if (home / where).exists():
            coverage_scope.append(f'{flagged}: a {where.split("/")[0]} install keeps profiles elsewhere and was not read')
    if len(entries) > MAX_EXTENSIONS:
        kept = dict(sorted(entries.items())[:MAX_EXTENSIONS])
        gaps.append(f'more than {MAX_EXTENSIONS} extensions installed; only the first {MAX_EXTENSIONS} are recorded')
        entries = kept
    return dict(entries=entries, gaps=sorted(set(gaps)), unreadable=sorted(set(unreadable)),
                coverage_scope=sorted(set(coverage_scope)))


def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.extensions-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
            stream.flush()
            os.fsync(stream.fileno())
        # Check the written size before replacing: an inventory within the collection limits can still serialize
        # past what `_read` will accept. If it does, keep the existing baseline rather than leave an unreadable one.
        if os.path.getsize(temporary) > MAX_BASELINE_BYTES:
            raise ExtensionError('the extensions installed serialize to more than the baseline size limit; '
                                 'the baseline was left unchanged')
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _read(path):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise ExtensionError(f'no extension baseline at {path}; run megalodon extensions baseline') from None
    except OSError as exc:
        raise ExtensionError(f'extension baseline {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ExtensionError(f'extension baseline {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_BASELINE_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BASELINE_BYTES:
        raise ExtensionError('extension baseline is too large')
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ExtensionError('extension baseline is not valid JSON') from None
    if type(value) is not dict or value.get('schema') != SCHEMA or type(value.get('entries')) is not dict:
        raise ExtensionError('extension baseline is not a MEGALODON baseline')
    return value


def _added_finding(entry):
    if entry['kind'] == 'editor':
        return dict(rule_id='EDITOR_EXTENSION_ADDED', severity='LOW', technique='T1176.002')
    severity = 'MEDIUM' if entry.get('broad') else 'LOW'
    return dict(rule_id='BROWSER_EXTENSION_ADDED', severity=severity, technique='T1176')


def _finding(rule, severity, technique, entry, detail=None):
    where = entry['source'] + (f" profile {entry['profile']}" if entry.get('profile') else '')
    item = dict(rule_id=rule, severity=severity, technique=technique, kind=entry['kind'], source=entry['source'],
                id=entry['id'], name=entry['name'], version=entry.get('version', ''),
                subject=f"{entry['name']} ({where})")
    if entry.get('profile'):
        item['profile'] = entry['profile']
    if detail:
        item['detail'] = detail
    return item


def compare(old_entries, new_entries, unreadable=()):
    findings = []
    for key in sorted(set(old_entries) | set(new_entries)):
        old = old_entries.get(key)
        new = new_entries.get(key)
        if old is None:
            head = _added_finding(new)
            detail = None
            if new['kind'] == 'browser' and new.get('broad'):
                broad = sorted(p for p in new.get('permissions', []) if p in BROWSER_BROAD_PERMISSIONS or _BROAD_HOST.search(p))
                detail = {'broad_permissions': broad[:40]}
            findings.append(_finding(head['rule_id'], head['severity'], head['technique'], new, detail))
        elif new is None:
            if any(key.startswith(prefix) for prefix in unreadable):
                continue        # its source was present but unreadable this run: coverage unknown, not a removal
            findings.append(_finding('EXTENSION_REMOVED', 'LOW',
                                     'T1176.002' if old['kind'] == 'editor' else 'T1176', old))
        elif new['kind'] == 'browser':
            before = set(old.get('permissions', []))
            after = set(new.get('permissions', []))
            added = sorted(after - before)
            if added:
                findings.append(_finding('EXTENSION_PERMISSIONS_GREW', 'MEDIUM', 'T1176', new,
                                         {'permissions_added': added[:40],
                                          'version': [old.get('version', ''), new.get('version', '')]}))
            # A version change with no new permission is a routine auto-update: not a finding.
    findings.sort(key=lambda f: (-RANK[f['severity']], f['kind'], f['source'], f.get('profile', ''), f['id']))
    return findings[:MAX_FINDINGS]


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, home=None):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise ExtensionError(f'{path} exists; use accept to record the reviewed state')
    state = snapshot(home=home)
    _write(path, dict(schema=SCHEMA, recorded_at=_now(), user=os.geteuid(), entries=state['entries']))
    counts = _kind_counts(state['entries'])
    return dict(schema=REPORT_SCHEMA, action='baseline', manifest=str(path),
                extensions=len(state['entries']), browser=counts['browser'], editor=counts['editor'],
                gaps=state['gaps'], coverage_scope=state.get('coverage_scope', []),
                note='Review the list; accept records the reviewed state. Nothing was changed.')


def check(manifest=DEFAULT_MANIFEST, *, home=None):
    old = _read(manifest)
    state = snapshot(home=home)
    findings = compare(old.get('entries', {}), state['entries'], state.get('unreadable', ()))
    counts = {level: sum(1 for f in findings if f['severity'] == level) for level in RANK}
    return dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()),
                baseline_recorded_at=old.get('recorded_at'), checked_at=_now(), findings=findings,
                severity_counts=counts, extensions=len(state['entries']), gaps=state['gaps'],
                coverage_scope=state.get('coverage_scope', []),
                note='Review each change; accept records the reviewed state. Nothing was changed.')


def accept(manifest=DEFAULT_MANIFEST, *, home=None):
    _read(manifest)  # Only an existing, private baseline can be replaced.
    return dict(baseline(manifest, replace=True, home=home), action='accept')


def _kind_counts(entries):
    counts = {'browser': 0, 'editor': 0}
    for entry in entries.values():
        counts[entry['kind']] = counts.get(entry['kind'], 0) + 1
    return counts
