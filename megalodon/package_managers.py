"""The package sources, signing keys and hooks of pacman, zypper and apk, for `megalodon packages`.

package_sources.py reads apt and dnf and judges what every reader finds. This module reads three more package
managers into the same records, and names the ones that are here but not read, so that an unread one is a gap and not
an empty result. Each rule was checked against the tool itself, in a container without a network: pacman 7.1 with
`pacman-conf`, zypper 1.14.94 (libzypp 17.37) with `zypper --xmlout lr`, and apk-tools 3.0 with `apk update`.

Read-only: files are only read, and no package manager is run.
"""
from __future__ import annotations

import base64
import glob
import gzip
import hashlib
import io
import os
import re
import stat
import zlib

READERS = ('apk', 'pacman', 'zypper')
# Other package managers of a whole system: where each keeps its settings or records. Theirs are not read.
UNREAD = {
    'XBPS (Void)': ('etc/xbps.d', 'var/db/xbps'),
    'Portage (Gentoo)': ('etc/portage', 'var/db/pkg'),
    'opkg (OpenWrt)': ('etc/opkg', 'usr/lib/opkg', 'var/lib/opkg'),
    'eopkg (Solus)': ('var/lib/eopkg',),
    'urpmi (Mageia)': ('etc/urpmi',),
    'swupd (Clear Linux)': ('usr/share/clear/bundles',),
    'Nix': ('nix/var/nix/db',),
    'Guix': ('var/guix/db',),
}
MAX_INCLUDES = 256
MAX_MTREE_BYTES = 64 * 1024 * 1024


def _is(root, path, kind=os.path.isfile):
    return kind(os.path.join(root, path.lstrip('/')))


def _plain(uri):
    """An address without the user name and password it may carry, which no record or finding keeps."""
    return re.sub(r'^([A-Za-z][A-Za-z0-9+.-]*://)[^/?#]*@', r'\1', uri)


def _lines(raw):
    return raw.decode('utf-8', 'replace').split('\n')


class Collected:
    """What one scan adds: the managers found here, and the paths whose writers decide what is installed."""

    def __init__(self):
        self.present, self.guarded = [], []


def collect(root, gaps, *, read, listing, weaken, add_source, add_hook, keyring, add_key, rpm_keys):
    """Read pacman, zypper and apk where they are present, and list the package managers that are not read."""
    out = Collected()
    tools = dict(root=root, gaps=gaps, read=read, listing=listing, weaken=weaken, add_source=add_source,
                 add_hook=add_hook, keyring=keyring, add_key=add_key, rpm_keys=rpm_keys, guard=out.guarded)
    for name, marks, reader in (('pacman', ('etc/pacman.conf', 'var/lib/pacman/local'), _pacman),
                                ('zypper', ('etc/zypp', 'usr/etc/zypp'), _zypper),
                                ('apk', ('etc/apk', 'lib/apk/db', 'usr/lib/apk/db'), _apk)):
        if any(_is(root, mark, os.path.exists) for mark in marks):
            out.present.append(name)
            reader(**tools)
    # A partial install can leave a tool without its source configuration.
    incomplete = []
    for name, marks in (('pacman', ('usr/bin/pacman', 'etc/pacman.d')),
                        ('zypper', ('usr/bin/zypper',)), ('apk', ('sbin/apk', 'usr/sbin/apk'))):
        if name not in out.present and any(_is(root, mark, os.path.lexists) for mark in marks):
            incomplete.append(name)
            gaps.append(f'{name} appears present but no source configuration was found. Check the installation.')
    unread = [name for name, marks in UNREAD.items() if any(_is(root, mark, os.path.exists) for mark in marks)]
    for name in unread:
        gaps.append(f'{name} is on this system, and its package sources, keys and hooks are not read')
    known = ('etc/apt', 'etc/dnf', 'etc/yum.conf', 'etc/yum.repos.d', 'etc/distro.repos.d')
    if not out.present and not incomplete and not unread and _is(root, 'etc/os-release', os.path.exists) and \
            not any(_is(root, mark, os.path.exists) for mark in known):
        gaps.append('no system package manager that can be read was found: whether packages here are checked is not '
                    'known')
    return out


# ------------------------------------------------------------------ pacman

PACMAN_CONF = '/etc/pacman.conf'
PACMAN_HOOKS = '/usr/share/libalpm/hooks'
PACMAN_KEYRINGS = 'usr/share/pacman/keyrings'
SIGNATURES = ('Never', 'Optional', 'Required')
TRUST = ('TrustedOnly', 'TrustAll')
SIG_TOKEN = re.compile(r'(Package|Database)?(Never|Optional|Required|TrustedOnly|TrustAll)')


class PacmanSection:
    def __init__(self, name):
        self.name, self.siglevel, self.servers = name, [], []


def _pacman_conf(root, gaps, read, path=PACMAN_CONF):
    """(sections, options, files): pacman.conf with every Include read in its place, as pacman reads it.

    Names keep their case. Only a line that starts with `#` is a comment. An Include is a pattern; the lines of the
    files it matches belong to the section it stands in."""
    sections, options, files = [], {}, []
    state = dict(section=None)

    def parse(name, included):
        if len(files) >= MAX_INCLUDES or included > 10:
            gaps.append(f'{name} was not read: {PACMAN_CONF} includes too many files')
            return
        raw = read(name)
        if raw is None:
            gaps.append(f'{name} is missing or could not be read: pacman\'s sources in it are not known')
            return
        files.append(name)
        for whole in _lines(raw):
            line = whole.strip()
            if not line or line.startswith('#'):
                continue
            if line.startswith('[') and line.endswith(']'):
                state['section'] = line[1:-1]
                if state['section'] != 'options':
                    sections.append(PacmanSection(state['section']))
                continue
            key, _, value = (part.strip() for part in line.partition('='))
            if key == 'Include' and value:
                matches = sorted('/' + os.path.relpath(m, root).lstrip('/')
                                 for m in glob.glob(os.path.join(glob.escape(root), value.lstrip('/')))) \
                    if glob.has_magic(value) else [value]
                if not matches:
                    gaps.append(f'{name} includes {value}, which matches no file: pacman stops with an error')
                for match in matches:
                    parse(match, included + 1)
            elif state['section'] == 'options':
                options.setdefault(key, []).append((value, name))
            elif state['section'] is not None and sections:
                if key == 'SigLevel':
                    sections[-1].siglevel.append((value, name))
                elif key in ('Server', 'CacheServer'):
                    sections[-1].servers.append((value.replace('$repo', state['section']), name))

    parse(path, 0)
    return sections, options, files


def siglevel(values, start, gaps=None):
    """pacman's {Package, Database: (check, trust)} after each of `values`, from left to right, over `start`."""
    level = {kind: list(pair) for kind, pair in start.items()}
    for value, where in values:
        for word in value.split():
            match = SIG_TOKEN.fullmatch(word)
            if not match:
                if gaps is not None:
                    gaps.append(f'{where}: pacman does not take SigLevel {word!r} and stops with an error')
                continue
            for kind in ('Package', 'Database') if match.group(1) is None else (match.group(1),):
                level[kind][0 if match.group(2) in SIGNATURES else 1] = match.group(2)
    return {kind: tuple(pair) for kind, pair in level.items()}


SIG_DEFAULT = {'Package': ('Required', 'TrustedOnly'), 'Database': ('Required', 'TrustedOnly')}


def _pacman_weakness(level):
    check, trust = level['Package']
    if check == 'Never':
        return 'PACKAGE_SIGNATURES_OFF', 'does not check package signatures'
    said = [text for bad, text in ((check == 'Optional', 'accepts packages with no signature'),
                                   (trust == 'TrustAll', 'accepts signatures from any key in the keyring, trusted or '
                                                         'not')) if bad]
    return ('PACKAGE_SIGNATURE_CHECK_WEAKENED', ' and '.join(said)) if said else None


def _mtree_digests(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        text = stream.read(MAX_MTREE_BYTES + 1)
    if len(text) > MAX_MTREE_BYTES:
        raise ValueError('it is too large')
    found = {}
    for line in _lines(text):
        match = re.match(r'\./?(\S+) .*\bsha256digest=([0-9a-f]{64})', line)
        if match:
            found['/' + match.group(1)] = match.group(2)
    return found


def pacman_shipped(root, folders, read, listing):
    """{path: package} for files in `folders` that a package installed and that still are what it installed, by the
    package's own record (`/var/lib/pacman/local`). Whoever is root can change that record too."""
    wanted, prefixes = {}, tuple(folder.lstrip('/') + '/' for folder in folders)
    for path in listing('var/lib/pacman/local', None):
        raw = read(path + '/files') if _is(root, path + '/files') else None
        if raw is not None and any(line.startswith(prefixes) for line in _lines(raw)):
            wanted[path] = os.path.basename(path)
    shipped = {}
    for path, package in wanted.items():
        raw = read(path + '/mtree') if _is(root, path + '/mtree') else None
        try:
            digests = _mtree_digests(raw) if raw is not None else {}
        except (OSError, EOFError, ValueError, zlib.error):
            continue            # not shown to be the package's own, so it is judged as anyone's
        for name, digest in digests.items():
            if name.lstrip('/').startswith(prefixes) and _is(root, name):
                here = read(name)
                if here is not None and hashlib.sha256(here).hexdigest() == digest:
                    shipped[name] = package.rsplit('-', 2)[0]
    return shipped


def alpm_hook(raw):
    """The command a pacman hook file runs, or None. The last Exec of its [Action] is the one libalpm keeps."""
    section, command = None, None
    for whole in _lines(raw):
        line = whole.strip()
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
        elif section == 'Action' and not line.startswith('#'):
            key, _, value = line.partition('=')
            if key.strip() == 'Exec' and value.strip():
                command = value.strip()
    return command


def _pacman(root, gaps, read, listing, weaken, add_source, add_hook, keyring, guard, **_):
    if not _is(root, PACMAN_CONF, os.path.exists):
        gaps.append(f'pacman is on this system, but {PACMAN_CONF} is missing: its sources were not read')
        return
    sections, options, files = _pacman_conf(root, gaps, read)
    guard += files
    top = siglevel(options.get('SigLevel', []), SIG_DEFAULT, gaps)
    weakness = _pacman_weakness(top)
    if weakness:
        value, where = options['SigLevel'][-1]
        weaken(weakness[0], 'pacman:SigLevel', f'{where} sets SigLevel = {value}: pacman {weakness[1]}, for every '
                                               'source that does not set its own', where)
    remote = _pacman_weakness(siglevel(options.get('RemoteFileSigLevel', []), top, gaps))
    if remote and options.get('RemoteFileSigLevel'):
        value, where = options['RemoteFileSigLevel'][-1]
        weaken('PACKAGE_SIGNATURE_CHECK_WEAKENED', 'pacman:RemoteFileSigLevel',
               f'{where} sets RemoteFileSigLevel = {value}: pacman -U with a web address {remote[1]}', where)

    # Keys: one keyring for every source.
    gpgdir = (options.get('GPGDir') or [('/etc/pacman.d/gnupg', None)])[-1]
    if gpgdir[1] is not None and os.path.normpath(gpgdir[0]) != '/etc/pacman.d/gnupg':
        weaken('PACKAGE_CONFIG_REDIRECTED', 'pacman:GPGDir', f'{gpgdir[1]} sets GPGDir = {gpgdir[0]}: pacman takes its '
                                                             'signing keys from there', gpgdir[1], value=gpgdir[0])
    shipped = pacman_shipped(root, (PACMAN_HOOKS, PACMAN_KEYRINGS), read, listing)
    for path in listing(PACMAN_KEYRINGS, ('.gpg',)):
        # What pacman-key fills the keyring from. A key that is only here is not trusted yet.
        keyring('pacman', path, 'named', vendor=shipped.get(path))
        guard.append(path)
    folder = os.path.normpath(gpgdir[0])
    ring = f'{folder}/pubring.gpg'
    if _is(root, ring, os.path.exists):
        keyring('pacman', ring, 'all')
    elif _is(root, f'{folder}/pubring.kbx', os.path.exists):
        gaps.append(f'{folder}/pubring.kbx is a GnuPG keybox: the keys pacman trusts in it were not read')
    guard += [folder, ring, f'{folder}/pubring.kbx', f'{folder}/trustdb.gpg']

    for section in sections:
        level = siglevel(section.siglevel, top, gaps)
        weakness = _pacman_weakness(level)
        where = section.siglevel[-1][1] if section.siglevel else PACMAN_CONF
        if weakness and section.siglevel:
            weaken(weakness[0], f'pacman-repo:{section.name}',
                   f'source {section.name} in {where} sets SigLevel = {section.siglevel[-1][0]}: pacman {weakness[1]}',
                   where)
        said = 'nothing: signatures are not checked' if level['Package'][0] == 'Never' else \
            'every key pacman trusts' if weakness is None else 'every key pacman trusts, checked less strictly'
        # Servers in a file of their own are a list of mirrors, which tools rewrite. They are kept as one source.
        mirrors = {}
        for server, name in section.servers:
            if name == PACMAN_CONF:
                add_source('pacman', name, _plain(server), section.name, said, name)
            else:
                mirrors.setdefault(name, []).append(_plain(server))
        for name, servers in mirrors.items():
            add_source('pacman', PACMAN_CONF, f'the servers listed in {name}', section.name, said, name,
                       mirrors=sorted(set(servers)), mirror_file=name, checked=weakness is None)

    # Hooks: a later folder's file replaces an earlier one's of the same name, and a link to /dev/null turns it off.
    folders = [PACMAN_HOOKS] + [os.path.normpath(word) for value, _ in options.get('HookDir', [])
                                for word in value.split()]
    if 'HookDir' not in options:
        folders.append('/etc/pacman.d/hooks')
    active = {}
    for folder in dict.fromkeys(folders):
        guard.append(folder)
        for path in listing(folder.lstrip('/'), ('.hook',)):
            active[os.path.basename(path)] = path
            guard.append(path)
    for path in sorted(active.values()):
        if os.path.realpath(os.path.join(root, path.lstrip('/'))) == '/dev/null':
            continue
        raw = read(path)
        if raw is None:
            continue
        command = alpm_hook(raw)
        if command is None:
            gaps.append(f'{path} names no command: pacman does not run it as written')
        else:
            add_hook('pacman', path, 'Exec', command, vendor=shipped.get(path))
    if options.get('XferCommand'):
        value, where = options['XferCommand'][-1]
        add_hook('pacman', where, 'XferCommand', value)


# ------------------------------------------------------------------ zypper

ZYPP_TRUE, ZYPP_FALSE = frozenset({'yes', 'true', 'on', 'always', '+'}), frozenset({'no', 'false', 'off', 'never', '-'})
ZYPP_CHECKS = ('gpgcheck', 'repo_gpgcheck', 'pkg_gpgcheck')
ZYPP_PLUGINS = '/usr/lib/zypp/plugins'
ZYPP_PLUGIN_KINDS = ('appdata', 'commit', 'services', 'system', 'urlresolver')
# A line whose name would hold one of these is no setting: libzypp reads it as more of the value above it.
ZYPP_NOT_A_NAME = re.compile(r'[:/?|,\\]')


class _ZyppSyntaxError(ValueError):
    pass


def zypp_bool(value):
    """libzypp's yes or no, or None for a value it takes as neither, which leaves the default in place."""
    text = (value or '').strip().lower()
    if re.fullmatch(r'[0-9]+', text):
        return int(text[:20]) != 0
    return True if text in ZYPP_TRUE else False if text in ZYPP_FALSE else None


def zypp_ini(raw):
    """{section: {name: [values]}} as libzypp reads a .repo file: blanks around a line do not count, a line that
    starts with `#` or `;` is a comment, names keep their case, a section named twice is one, and a line with no name
    continues the value above it."""
    sections, section, key = {}, None, None
    for number, whole in enumerate(_lines(raw), 1):
        line = whole.strip()
        if not line or line[0] in '#;':
            continue
        if line[0] == '[':
            if ']' not in line:
                raise _ZyppSyntaxError(f'line {number}: a section name is not closed')
            section, key = sections.setdefault(line[1:line.index(']')], {}), None
            continue
        name, equals, value = line.partition('=')
        name = name.strip()
        if equals and name and not ZYPP_NOT_A_NAME.search(name):
            if section is None:
                raise _ZyppSyntaxError(f'line {number}: a setting outside a section')
            key = name
            section.setdefault(key, []).append(value.strip())
        elif key is None:
            raise _ZyppSyntaxError(f'line {number}: neither a setting nor more of one')
        else:
            section[key].append(line)
    return sections


def _zypp_settings(gaps, read, listing):
    """([settings], files): zypp.conf's [main], once as older libzypp reads it (the one file) and once as newer
    releases do, with the files in zypp.conf.d after it. Which one runs is not known from the files, so a check that
    is off in either is reported."""
    files, first = [], {}

    def main(path):
        raw = read(path)
        if raw is None:
            return {}
        files.append(path)
        try:
            return {k: v[-1] for k, v in zypp_ini(raw).get('main', {}).items()}
        except _ZyppSyntaxError as exc:
            gaps.append(f'{path} could not be parsed: {exc}')
            return {}
    first = main('/etc/zypp/zypp.conf')
    if not files:
        first = main('/usr/etc/zypp/zypp.conf')
    parts = {}
    for folder in ('usr/etc/zypp/zypp.conf.d', 'etc/zypp/zypp.conf.d'):
        for path in listing(folder, ('.conf',)):
            parts[os.path.basename(path)] = path
    merged = dict(first)
    for name in sorted(parts):
        merged.update(main(parts[name]))
    return [first] if merged == first else [first, merged], files


def zypp_checks(repo, settings):
    """(rule, what it does) when libzypp checks less than it does by default, or None; from RepoInfo's own rules.

    `repo` and `settings` give each of ZYPP_CHECKS as True, False or None for not set. A source's own gpgcheck also
    sets aside the general repo_gpgcheck and pkg_gpgcheck."""
    def effective(name):
        if repo[name] is not None or (name != 'gpgcheck' and repo['gpgcheck'] is not None):
            return repo[name]
        return settings[name]
    general, metadata, packages = (effective(name) for name in ZYPP_CHECKS)
    if general is None:
        general = True
    if metadata is not True and packages is not True and (not general or (metadata is False and packages is False)):
        return 'PACKAGE_SIGNATURES_OFF', 'checks neither the source\'s signature nor its packages\''
    if metadata is False:
        return 'PACKAGE_SIGNATURE_CHECK_WEAKENED', 'accepts the source with no signature'
    if packages is False and general:
        return 'PACKAGE_SIGNATURE_CHECK_WEAKENED', 'accepts packages with no signature from an unsigned source'
    return None


def _zypper(root, gaps, read, listing, weaken, add_source, add_hook, keyring, rpm_keys, guard, **_):
    views, files = _zypp_settings(gaps, read, listing)
    guard += ['/etc/zypp', *files]
    generals = [{name: zypp_bool(view.get(name)) for name in ZYPP_CHECKS} for view in views]
    unset = dict.fromkeys(ZYPP_CHECKS)
    for view, general in zip(views, generals, strict=True):
        found = zypp_checks(unset, general)
        if found:
            said = ', '.join(f'{name}={view[name]}' for name in ZYPP_CHECKS if general[name] is not None)
            weaken(found[0], 'zypper:gpgcheck', f'{" and ".join(files)} set {said}: zypper {found[1]}, for every '
                                                'source that does not set its own', files[-1])
    config = views[-1].get('configdir') or '/etc/zypp'

    def folder(key, name):
        return os.path.normpath(views[-1].get(key) or f'{config}/{name}')
    repos, services, variables = folder('reposdir', 'repos.d'), folder('servicesdir', 'services.d'), \
        folder('varsdir', 'vars.d')
    known = {}
    for path in listing(variables.lstrip('/'), None):
        raw = read(path) if _is(root, path) else None
        if raw is not None:
            known[os.path.basename(path)] = _lines(raw)[0].strip()
        guard.append(path)

    def expand(value):
        return re.sub(r'\$(?:\{(\w+)\}|(\w+))', lambda m: known.get(m.group(1) or m.group(2), m.group(0)), value,
                      flags=re.ASCII)

    def sections(where, suffix):
        guard.append(where)
        for path in listing(where.lstrip('/'), (suffix,)):
            guard.append(path)
            if os.path.basename(path).startswith('.'):
                continue
            raw = read(path)
            if raw is None:
                continue
            try:
                parsed = zypp_ini(raw)
            except _ZyppSyntaxError as exc:
                gaps.append(f'{path} could not be parsed, and zypper stops at it too: {exc}')
                continue
            for name, written in parsed.items():
                values = {key: [expand(v) for v in listed] for key, listed in written.items()}
                if zypp_bool(values.get('enabled', [''])[-1]) is not False:
                    yield path, name, values

    def transport(uri, name, path):
        if re.search(r'[?&]ssl_verify=(?:no|0|false|off|host|peer)(?:&|$)', uri):
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'zypper-repo:{name}:ssl_verify',
                   f'source {name} in {path} turns off part of the HTTPS check ({_plain(uri)})', path)

    found_any = False
    for path, name, values in sections(repos, '.repo'):
        found_any = True
        own = {check: zypp_bool(values.get(check, [''])[-1]) for check in ZYPP_CHECKS}
        weak = next((w for w in (zypp_checks(own, general) for general in generals) if w), None)
        if weak and any(value is not None for value in own.values()):
            said = ', '.join(f'{check}={values[check][-1]}' for check in ZYPP_CHECKS if own[check] is not None)
            weaken(weak[0], f'zypper-repo:{name}', f'source {name} in {path} sets {said}: zypper {weak[1]}', path)
        trusts, named = [], [word for value in values.get('gpgkey', []) for word in value.split()]
        for word in named:
            if word.startswith(('http://', 'ftp://')):
                weaken('PACKAGE_SIGNATURE_CHECK_WEAKENED', f'zypper-repo:{name}:gpgkey',
                       f'source {name} in {path} fetches its signing key over an unverified connection '
                       f'({_plain(word)})', path)
            elif word.startswith('file:///'):
                trusts += keyring('zypper', word[len('file://'):], 'named')
                guard.append(word[len('file://'):])
        uris = [word for value in values.get('baseurl', []) for word in value.split()] or \
            [word for key in ('mirrorlist', 'metalink') for word in values.get(key, [])[:1]]
        for uri in uris:
            transport(uri, name, path)
            add_source('zypper', path, _plain(uri), name,
                       ' '.join(_plain(word) for word in named) or 'every key rpm trusts', path, trusts=set(trusts))
    for path, name, values in sections(services, '.service'):
        for uri in values.get('url', [])[-1:]:
            # A service is a list of sources that its server decides.
            transport(uri, name, path)
            add_source('zypper', path, _plain(uri), f'service {name}', 'every key rpm trusts', path)
    if found_any:
        rpm_keys('zypper')
    for kind in ZYPP_PLUGIN_KINDS:
        guard.append(f'{ZYPP_PLUGINS}/{kind}')
        for path in listing(f'{ZYPP_PLUGINS}/{kind}'.lstrip('/'), None):
            here = os.path.join(root, path.lstrip('/'))
            guard.append(path)
            if os.path.isfile(here) and os.stat(here).st_mode & 0o111:
                add_hook('zypper', path, f'{kind} plugin', path)


# ------------------------------------------------------------------ apk

APK_KEY_FOLDERS = ('etc/apk/keys', 'lib/apk/keys', 'usr/lib/apk/keys')
APK_LIST_FOLDERS = ('etc/apk/repositories.d', 'lib/apk/repositories.d')
APK_HOOK_FOLDERS = ('etc/apk/commit_hooks.d', 'lib/apk/commit_hooks.d')
APK_RELEASE = re.compile(r'(.+?)/((?:v\d+(?:\.\d+)*|edge|latest-stable)(?:/.*)?)')


def _der(data, at):
    """(tag, value, next) of the DER item at `at`."""
    tag, length, at = data[at], data[at + 1], at + 2
    if length & 0x80:
        size = length & 0x7F
        if not 1 <= size <= 4:
            raise ValueError('a length that cannot be read')
        length, at = int.from_bytes(data[at:at + size], 'big'), at + size
    if at + length > len(data):
        raise ValueError('it is cut short')
    return tag, data[at:at + length], at + length


def apk_key(raw):
    """An apk public key file as a key record. Its fingerprint is the SHA-256 of the key's own bytes."""
    match = re.search(rb'-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----', raw, re.S)
    if not match:
        raise ValueError('not a public key')
    try:
        data = base64.b64decode(b''.join(match.group(1).split()), validate=True)
        _, whole, _ = _der(data, 0)
        _, algorithm, after = _der(whole, 0)
        _, oid, _ = _der(algorithm, 0)
        kind, bits = 'unknown', None
        if oid == bytes.fromhex('2a864886f70d010101'):
            _, packed, _ = _der(whole, after)
            _, pair, _ = _der(packed[1:], 0)
            kind, bits = 'RSA', int.from_bytes(_der(pair, 0)[1], 'big').bit_length()
        elif oid == bytes.fromhex('2a8648ce3d0201'):
            kind = 'ECDSA'
        elif oid == bytes.fromhex('2b6570'):
            kind, bits = 'Ed25519', 256
    except (IndexError, ValueError):
        raise ValueError('the public key in it cannot be read') from None
    return dict(fingerprint=hashlib.sha256(data).hexdigest().upper(), version=4, algorithm=kind, bits=bits,
                created=None, uid='')


def apk_repositories(text, path, variables, gaps):
    """[(address, tag)] from a repositories file, one for each component. Lines apk refuses are listed as gaps."""
    found = []
    for number, whole in enumerate(text.split('\n'), 1):
        words = whole.split()
        if not words or words[0].startswith('#'):
            continue
        if words[0] == 'set':
            keep = '-default' in words[1:]
            for word in words[1:]:
                name, equals, value = word.partition('=')
                if equals and re.fullmatch(r'[A-Za-z]\w*', name, re.ASCII) and not (keep and name in variables):
                    variables[name] = value
            continue
        tag = words.pop(0) if words[0].startswith('@') else ''
        kind = words.pop(0) if words and words[0] in ('ndx', 'v2', 'v3') else None
        if not words or not words[0].startswith(('/', 'http://', 'https://', 'file://', '$')):
            # The address is left out of the message: it may hold a password.
            gaps.append(f'{path} line {number} is not a source apk reads, and was not checked')
            continue
        missing = set()

        def expand(word, missing=missing):
            def value(match):
                name = match.group(1)
                if name not in variables and name != 'APK_ARCH':
                    missing.add(name)
                return variables.get(name, match.group(0))
            return re.sub(r'\$\{(\w+)\}', value, word, flags=re.ASCII)
        base, *parts = (expand(word) for word in words)
        if missing:
            gaps.append(f'{path} line {number} uses {", ".join(sorted(missing))}, which is not set: apk passes the '
                        'line over')
            continue
        for part in parts if parts and kind != 'ndx' else ['']:
            found.append((base.rstrip('/') + ('/' + part if part else ''), tag))
    return found


def _apk(root, gaps, read, listing, weaken, add_source, add_hook, add_key, guard, **_):
    guard.append('/etc/apk')
    # The first of the two that exists is the only one read. One long option a line, its argument after a blank.
    config = next((p for p in ('/etc/apk/config', '/lib/apk/config') if _is(root, p, os.path.exists)), None)
    options = []
    if config:
        guard.append(config)
        for whole in _lines(read(config) or b''):
            if whole and not whole.startswith('#') and not whole[0].isspace():
                name, *value = whole.split(None, 1)
                options.append((name, value[0].strip() if value else ''))
    lists, keys_from, extra = None, None, []
    for name, value in options:
        # These two take no argument: apk warns about one and passes the line over.
        if name == 'allow-untrusted' and not value:
            weaken('PACKAGE_SIGNATURES_OFF', 'apk:allow-untrusted',
                   f'{config} sets allow-untrusted: apk installs packages with no signature or an unknown one', config)
        elif (name == 'no-check-certificate' and not value) or \
                (name == 'check-certificate' and value.lower() in ('no', 'false', 'off', '0')):
            weaken('PACKAGE_TRANSPORT_WEAKENED', 'apk:check-certificate',
                   f'{config} sets {name}: apk does not check the HTTPS certificate', config)
        elif name in ('repositories-file', 'keys-dir') and value:
            weaken('PACKAGE_CONFIG_REDIRECTED', f'apk:{name}', f'{config} sets {name} {value}', config, value=value)
            if name == 'keys-dir':
                keys_from = value
            else:
                lists = value
        elif name == 'repository' and value:
            extra.append(value)
    if lists:
        paths = [lists if lists.startswith('/') else '/' + lists]
    else:
        by_name = {}
        for folder in APK_LIST_FOLDERS:
            guard.append('/' + folder)
            for path in listing(folder, ('.list',)):
                if not os.path.basename(path).startswith('.'):
                    by_name.setdefault(os.path.basename(path), path)
        paths = ['/etc/apk/repositories', *(by_name[name] for name in sorted(by_name))]
    variables, sources = {}, [(config, uri, '') for uri in extra]
    for path in paths:
        raw = read(path)
        if raw is None:
            if path == lists or (path == '/etc/apk/repositories' and len(paths) == 1):
                gaps.append(f'{path} is missing or could not be read: apk\'s sources are not known')
            continue
        guard.append(path)
        sources += [(path, uri, tag) for uri, tag in apk_repositories(raw.decode('utf-8', 'replace'), path, variables,
                                                                      gaps)]
    for path, uri, tag in sources:
        # The release and component are the suite, so that a new release reads as one and a new server as another.
        match = APK_RELEASE.fullmatch(_plain(uri))
        server, suite = match.groups() if match else (_plain(uri), '')
        add_source('apk', path, server, ' '.join(filter(None, (suite, tag))), 'every key in apk\'s key folder', path)
    for folder in [keys_from.lstrip('/')] if keys_from else APK_KEY_FOLDERS:
        guard.append('/' + folder)
        for path in listing(folder, None):
            guard.append(path)
            raw = read(path) if _is(root, path) else None
            if raw is None:
                continue
            try:
                add_key('apk', dict(apk_key(raw), uid=os.path.basename(path)), path, 'all')
            except ValueError as exc:
                gaps.append(f'{path}: {exc}')
    hooks = {}
    for folder in APK_HOOK_FOLDERS:
        guard.append('/' + folder)
        for path in listing(folder, None):
            name = os.path.basename(path)
            if not name.startswith('.') and _is(root, path):
                hooks.setdefault(name, path)
                guard.append(path)
    for path in hooks.values():
        if stat.S_IMODE(os.stat(os.path.join(root, path.lstrip('/'))).st_mode) & 0o111:
            add_hook('apk', path, 'commit hook', path)
