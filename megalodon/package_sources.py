"""Package sources and signing keys: where updates come from and who may sign them.

Every package the machine installs is checked against a signing key, and comes
from a source the package manager is told about. An intruder who can add a key,
point a source at their own server, or turn signature checks off gets their own
code installed as root by the next routine update; one who adds a package
manager hook gets a command run as root on every install (ATT&CK T1195.002,
T1553, T1546.016). `megalodon packages` records the sources, keys and hooks and
reports:

* sources whose signatures are not checked, or are checked less strictly:
  apt's `trusted=yes` and allow-insecure options, dnf and yum's `gpgcheck=0`,
  and the same switches set for every source in the configuration;
* signing keys added, and keys moved to where apt trusts them for every source;
* sources added, and sources pointed at a different server or key;
* package manager hooks (apt's Pre-Invoke and Post-Invoke commands, dpkg's own
  pre-invoke, post-invoke and status-logger, dnf's post-transaction actions)
  added, and hooks that run from a temporary folder or fetch from the network;
* the same for pacman, zypper and apk, which package_managers.py reads; a
  package manager that is here and not read is a gap;
* source lists, keyrings and their folders that an ordinary account can change.

Read-only: files are only read. Keys are read from the keyring files directly,
not with gpg, which would create files in a home folder. On rpm systems the
imported keys are listed with `rpm -q`, which only reads.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import string
import subprocess
import tempfile

SCHEMA = 'megalodon-package-sources-v1'
REPORT_SCHEMA = 'megalodon-package-sources-report-v1'
DEFAULT_MANIFEST = '~/.config/megalodon/packages.json'
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_FILES = 4096
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
TRUSTED_UID, TRUSTED_GID = 0, 0
TEMPORARY = ('/tmp/', '/var/tmp/', '/dev/shm/')

# apt reads keys in these for every source that does not name its own key.
APT_GLOBAL_KEYRINGS = ('etc/apt/trusted.gpg',)
APT_GLOBAL_KEY_FOLDERS = ('etc/apt/trusted.gpg.d',)
# Keys here are used only by sources that name them with signed-by.
APT_NAMED_KEY_FOLDERS = ('etc/apt/keyrings', 'usr/share/keyrings')
RPM_KEY_FOLDERS = ('etc/pki/rpm-gpg',)
# Who can change these decides what gets installed.
GUARDED = ('etc/apt', 'etc/apt/sources.list.d', 'etc/apt/apt.conf.d', 'etc/apt/preferences.d', 'etc/apt/trusted.gpg.d',
           'etc/apt/keyrings', 'usr/share/keyrings', 'etc/yum.repos.d', 'etc/yum/repos.d', 'etc/distro.repos.d',
           'etc/dnf', 'etc/dnf/plugins', 'etc/pki/rpm-gpg', 'etc/dpkg', 'etc/dpkg/dpkg.cfg.d')
# The folders dnf reads sources from when `[main]` sets no `reposdir` (libdnf's default; yum's is the first two).
DNF_REPO_FOLDERS = ('/etc/yum.repos.d', '/etc/yum/repos.d', '/etc/distro.repos.d')

# apt configuration names (lower case) that weaken signature checks, by how much.
APT_WEAKENING = {
    'apt::get::allowunauthenticated': ('PACKAGE_SIGNATURES_OFF', 'installs packages whose signatures do not verify'),
    'acquire::allowinsecurerepositories': ('PACKAGE_SIGNATURE_CHECK_WEAKENED', 'accepts sources with no signature'),
    'acquire::allowdowngradetoinsecurerepositories': ('PACKAGE_SIGNATURE_CHECK_WEAKENED',
                                                       'accepts a signed source that stops being signed'),
    'acquire::allowweakrepositories': ('PACKAGE_SIGNATURE_CHECK_WEAKENED', 'accepts signatures made with weak '
                                                                           'algorithms'),
    'acquire::check-valid-until': ('PACKAGE_SIGNATURE_CHECK_WEAKENED', 'accepts old signed lists, so updates can be '
                                                                       'held back'),
    'acquire::https::verify-peer': ('PACKAGE_TRANSPORT_WEAKENED', 'does not check the HTTPS certificate'),
    'acquire::https::verify-host': ('PACKAGE_TRANSPORT_WEAKENED', 'does not check the HTTPS host name'),
}
# A false value is the weak one for these; a true value for the rest.
APT_WEAK_WHEN_FALSE = frozenset({'acquire::check-valid-until', 'acquire::https::verify-peer',
                                 'acquire::https::verify-host'})
# apt options on a single source.
SOURCE_WEAKENING = {
    'trusted': ('PACKAGE_SIGNATURES_OFF', 'is trusted without a signature', 'yes'),
    'allow-insecure': ('PACKAGE_SIGNATURE_CHECK_WEAKENED', 'is accepted with no signature', 'yes'),
    'allow-downgrade-to-insecure': ('PACKAGE_SIGNATURE_CHECK_WEAKENED', 'is accepted if it stops being signed', 'yes'),
    'allow-weak': ('PACKAGE_SIGNATURE_CHECK_WEAKENED', 'is accepted with weak signatures', 'yes'),
    'check-valid-until': ('PACKAGE_SIGNATURE_CHECK_WEAKENED', 'is accepted with old signed lists', 'no'),
}
# apt hooks: each value is a command run as root.
APT_HOOKS = ('dpkg::pre-invoke', 'dpkg::post-invoke', 'dpkg::post-invoke-success', 'dpkg::pre-install-pkgs',
             'apt::update::pre-invoke', 'apt::update::post-invoke', 'apt::update::post-invoke-success',
             'apt::update::post-invoke-stats',
             # The apt command's own: around an install or upgrade, and the hooks it hands each action to (Install,
             # Upgrade, Search).
             'apt::install::pre-invoke', 'apt::install::post-invoke-success', 'aptcli::hooks',
             # The proxy command, in both of the spellings apt reads.
             'acquire::http::proxy-auto-detect', 'acquire::https::proxy-auto-detect',
             'acquire::http::proxyautodetect', 'acquire::https::proxyautodetect',
             # Which programs apt runs in place of dpkg, gpgv and its download methods.
             'dir::bin')
# Where apt reads its sources and keys from; set anywhere, they move what apt trusts out of sight.
APT_LOCATIONS = frozenset({'dir', 'dir::etc', 'dir::etc::trusted', 'dir::etc::trustedparts', 'dir::etc::sourcelist',
                           'dir::etc::sourceparts', 'dir::etc::main', 'dir::etc::parts'})
# dpkg's own settings, in the order dpkg reads them: each file in the folder whose name is letters, digits, `_` and
# `-` only, then dpkg.cfg, then root's own file. apt runs dpkg, so a command set here runs as root on every update.
DPKG_CONFIG_FOLDER = 'etc/dpkg/dpkg.cfg.d'
DPKG_CONFIG_FILES = ('etc/dpkg/dpkg.cfg', 'root/.dpkg.cfg')
DPKG_CONFIG_NAME = re.compile(r'[A-Za-z0-9_-]+')
DPKG_HOOKS = ('pre-invoke', 'post-invoke', 'status-logger')
DPKG_OPTION = re.compile(r'[A-Za-z0-9-]*')
DPKG_SPACE = ' \t\n\v\f\r'
DNF_ACTION_FOLDERS = ('etc/dnf/plugins/post-transaction-actions.d', 'etc/dnf/libdnf5-plugins/actions.d')
FETCHERS = re.compile(r'(?:^|[\s;&|(`/"\'])(?:curl|wget|nc|ncat|socat|telnet)(?=[\s;&|)`"\']|$)|/dev/(?:tcp|udp)/')

RULES = {
    'PACKAGE_SIGNATURES_OFF': ('CRITICAL', ['T1553', 'T1195.002'],
                               'Packages are installed without a signature check: whoever can answer for the '
                               'source decides what runs as root.'),
    'PACKAGE_CONFIG_WRITABLE': ('HIGH', ['T1195.002', 'T1546.016'],
                                'A source list, keyring, package manager setting or their folder can be changed by '
                                'an ordinary account.'),
    'SIGNING_KEY_ADDED': ('HIGH', ['T1553', 'T1195.002'],
                          'A package signing key was added. Adding a vendor\'s source does this; so does an intruder '
                          'who wants their own packages accepted.'),
    'PACKAGE_SOURCE_REDIRECTED': ('HIGH', ['T1195.002'], 'A package source now points at a different server.'),
    'PACKAGE_CONFIG_REDIRECTED': ('HIGH', ['T1553', 'T1195.002'],
                                  'A package manager is told to read its sources, keys or settings from somewhere '
                                  'else.'),
    'PACKAGE_SOURCE_CHANGED': ('HIGH', ['T1553', 'T1195.002'], 'A package source now trusts a different key.'),
    'PACKAGE_MANAGER_HOOK_ADDED': ('HIGH', ['T1546.016'],
                                   'A command now runs as root whenever packages are installed or lists refreshed.'),
    'PACKAGE_MANAGER_HOOK_SUSPICIOUS': ('HIGH', ['T1546.016'],
                                        'A package manager hook runs from a temporary folder or fetches from the '
                                        'network.'),
    'PACKAGE_SIGNATURE_CHECK_WEAKENED': ('HIGH', ['T1553', 'T1195.002'],
                                         'Signatures are checked less strictly than the default.'),
    'PACKAGE_SOURCE_ADDED': ('MEDIUM', ['T1195.002'], 'A package source was added.'),
    'PACKAGE_INDEX_MIXED': ('MEDIUM', ['T1195.002'],
                            'pip installs from more than one index and takes the higher version: a package with an '
                            'internal name can be replaced from the other index (dependency confusion).'),
    'PACKAGE_TRANSPORT_WEAKENED': ('MEDIUM', ['T1557'],
                                   'The connection to a source is not verified. Signatures still protect packages, '
                                   'but a keys or lists download is open to whoever is in the middle.'),
    'PACKAGE_LOCKFILE_FOREIGN_HOST': ('MEDIUM', ['T1195.002'],
                                      'A lockfile downloads packages from a host none of its project\'s registries '
                                      'names. npm ci fetches each package from the URL in the lockfile, so an edited '
                                      'lockfile installs code from anywhere.'),
    'WEAK_SIGNING_KEY': ('MEDIUM', ['T1553'], 'A trusted signing key is too short or uses an old algorithm.'),
}


# The package managers every baseline covers. One written before `readers` was kept covers only these.
FIRST_READERS = ('apt', 'dnf')


class PackageSourcesError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _finding(rule, subject, detail, severity=None, **extra):
    default, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity or default, techniques=techniques, subject=subject, detail=detail,
                summary=summary, **extra)


# ------------------------------------------------------------------ reading files under a root

def _under(root, path):
    return os.path.join(root, path.lstrip('/'))


def _read(root, path, gaps):
    """A file's bytes. A named pipe is not read: any account can put one where its own .npmrc or pip.conf goes, and
    opening it would wait until something wrote to it, stopping the check there."""
    try:
        fd = os.open(_under(root, path), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as stream:
            if stat.S_ISFIFO(os.fstat(fd).st_mode):
                gaps.append(f'{path} could not be read: it is a named pipe')
                return None
            raw = stream.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        gaps.append(f'{path} could not be read: {exc.strerror}')
        return None
    except ValueError:                          # a NUL in the path, as a source's %00 gives
        gaps.append(f'{path!r} could not be read: the name holds a NUL byte')
        return None
    if len(raw) > MAX_FILE_BYTES:
        gaps.append(f'{path} is larger than {MAX_FILE_BYTES // 1024 // 1024} MB and was not read')
        return None
    return raw


def _listing(root, folder, gaps, suffixes=None):
    try:
        names = sorted(os.listdir(_under(root, folder)))
    except FileNotFoundError:
        return []
    except OSError as exc:
        gaps.append(f'/{folder} could not be listed: {exc.strerror}')
        return []
    if len(names) > MAX_FILES:
        gaps.append(f'/{folder} has {len(names)} entries; only the first {MAX_FILES} were read')
        names = names[:MAX_FILES]
    return ['/' + folder + '/' + n for n in names if suffixes is None or n.endswith(suffixes)]


# ------------------------------------------------------------------ OpenPGP keys

ALGORITHMS = {1: 'RSA', 2: 'RSA', 3: 'RSA', 16: 'ElGamal', 17: 'DSA', 18: 'ECDH', 19: 'ECDSA', 22: 'EdDSA',
              27: 'Ed25519', 28: 'X25519', 29: 'Ed448', 30: 'X448'}


def _dearmor(text):
    """The binary packets of every armored block in `text`."""
    blocks = []
    for match in re.finditer(r'-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----', text,
                             re.S):
        body = match.group(1).strip('\r\n').splitlines()
        # Armor headers (Version:, Comment:) end at the first blank line.
        if any(not line.strip() for line in body):
            body = body[next(i for i, line in enumerate(body) if not line.strip()) + 1:]
        data = ''.join(line.strip() for line in body if line.strip() and not line.strip().startswith('='))
        try:
            blocks.append(base64.b64decode(data, validate=True))
        except ValueError:
            raise ValueError('an armored key block is not valid base64') from None
    return blocks


def _packets(data):
    """(tag, body) for each OpenPGP packet; raises ValueError on a malformed one."""
    at = 0
    while at < len(data):
        first = data[at]
        if not first & 0x80:
            raise ValueError('not an OpenPGP keyring')
        at += 1
        if first & 0x40:
            tag = first & 0x3F
            if at >= len(data):
                raise ValueError('truncated packet')
            octet = data[at]
            if octet < 192:
                length, at = octet, at + 1
            elif octet < 224:
                if at + 1 >= len(data):
                    raise ValueError('truncated packet')
                length, at = ((octet - 192) << 8) + data[at + 1] + 192, at + 2
            elif octet == 255:
                length, at = int.from_bytes(data[at + 1:at + 5], 'big'), at + 5
            else:
                raise ValueError('a key packet with a partial length')
        else:
            tag, kind = (first >> 2) & 0x0F, first & 0x03
            if kind == 3:
                length = len(data) - at
            else:
                size = (1, 2, 4)[kind]
                length, at = int.from_bytes(data[at:at + size], 'big'), at + size
        if at + length > len(data):
            raise ValueError('truncated packet')
        yield tag, data[at:at + length]
        at += length


def _key(body):
    """{fingerprint, version, algorithm, bits, created} for a public key packet body."""
    version = body[0] if body else 0
    if version == 4 and len(body) >= 6:
        fingerprint = hashlib.sha1(b'\x99' + len(body).to_bytes(2, 'big') + body).hexdigest()
        algorithm, material = body[5], body[6:]
    elif version in (5, 6) and len(body) >= 10:
        fingerprint = hashlib.sha256((b'\x9a' if version == 5 else b'\x9b') + len(body).to_bytes(4, 'big')
                                     + body).hexdigest()
        algorithm, material = body[5], body[10:]
    elif version in (2, 3) and len(body) >= 8:
        # Version 3 keys are fingerprinted with MD5 over the key numbers; they are weak whatever their size.
        fingerprint = hashlib.md5(body[8:]).hexdigest()
        algorithm, material = body[7], body[8:]
    else:
        raise ValueError(f'a version {version} key')
    bits = None
    if ALGORITHMS.get(algorithm) in ('RSA', 'DSA', 'ElGamal') and len(material) >= 2:
        bits = int.from_bytes(material[:2], 'big')
    elif algorithm in (27, 28):
        bits = 256
    elif algorithm in (29, 30):
        bits = 448
    created = int.from_bytes(body[1:5], 'big')
    return dict(fingerprint=fingerprint.upper(), version=version, algorithm=ALGORITHMS.get(algorithm, str(algorithm)),
                bits=bits, created=datetime.fromtimestamp(created, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))


def read_keys(raw):
    """Primary keys in a keyring file, armored or binary, each with its first user ID."""
    if raw[:6] == b'-----B' or b'-----BEGIN PGP PUBLIC KEY BLOCK-----' in raw[:4096]:
        blocks = _dearmor(raw.decode('ascii', 'replace'))
    elif raw[8:12] == b'KBXf':
        raise ValueError('a GnuPG keybox, which apt cannot read')
    else:
        blocks = [raw]
    keys, current = [], None
    for block in blocks:
        for tag, body in _packets(block):
            if tag == 6:
                current = dict(_key(body), uid='')
                keys.append(current)
            elif tag == 13 and current is not None and not current['uid']:
                current['uid'] = body[:256].decode('utf-8', 'replace')
    return keys


def weak(key):
    if key['version'] < 4:
        return f"a version {key['version']} key"
    if key['algorithm'] in ('RSA', 'DSA', 'ElGamal') and (key['bits'] or 0) < 2048:
        return f"{key['algorithm']} {key['bits']} bits"
    return None


# ------------------------------------------------------------------ apt

def _tokens(text):
    """apt configuration tokens, with comments removed. `#include` and `#clear` are apt's directives, not comments,
    and come out as words."""
    pattern = re.compile(r'"([^"]*)"|(/\*.*?\*/)|((?://|#(?!include|clear))[^\n]*)|([{};])|([^\s{};"]+)', re.S)
    for match in pattern.finditer(text):
        quoted, _block, _comment, punct, word = match.groups()
        if quoted is not None:
            yield 'string', quoted
        elif punct:
            yield punct, punct
        elif word:
            yield 'word', word


def apt_options(text):
    """[(name in lower case, value)] for every value an apt configuration file sets, list items included."""
    found, scope, name, value = [], [], None, None
    for kind, token in _tokens(text):
        if kind == 'word':
            if name is None:
                name = token
            elif value is None:
                value = token
        elif kind == 'string':
            if name is None:
                # A bare value inside a list block, such as DPkg::Post-Invoke { "command"; };
                found.append(('::'.join(scope).lower(), token))
            else:
                value = token
        elif kind == '{':
            scope.append(name or '')
            name, value = None, None
        elif kind == ';':
            if name is not None and value is not None:
                found.append(('::'.join(scope + [name]).lower(), value))
            name, value = None, None
        elif kind == '}':
            if scope:
                scope.pop()
            name, value = None, None
    return found


def apt_reads(name, extensions):
    """Whether apt reads a file of this name in one of its .d folders: letters, digits, `_`, `-`, `.` and `:`, not
    starting with a dot, and ending in one of `extensions`, where '' is a name with no extension at all. So apt reads
    `50hook:local` in apt.conf.d, and skips `60local.cfg`, `.hidden`, `x.conf.bak` and `x+y.list`."""
    if not re.fullmatch(r'[A-Za-z0-9_:-][A-Za-z0-9_.:-]*', name):
        return False
    return any(name.endswith(extension) for extension in extensions if extension) or (
        '' in extensions and '.' not in name)


MAX_APT_INCLUDE_DEPTH = 10          # apt refuses deeper nesting


def _apt_conf_options(root, path, gaps, depth=0, includes=None):
    """[(file, name, value)] for every value apt reads from `path`, in its order: a file or folder it `#include`s is
    read in place, as apt reads it, and `#clear NAME` comes out as ('#clear', NAME) for the caller to erase. Every
    file and folder included is added to `includes`, empty ones too: whoever can write one can add settings."""
    includes = [] if includes is None else includes
    raw = _read(root, path, gaps)
    if raw is None:
        if depth:       # apt stops with an error on an included file it cannot open
            gaps.append(f'{path}, which apt is told to include, is missing: apt stops with an error')
        return []
    found = []
    for name, value in apt_options(raw.decode('utf-8', 'replace')):
        if name.endswith(('::#include', '::#clear')):
            gaps.append(f'{path} has a {name.rpartition("::")[2]} inside a block: apt stops with an error')
        elif name == '#clear':
            found.append((path, name, value))
        elif name != '#include':
            found.append((path, name, value))
        elif depth >= MAX_APT_INCLUDE_DEPTH:
            gaps.append(f'{path} includes {value} more than {MAX_APT_INCLUDE_DEPTH} levels deep: apt stops with an '
                        'error')
        elif not value.startswith('/'):
            # apt opens it from whatever folder apt was started in.
            gaps.append(f'{path} includes {value}, a relative path apt reads from the folder it runs in: not read')
        elif value.endswith('/') and len(value) > 2:
            # A folder is read as apt.conf.d is: its files apt reads, in name order.
            folder = value.strip('/')
            includes.append('/' + folder)
            if not os.path.isdir(_under(root, folder)):
                # apt stops with an error: "List of files can't be created".
                gaps.append(f'{path} includes {value}, which is not a folder: apt stops with an error')
                continue
            for each in _listing(root, folder, gaps):
                if apt_reads(each.rsplit('/', 1)[1], ('', '.conf')):
                    includes.append(each)
                    found += _apt_conf_options(root, each, gaps, depth + 1, includes)
        else:
            includes.append(value)
            found += _apt_conf_options(root, value, gaps, depth + 1, includes)
    return found


def _apt_conf_files(root, gaps):
    files = [path for path in _listing(root, 'etc/apt/apt.conf.d', gaps)
             if apt_reads(path.rsplit('/', 1)[1], ('', '.conf'))]
    # apt reads apt.conf.d in name order, then apt.conf: a later file overrides an earlier one.
    return files + ['/etc/apt/apt.conf']


# Where apt looks, as apt resolves it: Dir::Etc under Dir, the rest under Dir::Etc unless absolute.
APT_DEFAULTS = {'dir::etc::sourcelist': 'sources.list', 'dir::etc::sourceparts': 'sources.list.d',
                'dir::etc::trusted': 'trusted.gpg', 'dir::etc::trustedparts': 'trusted.gpg.d'}


def apt_locations(settings):
    """{setting: absolute path} for the sources and keys apt reads, given the effective settings."""
    base = settings.get('dir', '/') or '/'
    etc = settings.get('dir::etc', 'etc/apt/') or 'etc/apt/'
    etc = os.path.normpath(etc if etc.startswith('/') else os.path.join(base, etc))
    out = {}
    for name, default in APT_DEFAULTS.items():
        value = settings.get(name, default) or default
        out[name] = os.path.normpath(value if value.startswith('/') else os.path.join(etc, value))
    return out


def _false(value):
    return str(value).strip().lower() in ('0', 'no', 'false', 'off', 'disable')


# The white space of C's isspace() in the C locale, which apt splits words at.
APT_SPACE = ' \t\n\v\f\r'


def _apt_bool(value, default):
    """A yes or no as apt reads it (StringToBool in apt-pkg/contrib/strutl.cc): a number in any form strtol reads
    (`01`, `0x1`, `+1`) that is 0 or 1 once apt keeps it in an int, or no, false, without, off, disable and yes,
    true, with, on, enable in any case. Anything else is `default`.

    apt keeps strtol's long in an int, so only its low 32 bits count: `4294967297` is 1, `4294967296` is 0. strtol
    gives LONG_MAX for a number too big for a long (low bits not 0 or 1) and LONG_MIN for one too small (low bits 0)."""
    text = str(value)
    number = re.fullmatch(r'[ \t\n\v\f\r]*([+-]?)(0[xX][0-9A-Fa-f]+|0[0-7]*|[1-9][0-9]*)', text)
    if number or not text:                      # strtol reads an empty text as 0
        digits = number.group(2) if number else '0'
        base = 16 if digits[:2] in ('0x', '0X') else 8 if digits.startswith('0') else 10
        significant = (digits[2:] if base == 16 else digits).lstrip('0') or '0'
        # Past 64 bits in any of these bases, and maybe too long for int() to read: strtol's range is exceeded anyway.
        magnitude = int(significant, base) if len(significant) <= 22 else 2 ** 64
        if number and number.group(1) == '-':
            amount = -min(magnitude, 2 ** 63)
        else:
            amount = min(magnitude, 2 ** 63 - 1)
        kept = amount & 0xffffffff
        if kept in (0, 1):
            return bool(kept)
    lowered = text.lower()
    if lowered in ('no', 'false', 'without', 'off', 'disable'):
        return False
    if lowered in ('yes', 'true', 'with', 'on', 'enable'):
        return True
    return default


def _apt_word(text, at):
    """(word, where the next one starts) as apt's ParseQuoteWord reads one, or (None, at) where it reads none: a word
    ends at white space, except inside "..." or [...], its quotes are dropped and %XX is the byte XX."""
    while at < len(text) and text[at] == ' ':
        at += 1
    if at >= len(text):
        return None, at
    end = at
    while end < len(text) and text[end] not in APT_SPACE:
        if text[end] in '"[':
            end = text.find('"' if text[end] == '"' else ']', end + 1)
            if end < 0:
                return None, at
        end += 1
    word, i = [], at
    while i < end:
        if text[i] == '%' and i + 2 < end and all(c in string.hexdigits for c in text[i + 1:i + 3]):
            word.append(chr(int(text[i + 1:i + 3], 16)))
            i += 3
            continue
        if text[i] != '"':
            word.append(text[i])
        i += 1
    while end < len(text) and text[end] in APT_SPACE:
        end += 1
    return ''.join(word), end


def _apt_line(line):
    """(type, options, uri, suite, components) for one sources.list line as apt reads it, or None where apt reads no
    source (a blank line or comment) or refuses the line."""
    kind, _, rest = line.partition(next((c for c in line if c in ' \t\v'), ' '))
    if kind not in ('deb', 'deb-src') or not rest:
        return None
    at = 0
    while at < len(rest) and rest[at] in APT_SPACE:
        at += 1
    options = {}
    if rest[at:at + 1] == '[':
        at += 1
        while at < len(rest) and rest[at] in APT_SPACE:
            at += 1
        while rest[at:at + 1] != ']':
            option, after = _apt_word(rest, at)
            if option is None or len(option) < 3:
                return None
            if option.endswith(']'):           # the last option, with no space before the ]
                # apt steps back from the next word to the nearest literal ]. A %5d gives a ] that is not in the line;
                # with none before it, apt reads past the line's start and refuses the line.
                after = rest.rfind(']', 0, after + 1)
                if after < 0:
                    return None
                option = option[:-1]
            key, sep, value = option.partition('=')
            if not sep or not key or not value:
                return None
            options[key] = value
            at = after
        at += 1
        while at < len(rest) and rest[at] in APT_SPACE:
            at += 1
    uri, at = _apt_word(rest, at)
    suite, at = _apt_word(rest, at) if uri is not None else (None, at)
    if suite is None:
        return None
    components = []
    while (component := _apt_word(rest, at))[0] is not None:
        components.append(component[0])
        at = component[1]
    return kind, options, uri, suite, components


def _one_line_sources(text, path):
    """Sources in a sources.list file, as apt reads it (ParseFileOldStyle in apt-pkg/sourcelist.cc): a line ends at a
    newline, or for apt at a NUL; a # starts a comment unless it is inside an option's [...]; a form feed or carriage
    return inside a line is white space between words, not the end of the line."""
    sources = []
    for number, raw_line in enumerate(text.split('\n'), 1):
        line = raw_line.split('\0', 1)[0]
        cut, counted, opened = 0, 0, 0
        while (cut := line.find('#', cut)) >= 0:
            opened += line.count('[', counted, cut) - line.count(']', counted, cut)
            counted = cut
            if opened > 0:
                cut += 1
                continue
            line = line[:cut]
            break
        found = _apt_line(line.strip(' \t\r'))
        if found is None:
            continue
        kind, options, uri, suite, components = found
        sources.append(dict(file=path, line=number, type=kind, uris=[uri], suites=[suite], components=components,
                            options={key.lower().rstrip('+-'): value for key, value in options.items()}))
    return sources


def _tag_value(raw):
    """A deb822 field's value as apt's tag file gives it (pkgTagSection::Scan and Find): the white space after the
    colon is skipped, across a line's end only where the next line starts with a space, and the white space at the
    end is dropped. `Trusted:` then ` yes` on the next line is `yes`; with a tab there, it is not."""
    at = 0
    while at < len(raw) and raw[at] in APT_SPACE and not (raw[at] == '\n' and raw[at + 1:at + 2] != ' '):
        at += 1
    return raw[at:].rstrip(APT_SPACE)


def _deb822_sources(text, path):
    """Sources in a .sources file, as apt reads its stanzas (pkgTagSection::Scan in apt-pkg/tagfile.cc): a stanza ends
    only at an empty line, and a line that begins with any white space, a form feed too, continues the field above.
    A yes or no (Enabled, Trusted and the others) is read from the field's whole value as apt gives it."""
    sources = []
    for number, stanza in enumerate(re.split(r'\n(?:\r*\n)+', text), 1):
        fields, raw, last = {}, {}, None
        for line in stanza.split('\n'):
            if line.startswith('#'):
                continue
            if line[:1] and line[0] in APT_SPACE:
                if last:
                    fields[last] += '\n' + line.strip(APT_SPACE)
                    raw[last] += '\n' + line
                continue
            key, sep, value = line.partition(':')
            if sep:
                last = key.strip(APT_SPACE).lower()
                fields[last], raw[last] = value.strip(APT_SPACE), value
        if 'uris' not in fields or _apt_bool(_tag_value(raw.get('enabled', '')) or 'yes', True) is False:
            continue
        options = {k: v for k, v in fields.items() if k not in ('types', 'uris', 'suites', 'components', 'enabled')}
        options.update({k: _tag_value(raw[k]) for k in SOURCE_WEAKENING if k in raw})
        for kind in fields.get('types', 'deb').split():
            sources.append(dict(file=path, line=number, type=kind, uris=fields['uris'].split(),
                                suites=fields.get('suites', '').split(), components=fields.get('components', '').split(),
                                options=options))
    return sources


def apt_sources(root, gaps, source_list='/etc/apt/sources.list', source_parts='/etc/apt/sources.list.d'):
    files = [source_list] + [path for path in _listing(root, source_parts.lstrip('/'), gaps, ('.list', '.sources'))
                             if apt_reads(path.rsplit('/', 1)[1], ('.list', '.sources'))]
    found = []
    for path in files:
        raw = _read(root, path, gaps)
        if raw is None:
            continue
        text = raw.decode('utf-8', 'replace')
        found += _deb822_sources(text, path) if path.endswith('.sources') else _one_line_sources(text, path)
    return found


# ------------------------------------------------------------------ dnf and yum

# The values libdnf takes for a yes or no, in any case. Any other it refuses with a warning and passes over: the
# setting is as if the line were not there, so `enabled=2` leaves a source enabled.
DNF_BOOLEANS = {'1': True, 'yes': True, 'true': True, 'on': True, '0': False, 'no': False, 'false': False, 'off': False}


def _dnf_bool(value):
    """A dnf setting's yes or no, or None where it is unset or set to a value dnf passes over."""
    return None if value is None else DNF_BOOLEANS.get(value.lower())


# The folders dnf reads its variables from when `[main]` sets no `varsdir`; a later folder's value wins.
DNF_VAR_FOLDERS = ('/etc/yum/vars', '/etc/dnf/vars')


def _dnf_vars(root, folders, gaps):
    """dnf's variables from the files in `folders`: each file's name, and its first line."""
    found = {}
    for folder in folders:
        for path in _listing(root, folder.lstrip('/'), gaps):
            if os.path.isfile(_under(root, path)):
                raw = _read(root, path, gaps)
                if raw is not None:
                    found[path.rsplit('/', 1)[1]] = re.split(r'\r\n|\r|\n', raw.decode('utf-8', 'replace'), maxsplit=1)[0]
    return found


def _dnf_substitute(value, variables):
    """`value` with `$name` and `${name}` replaced as libdnf replaces them; a name it does not know stays as written
    (libdnf 0.69 takes no `${name:-word}`, and no backslash before a `$`)."""
    return re.sub(r'\$(?:\{(\w+)\}|(\w+))',
                  lambda m: variables.get(m.group(1) or m.group(2), m.group(0)), value, flags=re.ASCII)


def _fixed_part(pattern):
    """The folder above a pattern's first wildcard: `/srv/repos.*/x` gives `/srv`."""
    parts = pattern.split('/')
    return '/'.join(parts[:next(i for i, part in enumerate(parts) if glob.has_magic(part))]) or '/'


def _dnf_folders(root, patterns):
    """The folders `patterns` name, each a pattern dnf expands as `glob` does, as it lists the sources in them."""
    folders = []
    for pattern in patterns:
        if glob.has_magic(pattern):
            folders.extend(sorted('/' + os.path.relpath(match, root).lstrip('/')
                                  for match in glob.glob(_under(root, pattern)) if os.path.isdir(match)))
        else:
            folders.append(pattern)
    return list(dict.fromkeys(folders))


PLAIN_GPGCHECK, ALIAS_GPGCHECK = ('gpgcheck',), ('gpgcheck', 'pkg_gpgcheck')
LIBDNF_GLOBS = ('usr/lib64/libdnf.so.*', 'usr/lib/libdnf.so.*', 'usr/lib/*/libdnf.so.*')


def _libdnf5_version(root, runner):
    """libdnf5's version as numbers, from rpm on the running system; None when it is not known."""
    if root not in ('/', ''):
        return None
    try:
        output = runner(['rpm', '-q', 'libdnf5', '--qf', '%{VERSION}\n'])
    except (OSError, subprocess.SubprocessError):
        return None
    versions = [tuple(int(part) for part in line.split('.')) for line in output.split()
                if re.fullmatch(r'\d+(?:\.\d+)*', line)]
    return min(versions) if versions and len(versions) == len(output.split()) else None


def _dnf_readers(root, runner):
    """The names each kind of program that reads root's dnf settings takes gpgcheck from. dnf5 from 5.2.7 also
    takes `pkg_gpgcheck`; dnf 4, and libdnf, which PackageKit and microdnf use, do not. When dnf5's version is not
    known, it is read both ways."""
    if not os.path.lexists(_under(root, '/usr/bin/dnf5')):
        return (PLAIN_GPGCHECK,)
    version = _libdnf5_version(root, runner)
    if version is not None and version < (5, 2, 7):
        return (PLAIN_GPGCHECK,)
    others = any(os.path.lexists(_under(root, p)) for p in ('/usr/bin/dnf-3', '/usr/bin/dnf4')) or \
        any(glob.glob(os.path.join(glob.escape(root), pattern)) for pattern in LIBDNF_GLOBS)
    return (ALIAS_GPGCHECK, PLAIN_GPGCHECK) if version is None or others else (ALIAS_GPGCHECK,)


def _gpgcheck(section, names):
    """(name, value) of the gpgcheck setting a program taking it from names reads in section, or None. The names set
    the one setting in the order they are written, and a value that is not a yes or no is passed over, as if the line
    were not there."""
    found = None
    for key, value in section.items():
        if key in names and _dnf_bool(value) is not None:
            found = (key, value)
    return found


class _DnfSyntaxError(ValueError):
    pass


# dnf 4 (libdnf 0.69) reads its files as below. Each rule was checked against libdnf's own ConfigParser.
DNF_BLANKS = ' \t'
DNF_REPO_ID = re.compile(r'[A-Za-z0-9\-_.:]+')


def _dnf_ini(raw):
    """A dnf .repo or dnf.conf file's sections, as libdnf's ConfigParser reads them.

    Only spaces and tabs are blanks. A line that starts with `#` or `;` is a comment. A line that starts with a blank
    continues the value before it, unless it is a `[section]` line; a comment or an empty line ends that value. Only
    `=` separates a key from its value, and keys keep their case. A later key or section of the same name adds to
    the earlier one. One pair of matching quotes around a whole value is dropped. A file dnf cannot read raises.
    """
    text = raw.decode('utf-8', 'replace')
    if text.startswith('\ufeff'):
        text = text[1:]
    sections, section, key = {}, None, None
    for number, whole in enumerate(text.split('\n'), 1):
        line = whole[:-1] if whole.endswith('\r') else whole
        stripped = line.strip(DNF_BLANKS)
        if stripped.startswith('['):
            end = stripped.find(']')
            if end <= 1:
                raise _DnfSyntaxError(f'line {number}: a section name is not closed or is empty')
            section, key = sections.setdefault(stripped[1:end], {}), None
        elif not line or line[0] in '#;':
            key = None
        elif line[0] in DNF_BLANKS:
            if key is None:
                if stripped:
                    raise _DnfSyntaxError(f'line {number}: a continued line follows no value')
                continue
            section[key] += '\n' + stripped
        elif '=' not in line:
            raise _DnfSyntaxError(f'line {number}: no "="')
        else:
            name, value = line.split('=', 1)
            name = name.strip(DNF_BLANKS)
            if not name or section is None:
                raise _DnfSyntaxError(f'line {number}: a value with no name or outside a section')
            key = name
            section[key] = value.strip(DNF_BLANKS)
    for values in sections.values():
        for name, joined in values.items():
            value = joined.strip(DNF_BLANKS + '\n')
            values[name] = value[1:-1] if len(value) > 1 and value[0] in '"\'' and value[-1] == value[0] else value
    return sections

def dnf_sources(root, gaps, readers=(PLAIN_GPGCHECK,)):
    """([enabled source], [main] settings), as dnf (or yum) reads them: [main] of dnf.conf or yum.conf, every other
    section of those files, and the sections of the .repo files in the folders dnf reads. Variables are put into a
    source's values, as dnf does; [main]'s own values are read before the variables are, so they stay as written.
    Each source's options['gpgcheck'], and [main]'s 'gpgcheck', hold one (name, value) or None for each of readers;
    options['written'] holds the source's values as written."""
    main, files, seen = {}, [], set()
    for path in ('/etc/dnf/dnf.conf', '/etc/yum.conf'):
        raw = _read(root, path, gaps)
        if raw is None:
            continue
        real = os.path.realpath(_under(root, path))
        if real in seen:
            continue   # yum.conf as a link to dnf.conf
        seen.add(real)
        try:
            sections = _dnf_ini(raw)               # dnf's keys are case-sensitive: `ENABLED=0` is not its own
        except _DnfSyntaxError as exc:
            gaps.append(f'{path} could not be parsed: {exc}')
            continue
        if 'main' in sections:
            main.setdefault('path', path)
            for key in ('sslverify', 'localpkg_gpgcheck', 'reposdir', 'varsdir'):
                if key in sections['main']:
                    main.setdefault(key, sections['main'][key])
            gpgcheck = [_gpgcheck(sections['main'], names) for names in readers]
            if any(gpgcheck) and 'gpgcheck' not in main:
                main['gpgcheck'] = gpgcheck
            written = sections['main'].get('gpgcheck')
            if written is not None and _dnf_bool(written) is None:
                main.setdefault('gpgcheck_passed_over', written)
        files.append((path, sections))
    # dnf reads every folder `reposdir` names, in place of its own, and only absolute ones.
    # A folder may be a pattern: dnf reads the sources in every folder it matches.
    named = [f for f in re.split(r'[\s,]+', main.get('reposdir') or '') if f.startswith('/')]
    main['patterns'] = list(dict.fromkeys(os.path.normpath(f) for f in named)) if 'reposdir' in main else \
        list(DNF_REPO_FOLDERS)
    main['folders'] = _dnf_folders(root, main['patterns'])
    # dnf puts its variables in a source's settings before reading them: `gpgcheck=$checks`.
    var_folders = [f for f in re.split(r'[\s,]+', main['varsdir']) if f] if 'varsdir' in main else DNF_VAR_FOLDERS
    variables = _dnf_vars(root, var_folders, gaps)
    # Whoever can change these changes what dnf reads: a variable's file, or a new folder a pattern then matches.
    main['also_guarded'] = [p for folder in var_folders for p in [folder, *_listing(root, folder.lstrip('/'), [])]] + [
        _fixed_part(pattern) for pattern in main['patterns'] if glob.has_magic(pattern)]
    main['listed'] = {folder: _listing(root, folder.lstrip('/'), gaps, ('.repo',)) for folder in main['folders']}
    for path in [p for paths in main['listed'].values() for p in paths]:
        raw = _read(root, path, gaps)
        if raw is None:
            continue
        try:
            files.append((path, _dnf_ini(raw)))
        except _DnfSyntaxError as exc:
            gaps.append(f'{path} could not be parsed: {exc}')
    found = []
    for path, sections in files:
        for section, written in sections.items():
            name = _dnf_substitute(section, variables)
            if section == 'main' or not DNF_REPO_ID.fullmatch(name):
                continue   # dnf skips a [main] among sources, and a source whose name it refuses
            repo = {key: _dnf_substitute(value, variables) for key, value in written.items()}
            if _dnf_bool(repo.get('enabled')) is False:
                continue   # a value dnf refuses leaves the source on
            uris = (repo.get('baseurl', '') or '').split() or [repo.get('metalink') or repo.get('mirrorlist') or '']
            options = {k: repo.get(k) for k in ('sslverify', 'gpgkey') if repo.get(k) is not None}
            gpgcheck = [_gpgcheck(repo, names) for names in readers]
            if any(gpgcheck):
                options['gpgcheck'] = gpgcheck
            if repo.get('gpgcheck') is not None and _dnf_bool(repo['gpgcheck']) is None:
                options['gpgcheck_passed_over'] = written['gpgcheck']
            options['written'] = dict(written)
            found.append(dict(file=path, line=section, type='rpm', uris=[u for u in uris if u], suites=[name],
                              components=[], options=options))
    return found, main


def _dnf_said(written, key, value):
    """A source's setting as a finding gives it: as written, and what dnf made of it when its variables change it."""
    said = f'{key}={written.get(key, value)}'
    if written.get(key, value) != value:
        said += f' (dnf reads {value!r})'
    return said



def _rpm_keys(runner, gaps):
    try:
        output = runner(['rpm', '-q', 'gpg-pubkey', '--qf', '%{DESCRIPTION}\n'])
    except (OSError, subprocess.SubprocessError) as exc:
        gaps.append(f'rpm could not list the imported keys: {exc}')
        return []
    if 'is not installed' in output and 'BEGIN PGP' not in output:
        return []
    try:
        return read_keys(output.encode())
    except ValueError as exc:
        gaps.append(f'rpm\'s imported keys could not be read: {exc}')
        return []


def _run(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False,
                          env=dict(os.environ, LC_ALL='C')).stdout


# ------------------------------------------------------------------ snapshot

def _source_id(manager, source, uri, suite):
    return f'{manager} {source["type"]} {uri} {suite}'


def _group_writers(info, path):
    """Accounts and groups other than root's that the group bits, or an access ACL, let write, as Linux checks it."""
    from .hardening_drift import _group_writers
    return _group_writers(info, path, TRUSTED_UID, TRUSTED_GID)


def _writable(info, path=None):
    return info.st_uid != TRUSTED_UID or bool(info.st_mode & 0o002) or bool(_group_writers(info, path))


def _who(info, path=None):
    if info.st_mode & 0o002:
        return 'everyone'
    if info.st_uid != TRUSTED_UID:
        return f'its owner, UID {info.st_uid}'
    from .hardening_drift import _acl
    return ', '.join(_group_writers(info, path)) + (' (by its ACL)' if _acl(path) is not None else '')


def _guarded_writable(root, extra):
    found = {}
    paths = set()
    for folder in GUARDED:
        if not os.path.isdir(_under(root, folder)):
            continue
        # The folder, every folder above it, and the files in it.
        current = '/' + folder
        while current != '/':
            paths.add(current)
            current = os.path.dirname(current)
        try:
            names = sorted(os.listdir(_under(root, folder)))[:MAX_FILES]
        except OSError:
            continue
        paths.update(f'/{folder}/{name}' for name in names)
    real = os.path.realpath(root)
    # A name with a NUL (a source's %00) cannot be a file: reading it reported that as a gap already.
    for path in (p for p in extra if p.startswith('/') and '\0' not in p):
        # The file, where a symlink leads inside the root, and every folder above each: whoever can rename a
        # folder on the way can put their own keyring or source list in place.
        from .hardening_drift import _resolve
        # Absolute link targets are followed inside the root, as the machine scanned sees them.
        targets = [t for t in dict.fromkeys((path, _resolve(real, path))) if t]
        for target in targets:
            current = os.path.normpath(target)
            # Up to the top: dirname stops changing there, for "/" and for the "//" POSIX keeps.
            while current not in ('/', '//') and os.path.dirname(current) != current:
                paths.add(current)
                current = os.path.dirname(current)
    paths.update(('/etc/apt/sources.list', '/etc/apt/apt.conf', '/etc/apt/trusted.gpg', '/etc/dnf/dnf.conf',
                  '/etc/yum.conf'))
    for path in sorted(paths):
        here = _under(root, path)
        try:
            info = os.stat(here)
        except OSError:
            continue
        if (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)) and _writable(info, here):
            found[path] = dict(writable_by=_who(info, here), folder=stat.S_ISDIR(info.st_mode))
    return found


def dpkg_hooks(text):
    """(option, command) for each command a dpkg settings file has dpkg run, read as dpkg 1.22 reads the file.

    A line is an option name, then one character that ends the name (`=`, a space or a tab), an optional `=`, and
    the value with its white space and one pair of quotes taken off. Names are case-sensitive and take no leading
    white space or dashes; dpkg stops with an error on a line it cannot read, so such a line runs nothing."""
    found = []
    for raw_line in text.split('\n'):
        line = raw_line.split('\0', 1)[0].rstrip(DPKG_SPACE)
        if not line or line.startswith('#'):
            continue
        name = DPKG_OPTION.match(line).group()
        value = line[len(name) + 1:]
        if value.startswith('='):
            value = value[1:]
        value = value.strip(DPKG_SPACE)
        if len(value) >= 2 and value[0] in '"\'' and value[-1] == value[0]:
            value = value[1:-1]
        if name in DPKG_HOOKS and value.strip(DPKG_SPACE):
            found.append((name, value))
    return found


def _hook_id(path, option, command):
    return f'{path}|{option}|{hashlib.sha256(command.encode()).hexdigest()[:16]}'


def _suspicious(command):
    return any(t in command for t in TEMPORARY) or bool(FETCHERS.search(command))


def snapshot(*, root='/', runner=None):
    gaps, weakenings, hooks, keys, sources = [], {}, {}, {}, {}
    runner = runner or _run

    def weaken(rule, subject, detail, path, severity=None, value=None):
        weakenings[f'{rule}|{subject}' + (f'|{value}' if value is not None else '')] = dict(rule=rule, subject=subject, detail=detail, path=path,
                                               severity=severity or RULES[rule][0])

    def add_key(key, path, scope):
        entry = keys.setdefault(key['fingerprint'], dict(algorithm=key['algorithm'], bits=key['bits'],
                                                         version=key['version'], created=key['created'],
                                                         uid=key['uid'], files=[], scope='named', used_by=[]))
        if path not in entry['files']:
            entry['files'].append(path)
        if scope == 'all':
            entry['scope'] = 'all'
        return entry

    def managed_key(manager, key, path, scope, vendor=None):
        """add_key for a reader a baseline may be older than: the key keeps which of them read it."""
        legacy = key['fingerprint'] in keys and 'managers' not in keys[key['fingerprint']]
        was_all = legacy and keys[key['fingerprint']]['scope'] == 'all'
        entry = add_key(key, path, scope)
        if not legacy:
            entry['managers'] = sorted({*entry.get('managers', ()), manager})
        if scope == 'all' and not was_all:
            entry['trusted_by'] = sorted({*entry.get('trusted_by', ()), manager})
        if vendor:
            entry['vendor'] = vendor

    def managed_keyring(manager, path, scope, vendor=None):
        raw = _read(root, path, gaps)
        if raw is None:
            return []
        try:
            found = read_keys(raw)
        except ValueError as exc:
            gaps.append(f'{path}: {exc}')
            return []
        for key in found:
            managed_key(manager, key, path, scope, vendor)
        return [key['fingerprint'] for key in found]

    def managed_rpm_keys(manager):
        if root not in ('/', ''):
            gaps.append('the keys rpm trusts are read only on the running system, not from another folder')
        elif not shutil.which('rpm'):
            gaps.append('rpm was not found: the keys it trusts are not known')
        else:
            for key in _rpm_keys(runner, gaps):
                managed_key(manager, key, 'rpm database', 'all')

    def add_hook(manager, path, option, command, vendor=None):
        hooks[_hook_id(path, option, command)] = dict(file=path, option=option, command=command[:4096],
                                                      manager=manager, **(dict(vendor=vendor) if vendor else {}))

    def keyring(path, scope):
        raw = _read(root, path, gaps)
        if raw is None:
            return []
        try:
            found = read_keys(raw)
        except ValueError as exc:
            gaps.append(f'{path}: {exc}')
            return []
        return [add_key(k, path, scope) for k in found]

    # apt: the settings and hooks.
    has_apt = os.path.isdir(_under(root, 'etc/apt'))
    # A setting assigned more than once takes its last value, in apt's reading order: what apt uses is judged.
    settings = {}
    apt_files = _apt_conf_files(root, gaps) if has_apt else []
    # Files and folders apt reads because a setting file includes them.
    includes = []
    options = [option for path in apt_files for option in _apt_conf_options(root, path, gaps, includes=includes)]
    included = sorted(set(includes) - set(apt_files))
    for path, raw_name, value in options:
        name = raw_name.rstrip(':')
        if name == '#clear':
            # apt erases that part of its settings: what was set there before is no longer used. A name ending in
            # `::` names an unnamed item under it, and apt-config dump shows it erases nothing, list items included.
            if value.endswith('::'):
                continue
            erased = value.lower()
            for key in [k for k in settings if k == erased or k.startswith(erased + '::')]:
                del settings[key]
            for key in [k for k, hook in hooks.items()
                        if hook['option'] == erased or hook['option'].startswith(erased + '::')]:
                del hooks[key]
            continue
        if (name in APT_HOOKS or any(name.startswith(h + '::') for h in APT_HOOKS)):
            # Hooks are lists: every item runs. An empty value only clears or opens a list; it runs nothing.
            if value.strip():
                hooks[_hook_id(path, name, value)] = dict(file=path, option=name, command=value[:4096])
        else:
            settings[name] = (value, path)
    for name, (value, path) in sorted(settings.items()):
        # A setting for one host, such as Acquire::https::example.com::Verify-Peer, weakens that host.
        host = re.fullmatch(r'acquire::https::(.+)::(verify-peer|verify-host)', name)
        general = f'acquire::https::{host.group(2)}' if host else name
        if general in APT_WEAKENING:
            rule, effect = APT_WEAKENING[general]
            # apt reads it with StringToBool, and a value that is no yes or no as the setting's default: on for the
            # checks, off for what allows more. So `with` and `0x1` allow, and `yes ` with its space is the default.
            # An empty value is the default too: apt's FindB gives it before StringToBool, which reads "" as 0.
            default = general in APT_WEAK_WHEN_FALSE
            if value and _apt_bool(value, default) is not default:
                scope = f'for {host.group(1)}' if host else 'for every source'
                weaken(rule, f'apt:{general}' + (f':{host.group(1)}' if host else ''),
                       f'{path} sets {general} "{value}": apt {effect} {scope}', path)
        elif name in APT_LOCATIONS:
            # Recorded with its value: pointing it somewhere else is a new redirection.
            weaken('PACKAGE_CONFIG_REDIRECTED', f'apt:{name}', f'{path} sets {name} "{value}"', path, value=value)
    where = apt_locations({name: value for name, (value, _path) in settings.items()})

    # apt: sources and the keys they trust, wherever apt is told to read them.
    for path in [where['dir::etc::trusted'].lstrip('/'),
                 *(p.lstrip('/') for p in _listing(root, where['dir::etc::trustedparts'].lstrip('/'), gaps,
                                                   ('.gpg', '.asc')))] if has_apt else []:
        keyring('/' + path, 'all')
    for folder in APT_NAMED_KEY_FOLDERS if has_apt else ():
        for path in _listing(root, folder, gaps, ('.gpg', '.asc', '.pgp')):
            keyring(path, 'named')
    for source in apt_sources(root, gaps, where['dir::etc::sourcelist'], where['dir::etc::sourceparts']) \
            if has_apt else []:
        options = source['options']
        signed_by = (options.get('signed-by') or '').strip()
        trusts = []
        if 'BEGIN PGP PUBLIC KEY BLOCK' in signed_by:
            # deb822 writes an empty line inside a field as a lone '.'.
            text = '\n'.join('' if line == '.' else line for line in signed_by.split('\n'))
            try:
                for key in read_keys(text.encode()):
                    add_key(key, f'{source["file"]} (inline)', 'named')
                    trusts.append(key['fingerprint'])
            except ValueError as exc:
                gaps.append(f'{source["file"]}: the inline key: {exc}')
            signed_by = 'inline key'
        elif signed_by:
            for item in re.split(r'[\s,]+', signed_by):
                if item.startswith('/'):
                    if not any(item in entry['files'] for entry in keys.values()):
                        keyring(item, 'named')
                    trusts += [fp for fp, entry in keys.items() if item in entry['files']]
                elif re.fullmatch(r'[0-9A-Fa-f]{16,64}!?', item):
                    trusts.append(item.rstrip('!').upper())
        for uri in source['uris']:
            for suite in source['suites'] or ['']:
                sid = _source_id('apt', source, uri, suite)
                sources[sid] = dict(file=source['file'], manager='apt', uri=uri, suite=suite,
                                    signed_by=signed_by or 'every key apt trusts', keys=sorted(set(trusts)))
                for fingerprint in trusts:
                    if fingerprint in keys and sid not in keys[fingerprint]['used_by']:
                        keys[fingerprint]['used_by'].append(sid)
        for option, (rule, effect, weak_value) in SOURCE_WEAKENING.items():
            value = options.get(option)
            # apt reads each as a yes or no where anything else is no (GetTriStateOption, GetBoolOption).
            if value is not None and _apt_bool(value, False) is (weak_value == 'yes'):
                for uri in source['uris']:
                    weaken(rule, f'apt-source:{uri}', f'{uri} in {source["file"]} {effect} ({option}={value})',
                           source['file'])

    # dnf and yum.
    readers = _dnf_readers(root, runner)
    repos, main = dnf_sources(root, gaps, readers)
    for path in [p for f in RPM_KEY_FOLDERS for p in _listing(root, f, gaps)]:
        keyring(path, 'named')
    if repos and root in ('/', '') and shutil.which('rpm'):
        for key in _rpm_keys(runner, gaps):
            add_key(key, 'rpm database', 'all')
    main_gpgcheck = main.get('gpgcheck') or [None] * len(readers)
    main_off = next((found for found in main_gpgcheck if found and _dnf_bool(found[1]) is False), None)
    main_refused = main.get('gpgcheck_passed_over') if not any(main_gpgcheck) else None
    if main_off or main_refused is not None:
        said = f'{main_off[0]}={main_off[1]}' if main_off else \
            f'gpgcheck={main_refused}, which dnf does not read as yes or no, so it does not check'
        weaken('PACKAGE_SIGNATURES_OFF', 'dnf:gpgcheck', f'{main["path"]} sets {said}: packages from sources that do '
                                                         'not set it are not checked',
               main['path'])
    for repo in repos:
        options = repo['options']
        written = options.get('written', {})
        name = repo['suites'][0]
        # Each program reads the source's own setting, else [main]'s; it is reported if any of them does not check.
        # A value dnf passes over leaves the setting to [main], and then to dnf's default: no check.
        own = options.get('gpgcheck') or [None] * len(readers)
        seen = [found or inherited for found, inherited in zip(own, main_gpgcheck, strict=True)]
        off = next((found for found in seen if found is None or not _dnf_bool(found[1])), False)
        if off is not False:
            from_source = off is not None and own[seen.index(off)] is not None
            said = _dnf_said(written, *off) if from_source else f'{off[0]}={off[1]}' if off is not None else \
                'no gpgcheck setting, and dnf does not check by default'
            ignored = options.get('gpgcheck_passed_over')
            if ignored is not None and not from_source:
                said += f' (its gpgcheck={ignored} is not a value dnf takes, and is passed over)'
            weaken('PACKAGE_SIGNATURES_OFF', f'dnf-repo:{name}', f'source {name} in {repo["file"]} has {said}',
                   repo['file'])
        sslverify = next((v for v in (options.get('sslverify'), main.get('sslverify')) if _dnf_bool(v) is not None),
                         None)
        if _dnf_bool(sslverify) is False:
            said = _dnf_said(written, 'sslverify', sslverify) if sslverify == options.get('sslverify') else \
                f'sslverify={sslverify}'
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'dnf-repo:{name}:sslverify',
                   f'source {name} in {repo["file"]} sets {said}', repo['file'])
        for url in (options.get('gpgkey') or '').split():
            if url.startswith(('http://', 'ftp://')):
                weaken('PACKAGE_SIGNATURE_CHECK_WEAKENED', f'dnf-repo:{name}:gpgkey',
                       f'source {name} in {repo["file"]} fetches its signing key over an unverified connection '
                       f'({url})', repo['file'])
        trusts = []
        for url in (options.get('gpgkey') or '').split():
            if url.startswith('file:///'):
                local = url[len('file://'):]
                if not any(local in entry['files'] for entry in keys.values()):
                    keyring(local, 'named')
                trusts += [fp for fp, entry in keys.items() if local in entry['files']]
        for uri in repo['uris'] or ['']:
            sid = _source_id('dnf', repo, uri, name)
            sources[sid] = dict(file=repo['file'], manager='dnf', uri=uri, suite=name,
                                signed_by=options.get('gpgkey', 'every key rpm trusts'), keys=sorted(set(trusts)))
            for fingerprint in trusts:
                if sid not in keys[fingerprint]['used_by']:
                    keys[fingerprint]['used_by'].append(sid)
    # dpkg: the commands its own settings have it run.
    dpkg_files = [path for path in _listing(root, DPKG_CONFIG_FOLDER, gaps)
                  if DPKG_CONFIG_NAME.fullmatch(os.path.basename(path))] + ['/' + path for path in DPKG_CONFIG_FILES]
    for path in dpkg_files:
        if os.path.isdir(_under(root, path)):
            continue
        raw = _read(root, path, gaps)
        for option, command in dpkg_hooks((raw or b'').decode('utf-8', 'replace')):
            hooks[_hook_id(path, option, command)] = dict(file=path, option=option, command=command[:4096])
    for folder in DNF_ACTION_FOLDERS:
        for path in _listing(root, folder, gaps, ('.action', '.actions')):
            raw = _read(root, path, gaps)
            for raw_line in (raw or b'').decode('utf-8', 'replace').splitlines():
                line = raw_line.strip()
                if line and not line.startswith('#'):
                    hooks[_hook_id(path, 'action', line)] = dict(file=path, option='action', command=line[:4096])

    # pip, npm, flatpak and snap: their sources and the settings that weaken them.
    from . import package_ecosystems

    def add_source(manager, label, uri, suite, signed_by, set_in, trusts=(), expected=False,
                   **extra):
        sid = _source_id(manager, dict(type=manager), uri, f'{label} {suite}')
        sources[sid] = dict(file=label, manager=manager, uri=uri, suite=suite, signed_by=signed_by, set_in=set_in,
                            keys=sorted(trusts), **extra)
        if expected:
            sources[sid]['expected'] = True
        for fingerprint in trusts:
            if sid not in keys[fingerprint]['used_by']:
                keys[fingerprint]['used_by'].append(sid)
        return sid

    def fingerprints(path):
        """The keys in a keyring, recorded as keys a named source uses; their fingerprints."""
        keyring(path, 'named')
        return [fp for fp, entry in keys.items() if path in entry['files']]
    ecosystem_files = package_ecosystems.collect(
        root, gaps, read=lambda path: _read(root, path, gaps),
        listing=lambda folder, suffixes: _listing(root, folder, gaps, suffixes),
        weaken=weaken, add_source=add_source, keyring=fingerprints)

    from . import package_managers
    managed = package_managers.collect(
        root, gaps, read=lambda path: _read(root, path, gaps),
        listing=lambda folder, suffixes: _listing(root, folder.lstrip('/'), gaps, suffixes),
        weaken=weaken, add_source=add_source, add_hook=add_hook, keyring=managed_keyring, add_key=managed_key,
        rpm_keys=managed_rpm_keys)

    signed_files = [p for s in sources.values() for p in re.split(r'[\s,]+', s['signed_by']) if p.startswith('/')]
    # A `reposdir` of dnf's own choosing is checked as its default folders are: the folder and the sources in it.
    repo_files = [p for folder, paths in main['listed'].items() if folder.lstrip('/') not in GUARDED
                  for p in [folder, *paths]] + main['also_guarded']
    writable = _guarded_writable(root, signed_files + (sorted(where.values()) if has_apt else []) + ecosystem_files + managed.guarded
                                 + repo_files + ['/' + path for path in DPKG_CONFIG_FILES])
    for entry in keys.values():
        entry['files'].sort()
        entry['used_by'].sort()
    if included:
        # Whoever can write a file a setting file includes can add a hook.
        writable.update(_guarded_writable(root, included))
    return dict(sources=sources, keys=keys, hooks=hooks, weakenings=weakenings, writable=writable, gaps=gaps,
                readers=[*FIRST_READERS, *package_managers.READERS], present=managed.present)


# ------------------------------------------------------------------ baseline, check and accept

def compare(old, new):
    """Findings for what changed since `old`; with old None, what is already a hole."""
    findings = []
    first = old is None
    # A reader added after the baseline was written: what it finds was there unseen, or came since. That is not known,
    # so it is not called added. `check` says so, and what is already a hole is still reported.
    unseen = set() if first else set(new.get('readers', FIRST_READERS)) - set(old.get('readers', FIRST_READERS))
    old = old or dict(sources={}, keys={}, hooks={}, weakenings={}, writable={})
    for wid, entry in sorted(new['weakenings'].items()):
        if wid not in old['weakenings']:
            findings.append(_finding(entry['rule'], entry['subject'], entry['detail'], entry['severity'],
                                     path=entry['path']))
    from .hardening_drift import _before, _wider
    for path, entry in sorted(new['writable'].items()):
        # Writable by another account, or by more of them than the baseline names: everyone, or another account.
        was = old['writable'].get(path)
        if _wider(was, entry):
            findings.append(_finding('PACKAGE_CONFIG_WRITABLE', f'file:{path}',
                                     f"{path} can be changed by {entry['writable_by']}{_before(was)}",
                                     'CRITICAL' if entry['writable_by'] == 'everyone' else None, path=path))
    for hid, entry in sorted(new['hooks'].items()):
        suspicious = _suspicious(entry['command'])
        text = f"{entry['file']} runs {entry['command']!r} ({entry['option']})"
        if first or entry.get('manager') in unseen:
            if suspicious:
                findings.append(_finding('PACKAGE_MANAGER_HOOK_SUSPICIOUS', f'hook:{hid}', text, path=entry['file']))
        elif hid not in old['hooks']:
            if entry.get('vendor') and not suspicious:
                text += f", unchanged from the package {entry['vendor']}"
            findings.append(_finding('PACKAGE_MANAGER_HOOK_ADDED', f'hook:{hid}', text,
                                     'CRITICAL' if suspicious else 'LOW' if entry.get('vendor') else None,
                                     path=entry['file']))
    for fingerprint, entry in sorted(new['keys'].items()):
        was = old['keys'].get(fingerprint)
        trusted = entry['scope'] == 'all' or entry['used_by']
        where = 'trusted for every source' if entry['scope'] == 'all' else \
            (f"trusted by {', '.join(entry['used_by'][:3])}" if entry['used_by'] else 'not named by any source yet')
        label = f"{fingerprint} {entry['uid'] or '(no user ID)'} in {', '.join(entry['files'][:3])}"
        # Read only by readers the baseline does not cover, or trusted for every source only by them.
        unknown = bool(unseen) and set(entry.get('managers', FIRST_READERS)) <= unseen
        newly_trusted = not (unseen and entry.get('trusted_by') and set(entry['trusted_by']) <= unseen)
        if entry.get('vendor'):
            label += f", shipped in the package {entry['vendor']}"
        if not first and was is None and not unknown:
            findings.append(_finding('SIGNING_KEY_ADDED', f'key:{fingerprint}', f'{label}: {where}',
                                     'LOW' if entry.get('vendor') else None if trusted else 'MEDIUM', path=entry['files'][0], fingerprint=fingerprint))
        elif was is not None and was.get('scope') != 'all' and entry['scope'] == 'all' and newly_trusted:
            findings.append(_finding('SIGNING_KEY_ADDED', f'key:{fingerprint}',
                                     f'{label}: now trusted for every source',
                                     'LOW' if entry.get('vendor') else None, path=entry['files'][0],
                                     fingerprint=fingerprint))
        # A distribution's keyring keeps its packagers' old keys, and which of them count is the package's to say.
        weakness = None if entry.get('vendor') else weak(entry)
        if weakness and trusted and (first or unknown or was is None or not (was.get('scope') == 'all' or was.get('used_by'))):
            findings.append(_finding('WEAK_SIGNING_KEY', f'weak-key:{fingerprint}', f'{label}: {weakness}, {where}',
                                     path=entry['files'][0], fingerprint=fingerprint))
    if not first:
        removed = {sid: entry for sid, entry in old['sources'].items() if sid not in new['sources']}
        lists = {}
        for sid, entry in sorted(new['sources'].items()):
            if entry['manager'] in unseen:
                continue
            was = old['sources'].get(sid)
            if was is not None and was.get('mirrors') != entry.get('mirrors'):
                lists.setdefault(entry.get('mirror_file'), []).append((was, entry))
            if was is None:
                replaced = next((r for r in removed.values() if r['file'] == entry['file']
                                 and r['suite'] == entry['suite'] and r['manager'] == entry['manager']), None)
                if replaced:
                    findings.append(_finding('PACKAGE_SOURCE_REDIRECTED', f'source:{sid}',
                                             f"{entry['suite'] or 'a source'} in {entry['file']}: {replaced['uri']} → "
                                             f"{entry['uri']}", path=entry['file']))
                elif entry.get('set_in') == '(default)':
                    continue        # a tool's built-in default, not a setting: first seen after an upgrade
                elif entry.get('expected'):
                    continue        # a new project's lockfile, downloading from a registry already in use
                else:
                    findings.append(_finding('PACKAGE_SOURCE_ADDED', f'source:{sid}',
                                             f"{entry['uri']} {entry['suite']} in {entry['file']}, signed by "
                                             f"{entry['signed_by']}", path=entry['file']))
            elif was.get('signed_by') != entry['signed_by'] or was.get('keys') != entry['keys']:
                findings.append(_finding('PACKAGE_SOURCE_CHANGED', f'source:{sid}',
                                         f"{entry['uri']} {entry['suite']} in {entry['file']}: signed by "
                                         f"{was.get('signed_by')} → {entry['signed_by']}", path=entry['file']))
        for path, changed in sorted(lists.items(), key=lambda item: str(item[0])):
            # One file of mirrors serves many sources, and tools rewrite it: one finding for the file. The packages'
            # signatures are what is trusted, so it matters most where those are not fully checked.
            before = {uri for was, _ in changed for uri in was.get('mirrors') or ()}
            after = {uri for _, entry in changed for uri in entry.get('mirrors') or ()}
            unchecked = [entry['suite'] for _, entry in changed if not entry.get('checked')]
            added = sorted(after - before)
            findings.append(_finding(
                'PACKAGE_SOURCE_REDIRECTED', f'mirrors:{path}',
                f"{path} lists other servers for {', '.join(e['suite'] for _, e in changed[:5])}: "
                f"{len(added)} new ({', '.join(added[:3])}), {len(before - after)} gone" +
                (f"; signatures are not fully checked for {', '.join(unchecked[:5])}" if unchecked else ''),
                None if unchecked else 'LOW', path=path))
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['subject']))
    return findings


def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.packages-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _load(path):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise PackageSourcesError(f'no package sources baseline at {path}; run megalodon packages baseline') from None
    except OSError as exc:
        raise PackageSourcesError(f'package sources baseline {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PackageSourcesError(f'package sources baseline {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise PackageSourcesError('package sources baseline is not valid JSON') from None
    # Each part must have the type the comparison reads: a baseline changed by hand or by someone else is refused
    # with this message, not a traceback.
    if type(value) is not dict or value.get('schema') != SCHEMA or any(
            type(value.get(k)) is not dict for k in ('sources', 'keys', 'hooks', 'weakenings', 'writable')) or \
            type(value.get('root', '/')) is not str or type(value.get('readers', [])) is not list or \
            not all(type(name) is str for name in value.get('readers', [])) or \
            not all(type(entry) is dict for entry in value['keys'].values()) or \
            not all(type(entry) is dict and all(k in entry for k in ('file', 'suite', 'manager'))
                    for entry in value['sources'].values()):
        raise PackageSourcesError('package sources baseline has an unsupported format')
    return value


def _counts(state):
    return dict(sources=len(state['sources']), keys=len(state['keys']), hooks=len(state['hooks']),
                trusted_for_every_source=sum(1 for k in state['keys'].values() if k['scope'] == 'all'))


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, root='/', runner=None):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise PackageSourcesError(f'{path} exists; use accept to record the reviewed state')
    state = snapshot(root=root, runner=runner)
    _write(path, dict(schema=SCHEMA, recorded_at=_now(), root=os.path.realpath(root),
                      **{k: v for k, v in state.items() if k not in ('gaps', 'present')}))
    # Signature checks already off, and files anyone can change, are reported now, not recorded as normal.
    return dict(schema=REPORT_SCHEMA, action='baseline', manifest=str(path), findings=compare(None, state),
                **_counts(state), gaps=state['gaps'])


def check(manifest=DEFAULT_MANIFEST, *, root=None, runner=None):
    old = _load(manifest)
    new = snapshot(root=root or old.get('root', '/'), runner=runner)
    for manager in new['present']:
        if manager not in old.get('readers', FIRST_READERS):
            new['gaps'].append(f'the baseline is older than the reading of {manager}: whether its sources, keys and '
                               'hooks changed is not known until you review them and run `megalodon packages accept`')
    return dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()), checked_at=_now(),
                baseline_recorded_at=old.get('recorded_at'), findings=compare(old, new),
                removed=dict(sources=sorted(set(old['sources']) - set(new['sources'])),
                             keys=sorted(set(old['keys']) - set(new['keys'])),
                             hooks=sorted(set(old['hooks']) - set(new['hooks']))),
                **_counts(new), gaps=new['gaps'],
                note='After review, `megalodon packages accept` records the current state.')


def accept(manifest=DEFAULT_MANIFEST, *, root=None, runner=None):
    old = _load(manifest)
    return dict(baseline(manifest, replace=True, root=root or old.get('root', '/'), runner=runner), action='accept')
