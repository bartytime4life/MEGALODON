"""What each installed package's own record says of its files, on systems that do not use dpkg.

* RPM (Fedora, openSUSE and others): asked of `rpm` itself, which only reads its database.
* pacman (Arch): `/var/lib/pacman/local/*/mtree`, and `files` for the files it treats as configuration.
* apk (Alpine): `lib/apk/db/installed`. It does not say which entries are links; a link's checksum is its target's.

Only what is on this machine is read: nothing is fetched, and no database is changed. Whoever is root can change these
records too.
"""
from __future__ import annotations

import base64
import binascii
import gzip
import io
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from typing import Iterator, NamedTuple
import zlib

MAX_DB_BYTES = 256 * 1024 * 1024
MAX_MTREE_BYTES = 64 * 1024 * 1024
RPM_DATABASES = ('usr/lib/sysimage/rpm/rpmdb.sqlite', 'usr/lib/sysimage/rpm/Packages.db',
                 'var/lib/rpm/rpmdb.sqlite', 'var/lib/rpm/Packages.db', 'var/lib/rpm/Packages')
APK_DATABASES = ('lib/apk/db/installed', 'usr/lib/apk/db/installed')
PACMAN_LOCAL = 'var/lib/pacman/local'
RPM_QUERY = ('[%{=NAME}\\t%{=EPOCHNUM}:%{=VERSION}-%{=RELEASE}\\t%{=ARCH}\\t%{=FILEDIGESTALGO}\\t%{FILEDIGESTS}\\t'
             '%{FILEMODES}\\t%{FILEFLAGS}\\t%{FILEVERIFYFLAGS}\\t%{FILESTATES}\\t%{FILELINKTOS}\\t%{FILENAMES}\\n]')
# rpm's numbers for digests (PGPHASHALGO_*). A package with none given used MD5.
RPM_DIGESTS = {'1': 'md5', '(none)': 'md5', '2': 'sha1', '8': 'sha256', '9': 'sha384', '10': 'sha512', '11': 'sha224',
               '12': 'sha3_256', '14': 'sha3_512'}
RPM_CONFIG, RPM_GHOST = 1, 64
RPM_VERIFY_DIGEST = 1
_APK_DIGESTS = {'Q1': ('sha1', 20), 'Q2': ('sha256', 32)}
_OCTAL = re.compile(rb'\\([0-3][0-7]{2})')


class Recorded(NamedTuple):
    name: str               # the package
    version: str
    path: str               # absolute
    algorithm: str          # hashlib's name for it, '' when the record holds no usable checksum
    digest: str
    target: str | None      # where the record says a link points, None when it is no link
    maybe_link: bool        # the checksum is the target's if the file is a link: apk does not say which it is
    config: bool            # configuration, or a file the package says will change: its content is not judged


def run(argv):
    """(output, '') or (None, why not)."""
    try:
        result = subprocess.run(argv, capture_output=True, timeout=300, check=False,
                                env=dict(os.environ, LC_ALL='C', LANG='C'))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    if result.returncode:
        return None, result.stderr.decode('utf-8', 'replace').strip()[:300] or f'exit code {result.returncode}'
    return result.stdout.decode('utf-8', 'surrogateescape'), ''


def _read(path, limit=MAX_DB_BYTES):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError('not a regular file')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise OSError('too large')
    return data


def present(root='/'):
    """The managers whose own record of installed packages is on this machine."""
    base = Path(root)
    found = ['rpm'] if any((base / name).exists() for name in RPM_DATABASES) else []
    try:
        found += ['pacman'] if any(entry.is_dir() for entry in os.scandir(base / PACMAN_LOCAL)) else []
    except OSError:
        pass
    return found + (['apk'] if any((base / name).exists() for name in APK_DATABASES) else [])


# ------------------------------------------------------------------ RPM

def rpm_files(text, gaps) -> Iterator[Recorded]:
    unknown = set()
    for line in text.split('\n'):
        fields = line.split('\t')
        if len(fields) != 11:
            continue                                     # a file name with a tab or a line break in it
        name, version, _arch, algorithm, digest, mode, flags, verify, state, target, path = fields
        try:
            mode, flags, verify, state = int(mode), int(flags), int(verify), int(state)
        except ValueError:
            continue
        # 0 is installed. Otherwise another package replaced the file, or it was never put on the disk.
        if state or flags & RPM_GHOST or stat.S_ISDIR(mode) or not path.startswith('/'):
            continue
        link = stat.S_ISLNK(mode)
        known = RPM_DIGESTS.get(algorithm)
        if known is None and not link:
            unknown.add(name)
        yield Recorded(name, version.removeprefix('0:'), path, '' if link else known or '', digest.lower(),
                       target if link else None, False,
                       bool(flags & RPM_CONFIG) or not verify & RPM_VERIFY_DIGEST)
    if unknown:
        gaps.append(f'{len(unknown)} packages use a checksum this version does not know, so their files were not '
                    f'verified: {", ".join(sorted(unknown)[:10])}')


def rpm_answer(root, query, runner=run):
    """What rpm says of every installed package, from the database in `root`: (output, '') or (None, why not)."""
    argv = ['rpm', '-qa', '--queryformat', query]
    if os.path.realpath(root) != '/':
        database = next(name for name in RPM_DATABASES if Path(root, name).exists())
        argv[1:1] = ['--dbpath', str(Path(root, database).parent.resolve())]
    return runner(argv)


def _rpm(root, gaps, runner):
    if runner is run and not shutil.which('rpm'):
        gaps.append('an RPM database is here but no rpm program, so packaged files are not verified')
        return
    text, error = rpm_answer(root, RPM_QUERY, runner)
    if text is None:
        gaps.append(f'rpm could not list the installed files, so they are not verified: {error}')
        return
    yield from rpm_files(text, gaps)


# ------------------------------------------------------------------ pacman

def _unescape(word):
    return os.fsdecode(_OCTAL.sub(lambda m: bytes([int(m.group(1), 8)]), word))


def mtree_files(raw, name, version, config=frozenset()) -> Iterator[Recorded]:
    """The files in one pacman `mtree`, which is gzip over BSD's mtree text."""
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        text = stream.read(MAX_MTREE_BYTES + 1)
    if len(text) > MAX_MTREE_BYTES:
        raise ValueError('too large')
    default = {}
    for line in text.split(b'\n'):
        first, *words = line.split() or [b'#']
        values = dict(word.partition(b'=')[::2] for word in words)
        if first == b'/set':
            default.update(values)
        elif first == b'/unset':
            for word in words:
                default.pop(word, None)
        elif first.startswith(b'./') and not first.startswith(b'./.'):
            kind = values.get(b'type', default.get(b'type', b'file'))
            path = _unescape(first)[1:]
            if kind == b'link' and b'link' in values:
                yield Recorded(name, version, path, '', '', _unescape(values[b'link']), False, False)
            elif kind == b'file':
                digest = values.get(b'sha256digest', b'').decode('ascii', 'replace').lower()
                yield Recorded(name, version, path, 'sha256' if len(digest) == 64 else '', digest, None, False,
                               path in config)


def _backup(raw):
    """The files pacman keeps an owner's changes to: the %BACKUP% part of `files`."""
    section, found = '', set()
    for line in raw.decode('utf-8', 'surrogateescape').split('\n'):
        if line.startswith('%') and line.endswith('%'):
            section = line
        elif section == '%BACKUP%' and line:
            found.add('/' + line.partition('\t')[0])
    return frozenset(found)


def _pacman(root, gaps, _runner):
    unread = []
    for folder in sorted(Path(root, PACMAN_LOCAL).iterdir()):
        if folder.is_symlink() or not folder.is_dir():
            continue
        name, _, version = folder.name.rpartition('-')[0].rpartition('-')
        version += '-' + folder.name.rpartition('-')[2]
        try:
            # A package with nothing in it but folders still has both files.
            yield from mtree_files(_read(folder / 'mtree'), name, version, _backup(_read(folder / 'files')))
        except (OSError, EOFError, ValueError, zlib.error):
            unread.append(name or folder.name)
    if unread:
        gaps.append(f'{len(unread)} package checksum lists could not be read: {", ".join(unread[:10])}')


# ------------------------------------------------------------------ apk

def _apk_digest(text):
    known = _APK_DIGESTS.get(text[:2])
    try:
        raw = base64.b64decode(text[2:], validate=True)
    except (ValueError, binascii.Error):
        return '', ''
    return (known[0], raw.hex()) if known and len(raw) == known[1] else ('', '')


def apk_files(text, gaps) -> Iterator[Recorded]:
    """apk's `installed`: a paragraph for each package, with `F:` a folder, `R:` a file in it, `Z:` its checksum."""
    broken = []
    for paragraph in text.split('\n\n'):
        name = version = folder = ''
        path, files, marked = None, {}, False
        for line in paragraph.split('\n'):
            key, value = line[:2], line[2:]
            if key == 'P:':
                name = value
            elif key == 'V:':
                version = value
            elif key == 'F:':
                folder, path = value, None
            elif key == 'R:':
                path = '/' + (f'{folder}/' if folder else '') + value
                files[path] = ('', '')
            elif key == 'Z:' and path:
                files[path] = _apk_digest(value)
            elif key == 'f:' and 'f' in value:
                marked = True                            # apk could not put every file of it in place
        if marked:
            broken.append(name)
            continue
        for path, (algorithm, digest) in files.items():
            yield Recorded(name, version, path, algorithm, digest, None, True, False)
    if broken:
        gaps.append(f'{len(broken)} packages apk marks as not fully installed, so not verified: '
                    f'{", ".join(sorted(broken)[:10])}')


def apk_database(root):
    path = next(Path(root, name) for name in APK_DATABASES if Path(root, name).exists())
    return _read(path).decode('utf-8', 'surrogateescape')


def _apk(root, gaps, _runner):
    try:
        text = apk_database(root)
    except OSError as exc:
        gaps.append(f'apk\'s list of installed files could not be read, so they are not verified: {exc}')
        return
    yield from apk_files(text, gaps)


def files(manager, root='/', gaps=None, runner=run) -> Iterator[Recorded]:
    """Every file the installed packages of one of `present()` say they put on this machine."""
    return dict(rpm=_rpm, pacman=_pacman, apk=_apk)[manager](root, [] if gaps is None else gaps, runner)
