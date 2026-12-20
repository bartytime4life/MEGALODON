"""Live watch for ransomware-style file encryption in folders the operator chooses.

Encryption leaves a recognizable trail: files whose format signature (PDF,
Office/ZIP, JPEG, PNG, text, ...) is replaced by high-entropy bytes with no
known signature, often written next to the deletion or rename of the original,
and ransom notes dropped across folders. This module watches folders with
Linux inotify (no extra dependency), samples each written file's first 64 KiB,
and raises:

``RANSOMWARE_ENCRYPTION`` (CRITICAL, ATT&CK T1486)
    At least ``min_files`` files turned from a recognized format into
    encrypted-looking data within ``window_seconds``. A file counts when its
    earlier content was recognized, or when it replaces a file just deleted or
    renamed in the same folder.
``RANSOMWARE_MASS_WRITE`` (HIGH, T1486)
    Many new encrypted-looking files with no recognized predecessor in one
    window, as when a tool writes encrypted copies under new names.
``RANSOM_NOTE`` (HIGH, T1486)
    A file named like a ransom note (``HOW_TO_DECRYPT.txt``, ``_readme.txt``,
    ``RESTORE_FILES.html``, ...) was created.

Each finding names, best effort, the processes that held files open under the
watched folders while encrypted-looking files were written, read from ``/proc``
by PID and start time, and says which were writing. On its own the watch is an
alarm: nothing is blocked, killed or restored. With ``Responder`` (``watch
--respond``) each finding is decided by the response engine and handed to
enforcement at once, which pauses the writers only if its policy allows it.
"""
from __future__ import annotations

import codecs
from collections import OrderedDict, deque
import ctypes
import ctypes.util
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import json
import math
import os
from pathlib import Path
import re
import select
import stat
import struct
import sys
import time

from . import respond_now

SAMPLE_BYTES = 64 * 1024
MIN_BYTES = 1024
HIGH_ENTROPY = 7.5
# Ransomware often encrypts only part of each file, for speed: the first few KiB, or strips spaced through it.
# A 4 KiB block of ciphertext has an entropy near 7.95 bits per byte; text and uncompressed data stay far below.
BLOCK_BYTES = 4096
RANDOM_BLOCK = 7.5
LATER_BYTES = 32 * 1024
# Entropy cannot tell ciphertext from compressed data: both sit near 8 bits per byte. Pearson's chi-square test of
# the byte counts against a flat 1/256 can, in part, given enough bytes: ciphertext is uniform, so its statistic
# follows chi-square with 255 degrees of freedom (mean 255, 99.9th percentile ~330), while deflate and bzip2 output
# keeps a measurable tilt (medians ~354 and ~1,275 on 64 KiB samples of source code; xz/lzma output passes as
# uniform). The test is used in one direction only: a high-entropy sample of at least 32 KiB whose bytes are
# clearly not uniform is called 'opaque' (compressed-looking) rather than 'encrypted'. Ciphertext fails it by chance
# 1 time in 1,000; a file whose head alone was encrypted keeps its own, separate rule.
UNIFORM_MIN_BYTES = 32 * 1024
MAX_BASELINE = 50_000
MAX_DIRS = 8192
MAX_SUSPECTS = 16
DEFAULT_FOLDERS_FILE = '~/.config/megalodon/ransomware.json'
FOLDERS_SCHEMA = 'megalodon-ransomware-folders-v1'
SAMPLE_GAP = 0.2     # seconds between looks for the processes writing encrypted-looking files
RECOVERY_INTERVAL = 30.0  # seconds between recovery-only checks while an answering watch is running
ATTACK = ('T1486',)

# Leading bytes of formats people keep, and that encryption destroys.
_MAGIC = (
    (0, b'%PDF'), (0, b'PK\x03\x04'), (0, b'PK\x05\x06'), (0, b'\x89PNG'), (0, b'\xff\xd8\xff'),
    (0, b'GIF8'), (0, b'ID3'), (0, b'\xff\xfb'), (0, b'\xff\xf3'), (0, b'RIFF'), (0, b'OggS'), (0, b'fLaC'),
    (0, b'\x1f\x8b'), (0, b'BZh'), (0, b'\xfd7zXZ'), (0, b'7z\xbc\xaf\x27\x1c'), (0, b'Rar!'),
    (0, b'\x7fELF'), (0, b'MZ'), (0, b'SQLite format 3'), (0, b'%!PS'), (0, b'{\\rtf'),
    (0, b'\xd0\xcf\x11\xe0'), (0, b'wOFF'), (0, b'\x00\x00\x01\x00'), (0, b'II*\x00'), (0, b'MM\x00*'),
    (0, b'8BPS'), (0, b'\x1aE\xdf\xa3'), (4, b'ftyp'), (0, b'BM'), (257, b'ustar'), (0, b'\x28\xb5\x2f\xfd'),
    (0, b'-----BEGIN'), (0, b'ssh-'), (0, b'\x04\x22\x4d\x18'),
    # Formats whose body is compressed, so their first block looks random once the signature is gone: ar archives
    # (.a, .deb, .rlib), LLVM bitcode and its wrapper, Java modules, Apple icons.
    (0, b'!<arch>\n'), (0, b'BC\xc0\xde'), (0, b'\xde\xc0\x17\x0b'), (0, b'JM\x01\x00'), (0, b'icns'),
)
_NOTE = re.compile(
    r'(?i)^(?:[!_#@~-]*)(?:'
    r'(?:read|how)[ _.-]?(?:me)?[ _.-]*(?:to)?[ _.-]*(?:decrypt|restore|recover|unlock)[\w .-]*'
    r'|(?:decrypt|restore|recover|unlock)[ _.-]*(?:my[ _.-]*)?(?:files?|data|instructions?|info)\w*'
    r'|_readme|ransom\w*|your[ _.-]*files[ _.-]*(?:are|were)[ _.-]*encrypted\w*'
    r')[!_#@~ -]*\.(?:txt|html?|hta|rtf|url|png|jpg|bmp)$')
# Extensions ransomware families append. A hint only: content must also look encrypted.
_RANSOM_EXT = re.compile(
    r'(?i)\.(?:locked|lock|encrypted|enc|crypt|crypted|cry|crypz|cerber\d?|locky|zepto|odin|wncry|wnry|wcry'
    r'|ryk|conti|lockbit|abcd|djvu|kraken|darkness|nochance|aes|rsa|xxx|ttt|micro|vvv|ccc|zzz|exx|ezz)$')

# inotify event bits (linux/inotify.h)
IN_MODIFY, IN_CLOSE_WRITE, IN_MOVED_FROM, IN_MOVED_TO = 0x2, 0x8, 0x40, 0x80
IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_Q_OVERFLOW, IN_IGNORED, IN_ISDIR = (
    0x100, 0x200, 0x400, 0x4000, 0x8000, 0x40000000)
WATCH_MASK = IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF


class WatchError(OSError):
    pass


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in counts if c)


def chi_square(data: bytes) -> float:
    """Pearson's statistic for the byte counts of `data` against a uniform 1/256 distribution."""
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    expected = len(data) / 256
    return sum((count - expected) ** 2 for count in counts) / expected if data else 0.0


def _chi_square_critical(degrees=255, z=3.090232):
    """The 99.9th percentile of chi-square, by the Wilson-Hilferty cube-root normal approximation (~330.5 for 255
    degrees of freedom, against 330.52 from the incomplete gamma function)."""
    k = degrees
    return k * (1 - 2 / (9 * k) + z * math.sqrt(2 / (9 * k))) ** 3


UNIFORM_CRITICAL = _chi_square_critical()


def _looks_text(data: bytes) -> bool:
    try:
        # A sample can cut a multi-byte character at its end: a decoder told more may follow keeps that part back
        # (dropping a fixed count of bytes instead would cut the character before it, in text of 3-byte ones).
        text = codecs.getincrementaldecoder('utf-8')().decode(data, final=False)
    except UnicodeDecodeError:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in '\r\n\t')
    return printable >= 0.95 * max(1, len(text))


def _random_block(data: bytes) -> bool:
    """Whether any whole 4 KiB block of ``data`` looks like ciphertext."""
    return any(entropy(data[start:start + BLOCK_BYTES]) >= RANDOM_BLOCK
               for start in range(0, len(data) - BLOCK_BYTES + 1, BLOCK_BYTES))


def classify_bytes(data: bytes, later: bytes = b'') -> str:
    """'known' (recognized format), 'text', 'encrypted' (no signature, high entropy) or 'opaque'.

    A sample whose first 4 KiB block looks like ciphertext, with no signature, is encrypted even if the rest is
    plain: its head was encrypted. A text file with a ciphertext-like block further on (``later``: samples from
    its middle and end) was encrypted in strips."""
    if len(data) < MIN_BYTES:
        return 'small'
    if any(data[offset:offset + len(magic)] == magic for offset, magic in _MAGIC):
        return 'known'
    if _looks_text(data[:8192]):
        return 'encrypted' if _random_block(data) or _random_block(later) else 'text'
    if entropy(data) >= HIGH_ENTROPY:
        if len(data) >= UNIFORM_MIN_BYTES and chi_square(data) > UNIFORM_CRITICAL:
            return 'opaque'           # random-looking, but its bytes are tilted the way compressed data is
        return 'encrypted'
    if len(data) >= BLOCK_BYTES and _random_block(data[:BLOCK_BYTES]):
        return 'encrypted'
    return 'opaque'


def classify(path) -> str | None:
    """Classify a regular file without following links or blocking on FIFOs; None if unreadable."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        head = os.read(fd, SAMPLE_BYTES)
        later = b''
        if info.st_size > SAMPLE_BYTES and _looks_text(head[:8192]):
            # A text file is text all the way through: look at its middle and its end too.
            for offset in (info.st_size // 2, max(SAMPLE_BYTES, info.st_size - LATER_BYTES)):
                later += os.pread(fd, LATER_BYTES, offset - offset % BLOCK_BYTES)
        return classify_bytes(head, later)
    except OSError:
        return None
    finally:
        os.close(fd)


@dataclass
class Finding:
    rule_id: str
    severity: str
    detected_at: datetime
    message: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self):
        return dict(schema='megalodon-ransomware-finding-v1', rule_id=self.rule_id, severity=self.severity,
                    detected_at=self.detected_at.strftime('%Y-%m-%dT%H:%M:%SZ'), message=self.message,
                    attack=list(ATTACK), evidence=self.evidence)


class RansomwareDetector:
    """Pure decision logic over file events; the watcher feeds it, tests drive it directly."""

    def __init__(self, *, min_files=10, window_seconds=60, cooldown_seconds=300, max_baseline=MAX_BASELINE,
                 classifier=classify, clock=time.monotonic, wallclock=None):
        if not 2 <= min_files <= 10000 or not 5 <= window_seconds <= 3600:
            raise ValueError('min_files must be 2-10000 and window_seconds 5-3600')
        self.min_files, self.window = min_files, window_seconds
        self.cooldown = cooldown_seconds
        self.classifier, self.clock = classifier, clock
        self.wallclock = wallclock or (lambda: datetime.now(timezone.utc))
        self.baseline: OrderedDict[str, str] = OrderedDict()
        self.max_baseline = max_baseline
        self.gone: deque[tuple[float, str, str]] = deque()  # (time, folder, name) recently deleted or renamed away
        self.strong: deque[tuple[float, str]] = deque()
        self.weak: deque[tuple[float, str]] = deque()
        self.last: dict[str, float] = {}
        self.last_kind = None            # how the last written file was judged, so the watcher can look for writers

    def remember(self, path, kind):
        if kind is None:
            return
        self.baseline[path] = kind
        self.baseline.move_to_end(path)
        while len(self.baseline) > self.max_baseline:
            self.baseline.popitem(last=False)

    def seed(self, roots, *, max_files=MAX_BASELINE):
        """Record what existing files look like, so a later rewrite can be compared."""
        seen = 0
        for raw_root in roots:
            # The watcher reports resolved absolute paths; the baseline must use the same keys.
            root = os.path.realpath(raw_root)
            for folder, dirs, files in os.walk(root, followlinks=False):
                dirs[:] = [d for d in dirs if not d.startswith('.')]
                for name in files:
                    if seen >= max_files:
                        return seen
                    path = os.path.join(folder, name)
                    self.remember(path, self.classifier(path))
                    seen += 1
        return seen

    def _prune(self, now):
        for queue in (self.gone, self.strong, self.weak):
            while queue and queue[0][0] < now - self.window:
                queue.popleft()

    def _emit(self, key, now):
        if now - self.last.get(key, -1e18) < self.cooldown:
            return False
        self.last[key] = now
        return True

    def rename_tree(self, old, new):
        """A watched folder was renamed: its files keep their recorded history."""
        prefix = old.rstrip('/') + '/'
        if not any(key.startswith(prefix) for key in self.baseline):
            return
        self.baseline = OrderedDict(
            (new.rstrip('/') + '/' + key[len(prefix):] if key.startswith(prefix) else key, kind)
            for key, kind in self.baseline.items())

    def deleted(self, path):
        now = self.clock()
        self._prune(now)
        folder, name = os.path.split(path)
        self.gone.append((now, folder, name))
        return []

    def moved_away(self, path):
        return self.deleted(path)

    def written(self, path, *, previous_path=None):
        """A file was closed after writing, or renamed into place (previous_path)."""
        now = self.clock()
        self._prune(now)
        folder, name = os.path.split(path)
        findings = []
        if _NOTE.match(name) and self._emit(('note', name.lower()), now):
            findings.append(Finding('RANSOM_NOTE', 'HIGH', self.wallclock(),
                                    f'A ransom-note-like file {name} appeared in {folder}',
                                    dict(file=name, folder=folder)))
        # A rename onto an existing file replaces that file: either history counts.
        before = self.baseline.get(path)
        source = self.baseline.get(previous_path) if previous_path else None
        recognized = before in ('known', 'text') or source in ('known', 'text')
        kind = self.last_kind = self.classifier(path)
        self.remember(path, kind)
        if previous_path:
            self.baseline.pop(previous_path, None)
            # A rename is one file under a new name. Counted as a new encrypted-looking file under its old name, it
            # is not counted again under the new one.
            self.weak = deque(entry for entry in self.weak if entry[1] != previous_path)
        if kind != 'encrypted':
            return findings
        stem = name.rsplit('.', 1)[0]
        # The file that moved away to become this one replaces nothing: `x.gpg.part` renamed to `x.gpg` is a
        # finished download, not `x.gpg` written over a file just deleted.
        itself = os.path.split(previous_path) if previous_path else None
        # Same name, the old name plus an added extension, or the same stem with a swapped one.
        replaced = recognized or any(
            f == folder and (f, g) != itself
            and (name == g or name.startswith(g + '.') or (stem != name and g.startswith(stem + '.')))
            for _, f, g in self.gone)
        # Encrypted data that only moved (a staged .tmp renamed to .enc) is not new encryption.
        already = 'encrypted' in (before, source)
        if replaced or (_RANSOM_EXT.search(name) and not already):
            self.strong.append((now, path))
        else:
            self.weak.append((now, path))
        strong = {p for _, p in self.strong}
        if len(strong) >= self.min_files and self._emit(('encryption',), now):
            findings.append(Finding(
                'RANSOMWARE_ENCRYPTION', 'CRITICAL', self.wallclock(),
                f'{len(strong)} files turned into encrypted-looking data within {self.window}s; '
                'this is how ransomware encrypts files',
                dict(files=len(strong), threshold=self.min_files, window_seconds=self.window,
                     examples=sorted(strong)[:5])))
        weak = {p for _, p in self.weak}
        if len(weak) >= 3 * self.min_files and self._emit(('mass',), now):
            findings.append(Finding(
                'RANSOMWARE_MASS_WRITE', 'HIGH', self.wallclock(),
                f'{len(weak)} new encrypted-looking files were written within {self.window}s',
                dict(files=len(weak), threshold=3 * self.min_files, window_seconds=self.window,
                     examples=sorted(weak)[:5])))
        return findings


def _start_time(base):
    """The process's start time in clock ticks since boot: with its PID, it names one process, not a reused PID."""
    try:
        text = Path(base, 'stat').read_text('utf-8', 'replace')
        return int(text[text.rindex(')') + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _open_for_writing(base, fd):
    try:
        for line in Path(base, 'fdinfo', fd).read_text('ascii', 'replace').splitlines():
            if line.startswith('flags:'):
                return (int(line.split()[1], 8) & os.O_ACCMODE) in (os.O_WRONLY, os.O_RDWR)
    except (OSError, ValueError, IndexError):
        pass
    return False


def suspects(roots, *, proc='/proc', limit=MAX_SUSPECTS):
    """Processes holding files open under the watched folders.

    Each is named by PID, start time and program, so a response can pause that one process. `writing` says whether
    any of those files is open for writing: a viewer or a backup reading them is listed, but only a writer is a
    process to pause.
    """
    prefixes = tuple(os.path.join(os.path.realpath(r), '') for r in roots)
    found, uid = [], os.geteuid()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return found
    for pid in pids:
        if len(found) >= limit:
            break
        base = os.path.join(proc, pid)
        try:
            if uid != 0 and os.stat(base).st_uid != uid:
                continue
            fds = os.listdir(os.path.join(base, 'fd'))
        except OSError:
            continue
        hits, writing = 0, False
        for fd in fds[:4096]:
            try:
                target = os.readlink(os.path.join(base, 'fd', fd))
            except OSError:
                continue
            if target.startswith(prefixes):
                hits += 1
                writing = writing or _open_for_writing(base, fd)
        if not hits:
            continue
        try:
            # A process names itself, in any bytes: one not UTF-8 must not stop the watch that is naming it.
            comm = Path(base, 'comm').read_text('utf-8', 'replace').strip()[:64]
        except OSError:
            comm = ''
        try:
            # A program deleted after it started still names its path; enforcement compares the same way.
            exe = os.readlink(os.path.join(base, 'exe')).removesuffix(' (deleted)')[:512]
        except OSError:
            exe = ''
        found.append(dict(pid=int(pid), start=_start_time(base), name=comm, program=exe, open_files=hits,
                          writing=writing))
    # The same order however /proc lists them: writers, then most files open, then by PID.
    return sorted(found, key=lambda item: (not item['writing'], -item['open_files'], item['pid']))


class _Inotify:
    def __init__(self):
        if not sys.platform.startswith('linux'):
            raise WatchError('the ransomware watch needs Linux inotify')
        self.libc = ctypes.CDLL(ctypes.util.find_library('c') or 'libc.so.6', use_errno=True)
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise WatchError(ctypes.get_errno(), 'inotify is unavailable')
        self.paths: dict[int, str] = {}
        # When each watch was last added: a folder moved away and back in one batch keeps its watch, re-added.
        self.added: dict[int, int] = {}
        self.adds = 0

    def add(self, path):
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(path), WATCH_MASK)
        if wd < 0:
            code = ctypes.get_errno()
            if code == errno.ENOSPC:
                raise WatchError(code, 'inotify watch limit reached; raise fs.inotify.max_user_watches')
            return False
        fresh = wd not in self.paths
        self.paths[wd] = path  # Re-adding a moved folder's inode updates its path.
        self.adds += 1
        self.added[wd] = self.adds
        return fresh

    def under(self, folder):
        """The watches on a folder and on every folder under it, each with when it was last added."""
        prefix = folder.rstrip('/') + '/'
        return [(wd, self.added.get(wd)) for wd, path in self.paths.items()
                if path == folder or path.startswith(prefix)]

    def drop(self, watches):
        """Stop the watches `under` gave that were not added again since: a folder that came back is watched.

        The kernel answers each one stopped with IN_IGNORED, which forgets its path."""
        for wd, added in watches:
            if wd in self.paths and self.added.get(wd) == added:
                self.libc.inotify_rm_watch(self.fd, wd)

    def events(self, timeout):
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return []
        try:
            data = os.read(self.fd, 256 * 1024)
        except BlockingIOError:
            return []
        out, offset = [], 0
        while offset + 16 <= len(data):
            wd, mask, cookie, length = struct.unpack_from('iIII', data, offset)
            name = data[offset + 16:offset + 16 + length].split(b'\0', 1)[0]
            offset += 16 + length
            folder = self.paths.get(wd)
            if mask & IN_IGNORED:
                self.paths.pop(wd, None)
                self.added.pop(wd, None)
            out.append((mask, cookie, folder, os.fsdecode(name) if name else ''))
        return out

    def close(self):
        os.close(self.fd)


class Watcher:
    """Recursive inotify watch feeding a RansomwareDetector; emit() receives each Finding."""

    def __init__(self, roots, detector, emit, *, max_dirs=MAX_DIRS, suspects_fn=suspects, clock=time.monotonic):
        self.roots = [os.path.realpath(r) for r in roots]
        for root in self.roots:
            if not os.path.isdir(root):
                raise WatchError(f'{root} is not a folder')
        self.detector, self.emit = detector, emit
        self.max_dirs, self.suspects_fn = max_dirs, suspects_fn
        self.clock = clock
        # Processes seen holding watched files while encrypted-looking files were written, within the window.
        # Ransomware closes each file as it goes, so one look when the alarm fires could miss it.
        self.tally: dict[tuple, dict] = {}
        self.sampled = float('-inf')
        self.notify = _Inotify()
        self.overflows = 0
        self.watched = 0
        self.truncated = False
        for root in self.roots:
            self._watch_tree(root)

    def _watch_tree(self, root):
        for folder, dirs, _ in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if not d.startswith('.')]
            if self.watched >= self.max_dirs:
                self.truncated = True
                return
            if self.notify.add(folder):
                self.watched += 1

    def run(self, stop, *, poll=0.5, maintenance=None):
        moves: dict[int, str] = {}
        folder_moves: dict[int, str] = {}
        # The watches under each folder moved away in this batch. One whose other half does not come in the batch
        # left the watched folders, or took a hidden name, which is not watched: its watches would go on naming
        # what happens there by its old path, inside the watched folders.
        leaving: dict[int, list[int]] = {}
        next_maintenance = None

        def maintain():
            nonlocal next_maintenance
            if maintenance is not None:
                now = self.clock()
                if next_maintenance is None or now >= next_maintenance:
                    next_maintenance = now + RECOVERY_INTERVAL
                    maintenance()

        while not stop.is_set():
            # A quiet watch still owns recovery obligations. A busy batch must not starve them either.
            maintain()
            timeout = poll if maintenance is None else min(poll, max(0, next_maintenance - self.clock()))
            for mask, cookie, folder, name in self.notify.events(timeout):
                maintain()
                if mask & IN_Q_OVERFLOW:
                    self.overflows += 1
                    continue
                if mask & IN_IGNORED and folder is not None:
                    # A deleted folder's watch is gone: it no longer counts toward the limit, or folders made and
                    # deleted over a long watch would use it up while few are watched.
                    self.watched = max(0, self.watched - 1)
                    continue
                if folder is None or not name:
                    continue
                path = os.path.join(folder, name)
                findings = []
                if mask & IN_ISDIR:
                    if mask & IN_MOVED_FROM:
                        folder_moves[cookie] = path
                        leaving[cookie] = self.notify.under(path)
                    if mask & (IN_CREATE | IN_MOVED_TO) and not name.startswith('.'):
                        leaving.pop(cookie, None)
                        old = folder_moves.pop(cookie, None) if mask & IN_MOVED_TO else None
                        if old:
                            self.detector.rename_tree(old, path)
                        self._watch_tree(path)
                    if len(folder_moves) > 4096:
                        folder_moves.clear()
                    continue
                if mask & IN_DELETE:
                    findings = self.detector.deleted(path)
                elif mask & IN_MOVED_FROM:
                    moves[cookie] = path
                    findings = self.detector.moved_away(path)
                elif mask & (IN_MOVED_TO | IN_CLOSE_WRITE) or (mask & IN_CREATE and _NOTE.match(name)):
                    self.detector.last_kind = None
                    findings = self.detector.written(
                        path, previous_path=moves.pop(cookie, None) if mask & IN_MOVED_TO else None)
                    if self.detector.last_kind == 'encrypted':
                        self.sample()
                if len(moves) > 4096:
                    moves.clear()
                for finding in findings:
                    finding.evidence['processes'] = self.processes()
                    self.emit(finding)
            for watches in leaving.values():
                self.notify.drop(watches)
            leaving.clear()

    def sample(self, *, force=False):
        """Note the processes holding watched files now, at most every SAMPLE_GAP seconds."""
        now = self.clock()
        if not force and now - self.sampled < SAMPLE_GAP:
            return
        self.sampled = now
        for item in self.suspects_fn(self.roots):
            key = (item.get('pid'), item.get('start'))
            entry = self.tally.setdefault(key, dict(item, samples=0, writing=False))
            entry.update({k: v for k, v in item.items() if k not in ('writing', 'open_files')})
            entry['samples'] += 1
            entry['writing'] = entry['writing'] or item.get('writing', False)
            entry['open_files'] = max(entry.get('open_files', 0), item.get('open_files', 0))
            entry['_seen'] = now
        window = self.detector.window
        for key in [k for k, v in self.tally.items() if v['_seen'] < now - window]:
            del self.tally[key]
        while len(self.tally) > 4 * MAX_SUSPECTS:
            del self.tally[min(self.tally, key=lambda k: self.tally[k]['_seen'])]

    def processes(self):
        """Who held watched files during this window: writers first, the most often seen first."""
        self.sample(force=True)
        ranked = sorted(self.tally.values(), key=lambda v: (not v['writing'], -v['samples'], -v['_seen']))
        return [{k: v for k, v in item.items() if k != '_seen'} for item in ranked[:MAX_SUSPECTS]]

    def close(self):
        self.notify.close()


# ------------------------------------------------------------------ the folders a scheduled watch keeps

def save_folders(folders, *, path=DEFAULT_FOLDERS_FILE, min_files=10, window_seconds=60, replace=False):
    """Record the folders to watch, so `megalodon schedule` can run the watch without arguments."""
    resolved = []
    for folder in folders:
        real = os.path.realpath(os.path.expanduser(str(folder)))
        if not os.path.isdir(real):
            raise WatchError(f'{folder} is not a folder')
        if real not in resolved:
            resolved.append(real)
    if not resolved:
        raise WatchError('name at least one folder to watch')
    RansomwareDetector(min_files=min_files, window_seconds=window_seconds)      # the same bounds as the watch
    target = Path(path).expanduser()
    if target.exists() and not replace:
        raise WatchError(f'{target} exists; pass --replace to change it')
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    data = dict(schema=FOLDERS_SCHEMA, folders=resolved, min_files=min_files, window_seconds=window_seconds)
    temporary = target.with_name(f'.{target.name}.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        json.dump(data, out, indent=2, sort_keys=True)
        out.write('\n')
    os.replace(temporary, target)
    return dict(data, path=str(target))


def load_folders(path=DEFAULT_FOLDERS_FILE):
    """The saved folders. Only you may be able to change the file: whoever can edit it decides what is watched."""
    target = Path(path).expanduser()
    try:
        # O_NONBLOCK: a named pipe would wait for a writer here, before the check below could refuse it.
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        raise WatchError(f'no folders saved at {target}: run `megalodon ransomware init --dir FOLDER`') \
            from None
    try:
        # Checked on the descriptor before it is wrapped: wrapping a folder's fails with its number, not its name.
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise WatchError(f'{target} must be a file owned by you that others cannot change')
        raw = os.read(fd, 64 * 1024)
    finally:
        os.close(fd)
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise WatchError(f'{target} is not valid JSON') from None
    if not isinstance(data, dict):
        data = {}
    folders = data.get('folders')
    if data.get('schema') != FOLDERS_SCHEMA or not isinstance(folders, list) or not folders \
            or not all(isinstance(f, str) and f.startswith('/') for f in folders):
        raise WatchError(f'{target} is not a saved list of folders')
    min_files, window = data.get('min_files', 10), data.get('window_seconds', 60)
    if type(min_files) is not int or type(window) is not int:
        raise WatchError(f'{target}: min_files and window_seconds are whole numbers')
    return dict(folders=folders, min_files=min_files, window_seconds=window)


# ------------------------------------------------------------------ responding at once

class Responder(respond_now.Responder):
    """Decide each finding at once with the response engine, then carry out what enforcement allows.

    The scheduled response pass reads the other sources every five minutes, and enforcement runs every minute.
    Encryption does not wait that long: this hands the finding to both as soon as it is raised (see respond_now),
    and `recover` resumes pauses whose time is up while the watch is quiet.
    """

    def __call__(self, finding):
        from . import response_engine
        line = json.dumps(finding.to_dict(), sort_keys=True)
        return self.carry(finding.rule_id, lambda: response_engine.ingest(
            [line], policy_path=self.policy, ledger=self.ledger, state_path=self.state))


def selftest(directory, *, files=12):
    """Encrypt throwaway copies in a fresh folder and confirm the chain raises the alarm."""
    from threading import Event, Thread
    os.makedirs(directory, mode=0o700, exist_ok=False)
    for i in range(files):
        with open(os.path.join(directory, f'report-{i}.txt'), 'w', encoding='utf-8') as out:
            out.write('Quarterly report. Nothing to see here.\n' * 100)
    found = []
    detector = RansomwareDetector(min_files=max(2, files - 2), window_seconds=60)
    detector.seed([directory])
    watcher = Watcher([directory], detector, found.append, suspects_fn=lambda roots: [])
    stop = Event()
    thread = Thread(target=watcher.run, args=(stop,), kwargs=dict(poll=0.1), daemon=True)
    thread.start()
    try:
        for i in range(files):
            original = os.path.join(directory, f'report-{i}.txt')
            with open(original + '.locked', 'wb') as out:
                out.write(os.urandom(8192))
            os.unlink(original)
        with open(os.path.join(directory, 'HOW_TO_DECRYPT.txt'), 'w', encoding='utf-8') as out:
            out.write('MEGALODON self-test note. No files were harmed.\n')
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and {f.rule_id for f in found} < {'RANSOMWARE_ENCRYPTION', 'RANSOM_NOTE'}:
            time.sleep(0.05)
    finally:
        stop.set()
        thread.join(2)
        watcher.close()
    return found
