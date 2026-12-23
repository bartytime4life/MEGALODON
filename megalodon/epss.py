"""EPSS: the likelihood that a CVE sees exploitation activity, from FIRST's daily scores, kept locally.

The Exploit Prediction Scoring System (EPSS, https://www.first.org/epss/) publishes, every day, a probability for
each published CVE that exploitation activity is observed in the next 30 days, and that score's percentile
among all scored CVEs. CISA KEV says a flaw *has been* exploited; EPSS estimates how likely it is to be. Together
they help put first the fixes that matter most.

`megalodon epss`:

* ``import FILE`` reads a daily scores file (``epss_scores-YYYY-MM-DD.csv.gz`` or the uncompressed CSV), checks
  every row, and keeps one edition locally (mode 600) with its model version, score date and SHA-256;
* ``update`` fetches the current file from FIRST's published address through the same fixed, allowlisted,
  size- and time-bounded download worker the knowledge library uses. Nothing is fetched unless you run it;
* ``lookup CVE ... | --from FILE`` gives each CVE's score and percentile from the kept edition, and says when the
  edition is old or a CVE is not scored in it. ``--from`` reads CVE IDs out of any local text or JSON file, such
  as a saved Ubuntu security notice.

A score is a population estimate, not a statement about this machine: it does not establish that a flaw is
present here, reachable or exploitable, and a low score does not establish safety. Attribution, as FIRST asks:
"EPSS scores from FIRST (https://www.first.org/epss/)", with the model version and score date.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import zlib

from .knowledge_sources import EPSS_URL as URL

DAILY_URL = 'https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz'

SCHEMA = 'megalodon-epss-v1'
REPORT_SCHEMA = 'megalodon-epss-report-v1'
ATTRIBUTION = 'EPSS scores from FIRST (https://www.first.org/epss/)'
DEFAULT_FOLDER = '~/.local/share/megalodon/epss'
MAX_DOWNLOAD_BYTES = 16 * 1024 * 1024
MAX_TEXT_BYTES = 96 * 1024 * 1024          # decompressed
MAX_ROWS = 1_000_000
MAX_LOOKUP = 5000
MAX_FROM_BYTES = 16 * 1024 * 1024
STALE_DAYS = 3
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,8}')
HEADER = re.compile(r'#model_version:([A-Za-z0-9._-]{1,64}),score_date:([0-9]{4}-[0-9]{2}-[0-9]{2})'
                    r'(?:T([0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]{1,6})?Z?)?')
SCORES_FILE = re.compile(r'scores-[0-9a-f]{16}\.csv\.gz')
MISSING = 'no EPSS edition is kept here: run `megalodon epss import FILE` or `megalodon epss update`'
NUMBER = re.compile(r'[0-9](?:\.[0-9]{1,10})?(?:[eE]-?[0-9]{1,3})?')


class EpssError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


def _text(raw):
    """The CSV text of a scores file, gzip-compressed or not, decompressed within MAX_TEXT_BYTES."""
    if raw[:2] == b'\x1f\x8b':
        # A gzip file may hold several members one after another; every one is read, within one shared limit.
        parts, total, rest = [], 0, raw
        while rest:
            if rest[:2] != b'\x1f\x8b':
                raise EpssError('the scores file has data after its gzip stream')
            inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
            try:
                data = inflater.decompress(rest, MAX_TEXT_BYTES - total + 1)
            except zlib.error:
                raise EpssError('the scores file is not valid gzip') from None
            total += len(data)
            if total > MAX_TEXT_BYTES or inflater.unconsumed_tail:
                raise EpssError(f'the scores file decompresses past {MAX_TEXT_BYTES // (1024 * 1024)} MiB')
            if not inflater.eof:
                raise EpssError('the scores file is a truncated gzip stream')
            parts.append(data)
            rest = inflater.unused_data
        raw = b''.join(parts)
    if b'\x00' in raw:
        raise EpssError('the scores file holds NUL bytes')
    try:
        return raw.decode('ascii')
    except UnicodeDecodeError:
        raise EpssError('the scores file is not plain ASCII CSV') from None


def parse(raw):
    """dict(model_version, score_date, scores={cve: (epss, percentile)}) from a daily scores file.

    Every row must be a CVE ID with two numbers from 0 to 1, each CVE once; anything else refuses the file."""
    lines = _text(raw).splitlines()
    header = HEADER.fullmatch(lines[0].strip()) if lines else None
    if not header:
        raise EpssError('the scores file does not start with #model_version:...,score_date:...')
    if len(lines) < 2 or lines[1].strip().lower() != 'cve,epss,percentile':
        raise EpssError('the scores file columns are not cve,epss,percentile')
    try:
        date = datetime.strptime(header[2], '%Y-%m-%d').replace(tzinfo=timezone.utc)
    except ValueError:
        raise EpssError('the score date is not a calendar date') from None
    scores = {}
    for number, line in enumerate(lines[2:], start=3):
        if not line.strip():
            continue
        if len(scores) >= MAX_ROWS:
            raise EpssError(f'the scores file has more than {MAX_ROWS} rows')
        fields = line.strip().split(',')
        if len(fields) != 3 or not CVE.fullmatch(fields[0]) or not NUMBER.fullmatch(fields[1]) or \
                not NUMBER.fullmatch(fields[2]):
            raise EpssError(f'line {number} is not CVE,score,percentile')
        probability, percentile = float(fields[1]), float(fields[2])
        if not (0.0 <= probability <= 1.0 and 0.0 <= percentile <= 1.0):
            raise EpssError(f'line {number} has a value outside 0 to 1')
        if fields[0] in scores:
            raise EpssError(f'line {number} repeats {fields[0]}')
        scores[fields[0]] = (probability, percentile)
    if not scores:
        raise EpssError('the scores file has no rows')
    return dict(model_version=header[1], score_date=_iso(date)[:10], scores=scores)


# ------------------------------------------------------------------ the kept edition

def _folder(folder=None):
    return Path(folder or DEFAULT_FOLDER).expanduser()


def _private_read(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise EpssError(f'{path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise EpssError(f'{path} must be a mode-600 file owned by you')
        return os.read(fd, limit + 1)
    finally:
        os.close(fd)


def _write(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.epss-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def keep(raw, *, origin, folder=None, now=None):
    """Check a scores file and keep it as the local edition. The previous edition is replaced only once the new
    one has been read in full."""
    now = now or _now()
    parsed = parse(raw)
    target = _folder(folder)
    stored = raw if raw[:2] == b'\x1f\x8b' else gzip.compress(raw, mtime=0)
    stored_sha256 = hashlib.sha256(stored).hexdigest()
    edition = dict(schema=SCHEMA, model_version=parsed['model_version'], score_date=parsed['score_date'],
                   rows=len(parsed['scores']), sha256=hashlib.sha256(raw).hexdigest(),
                   stored_sha256=stored_sha256, scores_file=f'scores-{stored_sha256[:16]}.csv.gz', origin=origin,
                   kept_at=_iso(now), attribution=ATTRIBUTION)
    # Each edition's scores get a file of their own. Replacing edition.json is the one step that publishes the new
    # edition, so a refresh that fails part way leaves the previous edition whole and readable. One lock covers
    # writing, publishing and removing old files, so two refreshes cannot remove each other's scores.
    with _locked(target, fcntl.LOCK_EX):
        _write(target / edition['scores_file'], stored)
        _write(target / 'edition.json', json.dumps(edition, sort_keys=True).encode())
        for old in target.glob('scores*.csv.gz'):
            if old.name != edition['scores_file']:
                try:
                    old.unlink()
                except OSError:
                    pass
    return edition


class _locked:
    """An flock on the folder's private .lock file: exclusive to change the edition, shared to read it."""

    def __init__(self, target, mode):
        self.target, self.mode, self.fd = target, mode, None

    def __enter__(self):
        if self.mode == fcntl.LOCK_EX:
            self.target.mkdir(mode=0o700, parents=True, exist_ok=True)
        elif not self.target.is_dir():
            return self
        try:
            self.fd = os.open(self.target / '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as exc:
            raise EpssError(f'{self.target / ".lock"} cannot be opened: {exc.strerror}') from None
        fcntl.flock(self.fd, self.mode)
        return self

    def __exit__(self, *_exc):
        if self.fd is not None:
            os.close(self.fd)


def import_file(path, *, folder=None, now=None):
    path = Path(path).expanduser()
    try:
        with open(path, 'rb') as handle:
            raw = handle.read(MAX_DOWNLOAD_BYTES * 8 + 1)
    except OSError as exc:
        raise EpssError(f'{path} cannot be read: {exc.strerror}') from None
    if len(raw) > MAX_DOWNLOAD_BYTES * 8:
        raise EpssError(f'{path} is larger than {MAX_DOWNLOAD_BYTES * 8 // (1024 * 1024)} MiB')
    edition = keep(raw, origin=dict(kind='file', name=path.name), folder=folder, now=now)
    return dict(schema=REPORT_SCHEMA, action='import', edition=edition)


def update(*, folder=None, now=None, fetch=None):
    """Fetch FIRST's current scores through the knowledge library's fixed download worker and keep them."""
    if fetch is None:
        from .knowledge_sources import fetch
    now = now or _now()
    # The current address redirects to the dated file; if that hop is refused or fails, the dated files for the
    # last three days are asked for directly, newest first.
    tried, raw, used = [], None, None
    for url in [URL] + [DAILY_URL.format(date=(now - timedelta(days=d)).strftime('%Y-%m-%d')) for d in range(3)]:
        try:
            raw, _tag = fetch(url, MAX_DOWNLOAD_BYTES)
        except ValueError as exc:
            tried.append(f'{url}: {exc}')
            continue
        if raw:
            used = url
            break
        tried.append(f'{url}: returned nothing')
    if used is None:
        raise EpssError('the EPSS download failed: ' + '; '.join(tried))
    edition = keep(raw, origin=dict(kind='download', url=used, fetched_at=_iso(now)), folder=folder, now=now)
    return dict(schema=REPORT_SCHEMA, action='update', edition=edition)


def edition(folder=None):
    """The kept edition's description and its scores, or EpssError when there is none or it does not verify."""
    target = _folder(folder)
    with _locked(target, fcntl.LOCK_SH):
        return _edition(target)


def _edition(target):
    meta = _private_read(target / 'edition.json', 64 * 1024)
    if meta is None:
        raise EpssError(MISSING)
    try:
        description = json.loads(meta)
    except (ValueError, RecursionError):
        raise EpssError('the kept EPSS edition description is not valid JSON') from None
    if type(description) is not dict or description.get('schema') != SCHEMA or \
            not SCORES_FILE.fullmatch(str(description.get('scores_file', ''))):
        raise EpssError('the kept EPSS edition description is not a MEGALODON EPSS edition')
    stored = _private_read(target / description['scores_file'], MAX_DOWNLOAD_BYTES * 8)
    if stored is None:
        raise EpssError(MISSING)
    if hashlib.sha256(stored).hexdigest() != description.get('stored_sha256'):
        raise EpssError('the kept EPSS scores do not match their recorded SHA-256: import them again')
    digest = description['stored_sha256']
    cached = _PARSED.get(digest)
    if cached is None:
        parsed = parse(stored)
        # Only the newest verified edition is kept parsed. The file is still read and its SHA-256 checked on every
        # call, so a changed file is never answered from memory.
        _PARSED.clear()
        _PARSED[digest] = cached = (parsed['model_version'], parsed['score_date'], parsed['scores'])
    # What the file itself says is compared with the description on every read, cached or not.
    model_version, score_date, scores = cached
    if (model_version, score_date, len(scores)) != \
            (description.get('model_version'), description.get('score_date'), description.get('rows')):
        raise EpssError('the kept EPSS scores do not match their description: import them again')
    return description, scores


_PARSED = {}


def cves_in(path):
    """CVE IDs named anywhere in a local text or JSON file, in first-seen order."""
    path = Path(path).expanduser()
    try:
        with open(path, 'rb') as handle:
            raw = handle.read(MAX_FROM_BYTES + 1)
    except OSError as exc:
        raise EpssError(f'{path} cannot be read: {exc.strerror}') from None
    if len(raw) > MAX_FROM_BYTES:
        raise EpssError(f'{path} is larger than {MAX_FROM_BYTES // (1024 * 1024)} MiB')
    return list(dict.fromkeys(CVE.findall(raw.decode('utf-8', 'replace').upper())))


def lookup(cves, *, folder=None, now=None):
    now = now or _now()
    wanted = list(dict.fromkeys(c.strip().upper() for c in cves))
    refused = [c for c in wanted if not CVE.fullmatch(c)]
    if refused:
        raise EpssError(f'not a CVE ID: {refused[0][:40]}')
    if not wanted:
        raise EpssError('give one or more CVE IDs, or --from FILE')
    if len(wanted) > MAX_LOOKUP:
        raise EpssError(f'more than {MAX_LOOKUP} CVE IDs')
    description, scores = edition(folder)
    gaps = []
    age = (now - datetime.fromisoformat(description['score_date']).replace(tzinfo=timezone.utc)).days
    if age > STALE_DAYS:
        gaps.append(f"the kept scores are from {description['score_date']}, {age} days ago: scores change daily")
    rows = []
    for cve in wanted:
        if cve in scores:
            probability, percentile = scores[cve]
            rows.append(dict(cve=cve, epss=probability, percentile=percentile))
        else:
            rows.append(dict(cve=cve, epss=None, percentile=None,
                             note='not scored in this edition (new, rejected or not yet published)'))
    rows.sort(key=lambda r: -1.0 if r['epss'] is None else r['epss'], reverse=True)
    missing = sum(r['epss'] is None for r in rows)
    if missing:
        gaps.append(f'{missing} of {len(rows)} CVE IDs are not scored in this edition')
    return dict(schema=REPORT_SCHEMA, action='lookup', edition={k: description.get(k) for k in (
        'model_version', 'score_date', 'rows', 'sha256', 'origin', 'kept_at', 'attribution')},
                scores=rows, gaps=gaps,
                note='EPSS is the estimated probability of exploitation activity in the next 30 days across all '
                     'systems. It does not establish that a flaw is present or reachable here, and a low score '
                     'does not establish safety.')
