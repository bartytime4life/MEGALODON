"""Ubuntu security notices, kept locally: which exact CVEs the installed package versions still carry.

apt says that a security update is waiting; it does not say what the update fixes. Canonical publishes every Ubuntu
Security Notice (USN) as an OSV record: for each Ubuntu release, the source package, the version that has the fix,
and the CVEs that fix covers there (https://documentation.ubuntu.com/security/security-updates/osv/, CC BY-SA 4.0).

`megalodon vulns notices`:

* ``update`` fetches Canonical's one archive (``osv-all.tar.xz``, about 70 MB) through the knowledge library's fixed,
  allowlisted, size- and time-bounded download worker. Nothing is fetched unless you run it;
* ``import PATH`` reads the same archive saved by hand, or the ``osv/usn`` folder of a checkout of
  https://github.com/canonical/ubuntu-security-notices;
* ``evidence`` fetches the CVE records (CISA's exploitation decisions) of the CVEs found here;
* ``status`` says what is kept.

Only this machine's Ubuntu release is kept, as one compact private file. `megalodon vulns check` then compares it with
the versions in dpkg's own list, offline, and orders what it finds: exploited (CISA KEV, or CISA's SSVC decision
"active"), then a public proof of concept, then EPSS. Each of those is read from what is already kept here; what is
not kept is said to be unknown, never counted as safe.

A notice is evidence about a package version. It does not establish that the flaw can be reached on this machine. A
package that no notice names is unknown: it may come from elsewhere, or have a flaw with no notice yet.
"""
from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import gzip
import json
import lzma
from pathlib import Path
import re
import stat
import zlib

from .epss import _locked, _private_read, _write
from .knowledge_sources import NOTICES_LIMIT, NOTICES_URL as URL

SCHEMA = 'megalodon-ubuntu-notices-v1'
REPORT_SCHEMA = 'megalodon-ubuntu-notices-report-v1'
ATTRIBUTION = 'Ubuntu Security Notices from Canonical (https://ubuntu.com/security/notices), CC BY-SA 4.0'
DEFAULT_FOLDER = '~/.local/share/megalodon/ubuntu-notices'
FILE = 'notices.json.gz'
STALE_DAYS = 7
MAX_UNPACKED = 64 * 1024 ** 3        # the archive also carries every CVE record; it is read as a stream, never kept
MAX_XZ_MEMORY = 256 * 1024 ** 2
MAX_RECORD = 64 * 1024 ** 2          # one kernel notice is about 14 MB
MAX_NOTICES = 200_000
MAX_ROWS = 100_000                   # one release's (notice, package) rows
MAX_CVES = 20_000                    # in one row
MAX_KEPT = 64 * 1024 ** 2            # compressed
MAX_KEPT_TEXT = 512 * 1024 ** 2
MAX_STATUS = 64 * 1024 ** 2
MAX_LISTED_CVES = 200                # named per package in a report; the rest are counted
MEMBER = re.compile(r'(?:\./)?osv/usn/(USN-[0-9]{1,6}-[0-9]{1,3})\.json')
USN = re.compile(r'USN-[0-9]{1,6}-[0-9]{1,3}')
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,8}')
PACKAGE = re.compile(r'[a-z0-9][a-z0-9.+-]{0,199}')
VERSION = re.compile(r'(?:[0-9]{1,9}:)?[0-9A-Za-z.+~-][0-9A-Za-z.+~:-]{0,199}')
RELEASE = re.compile(r'[0-9]{2}\.[0-9]{2}')
STAMP = re.compile(r'(20[0-9]{2}-[01][0-9]-[0-3][0-9])T[0-9:.]{8,16}(?:Z|\+00:00)')
PRIORITY = ('critical', 'high', 'medium', 'low', 'negligible')
# linux-image-6.8.0-45-generic: kernels are installed side by side, one package per version.
KERNEL_PACKAGE = re.compile(r'linux-.*?-([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)(?:-|$)')
MISSING = ('no Ubuntu security notices are kept here: run `megalodon vulns notices update` or '
           '`megalodon vulns notices import PATH`')


class NoticeError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _need(value, message):
    if not value:
        raise NoticeError(message)


# ------------------------------------------------------------------ Debian version order

def _order(char):
    if char == '~':
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


def _part_key(text):
    """dpkg's order for one part of a version: runs of non-digits, where ~ sorts before the end and letters before
    everything else, alternate with runs of digits compared as numbers."""
    key = []
    for word, digits in re.findall(r'([^0-9]*)([0-9]*)', text):
        if word or digits:
            key.append((tuple(_order(c) for c in word) + (0,), int(digits or 0)))
    while key and key[-1] == ((0,), 0):
        key.pop()                                            # no revision and revision 0 are the same version
    return tuple(key) + (((0,), 0),)


def version_key(version):
    """A key that sorts versions as `dpkg --compare-versions` does."""
    epoch, colon, rest = version.partition(':')
    if not colon:
        epoch, rest = '0', version
    upstream, dash, revision = rest.rpartition('-')
    if not dash:
        upstream, revision = rest, ''
    _need(epoch.isascii() and epoch.isdigit() and upstream and len(version) <= 256, 'not a Debian version')
    return int(epoch), _part_key(upstream), _part_key(revision)


# ------------------------------------------------------------------ reading what Canonical publishes

def record_rows(raw, release):
    """(notice ID, its publication time, rows for this release) from one OSV notice. A row is
    [notice, date, source package, fixed version, needs Ubuntu Pro, [[CVE, Ubuntu priority], ...]]."""
    _need(len(raw) <= MAX_RECORD, 'a notice is larger than its limit')
    try:
        record = json.loads(raw.decode('utf-8'))
    except (ValueError, RecursionError):
        raise NoticeError('a notice is not UTF-8 JSON') from None
    try:
        name, published = record['id'], record['published']
        _need(isinstance(name, str) and USN.fullmatch(name), 'a notice has no USN number')
        _need(isinstance(published, str) and STAMP.fullmatch(published), f'{name} has no publication time')
        rows = []
        if record.get('withdrawn') is not None:
            return name, published, rows
        channels = {f'Ubuntu:{release}': 0, f'Ubuntu:{release}:LTS': 0, f'Ubuntu:Pro:{release}:LTS': 1}
        for affected in record['affected']:
            package = affected['package']
            if package['ecosystem'] not in channels:
                continue
            fixed = [event['fixed'] for span in affected['ranges'] for event in span['events'] if 'fixed' in event]
            _need(len(fixed) == 1 and isinstance(fixed[0], str) and VERSION.fullmatch(fixed[0]),
                  f'{name} does not give one fixed version')
            version_key(fixed[0])
            _need(isinstance(package['name'], str) and PACKAGE.fullmatch(package['name']),
                  f'{name} names no usable package')
            cves = {}
            listed = affected['database_specific']['cves_map']['cves']
            _need(isinstance(listed, list) and len(listed) <= MAX_CVES, f'{name} lists too many CVEs')
            for item in listed:
                _need(isinstance(item['id'], str), f'{name} has a CVE without an ID')
                if not CVE.fullmatch(item['id']):
                    continue                                 # a Launchpad bug number, for one, is not a CVE
                cves[item['id']] = next((s['score'] for s in item.get('severity') or () if s.get('type') == 'Ubuntu'
                                         and s.get('score') in PRIORITY), None)
            rows.append([name, published[:10], package['name'], fixed[0], channels[package['ecosystem']],
                         sorted(map(list, cves.items()), key=lambda c: c[0])])
        return name, published, rows
    except (KeyError, TypeError, AttributeError):
        raise NoticeError('a notice is not in the OSV shape Canonical documents') from None


class _Unpacked:
    """Exact reads from an .xz stream, within fixed memory and total size."""

    def __init__(self, stream):
        self.stream, self.data, self.position, self.total = stream, b'', 0, 0
        self.xz = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MAX_XZ_MEMORY)

    def _more(self):
        while not self.xz.eof:
            block = self.stream.read(1 << 18) if self.xz.needs_input else b''
            _need(block or not self.xz.needs_input, 'the archive is cut short')
            try:
                data = self.xz.decompress(block, 1 << 20)
            except lzma.LZMAError:
                raise NoticeError('the archive is not valid .xz data') from None
            if data:
                self.total += len(data)
                _need(self.total <= MAX_UNPACKED, 'the archive unpacks past its size limit')
                return data
        return b''

    def take(self, size, *, keep=True):
        """The next `size` bytes, or b'' when they are only passed over."""
        parts = []
        while size:
            if self.position == len(self.data):
                self.data, self.position = self._more(), 0
                _need(self.data, 'the archive is cut short')
            step = min(size, len(self.data) - self.position)
            if keep:
                parts.append(self.data[self.position:self.position + step])
            self.position += step
            size -= step
        return b''.join(parts)

    def finish(self):
        """Read to the end, so the stream's own checksums are verified before anything is believed."""
        while self._more():
            pass


def archive_records(stream):
    """The JSON bytes of every notice in Canonical's archive. Nothing is unpacked to disk, and a member's name only
    selects it."""
    unpacked = _Unpacked(stream)
    while True:
        header = unpacked.take(512)
        if not any(header):
            break
        try:
            size = int(header[124:136].rstrip(b' \0') or b'0', 8)
            checksum = int(header[148:156].rstrip(b' \0'), 8)
        except ValueError:
            raise NoticeError('the archive is not a tar file') from None
        _need(size >= 0 and checksum == sum(header) - sum(header[148:156]) + 8 * 32, 'the archive is not a tar file')
        name = header[:100].rstrip(b'\0').decode('utf-8', 'replace')
        wanted = header[156:157] in (b'0', b'\0') and not header[345:346].strip(b'\0') and MEMBER.fullmatch(name)
        _need(not wanted or size <= MAX_RECORD, 'a notice is larger than its limit')
        data = unpacked.take(size, keep=bool(wanted))
        unpacked.take(-size % 512, keep=False)
        if wanted:
            yield data
    unpacked.finish()


def folder_records(path):
    path = Path(path)
    for inner in ('osv/usn', 'usn'):
        if (path / inner).is_dir():
            path = path / inner
            break
    for file in sorted(path.glob('USN-*.json')):
        info = file.lstat()
        _need(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_RECORD, f'{file.name} is not a plain notice file')
        yield file.read_bytes()


def build(records, release):
    """One release's compact edition from every notice; any notice that cannot be read refuses the whole set, so
    that a missing one is never mistaken for a fixed one."""
    _need(isinstance(release, str) and RELEASE.fullmatch(release), 'the Ubuntu release is not YY.MM')
    rows, seen, newest = [], set(), ''
    for raw in records:
        name, published, found = record_rows(raw, release)
        _need(name not in seen and len(seen) < MAX_NOTICES, f'{name} appears twice, or there are too many notices')
        seen.add(name)
        newest = max(newest, published)
        rows += found
        _need(len(rows) <= MAX_ROWS, 'there are too many notices for one release')
    _need(seen, 'no Ubuntu security notices were found there')
    _need(rows, f'none of the {len(seen)} notices is for Ubuntu {release}')
    rows.sort(key=lambda r: (r[1], r[0], r[2], r[4]))
    return dict(schema=SCHEMA, release=release, read=len(seen), newest=newest, rows=rows, attribution=ATTRIBUTION)


# ------------------------------------------------------------------ the kept edition

def _folder(folder=None):
    return Path(folder or DEFAULT_FOLDER).expanduser()


def _about(edition):
    about = {k: edition.get(k) for k in ('release', 'read', 'newest', 'origin', 'kept_at', 'attribution')}
    return dict(about, notices=len({r[0] for r in edition['rows']}))


def keep(edition, *, origin, folder=None, now=None):
    target = _folder(folder)
    edition = dict(edition, origin=origin, kept_at=(now or _now()).strftime('%Y-%m-%dT%H:%M:%SZ'))
    data = gzip.compress(json.dumps(edition, separators=(',', ':')).encode('ascii'), mtime=0)
    _need(len(data) <= MAX_KEPT, 'the notices for this release are larger than their limit')
    with _locked(target, fcntl.LOCK_EX):
        try:
            earlier = _load(target)
        except ValueError:
            earlier = None                                   # nothing usable to compare with: replace it
        if earlier and earlier['release'] == edition['release'] and earlier['newest'] > edition['newest']:
            raise NoticeError(f"these notices end {edition['newest'][:10]}, before the kept ones "
                              f"({earlier['newest'][:10]}): kept as it was")
        _write(target / FILE, data)
    return _about(edition)


def _load(target):
    raw = _private_read(target / FILE, MAX_KEPT)
    if raw is None:
        return None
    try:
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        text = inflater.decompress(raw, MAX_KEPT_TEXT)
        _need(inflater.eof and not inflater.unused_data, 'the kept Ubuntu notices are damaged: fetch them again')
        edition = json.loads(text)
        _need(edition['schema'] == SCHEMA and RELEASE.fullmatch(edition['release'])
              and STAMP.fullmatch(edition['newest']) and type(edition['rows']) is list and edition['rows']
              and all(type(r) is list and len(r) == 6 for r in edition['rows']),
              'the kept Ubuntu notices are not a MEGALODON edition: fetch them again')
    except (zlib.error, json.JSONDecodeError, UnicodeDecodeError, RecursionError, KeyError, TypeError):
        raise NoticeError('the kept Ubuntu notices are damaged: fetch them again') from None
    return edition


def edition(folder=None):
    """The kept edition, or None when none was ever kept. One that cannot be read is an error, not an absence."""
    target = _folder(folder)
    with _locked(target, fcntl.LOCK_SH):
        return _load(target)


def os_release(root='/'):
    """What /etc/os-release says of this system, by key, or {} when there is none."""
    fields = {}
    for name in ('etc/os-release', 'usr/lib/os-release'):
        try:
            text = Path(root, name).read_text('utf-8', 'replace')[:65536]
        except OSError:
            continue
        for line in text.splitlines():
            key, _, value = line.partition('=')
            fields[key.strip()] = value.strip().strip('"\'')
        break
    return fields


def host_release(root='/'):
    """This machine's Ubuntu release (24.04), or None on anything else."""
    fields = os_release(root)
    release = fields.get('VERSION_ID', '')
    return release if fields.get('ID') == 'ubuntu' and RELEASE.fullmatch(release) else None


def _here():
    release = host_release()
    _need(release, 'these notices are for Ubuntu, and this machine is not running it')
    return release


def import_path(path, *, folder=None, release=None, now=None):
    path = Path(path).expanduser()
    release = release or _here()
    try:
        if path.is_dir():
            found = build(folder_records(path), release)
        else:
            with open(path, 'rb') as stream:
                found = build(archive_records(stream), release)
    except OSError as exc:
        raise NoticeError(f'{path} cannot be read: {exc.strerror}') from None
    kept = keep(found, origin=dict(kind='file', name=path.name), folder=folder, now=now)
    return dict(schema=REPORT_SCHEMA, action='import', edition=kept)


def update(*, folder=None, release=None, now=None, fetch=None):
    import io
    release = release or _here()
    if fetch is None:
        from .knowledge_sources import fetch
    raw, _tag = fetch(URL, NOTICES_LIMIT)
    _need(raw, 'the download returned nothing')
    now = now or _now()
    kept = keep(build(archive_records(io.BytesIO(raw)), release),
                origin=dict(kind='download', url=URL), folder=folder, now=now)
    return dict(schema=REPORT_SCHEMA, action='update', edition=kept)


def status(*, folder=None):
    found = edition(folder)
    return dict(schema=REPORT_SCHEMA, action='status', edition=_about(found) if found else None,
                note=None if found else MISSING)


# ------------------------------------------------------------------ what is installed

def installed(text):
    """[(package, arch, source, source version)] from dpkg's status file, for packages whose files are on disk."""
    found = []
    for stanza in text.split('\n\n'):
        fields = {}
        for line in stanza.splitlines():
            key, sep, value = line.partition(': ')
            if sep and key in ('Package', 'Status', 'Architecture', 'Source', 'Version'):
                fields.setdefault(key, value.strip())
        state = fields.get('Status', '').split()
        if len(state) != 3 or state[2] in ('config-files', 'not-installed') or 'Package' not in fields:
            continue
        source, _, version = fields.get('Source', fields['Package']).partition(' ')
        found.append((fields['Package'], fields.get('Architecture', ''), source,
                      version.strip('() ') or fields.get('Version', '')))
    return found


def _kernel_number(text):
    return tuple(int(n) for n in re.findall(r'[0-9]+', text)[:4])


def _in_use(packages, running):
    """Leave out kernels kept only to fall back on: those older than the running one, and those a newer kernel from
    the same source replaces. That the newer one is not booted yet is KERNEL_FIX_NOT_RUNNING's to say."""
    match = re.match(r'[0-9]+\.[0-9]+\.[0-9]+-[0-9]+', running or '')
    floor = _kernel_number(match[0]) if match else ()
    newest, out = {}, []
    for item in packages:
        found = KERNEL_PACKAGE.match(item[0])
        if not found:
            out.append(item)
            continue
        number = _kernel_number(found[1])
        if number < floor:
            continue
        best = newest.get(item[2])
        if best is None or number > best[0]:
            newest[item[2]] = (number, [item])
        elif number == best[0]:
            best[1].append(item)
    return out + [item for _number, items in newest.values() for item in items]


def compare(rows, packages):
    """(behind, behind with a fix only in Ubuntu Pro, sources no notice names, packages whose version is unreadable).

    behind: {source: {packages, installed, fixed, notices, cves: {CVE: Ubuntu priority}}}, for every source package
    with an installed version below the one a notice says has the fix."""
    by_source, unread = {}, []
    for package, arch, source, version in packages:
        try:
            by_source.setdefault(source, []).append((version_key(version), version, package, arch))
        except NoticeError:
            unread.append(package)
    behind, pro = {}, {}
    named = set()
    for notice, _day, source, fixed, needs_pro, cves in rows:
        named.add(source)
        limit = None
        for key, version, package, arch in by_source.get(source, ()):
            limit = limit or version_key(fixed)
            if key >= limit:
                continue
            entry = (pro if needs_pro else behind).setdefault(source, dict(
                packages=set(), installed=(key, version), fixed=(limit, fixed), notices=set(), cves={}))
            entry['packages'].add((package, arch))
            entry['installed'] = min(entry['installed'], (key, version))
            entry['fixed'] = max(entry['fixed'], (limit, fixed))
            entry['notices'].add(notice)
            entry['cves'].update((cve, priority) for cve, priority in cves)
    return behind, pro, sorted(set(by_source) - named), sorted(unread)


# ------------------------------------------------------------------ which fix comes first

def evidence(cves, *, home=None):
    """({CVE: {kev, exploitation, automatable, epss}}, what each answer rests on), from local copies only. None is
    "not known here"; it never means no."""
    from . import cve_records, epss
    from .knowledge import kept_kev
    base = (Path(home) if home is not None else Path.home()) / '.local/share/megalodon'
    cves = list(cves)
    rows = {cve: dict(kev=None, exploitation=None, automatable=None, epss=None) for cve in cves}
    basis = {}
    try:
        catalogue = kept_kev(home)
    except (ValueError, OSError):
        catalogue = None
    if catalogue:
        whole = not catalogue['coverage'].startswith('Offline starter subset')
        listed = set(catalogue['identifiers'])
        for cve, row in rows.items():
            row['kev'] = True if cve in listed else (False if whole else None)
        basis['kev'] = dict(edition=catalogue['edition'], retrieved_at=catalogue['retrieved_at'], complete=whole)
    else:
        basis['kev'] = None
    recorded = 0
    try:
        for start in range(0, len(cves), cve_records.MAX_LOOKUP):
            for record in cve_records.kept(cves[start:start + cve_records.MAX_LOOKUP], folder=base / 'cve')[0]:
                row, ssvc = rows[record['cve']], record.get('ssvc') or {}
                recorded += 1
                row['exploitation'], row['automatable'] = ssvc.get('exploitation'), ssvc.get('automatable')
                if record.get('kev_date_added'):
                    row['kev'] = True
    except (ValueError, OSError):
        pass
    basis['cve_records'] = dict(kept=recorded, missing=len(cves) - recorded)
    basis['epss'] = None
    try:
        for start in range(0, len(cves), epss.MAX_LOOKUP):
            found = epss.lookup(cves[start:start + epss.MAX_LOOKUP], folder=base / 'epss')
            for score in found['scores']:
                rows[score['cve']]['epss'] = score['epss']
            basis['epss'] = dict(score_date=found['edition']['score_date'], attribution=epss.ATTRIBUTION)
    except (ValueError, OSError):
        pass
    return rows, basis


def exploited(row):
    return row['kev'] is True or row['exploitation'] == 'active'


def _rank(row):
    """Exploited, then a public proof of concept, then the likelier, then Ubuntu's own priority."""
    group = 0 if exploited(row) else 1 if row['exploitation'] == 'poc' else 2
    priority = PRIORITY.index(row['priority']) if row['priority'] in PRIORITY else len(PRIORITY)
    return group, -(row['epss'] if row['epss'] is not None else -1.0), priority, row['cve']


def review(root='/', *, running=None, folder=None, home=None, now=None):
    """What `vulns check` reports about CVEs. `gaps` holds only failures to read what is kept here: a machine that
    never kept the notices is told its CVEs are unknown, and its other findings still close as before."""
    release = host_release(root)
    if release is None:
        return dict(state='unknown', why='CVE matching reads Ubuntu security notices, and this is not an Ubuntu '
                                         'machine', gaps=[])
    try:
        kept = edition(folder if folder is not None else (
            Path(home) / '.local/share/megalodon/ubuntu-notices' if home is not None else None))
        if kept is None:
            return dict(state='unknown', release=release, why=MISSING, gaps=[])
        _need(kept['release'] == release, f"the kept Ubuntu notices are for {kept['release']} and this machine runs "
                                          f'{release}: run `megalodon vulns notices update`')
        with open(Path(root, 'var/lib/dpkg/status'), 'rb') as stream:
            raw = stream.read(MAX_STATUS + 1)
        _need(len(raw) <= MAX_STATUS, "dpkg's status file is larger than its limit")
        packages = installed(raw.decode('utf-8', 'replace'))
        behind, pro, unmatched, unread = compare(kept['rows'], _in_use(packages, running))
    except (ValueError, TypeError, OSError) as exc:
        why = f'installed versions could not be compared with the Ubuntu notices: {exc}'
        return dict(state='unknown', release=release, why=why, gaps=[why])
    gaps = [f'the version of {len(unread)} packages could not be read: {", ".join(unread[:6])}'] if unread else []
    wanted = dict.fromkeys(c for group in (behind, pro) for e in group.values() for c in e['cves'])
    known, basis = evidence(wanted, home=home)

    def listed(group):
        out = []
        for source, entry in group.items():
            cves = sorted((dict(known[c], cve=c, priority=p) for c, p in entry['cves'].items()), key=_rank)
            out.append(dict(source=source, packages=sorted({p for p, _arch in entry['packages']}),
                            installed=entry['installed'][1], fixed=entry['fixed'][1],
                            notices=sorted(entry['notices']), cves=cves))
        return sorted(out, key=lambda e: (_rank(e['cves'][0]) if e['cves'] else (3,), e['source']))

    age = ((now or _now()) - datetime.fromisoformat(kept['newest'][:10]).replace(tzinfo=timezone.utc)).days
    return dict(state='compared', release=release, edition=_about(kept), age_days=age,
                compared=len(packages), behind=listed(behind), pro_only=listed(pro), unmatched=unmatched,
                evidence=basis, gaps=gaps, affected={p for e in behind.values() for p in e['packages']})


def fetch_evidence(root='/', *, running=None, home=None, fetch=None):
    """Fetch the CVE records not kept yet for the CVEs found here, most urgent first and at most MAX_FETCH a run."""
    import platform
    from . import cve_records
    found = review(root, running=running or platform.release(), home=home)
    _need(found['state'] == 'compared', found.get('why'))
    rows = {row['cve']: row for entry in found['behind'] for row in entry['cves']}
    wanted = [row['cve'] for row in sorted(rows.values(), key=_rank)]
    base = (Path(home) if home is not None else Path.home()) / '.local/share/megalodon/cve'
    missing = []
    for start in range(0, len(wanted), cve_records.MAX_LOOKUP):
        missing += cve_records.kept(wanted[start:start + cve_records.MAX_LOOKUP], folder=base)[1]
    now = missing[:cve_records.MAX_FETCH]
    result = cve_records.lookup(now, folder=base, fetch=fetch) if now else dict(records=[], failed={})
    return dict(schema=REPORT_SCHEMA, action='evidence', cves=len(wanted), fetched=len(result['records']),
                failed=result['failed'], remaining=len(missing) - len(now), attribution=cve_records.ATTRIBUTION,
                note='Run it again while any remain. A CVE with no record stays unknown.')
