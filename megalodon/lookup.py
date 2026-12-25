"""One lookup across the evidence kept on this machine: an address, a program, a package or a CVE.

An incident, a check's finding, a waiting fix, a blocked address and a CVE record are each kept by the part of
MEGALODON that made them. `megalodon lookup VALUE` asks them all the same question and puts the answers on one page,
each with where it came from and when it was recorded, and with what to look up next: a CVE leads to the package it is
in, the package to the program that listens with it, the program to the incidents it was in.

Every place asked is listed, also when it has nothing. It then says which of these it was:

* it was read and does not mention the value;
* it does not mention it, but not all of it could be read, or part of it was never recorded;
* nothing was ever kept there;
* it could not be read.

None of them says the value is harmless. This reads what is already kept: it runs no check, opens no connection,
resolves no name, asks no model and changes nothing. Commands are text for the owner to run.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import os
import re
import sqlite3

SCHEMA = 'megalodon-lookup-v1'
KINDS = {'address': 'address', 'program': 'program', 'name': 'program or package', 'cve': 'CVE'}
STATES = ('found', 'nothing', 'incomplete', 'not_kept', 'unreadable')
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
MAX_VALUE = 512
MAX_ROWS = 12                    # shown for each place; the rest are counted
MAX_LINKS = 6
MAX_NOTE = 700
MAX_PATHS = 200                  # programs of one package
MAX_LOG_BYTES = 8 * 1024 * 1024  # the newest part of the command log
HOURS = 168
NOT_SEARCHED = ('Not looked through: packet capture files, saved case files, Nmap and osquery inventories, sensor '
                'databases given by hand, AI receipts, and what other accounts on this machine keep.')
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9+._@-]{0,127}(?::[a-z0-9]{2,12})?')
_CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,8}')
_PLAIN = ('/bin/', '/sbin/', '/usr/bin/', '/usr/sbin/', '/usr/libexec/')
# Fields that hold MEGALODON's own words: a program called `high` is not in every HIGH finding.
_OWN = frozenset({'severity', 'rule_id', 'schema', 'technique', 'techniques', 'source', 'kind', 'status', 'action',
                  'change', 'scope', 'protocol', 'state', 'key', 'signal_key', 'reason'})
_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, sqlite3.Error)


class LookupRefused(ValueError):
    pass


def parse(text):
    """(kind, value) for what was typed, or LookupRefused saying what to type instead."""
    if not isinstance(text, str) or not text.strip():
        raise LookupRefused('type an address, a program, a package or a CVE')
    value = text.strip()
    if len(value) > MAX_VALUE or not value.isprintable():
        raise LookupRefused(f'a value to look up is at most {MAX_VALUE} printable characters')
    if _CVE.fullmatch(value.upper()):
        return 'cve', value.upper()
    if value.upper().startswith('CVE-'):
        raise LookupRefused('a CVE is written like CVE-2024-3094')
    if value.startswith('/'):
        path = os.path.normpath('/' + value.lstrip('/'))
        if path == '/':
            raise LookupRefused('a program is given by its full path, such as /usr/bin/curl, or by its name')
        return 'program', path
    bare = value[1:-1] if value.startswith('[') and value.endswith(']') else value
    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        pass
    else:
        if getattr(address, 'scope_id', None):
            raise LookupRefused('leave out the interface after %')
        return 'address', str(getattr(address, 'ipv4_mapped', None) or address)
    host, colon, port = value.rpartition(':')
    if colon and port.isdigit():
        try:
            address = ipaddress.ip_address(host.strip('[]'))
        except ValueError:
            pass
        else:
            raise LookupRefused(f'look up the address without its port: {address}')
    if '/' in value:
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise LookupRefused('a program is given by its full path, such as /usr/bin/curl, or by its name') from None
        raise LookupRefused('look up one address, not a network')
    if re.fullmatch(r'[0-9.]+', value):
        raise LookupRefused('that is not a complete address, such as 203.0.113.7')
    if not _NAME.fullmatch(value):
        raise LookupRefused('type an address, a program, a package or a CVE, such as 203.0.113.7, /usr/bin/curl, '
                            'openssl or CVE-2024-3094')
    return 'name', value.partition(':')[0]


def _links(values):
    """What a row leads to: each value that can itself be looked up, once."""
    out = {}
    for text in values:
        try:
            kind, value = parse(text)
        except LookupRefused:
            continue
        out.setdefault(value, dict(kind=kind, value=value))
    return list(out.values())


def _clean(value, limit):
    from .security_report import clean
    return clean(' '.join(str(value).split()), limit)


def _stamp(value):
    """A recorded time as UTC seconds, or None when it cannot be read as one."""
    try:
        moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
        moment = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
        moment = moment.astimezone(timezone.utc)
    except (AttributeError, ValueError, TypeError, OverflowError):
        return None
    return f'{moment.year:04d}' + moment.strftime('-%m-%dT%H:%M:%SZ')


def _said(value):
    """The same time inside a sentence."""
    at = _stamp(value)
    return f'{at[:10]} {at[11:16]} UTC' if at else 'an unknown time'


def _row(title, text=None, *, at=None, severity=None, command=None, links=()):
    severity = str(severity or '').upper()
    return dict(title=_clean(title, 200) or 'Unnamed record', text=_clean(text, 600) or None if text else None,
                at=_stamp(at), severity=severity if severity in RANK else None,
                command=_clean(command, 300) if command else None, links=list(links))


def _count(number, noun):
    return f'{number:,} {noun}' + ('' if number == 1 else 's')


def _size(number):
    for unit in ('bytes', 'KB', 'MB', 'GB'):
        if number < 1000 or unit == 'GB':
            return f'{number:,.0f} {unit}' if unit == 'bytes' or number >= 100 else f'{number:,.1f} {unit}'
        number /= 1000
    return None


def _few(values, limit=4):
    values = list(dict.fromkeys(values))
    return ', '.join(values[:limit]) + (f' and {len(values) - limit} more' if len(values) > limit else '')


def _variants(path):
    """The spellings of one path on a merged-/usr system, where /bin/x and /usr/bin/x are one file."""
    if path.startswith('/usr/') and path[4:].startswith(('/bin/', '/sbin/', '/lib')):
        return {path, path[4:]}
    if path.startswith(('/bin/', '/sbin/', '/lib/', '/lib64/')):
        return {path, '/usr' + path}
    return {path}


class Look:
    """The value being looked up, what this machine says it is, and how to find it in a record."""

    def __init__(self, text, *, root='/', home=None, db_path=None, watchlist=None, evidence=None, now=None):
        self.kind, self.value = parse(text)
        self.root, self.home, self.db_path, self.evidence = root, home, db_path, evidence
        self.watchlist = watchlist
        self.now = now or datetime.now(timezone.utc)
        self.rows = None                                    # dpkg's list, or None when it cannot be read
        self.names, self.sources, self.paths = set(), set(), set()
        self._records = None
        if self.kind in ('program', 'name'):
            self._identify()
        self._match = self._matcher()

    def _identify(self):
        """The installed packages and program paths a program or package name stands for."""
        from .fix_proof import dpkg
        from .vuln_check import owners_dpkg
        self.rows = dpkg(self.root)
        owners = owners_dpkg(self.root) if self.rows is not None else {}
        if self.kind == 'program':
            self.paths = _variants(self.value)
            found = {owners[p].partition(':')[0] for p in self.paths if p in owners}
        else:
            found = {row[0] for row in self.rows or () if self.value in (row[0], row[2])}
            for path, owner in owners.items():
                if path.startswith(_PLAIN):
                    package = owner.partition(':')[0]
                    if path.rsplit('/', 1)[-1] == self.value:
                        # A program of this name: its package has the fixes, but only this program is meant.
                        self.paths |= _variants(path)
                        self.names.add(package)
                    elif package in found and len(self.paths) < MAX_PATHS:
                        self.paths |= _variants(path)
        self.names |= found
        self.sources = {row[2] for row in self.rows or () if row[0] in self.names}
        if self.kind == 'name':
            self.names.add(self.value)

    def _matcher(self):
        value = re.escape(self.value)
        if self.kind == 'cve':
            return re.compile(rf'(?<![\w-]){value}(?![0-9])', re.I)
        if self.kind == 'address':
            return re.compile(rf'(?<![0-9a-f:.]){value}(?![0-9a-f:]|\.[0-9])' if ':' in self.value
                              else rf'(?<![\w.]){value}(?!\w|\.[0-9])', re.I)
        parts = [re.escape(path) for path in sorted(self.paths)]
        if self.kind == 'name':
            parts.append(rf'(?:/[^\s/:]+)*/{value}')
        return re.compile(rf'(?<![\w./-])(?:{"|".join(parts)})(?![\w/-]|\.\w)')

    def mentions(self, record, depth=0):
        """Whether a kept record names the value. A program or package name is looked for as a name or at the end of
        a path, never as a word in a sentence: `at` and `find` are programs too."""
        if isinstance(record, str):
            return bool(self._match.search(record)) or (
                self.kind == 'name' and record.partition(':')[0] == self.value)
        if depth > 8:
            return False
        if isinstance(record, dict):
            return any(self.mentions(v, depth + 1) for k, v in record.items() if k not in _OWN)
        return isinstance(record, (list, tuple, set)) and any(self.mentions(v, depth + 1) for v in record)

    @property
    def records(self):
        """The latest kept result of every check, read once."""
        if self._records is None:
            from . import results
            self._records = results.latest()
        return self._records

    def cve_entries(self):
        """[(entry, needs Ubuntu Pro)] of the last updates check that this lookup is about, and that result."""
        record = self.records.get('vulns') or {}
        result = record.get('result') if isinstance(record.get('result'), dict) else {}
        cves = result.get('cves') if isinstance(result.get('cves'), dict) else {}
        out = []
        for group, pro in (('behind', False), ('pro_only', True)):
            for entry in cves.get(group) or ():
                listed = [row for row in entry.get('cves') or () if isinstance(row, dict)]
                if any(row.get('cve') == self.value for row in listed) if self.kind == 'cve' else (
                        entry.get('source') in self.sources | {self.value} or self.names & set(entry['packages'])):
                    out.append((entry, pro))
        return out, record, result, cves

    def packages(self):
        """The packages this lookup is about: for a CVE, those the last updates check found it in."""
        if self.kind == 'cve':
            return {p.partition(':')[0] for entry, _pro in self.cve_entries()[0] for p in entry['packages']}
        return self.names


# ------------------------------------------------------------------ the places asked: each gives (rows, note, kept)

def _entity_links(look, entities):
    values = []
    for kind, found in (entities if isinstance(entities, dict) else {}).items():
        for entity in found if isinstance(found, (list, tuple)) else ():
            if not isinstance(entity, str) or kind not in ('address', 'peer', 'process', 'file', 'namespace_address',
                                                           'process_id'):
                continue
            value = (entity.partition('@')[0] if kind == 'namespace_address' else
                     entity.partition('@')[2].partition(':')[2] if kind == 'process_id' else entity)
            if value != look.value and value not in look.paths:
                values.append(value)
    return _links(values)


def _incidents(look):
    from . import timeline as tl
    watched = tl.watched(look.now, HOURS)
    events = tl.events()
    if not watched['recording'] and not events:
        return [], ('Findings are gathered into incidents by the response engine, which has not run for this account: '
                    'megalodon respond run'), False
    grouped, loose = {}, []
    for event in events:
        if event.get('incident'):
            grouped.setdefault(event['incident'], []).append(event)
        elif look.mentions(event):
            loose.append(event)
    from . import attack_weakness
    known = attack_weakness.load(look.now, record=look.records.get('vulns') or {}, root=look.root)
    packages, found = look.packages() if look.kind != 'address' else set(), []
    for identifier, items in grouped.items():
        named = any(look.mentions(event) for event in items)
        weakness = known.of([event for event in items if event['kind'] == 'finding'])
        # A CVE or a package is seldom named by an attack. The service that was attacked runs its code.
        through = [s['program'] for s in weakness['services']
                   if look.mentions(s['program']) or packages & {p.partition(':')[0] for p in s['packages']}]
        if named or through:
            found.append((tl.summarize(identifier, items), weakness, named, through))
    found.sort(key=lambda item: item[0]['last'] or '', reverse=True)
    found.sort(key=lambda item: RANK.index(item[0]['severity']))
    rows = []
    for row, weakness, named, through in found:
        did = [_count(row['findings'], 'finding'), f"from {_few(row['sources'])}" if row['sources'] else '',
               f"{_count(row['actions_applied'], 'action')} applied" if row['actions_applied'] else 'no action applied',
               f"{row['undone']} undone" if row['undone'] else '']
        text = f"{'; '.join(filter(None, did))}. First at {_said(row['first'])}, last at {_said(row['last'])}."
        if not named:
            text += f' It attacked or involved {_few(through)}'
            if not any(look.mentions(program) for program in through):
                text += f", which runs code {'with this flaw' if look.kind == 'cve' else 'from this package'}"
            text += '.'
        if weakness['text']:
            text += f" {weakness['text']}"
        rows.append(_row(f"Incident {row['incident']}: {_few(row['rules']) or 'no finding kept'}", text,
                         at=row['last'], severity=row['severity'],
                         command=f"megalodon timeline show {row['incident']}",
                         links=_entity_links(look, row['entities']) + [
                             link for link in _links(s['program'] for s in weakness['services'])
                             if link['value'] not in look.paths]))
    for event in reversed(loose):
        rows.append(_row(f"Outside any incident: {event.get('rule_id') or event.get('action') or event['kind']}",
                         event.get('summary') or event.get('reason') or event.get('status'), at=event.get('at'),
                         severity=event.get('severity')))
    gaps = watched.get('passes_note') or []
    return rows, ' '.join(gaps), None if gaps else True


def _checks(look):
    from . import results
    from .security_report import CHECKS, _where
    rows, unread, gapped = [], [], []
    for name, record in look.records.items():
        title = CHECKS.get(name, {}).get('title', name)
        if record.get('error'):
            unread.append(title)
            continue
        result = record.get('result') if isinstance(record.get('result'), dict) else {}
        if record.get('ran') is not None and not results.complete(result, record.get('exit_code')):
            gapped.append(title)
        carried = record.get('carried') if isinstance(record.get('carried'), dict) else {}
        watched = record.get('seen') if isinstance(record.get('seen'), dict) else {}
        listed = [(f, record.get('at'), '') for f in (result.get('findings') or []) + (result.get('suspicious') or [])]
        listed += [(e.get('finding'), e.get('last_seen'), 'Not seen by the last run, which could not read everything. ')
                   for e in carried.get('findings') or () if isinstance(e, dict)]
        listed += [(f, at, 'Seen by the watch. ') for f, at in zip(watched.get('findings') or (),
                                                                   watched.get('times') or (), strict=False)]
        known = set()
        for finding, at, said in listed:
            if not isinstance(finding, dict) or not look.mentions(finding):
                continue
            key = results.identity(finding)
            if key in known:
                continue
            known.add(key)
            where = _where(finding)
            text = finding.get('detail') or finding.get('summary') or ''
            rows.append(_row(f"{title}: {finding.get('rule_id') or 'finding'}" + (f', {where}' if where else ''),
                             f'{said}{text}', at=at, severity=finding.get('severity'), links=[
                                 link for link in _links(v for v in (
                                     where, finding.get('src'), finding.get('dst'), finding.get('address'),
                                     finding.get('program')) if isinstance(v, str))
                                 if link['value'] != look.value and link['value'] not in look.paths]))
    rows.sort(key=lambda row: row['at'] or '', reverse=True)
    rows.sort(key=lambda row: RANK.index(row['severity'] or 'INFO'))
    never = [CHECKS.get(name, {}).get('title', name) for name in results.NAMES if name not in look.records]
    if not look.records:
        return [], 'No check has run for this account yet. `megalodon report` says how to start them.', False
    notes = [f'{_count(len(never), "check")} never ran here: {_few(never, 6)}.' if never else '',
             f'The last result could not be read: {_few(unread, 6)}.' if unread else '',
             f'The last run could not look at everything: {_few(gapped, 6)}.' if gapped else '']
    note = ' '.join(filter(None, notes))
    return rows, note, None if note else True


def _traffic(look):
    from .lookup_traffic import search
    found = search(look.value, db_path=look.db_path, evidence=look.evidence, home=look.home)
    if found is None:
        return [], 'No traffic was ever recorded for this account.', False
    rows = []
    alerts = {}
    for alert in found.alerts:
        alerts.setdefault((alert['rule'], alert['severity'], alert['src'], alert['dst'], alert['source']),
                          []).append(_stamp(alert['at']) or '')
    for (rule, severity, src, dst, source), times in alerts.items():
        rows.append(_row(f'{rule}: {src} to {dst}', f"{_count(len(times), 'time')}, reported by the {source}.",
                         at=max(times), severity=severity, links=_links(a for a in (src, dst) if a != look.value)))
    rows.sort(key=lambda row: row['at'] or '', reverse=True)
    rows.sort(key=lambda row: RANK.index(row['severity'] or 'INFO'))
    talks = sorted(found.groups.items(), key=lambda item: item[1]['last'] or '', reverse=True)
    for (src, dst, protocol, port), entry in talks:
        last = _stamp(entry['last'])
        rows.append(_row(f'{src} to {dst}, {protocol}' + (f' port {port}' if port is not None else ''),
                         f"{_count(entry['packets'], 'packet')}, {_size(entry['bytes'])}. First at {_said(entry['first'])}, "
                         f"last at {_said(entry['last'])}.", at=last,
                         links=_links(a for a in (src, dst) if a != look.value)))
    notes = [gap[0].upper() + gap[1:] + '.' for gap in found.gaps]
    if found.at_least:
        notes.append('There is more than was counted here.')
    if rows:
        notes.append('Recorded traffic is a sample of what the sensors saw, not all of it.')
    return rows, ' '.join(notes), None if found.gaps or found.at_least else True


def _lists(look):
    from .threat_feeds import DEFAULT_OUTPUT
    from .watchlist import load_watchlist
    paths = [Path(p).expanduser() for p in dict.fromkeys(filter(None, (look.watchlist, DEFAULT_OUTPUT)))]
    rows, sizes = [], []
    for path in paths:
        if not path.exists():
            continue
        listed = load_watchlist(path)
        at = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
        sizes.append(f'{_count(len(listed), "entry" if len(listed) == 1 else "entrie")} written {_said(at)}')
        hit = listed.match(look.value) if look.kind == 'address' else (
            listed.match_domain(look.value) if '.' in look.value else None)
        if hit:
            rows.append(_row(f'Listed as {hit[0]}', f"Label: {hit[1] or 'none given'}. A list entry is a reason to "
                                                    'look, not proof.', at=at))
    if not sizes:
        return [], 'No threat list is kept. `megalodon feeds update` fetches the ones you choose.', False
    return rows, f"Read: {'; '.join(sizes)}.", True


def _responses(look):
    from . import enforcement
    path = Path(enforcement.DEFAULT_JOURNAL).expanduser()
    if not path.exists():
        return [], 'No response was ever carried out for this account.', False
    rows = [_row(f"{str(r.get('action')).replace('_', ' ').capitalize()}: {r.get('target')}",
                 f"In force since {_said(r.get('at'))}."
                 + (f" For {r['rule_id']}." if r.get('rule_id') else ''), at=r.get('at'),
                 command=f"megalodon enforce undo {r['id']}")
            for r in enforcement.active(now=look.now) if look.mentions(dict(target=r.get('target')))]
    return rows, ('What was undone or has ended is in the incidents above.' if rows else ''), True


def _usual(look):
    """What the learned baselines hold: what is normal here."""
    from . import egress_watch, exec_graph, listener_watch
    rows, missing = [], []
    address = ipaddress.ip_address(look.value) if look.kind == 'address' else None
    if Path(egress_watch.DEFAULT_MANIFEST).expanduser().exists():
        for program, entry in egress_watch.read(egress_watch.DEFAULT_MANIFEST)['programs'].items():
            if address is not None:
                nets = [n for n in entry['networks'] if _within(address, n)]
                if nets:
                    rows.append(_row(f'{program} is known to connect to {nets[0]}',
                                     f"Learned ports: {_few(entry['ports']) or 'none'}. The network was learned, not "
                                     'this one address.', at=entry.get('last_seen') or entry.get('first_seen'),
                                     links=_links([program])))
            elif look.mentions(program):
                rows.append(_row(f'{program} is known to connect out',
                                 f"To {_few(entry['networks']) or 'no network'} on {_few(entry['ports']) or 'no port'}.",
                                 at=entry.get('last_seen') or entry.get('first_seen')))
    else:
        missing.append('programs that connect out (`megalodon egress learn`)')
    if Path(listener_watch.DEFAULT_MANIFEST).expanduser().exists():
        kept = listener_watch._read(listener_watch.DEFAULT_MANIFEST)
        for key, entry in kept['listeners'].items():
            programs = [p['path'] for p in entry['programs']]
            if look.mentions(entry['addresses'] if address is not None else programs):
                rows.append(_row(f'{_few(programs) or "An unnamed program"} is known to listen on {key}',
                                 f"At {_few(entry['addresses'])}.", at=kept.get('recorded_at'),
                                 links=_links(p for p in programs if p not in look.paths)))
    else:
        missing.append('open ports (`megalodon listeners baseline`)')
    if address is None:
        if Path(exec_graph.DEFAULT_MODEL).expanduser().exists():
            graph = exec_graph.load(exec_graph.DEFAULT_MODEL)
            for parent, children in graph['parents'].items():
                if look.mentions(parent):
                    top = sorted(children, key=lambda c: -children[c])
                    rows.append(_row(f'{parent} is known to start {_count(len(children), "program")}', _few(top) + '.',
                                     at=graph.get('updated_at'), links=_links(top)))
                rows += [_row(f'{parent} is known to start {child}', f'{_count(count, "start")} counted.',
                              at=graph.get('updated_at'), links=_links([parent]))
                         for child, count in children.items() if look.mentions(child)]
        else:
            missing.append('which program starts which (`megalodon exec-graph check`)')
    if not rows and len(missing) == (2 if address is not None else 3):
        return [], f'Nothing normal was learned yet: {"; ".join(missing)}.', False
    return rows, f'Not learned here: {"; ".join(missing)}.' if missing else '', None if missing else True


def _within(address, network):
    try:
        return address in ipaddress.ip_network(network)
    except ValueError:
        return False


def _starts(look):
    """Starts in the signed command log, counted. Command lines stay in the log: they can hold private arguments."""
    import json
    import stat

    from .command_log import DEFAULT_LOG, log_files
    files = log_files(DEFAULT_LOG)
    if not files:
        return [], 'No command log is kept. `megalodon commands init` starts one.', False
    fd = os.open(files[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('the command log must be a mode-600 file owned by you')
        cut = info.st_size > MAX_LOG_BYTES
        if cut:
            stream.seek(-MAX_LOG_BYTES, os.SEEK_END)
            stream.readline()
        lines = stream.read(MAX_LOG_BYTES).splitlines()
    found, since = {}, None
    for line in lines:
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(entry, dict) or entry.get('kind') != 'exec':
            continue
        since = since or _stamp(entry.get('at'))
        program = entry.get('program')
        if isinstance(program, str) and look.mentions(program):
            row = found.setdefault(program, dict(count=0, last=None, users=set()))
            row['count'] += 1
            row['last'] = entry.get('at')
            row['users'].add(str(entry.get('uid')))
    rows = [_row(f'{program} was started {_count(row["count"], "time")}',
                 f'By user ID {_few(sorted(row["users"]))}.', at=row['last'],
                 command='megalodon commands show --contains ' + _quoted(program))
            for program, row in sorted(found.items(), key=lambda item: -item[1]['count'])]
    note = f'Read from {_said(since)} on.' + (
        ' Older starts are in the log, not counted here.' if cut or len(files) > 1 else '')
    return rows, note, None if cut or len(files) > 1 else True


def _quoted(text):
    import shlex
    return shlex.quote(text)


def _installed(look):
    if look.rows is None:
        return [], "Installed packages are read from dpkg's list, which is not here or could not be read.", None
    rows = [_row(f'{name} {version} ({arch})', f'Built from {source} {source_version}. State: {state}.',
                 links=[link for link in _links([source, *sorted(p for p in look.paths if p.startswith('/usr/'))])
                        if link['value'] not in (look.value, name)])
            for name, arch, source, source_version, version, state in look.rows if name in look.names]
    if not rows and look.kind == 'program':
        exists = Path(look.root, look.value.lstrip('/')).exists()
        return [], ('No package installed this file. It was put there another way.' if exists
                    else 'No package installed this file, and it is not there now.'), True
    return rows, ('' if rows else 'No installed package has this name, and none installed a program with it.'), True


def _updates(look):
    """What the last updates check said: fixes waiting, exposed services, and what became of earlier fixes."""
    from .vuln_check import RULES
    entries, record, result, cves = look.cve_entries()
    if not record:
        return [], '`megalodon vulns check` has not run here.', False
    if record.get('error'):
        raise ValueError(record['error'])
    at, rows = record.get('at'), []
    for entry, pro in entries:
        listed = [row for row in entry['cves'] if isinstance(row, dict)]
        first = [row['cve'] for row in listed if look.kind != 'cve' or row['cve'] == look.value]
        used = any(row.get('kev') is True or row.get('exploitation') == 'active' for row in listed
                   if row['cve'] in first)
        text = f"Installed {entry['installed']}, fixed in {entry['fixed']}"
        text += ' with Ubuntu Pro.' if pro else '.'
        if look.kind != 'cve':
            total = entry.get('cves_total') or len(listed)
            text += f" {_count(total, 'CVE')}: {_few(first)}." if total else ''
        text += ' Attackers are known to use one of these.' if used else ''
        rows.append(_row(f"{entry['source']} has a fix waiting", text, at=at,
                         severity=RULES['EXPLOITED_CVE_PRESENT' if used else 'KNOWN_CVES_PRESENT'][0],
                         command='megalodon vulns check',
                         links=[link for link in _links([*(first if look.kind != 'cve' else ()), *entry['packages']])
                                if link['value'] != look.value]))
    names = look.packages()
    for finding in result.get('findings') or ():
        if finding.get('rule_id') == 'VULNERABLE_EXPOSED_SERVICE' and (
                names & {p.partition(':')[0] for p in finding.get('packages') or ()} or look.mentions(finding)):
            programs = [p.get('program') for p in (finding.get('evidence') or {}).get('processes') or ()]
            rows.append(_row(f"{_few(filter(None, programs))} listens with this code", finding.get('detail'), at=at,
                             severity=finding.get('severity'),
                             links=[k for k in _links(programs) if k['value'] != look.value]))
    rows.sort(key=lambda row: RANK.index(row['severity'] or 'INFO'))
    followed = result.get('fixes') if isinstance(result.get('fixes'), dict) else {}
    words = dict(still_present='Still present', cannot_tell='Cannot tell', fixed='Fixed')
    for fix in followed.get('items') or ():
        targets = {t.get('package') for t in fix.get('targets') or ()}
        if look.value in (fix.get('cves') or ()) if look.kind == 'cve' else targets & (names | look.sources):
            rows.append(_row(f"{words.get(fix.get('outcome'), 'Followed')}: the fix for {_few(sorted(filter(None, targets))) or fix.get('key')}",
                             f"{str(fix.get('reason') or '')}.", at=fix.get('changed_at') or at))
    notes = []
    if cves.get('state') != 'compared':
        notes.append(f"CVEs are unknown: {cves.get('why') or 'the last check did not compare them'}.")
    elif look.kind != 'cve' and look.sources & set(cves.get('unmatched') or ()):
        notes.append('No Ubuntu notice names this package, so whether it has a known flaw is not known here.')
    from . import results
    if not results.complete(result, record.get('exit_code')) or record.get('truncated'):
        notes.append('The last check could not read everything.')
    if look.kind == 'program' and not look.names:
        notes.append('This program belongs to no package, so its fixes are not known here.')
    return rows, ' '.join(notes) + f" Checked at {_said(at)}.", None if notes else True


def _notices(look):
    """The kept Ubuntu notices, compared with the versions installed now."""
    from . import ubuntu_notices as un
    release = un.host_release(look.root)
    kept = un.edition(Path(look.home) / '.local/share/megalodon/ubuntu-notices' if look.home else None)
    if kept is None:
        return [], un.MISSING[0].upper() + un.MISSING[1:] + '.', False
    packages = []
    try:
        with open(Path(look.root, 'var/lib/dpkg/status'), 'rb') as stream:
            packages = un._in_use(un.installed(stream.read(un.MAX_STATUS).decode('utf-8', 'replace')),
                                  os.uname().release)
    except OSError:
        pass
    same, rows = release == kept['release'] and bool(packages), []
    for line in kept['rows']:
        notice, day, source, fixed, pro, cves = line
        if not (any(cve == look.value for cve, _p in cves) if look.kind == 'cve'
                else source in look.sources | {look.value}):
            continue
        here = sorted({version for _n, _a, name, version in packages if name == source})
        if not same:
            said = 'Not compared with this machine.'
        elif not here:
            said = 'Not installed here.'
        else:
            behind, needs_pro, _named, unread = un.compare([line], packages)
            waiting = behind or needs_pro
            said = (f"Installed here: {_few(here)}, "
                    + ('which is older than the fix.' if waiting else 'whose version could not be compared.'
                       if set(unread) & {n for n, _a, s, _v in packages if s == source} else 'which has the fix.'))
        rows.append(_row(f"{notice}: {source} fixed in {fixed}" + (' (Ubuntu Pro)' if pro else ''),
                         said + (f" For {_few([cve for cve, _p in cves])}." if look.kind != 'cve' and cves else ''),
                         at=day,
                         links=_links([source] if look.kind == 'cve' else [cve for cve, _p in cves])))
    rows.sort(key=lambda row: row['at'] or '', reverse=True)
    rows.sort(key=lambda row: 'older than the fix' not in row['text'])
    note = f"Ubuntu {kept['release']} notices up to {kept['newest'][:10]}."
    if release != kept['release']:
        note += f" This machine is {'Ubuntu ' + release if release else 'not Ubuntu'}, so they do not describe it."
    elif not packages:
        note += ' The installed packages could not be read.'
    return rows, note, True if same else None


def _record(look):
    from . import cve_records
    kept, _missing = cve_records.kept([look.value], folder=_share(look, 'cve'))
    if not kept:
        if os.path.lexists(cve_records._path(cve_records._folder(_share(look, 'cve')), look.value)):
            raise ValueError('the kept record is damaged, or other accounts can read it')
        return [], f'No record of it is kept. `megalodon cve lookup {look.value}` fetches it from CVE.org.', False
    rows = []
    for record in kept:
        if record.get('state') == 'REJECTED':
            rows.append(_row('Rejected: this is not a flaw', record.get('description'), at=record.get('updated')))
            continue
        scores = [f"{c.get('version', 'CVSS')} {c.get('score')} {c.get('severity') or ''}".strip()
                  for c in record.get('cvss') or () if isinstance(c, dict) and c.get('score') is not None]
        ssvc = record.get('ssvc') if isinstance(record.get('ssvc'), dict) else {}
        rows.append(_row(record.get('title') or 'Description', record.get('description'), at=record.get('updated')))
        said = [f"Severity: CVSS {_few(scores)}." if scores else '',
                f"CISA says exploitation is {ssvc['exploitation']}." if ssvc.get('exploitation') else '',
                f"CISA listed it as exploited on {record['kev_date_added'][:10]}." if record.get('kev_date_added') else '']
        if any(said):
            rows.append(_row('Assessment', ' '.join(filter(None, said)), at=record.get('updated')))
        products = [_few([str(p.get('vendor') or ''), str(p.get('product') or '')]) for p in record.get('affected') or ()
                    if isinstance(p, dict)]
        if products:
            rows.append(_row('Products named', f'{_few(products, 6)}. That a product is named does not say it is '
                                               'installed here.'))
    return rows, '', True


def _share(look, name):
    return Path(look.home) / '.local/share/megalodon' / name if look.home else None


def _kev(look):
    from .knowledge import kept_kev
    kept = kept_kev(look.home)
    if not kept:
        return [], "CISA's list of exploited flaws is not kept. The INTEL tab fetches it.", False
    whole = not kept['coverage'].startswith('Offline starter subset')
    note = f"Edition {kept['edition']}, fetched at {_said(kept['retrieved_at'])}."
    if look.value in kept['identifiers']:
        return [_row('Attackers are known to use this flaw', "It is on CISA's list of exploited flaws.",
                     at=kept['retrieved_at'])], note, True
    return [], note + ('' if whole else ' Only a starter part of the list is kept.'), True if whole else None


def _epss(look):
    from . import epss
    if not epss._folder(_share(look, 'epss')).is_dir():
        return [], 'No likelihood scores are kept. `megalodon epss update` fetches them.', False
    found = epss.lookup([look.value], folder=_share(look, 'epss'), now=look.now)
    score, day = found['scores'][0], found['edition']['score_date']
    if score['epss'] is None:
        return [], f'Not scored in the edition of {day}.', True
    return [_row(f"{score['epss']:.1%} chance of attacks in the next 30 days, anywhere",
                 f"Higher than {score['percentile']:.0%} of all scored flaws. It says nothing about this machine.",
                 at=day)], f'EPSS edition of {day}, from FIRST.', True


PLACES = {
    'incidents': ('Incidents and responses', _incidents),
    'updates': ('Fixes on this machine', _updates),
    'installed': ('Installed package', _installed),
    'checks': ('What the checks found', _checks),
    'traffic': ('Recorded traffic', _traffic),
    'responses': ('Blocks and holds in force', _responses),
    'lists': ('Threat lists', _lists),
    'usual': ('What is normal here', _usual),
    'starts': ('Program starts', _starts),
    'notices': ('Ubuntu security notices', _notices),
    'kev': ('Known exploited flaws', _kev),
    'record': ('The CVE record', _record),
    'epss': ('Likelihood of attack', _epss),
}
ASKED = {
    'address': ('incidents', 'responses', 'checks', 'lists', 'traffic', 'usual'),
    'program': ('incidents', 'responses', 'updates', 'checks', 'installed', 'usual', 'starts', 'notices'),
    'name': ('incidents', 'responses', 'updates', 'checks', 'installed', 'usual', 'starts', 'notices', 'lists'),
    'cve': ('updates', 'incidents', 'kev', 'checks', 'notices', 'epss', 'record'),
}


def _ask(look, key):
    title, reader = PLACES[key]
    try:
        rows, note, whole = reader(look)
        state = 'found' if rows else 'nothing' if whole else 'incomplete' if whole is None else 'not_kept'
    except _ERRORS as exc:
        # One record that cannot be read is that place's answer, not the end of the lookup.
        rows, note, state = [], f'It could not be read: {exc or type(exc).__name__}', 'unreadable'
    for row in rows[:MAX_ROWS]:
        seen = {}
        for link in row['links']:
            seen.setdefault(link['value'], link)
        row['links'] = list(seen.values())[:MAX_LINKS]
    return dict(key=key, title=title, state=state, note=_clean(note, MAX_NOTE) or None if note else None,
                total=len(rows), rows=rows[:MAX_ROWS])


def _headline(look, places):
    counts = {state: sum(p['state'] == state for p in places) for state in STATES}
    found = counts['found']
    if found:
        said = f'{found} of the {len(places)} places asked {"has" if found == 1 else "have"} a record of {look.value}.'
    else:
        said = f'None of the {len(places)} places asked has a record of {look.value}. That does not mean it is safe.'
    if counts['incomplete']:
        said += f" {_count(counts['incomplete'], 'place')} could be read only in part."
    if counts['not_kept']:
        said += f" {_count(counts['not_kept'], 'place')} never kept anything here."
    if counts['unreadable']:
        said += f" {_count(counts['unreadable'], 'place')} could not be read."
    return said


def _elsewhere(look):
    """Root's own records, when root runs the checks: this account cannot read them."""
    from .security_report import _root_schedule
    try:
        root = _root_schedule(os.geteuid() == 0)
    except _ERRORS:
        root = None
    if not root:
        return None
    return dict(text="Root runs this machine's checks and keeps their results where this account cannot read them.",
                command=_clean(f"{root['command'].removesuffix(' report')} lookup {_quoted(look.value)}", 700))


def lookup(text, **where):
    """Everything kept on this machine about one address, program, package or CVE. Raises LookupRefused for a value
    that is none of them. Options: see Look."""
    look = Look(text, **where)
    places = [_ask(look, key) for key in ASKED[look.kind]]
    return dict(schema=SCHEMA, action_authority='none', kind=look.kind, kind_text=KINDS[look.kind], value=look.value,
                generated_at=_stamp(look.now.isoformat()), headline=_headline(look, places), places=places,
                elsewhere=_elsewhere(look), not_searched=NOT_SEARCHED)


STATE_TEXT = dict(nothing='Read in full: no record of it.', incomplete='No record of it in what could be read.',
                  not_kept='Nothing is kept here.', unreadable='Could not be read.')


def render(result):
    """The page as text for a terminal."""
    lines = [f"{result['value']} ({result['kind_text']})", result['headline'], '']
    order = sorted(result['places'], key=lambda p: p['state'] != 'found')
    for place in order:
        if place['state'] == 'found':
            lines.append(f"{place['title']}: {_count(place['total'], 'record')}")
            for row in place['rows']:
                lines.append('  ' + ' '.join(filter(None, (row['severity'], row['title']))) +
                             (f"  [{row['at']}]" if row['at'] else ''))
                if row['text']:
                    lines.append(f"      {row['text']}")
                if row['command']:
                    lines.append(f"      To look: {row['command']}")
                if row['links']:
                    lines.append(f"      Look up next: {', '.join(link['value'] for link in row['links'])}")
            if place['total'] > len(place['rows']):
                lines.append(f"  {place['total'] - len(place['rows'])} more are not shown.")
        else:
            lines.append(f"{place['title']}: {STATE_TEXT[place['state']]}")
        if place['note']:
            lines.append(f"  {place['note']}")
        lines.append('')
    if result['elsewhere']:
        lines += [result['elsewhere']['text'], f"  {result['elsewhere']['command']}", '']
    return '\n'.join([*lines, result['not_searched']]) + '\n'
