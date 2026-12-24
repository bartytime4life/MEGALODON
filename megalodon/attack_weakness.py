"""Whether the service an incident attacked has a security fix waiting, from the kept `megalodon vulns check` result.

An attack on a service with a known, unfixed flaw matters more than the same attack on one that is up to date. The
incident list, `megalodon timeline show` and `megalodon report` say which it is, and list the first before the
second among incidents of one severity.

This is context for the person reading. It is worked out when an incident is shown and is never written to the
response engine's state, observations or ledger: it is not a finding, not a second source, and changes no severity,
playbook, target, approval or action. It is not sent to a fleet collector or given to an assistant.

It reads only the result already kept here and starts no check. When the attacked service or its fixes cannot be
told, it says so; that is not the same as no fix waiting.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress

MAX_AGE_DAYS = 3                 # the check runs daily; `megalodon report` calls it out of date after three runs too
MAX_SERVICES = 8
NAMED = 4                        # packages, addresses or CVEs named in the text
WILDCARDS = ('0.0.0.0', '::')    # noqa: S104 - compared with, never bound
INIT = ('/sbin/init', '/usr/sbin/init', '/lib/systemd/systemd', '/usr/lib/systemd/systemd')
WAITING, NONE, UNKNOWN, NOT_NAMED = 'fix_waiting', 'none_waiting', 'unknown', 'not_named'


def _list(value):
    return value if isinstance(value, list) else []


def _texts(value):
    return [v for v in _list(value) if isinstance(v, str)]


def _same(path):
    """One spelling for a program on a merged-/usr system, where /sbin/x and /usr/sbin/x are one file."""
    return '/usr' + path if path.startswith(('/bin/', '/sbin/', '/lib/', '/lib64/')) else path


def _named(names):
    return ', '.join(names[:NAMED]) + (' and more' if len(names) > NAMED else '')


class Weakness:
    """What the last kept `vulns` result says about the services that listen beyond this machine."""

    def __init__(self, record, now, own=()):
        self.own = set(own)
        self.services = {}               # pid -> dict(program, listening, packages, restart, packaged, last_seen)
        self.cves = []
        self.at = None
        self.why = self._read(record, now)      # why "no fix waiting" cannot be said, or None when it can

    def _read(self, record, now):
        from . import results
        from .vuln_check import STALE_DAYS
        if not isinstance(record, dict) or not record:
            return '`megalodon vulns check` has not run here'
        if record.get('error'):
            return 'the last `megalodon vulns check` result cannot be trusted'
        self.at = record.get('at') if isinstance(record.get('at'), str) else None
        result = record.get('result') if isinstance(record.get('result'), dict) else {}
        for service in _list(result.get('services')):
            if isinstance(service, dict) and type(service.get('pid')) is int \
                    and isinstance(service.get('program'), str):
                self._service(service['pid'], service['program'], _texts(service.get('listening')))[
                    'packaged'] = service.get('packaged') is True
        for finding in _list(result.get('findings')):
            self._finding(finding, None)
        carried = record.get('carried') if isinstance(record.get('carried'), dict) else {}
        for entry in _list(carried.get('findings')):
            if isinstance(entry, dict):
                self._finding(entry.get('finding'), entry.get('last_seen') or 'an earlier check')
        cves = result.get('cves') if isinstance(result.get('cves'), dict) else {}
        self.cves = [e for e in _list(cves.get('behind')) if isinstance(e, dict)]
        try:
            age = (now - datetime.strptime(self.at or '', '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)).days
        except ValueError:
            return 'the last `megalodon vulns check` result has no readable time'
        if age < 0:
            return 'the last `megalodon vulns check` result is dated in the future'
        if age >= MAX_AGE_DAYS:
            return f'the last `megalodon vulns check` was {age} days ago'
        if not results.complete(record.get('result'), record.get('exit_code')) or record.get('truncated') or carried:
            return 'the last `megalodon vulns check` could not read everything'
        if result.get('manager') != 'apt':
            return 'services are matched to their packages only on systems that use apt'
        lists = result.get('lists_age_days')
        if type(lists) not in (int, float) or lists >= STALE_DAYS:
            return 'the package lists are out of date: run `sudo apt update`'
        return None

    def _service(self, pid, program, listening=()):
        entry = self.services.setdefault((pid, program), dict(program=program, listening=set(), packages=set(),
                                                              restart=False, packaged=False, last_seen=None))
        entry['listening'].update(listening)
        return entry

    def _finding(self, finding, last_seen):
        if not isinstance(finding, dict) or finding.get('rule_id') not in ('VULNERABLE_EXPOSED_SERVICE',
                                                                          'FIX_NOT_RUNNING_EXPOSED'):
            return
        evidence = finding.get('evidence') if isinstance(finding.get('evidence'), dict) else {}
        for process in _list(evidence.get('processes')):
            if not isinstance(process, dict) or type(process.get('pid')) is not int \
                    or not isinstance(process.get('program'), str):
                continue
            entry = self._service(process['pid'], process['program'], _texts(finding.get('listening')))
            if finding['rule_id'] == 'FIX_NOT_RUNNING_EXPOSED':
                entry['restart'] = True
            else:
                entry['packages'].update(_texts(finding.get('packages')) or ['a package it uses'])
            entry['last_seen'] = last_seen

    # ------------------------------------------------------------------ which service an incident is about

    def _at(self, address, port):
        """The services listening at one of this machine's own addresses. systemd holds the socket of a service it
        starts on demand, so it is the answer only when nothing else listens there, and then not a useful one."""
        found = []
        for key, entry in self.services.items():
            for where in entry['listening']:
                host, _, number = where.rpartition(':')
                if number == port and (host == address or host in WILDCARDS):
                    found.append(key)
                    break
        return [key for key in found if key[1] not in INIT]

    def _attacked(self, name):
        """The services a finding's `service` names, or None when it is not one on this machine."""
        from .response_engine import SSHD_PROGRAMS
        if name.startswith('/'):
            return [key for key in self.services if _same(key[1]) == _same(name)]
        address, colon, port = name.rpartition(':')
        if colon:
            try:
                address = str(ipaddress.ip_address(address))
            except ValueError:
                return None
            return self._at(address, port) if address in self.own else None
        if name == 'sshd':
            return [key for key in self.services if key[1] in SSHD_PROGRAMS]
        return [key for key in self.services if key[1].rsplit('/', 1)[-1] == name]

    def _involved(self, entities):
        """The listening services a finding names as a process. A shell or interpreter runs many programs, so it is
        matched by its process ID, never by its path alone."""
        from .process_network import _program_kind
        entities = entities if isinstance(entities, dict) else {}
        found = set()
        for value in _texts(entities.get('process_id')):
            pid, _, rest = value.partition('@')
            program = rest.partition(':')[2]
            if pid.isdigit() and (int(pid), program) in self.services:
                found.add((int(pid), program))
        for program in _texts(entities.get('process')):
            if not _program_kind(program, ''):
                found.update(key for key in self.services if _same(key[1]) == _same(program))
        return found

    # ------------------------------------------------------------------ what to say

    def _cves(self, packages):
        """The CVEs the notices name for these packages, in the check's own order: exploited ones first."""
        from .ubuntu_notices import exploited
        wanted, found, used = {p.partition(':')[0] for p in packages}, [], False
        for entry in self.cves:
            if wanted & set(_texts(entry.get('packages'))):
                for row in _list(entry.get('cves')):
                    if isinstance(row, dict) and isinstance(row.get('cve'), str):
                        known = exploited(dict(kev=row.get('kev'), exploitation=row.get('exploitation')))
                        used = used or known
                        found.append((not known, row['cve']))
        found = [cve for _known, cve in sorted(found, key=lambda item: item[0])]
        return list(dict.fromkeys(found)), used

    def _describe(self, keys, attacked):
        """One row per program among `keys`."""
        rows = {}
        for key in sorted(keys):
            entry = self.services[key]
            row = rows.setdefault(entry['program'], dict(
                program=entry['program'], attacked=False, listening=set(), packages=set(), restart=False,
                packaged=True, last_seen=None))
            row['attacked'] = row['attacked'] or key in attacked
            row['listening'] |= entry['listening']
            row['packages'] |= entry['packages']
            row['restart'] = row['restart'] or entry['restart']
            row['packaged'] = row['packaged'] and entry['packaged']
            row['last_seen'] = entry['last_seen'] or row['last_seen']
        out = []
        for row in rows.values():
            cves, used = self._cves(row['packages'])
            out.append(dict(row, listening=sorted(row['listening']), packages=sorted(row['packages']),
                            cves=cves[:NAMED], cves_total=len(cves), exploited=used))
        out.sort(key=lambda r: (not r['exploited'], not (r['packages'] or r['restart']), not r['attacked'],
                                r['program']))
        return out[:MAX_SERVICES]

    def of(self, findings):
        """What to say about one incident, given its finding events."""
        attacked, involved, unseen = set(), set(), set()
        for event in findings:
            name = event.get('service')
            if isinstance(name, str) and name:
                matched = self._attacked(name)
                if matched:
                    attacked.update(matched)
                elif matched is not None:
                    unseen.add(name)             # on this machine, but not among the services the check saw listening
            involved |= self._involved(event.get('entities'))
        rows = self._describe(attacked | involved, attacked)
        waiting = [r for r in rows if r['packages'] or r['restart']]
        if waiting:
            state, text = WAITING, ' '.join(self._waiting(r) for r in waiting[:2])
            text += (f' {len(waiting) - 2} more in this incident have one too.' if len(waiting) > 2 else '')
        elif not rows and not unseen:
            return dict(state=NOT_NAMED, exploited=False, checked_at=self.at, services=[], text=None)
        else:
            programs = [r['program'] for r in rows] + sorted(unseen)
            why = self.why
            if why is None and unseen:
                why = ('the last `megalodon vulns check` did not match it to a program that listens beyond this '
                       'machine')
            if why is None and not all(r['packaged'] for r in rows):
                why = 'it was not installed by the package manager'
            if why:
                state, text = UNKNOWN, f'Cannot tell whether {_named(programs)} has a security fix waiting: {why}.'
            else:
                state = NONE
                text = (f'No security fix was waiting for {_named(programs)} at {self.at}. A flaw with no published '
                        'fix would not show here.')
        return dict(state=state, exploited=any(r['exploited'] for r in waiting), checked_at=self.at, services=rows,
                    text=text)

    def _waiting(self, row):
        what = 'The attacked service' if row['attacked'] else 'A service in this incident'
        where = f" (listening on {_named(row['listening'])})" if row['listening'] else ''
        if row['packages']:
            text = f"{what}, {row['program']}{where}, has a security fix waiting: {_named(row['packages'])}"
            if row['cves']:
                more = f" and {row['cves_total'] - len(row['cves'])} more" if row['cves_total'] > len(row['cves']) \
                    else ''
                text += f" for {', '.join(row['cves'])}{more}"
            text += '; attackers are known to use one of these flaws' if row['exploited'] else ''
            text += '. It also needs a restart for an earlier update' if row['restart'] else ''
        else:
            text = f"{what}, {row['program']}{where}, still runs code an update replaced: restart it"
        when = f"last seen {row['last_seen']}; later checks could not read everything" if row['last_seen'] \
            else f'checked {self.at}'
        return f'{text} ({when}).'


def order(weakness):
    """Among incidents of one severity: an exploited flaw, then a fix waiting, then all others alike. Not knowing
    does not move an incident down: it is listed as one with no fix waiting is."""
    if weakness['state'] != WAITING:
        return 2
    return 0 if weakness['exploited'] else 1


def load(now, *, record=None, root='/'):
    """The kept result, read once for all the incidents shown. `record` is the kept `vulns` record when the caller
    has it; None reads it here."""
    from . import results
    from .response_engine import own_addresses
    if record is None:
        record = results.last('vulns')
    return Weakness(record, now, own_addresses(root))
