"""Known-vulnerable software: security fixes waiting, kernels not booted, old code still running, and what is exposed.

Most break-ins use a flaw that already has a fix the machine has not taken.
`megalodon vulns check` reads, from the package manager's own local data and
without fetching anything:

* the security updates waiting to be installed (apt's lists through a
  simulated upgrade that changes nothing, dnf's cached update notices, or
  zypper's cached patches; `cached_updates` reads the others, and says that it
  cannot tell where Arch's and Alpine's lists do not say what is a security fix);
* on Ubuntu, once its security notices are kept here (`megalodon vulns notices`),
  the exact CVEs the installed versions still carry, exploited ones first;
* a newer kernel installed than the one running, or a reboot the system
  asked for, so a fix on disk is not in effect;
* programs still running code from a library or program an update already
  replaced, so a fix on disk is not in effect for them until they restart;

and joins them to the services that listen beyond this machine, so the one
fix that matters most comes first: a service anyone can reach, running code
with a known flaw (ATT&CK T1190, T1210).

The lists are only as fresh as the last `apt update`, `dnf makecache` or the like: the
check says how old they are, and when there are none it says that it cannot
tell, which is not the same as nothing waiting. Nothing is installed, restarted or fetched.
"""
from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import time

SCHEMA = 'megalodon-vulns-report-v1'
STALE_DAYS = 7
MAX_PROCESSES = 65536
NAMED = 12                 # packages or CVEs named in one finding's text
MAX_LISTED = 64            # processes named in one finding's evidence
MAX_SERVICES = 512         # listening processes named in the report
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
SYSTEM_DIRS = ('/usr/', '/lib/', '/lib64/', '/lib32/', '/bin/', '/sbin/')
_APT = re.compile(r'^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.+?)(?: \[([^\]]*)\])?\)(?: \[[^\]]*\])?\s*$')
_DNF = re.compile(r'^(\S+)\s+(\S+)/Sec\.\s+(\S+)\s*$')
# dnf5 (Fedora 41 on) prints a table instead: Name, Type, Severity (may be empty), Package, Issued (date and time).
_DNF5 = re.compile(r'^(\S+)\s+security\s+(?:(\S+)\s+)?(\S+-\S+\.\S+)\s+\d{4}-\d\d-\d\d\s+\d\d:\d\d:\d\d\s*$')

RULES = {
    'EXPLOITED_CVE_PRESENT': ('CRITICAL', ['T1190', 'T1068'],
                              'An installed package has a flaw that attackers are known to use, and the fixed '
                              'version is published.'),
    'KNOWN_CVES_PRESENT': ('HIGH', ['T1190', 'T1068'],
                           'Installed packages are older than the version an Ubuntu security notice says has the '
                           'fix. The CVEs are named, the most urgent first.'),
    'NOTICES_STALE': ('MEDIUM', [], 'The kept Ubuntu security notices are a week or more old, so newer CVEs are not '
                                    'known here.'),
    'VULNERABLE_EXPOSED_SERVICE': ('CRITICAL', ['T1190'],
                                   'A service that listens beyond this machine runs code with a security fix '
                                   'waiting: the most likely way in.'),
    'FIX_NOT_RUNNING_EXPOSED': ('HIGH', ['T1190'],
                                'A service that listens beyond this machine still runs code an update replaced: '
                                'the fix is on disk but not in effect until it restarts.'),
    'KERNEL_FIX_NOT_RUNNING': ('HIGH', ['T1068'], 'A newer kernel is installed than the one running, or the system '
                                                  'asked for a reboot: kernel fixes are not in effect.'),
    'SECURITY_UPDATES_PENDING': ('HIGH', ['T1068', 'T1190'], 'Security updates are waiting to be installed.'),
    'FIX_NOT_RUNNING': ('MEDIUM', ['T1068'], 'A program still runs code an update replaced; it needs a restart.'),
    'PACKAGE_LISTS_STALE': ('MEDIUM', [], 'The package lists have not been refreshed for a week or more, so '
                                          'newer fixes are not known here.'),
}


def _now():
    return datetime.now(timezone.utc)


def _run(argv):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=300, check=False,
                                env=dict(os.environ, LC_ALL='C', LANG='C'))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    return result.stdout, (result.stderr.strip() if result.returncode else '')


# ------------------------------------------------------------------ pending updates

def apt_updates(text):
    """{package: {name, arch, installed, available, security, origins}} from `apt-get -s dist-upgrade` output.

    A package of a foreign architecture keeps its ':arch' in the key, as apt prints it: libssl3:i386 and libssl3 are
    separate packages on a multiarch machine, and only the one with the fix waiting is vulnerable.
    """
    found = {}
    for line in (text or '').splitlines():
        match = _APT.match(line)
        if not match:
            continue
        origins = [o.strip() for o in match.group(4).split(',')]
        security = any('-security' in o or 'Debian-Security' in o or '/security' in o for o in origins)
        name, _, suffix = match.group(1).partition(':')
        found[match.group(1)] = dict(name=name, arch=suffix or match.group(5), installed=match.group(2),
                                     available=match.group(3), security=security, origins=origins)
    return found


def _rpm_name(nevra):
    base = nevra.rsplit('.', 1)[0]                       # drop .arch
    return base.rsplit('-', 2)[0] if base.count('-') >= 2 else base


def dnf_updates(text):
    """{package: {available, security, advisory, severity}} from `dnf updateinfo list --security` output.

    dnf 4 prints `ADVISORY Severity/Sec. NEVRA`; dnf5, which is `dnf` from Fedora 41 on, prints a table of
    `ADVISORY security [Severity] NEVRA DATE TIME`. A severity dnf5 leaves empty is Unknown, as dnf 4 shows it.
    """
    found = {}
    for line in (text or '').splitlines():
        match = _DNF.match(line.strip())
        if match:
            advisory, severity, nevra = match.groups()
        elif match := _DNF5.match(line.strip()):
            advisory, severity, nevra = match.group(1), match.group(2) or 'Unknown', match.group(3)
        else:
            continue
        found[_rpm_name(nevra)] = dict(available=nevra, security=True, advisory=advisory, severity=severity)
    return found


def _dnf_cache(root):
    """The metadata cache of the dnf that `dnf` runs. dnf 4 keeps it in /var/cache/dnf, dnf5 in /var/cache/libdnf5;
    from Fedora 41 on, /usr/bin/dnf is a link to dnf5 (`ln -sr` in dnf5.spec). The other cache, left from before an
    upgrade, says nothing about how old the notices dnf reads are."""
    try:
        target = os.readlink(Path(root, 'usr/bin/dnf'))
    except OSError:
        target = ''
    return Path(root, 'var/cache/libdnf5' if os.path.basename(target) == 'dnf5' else 'var/cache/dnf')


def pending(root='/', run=_run):
    """(updates, manager, lists_age_days, gaps)."""
    if Path(root, 'var/lib/dpkg/status').exists() and (run is not _run or shutil.which('apt-get')):
        text, error = run(['apt-get', '-s', '-o', 'Debug::NoLocking=true', '-o', 'APT::Get::Show-Versions=true',
                           'dist-upgrade'])
        lists = Path(root, 'var/lib/apt/lists')
        try:
            age = (time.time() - max(p.stat().st_mtime for p in lists.iterdir() if p.name.endswith('Release'))) / 86400
        except (OSError, ValueError):
            age = None
        gaps = [f'apt-get could not simulate an upgrade: {error}'] if error else []
        if age is None:
            gaps.append('no apt package lists are here, so waiting security updates cannot be told: run '
                        '`sudo apt update`')
        return apt_updates(text), 'apt', age, gaps
    from . import cached_updates
    other = cached_updates.manager(root)
    if other and (run is not _run or shutil.which(other)):
        return cached_updates.pending(other, root, cached_updates.run if run is _run else run)
    if run is not _run or shutil.which('dnf'):
        text, error = run(['dnf', '-q', '--cacheonly', 'updateinfo', 'list', '--security', '--available'])
        cache = _dnf_cache(root)
        try:
            age = (time.time() - max(p.stat().st_mtime for p in cache.rglob('repomd.xml'))) / 86400
        except (OSError, ValueError):
            age = None
        gaps = [f'dnf could not read its cache: {error}'] if error else []
        missing = cached_updates.dnf_not_cached(root, cache) if age is not None else []
        if missing:
            gaps.append(f"dnf has no cached list for {', '.join(missing[:NAMED])}, so what waits there is not known: "
                        'run `sudo dnf makecache`')
        if age is None:
            gaps.append('no dnf update notices are cached here, so waiting security updates cannot be told: run '
                        '`sudo dnf makecache`')
        return dnf_updates(text), 'dnf', age, gaps
    return {}, None, None, ['no supported package manager (apt, dnf, zypper, pacman or apk) was found']


# ------------------------------------------------------------------ what runs and what listens

def owners_dpkg(root='/'):
    """{path: package} from dpkg's file lists; 'name:arch' for packages installed per architecture."""
    found = {}
    info = Path(root, 'var/lib/dpkg/info')
    try:
        lists = sorted(p for p in info.iterdir() if p.name.endswith('.list'))
    except OSError:
        return found
    for path in lists:
        package = path.name[:-5]
        try:
            for line in path.read_text('utf-8', 'replace').splitlines():
                found.setdefault(line, package)
        except OSError:
            continue
    return found


def owners(root, manager, run=_run):
    """{path: package} for whichever package manager this machine uses."""
    if manager == 'apt':
        return owners_dpkg(root)
    from . import package_files
    wanted = {'dnf': 'rpm', 'zypper': 'rpm'}.get(manager, manager)
    if wanted not in package_files.present(root):
        return {}
    runner = package_files.run if run is _run else run
    return {item.path: item.name for item in package_files.files(wanted, root, [], runner)}


def _fixes(package, security):
    """The waiting security updates for an installed package, matched by name and architecture."""
    name, _, arch = package.partition(':')
    return [key for key, update in security.items() if update.get('name', key) == name
            and (not arch or update.get('arch') in (None, arch, 'all'))]


def _usr_merged(path):
    """dpkg lists /lib/... where the running program shows /usr/lib/... on merged-/usr systems, and the reverse."""
    for short, full in (('/lib/', '/usr/lib/'), ('/bin/', '/usr/bin/'), ('/sbin/', '/usr/sbin/'),
                        ('/lib64/', '/usr/lib64/')):
        if path.startswith(full):
            return short + path[len(full):]
        if path.startswith(short):
            return full + path[len(short):]
    return path


def processes(root='/'):
    """{pid: {program, files, stale}}: the program and libraries each process maps, and those an update replaced."""
    out, unreadable = {}, 0
    proc = Path(root, 'proc')
    try:
        pids = sorted(int(p.name) for p in proc.iterdir() if p.name.isdigit())[:MAX_PROCESSES]
    except OSError:
        return out, 1
    for pid in pids:
        try:
            maps = (proc / str(pid) / 'maps').read_text('utf-8', 'replace')
            exe = os.readlink(proc / str(pid) / 'exe')
        except OSError:
            unreadable += 1
            continue
        files, stale = set(), set()
        for line in maps.splitlines():
            parts = line.split(None, 5)
            if len(parts) < 6 or not parts[5].startswith('/'):
                continue
            path = parts[5]
            deleted = path.endswith(' (deleted)')
            path = path.removesuffix(' (deleted)')
            # Code only: programs and libraries. A replaced data file, such as the locale archive, needs no restart.
            if path.startswith(SYSTEM_DIRS) and ('.so' in path or 'x' in parts[1]):
                files.add(path)
                if deleted:
                    stale.add(path)
        out[pid] = dict(program=exe.removesuffix(' (deleted)'), files=files, stale=stale)
    return out, unreadable


def listeners(root='/'):
    """{pid: [address:port]} for sockets that listen beyond loopback.

    A program that binds 127.0.0.1 through an IPv6 socket, as Java does, is listed in tcp6 as ::ffff:127.0.0.1:
    loopback too, though some Python releases (Ubuntu 24.04's 3.12.3, for one) do not call it that."""
    from .listener_watch import _listening
    from .process_network import _loopback
    found, _ = _listening(root)
    wanted = {inode: (address, port) for inode, (_, address, port) in found.items() if not _loopback(address)}
    out = {}
    proc = Path(root, 'proc')
    try:
        entries = [e for e in os.scandir(proc) if e.name.isdigit()]
    except OSError:
        return out
    for entry in entries:
        try:
            descriptors = os.listdir(Path(entry.path, 'fd'))
        except OSError:
            continue
        for fd in descriptors:
            try:
                target = os.readlink(Path(entry.path, 'fd', fd))
            except OSError:
                continue
            if target.startswith('socket:[') and target[8:-1].isdigit() and int(target[8:-1]) in wanted:
                address, port = wanted[int(target[8:-1])]
                out.setdefault(int(entry.name), set()).add(f'{address}:{port}')
    return {pid: sorted(v) for pid, v in out.items()}


# ------------------------------------------------------------------ the kernel

def _version_key(text):
    """The numbers of a kernel release up to the first part, between - and +, that starts with a letter:
    6.8.0-45-generic is (6, 8, 0, 45) and Debian's 6.1.0-0.deb11.48-amd64 is (6, 1, 0, 0, 11, 48). What follows
    names the flavour, and its digits are not a version: Raspberry Pi OS installs 6.6.31+rpt-rpi-v8 and
    6.6.31+rpt-rpi-2712 side by side, and the firmware boots the one made for the board."""
    numbers = []
    for part in re.split(r'[-+]', text):
        if not part[:1].isdigit():
            break
        numbers += (int(n) for n in re.findall(r'\d+', part))
    return tuple(numbers)


def kernel(root='/', release=None):
    """(running, newest installed, reboot asked for, packages that asked)."""
    running = release or platform.release()
    images = [p.name[len('vmlinuz-'):] for p in Path(root, 'boot').glob('vmlinuz-*')]
    if not any(_version_key(image) for image in images):
        # Arch and Alpine name the file after the flavour (vmlinuz-linux, vmlinuz-lts). The modules' folder has the
        # version, and an update takes the old one away.
        images = [p.parent.name for p in Path(root, 'usr/lib/modules').glob('*/modules.dep')] or \
            [p.parent.name for p in Path(root, 'lib/modules').glob('*/modules.dep')]
    # Of equal versions, the running one: the others are other flavours of it.
    newest = max(images, key=lambda image: (_version_key(image), image == running)) if images else None
    asked = Path(root, 'var/run/reboot-required').exists() or Path(root, 'run/reboot-required').exists()
    packages = []
    for name in ('var/run/reboot-required.pkgs', 'run/reboot-required.pkgs'):
        try:
            packages = sorted(set(Path(root, name).read_text().split()))
            break
        except OSError:
            continue
    return running, newest, asked, packages


# ------------------------------------------------------------------ the check

def _finding(rule, subject, detail, **extra):
    severity, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity, techniques=techniques, subject=subject, detail=detail,
                summary=summary, **extra)


def _marks(row):
    """What is known here about one CVE, in brackets, or nothing."""
    marks = [text for text, said in (('exploited', row['kev'] or row['exploitation'] == 'active'),
                                     ('proof of concept', row['exploitation'] == 'poc'),
                                     (f"EPSS {row['epss']:.0%}" if row['epss'] is not None else '',
                                      row['epss'] is not None)) if said]
    return f"{row['cve']} ({', '.join(marks)})" if marks else row['cve']


def cve_findings(cves):
    """Findings from ubuntu_notices.review()."""
    from .ubuntu_notices import STALE_DAYS as NOTICES_STALE_DAYS, _rank, exploited
    if cves['state'] != 'compared':
        return []
    findings = []
    for entry in cves['behind']:
        used = [row for row in entry['cves'] if exploited(row)]
        if used:
            findings.append(_finding('EXPLOITED_CVE_PRESENT', f"package:{entry['source']}",
                                     f"{entry['source']} {entry['installed']} has "
                                     + ', '.join(row['cve'] for row in used[:NAMED])
                                     + (' and more' if len(used) > NAMED else '')
                                     + f", known to be exploited; {entry['fixed']} has the fix "
                                     f"({', '.join(entry['notices'][:4])})",
                                     packages=entry['packages'], cves=[row['cve'] for row in used[:MAX_LISTED]]))
    if cves['behind']:
        rows = {row['cve']: row for entry in cves['behind'] for row in entry['cves']}
        first = sorted(rows.values(), key=_rank)
        notices = {n for entry in cves['behind'] for n in entry['notices']}
        sources = [entry['source'] for entry in cves['behind']]
        findings.append(_finding('KNOWN_CVES_PRESENT', 'packages:ubuntu-notices',
                                 f"{len(rows)} CVE{'s' * (len(rows) != 1)} in {len(sources)} installed source "
                                 f"package{'s' * (len(sources) != 1)} ({', '.join(sources[:NAMED])}"
                                 + (' and more' if len(sources) > NAMED else '') + f'), from {len(notices)} Ubuntu '
                                 f"notice{'s' * (len(notices) != 1)}"
                                 + ('; first: ' + ', '.join(_marks(row) for row in first[:NAMED]) if first else ''),
                                 packages=sorted({p for entry in cves['behind'] for p in entry['packages']})))
    if cves['age_days'] >= NOTICES_STALE_DAYS:
        findings.append(_finding('NOTICES_STALE', 'packages:ubuntu-notices',
                                 f"the newest kept notice is {cves['age_days']} days old "
                                 f"({cves['edition']['newest'][:10]})"))
    return findings


def _shown(cves):
    """The review as the report carries it: each package's most urgent CVEs, and how many more there are."""
    from .ubuntu_notices import MAX_LISTED_CVES
    shown = {k: v for k, v in cves.items() if k not in ('gaps', 'affected')}
    for name in ('behind', 'pro_only'):
        if name in shown:
            shown[name] = [dict(e, cves=e['cves'][:MAX_LISTED_CVES], cves_total=len(e['cves'])) for e in shown[name]]
    return shown


def check(root='/', *, run=_run, release=None, home=None, followed=None):
    """The report. With `followed`, the fixes kept by fix_proof.load(), it also judges what became of each: `fixes`
    holds them all, to be kept with fix_proof.save(), and how many there was no room to follow."""
    from . import fix_proof, ubuntu_notices
    updates, manager, age, gaps = pending(root, run)
    lists_read = not gaps
    untold = any('cannot tell' in gap or 'cannot be told' in gap for gap in gaps)
    security = {name: u for name, u in updates.items() if u['security']}
    findings = []
    if age is not None and age >= STALE_DAYS:
        findings.append(_finding('PACKAGE_LISTS_STALE', f'packages:{manager}',
                                 f'the {manager} lists were last refreshed {int(age)} days ago'))
    if security:
        names = sorted(security)
        findings.append(_finding('SECURITY_UPDATES_PENDING', f'packages:{manager}',
                                 f'{len(names)} security updates are waiting: ' + ', '.join(names[:12])
                                 + (' and more' if len(names) > 12 else ''), packages=names))
    running, newest, asked, asking = kernel(root, release)
    if (newest and _version_key(newest) > _version_key(running)) or asked:
        findings.append(_finding('KERNEL_FIX_NOT_RUNNING', 'kernel',
                                 f'running {running}' + (f', installed {newest}' if newest and newest != running
                                                         else '')
                                 + ('; a reboot was asked for' + (f' by {", ".join(asking[:6])}' if asking else '')
                                    if asked else ''), running=running, installed=newest))
    cves = ubuntu_notices.review(root, running=running, home=home)
    gaps += cves['gaps']
    findings += cve_findings(cves)
    affected = {}
    for package, arch in cves.get('affected', ()):
        affected.setdefault(package, set()).add(arch)
    owner = owners(root, manager, run) if manager else {}
    procs, unreadable = processes(root)
    exposed = listeners(root)
    if unreadable and os.geteuid():
        gaps.append(f'{unreadable} process{"es" * (unreadable != 1)} could not be read; run as root to see every '
                    'service')
    restart, services = {}, []
    for pid, info in sorted(procs.items()):
        packages = {owner.get(p) or owner.get(_usr_merged(p)) for p in info['files'] | {info['program']}} - {None}
        vulnerable = {key for package in packages for key in _fixes(package, security)}
        for package in packages:
            name, _, arch = package.partition(':')
            if name in affected and (not arch or arch in affected[name]) and not _fixes(package, security):
                vulnerable.add(name)               # apt has no list that offers it, but a notice names its fix
        vulnerable = sorted(vulnerable)
        where = exposed.get(pid)
        evidence = dict(processes=[dict(pid=pid, program=info['program'])])
        if where:
            # What was looked at, so that a service with nothing waiting can be told from one never seen.
            services.append(dict(pid=pid, program=info['program'], listening=where[:MAX_LISTED],
                                 packaged=bool(owner.get(info['program']) or owner.get(_usr_merged(info['program'])))))
        if where and vulnerable:
            findings.append(_finding('VULNERABLE_EXPOSED_SERVICE', f'process:{pid}',
                                     f"{info['program']} (pid {pid}) listens on {', '.join(where[:4])} and runs code "
                                     f"from {', '.join(vulnerable[:6])}, which has a security fix waiting",
                                     packages=vulnerable, listening=where, evidence=evidence))
        if info['stale']:
            rule = 'FIX_NOT_RUNNING_EXPOSED' if where else 'FIX_NOT_RUNNING'
            # Processes of one app map different libraries, so the replaced files are joined, not compared.
            group = restart.setdefault((rule, info['program'], tuple(where or ())), ([], set()))
            group[0].append(pid)
            group[1].update(info['stale'])
    # A browser or desktop app runs as dozens of processes of one program: one finding for them all, with every pid.
    for (rule, program, where), (pids, replaced_files) in restart.items():
        stale = sorted(replaced_files)
        listens = f" listens on {', '.join(where[:4])} and" if where else ''
        replaced = f"still runs replaced code: {', '.join(stale[:4])}; restart it"
        named = [dict(pid=pid, program=program) for pid in pids[:MAX_LISTED]]
        if len(pids) == 1:
            findings.append(_finding(rule, f'process:{pids[0]}', f"{program} (pid {pids[0]}){listens} {replaced}",
                                     files=list(stale), evidence=dict(processes=named)))
            continue
        shown = ', '.join(str(pid) for pid in pids[:8]) + (f' and {len(pids) - 8} more' if len(pids) > 8 else '')
        findings.append(_finding(rule, f'program:{program}',
                                 f"{program} ({len(pids)} processes: pids {shown}){listens} {replaced}",
                                 files=list(stale), processes=len(pids), evidence=dict(processes=named)))
    if len(services) > MAX_SERVICES:
        gaps.append(f'only the first {MAX_SERVICES} of {len(services)} listening processes are listed')
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['subject']))
    fixes = {}
    if followed is not None:
        facts = fix_proof.Facts(root, manager, owner, procs, exposed, (running, newest, asked, asking), _now(),
                                lists_read)
        fixes['fixes'] = fix_proof.follow(followed, facts, security, cves)
    return dict(schema=SCHEMA, action='check', checked_at=_now().strftime('%Y-%m-%dT%H:%M:%SZ'), manager=manager,
                lists_age_days=round(age, 1) if age is not None else None, updates=len(updates),
                # None: updates may wait, and the lists do not say which of them are security fixes.
                security_updates=None if untold else len(security), kernel=dict(running=running, newest_installed=newest,
                                                            reboot_requested=asked),
                cves=_shown(cves), services=services[:MAX_SERVICES], findings=findings, gaps=gaps,
                note='Install the updates (apt upgrade, dnf upgrade --security, zypper patch, pacman -Syu or apk upgrade), '
                     'restart the services named, and reboot for a new kernel. Nothing was changed.', **fixes)
