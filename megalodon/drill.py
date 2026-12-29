"""End-to-end self-test of MEGALODON's detections, run in throwaway places.

``megalodon drill`` proves that each detection layer still fires on this
machine and version, instead of assuming it does. Each check reuses
MEGALODON's own built-in sample or self-test, and runs in a temporary folder:

* **network**: the built-in demo sample (``run --source sample --demo-threat``)
  runs through the real service into a temporary audit store, followed by a
  port scan paced at two new ports a second, too slow for the port-scan rule.
  Their core and threat-signal findings must fire and be recorded.
* **canary**: a bait file is planted, then changed, and ``check`` must report it.
* **ransomware** (Linux): the ransomware self-test encrypts throwaway files
  under a real inotify watch.
* **persistence**: a throwaway folder tree is baselined, then given a new
  comment-only cron file and an extra comment line in a shell startup file.
* **binaries**: a throwaway tree with a one-package dpkg database is
  baselined, then its packaged program is changed and an unpackaged one added.
* **listeners** (Linux): this machine's listeners are baselined into a
  temporary manifest, then the drill listens on a loopback port of its own.
* **ancestry** (Linux): a copy of the system shell named ``nginx`` starts a
  shell while the process ancestry watch runs.
* **alerts** (with ``--alerts``): one labeled test notice goes to each
  configured destination.

The real audit database, canaries, watched folders, baselines and system
files are never touched.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from itertools import chain
from pathlib import Path
import sqlite3
import sys
import tempfile
import time

from . import execution_boundary

SCHEMA = 'megalodon-drill-v1'
NETWORK_RULES = ['BEACONING', 'BRUTE_FORCE', 'DATA_EXFILTRATION', 'DNS_TUNNELING', 'HOST_SWEEP', 'SLOW_SCAN',
                 'SYN_FLOOD']
PACED_PORTS = 45              # ports of the paced scan, two a second: more than SLOW_SCAN's default 40
LIVE_CHECKS = frozenset({'ransomware', 'listeners', 'ancestry'})


class NotTestable(Exception):
    """The check cannot be tried on this machine. That says nothing about the detector."""


@dataclass
class Check:
    name: str
    expected: list[str]
    observed: list[str] = field(default_factory=list)
    status: str = 'failed'  # passed, failed or skipped
    detail: str = ''
    seconds: float = 0.0

    def to_dict(self):
        return dict(name=self.name, status=self.status, expected=self.expected, observed=self.observed,
                    missing=sorted(set(self.expected) - set(self.observed)), detail=self.detail,
                    seconds=round(self.seconds, 2))


def _paced_scan():
    """A port scan at two new ports a second, already over: PORT_SCAN's five seconds never hold twenty of them."""
    from .models import PacketEvent
    start = datetime.now(timezone.utc) - timedelta(seconds=PACED_PORTS)
    for index in range(PACED_PORTS):
        yield PacketEvent(observed_at=start + timedelta(milliseconds=500 * index), src_ip='198.51.100.77',
                          dst_ip='192.0.2.20', protocol='TCP', src_port=45000 + index, dst_port=1000 + index,
                          tcp_flags=frozenset({'SYN'}), byte_count=60, interface='sample')


def _network(work):
    from .capture import iter_sample
    from .config import Settings
    from .service import MegalodonService
    from .storage import Store
    settings = Settings(db_path=work / 'drill.db')
    found = set()
    with Store(settings.db_path) as store:
        service = MegalodonService(settings, store)
        count = 0
        for event in iter_sample(include_demo_threat=True):
            found.update(item.rule_id for item in service.process(event))
            count += 1
        for event in _paced_scan():
            found.update(item.rule_id for item in service.process(event))
    with sqlite3.connect(settings.db_path) as connection:
        stored = {row[0] for row in connection.execute('SELECT DISTINCT rule_id FROM detections')}
    missing_from_store = sorted(found - stored)
    detail = f'{count} sample events and a {PACED_PORTS}-port paced scan; findings recorded in a temporary store'
    if missing_from_store:
        detail += f'; not recorded: {", ".join(missing_from_store)}'
    return sorted(found & stored), detail


def _network_fixture(_work):
    from .capture import iter_sample
    from .config import Settings
    from .detector import Detector
    from .threat_detector import ThreatDetector

    settings = Settings()
    core = Detector(settings.detection, settings.blocking.allowlist)
    threat = ThreatDetector(settings.threat, settings.blocking.allowlist, fast_scan=(
        settings.detection.port_scan_window_seconds, settings.detection.port_scan_distinct_ports))
    found = set()
    for event in chain(iter_sample(include_demo_threat=True), _paced_scan()):
        found.update(item.rule_id for item in core.analyze(event))
        found.update(item.rule_id for item in threat.analyze(event))
    return sorted(found), 'sample and paced-scan metadata evaluated in memory'


def _canary(work):
    from . import canary
    bait = work / 'bait'
    bait.mkdir(mode=0o700)
    manifest = work / 'canary.json'
    planted = canary.plant(str(bait), str(manifest), count=1)
    path = Path(planted['canaries'][0]['path'] if 'canaries' in planted else next(bait.iterdir()))
    with open(path, 'a', encoding='utf-8') as out:
        out.write('\n')
    result = canary.check(str(manifest))
    return sorted({item['rule_id'] for item in result['findings']}), 'one canary planted, then changed'


def _ransomware(work):
    from . import ransomware_watch
    found = ransomware_watch.selftest(str(work / 'files'))
    return sorted({item.rule_id for item in found}), 'throwaway files encrypted under a live inotify watch'


def _persistence(work):
    from . import persistence_watch
    root, home = work / 'root', work / 'home'
    for path, text in ((root / 'etc/passwd', 'root:x:0:0:root:/root:/bin/sh\n'),
                       (root / 'etc/crontab', '# crontab\n'), (home / '.profile', '# profile\n')):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
    options = dict(root=str(root), home=str(home), setuid_dirs=())
    manifest = work / 'persistence.json'
    persistence_watch.baseline(manifest, **options)
    (root / 'etc/cron.d').mkdir()
    (root / 'etc/cron.d/drill').write_text('# MEGALODON drill\n', encoding='utf-8')
    with open(home / '.profile', 'a', encoding='utf-8') as out:
        out.write('# MEGALODON drill\n')
    report = persistence_watch.check(manifest, **options)
    return sorted({item['category'] for item in report['findings']}), 'throwaway tree: new cron file, edited profile'


def _binaries(work):
    import hashlib
    import os

    from . import binary_integrity
    root = work / 'root'
    (root / 'usr/bin').mkdir(parents=True)
    (root / 'var/lib/dpkg/info').mkdir(parents=True)
    program = root / 'usr/bin/drill-tool'
    program.write_bytes(b'MEGALODON drill program\n')
    program.chmod(0o755)
    (root / 'var/lib/dpkg/status').write_text(
        'Package: drill-tool\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\n', encoding='utf-8')
    (root / 'var/lib/dpkg/info/drill-tool.md5sums').write_text(
        f'{hashlib.md5(program.read_bytes()).hexdigest()}  usr/bin/drill-tool\n', encoding='utf-8')
    options = dict(root=str(root), owner_uid=os.geteuid())
    manifest = work / 'binaries.json'
    binary_integrity.baseline(manifest, **options)
    program.write_bytes(b'MEGALODON drill program, changed\n')
    added = root / 'usr/bin/drill-added'
    added.write_bytes(b'MEGALODON drill addition\n')
    added.chmod(0o755)
    report = binary_integrity.check(manifest, **options)
    return sorted({f['rule_id'] for f in report['findings']}), 'throwaway tree: packaged program changed, one added'


def _listeners(work):
    import socket

    from . import listener_watch
    manifest = work / 'listeners.json'
    listener_watch.baseline(manifest)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(('127.0.0.1', 0))
        probe.listen(1)
        port = probe.getsockname()[1]
        report = listener_watch.check(manifest)
    ours = sorted({f['rule_id'] for f in report['findings'] if f['port'] == port and f['protocol'] == 'tcp'})
    return ours, f'a throwaway loopback listener on port {port}'


def _ancestry(work):
    import shutil
    import subprocess
    from threading import Event, Thread

    from . import process_ancestry
    service = work / 'nginx'
    shutil.copy('/bin/sh', service)
    found = []
    watcher = process_ancestry.Watcher(found.append, interval=0.05)
    stop = Event()
    worker = Thread(target=watcher.run, args=(stop,), kwargs=dict(timeout=0.1), daemon=True)
    worker.start()
    try:
        time.sleep(0.3)
        # The trailing `true` keeps the shell from replacing itself with its last command. BusyBox picks what it does
        # by the name it is called with, so the copy is called `sh` while its file is still named nginx.
        try:
            subprocess.run(['sh', '-c', "/bin/sh -c 'sleep 0.5; true'; true"], executable=str(service), check=True,
                           timeout=30)
        except PermissionError:
            raise NotTestable('programs may not run from the temporary folder here (mounted noexec?), so the copied '
                              'shell could not start; set TMPDIR to a folder that allows it') from None
        except subprocess.CalledProcessError as exc:
            raise NotTestable(f'the copied shell does not work as a shell under another name here (exit code '
                              f'{exc.returncode})') from None
        time.sleep(0.4)
    finally:
        stop.set()
        worker.join(5)
        watcher.close()
    ours = sorted({f['rule_id'] for f in found if f['evidence']['service']['program'] == str(service)})
    return ours, f'a copy of the shell named nginx started a shell ({watcher.mode})'


def _alerts(settings):
    from .alerts import test_destinations
    results = test_destinations(settings)
    failed = sorted(name for name, item in results.items() if not item['ok'])
    return sorted(name for name, item in results.items() if item['ok']), (
        f'failed: {", ".join(failed)}' if failed else 'a labeled test notice reached every destination')


def run(*, alert_settings=None, fixtures_only=False):
    """Run the drill and return the statuses of all its checks."""
    execution_boundary.require_effects_allowed()
    if type(fixtures_only) is not bool or (fixtures_only and alert_settings is not None):
        raise ValueError('invalid drill profile or alert settings')
    checks = [
        ('network', NETWORK_RULES, _network_fixture if fixtures_only else _network),
        ('canary', ['CANARY_MODIFIED'], _canary),
        ('ransomware', ['RANSOMWARE_ENCRYPTION', 'RANSOM_NOTE'], _ransomware),
        ('persistence', ['cron', 'shell_startup'], _persistence),
        ('binaries', ['PACKAGE_MISMATCH', 'PROGRAM_ADDED'], _binaries),
        ('listeners', ['NEW_LISTENER'], _listeners),
        ('ancestry', ['SERVICE_SPAWNED_SHELL'], _ancestry),
    ]
    results = []
    with tempfile.TemporaryDirectory(prefix='megalodon-drill-') as base:
        for name, expected, function in checks:
            check = Check(name, expected)
            started = time.monotonic()
            if fixtures_only and name in LIVE_CHECKS:
                check.status, check.detail = 'skipped', 'live check excluded by --fixtures-only'
            elif name in LIVE_CHECKS and not sys.platform.startswith('linux'):
                check.status, check.detail = 'skipped', 'needs Linux'
            else:
                work = Path(base) / name
                work.mkdir(mode=0o700)
                try:
                    check.observed, check.detail = function(work)
                    check.status = 'passed' if set(expected) <= set(check.observed) else 'failed'
                except NotTestable as exc:
                    check.status, check.detail = 'skipped', f'not testable here: {exc}'
                except Exception as exc:  # A drill reports a broken layer instead of stopping.
                    check.detail = f'{type(exc).__name__}: {exc}'[:300]
            check.seconds = time.monotonic() - started
            results.append(check)
    alerts = Check('alerts', [])
    if fixtures_only:
        alerts.status, alerts.detail = 'skipped', 'alert delivery excluded by --fixtures-only'
    elif alert_settings is None:
        alerts.status, alerts.detail = 'skipped', 'not requested (use --alerts)'
    elif not alert_settings.destinations:
        alerts.status, alerts.detail = 'skipped', 'no [[alerts.destination]] is configured'
    else:
        alerts.expected = sorted(d.name for d in alert_settings.destinations)
        started = time.monotonic()
        try:
            alerts.observed, alerts.detail = _alerts(alert_settings)
            alerts.status = 'passed' if set(alerts.expected) <= set(alerts.observed) else 'failed'
        except Exception as exc:
            alerts.detail = f'{type(exc).__name__}: {exc}'[:300]
        alerts.seconds = time.monotonic() - started
    results.append(alerts)
    counts = {status: sum(1 for c in results if c.status == status) for status in ('passed', 'failed', 'skipped')}
    report = dict(schema=SCHEMA, checks=[c.to_dict() for c in results], **counts,
                  note='Synthetic detection inputs; requested alert delivery may contact configured destinations.')
    if fixtures_only:
        report.update(profile='fixtures_only', note='Temporary fixtures only; live checks and alert delivery skipped.')
    return report
