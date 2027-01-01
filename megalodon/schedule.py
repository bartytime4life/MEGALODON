"""One command to run every host watch on a schedule, with alerts.

`megalodon schedule plan` shows the systemd timers and services it would
install: a timer for each baseline check with `--alert`, the rootkit
cross-checks, the response engine's pass and, as root, enforcement; and an
always-running service for each live watch (listeners, devices, web root,
credentials, egress, ransomware, and as root process ancestry, the command
log and container escapes).
`install --yes` writes those units and enables them; `remove --yes` disables
and deletes them. Nothing is written or started without `--yes`.

Units are marked as MEGALODON's, and `remove` deletes only marked units.
Without systemd, `plan` prints equivalent crontab lines to add yourself.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys

from . import execution_boundary

MARKER = '# Managed by megalodon schedule. `megalodon schedule remove --yes` deletes it.'
PREFIX = 'megalodon-'
# Root's approval screen (`guardian_root`): not a scheduled job, and `remove` closes it too.
SCREEN_MARKER = '# Managed by megalodon guardian screen. `megalodon guardian screen off` deletes it.'


@dataclass(frozen=True)
class Job:
    name: str
    description: str
    command: tuple
    calendar: str | None = None           # systemd OnCalendar; None for a long-running service
    manifest: str | None = None           # the baseline the check needs
    baseline: tuple | None = None         # how to take it
    root_only: bool = False
    cron: str | None = None
    cron_command: tuple | None = None     # for a live watch: the check crontab runs instead, without systemd
    interval: int | None = None           # seconds between runs, for the tamper check's overdue test
    setup: str | None = None              # what to run when there is no baseline command
    writable: tuple = ()                  # folders the job changes, writable inside ProtectSystem=full
    opt_in: bool = False                  # left out until its manifest is written: not every machine has a use for it
    prompt: bool = False                  # starts within seconds of its time, not spread over two minutes
    ebpf: str | None = None               # 'optional': goes on without it; 'required': left out where it cannot run


# What an enforcement run writes under ProtectSystem=full. usermod writes /etc/shadow through lock and temporary
# files beside it, so it needs /etc, not one file. disable_persistence also moves entries out of the persistence
# watch's folders under /usr/local; `-` allows each to be absent.
ENFORCE_WRITABLE = ('/etc', '-/usr/local/lib/systemd/system', '-/usr/local/lib/systemd/user',
                    '-/usr/local/share/systemd/user', '-/usr/local/lib/systemd/system-generators',
                    '-/usr/local/lib/systemd/user-generators', '-/usr/local/lib/systemd/system-environment-generators',
                    '-/usr/local/lib/systemd/user-environment-generators', '-/usr/local/lib/systemd/system.conf.d',
                    '-/usr/local/lib/systemd/user.conf.d', '-/usr/local/lib/environment.d',
                    '-/usr/local/lib/modules-load.d', '-/usr/local/lib/modprobe.d',
                    '-/usr/local/lib/udev/rules.d')

ASSETS_SETUP = 'megalodon fleet assets --draft'

JOBS = (
    Job('respond', 'MEGALODON response engine, shadow pass', ('respond', 'run'), '*:0/5',
        manifest='~/.config/megalodon/response-policy.toml', baseline=('respond', 'init'), cron='*/5 * * * *',
        interval=300),
    # New actions need an enabled policy; due suspension recovery also runs while new enforcement is off.
    Job('enforce', 'MEGALODON enforcement and suspension recovery', ('enforce', 'run'), '*:*:00',
        cron='* * * * *', interval=60, root_only=True, writable=ENFORCE_WRITABLE),
    # A signed heartbeat off the machine: its silence is what an intruder who stops everything cannot hide.
    Job('heartbeat', 'MEGALODON heartbeat', ('heartbeat', 'send'), '*:0/5',
        manifest='~/.config/megalodon/heartbeat.json', cron='*/5 * * * *', interval=300,
        setup='megalodon heartbeat init --url https://your-monitor.example/ping'),
    # The incident timeline to the fleet collector, signed with the heartbeat key; a plain monitor answers 404.
    Job('timeline-push', 'MEGALODON timeline push to the fleet collector', ('timeline', 'push'), '*:0/5',
        manifest='~/.config/megalodon/heartbeat.json', cron='*/5 * * * *', interval=300,
        setup='megalodon heartbeat init --url https://your-collector.example/heartbeat'),
    # Command log lines and evidence bundles to the fleet collector, so deleting them on the machine loses nothing.
    Job('evidence-push', 'MEGALODON evidence push to the fleet collector', ('evidence', 'push'), '*:0/5',
        manifest='~/.config/megalodon/heartbeat.json', cron='*/5 * * * *', interval=300,
        setup='megalodon heartbeat init --url https://your-collector.example/heartbeat'),
    Job('tamper', 'MEGALODON tamper check', ('tamper', 'check', '--alert'), '*:0/15',
        manifest='~/.config/megalodon/tamper.json', baseline=('tamper', 'baseline'), cron='*/15 * * * *',
        interval=900),
    Job('persistence', 'MEGALODON persistence check', ('persistence', 'check', '--alert'), '*:0/15',
        manifest='~/.config/megalodon/persistence.json', baseline=('persistence', 'baseline'), cron='*/15 * * * *',
        interval=900),
    Job('logins', 'MEGALODON login check', ('logins', 'check', '--alert'), '*:0/5',
        manifest='~/.config/megalodon/logins.json', baseline=('logins', 'learn'), cron='*/5 * * * *',
        interval=300),
    # Live: every 10 seconds, each change once while it lasts, and as root the listeners that open and close in
    # between, as a bind shell that takes one connection does.
    Job('listeners', 'MEGALODON listener watch', ('listeners', 'watch', '--alert'),
        manifest='~/.config/megalodon/listeners.json', baseline=('listeners', 'baseline'),
        cron='*/10 * * * *', cron_command=('listeners', 'check', '--alert')),
    # Each run records the logs without a finding, so the next one covers what was written in between, and
    # rotated copies that logrotate later deletes are not reported.
    Job('logwatch', 'MEGALODON log integrity check', ('logwatch', 'check', '--alert', '--advance'), '*:0/15',
        manifest='~/.config/megalodon/log-integrity.json', baseline=('logwatch', 'baseline'), cron='*/15 * * * *',
        interval=900),
    # Live: a keystroke-injection device types within seconds, so each new device is decided as it is plugged in.
    # Its enforcement run is a whole run, so it can write what the enforce job writes.
    Job('devices', 'MEGALODON device watch, answered at once', ('devices', 'watch', '--alert', '--respond'),
        manifest='~/.config/megalodon/devices.json', baseline=('devices', 'baseline'),
        writable=ENFORCE_WRITABLE,
        cron='*/5 * * * *', cron_command=('devices', 'check', '--alert')),
    # Live: a web shell dropped, used and deleted between two 15-minute checks is seen as it is written.
    Job('webroot', 'MEGALODON web-root watch', ('webroot', 'watch', '--alert'),
        manifest='~/.config/megalodon/webroot.json', baseline=('webroot', 'baseline'),
        cron='*/15 * * * *', cron_command=('webroot', 'check', '--alert')),
    Job('binaries', 'MEGALODON program integrity check', ('binaries', 'check', '--alert'), '*-*-* 03:17:00',
        manifest='~/.config/megalodon/binaries.json', baseline=('binaries', 'baseline'), cron='17 3 * * *',
        interval=86400),
    Job('ebpf', 'MEGALODON eBPF program check', ('ebpf', 'check', '--alert'), '*:0/15',
        manifest='~/.config/megalodon/ebpf.json', baseline=('ebpf', 'baseline'), cron='*/15 * * * *', interval=900,
        root_only=True),
    Job('containers', 'MEGALODON container check', ('containers', 'check', '--alert'), '*:0/15',
        manifest='~/.config/megalodon/containers.json', baseline=('containers', 'baseline'), cron='*/15 * * * *',
        interval=900, root_only=True),
    Job('hardening', 'MEGALODON hardening drift check', ('hardening', 'check', '--alert'), 'hourly',
        manifest='~/.config/megalodon/hardening.json', baseline=('hardening', 'baseline'), cron='47 * * * *',
        interval=3600),
    Job('packages', 'MEGALODON package sources and signing keys check', ('packages', 'check', '--alert'), 'hourly',
        manifest='~/.config/megalodon/packages.json', baseline=('packages', 'baseline'), cron='29 * * * *',
        interval=3600),
    # Reads home folders and web roots: daily, at low priority.
    Job('secrets', 'MEGALODON exposed secrets check', ('secrets', 'check', '--alert'), '*-*-* 04:23:00',
        manifest='~/.config/megalodon/secrets.json', baseline=('secrets', 'baseline'), cron='23 4 * * *',
        interval=86400),
    Job('vulns', 'MEGALODON known-vulnerable software check', ('vulns', 'check', '--alert'), '*-*-* 06:41:00',
        cron='41 6 * * *', interval=86400),
    # Each recognised network service is asked one harmless question: does it let anyone in with no login?
    Job('doors', 'MEGALODON open doors check', ('doors', 'check', '--alert'), 'hourly', cron='11 * * * *',
        interval=3600),
    # AI assistants another device can steer: read from the process list and four settings files, nothing is asked.
    Job('assistants', 'MEGALODON AI assistant remote control check', ('assistants', 'check', '--alert'), 'hourly',
        cron='7 * * * *', interval=3600),
    # sudo's rules and the password file are readable by root only: as another account this would find nothing.
    Job('access', 'MEGALODON root access check', ('access', 'check', '--alert'), 'hourly', cron='13 * * * *',
        interval=3600, root_only=True),
    # Every account's key files, private keys and the sign-in log: root reads them all, another account only its own.
    Job('keys', 'MEGALODON SSH key check', ('keys', 'check', '--alert'), 'hourly', cron='43 * * * *', interval=3600,
        root_only=True),
    Job('boot', 'MEGALODON boot integrity check', ('boot', 'check', '--alert'), 'hourly',
        manifest='~/.config/megalodon/boot.json', baseline=('boot', 'baseline'), cron='23 * * * *', interval=3600),
    # Trusted roots, browser certificate databases and certificate overrides: an interception root is added once.
    Job('trust', 'MEGALODON trusted certificates check', ('trust', 'check', '--alert'), 'hourly',
        manifest='~/.config/megalodon/trust.json', baseline=('trust', 'baseline'), cron='47 * * * *', interval=3600),
    # Each check labels the interval since the previous one, so recorded times carry the clock's quality.
    Job('clock', 'MEGALODON clock quality check', ('clock', 'check', '--alert'), '*:0/15', cron='*/15 * * * *',
        interval=900),
    # The event log is readable by root only.
    Job('tpm', 'MEGALODON measured boot check', ('tpm', 'check', '--alert'), 'daily',
        manifest='~/.config/megalodon/tpm.json', baseline=('tpm', 'baseline'), cron='37 5 * * *', interval=86400,
        root_only=True),
    # Reads the audit store's last 72 hours of contact starts: beacons the interval rule misses (jittered, gappy or
    # slower than hourly) and expected rhythms that went silent. Alerts only on findings the previous run did not have.
    Job('rhythm', 'MEGALODON beacon rhythm check', ('rhythm', 'check', '--alert'), 'hourly', cron='53 * * * *',
        interval=3600),
    # Reads the nginx and Apache error logs and the kernel log for workers that died on fault signals in the last
    # 24 hours. The logs are usually readable by root and the adm group only: as another account it reports the gap.
    Job('web-crashes', 'MEGALODON web server crash check', ('web-crashes', 'check', '--alert'), 'hourly',
        cron='37 * * * *', interval=3600),
    # The owner's own files start these two: a list of the machines that should be here, and how much work and time a
    # recovery may cost. Neither has a default, so each is left out until its file is written.
    Job('assets', 'MEGALODON asset register check', ('assets', 'check', '--alert'), 'hourly',
        manifest='~/.config/megalodon/assets.json', setup=ASSETS_SETUP, cron='7 * * * *', interval=3600, opt_in=True),
    Job('recovery', 'MEGALODON recovery objectives check', ('recovery', 'check', '--alert'), 'hourly',
        manifest='~/.config/megalodon/recovery-targets.json',
        setup='megalodon recovery set --rpo-hours 24 --rto-minutes 240', cron='19 * * * *', interval=3600,
        opt_in=True),
    # Browser and editor extensions compared with the baseline the owner reviewed. Alert only; reads local profile
    # metadata, opens no network, and changes nothing. Left out until the owner records a baseline.
    Job('extensions', 'MEGALODON browser and editor extension check', ('extensions', 'check', '--alert'), 'hourly',
        manifest='~/.config/megalodon/extensions.json', setup='megalodon extensions baseline', cron='31 * * * *',
        interval=3600, opt_in=True),
    # ClamAV and the owner's YARA rules over the folders the owner saved. It reads whole files: daily, at low priority.
    # It alerts and never answers: no --respond, so no finding reaches the response engine from here.
    Job('malware', 'MEGALODON malware check', ('malware', 'check', '--alert'), '*-*-* 05:07:00',
        manifest='~/.config/megalodon/malware.json', setup='megalodon malware set ~/Downloads', cron='7 5 * * *',
        interval=86400, opt_in=True),
    # A request waits about ten minutes for the owner, so this looks every minute, and on time. It reads who is waiting
    # and tells the alert destinations; a destination that did not accept is tried again on the next run.
    Job('guardian-notify', 'MEGALODON notice of assistant requests', ('guardian', 'notify'), '*:*:00',
        manifest='~/.local/state/megalodon/guardian.json', setup='megalodon guardian enable', cron='* * * * *',
        interval=60, opt_in=True, prompt=True),
    # The port test briefly binds every free port; scheduled runs leave it out.
    # One plain-language page of every check's latest result, the incidents and the setup, each finding with your
    # choices (`megalodon report`): it runs no check itself, so it costs nothing.
    Job('report', 'MEGALODON security report', ('report', '--format', 'html', '--output',
                                                 '~/.local/state/megalodon/report.html'), '*-*-* 07:47:00',
        cron='47 7 * * *', interval=86400),
    Job('rootkit', 'MEGALODON rootkit cross-checks', ('rootkit', 'check', '--skip-ports', '--alert'), 'hourly',
        cron='41 * * * *', interval=3600),
    # The live watches answer each finding as it is seen; their enforcement run is a whole run, so they can
    # write what the enforce job writes. With --trace-execs, each started program is taken from the kernel's
    # record at its exec (eBPF), so one gone before the watch reads it is still seen; where eBPF cannot be
    # loaded, each watch says why and goes on as without it.
    Job('ancestry', 'MEGALODON process ancestry watch, answered at once',
        ('ancestry', 'watch', '--alert', '--respond', '--trace-execs'), ebpf='optional',
        root_only=True, writable=ENFORCE_WRITABLE,
        cron='*/5 * * * *', cron_command=('ancestry', 'check', '--alert')),
    # Every started program, in a signed log; its first key is printed once by init and kept off the machine.
    Job('commands', 'MEGALODON command log', ('commands', 'record', '--trace-execs'), root_only=True, ebpf='optional',
        manifest='~/.local/state/megalodon/commands-state.json',
        setup='megalodon commands init --key-file /path/to/move/off/this/machine'),
    Job('credentials', 'MEGALODON credential access watch, answered at once',
        ('credentials', 'watch', '--alert', '--respond', '--trace-execs'), ebpf='optional',
        writable=ENFORCE_WRITABLE,
        cron='*/5 * * * *', cron_command=('credentials', 'check', '--alert')),
    # Live: a program started on the host from a container, as it starts, so an escape over within a second is
    # seen. It needs eBPF and has no fallback, so it is left out where the kernel lacks what eBPF needs; the
    # 15-minute containers check covers those machines.
    Job('container-escapes', 'MEGALODON container escape watch, answered at once',
        ('containers', 'watch', '--alert', '--respond'), root_only=True, ebpf='required',
        writable=ENFORCE_WRITABLE),
    # Encryption is decided and enforced as it is seen, not on the next timer; enforcement may disable a
    # persistence entry decided earlier in the same pass, so the same folders as the enforce job are writable.
    Job('ransomware', 'MEGALODON ransomware watch, answered at once', ('ransomware', 'watch', '--respond'),
        manifest='~/.config/megalodon/ransomware.json', setup='megalodon ransomware init --dir /home --dir /srv',
        writable=ENFORCE_WRITABLE),
    # With --trace-connects, a connection too short for a scan is named by its program (eBPF), so a dropped tool
    # in a temporary folder is OUTBOUND_FROM_TEMPORARY, not a destination alone; without eBPF, it goes on without.
    Job('egress', 'MEGALODON outgoing-program watch, answered at once',
        ('egress', 'watch', '--alert', '--respond', '--trace-connects'), ebpf='optional',
        manifest='~/.config/megalodon/egress.json', setup='megalodon egress learn --minutes 60',
        writable=ENFORCE_WRITABLE,
        cron='*/5 * * * *', cron_command=('egress', 'check', '--alert')),
)


class ScheduleError(ValueError):
    pass


def _launcher(system=False):
    # Root's units run this Python, not a `megalodon` script found on PATH: what this interpreter loads its code from
    # can be checked here (`untrusted`) without running anything, which a script's interpreter could not.
    found = None if system else shutil.which('megalodon')
    if found:
        return [found]
    # Root's: -s, never root's own site-packages, and -P, never the folder the unit starts in; what is left is what
    # `untrusted` reads.
    command = [sys.executable, *(ROOT_FLAGS if system else ()), '-m', 'megalodon']
    source = _source_root(__file__, sys.path, '' if sys.flags.ignore_environment else
                          os.environ.get('PYTHONPATH', ''))
    if system and source is None and Path(__file__).resolve().parent.parent == _user_site():
        source = str(_user_site())      # installed with `pip install --user`, which -s would leave out
    # A timer runs from another folder than the one `python3 -m megalodon` was typed in, where an uninstalled
    # checkout is not importable: name it, in a form that systemd, cron and a shell all read alike.
    return [shutil.which('env') or '/usr/bin/env', f'PYTHONPATH={source}', *command] if source else command


ROOT_FLAGS = ('-s', '-P')


def _user_site():
    import site
    return Path(site.getusersitepackages()).resolve()


def _source_root(module_file, path, environment_path=''):
    """The checkout this package is imported from, where nothing but the current folder or the `PYTHONPATH` this
    command was given makes it importable (the first entry of `sys.path`, where `python3 -m` puts it, and the
    entries `PYTHONPATH` adds); None where it is installed, or importable from anywhere. Neither systemd nor cron
    passes a timer the folder or the environment `schedule` was run with."""
    root = Path(module_file).resolve().parent.parent
    given = {Path(entry).resolve() for entry in environment_path.split(os.pathsep) if entry}
    elsewhere = {Path(entry).resolve() for entry in path[1:] if entry} - given
    return None if root in elsewhere else str(root)


TRUSTED = frozenset({0})     # the accounts, and groups, whose files root's units may run


def _acl_writers(path):
    """Whether a POSIX ACL on ``path`` lets an account or group other than root's write to it (the mode's group bits
    are then only the ACL's mask). False without one; True where it cannot be read or understood."""
    from . import posix_acl
    try:
        acl = posix_acl.read(path, follow_symlinks=False)
    except (OSError, ValueError):
        return True
    if acl is None:
        return False
    users, groups, owning_group = posix_acl.granted(acl, 0o2)
    return bool(users - TRUSTED or groups - TRUSTED or (owning_group and os.lstat(path).st_gid not in TRUSTED))


def _changeable(info, path):
    """Whether an account other than root could change this file or folder in place: not root's, writable by others,
    or writable by a group other than root's, or by anyone else a POSIX ACL names."""
    return (info.st_uid not in TRUSTED or bool(info.st_mode & 0o002)
            or bool(info.st_mode & 0o020 and info.st_gid not in TRUSTED)
            or (not stat.S_ISLNK(info.st_mode) and _acl_writers(path)))


LINKS_FOLLOWED = 40     # as the kernel allows, before a path is refused as a loop


def _foreign(path, missing_ok=False):
    """The deepest of ``path`` and the folders above it that an account other than root could change, following each
    link hop by hop, so that every folder a link leads through is judged too; None where there is none. One that
    cannot be read counts too, since it cannot be judged, and so does one that is not there, unless ``missing_ok``
    (where a link leads nowhere): only the folders above could then add it."""
    found, hops = [], [0]

    def walk(target, base, last):
        """Judge ``target`` (relative to ``base``) part by part; ``last`` when nothing lies below it. Where it ends."""
        current = Path('/') if os.path.isabs(target) else base
        parts = Path(target).parts[1:] if os.path.isabs(target) else Path(target).parts
        if os.path.isabs(target):
            judge(current, final=last and not parts)
        for index, name in enumerate(parts):
            final = last and index == len(parts) - 1
            if name in ('', '.'):
                continue
            if name == '..':
                current = current.parent
                continue
            candidate = current / name
            try:
                info = os.lstat(candidate)
            except FileNotFoundError:
                if not missing_ok:
                    found.append(Path(path).absolute())     # named as given: what is missing, not where
                return None
            except OSError:
                found.append(candidate)
                return None
            if stat.S_ISLNK(info.st_mode):
                # A link cannot be changed in place: the folder holding it is judged, then each place it leads. Its
                # owner must be root's even so: in a sticky folder (/tmp), the owner of an entry may still replace it.
                if info.st_uid not in TRUSTED:
                    found.append(candidate)
                hops[0] += 1
                if hops[0] > LINKS_FOLLOWED:
                    found.append(candidate)
                    return None
                current = walk(os.readlink(candidate), current, final)
                if current is None:
                    return None
            else:
                judge(candidate, final, info)
                current = candidate
        if last:
            judge(current, final=True)      # also where it ends after a link to `.` or a `..`
        return current

    def judge(item, final, info=None):
        try:
            info = info or os.lstat(item)
        except OSError:
            found.append(item)
            return
        # Root's sticky folder above (/tmp): others may add names there, but not rename or remove root's. Its owner
        # could, so it must be root's.
        if not final and info.st_mode & stat.S_ISVTX and info.st_uid in TRUSTED:
            return
        if _changeable(info, item):
            found.append(item)

    walk(str(Path(path).absolute()), Path('/'), True)
    return found[-1] if found else None


def _foreign_below(folder):
    """The first file or folder below ``folder`` that an account other than root could change, or that leads somewhere
    one could; None where there is none. Linked folders are followed, each once."""
    seen, pending = set(), [Path(folder)]
    try:
        while pending:
            top = pending.pop()
            info = os.stat(top)
            if (info.st_dev, info.st_ino) in seen:
                continue
            seen.add((info.st_dev, info.st_ino))
            for entry in os.scandir(top):
                item = Path(entry.path)
                info = os.lstat(item)
                if stat.S_ISLNK(info.st_mode):
                    found = _foreign(item, missing_ok=True)
                    if found:
                        return found
                    if item.is_dir():
                        pending.append(item.resolve())
                elif _changeable(info, item):
                    return item
                elif stat.S_ISDIR(info.st_mode):
                    pending.append(item)
    except OSError as exc:
        return Path(exc.filename or folder)
    return None


def _loads_from(path):
    """What an import from ``path`` could run that another account could change: the folder or file, and with a
    folder, everything below it."""
    if not os.path.isdir(path):
        return [_foreign(path)]
    return [_foreign(path), _foreign_below(path)]


def _startup():
    """Where this Python loads code from as a root unit starts it (`-s -P -m`): the standard library, site-packages
    and what their .pth files add, and a virtual environment's settings; not root's own site-packages, nor the folder
    it starts in. What this command was started with must not hide any of it: without `site` (-S), the folders .pth
    files add are unknown, and PYTHONHOME or PYTHONPLATLIBDIR would move the standard library."""
    found = []
    if sys.flags.no_site:
        found.append(f'{sys.executable} -S (the folders site adds cannot be read)')
    if not sys.flags.ignore_environment:
        found += [f'{name}={os.environ[name]}' for name in ('PYTHONHOME', 'PYTHONPLATLIBDIR') if name in os.environ]
    path = sys.path if getattr(sys.flags, 'safe_path', False) else sys.path[1:]
    user = _user_site()
    for entry in dict.fromkeys(path):
        if entry and os.path.exists(entry) and Path(entry).resolve() != user:
            found += _loads_from(entry)
    if sys.prefix != sys.base_prefix:
        found.append(_foreign(Path(sys.prefix) / 'pyvenv.cfg'))
    return found


def untrusted(launcher, module_file=__file__):
    """What a root unit running ``launcher`` would run that an account other than root could change, and so have run
    as root: `env`, the Python and every folder above them; everything that Python loads code from; the folders
    `PYTHONPATH` puts ahead of the standard library, and everything below them; and the megalodon package. Only
    `python -s -P -m megalodon` run by this same Python is judged, since nothing is run to find out what another
    would load: any other program, or other options, is not trusted. A program named without a folder is not
    judged."""
    if not launcher or not os.path.isabs(launcher[0]):
        return []
    found, words = [], list(launcher)
    if Path(words[0]).name == 'env':
        found.append(_foreign(words.pop(0)))
        given = [entry for word in words if word.startswith('PYTHONPATH=')
                 for entry in word.split('=', 1)[1].split(os.pathsep) if entry]
        words = [word for word in words if '=' not in word]
    else:
        given = []
    program = words[0] if words else ''
    found.append(_foreign(program) if os.path.isabs(program) else Path(program or '.'))
    if words[1:] != [*ROOT_FLAGS, '-m', 'megalodon'] or Path(program).resolve() != Path(sys.executable).resolve():
        found.append(Path(program or '.'))
    else:
        found += _startup()
        for folder in given:
            found += _loads_from(folder)
        if not given:
            package = Path(module_file).resolve().parent
            found += _loads_from(package)
    return list(dict.fromkeys(str(item) for item in found if item))


def _untrusted_note(paths):
    return (f'install from a copy only root can change: another account can change {", ".join(paths)}, which root\'s '
            'units would run as root (as root: git clone https://github.com/bartytime4life/MEGALODON /opt/megalodon, '
            'then run `schedule` from that folder; see docs/scheduling.md)')


def _system_mode(system):
    return os.geteuid() == 0 if system is None else system


def ebpf_missing():
    """Why the exec trace cannot be loaded here, as far as can be seen without loading it; None if it can."""
    import platform
    from .connect_trace import BTF_PATH, tracing_missing
    reason = tracing_missing()
    if reason:
        return reason
    if not os.path.exists(BTF_PATH):
        return f'the kernel has no type information ({BTF_PATH})'
    try:
        release = tuple(int(part) for part in platform.release().split('-')[0].split('.')[:2])
    except ValueError:
        return None
    if release < (5, 8):
        return f'BPF ring buffers need Linux 5.8 or later, not {platform.release()}'
    return None


def _cannot_run(job):
    return ebpf_missing() if job.ebpf == 'required' else None


def unit_dir(system):
    return Path('/etc/systemd/system') if system else Path.home() / '.config/systemd/user'


def has_systemd():
    return os.path.isdir('/run/systemd/system')


ALERT_SETTINGS = '~/.config/megalodon/settings.toml'     # what `--alert` reads, where no --config is given


def _sends_alerts(job):
    return ('--alert' in job.command or '--alert' in (job.cron_command or ())
            or job.command == ('guardian', 'notify'))


def alerts_missing(jobs):
    """Why the jobs given `--alert` could not start, read as they read their alert settings: a watch reads them as it
    starts, and stops if it cannot; a timed check reads them once it has a finding, and fails on it. None if they
    can, or if no job sends alerts."""
    if not any(_sends_alerts(j) for j in jobs):
        return None
    from .alerts import AlertDispatcher
    from .config import load_settings
    from .validation import ValidationError
    path = Path(ALERT_SETTINGS).expanduser()
    if not path.exists():
        return f'no alert settings at {path}'
    try:
        settings = load_settings(path).alerts
        if settings.enabled:
            AlertDispatcher(settings, start=False)     # reads each destination's secret files, as a job would
    except (ValidationError, OSError, ValueError) as exc:
        return f'the alert settings at {path} cannot be used: {str(exc)[:200]}'
    return None


def _alerts_setup():
    path = Path(ALERT_SETTINGS).expanduser()
    return (f'write the alert settings (docs/off-machine-alerts.md), or an empty file for none: '
            f'install -D -m 600 /dev/null {shlex.quote(str(path))}')


def _setup(job, launcher):
    """The setup a job needs before it can run, as `plan` prints it: with the same program as the job's own command,
    since a bare `megalodon` is not there to run where it is not installed."""
    if job.setup and job.setup.startswith('megalodon '):
        return ' '.join(shlex.quote(part) for part in launcher) + job.setup[len('megalodon'):]
    return job.setup


def _exec(job, launcher, command=None):
    return ' '.join(shlex.quote(part) for part in [*launcher, *(command or job.command)])


def _unit_exec(job, launcher):
    """The job's command as a unit's `ExecStart` reads it. Past the quoting a shell reads too, systemd expands `%`
    specifiers and `\\` escapes in every word, inside quotes as well, and `$` variables in the arguments after the
    program (never in the program's own path), so a path with one would run another command, or none: each is
    doubled where systemd reads it, to stand for itself."""
    words = [shlex.quote(part).replace('\\', '\\\\').replace('%', '%%') for part in [*launcher, *job.command]]
    return ' '.join([words[0], *(word.replace('$', '$$') for word in words[1:])])


def _cron_exec(job, launcher):
    """The command of a crontab line: cron ends the command at a bare `%`, and passes the rest to the command as
    its input, before the shell sees any quotes."""
    return _exec(job, launcher, job.cron_command).replace('%', '\\%')


def units(job, launcher, system):
    """{file name: contents} for one job."""
    service = [MARKER, '[Unit]', f'Description={job.description}', 'After=network-online.target', '',
               '[Service]', f'ExecStart={_unit_exec(job, launcher)}',
               # Read-only checks: no new privileges, the system tree read-only, low priority.
               'NoNewPrivileges=yes', *(['ProtectSystem=full'] if system else []), 'Nice=10']
    # A user's service manager can only make the system tree read-only in a user namespace of its own (systemd
    # turns PrivateUsers= on for it), where root is not mapped: every file root owns is seen as nobody's, and each
    # check that asks who owns a program or a setting would report the whole system. User units leave it out.
    service += [f'ReadWritePaths={folder}' for folder in job.writable] if system else []
    if job.ebpf and system:
        # Before Linux 5.11, BPF maps count against the locked-memory limit, 8 MiB by default: the trace's
        # ring buffer alone is that much. Only as root: eBPF needs it, and a user unit cannot raise the limit.
        service.append('LimitMEMLOCK=64M')
    if job.calendar is None:
        service += ['Restart=on-failure', 'RestartSec=10', '', '[Install]',
                    f'WantedBy={"multi-user.target" if system else "default.target"}']
        return {f'{PREFIX}{job.name}.service': '\n'.join(service) + '\n'}
    service += ['Type=oneshot', 'IOSchedulingClass=idle']
    # Read-only checks use 1 for findings. Enforcement uses it for failed actions or failed recovery,
    # which must remain unsuccessful so systemd health and failure handling do not report success.
    if job.name != 'enforce':
        service.append('SuccessExitStatus=1')
    timer = [MARKER, '[Unit]', f'Description={job.description} (schedule)', '', '[Timer]',
             f'OnCalendar={job.calendar}', 'Persistent=true',
             *(['AccuracySec=5'] if job.prompt else ['RandomizedDelaySec=60']), '', '[Install]',
             'WantedBy=timers.target']
    return {f'{PREFIX}{job.name}.service': '\n'.join(service) + '\n',
            f'{PREFIX}{job.name}.timer': '\n'.join(timer) + '\n'}


def not_opted_in(job):
    """Whether ``job`` waits for a file its owner has not written, and so is no part of the schedule yet."""
    return job.opt_in and not Path(job.manifest).expanduser().exists()


def _selected(only, system):
    jobs = [j for j in JOBS if (j.name in only if only else not not_opted_in(j))
            and (system or not j.root_only) and not _cannot_run(j)]
    unknown = set(only or ()) - {j.name for j in JOBS}
    if unknown:
        raise ScheduleError(f'unknown jobs: {", ".join(sorted(unknown))}; choose from '
                            f'{", ".join(j.name for j in JOBS)}')
    return jobs


def _typed(program, system):
    """``program`` as the operator types it to run as the units do: with sudo for root's units, where `schedule` was
    itself run with sudo, since without it the command would run as the operator, on the operator's own settings."""
    return f'sudo {program}' if system and os.geteuid() == 0 and os.environ.get('SUDO_USER') else program


def _only_flags(only):
    return ''.join(f' --only {shlex.quote(name)}' for name in only or ())


def plan(*, system=None, only=None, directory=None, launcher=None):
    execution_boundary.require_effects_allowed()
    system = _system_mode(system)
    launcher = launcher or _launcher(system)
    folder = Path(directory) if directory else unit_dir(system)
    program = ' '.join(shlex.quote(part) for part in launcher)     # what to type, as the units run it
    rows, skipped = [], []
    for job in JOBS:
        if only and job.name not in only:
            continue
        if job.root_only and not system:
            skipped.append(dict(job=job.name, reason=f'needs root: run `sudo {program} schedule plan`'))
        elif _cannot_run(job):
            skipped.append(dict(job=job.name, reason=f'needs eBPF: {_cannot_run(job)}'))
        elif not only and not_opted_in(job):
            skipped.append(dict(job=job.name, reason=f'optional: starts once {job.manifest} exists; '
                                                     f'see `{_setup(job, launcher)}`'))
    for job in _selected(only, system):
        ready = job.manifest is None or Path(job.manifest).expanduser().exists()
        rows.append(dict(job=job.name, description=job.description, command=_exec(job, launcher),
                         every=job.calendar or 'always running', units=sorted(units(job, launcher, system)),
                         baseline=None if ready else (_exec(job, launcher, job.baseline) if job.baseline
                                                      else _setup(job, launcher)),
                         cron=f'{job.cron} {_cron_exec(job, launcher)}' if job.cron else None))
    alerts = alerts_missing(_selected(only, system))
    foreign = untrusted(launcher) if system else []
    install = f'{_typed(program, system)} schedule install --yes{_only_flags(only)}'
    first = [*([_untrusted_note(foreign)] if foreign else []),
             *(['take the missing baselines on a system you trust'] if any(r['baseline'] for r in rows) else []),
             *([f'{alerts}; {_alerts_setup()}'] if alerts else [])]
    systemd = has_systemd()
    execution_boundary.require_effects_allowed()
    return dict(schema='megalodon-schedule-plan-v1', scope='system' if system else 'user', unit_dir=str(folder),
                systemd=systemd, jobs=rows, skipped=skipped, alerts=alerts, untrusted=foreign,
                note=(f'Nothing was written. First {"; then ".join(first)}. Then run `{install}`.' if first else
                      f'Nothing was written. Run `{install}` to install these.'))


def _systemctl(system, *args):
    execution_boundary.require_effects_allowed()
    result = subprocess.run(['systemctl', *([] if system else ['--user']), *args], check=False,
                            capture_output=True, text=True, timeout=60)
    execution_boundary.require_effects_allowed()
    return result


def _run_admitted(runner, system, *args):
    execution_boundary.require_effects_allowed()
    result = runner(system, *args)
    execution_boundary.require_effects_allowed()
    return result


def install(*, system=None, only=None, directory=None, launcher=None, runner=None, take_baselines=False):
    execution_boundary.require_effects_allowed()
    system = _system_mode(system)
    launcher = launcher or _launcher(system)
    runner = runner or _systemctl
    folder = Path(directory) if directory else unit_dir(system)
    if directory is None and not has_systemd():
        raise ScheduleError('systemd is not running; add the cron lines from `megalodon schedule plan` instead')
    foreign = untrusted(launcher) if system else []
    if foreign:
        # Before anything is taken or written: a root unit would run whatever that account puts there.
        raise ScheduleError(_untrusted_note(foreign))
    jobs = _selected(only, system)
    program = ' '.join(shlex.quote(part) for part in launcher)     # what to type, as the units run it
    missing = [j for j in jobs if j.manifest and not Path(j.manifest).expanduser().exists()]
    taken = []
    manual = [j for j in missing if not j.baseline]
    if manual:
        raise ScheduleError('set up first: ' + '; '.join(f'{j.name}: {_setup(j, launcher)}' for j in manual) +
                            ' (or leave them out with --only)')
    alerts = alerts_missing(jobs)
    if alerts:
        # Checked before anything is written or taken: a watch given --alert would stop as it starts, and be
        # restarted every few seconds, and a timed check would fail on its first finding.
        raise ScheduleError(f'{alerts}, and these jobs send alerts: ' +
                            ', '.join(j.name for j in jobs if _sends_alerts(j)) + f'. First {_alerts_setup()}')
    if missing and not take_baselines:
        raise ScheduleError('missing baselines for ' + ', '.join(j.name for j in missing) +
                            f'; take them first (see `{_typed(program, system)} schedule plan{_only_flags(only)}`) '
                            'or pass --take-baselines')
    def take(job):
        execution_boundary.require_effects_allowed()
        result = subprocess.run([*launcher, *job.baseline], check=False, capture_output=True, text=True,
                                timeout=1800)
        execution_boundary.require_effects_allowed()
        if result.returncode not in (0, 1):     # 1: a baseline that already found something, which it reported
            raise ScheduleError(f'{job.name} baseline failed: {result.stderr.strip()[:300]}')
        taken.append(job.name)
    # Taken once MEGALODON's own units are written and enabled, so that they are not reported as new: the
    # persistence baseline lists the units and their links, and the tamper baseline the other baselines and the units.
    last = ('persistence', 'tamper')
    for job in missing:
        if job.name not in last:
            take(job)
    execution_boundary.require_effects_allowed()
    folder.mkdir(parents=True, exist_ok=True, mode=0o755 if system else 0o700)
    written = []
    for job in jobs:
        for name, text in units(job, launcher, system).items():
            path = folder / name
            if path.exists() and MARKER not in path.read_text(encoding='utf-8', errors='replace'):
                raise ScheduleError(f'{path} exists and is not MEGALODON\'s; it was left alone')
            temporary = path.with_name(f'.{name}.tmp')
            execution_boundary.require_effects_allowed()
            temporary.write_text(text, encoding='utf-8')
            execution_boundary.require_effects_allowed()
            os.chmod(temporary, 0o644)
            execution_boundary.require_effects_allowed()
            os.replace(temporary, path)
            execution_boundary.require_effects_allowed()
            written.append(str(path))
    # A job that now runs all the time leaves no timer of its own from an earlier install to start it again.
    retired = []
    for job in jobs:
        timer = folder / f'{PREFIX}{job.name}.timer'
        if job.calendar is None and timer.exists() and MARKER in timer.read_text(encoding='utf-8', errors='replace'):
            _run_admitted(runner, system, 'disable', '--now', timer.name)
            execution_boundary.require_effects_allowed()
            timer.unlink()
            retired.append(str(timer))
    enabled = [f'{PREFIX}{j.name}.{"timer" if j.calendar else "service"}' for j in jobs]
    results = [_run_admitted(runner, system, 'daemon-reload')]
    # Enabled first, so that the persistence baseline lists the links that enable them; started once both
    # baselines exist, so that no timer runs its check before them.
    results.append(_run_admitted(runner, system, 'enable', *enabled))
    for name in last:
        for job in missing:
            if job.name == name:
                take(job)
    # A timer's service reads its new unit when the timer next starts it. A watch that runs all the time is restarted
    # (started, if it was not running), so that it runs as its unit now says, not as the one it was started from.
    timers = [name for name in enabled if name.endswith('.timer')]
    watches = [name for name in enabled if name.endswith('.service')]
    if timers:
        results.append(_run_admitted(runner, system, 'start', *timers))
    if watches:
        results.append(_run_admitted(runner, system, 'restart', *watches))
    failed = [r for r in results if r.returncode != 0]
    after = []
    by_name = {j.name: j for j in JOBS}
    for name in last:
        # An earlier baseline does not know these units yet, whether or not its own job was installed this time:
        # the response engine runs that check on every pass.
        if name not in taken and (any(j.name == name for j in jobs)
                                  or Path(by_name[name].manifest).expanduser().exists()):
            after.append(f'run `{_typed(program, system)} {name} accept` so the {name} check records these units')
    # The watches started above load MEGALODON's own eBPF tracers as they start, after any eBPF baseline, which would
    # then report them as new on every check: each is keyed by its instructions, so one accept holds across restarts.
    tracers = [j.name for j in jobs if j.ebpf] if system and not ebpf_missing() else []     # each a watch
    if tracers and (any(j.name == 'ebpf' for j in jobs) or Path(by_name['ebpf'].manifest).expanduser().exists()):
        # The tamper check keeps the ebpf baseline too: an accept after its own would be reported as a change.
        kept = any(j.name == 'tamper' for j in jobs) or Path(by_name['tamper'].manifest).expanduser().exists()
        after.append(f'once {", ".join(tracers)} {"has" if len(tracers) == 1 else "have"} started, run '
                     f'`{_typed(program, system)} ebpf accept` so the ebpf check records MEGALODON\'s own tracers'
                     + (f', then `{_typed(program, system)} tamper accept`, since the tamper check keeps the ebpf '
                        'baseline' if kept else ''))
    execution_boundary.require_effects_allowed()
    return dict(schema='megalodon-schedule-v1', action='install', scope='system' if system else 'user',
                baselines_taken=taken, written=written, retired=retired, enabled=enabled, next=after,
                ok=not failed, errors=[(r.stderr or '').strip()[:300] for r in failed])


def remove(*, system=None, directory=None, runner=None):
    execution_boundary.require_effects_allowed()
    system = _system_mode(system)
    runner = runner or _systemctl
    folder = Path(directory) if directory else unit_dir(system)
    ours = []
    for path in sorted(folder.glob(f'{PREFIX}*')) if folder.is_dir() else []:
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
            if MARKER in text or (system and SCREEN_MARKER in text):
                ours.append(path)
        except OSError:
            continue
    active = [p.name for p in ours if p.suffix == '.timer' or (not p.stem.endswith('@') and not (folder / (p.stem + '.timer')).exists())]
    results = [_run_admitted(runner, system, 'disable', '--now', *active)] if active else []
    for path in ours:
        execution_boundary.require_effects_allowed()
        path.unlink()
    results.append(_run_admitted(runner, system, 'daemon-reload'))
    failed = [r for r in results if r.returncode != 0]
    execution_boundary.require_effects_allowed()
    return dict(schema='megalodon-schedule-v1', action='remove', scope='system' if system else 'user',
                removed=[str(p) for p in ours], ok=not failed,
                errors=[(r.stderr or '').strip()[:300] for r in failed])
