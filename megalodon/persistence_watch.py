"""Baseline and check the places attackers use to survive reboots and password changes.

``megalodon persistence baseline`` records the state of each persistence
location into an owner-private manifest. ``megalodon persistence check``
compares the current state and reports every entry that was added, changed or
removed, each mapped to its ATT&CK technique:

* **systemd** units, timers and enablement links: system and user (T1543.002, T1053.006); the managers'
  settings and environment
* **cron** tables and the hourly, daily, weekly and monthly folders (T1053.003)
* **at** jobs (T1053.002)
* **autostart** desktop entries (T1547.013)
* **shell startup** files: user and system (T1546.004)
* **SSH** ``authorized_keys``, the key files sshd_config's AuthorizedKeysFile names, the certificate authorities
  TrustedUserCAKeys names, the principals files AuthorizedPrincipalsFile names, the programs
  AuthorizedKeysCommand and AuthorizedPrincipalsCommand run, and the server configuration (T1098.004)
* **dynamic-linker preload** files (T1574.006)
* **sudoers** (T1548.003) and **PAM** (T1556.003)
* **init scripts**: rc.local, init.d, udev rules, the login message scripts, the network hook scripts and
  log rotation settings
  (T1037.004, T1546)
* **kernel modules**: loaded, and configured to load (T1547.006)
* **setuid/setgid programs** in system program folders (T1548.001)
* **local accounts**: new accounts, a new UID 0, a login shell given to a
  service account (T1136.001)

Only metadata is kept: content digests, sizes, modes, owners, link targets and
line counts. For SSH keys, the key type, a SHA-256 fingerprint and the comment
are kept; for accounts, name, UID, GID, home and shell. File contents are
never copied into the manifest or the report. Locations the current user
cannot read are listed as coverage gaps, never silently skipped. Nothing is
changed or removed: ``accept`` records the reviewed state as the new baseline.

Locations under ``~/`` are in the home of the account running the check. Run
as root, they are also read in every other account's home, from
``/etc/passwd``, and recorded as ``~NAME/...``: an SSH key added for another
account is reported like one added for root.
"""
from __future__ import annotations

import base64
import collections
from datetime import datetime, timezone
import fnmatch
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import tempfile

from .process_network import folded
from .rootkit_check import preload_names

SCHEMA = 'megalodon-persistence-manifest-v1'
REPORT_SCHEMA = 'megalodon-persistence-check-v1'
MAX_FILE_BYTES = 4 * 1024 * 1024  # read for signs and keys
MAX_HASH_BYTES = 256 * 1024 * 1024  # hashed, so a change past MAX_FILE_BYTES is still seen
MAX_ENTRIES = 50_000
MAX_SETUID_WALK = 400_000
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
DEFAULT_MANIFEST = '~/.config/megalodon/persistence.json'
SETUID_DIRS = ('/usr/bin', '/usr/sbin', '/bin', '/sbin', '/usr/local/bin', '/usr/local/sbin', '/usr/lib',
               '/usr/libexec', '/opt')
_SHELLS_NOLOGIN = ('nologin', 'false', 'sync', 'shutdown', 'halt')
MAX_HOMES = 2000
MAX_MATCHES = 2000                              # matches read for one pattern, first by name
# Account names as a home key (~NAME/): what useradd accepts, plus the $ of machine accounts.
ACCOUNT_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}\$?')
# Homes that are not homes: nothing an account keeps there is its own startup file.
NOT_HOMES = ('/', '/nonexistent', '/proc', '/sys', '/dev', '/run')

# (category, ATT&CK technique, severity when added/changed, glob patterns; ~ is the home folder)
LOCATIONS = (
    # Every folder outside /usr/lib that systemd 255 loads units, drop-ins and .wants links from, the user manager's
    # too: a unit enabled by a link in its own folder's .wants starts without anything in the others changing.
    # /etc/xdg/systemd/user is left out: distributions make it a link to /etc/systemd/user.
    ('systemd', 'T1543.002', 'MEDIUM', (
        '/etc/systemd/system.control/*', '/etc/systemd/system.control/*/*',
        '/etc/systemd/system/*', '/etc/systemd/system/*/*', '/etc/systemd/system.attached/*',
        '/etc/systemd/system.attached/*/*', '/usr/local/lib/systemd/system/*', '/usr/local/lib/systemd/system/*/*',
        '~/.config/systemd/user.control/*', '~/.config/systemd/user.control/*/*',
        '/etc/systemd/user/*', '/etc/systemd/user/*/*', '~/.config/systemd/user/*', '~/.config/systemd/user/*/*',
        '~/.local/share/systemd/user/*', '~/.local/share/systemd/user/*/*', '/usr/local/share/systemd/user/*',
        '/usr/local/share/systemd/user/*/*', '/usr/local/lib/systemd/user/*', '/usr/local/lib/systemd/user/*/*',
        # The managers' own settings, and the environment the user manager gives every service: one line there
        # (DefaultEnvironment=LD_PRELOAD=...) loads a library into every program the manager starts.
        '/etc/systemd/system.conf', '/etc/systemd/system.conf.d/*', '/usr/local/lib/systemd/system.conf.d/*',
        '/etc/systemd/user.conf', '/etc/systemd/user.conf.d/*', '/usr/local/lib/systemd/user.conf.d/*',
        '~/.config/systemd/user.conf', '~/.config/systemd/user.conf.d/*', '/etc/environment.d/*',
        '/usr/local/lib/environment.d/*', '~/.config/environment.d/*')),
    ('cron', 'T1053.003', 'MEDIUM', (
        '/etc/crontab', '/etc/cron.d/*', '/etc/cron.hourly/*', '/etc/cron.daily/*', '/etc/cron.weekly/*',
        '/etc/cron.monthly/*', '/var/spool/cron/*', '/var/spool/cron/crontabs/*', '/etc/anacrontab')),
    ('at', 'T1053.002', 'MEDIUM', ('/var/spool/cron/atjobs/*', '/var/spool/at/*')),
    ('autostart', 'T1547.013', 'MEDIUM', ('/etc/xdg/autostart/*', '~/.config/autostart/*')),
    # zsh reads /etc/zshenv, /etc/zprofile, /etc/zshrc, /etc/zlogin and /etc/zlogout as built upstream (Fedora, Arch);
    # Debian moves them to /etc/zsh. fish sources every conf.d snippet at each start, and loads a function from
    # functions/NAME.fish when NAME runs: fish_prompt at every prompt, or one named after a command such as sudo.
    ('shell_startup', 'T1546.004', 'MEDIUM', (
        '~/.bashrc', '~/.bash_profile', '~/.bash_login', '~/.profile', '~/.bash_logout', '~/.zshrc', '~/.zprofile',
        '~/.zshenv', '~/.zlogin', '~/.zlogout', '~/.config/fish/config.fish', '~/.config/fish/conf.d/*',
        '~/.config/fish/functions/*', '/etc/profile', '/etc/profile.d/*', '/etc/bash.bashrc', '/etc/bashrc',
        '/etc/zsh/*', '/etc/zshenv', '/etc/zprofile', '/etc/zshrc', '/etc/zlogin', '/etc/zlogout',
        '/etc/fish/config.fish', '/etc/fish/conf.d/*', '/etc/fish/functions/*', '/etc/environment',
        # A display manager's session script sources these at every desktop login, and bash-completion sources its
        # folder in every interactive bash.
        '~/.xprofile', '~/.xsessionrc', '/etc/X11/Xsession.d/*', '/etc/bash_completion.d/*')),
    ('ssh', 'T1098.004', 'HIGH', (
        '~/.ssh/authorized_keys', '~/.ssh/authorized_keys2', '~/.ssh/rc', '/etc/ssh/sshd_config',
        '/etc/ssh/sshd_config.d/*', '/etc/ssh/sshrc', '/root/.ssh/authorized_keys')),
    ('preload', 'T1574.006', 'CRITICAL', ('/etc/ld.so.preload', '/etc/ld.so.conf', '/etc/ld.so.conf.d/*')),
    ('sudoers', 'T1548.003', 'HIGH', ('/etc/sudoers', '/etc/sudoers.d/*')),
    ('pam', 'T1556.003', 'HIGH', ('/etc/pam.d/*', '/etc/security/pam_env.conf')),
    # A generator is a program systemd runs as root at every boot and reload, before any unit, to write units: it is
    # read as a script, as an init script is. So is each update-motd.d script, which pam_motd (in the sshd and login
    # PAM stacks of Debian and Ubuntu) runs as root at every login. systemd built for Fedora and RHEL runs
    # /etc/rc.d/rc.local at boot (/etc/rc.local, where there is one, is a link to it, and a link is recorded, not
    # followed). NetworkManager runs each script in dispatcher.d, and in its pre-up.d, pre-down.d and no-wait.d,
    # as root when an interface changes; ifupdown runs the if-*.d folders the same way. udev reads rules from
    # /usr/local/lib/udev/rules.d as it does from /etc.
    ('init', 'T1037.004', 'MEDIUM', (
        '/etc/rc.local', '/etc/rc.d/rc.local', '/etc/init.d/*', '/etc/udev/rules.d/*',
        '/usr/local/lib/udev/rules.d/*', '/etc/update-motd.d/*',
        '/etc/NetworkManager/dispatcher.d/*', '/etc/NetworkManager/dispatcher.d/*/*',
        '/etc/network/if-pre-up.d/*', '/etc/network/if-up.d/*', '/etc/network/if-down.d/*',
        '/etc/network/if-post-down.d/*',
        # logrotate runs the prerotate and postrotate scripts in its settings as root every day, and dhclient sources
        # its hook folders as root at every lease.
        '/etc/logrotate.conf', '/etc/logrotate.d/*', '/etc/dhcp/dhclient-enter-hooks.d/*',
        '/etc/dhcp/dhclient-exit-hooks.d/*',
        '/etc/systemd/system-generators/*',
        '/usr/local/lib/systemd/system-generators/*', '/etc/systemd/user-generators/*',
        '/usr/local/lib/systemd/user-generators/*', '/etc/systemd/system-environment-generators/*',
        '/usr/local/lib/systemd/system-environment-generators/*', '/etc/systemd/user-environment-generators/*',
        '/usr/local/lib/systemd/user-environment-generators/*')),
    # systemd-modules-load and libkmod also read /usr/local/lib's folders, and a modprobe.d `install` line runs a
    # command whenever its module is asked for: at boot, if a modules-load.d file names it.
    ('module_config', 'T1547.006', 'MEDIUM', (
        '/etc/modules', '/etc/modules-load.d/*', '/etc/modprobe.d/*', '/usr/local/lib/modules-load.d/*',
        '/usr/local/lib/modprobe.d/*')),
)
TECHNIQUES = {category: technique for category, technique, _, _ in LOCATIONS} | {
    'kernel_module': 'T1547.006', 'setuid': 'T1548.001', 'account': 'T1136.001'}
SEVERITY = {category: severity for category, _, severity, _ in LOCATIONS} | {
    'kernel_module': 'HIGH', 'setuid': 'HIGH', 'account': 'MEDIUM'}
RANK = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
# What a baseline from before baselines recorded what they watched was taken over: these LOCATIONS patterns.
LEGACY_WATCHED = frozenset((
    'systemd:/etc/systemd/system/*', 'systemd:/etc/systemd/system/*/*', 'systemd:/usr/local/lib/systemd/system/*',
    'systemd:/etc/systemd/user/*', 'systemd:/etc/systemd/user/*/*', 'systemd:~/.config/systemd/user/*',
    'systemd:~/.config/systemd/user/*/*', 'cron:/etc/crontab', 'cron:/etc/cron.d/*', 'cron:/etc/cron.hourly/*',
    'cron:/etc/cron.daily/*', 'cron:/etc/cron.weekly/*', 'cron:/etc/cron.monthly/*', 'cron:/var/spool/cron/*',
    'cron:/var/spool/cron/crontabs/*', 'cron:/etc/anacrontab', 'at:/var/spool/cron/atjobs/*', 'at:/var/spool/at/*',
    'autostart:/etc/xdg/autostart/*', 'autostart:~/.config/autostart/*', 'shell_startup:~/.bashrc',
    'shell_startup:~/.bash_profile', 'shell_startup:~/.bash_login', 'shell_startup:~/.profile',
    'shell_startup:~/.bash_logout', 'shell_startup:~/.zshrc', 'shell_startup:~/.zprofile', 'shell_startup:~/.zshenv',
    'shell_startup:~/.zlogin', 'shell_startup:~/.config/fish/config.fish', 'shell_startup:/etc/profile',
    'shell_startup:/etc/profile.d/*', 'shell_startup:/etc/bash.bashrc', 'shell_startup:/etc/bashrc',
    'shell_startup:/etc/zsh/*', 'shell_startup:/etc/environment', 'ssh:~/.ssh/authorized_keys',
    'ssh:~/.ssh/authorized_keys2', 'ssh:~/.ssh/rc', 'ssh:/etc/ssh/sshd_config', 'ssh:/etc/ssh/sshd_config.d/*',
    'ssh:/etc/ssh/sshrc', 'ssh:/root/.ssh/authorized_keys', 'preload:/etc/ld.so.preload', 'preload:/etc/ld.so.conf',
    'preload:/etc/ld.so.conf.d/*', 'sudoers:/etc/sudoers', 'sudoers:/etc/sudoers.d/*', 'pam:/etc/pam.d/*',
    'pam:/etc/security/pam_env.conf', 'init:/etc/rc.local', 'init:/etc/init.d/*', 'init:/etc/udev/rules.d/*',
    'module_config:/etc/modules', 'module_config:/etc/modules-load.d/*', 'module_config:/etc/modprobe.d/*'
))


class PersistenceError(ValueError):
    pass


# ------------------------------------------------------------------ signs of an intruder's entry
#
# What a startup file, job or service runs is read for a few signs that are rare in legitimate entries and
# common in an intruder's. They are labels with a line number: no content is stored. Only the lines an entry
# runs are read (a unit's Exec lines, a crontab's commands, a script's lines), never comments.

TEMPORARY_FOLDERS = ('/tmp/', '/var/tmp/', '/dev/shm/')
SYSTEM_PREFIXES = ('/usr/', '/var/', '/etc/', '/opt/', '/lib', '/bin/', '/sbin/', '/srv/', '/boot/')
# Programs that run the command they are given, with their own options read as each reads them: (options that take
# an argument, the operand that comes before the command, options whose argument is itself a command line). An
# operand pattern of None means there is none; chrt's priority is skipped only when it is a number.
LAUNCHER_SYNTAX = {
    'sudo': (frozenset({'-u', '-g', '-p', '-C', '-D', '-r', '-t', '-U', '-T', '-R', '--user', '--group', '--prompt',
                        '--close-from', '--chdir', '--role', '--type', '--other-user', '--command-timeout',
                        '--chroot', '--host'}), None, frozenset()),
    'nohup': (frozenset(), None, frozenset()),
    'setsid': (frozenset(), None, frozenset()),
    'exec': (frozenset({'-a'}), None, frozenset()),
    'env': (frozenset({'-u', '-C', '--unset', '--chdir'}), None, frozenset({'-S', '--split-string'})),
    'nice': (frozenset({'-n', '--adjustment'}), None, frozenset()),
    'ionice': (frozenset({'-c', '-n', '-p', '-P', '-u', '--class', '--classdata', '--pid', '--pgid', '--uid'}), None,
               frozenset()),
    'command': (frozenset(), None, frozenset()),
    'builtin': (frozenset(), None, frozenset()),
    'time': (frozenset({'-f', '-o', '--format', '--output'}), None, frozenset()),
    'chrt': (frozenset({'-T', '-P', '-D', '--sched-runtime', '--sched-period', '--sched-deadline'}), r'\d+',
             frozenset()),
    'taskset': (frozenset(), r'.*', frozenset()),
    'stdbuf': (frozenset({'-i', '-o', '-e', '--input', '--output', '--error'}), None, frozenset()),
    'flock': (frozenset({'-w', '--wait', '--timeout', '-E', '--conflict-exit-code'}), r'.*', frozenset()),
    'timeout': (frozenset({'-k', '-s', '--kill-after', '--signal'}), r'.*', frozenset()),
    # GNU xargs runs the command after its options on the words it reads. -e, -i and -l take their argument only
    # attached (-i{}, --replace=X), so the word after them is already the command.
    'xargs': (frozenset({'-a', '-d', '-E', '-I', '-L', '-n', '-P', '-s', '--arg-file', '--delimiter', '--max-args',
                         '--max-procs', '--max-chars', '--process-slot-var'}), None, frozenset()),
}
# Options whose argument is optional and only ever attached: the rest of the cluster is that argument (xargs -iP).
OPTIONAL_ATTACHED = {'xargs': frozenset({'-i', '-e', '-l'})}
# find's actions that run a command: its words up to `;` or `+`.
FIND_ACTIONS = frozenset({'-exec', '-execdir', '-ok', '-okdir'})
# find's tests and actions that take operands (GNU find 4.9), so `-name -exec` names a pattern, not an action.
FIND_OPERANDS = dict.fromkeys(
    ('-name', '-iname', '-path', '-ipath', '-wholename', '-iwholename', '-regex', '-iregex', '-lname', '-ilname',
     '-type', '-xtype', '-user', '-group', '-uid', '-gid', '-perm', '-size', '-mtime', '-atime', '-ctime', '-mmin',
     '-amin', '-cmin', '-newer', '-anewer', '-cnewer', '-samefile', '-inum', '-links', '-used', '-fstype', '-context',
     '-maxdepth', '-mindepth', '-printf', '-fprint', '-fprint0', '-fls', '-regextype', '-files0-from', '-D'), 1)
FIND_OPERANDS['-fprintf'] = 2
FIND_NEWER = re.compile(r'-newer[aBcmt][aBcmt]')
LAUNCHERS = frozenset(LAUNCHER_SYNTAX)
FETCHERS = r'(?:curl|wget|fetch|lwp-download|aria2c)'
SHELL_NAME = r'(?:/\S*/)?(?:(?:ba|da|z|k)?sh|python[0-9.]*|perl[0-9.]*)'
SHELL = rf'(?:sudo\s+)?{SHELL_NAME}\b'
SUBSTITUTED = rf'(?:\$\(|`)\s*{FETCHERS}\b'
# Options that take the command to run, alone or combined with others: -c, -ec, -lc.
COMMAND_OPTION = r'-[A-Za-z]*c[A-Za-z]*'
# Each kind of interpreter's options: those that take code rather than a script (a shell's -c, also combined as
# -ec or -lc; python -c and -m; perl, ruby and node -e), and those followed by their own argument. Options are
# read only up to the script: python -I takes no argument where ruby -I does, and bash -e is errexit where
# perl -e is code.
INTERPRETER_KINDS = (
    ('shell', re.compile(r'(?:ba|da|z|k|mk|a|hu)?sh')),
    ('python', re.compile(r'python[0-9.]*')),
    ('perl', re.compile(r'perl[0-9.]*')),
    ('ruby', re.compile(r'ruby[0-9.]*')),
    ('php', re.compile(r'php[0-9.]*')),
    ('node', re.compile(r'node|nodejs')),
    ('lua', re.compile(r'lua[0-9.]*')),
)
INTERPRETER_OPTIONS = {
    'shell': (COMMAND_OPTION, frozenset({'-o', '+o', '-O', '+O', '--rcfile', '--init-file'})),
    'python': (r'-[A-Za-z]*[cm]', frozenset({'-W', '-X', '-Q'})),
    'perl': (r'-[A-Za-z]*[eE]', frozenset({'-I', '-M', '-m'})),
    'ruby': (r'-[A-Za-z]*e', frozenset({'-I', '-r', '-C', '-E'})),
    'php': (r'-r', frozenset({'-c', '-d', '-z'})),
    'node': (r'-e|-p|--eval|--print', frozenset({'-r', '--require', '--import', '--loader'})),
    'lua': (r'-e', frozenset({'-l'})),
}
# timeout's options, then the DURATION it requires before the command: `-k 5`, `-k5`, `--signal=KILL`, `--sig KILL`
# (getopt takes a long option's unique start), `-v`, `--foreground`. Whatever stands as the duration is not run.
TIMEOUT = (r'timeout(?:\s+(?:-[vfp]*[ks](?:\S+|\s+\S+)|--[sk][a-z-]*(?:=\S+|\s+\S+)|-[vfp]+|--(?![sk])[a-z-]+))*'
           r'\s+[^-\s]\S*')
# What can stand before a command's own word: launchers (nohup, env, sudo...) and VAR=value assignments.
PREFIXES = (r'(?:(?:(?:/\S*/)?(?:sudo|nohup|setsid|exec|env|nice|ionice|command|time|stdbuf'
            rf'|{TIMEOUT})|[A-Za-z_][A-Za-z0-9_]*=\S*)\s+)*')
PATTERNS = (
    ('download_into_shell', re.compile(rf'\b{FETCHERS}\b[^|;&\n]*\|\s*{SHELL}')),
    # A download substituted where its output is run: as the command itself, by eval or exec, by sh -c, or fed to
    # source or a shell as a file. One only assigned to a variable or passed as an argument is not run.
    ('download_into_shell', re.compile(rf'(?:^|[;&|]|\b(?:then|do|else))\s*{PREFIXES}["\']?{SUBSTITUTED}')),
    ('download_into_shell', re.compile(rf'\b(?:eval|exec)\s+["\']?{SUBSTITUTED}')),
    ('download_into_shell', re.compile(rf'\b{SHELL_NAME}\s+(?:-\S+\s+)*{COMMAND_OPTION}\s+["\']?{SUBSTITUTED}')),
    ('download_into_shell', re.compile(
        rf'(?:\b(?:source|{SHELL_NAME})|(?:^|[;&|])\s*\.)\s+(?:-\S+\s+)*<\(\s*{FETCHERS}\b')),
    ('decoded_into_shell', re.compile(rf'\bbase(?:64|32)\s+(?:-d|--decode|-D)\b[^;&\n]*\|\s*{SHELL}')),
    ('shell_network_redirect', re.compile(r'/dev/(?:tcp|udp)/[^/\s]+/\d+')),
)
SIGN_SEVERITY = {'runs_from_temporary': 'HIGH', 'runs_from_hidden_folder': 'HIGH', 'download_into_shell': 'HIGH',
                 'decoded_into_shell': 'HIGH', 'shell_network_redirect': 'CRITICAL', 'preload_library': 'CRITICAL',
                 'second_uid_0': 'CRITICAL'}
SYSTEM_CRONTABS = ('/etc/crontab', '/etc/cron.d/')
# A crontab's setting line, `NAME = value`, the value quoted or not. Each of these names what cron's jobs run: SHELL is
# the program every later job is handed to, and BASH_ENV a file bash reads before running one.
CRON_SETTING = re.compile(r'(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<value>.*)')
# cron itself (Debian's 3.0pl1, its load_env) also takes the name in quotes ("SHELL"=/x), a value in quotes with only
# blanks after it, or the rest of the line, not empty; no escapes. Blanks at the end of the value are dropped.
_CRON_BLANK = ' \t\n\v\f\r'
CRON_LOAD_ENV = re.compile(
    rf'[{_CRON_BLANK}]*(?:(?P<q>["\'])(?P<quoted_name>(?:(?!(?P=q))[^=])*)(?P=q)|(?!["\'])(?P<name>[^{_CRON_BLANK}=]+))'
    rf'[{_CRON_BLANK}]*=[{_CRON_BLANK}]*'
    rf'(?:(?P<v>["\'])(?P<quoted_value>(?:(?!(?P=v)).)*)(?P=v)[{_CRON_BLANK}]*|(?P<value>[^{_CRON_BLANK}"\'].*))', re.S)
CRON_RUN_SETTINGS = ('SHELL', 'BASH_ENV')
PLAIN_PATH = re.compile(r'/[A-Za-z0-9_./+@:-]+')
MAX_SIGNS = 20


def _physical_lines(text):
    """Lines as systemd's read_line ends them: at \\n, \\r or a NUL. A \\n and a \\r next to each other, either way
    round, and a NUL right after them, end one line, not two."""
    lines = re.split(r'(?:\n\r?|\r\n?)\0?|\0', text.removeprefix('\ufeff'))
    if lines and lines[-1] == '':
        lines.pop()
    return lines


def _unit_lines(text):
    """(first line number, line) as systemd's config_parse puts a unit file's lines together. A line whose first
    character past the blanks is `#` or `;` is dropped, even inside a continued line. An odd number of backslashes
    at the end becomes a space and joins the next line, and a continued line the file ends in is still read. The
    parts are joined once, so many continued lines cost no more than one long one."""
    parts, start = None, 0
    for number, read in enumerate(_physical_lines(text), 1):
        if read.lstrip(' \t')[:1] in ('#', ';'):
            continue
        # What a continued line was joined to ends in a space, so only this line's own backslashes count.
        if (len(read) - len(read.rstrip('\\'))) % 2:
            if parts is None:
                parts, start = [], number
            parts.append(read[:-1] + ' ')
            continue
        if parts is None:
            yield number, read
        else:
            parts.append(read)
            yield start, ''.join(parts)
        parts = None
    if parts is not None:
        yield start, ''.join(parts)


def _udev_lines(text):
    """(first line number, line) as udev puts a rules file's lines together. Each line loses its leading blanks;
    one that then starts with `#` is dropped, even inside a continued line. While the line put together so far
    ends in a backslash, that backslash is dropped and the next line joined straight on; a continued line the
    file ends in is ignored. The characters are gathered once, so many continued lines cost no more than one long
    one."""
    joined, start = None, 0
    for number, read in enumerate(_physical_lines(text), 1):
        line = read.lstrip(' \t')
        if line.startswith('#'):
            continue
        current = joined if joined is not None else []
        current.extend(line)
        if current and current[-1] == '\\':
            current.pop()
            if joined is None:
                joined, start = current, number
            continue
        if current:
            yield (start if joined is not None else number), ''.join(current)
        joined = None


def _cron_setting(line):
    """{'name', 'value'} of a crontab line that sets a variable, as cron reads it, or None: cron takes any other line
    for a job."""
    match = CRON_LOAD_ENV.fullmatch(line)
    if match is None:
        return None
    value = match['value'] if match['quoted_value'] is None else match['quoted_value']
    return {'name': match['name'] if match['quoted_name'] is None else match['quoted_name'],
            'value': value.rstrip(_CRON_BLANK)}


def _commands(text, category, path):
    """(line number, command text, the same as plain text for the patterns) for what an entry runs; comments and
    settings are left out. A systemd unit's and a udev rule's lines are put together as systemd and udev put them, a
    line ending in `\\` with the next."""
    name = os.path.basename(path)
    if category == 'systemd':
        lines = _unit_lines(text)
    elif category == 'init' and name.endswith('.rules'):
        lines = _udev_lines(text)
    else:
        # cron, anacron, the shells and GLib's key files end a line at \n alone; splitlines() would also end one at
        # a form feed, \x1c and others, and so cut a command in two.
        lines = enumerate(text.split('\n'), 1)
    for number, raw in lines:
        line = raw.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if category == 'systemd' or (category == 'autostart' and name.endswith('.desktop')):
            key, _, value = line.partition('=')
            if re.fullmatch(r'Exec[A-Za-z]*|TryExec', key.strip()):
                command = value.strip().lstrip('@-:+!|')
                if category == 'systemd':
                    yield (number, *_unit_command(command, path))
                else:
                    yield number, _desktop_value(command), _desktop_value(command)
            continue
        if category == 'init' and name.endswith('.rules'):
            for key, attribute, operator, value in _udev_keys(line) or ():
                if ((key == 'RUN' and attribute in (None, 'program') and operator in ('=', '+=', ':='))
                        or (key == 'PROGRAM' and attribute is None and operator != '-=')
                        or (key == 'IMPORT' and attribute == 'program' and operator != '-=')):
                    command = _udev_command(value)
                    yield number, command, command
            continue
        if category == 'cron' and not path.startswith(('/etc/cron.hourly/', '/etc/cron.daily/', '/etc/cron.weekly/',
                                                       '/etc/cron.monthly/')):
            setting = _cron_setting(line) if name != 'anacrontab' else CRON_SETTING.fullmatch(line)
            if setting:
                value = setting['value']
                if name == 'anacrontab':
                    value = value.strip()
                    if len(value) > 1 and value[0] == value[-1] and value[0] in '\'"':
                        value = value[1:-1]
                if setting['name'] in CRON_RUN_SETTINGS and value:
                    yield number, shlex.quote(value), shlex.quote(value)
                continue
            fields = line.split()
            skip = 3 if name == 'anacrontab' else 1 if fields[0].startswith('@') else 5
            if len(fields) > skip and path.startswith(SYSTEM_CRONTABS) and \
                    not fields[skip].startswith(('/', '$', '~', '.')):
                skip += 1  # The user field of a system crontab.
            # The rest of the line as written: cron keeps its spaces and tabs, which matter after a `%`.
            command = line.split(None, skip)[skip] if len(fields) > skip else ''
            run, stdin = _cron_command(command, name != 'anacrontab')
            yield number, run, run
            if stdin is not None and _shell_reads_stdin(run):
                # cron hands what follows `%` to the shell as its script.
                for script_command in _script_commands(stdin):
                    yield number, script_command, script_command
            continue
        yield number, line, line  # A script, an at job, a shell startup file, ~/.ssh/rc.


def _cron_command(command, percent=True):
    """(what cron runs, what it hands that command on its input) as cron reads a crontab's command: it ends at the
    first `%` not escaped with `\\`, `\\%` stands for `%`, and in the input each further `%` is a new line."""
    if not percent:
        return command, None
    run, escaped = [], False
    for index, char in enumerate(command):
        if escaped:
            if char == '%':
                run[-1] = '%'
            else:
                run.append(char)
            escaped = False
        elif char == '%':
            stdin = re.sub(r'(?<!\\)%', '\n', command[index + 1:]).replace('\\%', '%')
            return ''.join(run), stdin
        else:
            run.append(char)
            escaped = char == '\\'
    return ''.join(run), None


def _shell_reads_stdin(command):
    """Whether the first command of a line is a shell that reads its script from cron's input: no script, no -c,
    and its input not redirected (`sh < file`, `sh 0<&-`). Other redirections are passed over with their files, so a
    script after them (`sh >log /opt/job`) is still seen."""
    first, redirect = [], False
    for token in _tokens(command):
        if redirect:
            redirect = False  # The file or descriptor a redirection names.
        elif re.fullmatch(r'&?[<>]{1,3}[&|-]?', token):
            number = first.pop() if first and first[-1].isdigit() else None  # `2>`, `0<`: shlex splits the number
            if ('<' in token and number in (None, '0')) or number == '0':
                return False  # Its input is a file or a here-document, not cron's.
            redirect = True
        elif token and set(token) <= set(';&|()<>`'):
            break
        else:
            first.append(token)
    marker = '\0stdin'
    words = list(_segment_words(first, 0, [marker]))
    return marker in words and words.index(marker) > 0 and _interpreter(
        os.path.basename(words[words.index(marker) - 1])) == 'shell'


HEREDOC = re.compile(r'<<(-?)[ \t]*([^\s;&|<>()]+)')
SUBSTITUTION = re.compile(r'\$\(([^()]*)\)|`([^`]*)`')


def _script_commands(script):
    """The commands of a shell script read from its input, as the shell reads them: a new line ends a command only
    outside quotes, a backslash before it joins the lines, a `#` that starts a word comments out the rest of the
    line, and a here-document's lines are its data. Of a here-document whose word is not quoted, the `$(...)` and
    backquoted parts run, so those are given as commands."""
    commands, current, quote, documents, at = [], [], None, [], 0
    while at < len(script):
        char = script[at]
        if quote == "'":
            quote = None if char == "'" else quote
        elif char == '\\' and script[at + 1:at + 2] == '\n':
            at += 2  # A line continued.
            continue
        elif char == '\\':
            current.append(script[at:at + 2])
            at += 2
            continue
        elif quote == '"':
            quote = None if char == '"' else quote
        elif char in '\'"':
            quote = char
        elif char == '#' and (not current or current[-1] in ' \t;&|()'):
            end = script.find('\n', at)
            at = len(script) if end < 0 else end
            continue
        elif (match := HEREDOC.match(script, at)) and not script.startswith('<<<', at):
            word = match.group(2)
            documents.append((re.sub(r'[\'"\\]', '', word), bool(match.group(1)), bool(set(word) & set('\'"\\'))))
            current.append(match.group(0))
            at = match.end()
            continue
        elif char == '\n':
            commands.append(''.join(current))
            current, at = [], at + 1
            for word, tabs, quoted in documents:
                at = _document_end(script, at, word, tabs, None if quoted else commands)
            documents = []
            continue
        current.append(char)
        at += 1
    commands.append(''.join(current))
    return [command for command in commands if command.strip()]


def _document_end(script, at, word, tabs, commands):
    """Where a here-document that starts at `at` ends: after the line that is its word (once leading tabs are
    dropped, for <<-), or at the end of the script. Its command substitutions are added to `commands` if given."""
    while at < len(script):
        end = script.find('\n', at)
        end = len(script) if end < 0 else end
        line, at = script[at:end], end + 1
        if (line.lstrip('\t') if tabs else line) == word:
            break
        if commands is not None:
            commands += [first or second for first, second in SUBSTITUTION.findall(line)]
    return min(at, len(script))


def _tokens(command):
    """Shell words and separators, quotes respected; a whitespace split if the quoting does not balance."""
    try:
        return _shell_words(command)
    except ValueError:
        return command.split()


# A unit's specifiers that name a folder, as the system's service manager gives them; a user's manager gives the
# temporary folders the same, and the others under the user's home.
SYSTEM_SPECIFIERS = {'T': '/tmp', 'V': '/var/tmp', 'S': '/var/lib', 'C': '/var/cache', 'L': '/var/log', 'E': '/etc',
                     't': '/run', 'h': '/root', '%': '%'}
USER_SPECIFIERS = {'T': '/tmp', 'V': '/var/tmp', '%': '%'}
C_ESCAPES = {'a': b'\a', 'b': b'\b', 'f': b'\f', 'n': b'\n', 'r': b'\r', 't': b'\t', 'v': b'\v', '\\': b'\\',
             '"': b'"', "'": b"'", 's': b' '}


def _unichar_ok(code):
    """Whether systemd's unichar_is_valid takes ``code``: no UTF-16 surrogate, no noncharacter, no more than
    U+10FFFF."""
    return code < 0x110000 and not 0xD800 <= code <= 0xDFFF and not 0xFDD0 <= code <= 0xFDEF \
        and code & 0xFFFE != 0xFFFE


def _c_unescape(text, index):
    r"""(bytes, length) for the escape after a backslash at text[index - 1], as systemd's cunescape_one reads it, or
    (None, 0) for one it does not know. `\x` and octal give a byte; `\u` and `\U` give a character's UTF-8, `\u`
    any but NUL (a surrogate too), `\U` only one unichar_is_valid takes."""
    char = text[index:index + 1]
    if char in C_ESCAPES:
        return C_ESCAPES[char], 1
    for letter, digits in (('x', 2), ('u', 4), ('U', 8)):
        if char == letter:
            code = text[index + 1:index + 1 + digits]
            if len(code) != digits or not re.fullmatch(r'[0-9A-Fa-f]+', code) or not int(code, 16):
                return None, 0
            value = int(code, 16)
            if letter == 'x':
                return bytes([value]), 3
            if letter == 'U' and not _unichar_ok(value):
                return None, 0
            return chr(value).encode('utf-8', 'surrogatepass'), 1 + digits
    code = text[index:index + 3]
    if re.fullmatch(r'[0-7]{3}', code) and 0 < int(code, 8) < 256:
        return bytes([int(code, 8)]), 3
    return None, 0


def _unit_words(command, *, strict=False):
    r"""The words of a unit's setting as systemd reads them: quotes anywhere in a word, C escapes decoded, inside
    quotes too, as bytes (a word that is not UTF-8 keeps its bytes, as a file name would).

    An Exec line is read as systemd's config_parse_exec reads it: an escape it does not know stays as it is written
    (`\q`), and unbalanced quotes refuse the line (None). With ``strict``, as for Environment=, either stops the
    reading: the words before it are kept."""
    words, word, quote, index = [], None, None, 0
    while index < len(command):
        char = command[index]
        index += 1
        if char == '\\':
            decoded, length = _c_unescape(command, index)
            if decoded is None and strict:
                return [w.decode('utf-8', 'surrogateescape') for w in words]
            if decoded is None:
                decoded, length = ('\\' + command[index:index + 1]).encode('utf-8', 'surrogateescape'), 1
            word, index = (word or b'') + decoded, index + length
        elif quote:
            if char == quote:
                quote = None
            else:
                word += char.encode('utf-8', 'surrogateescape')
        elif char in '"\'':
            quote, word = char, word or b''
        elif char in ' \t\n':
            if word is not None:
                words.append(word)
            word = None
        else:
            word = (word or b'') + char.encode('utf-8', 'surrogateescape')
    if quote:
        return [w.decode('utf-8', 'surrogateescape') for w in words] if strict else None
    return [w.decode('utf-8', 'surrogateescape') for w in words + ([word] if word is not None else [])]


def _unit_command(command, path):
    """(the words systemd runs, quoted for the shell reading that follows; the same words as plain text, for the
    patterns) for a unit's Exec line: escapes decoded, then the specifiers that name a folder put in (`%T/x` is
    `/tmp/x`). A word that is only `;` or another separator stays bare. A line systemd refuses is left as it is."""
    words = _unit_words(command)
    if words is None:
        return command, command
    folders = USER_SPECIFIERS if '/systemd/user/' in path else SYSTEM_SPECIFIERS
    words = [re.sub(r'%(.)', lambda m: folders.get(m[1], m[0]), word) for word in words]
    quoted = ' '.join(word if word and set(word) <= set(';&|()<>`') else shlex.quote(word) for word in words)
    return quoted, ' '.join(words)


# An autostart file's string escapes, which its launchers decode before they split Exec into words. A `\;` is a
# `;` inside a word to systemd's autostart generator (GLib refuses it); it stays escaped for the shell reading.
DESKTOP_ESCAPES = {'s': ' ', 'n': '\n', 't': '\t', 'r': '\r', '\\': '\\', ';': '\\;'}


def _desktop_value(value):
    """An autostart file's Exec value as its launchers read it before splitting it into words: `\\s`, `\\t`,
    `\\n`, `\\r` and `\\\\` decoded, as systemd's autostart generator and GLib do (`sh\\s/tmp/x` runs /tmp/x). A
    value with any other escape is refused by both, and is left as it is."""
    out, index = [], 0
    while index < len(value):
        if value[index] != '\\':
            out.append(value[index])
            index += 1
            continue
        decoded = DESKTOP_ESCAPES.get(value[index + 1:index + 2])
        if decoded is None:
            return value
        out.append(decoded)
        index += 2
    return ''.join(out)


def _run_words(command, depth=0):
    """The programs and scripts a command line starts: each segment's first word, a script handed to an
    interpreter, and what an interpreter's ``-c`` runs."""
    segment, inputs, redirect = [], [], None
    for token in _tokens(command) + [';']:
        if redirect:
            if redirect == 'in':
                inputs.append(token)  # A file on standard input: a script, if a shell reads it.
            redirect = None
        elif token and set(token) <= set(';&|()<>`') and ('<' in token or '>' in token) and not set(token) & set('()`'):
            redirect = 'in' if '<' in token and '>' not in token else 'out'  # The next word is a file, not a command.
        elif token and set(token) <= set(';&|()<>`'):
            yield from _segment_words(segment, depth, inputs)
            segment, inputs = [], []
        else:
            segment.append(token)


def _launched(name, words):
    """(the words from the command a launcher runs, a command line it hands to a shell instead). Options are read
    as getopt reads them: `-n 5`, `-n5`, `-En 5`, `--adjustment 5`, `--adjustment=5`, up to `--` or the first
    word that is not an option."""
    with_argument, operand, command_lines = LAUNCHER_SYNTAX[name]
    pending = collections.deque(words)  # env -S puts its split words back in front, to be read again
    while pending and pending[0].startswith('-') and pending[0] != '-':
        word = pending.popleft()
        if word == '--':
            break
        if word.startswith('--'):
            option, attached, value = word.partition('=')
            if option in with_argument | command_lines and not attached:
                value = pending.popleft() if pending else ''
            if option in command_lines:
                pending.extendleft(reversed(_tokens(value)))  # env --split-string
            continue
        for position, letter in enumerate(word[1:], 2):
            if f'-{letter}' in OPTIONAL_ATTACHED.get(name, ()):
                break  # The rest of the cluster is its argument.
            if f'-{letter}' in with_argument | command_lines:
                value = word[position:]
                if not value:
                    value = pending.popleft() if pending else ''
                if f'-{letter}' in command_lines:
                    pending.extendleft(reversed(_tokens(value)))  # env -S
                break
    words, index = list(pending), 0
    if operand and index < len(words) and re.fullmatch(operand, words[index]):
        index += 1
    if name == 'flock' and index + 1 < len(words) and words[index] in ('-c', '--command'):
        return [], words[index + 1]  # flock FILE -c 'command line'
    return words[index:], None


def _segment_words(words, depth, inputs=()):
    while words:
        name = os.path.basename(words[0])
        if name in LAUNCHERS:
            if '/' in words[0]:
                yield words[0]  # /usr/bin/env, but also a launcher's name on a program in a temporary folder
            words, command_line = _launched(name, words[1:])
            if command_line is not None and depth < 2:
                yield from _run_words(command_line, depth + 1)
        elif (words[0] in ('{', '}', '!', 'then', 'do', 'else', 'if', 'while')
              or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', words[0]) or words[0].startswith('-')):
            words = words[1:]
        else:
            break
    if not words:
        return
    yield words[0]
    if os.path.basename(words[0]) == 'busybox' and len(words) > 1:
        words = words[1:]  # busybox APPLET [ARGS]: the applet is the program, as if run by its own name.
        yield words[0]
    if os.path.basename(words[0]) == 'find' and depth < 2:
        yield from _find_actions(words[1:], depth)
        return
    kind = _interpreter(os.path.basename(words[0]))
    if kind:
        yield from _script_words(kind, words[1:], depth, inputs)


def _find_actions(words, depth):
    """What find's -exec, -execdir, -ok and -okdir actions run: each a command of its own, up to `;` or `+`."""
    action, skip = None, 0
    for word in words + [';']:
        if skip:
            skip -= 1  # A test's operand: a pattern, name or number, not an action.
        elif action is not None:
            if word in (';', '+'):
                yield from _segment_words(action, depth + 1)
                action = None
            else:
                action.append(word)
        elif word in FIND_ACTIONS:
            action = []
        else:
            skip = FIND_OPERANDS.get(word, 1 if FIND_NEWER.fullmatch(word) else 0)


def _interpreter(name):
    for kind, pattern in INTERPRETER_KINDS:
        if pattern.fullmatch(name):
            return kind
    return None


def _script_words(kind, rest, depth, inputs):
    """What a shell or interpreter runs, read from its own options up to the script operand: what follows the
    script is the script's own arguments, whatever it looks like."""
    code_options, with_argument = INTERPRETER_OPTIONS[kind]
    skip, from_input = False, False
    for index, word in enumerate(rest):
        if skip:
            skip = False  # The argument of an option, not a script.
        elif re.fullmatch(code_options, word):
            # -c (or -ec, -lc) for a shell: its argument is a command line. -e for perl, -m for python: code or
            # a module, not a file.
            if kind == 'shell' and index + 1 < len(rest) and depth < 2:
                yield from _run_words(rest[index + 1], depth + 1)
            return
        elif word in with_argument:
            skip = True
        elif kind == 'shell' and re.fullmatch(r'-[A-Za-z]*s[A-Za-z]*', word):
            # sh -s: the script is read from the input. Options go on being read, so a later -c still wins
            # (`bash -s -c cmd` runs cmd), and the first word that is not one starts the input script's arguments.
            from_input = True
        elif from_input and word == '--':
            break  # What follows are the input script's arguments.
        elif word.startswith('-') or (kind == 'shell' and word.startswith('+')):
            continue
        elif from_input:
            break  # The first of the input script's own arguments.
        else:
            yield word  # The script; everything after it is its own arguments.
            return
    if inputs:
        yield inputs[0]  # sh < /tmp/script


def _signs(text, category, path):
    """Signs of an intruder's entry in what it runs, as {sign, line}."""
    found = []
    for number, command, plain in _commands(text, category, path):
        for word in _run_words(command):
            if not PLAIN_PATH.fullmatch(word):
                continue  # A pattern, a variable or a quoted fragment, not a program it runs.
            program = folded(word)  # `/usr/../tmp/x` runs from /tmp
            if program.startswith(TEMPORARY_FOLDERS):
                found.append(dict(sign='runs_from_temporary', line=number))
            elif any(path.startswith(SYSTEM_PREFIXES) and any(
                    part.startswith('.') and part not in ('.', '..') for part in path.split('/'))
                     for path in (word, program)):
                found.append(dict(sign='runs_from_hidden_folder', line=number))
        for sign, pattern in PATTERNS:
            if pattern.search(plain):
                found.append(dict(sign=sign, line=number))
    unique = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique[:MAX_SIGNS]


def _preload_libraries(data):
    """One sign for each line where glibc's loader finds a library to load (rootkit_check.preload_names)."""
    return [dict(sign='preload_library', line=number)
            for number in sorted({line for _, line in preload_names(data)})][:MAX_SIGNS]


# Where udev runs a program named without a path from: UDEVLIBEXECDIR.
UDEV_PROGRAMS = '/usr/lib/udev'
UDEV_KEY = re.compile(r'((?:[^\s={+!:-]|[+!:-](?!=))*)(?:\{([^}]*)\})?\s*(==|!=|\+=|-=|:=|=)\s*')


def _udev_keys(line):
    """(key, attribute, operator, value) for each key of a udev rule line, as udev's parse_line reads them, or
    None for a line udev ignores because a key or value cannot be read. A plain value ends at the first `"` not
    escaped as `\\"`; an `e"..."` value keeps its escapes here. A `\\` that ends the line, where it goes on with
    the next, is left out."""
    keys, at = [], 0
    line = line.rstrip(' \t\n\r').removesuffix('\\')
    while True:
        # Offsets into the line, not copies of what is left of it: a long line of many keys costs no more than one.
        while at < len(line) and line[at] in ' \t\n\r,':
            at += 1
        if at >= len(line):
            return keys
        match = UDEV_KEY.match(line, at)
        if not match:
            return None
        key, attribute, operator = match.groups()
        at = match.end()
        escaped = line.startswith('e"', at)
        at += escaped
        if not line.startswith('"', at):
            return None
        value, index = [], at + 1
        while index < len(line) and line[index] != '"':
            if line[index] == '\\' and index + 1 < len(line) and (escaped or line[index + 1] == '"'):
                value.append(line[index:index + 2] if escaped else '"')
                index += 2
                continue
            value.append(line[index])
            index += 1
        if index >= len(line):
            return None
        keys.append((key, attribute, operator, ''.join(value)))
        at = index + 1


def _udev_command(value):
    """A udev program's command line, with a program named without a path put where udev runs it from."""
    words = _tokens(value)
    if words and not words[0].startswith('/'):
        return f'{UDEV_PROGRAMS}/{value.lstrip()}'
    return value


SIGN_CATEGORIES = ('systemd', 'cron', 'at', 'autostart', 'shell_startup', 'init')


# Categories whose entries are services, jobs or startup files; the others are not something to disable.
DISABLE_CATEGORIES = ('systemd', 'cron', 'at', 'autostart', 'shell_startup', 'ssh', 'preload', 'sudoers', 'pam',
                      'init', 'module_config')


def why_not_disabled(category, location, *, root='/', home=None):
    """Why an entry cannot be disabled by moving it aside, or None. Only locations this watch covers qualify: those
    in LOCATIONS, and the files sshd_config's SSHD_SETTINGS name on the machine at ROOT, where ~/ is HOME."""
    if category not in DISABLE_CATEGORIES:
        return 'not a service, job or startup entry'
    parts = location.split('/')
    if any(part in ('', '.', '..') for part in parts[1:]) or not (location.startswith('/') or
                                                                  location.startswith('~/') or _owner(location)):
        return 'not a plain path'
    if not _covers(watched_now(), category, location) and not (
            category == 'ssh' and _configured_key_file(location, root, home or str(Path.home()))):
        return 'not a location the persistence watch covers'
    if os.path.basename(location).startswith('megalodon'):
        return "MEGALODON's own: disabling it would turn off a watch"
    return None


def _configured_key_file(location, root, home):
    """Whether sshd_config names LOCATION for some account (SSHD_SETTINGS): the files a check run as root records,
    keyed as it keys them, so only a file sshd reads or runs now, never any file in the same folder."""
    accounts = _accounts(root)
    keys = _key_files(root, home, accounts, other_homes(root, accounts, home), True, [], set())
    return any(key == location for _path, key, _value in keys)


def watched_now():
    """Every LOCATIONS pattern this version reads, as CATEGORY:PATTERN. A baseline records these and the key files
    sshd_config names (`snapshot`'s `watched`) as what it was taken over."""
    return sorted(f'{category}:{pattern}' for category, _t, _s, patterns in LOCATIONS for pattern in patterns)


def _covers(watched, category, location):
    """Whether a CATEGORY:PATTERN in WATCHED matches LOCATION. ~NAME/... is the same location in another account's
    home: it matches the pattern's ~/...."""
    parts = location.split('/')
    parts = ['~' if _owner(location) else parts[0], *parts[1:]]
    for item in watched:
        kind, _, pattern = item.partition(':')
        pieces = pattern.split('/')
        if kind == category and len(pieces) == len(parts) and \
                all(fnmatch.fnmatchcase(part, piece) for part, piece in zip(parts, pieces, strict=True)):
            return True
    return False


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _owner(location):
    """The account NAME of a ~NAME/... location, or None."""
    head, slash, _ = location.partition('/')
    if slash and head.startswith('~') and ACCOUNT_NAME.fullmatch(head[1:]):
        return head[1:]
    return None


def home_folder(home, root='/'):
    """Where an account's home is on this machine, or None when it is not a home to watch."""
    # normpath keeps a leading //, which is still /.
    plain = '/' + os.path.normpath(home).lstrip('/') if home.startswith('/') else None
    if plain is None or plain in NOT_HOMES or plain.startswith(tuple(f'{h}/' for h in NOT_HOMES[1:])):
        return None
    path = _expand(plain, root, '')
    return path if os.path.isdir(path) else None


def other_homes(root, accounts, own_home):
    """(name, folder) for every account whose home is a real folder other than this account's own, once each."""
    seen = {os.path.realpath(own_home)}
    found = []
    for name, account in sorted((accounts or {}).items(), key=lambda item: (item[1]['uid'], item[0])):
        if not ACCOUNT_NAME.fullmatch(name):
            continue
        folder = home_folder(account['home'], root)
        if folder is None or os.path.realpath(folder) in seen:
            continue
        seen.add(os.path.realpath(folder))
        found.append((name, folder))
        if len(found) >= MAX_HOMES:
            break
    return sorted(found)


def _expand(pattern, root, home):
    if pattern.startswith('~/'):
        return os.path.join(home, pattern[2:])
    return os.path.join(root, pattern.lstrip('/')) if root != '/' else pattern


def _display(path, root, home):
    """A stable key for a path: ~/... under the home folder, otherwise its system path."""
    if path == home or path.startswith(home.rstrip('/') + '/'):
        return '~/' + os.path.relpath(path, home)
    return '/' + os.path.relpath(path, root) if root != '/' else path


# The key type names sshd reads at the start of a key (OpenSSH 9.6: `ssh -Q key-sig`, and XMSS where it is built in),
# each with the type the key itself must hold. A signature name reads as its key's type: `rsa-sha2-512 AAAA...` is an
# RSA key that sshd lets in. A key of another type is skipped (`ssh-rsa` before an Ed25519 key).
SSH_KEY_TYPES = {name: name for name in (
    'ssh-ed25519', 'ssh-ed25519-cert-v01@openssh.com', 'sk-ssh-ed25519@openssh.com',
    'sk-ssh-ed25519-cert-v01@openssh.com', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp256-cert-v01@openssh.com',
    'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp384-cert-v01@openssh.com', 'ecdsa-sha2-nistp521',
    'ecdsa-sha2-nistp521-cert-v01@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com',
    'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com', 'ssh-dss', 'ssh-dss-cert-v01@openssh.com', 'ssh-rsa',
    'ssh-rsa-cert-v01@openssh.com', 'ssh-xmss@openssh.com', 'ssh-xmss-cert-v01@openssh.com')} | {
    'rsa-sha2-256': 'ssh-rsa', 'rsa-sha2-512': 'ssh-rsa',
    'rsa-sha2-256-cert-v01@openssh.com': 'ssh-rsa-cert-v01@openssh.com',
    'rsa-sha2-512-cert-v01@openssh.com': 'ssh-rsa-cert-v01@openssh.com',
    'webauthn-sk-ecdsa-sha2-nistp256@openssh.com': 'sk-ecdsa-sha2-nistp256@openssh.com'}
# Inside the key, OpenSSH also takes a short name in any case, where the name does not have to give the curve:
# `RSA`, `rsa` and `rsa-sha2-256` there are all `ssh-rsa`. `ECDSA` and the certificate short names are refused.
SSH_KEY_SHORT_NAMES = {b'rsa': 'ssh-rsa', b'dsa': 'ssh-dss', b'ed25519': 'ssh-ed25519',
                       b'ed25519-sk': 'sk-ssh-ed25519@openssh.com'}


# sshd splits a key line into words at spaces and tabs only. Its base64 decoder skips any other white space.
SSH_WORD_BREAK = re.compile(r'[ \t]+')
SSH_BASE64_SPACE = str.maketrans('', '', '\n\r\v\f')


def _ssh_key(text):
    """(type, blob, comment) when `text` begins with a key type sshd reads and a base64 key of that type, else None."""
    parts = [part for part in SSH_WORD_BREAK.split(text) if part]
    if len(parts) < 2 or parts[0] not in SSH_KEY_TYPES:
        return None
    try:
        blob = base64.b64decode(parts[1].translate(SSH_BASE64_SPACE), validate=True)
    except ValueError:
        return None
    held = blob[4:4 + int.from_bytes(blob[:4], 'big')]
    kind = SSH_KEY_TYPES.get(held.decode('latin-1')) or SSH_KEY_SHORT_NAMES.get(held.lower())
    return (parts[0], blob, ' '.join(parts[2:]).strip()) if kind == SSH_KEY_TYPES[parts[0]] else None


MAX_PRINCIPALS = 200


def _principals(data):
    """The names an AuthorizedPrincipalsFile lists, as sshd 9.6 reads it: a # ends a line, leading and trailing
    spaces and tabs are skipped, and a line with a space or tab inside has options first, so the name is what follows
    the last space (or, with none, the last tab)."""
    names = []
    for raw in data.decode('utf-8', 'replace').split('\n'):
        line = raw.split('\0', 1)[0].lstrip(' \t').split('#', 1)[0].rstrip(' \t')
        if not line:
            continue
        cut = line.rfind(' ') if ' ' in line else line.rfind('\t')
        names.append(_principal_identity(line[cut:].lstrip(' \t') if cut >= 0 else line))
    return names[:MAX_PRINCIPALS]


def _principal_identity(name):
    """NAME as recorded: in full up to 200 characters, else its first 80 and a digest of the whole, so two long names
    that share a start stay apart when a check compares them."""
    if len(name) <= 200:
        return name
    return f"{name[:80]}...sha256:{hashlib.sha256(name.encode('utf-8', 'surrogatepass')).hexdigest()[:16]}"


def _past_options(line):
    """The line after its options, as sshd skips them: up to the first space or tab outside double quotes, with
    `\\"` an escaped quote. A word inside a quoted option (`command="echo ssh-rsa AAAA"`) is never the key."""
    quoted, i = False, 0
    while i < len(line) and (quoted or line[i] not in ' \t'):
        if line[i] == '\\' and line[i + 1:i + 2] == '"':
            i += 1
        elif line[i] == '"':
            quoted = not quoted
        i += 1
    return line[i:]


def _ssh_keys(data):
    """(type, SHA256 fingerprint, comment) for each key line; options are not kept. A line is read as sshd reads it:
    a key, or else options and then a key. A line ends only at a newline, or for sshd at a NUL: a form feed or
    carriage return inside a quoted option does not end it."""
    keys = []
    for raw in data.decode('utf-8', 'replace').split('\n'):
        line = raw.split('\0', 1)[0].lstrip(' \t')
        if not line.strip() or line.lstrip().startswith('#'):
            # sshd skips a comment: a key commented out is not one, and putting it back adds it. Behind other white
            # space (a form feed), # is an unknown option to sshd, which then skips the line too.
            continue
        found = _ssh_key(line) or _ssh_key(_past_options(line))
        if found:
            kind, blob, comment = found
            fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
            keys.append(dict(type=kind, fingerprint='SHA256:' + fingerprint, comment=comment[:80]))
    return keys


# The sshd settings that name a file letting someone log in by key, read as OpenSSH 9.6 reads them. The default
# AuthorizedKeysFile (.ssh/authorized_keys and .ssh/authorized_keys2) is in LOCATIONS; a configured value adds the
# files it names. TrustedUserCAKeys lists CA keys whose certificates log in to any account the certificate names,
# AuthorizedPrincipalsFile the names a certificate must hold for one account, and AuthorizedKeysCommand and
# AuthorizedPrincipalsCommand are programs sshd runs to get either: their program file is watched. None of the
# others has a default.
SSHD_CONFIG = '/etc/ssh/sshd_config'
SSHD_DIR = '/etc/ssh'                           # where a relative Include is read from
SSHD_DEFAULT_KEY_FILES = ('.ssh/authorized_keys', '.ssh/authorized_keys2')
MAX_INCLUDE_DEPTH = 16                          # sshd's own limit
MAX_CONFIG_LINES = 20_000
SSHD_KEYWORD = re.compile(r'[ \t\r\n]*([^ \t\r\n="]*)[ \t\r\n]*=?[ \t\r\n]*(.*)')
# The tokens sshd replaces in AuthorizedKeysFile at login; literal text is a str.
HOME, NAME, UID = ('%', 'h'), ('%', 'u'), ('%', 'U')
TOKENS = {'h': HOME, 'u': NAME, 'U': UID}
KEY_FILE_VALUE = 'AuthorizedKeysFile'           # in `watched`: a value whose files were read for every account
# Each setting by sshd's lower-case keyword: its name, and how a value names files. `files` (AuthorizedKeysFile)
# takes every word; `file` the first, with the same tokens; `path` the first, with no tokens, and one not starting
# with / is from / (sshd makes it absolute from where it starts, / under systemd); `program` the first word, which
# must start with /, or sshd refuses to start: tokens are replaced only in the arguments after it.
SSHD_SETTINGS = {
    'authorizedkeysfile': (KEY_FILE_VALUE, 'files'),
    'trustedusercakeys': ('TrustedUserCAKeys', 'path'),
    'authorizedprincipalsfile': ('AuthorizedPrincipalsFile', 'file'),
    'authorizedkeyscommand': ('AuthorizedKeysCommand', 'program'),
    'authorizedprincipalscommand': ('AuthorizedPrincipalsCommand', 'program'),
}
SETTING_NAMES = frozenset(name for name, _ in SSHD_SETTINGS.values()) | {'SshdConfigFile'}
KEY_SETTINGS = frozenset((KEY_FILE_VALUE, 'TrustedUserCAKeys'))           # files read for keys


def _sshd_words(text):
    """A config line's arguments as sshd splits them: on spaces and tabs, with single or double quotes grouping, a
    backslash escaping a quote, a backslash or (unquoted) a space, and a word that begins with # ending the line.
    None for a quote left open: sshd refuses the line."""
    words, i = [], 0
    while i < len(text):
        if text[i] in ' \t':
            i += 1
            continue
        if text[i] == '#':
            break
        word, quote = [], None
        while i < len(text):
            char, after = text[i], text[i + 1:i + 2]
            if char == '\\' and after and (after in '\'"\\' or (quote is None and after == ' ')):
                word.append(after)
                i += 2
                continue
            if quote is None and char in ' \t':
                break
            if quote is None and char in '"\'':
                quote = char
            elif quote is not None and char == quote:
                quote = None
            else:
                word.append(char)
            i += 1
        if quote is not None:
            return None
        words.append(''.join(word))
    return words


def _sshd_key_settings(root):
    """sshd's AuthorizedKeysFile values, each a list of words: the one that applies outside Match blocks (the first
    line there, or sshd's default), then every one a Match block sets; and the config files that could not be read."""
    settings, unreadable = _sshd_settings(root)
    return settings[KEY_FILE_VALUE], unreadable


def _sshd_settings(root):
    """Each of SSHD_SETTINGS by name: a list of values, each a list of words, the one that applies outside Match
    blocks first (the first line there, or AuthorizedKeysFile's default; none for the others), then every one a
    Match block sets; and the config files that could not be read.

    Included files are read where their Include line is, in name order, as sshd reads them. A Match block ends at the
    next Match line or at the end of the file it is in. sshd applies the first value of the blocks that match a
    connection over the one outside them, Match all's too: every block's value is watched.

    Every settings file an sshd on this machine is started with (`_sshd_configs`) is read the same way, each as its
    own sshd reads it, and their values are put together."""
    merged = {name: [] for name, _ in SSHD_SETTINGS.values()}
    unreadable = []
    for config in _sshd_configs(root):
        for name, values in _sshd_config_settings(root, config, unreadable).items():
            merged[name] += [value for value in values if value not in merged[name]]
    return merged, unreadable


def _sshd_config_settings(root, config, unreadable):
    """SSHD_SETTINGS by name, as the sshd started with the settings file CONFIG reads them."""
    found = {name: dict(outside=None, inside=[]) for name, _ in SSHD_SETTINGS.values()}

    def system_path(path):
        return '/' + os.path.relpath(path, root) if root != '/' else path

    def read(path, inside, depth):
        machine = _expand(path, root, '')
        if os.path.isdir(machine):
            return
        try:
            text = Path(machine).read_text(encoding='utf-8', errors='replace')
        except FileNotFoundError:
            return
        except OSError:
            unreadable.append(path)
            return
        here = inside                           # an included file starts in the Match state of its Include line
        for raw in text.splitlines()[:MAX_CONFIG_LINES]:
            keyword, rest = SSHD_KEYWORD.match(raw).groups()
            keyword = keyword.lower()
            if not keyword or keyword.startswith('#'):
                continue
            words = _sshd_words(rest.rstrip())
            if words is None:
                continue
            if keyword == 'match':
                # A Match all block is one too: its value applies over the one outside any block. In an included
                # file inside a Match block, it applies only where that block does.
                here = True
            elif keyword == 'include' and depth < MAX_INCLUDE_DEPTH:
                for word in words:
                    if not word or word.startswith('~'):
                        continue
                    pattern = word if word.startswith('/') else f'{SSHD_DIR}/{word}'
                    for match in sorted(glob.glob(_expand(pattern, root, '')))[:MAX_MATCHES]:
                        read(system_path(match), here, depth + 1)
            elif keyword in SSHD_SETTINGS and words:
                name, kind = SSHD_SETTINGS[keyword]
                if kind != 'files':
                    # One word: sshd refuses to start on a line with more, or on a program not starting with /.
                    if (len(words) > 1 and kind != 'program') or (kind == 'program' and not words[0].startswith('/')
                                                                  and words[0].lower() != 'none'):
                        continue
                    words = words[:1]
                if here:
                    found[name]['inside'].append(words)
                elif found[name]['outside'] is None:
                    found[name]['outside'] = words

    read(config, False, 0)
    found[KEY_FILE_VALUE]['outside'] = found[KEY_FILE_VALUE]['outside'] or list(SSHD_DEFAULT_KEY_FILES)
    return {name: [*([item['outside']] if item['outside'] else []), *item['inside']] for name, item in found.items()}


# Where an sshd is told to read another settings file with -f: the command line of each sshd running as root (as its
# listener shows it: `sshd: /usr/sbin/sshd -D -f FILE [listener] ...`), the options files Debian's and Red Hat's
# units pass it, and the units' own ExecStart lines. With -f, that sshd reads FILE instead of SSHD_CONFIG.
SSHD_PROCESS_UID = 0
SSHD_OPTION_FILES = (('/etc/default/ssh', 'SSHD_OPTS'), ('/etc/sysconfig/sshd', 'OPTIONS'))
SSHD_UNITS = ('/etc/systemd/system/ssh.service', '/etc/systemd/system/sshd.service',
              '/etc/systemd/system/ssh.service.d/*.conf', '/etc/systemd/system/sshd.service.d/*.conf',
              '/etc/systemd/system/ssh@.service', '/etc/systemd/system/sshd@.service',
              '/usr/lib/systemd/system/ssh.service', '/usr/lib/systemd/system/sshd.service',
              '/usr/lib/systemd/system/ssh@.service', '/usr/lib/systemd/system/sshd@.service',
              '/lib/systemd/system/ssh.service', '/lib/systemd/system/sshd.service')
MAX_PROCESSES = 100_000
SSHD_CONFIG_SETTING = 'SshdConfigFile'           # in `watched` and key_files: a settings file given with -f


def _config_option(words):
    """The settings files `-f FILE` or `-fFILE` names in one sshd command line, as sshd's getopt reads it."""
    found = []
    for index, word in enumerate(words):
        if word == '-f' and index + 1 < len(words):
            found.append(words[index + 1])
        elif word.startswith('-f') and len(word) > 2:
            found.append(word[2:])
    return found


def _sshd_configs(root):
    """Every settings file an sshd here reads: SSHD_CONFIG, then each other one given with -f, from / when not
    starting with / (where sshd starts). A process counts only if it runs as SSHD_PROCESS_UID and is sshd, so no other
    account can add a file the watch treats as sshd's."""
    named = []
    proc = _expand('/proc', root, '')
    try:
        pids = sorted(name for name in os.listdir(proc) if name.isdigit())[:MAX_PROCESSES]
    except OSError:
        pids = []
    for pid in pids:
        try:
            if os.stat(os.path.join(proc, pid)).st_uid != SSHD_PROCESS_UID:
                continue
            raw = Path(proc, pid, 'cmdline').read_bytes()[:65536]
        except OSError:
            continue
        try:
            exe = os.readlink(os.path.join(proc, pid, 'exe'))
        except OSError:
            exe = None
        if exe is not None and os.path.basename(exe.removesuffix(' (deleted)')) != 'sshd':
            continue
        text = raw.decode('utf-8', 'replace')
        if text.startswith('sshd: '):            # the listener's title: the command line after `sshd: `
            words = text[len('sshd: '):].split('\0', 1)[0].split(' [listener]', 1)[0].split()
        else:
            words = [word for word in text.split('\0') if word]
        if words and os.path.basename(words[0]) == 'sshd':
            named += _config_option(words[1:])
    for path, variable in SSHD_OPTION_FILES:
        try:
            text = Path(_expand(path, root, '')).read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        for line in text.splitlines()[:MAX_CONFIG_LINES]:
            name, equals, value = line.strip().partition('=')
            if equals and name.strip() == variable:
                # The unit passes it unquoted ($SSHD_OPTS), so its value is split into words again.
                named += _config_option([word for part in _shell_split(value) for word in part.split()])
    for pattern in SSHD_UNITS:
        for unit in sorted(glob.glob(_expand(pattern, root, '')))[:MAX_MATCHES]:
            try:
                text = Path(unit).read_text(encoding='utf-8', errors='replace')
            except OSError:
                continue
            for _number, line in _unit_lines(text):
                key, equals, value = line.partition('=')
                words = _shell_split(value) if equals and key.strip() in ('ExecStart', 'ExecStartPre') else []
                words = [word.lstrip('-@:+!') if index == 0 else word for index, word in enumerate(words)]
                if words and os.path.basename(words[0]) == 'sshd':
                    named += _config_option(words[1:])
    configs = [SSHD_CONFIG]
    for word in named:
        path = '/' + os.path.normpath(word).lstrip('/') if word else ''
        if path and path not in configs and len(configs) <= MAX_INCLUDE_DEPTH:
            configs.append(path)
    return configs


def _shell_split(text):
    try:
        return shlex.split(text, comments=True)
    except ValueError:
        return text.split()


def _key_file_templates(words, accounts, kind='files'):
    """The files one AuthorizedKeysFile value names, as sshd opens them at login: each a tuple of literal text and
    the tokens HOME, NAME (the account's) and UID. ``none`` names no file. ``~`` and ``~NAME``
    are replaced when sshd reads its config, by root's home and NAME's; sshd refuses to start on an unknown NAME. Any
    other % token fails the login there, so neither it nor the files after it are ever read.

    For a setting of KIND ``path`` or ``program`` (SSHD_SETTINGS), a value is one fixed path: a % is itself."""
    homes = {name: account['home'] for name, account in (accounts or {}).items()}
    root_home = next((account['home'] for account in (accounts or {}).values() if account['uid'] == 0), None)
    templates = []
    for value in words:
        if not value or value.lower() == 'none':
            continue
        word = value
        if kind == 'program':
            templates.append((word, (word,)))   # sshd checks it starts with / before anything is replaced
            continue
        if value.startswith('~'):
            name, slash, rest = value[1:].partition('/')
            home = homes.get(name) if name else root_home
            if home is None:
                continue
            word = home.rstrip('/') + '/' + rest if slash or not name else home
        if kind == 'path':
            templates.append((word, ('/' + word.lstrip('/'),)))
            continue
        parts, literal, i = [], '', 0
        while i < len(word):
            if word[i] != '%':
                literal += word[i]
            elif word[i + 1:i + 2] == '%':
                literal += '%'
                i += 1
            elif word[i + 1:i + 2] in TOKENS:
                parts += [literal, TOKENS[word[i + 1]]] if literal else [TOKENS[word[i + 1]]]
                literal = ''
                i += 1
            else:
                return templates
            i += 1
        templates.append((word, tuple(parts + [literal] if literal else parts)))
    return templates


def _key_file_path(template, name, uid, home):
    """The system path sshd opens for one account: a path not starting with / is in the home."""
    text = ''.join(home if part == HOME else name if part == NAME else str(uid) if part == UID else part
                   for part in template)
    if not text.startswith('/'):
        text = home.rstrip('/') + '/' + text
    return '/' + os.path.normpath(text).lstrip('/')


def _read_and_hash(fd):
    """(the first MAX_FILE_BYTES, the sha256 of up to MAX_HASH_BYTES, how many bytes were hashed)."""
    data, digest = bytearray(), hashlib.sha256()
    while len(data) < MAX_FILE_BYTES and (chunk := os.read(fd, MAX_FILE_BYTES - len(data))):
        data += chunk
    digest.update(data)
    hashed = len(data)
    while hashed < MAX_HASH_BYTES and (chunk := os.read(fd, min(1 << 20, MAX_HASH_BYTES - hashed))):
        digest.update(chunk)
        hashed += len(chunk)
    return bytes(data), digest, hashed


def _describe(path, category, shown=None, keys=False, principals=False):
    """Metadata for one path, never following links; None if absent; 'unreadable' if not readable.

    ``shown`` is the path as reports show it (``/etc/cron.d/job``), which decides how a file is read for signs.
    With ``keys``, an SSH file is read for keys whatever its name: sshd's AuthorizedKeysFile can name any file. With
    ``principals``, it is read as an AuthorizedPrincipalsFile."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return 'unreadable'
    entry = dict(mode=oct(stat.S_IMODE(info.st_mode)), uid=info.st_uid)
    if stat.S_ISLNK(info.st_mode):
        try:
            entry.update(kind='link', target=os.readlink(path)[:1024])
        except OSError:
            return 'unreadable'
        # Where the link leads: a relative target (`../../../tmp/x.service`) from the link's own folder, as the
        # system sees it (a home's key, ~/..., is not a folder).
        folder = os.path.dirname(shown if shown and shown.startswith('/') else path)
        leads = folded(os.path.join(folder, entry['target']))
        if category in SIGN_CATEGORIES and leads.startswith(TEMPORARY_FOLDERS):
            entry['signs'] = [dict(sign='runs_from_temporary', line=0)]
        return entry
    if stat.S_ISDIR(info.st_mode):
        return None  # Folders are covered by the patterns that list their files.
    if not stat.S_ISREG(info.st_mode):
        entry.update(kind='special')
        return entry
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except PermissionError:
        return 'unreadable'
    except OSError:
        return None
    try:
        data, digest, hashed = _read_and_hash(fd)
    finally:
        os.close(fd)
    entry.update(kind='file', size=info.st_size, sha256=digest.hexdigest(),
                 lines=data.count(b'\n') + (1 if data and not data.endswith(b'\n') else 0))
    if hashed > len(data) or info.st_size > len(data):
        # Signs and keys were read from the start only (ARTEX #1605: a cut read must not look clean). Counted, so
        # the check lists a gap; a file larger still is compared by its size too.
        entry['unread_bytes'] = max(hashed, info.st_size) - len(data)
        if info.st_size > hashed:
            entry['unhashed_bytes'] = info.st_size - hashed
    if category == 'ssh' and (keys or os.path.basename(path).startswith('authorized_keys')):
        entry['keys'] = _ssh_keys(data)
    if category == 'ssh' and principals:
        entry['principals'] = _principals(data)
    text = data.decode('utf-8', 'replace')
    if category in SIGN_CATEGORIES or (category == 'ssh' and os.path.basename(path) in ('rc', 'sshrc')):
        signs = _signs(text, category, shown or path)
    elif category == 'preload' and os.path.basename(path) == 'ld.so.preload':
        signs = _preload_libraries(data)
    else:
        signs = []
    if signs:
        entry['signs'] = signs
    if category == 'systemd' and (snap := _snap_mount(path, shown or path, text, info)):
        entry['snap'] = snap
    return entry


# The keys snapd writes in the mount unit of each snap revision, and nothing else: a mount unit runs no program.
SNAP_MOUNT_KEYS = {'Description', 'After', 'Before', 'What', 'Where', 'Type', 'Options', 'LazyUnmount', 'WantedBy',
                   'X-Snappy', 'X-SnapdOrigin'}
SNAP_UNIT_FOLDER = '/etc/systemd/system/'
SNAP_OWNER = 0   # snapd runs as root
SNAP_NAME = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?(?:_[a-z0-9]{1,10})?')


def _unit_escape(where):
    """systemd's name for the mount unit of a folder: /snap/my-app/12 is snap-my\\x2dapp-12.mount."""
    return ''.join(c if c.isalnum() or c in ':_.' else '-' if c == '/' else f'\\x{ord(c):02x}'
                   for c in where.strip('/')) + '.mount'


def _snap_mount(path, shown, text, info):
    """'NAME revision REV' for a unit that is exactly a snap revision's mount as snapd writes it (root's, of
    /var/lib/snapd/snaps/NAME_REV.snap, which exists, read-only at /snap/NAME/REV, named for that folder); else None.
    A snap refresh swaps these for every snap it updates."""
    if (not shown.startswith(SNAP_UNIT_FOLDER) or not shown.endswith('.mount') or info.st_uid != SNAP_OWNER
            or info.st_mode & 0o022):
        return None
    values = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', ';', '[')):
            continue
        name, sep, value = line.partition('=')
        if not sep or name.strip() not in SNAP_MOUNT_KEYS:
            return None
        values.setdefault(name.strip(), []).append(value.strip())
    what, where, kind = (values.get(k, [''])[-1] for k in ('What', 'Where', 'Type'))
    match = re.fullmatch(r'/snap/([^/]+)/([^/]+)', where)
    options = set(values.get('Options', [''])[-1].split(','))
    if (not match or not SNAP_NAME.fullmatch(match[1]) or not re.fullmatch(r'x?[0-9]{1,12}', match[2])
            or what != f'/var/lib/snapd/snaps/{match[1]}_{match[2]}.snap' or kind != 'squashfs' or 'ro' not in options
            or os.path.basename(shown) != _unit_escape(where)):
        return None
    root = path[:-len(shown)] if path.endswith(shown) else ''
    return f'{match[1]} revision {match[2]}' if os.path.isfile(root + what) else None


_C_SPACE = ' \t\n\v\f\r'
_NSS_NUMBER = re.compile(r'[ \t\n\v\f\r]*([+-]?)([0-9]+)')


def _nss_number(field):
    """A user or group ID as glibc's files backend reads it (base 10), or None where it rejects the line: blanks and
    a sign may come first, any number of leading zeros, and nothing may follow the digits in the field. glibc 2.39
    rejects an ID past 4294967295 and a negative one other than -0."""
    match = _NSS_NUMBER.fullmatch(field)
    if not match:
        return None
    digits = match.group(2).lstrip('0') or '0'
    if len(digits) > 10:  # past 32 bits, and maybe too long for int() to read
        return None
    value = int(digits)
    return None if value > 0xffffffff or (match.group(1) == '-' and value) else value


def _accounts(root):
    """{name: account} from /etc/passwd as glibc's files backend reads it, the reader behind su, sshd and login.

    A line ends at a line feed only, and a C string at a NUL. White space before it is dropped, and an empty or `#`
    line is skipped. Four fields are enough (`name:password:uid:gid`): the ones missing are empty, and the shell is
    the rest of the line. `extra::0:0::/root` is a UID 0 account that su enters with no password. A line whose IDs
    glibc rejects is skipped, and a lookup by name finds the first line with that name."""
    try:
        text = Path(_expand('/etc/passwd', root, '')).read_text(encoding='utf-8', errors='replace')
    except OSError:
        return None
    accounts = {}
    for read in text.split('\n')[:MAX_ENTRIES]:
        line = read.split('\0', 1)[0].lstrip(_C_SPACE)
        parts = line.split(':', 6)
        if len(parts) < 4 or not parts[0] or line.startswith(('#', '+', '-')) or parts[0] in accounts:
            continue
        uid, gid = _nss_number(parts[2]), _nss_number(parts[3])
        if uid is not None and gid is not None:
            parts += [''] * (7 - len(parts))
            accounts[parts[0]] = dict(uid=uid, gid=gid, home=parts[5][:256], shell=parts[6][:256])
    return accounts


def _modules(root):
    try:
        text = Path(_expand('/proc/modules', root, '')).read_text(encoding='ascii', errors='replace')
    except OSError:
        return None
    return sorted({line.split()[0] for line in text.splitlines() if line.split()})[:MAX_ENTRIES]


# A kernel names each module's taint in /sys/module/NAME/taint: O out of tree, E unsigned, F loaded by force,
# P proprietary. Empty is a module built with the kernel that passed its signature check, where the kernel checks them.
SUSPECT_TAINTS = set('OEFP')
TAINT_NAMES = dict(O='out of tree', E='unsigned', F='loaded by force', P='proprietary', C='staging driver')
MODULE_NAME = re.compile(r'[A-Za-z0-9_-]{1,64}')


def _module_taints(root, names):
    """{module: its taint letters ('' for none), or None where they cannot be read}, and whether this kernel checks
    module signatures: without that, an unsigned module claiming to be the kernel's own shows no taint."""
    signing = os.path.exists(_expand('/sys/module/module/parameters/sig_enforce', root, ''))
    taints = {}
    for name in names:
        try:
            text = (Path(_expand(f'/sys/module/{name}/taint', root, '')).read_text(encoding='ascii').strip()
                    if MODULE_NAME.fullmatch(name) else None)
        except (OSError, UnicodeDecodeError):
            text = None
        taints[name] = text if text is None or re.fullmatch(r'[A-Z]{0,26}', text) else None
    return taints, signing


def _setuid(root, directories):
    found, walked = {}, 0
    for directory in directories:
        top = _expand(directory, root, '')
        for folder, _dirs, files in os.walk(top, followlinks=False):
            for name in files:
                walked += 1
                if walked > MAX_SETUID_WALK:
                    return found, True
                path = os.path.join(folder, name)
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISREG(info.st_mode) and info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    described = _describe(path, 'setuid')
                    if isinstance(described, dict):
                        found[_display(path, root, '/nonexistent-home')] = described
    return found, False


def snapshot(*, root='/', home=None, setuid_dirs=SETUID_DIRS, all_homes=None):
    """The current state of every location, and the locations that could not be read.

    With `all_homes` (the default for root), each ~/ location is also read in every other account's home.
    """
    home = home or str(Path.home())
    all_homes = os.geteuid() == 0 if all_homes is None else all_homes
    entries, gaps = {}, []
    accounts = _accounts(root)
    if accounts is None:
        gaps.append(dict(category='account', location='/etc/passwd'))
    homes = other_homes(root, accounts, home) if all_homes else []

    def record(category, pattern, folder, prefix):
        expanded = _expand(pattern, root, folder)
        parent = os.path.dirname(expanded)
        shown = prefix + pattern[2:] if prefix else pattern
        if any(ch in expanded for ch in '*?[') and os.path.isdir(parent) and not os.access(parent, os.R_OK | os.X_OK):
            gaps.append(dict(category=category, location=shown))
            return
        matches = glob.glob(expanded) if any(ch in expanded for ch in '*?[') else [expanded]
        if len(matches) > MAX_MATCHES:
            # What sorts after the limit is not read: a gap, so an entry added there is not passed over unseen.
            gaps.append(dict(category=category, location=shown,
                             reason=f'{len(matches)} entries; only the first {MAX_MATCHES} by name were read'))
        for path in sorted(matches)[:MAX_MATCHES]:
            described = _describe(path, category, _display(path, root, folder))
            if described is None:
                continue
            key = _display(path, root, folder)
            if prefix and key.startswith('~/'):
                key = prefix + key[2:]
            if described == 'unreadable':
                gaps.append(dict(category=category, location=key))
                continue
            entries[f'{category}:{key}'] = dict(described, category=category)
            if described.get('unread_bytes'):
                gaps.append(dict(category=category, location=key, reason=(
                    f'only the first {MAX_FILE_BYTES >> 20} MiB was read for signs; '
                    f'{described["unread_bytes"]} bytes after it were not')))
            if len(entries) > MAX_ENTRIES:
                raise PersistenceError('too many persistence entries to record')

    for category, _, _, patterns in LOCATIONS:
        for pattern in patterns:
            record(category, pattern, home, None)
            if pattern.startswith('~/'):
                for name, folder in homes:
                    record(category, pattern, folder, f'~{name}/')
    watched, key_files = set(watched_now()), {}
    for path, key, value in _key_files(root, home, accounts, homes, all_homes, gaps, watched):
        if key in key_files:
            key_files[key].append(value)
            continue
        key_files[key] = [value]
        setting = value.partition(':')[0]
        described = _describe(path, 'ssh', key if key.startswith('/') else path, setting in KEY_SETTINGS,
                              setting == 'AuthorizedPrincipalsFile')
        if described == 'unreadable':
            gaps.append(dict(category='ssh', location=key))
        elif described is not None:
            entries[f'ssh:{key}'] = dict(described, category='ssh')
    if len(entries) > MAX_ENTRIES:
        raise PersistenceError('too many persistence entries to record')
    if not all_homes:
        gaps.append(dict(category='home', location="other accounts' homes: run as root to read them"))
    modules = _modules(root)
    if modules is None:
        gaps.append(dict(category='kernel_module', location='/proc/modules'))
    taints, signing = _module_taints(root, modules or [])
    setuid, truncated = _setuid(root, setuid_dirs)
    if truncated:
        gaps.append(dict(category='setuid', location='walk limit reached'))
    return dict(entries=entries, accounts=accounts or {}, modules=modules or [], module_taints=taints,
                module_signing=signing, setuid=setuid, gaps=gaps, watched=sorted(watched), key_files=key_files,
                all_homes=bool(all_homes), homes={name: accounts[name]['home'] for name, _ in homes})


def _key_files(root, home, accounts, homes, all_homes, gaps, watched):
    """(path on this machine, key, SETTING:VALUE) for each file a VALUE of one of SSHD_SETTINGS names, for this
    account and, with ``all_homes``, every other: each key as entries are keyed, ~/... or ~NAME/... for a file in a
    home. AuthorizedKeysFile's come first.

    Adds to ``watched`` exactly what was read: each file, and each value whose files were read for every account
    (SETTING:VALUE), so a file that value names later, as for an account created since, is added, while a file
    only another value names is new to the watch. Adds to ``gaps`` what could not be read."""
    settings, unreadable = _sshd_settings(root)
    for path in unreadable:
        gaps.append(dict(category='ssh', location=path, reason=(
            'AuthorizedKeysFile, TrustedUserCAKeys, AuthorizedPrincipalsFile and the key commands not read: '
            'only the default key files are watched')))
    accounts = accounts or {}
    own = next(((name, account['uid']) for name, account in accounts.items() if account['uid'] == os.geteuid()),
               None)
    named = sorted(((account['uid'], name) for name, account in accounts.items() if ACCOUNT_NAME.fullmatch(name)))
    # Each home folder read, by where it really is, with the key prefix and folder its entries are recorded under:
    # accounts that share a home share its prefix, but each has its own %u and %U.
    places = {os.path.realpath(folder): (f'~{name}/', folder) for name, folder in homes}
    places[os.path.realpath(home)] = ('~/', home)
    others = []
    for uid, name in (item for item in named if own is None or item[1] != own[0]):
        if len(others) >= MAX_HOMES:
            break
        folder = home_folder(accounts[name]['home'], root)
        prefix, folder = places.get(os.path.realpath(folder), (None, None)) if folder else (None, None)
        others.append((name, uid, accounts[name]['home'], folder, prefix))
    configured = ((setting, value, template) for setting, kind in SSHD_SETTINGS.values() for words in settings[setting]
                  for value, template in _key_file_templates(words, accounts, kind))
    for config in _sshd_configs(root)[1:]:      # the settings files themselves, as sshd_config is in LOCATIONS
        watched.add(f'{SSHD_CONFIG_SETTING}:{config}')
        watched.add('ssh:' + re.sub(r'([*?[])', r'[\1]', config))
        yield _expand(config, root, ''), config, f'{SSHD_CONFIG_SETTING}:{config}'
    for setting, value, template in configured:
        in_home = HOME in template or not (type(template[0]) is str and template[0].startswith('/'))
        for_each = in_home or NAME in template or UID in template
        # (name, uid, home as sshd sees it, the same folder on this machine, key prefix): this account first.
        targets = [(*(own or (None, None)), home, home, '~/')]
        if for_each and all_homes:
            # A file in the homes: each account's whose home is read. Otherwise every account's, with a home or not.
            targets += [target for target in others if target[3] or not in_home]
        elif for_each and not in_home:          # other homes are a gap of their own
            gaps.append(dict(category='ssh', location=value,
                             reason=f"{setting}: other accounts' files are read only as root"))
        if (all_homes or not for_each) and not (setting == KEY_FILE_VALUE and value in SSHD_DEFAULT_KEY_FILES):
            watched.add(f'{setting}:{value}')            # the default key files are in LOCATIONS
        seen = set()
        for name, uid, system_home, folder, prefix in targets:
            if name is None and (NAME in template or UID in template):
                gaps.append(dict(category='ssh', location=value, reason='the account running this check is not in '
                                                                         '/etc/passwd'))
                continue
            path = _key_file_path(template, name, uid, system_home)
            base = '/' + os.path.normpath(system_home).lstrip('/')
            if folder and base not in NOT_HOMES and (path == base or path.startswith(base.rstrip('/') + '/')):
                relative = os.path.relpath(path, base)
                found = (os.path.join(folder, relative), prefix + relative)
            else:
                found = (_expand(path, root, ''), path)
            if found[1] in seen:
                continue
            seen.add(found[1])
            location = '~/' + found[1].partition('/')[2] if _owner(found[1]) else found[1]
            watched.add('ssh:' + re.sub(r'([*?[])', r'[\1]', location))
            yield (*found, f'{setting}:{value}')


def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.persistence-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _read(path):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise PersistenceError(f'no persistence baseline at {path}; run megalodon persistence baseline') from None
    except OSError as exc:
        raise PersistenceError(f'persistence baseline {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PersistenceError(f'persistence baseline {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise PersistenceError('persistence baseline is too large')
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise PersistenceError('persistence baseline is not valid JSON') from None
    # Each part must have the type the comparison reads: a baseline changed by hand or by someone else is refused
    # with this message, not a traceback.
    if type(value) is not dict or value.get('schema') != SCHEMA or \
            any(type(value.get(key)) is not dict for key in ('entries', 'setuid', 'accounts')) or \
            type(value.get('modules')) is not list or not all(type(name) is str for name in value['modules']) or \
            not all(type(entry) is dict for entry in value['setuid'].values()) or \
            not all(type(entry) is dict and 'uid' in entry and type(entry.get('shell')) is str
                    for entry in value['accounts'].values()) or \
            not all(key.partition(':')[0] in SEVERITY and key.partition(':')[1] for key in value['entries']) or \
            not all(_entry_kept(entry) for entry in value['entries'].values()) or \
            ('watched' in value and (type(value['watched']) is not list or
                                     not all(type(item) is str for item in value['watched']))):
        raise PersistenceError('persistence baseline has an unsupported format')
    return value


def _entry_kept(entry):
    keys = entry.get('keys', []) if type(entry) is dict else None
    names = entry.get('principals', []) if type(entry) is dict else None
    return type(keys) is list and all(type(key) is dict and type(key.get('fingerprint')) is str for key in keys) \
        and type(names) is list and all(type(name) is str for name in names)


def _worst(signs):
    return max((SIGN_SEVERITY[item['sign']] for item in signs), key=RANK.__getitem__)


def suspicious(state):
    """Entries in a snapshot that carry signs of an intruder's, most severe first: what a baseline must not
    record as normal without saying so."""
    found = []
    for key, entry in state['entries'].items():
        if entry.get('signs'):
            category, location = key.split(':', 1)
            found.append(dict(category=category, location=location, technique=TECHNIQUES[category],
                              severity=_worst(entry['signs']), signs=entry['signs']))
    for name, account in state['accounts'].items():
        if account['uid'] == 0 and name != 'root':
            found.append(dict(category='account', location=name, technique=TECHNIQUES['account'],
                              severity='CRITICAL', signs=[dict(sign='second_uid_0', line=0)]))
    found.sort(key=lambda item: (-RANK[item['severity']], item['category'], item['location']))
    return found


SUSPICIOUS_NOTE = ('These entries carry signs of an intruder\'s: review each one before trusting the baseline. '
                   'Nothing was changed.')


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, **options):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise PersistenceError(f'{path} exists; use accept to record the reviewed state')
    state = snapshot(**options)
    # `watched`, from the snapshot, is every LOCATIONS pattern, and the key files and values sshd_config names.
    # `key_files`, which value named each key file, is only for comparing a check with this baseline.
    _write(path, dict(schema=SCHEMA, recorded_at=_now(), user=os.geteuid(), signs_reviewed=True,
                      **{k: v for k, v in state.items() if k != 'key_files'}))
    report = dict(schema=REPORT_SCHEMA, action='baseline', manifest=str(path), entries=len(state['entries']),
                  accounts=len(state['accounts']), modules=len(state['modules']), setuid=len(state['setuid']),
                  homes=sorted(state['homes']), gaps=state['gaps'], suspicious=suspicious(state))
    if report['suspicious']:
        report['note'] = SUSPICIOUS_NOTE
    return report


def scan(**options):
    """Entries with signs of an intruder's in the current state; no baseline is read or written."""
    state = snapshot(**options)
    found = suspicious(state)
    return dict(schema=REPORT_SCHEMA, action='scan', checked_at=_now(), entries=len(state['entries']),
                suspicious=found, gaps=state['gaps'], note=SUSPICIOUS_NOTE if found else 'Nothing was changed.')


def _finding(change, category, location, severity, detail=None):
    item = dict(change=change, category=category, location=location, technique=TECHNIQUES[category],
                severity=severity if change != 'removed' else 'LOW')
    if detail:
        item['detail'] = detail
    return item


def _compare_entry(key, old, new, entries=None):
    category, location = key.split(':', 1)
    severity = SEVERITY[category]
    if old is None:
        detail = {'kind': new.get('kind')}
        if new.get('keys'):
            detail['keys_added'] = new['keys'][:20]
        if new.get('principals'):
            detail['principals_added'] = new['principals'][:20]
        if new.get('kind') == 'link':
            detail['target'] = new['target']
        if new.get('signs'):
            detail['signs'] = new['signs']
            severity = max(severity, _worst(new['signs']), key=RANK.__getitem__)
        elif snap := _snap_entry(location, new, entries or {}):
            severity, detail['snap'] = 'LOW', snap
        return _finding('added', category, location, severity, detail)
    if new is None:
        return _finding('removed', category, location, severity)
    changes = {k: [old.get(k), new.get(k)] for k in ('kind', 'sha256', 'mode', 'uid', 'target') if old.get(k) != new.get(k)}
    if (old.get('unhashed_bytes') or new.get('unhashed_bytes')) and old.get('size') != new.get('size'):
        changes['size'] = [old.get('size'), new.get('size')]  # Past what was hashed, the size is what is known.
    if not changes:
        return None
    detail = dict(changed=sorted(changes))
    if 'sha256' in changes:
        detail['lines'] = [old.get('lines'), new.get('lines')]
    if 'mode' in changes or 'uid' in changes:
        detail.update({k: changes[k] for k in ('mode', 'uid') if k in changes})
    if 'target' in changes:
        detail['target'] = changes['target']
    if new.get('keys') is not None:
        before = {k['fingerprint'] for k in old.get('keys', [])}
        added = [k for k in new['keys'] if k['fingerprint'] not in before]
        if added:
            detail['keys_added'] = added[:20]
            severity = 'CRITICAL'
    if new.get('principals') is not None:
        # A name added lets a certificate holding it log in to that account, as a key added does.
        before = set(old.get('principals', []))
        # A baseline from before names were kept whole holds a longer name as its first 80 characters: such a name is
        # the same one, not an added one.
        legacy = {name for name in before if len(name) == 80}
        if added := [name for name in new['principals']
                     if name not in before and not (len(name) > 80 and name[:80] in legacy)]:
            detail['principals_added'] = added[:20]
            severity = 'CRITICAL'
    if new.get('signs'):
        detail['signs'] = new['signs']
        severity = max(severity, _worst(new['signs']), key=RANK.__getitem__)
    return _finding('changed', category, location, severity, detail)


def _snap_entry(location, entry, entries):
    """What a snap refresh adds: a snap revision's mount unit, or a link that enables one of those. A link counts only
    where its unit is one too, as recorded now: enabling any other mount unit named snap-… is not a snap refresh."""
    if entry.get('snap'):
        return f"{entry['snap']}: the mount unit snapd writes when it installs or refreshes a snap"
    target = entry.get('target', '') if entry.get('kind') == 'link' else ''
    if (location.startswith(SNAP_UNIT_FOLDER) and location.endswith('.wants/' + os.path.basename(target))
            and target.startswith(SNAP_UNIT_FOLDER) and target.count('/') == 4 and target.endswith('.mount')
            and (entries.get(f'systemd:{target}') or {}).get('snap')):
        return f"enables the mount unit of {entries[f'systemd:{target}']['snap']}"
    return None


def _interactive(shell):
    return bool(shell) and not os.path.basename(shell).startswith(_SHELLS_NOLOGIN)


def _in_other_home(key):
    return _owner(key.split(':', 1)[1]) is not None


def newly_watched(old, new):
    """Homes this check reads that the baseline was not taken over: a baseline from before every account's home was
    watched, or one taken without root. Their entries are listed, not reported as added."""
    if old.get('all_homes') is True or not new.get('all_homes'):
        return []
    found = {}
    for key, entry in new['entries'].items():
        name = _owner(key.split(':', 1)[1])
        if name is None:
            continue
        item = found.setdefault(name, dict(account=name, home=new.get('homes', {}).get(name), entries=0, keys=[]))
        item['entries'] += 1
        item['keys'] += [k['fingerprint'] for k in entry.get('keys', [])][:20]
    return [found[name] for name in sorted(found)]


def _unwatched_before(old, new):
    """Keys of entries in locations the baseline was not taken over: this version reads them, the baseline's did
    not, so they are new to the watch, not new to the machine."""
    watched = old.get('watched', LEGACY_WATCHED)
    # A key file is watched too where a value the baseline read every account's files for names it now: one created
    # since, as for an account added since, is added. A file only a value the baseline never read names is not.
    values = {item for item in watched if item.partition(':')[0] in SETTING_NAMES}
    named = new.get('key_files', {})
    return {key for key in set(new['entries']) - set(old['entries'])
            if not _covers(watched, *key.split(':', 1))
            and not (key.startswith('ssh:') and set(named.get(key.split(':', 1)[1], ())) & values)}


def newly_watched_entries(old, new):
    """Entries in locations the baseline was not taken over, listed, not reported as added: a baseline from before
    this version watched them could not have them. Signs of an intruder's are listed with them."""
    found = []
    for key in sorted(_unwatched_before(old, new) - {key for key in new['entries'] if _skip_home(old, new, key)}):
        category, location = key.split(':', 1)
        item = dict(category=category, location=location, technique=TECHNIQUES[category])
        if new['entries'][key].get('keys'):
            item['keys'] = [k['fingerprint'] for k in new['entries'][key]['keys']][:20]
        if new['entries'][key].get('signs'):
            item.update(severity=_worst(new['entries'][key]['signs']), signs=new['entries'][key]['signs'])
        found.append(item)
    return found


def _skip_home(old, new, key):
    """Other accounts' homes are compared only when both sides read them: without root they cannot be read (that
    is a gap, not a removal), and a baseline that never read them has nothing to compare with."""
    return (not new.get('all_homes') or old.get('all_homes') is not True) and _in_other_home(key)


def compare(old, new):
    findings = []
    keys = {key for key in set(old['entries']) | set(new['entries']) if not _skip_home(old, new, key)}
    keys -= _unwatched_before(old, new)
    for key in sorted(keys):
        item = _compare_entry(key, old['entries'].get(key), new['entries'].get(key), new['entries'])
        if item:
            findings.append(item)
    for path in sorted(set(old['setuid']) | set(new['setuid'])):
        before, after = old['setuid'].get(path), new['setuid'].get(path)
        if before is None:
            findings.append(_finding('added', 'setuid', path, 'HIGH', dict(mode=after['mode'], uid=after['uid'])))
        elif after is None:
            findings.append(_finding('removed', 'setuid', path, 'HIGH'))
        elif any(before.get(k) != after.get(k) for k in ('sha256', 'mode', 'uid')):
            # A new owner changes whose privileges a setuid program runs with.
            findings.append(_finding('changed', 'setuid', path, 'HIGH', {
                k: [before.get(k), after.get(k)] for k in ('mode', 'uid') if before.get(k) != after.get(k)}
                | ({'content': 'changed'} if before.get('sha256') != after.get('sha256') else {})))
    taints = new.get('module_taints') or {}
    for name in sorted(set(new['modules']) - set(old['modules'])):
        taint = taints.get(name)
        if taint is not None and not set(taint) & SUSPECT_TAINTS and new.get('module_signing'):
            # The kernel's own driver, signature-checked: loaded on demand, as when a phone or adapter is plugged in.
            findings.append(_finding('added', 'kernel_module', name, 'LOW', dict(
                taint=taint or 'none', note="built with this kernel and signature-checked, as drivers the kernel "
                                            "loads when a device is plugged in are")))
        elif 'module_taints' not in new:
            findings.append(_finding('added', 'kernel_module', name, 'HIGH'))
        else:
            detail = dict(taint='unreadable' if taint is None else taint or 'none')
            named = [TAINT_NAMES[letter] for letter in taint or '' if letter in TAINT_NAMES]
            if named:
                detail['note'] = ', '.join(named)
            if not new.get('module_signing'):
                detail['signing'] = 'this kernel does not check module signatures'
            findings.append(_finding('added', 'kernel_module', name, 'HIGH', detail))
    for name in sorted(set(old['accounts']) | set(new['accounts'])):
        before, after = old['accounts'].get(name), new['accounts'].get(name)
        if before is None:
            findings.append(_finding('added', 'account', name, 'CRITICAL' if after['uid'] == 0 else 'MEDIUM',
                                     dict(uid=after['uid'], shell=after['shell'])))
        elif after is None:
            findings.append(_finding('removed', 'account', name, 'MEDIUM'))
        elif before != after:
            severity = ('CRITICAL' if after['uid'] == 0 and before['uid'] != 0 else
                        'HIGH' if _interactive(after['shell']) and not _interactive(before['shell']) else 'MEDIUM')
            findings.append(_finding('changed', 'account', name, severity,
                                     {k: [before[k], after[k]] for k in before if before[k] != after.get(k)}))
    findings.sort(key=lambda item: (-RANK[item['severity']], item['category'], item['location']))
    return findings


def check(manifest=DEFAULT_MANIFEST, **options):
    old = _read(manifest)
    new = snapshot(**options)
    findings = compare(old, new)
    counts = {level: sum(1 for f in findings if f['severity'] == level) for level in RANK}
    report = dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()),
                  baseline_recorded_at=old.get('recorded_at'), checked_at=_now(), findings=findings,
                  severity_counts=counts, gaps=new['gaps'],
                  note='Review each change; accept records the reviewed state. Nothing was changed.')
    if not old.get('signs_reviewed'):
        # A baseline from before entries were read for signs: what it recorded was never reviewed for them.
        report['suspicious'] = suspicious(new)
        if report['suspicious']:
            report['note'] += (f' The baseline was taken before entries were read for signs of an intruder\'s; '
                               f'{len(report["suspicious"])} are listed under suspicious. Review them, then run accept.')
    watched = newly_watched(old, new)
    if watched:
        report['newly_watched'] = watched
        report['note'] = ('Review each change; accept records the reviewed state. Nothing was changed. '
                          f'{len(watched)} other accounts\' homes are read now but were not in the baseline: their '
                          'entries are listed under newly_watched, not compared. Review them, then run accept to '
                          'start watching them.')
    unwatched = newly_watched_entries(old, new)
    if unwatched:
        report['newly_watched_entries'] = unwatched
        # One with signs of an intruder's is suspicious as well, as an entry the baseline never reviewed is: the
        # check still exits 1 for it, and the security report shows it.
        listed = {(item['category'], item['location']) for item in report.get('suspicious', [])}
        signed = [item for item in unwatched if 'signs' in item and (item['category'], item['location']) not in listed]
        if signed:
            report['suspicious'] = sorted(report.get('suspicious', []) + signed, key=lambda item: (
                -RANK[item['severity']], item['category'], item['location']))
        report['note'] += (f' {len(unwatched)} entries are in locations this version watches and the baseline\'s did '
                           'not: they are listed under newly_watched_entries, not reported as added. Review them, '
                           'then run accept to start comparing them.')
    return report


def accept(manifest=DEFAULT_MANIFEST, **options):
    _read(manifest)  # Only an existing, private baseline can be replaced.
    return dict(baseline(manifest, replace=True, **options), action='accept')


SHELL_SPACE = ' \t\r\n'
SHELL_PUNCTUATION = ';&|()<>`'


def _shell_words(command):
    """Shell words and runs of separators, as shlex.shlex(command, posix=True, punctuation_chars=';&|()<>`') reads
    them with whitespace_split and no comments, but in time linear in the command's length: shlex adds to a word
    one character at a time, which costs time growing with the square of the word's length. Raises ValueError where
    shlex does: a quote not closed, or a backslash at the end."""
    words, word, state, escaped_from, at = [], [], ' ', ' ', 0
    while True:
        char = command[at] if at < len(command) else ''
        at += 1
        if state in '\'"':
            if not char:
                raise ValueError('No closing quotation')
            if char == state:
                state = 'a'
            elif char == '\\' and state == '"':
                escaped_from, state = '"', '\\'
            else:
                word.append(char)
            continue
        if state == '\\':
            if not char:
                raise ValueError('No escaped character')
            if escaped_from in '\'"' and char not in ('\\', escaped_from):
                word.append('\\')  # Inside "...", a backslash only escapes itself and the quote.
            word.append(char)
            state = escaped_from
            continue
        if state == ' ':
            if not char:
                return words
            if char in SHELL_SPACE:
                continue
            if char == '\\':
                escaped_from, state = 'a', '\\'
            elif char in SHELL_PUNCTUATION:
                word, state = [char], 'c'
            elif char in '\'"':
                state = char
            else:
                word, state = [char], 'a'
            continue
        # In a word (a) or a run of separators (c).
        if char and char not in SHELL_SPACE and (
                (state == 'c' and char in SHELL_PUNCTUATION) or (state == 'a' and char not in SHELL_PUNCTUATION)):
            if state == 'a' and char in '\'"':
                state = char
            elif state == 'a' and char == '\\':
                escaped_from, state = 'a', '\\'
            else:
                word.append(char)
            continue
        words.append(''.join(word))
        word = []
        if not char:
            return words
        if char not in SHELL_SPACE:
            at -= 1  # The character that ended the word starts the next one.
        state = ' '
