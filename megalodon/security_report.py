"""One security report for this machine, in plain language, with what you can do about each finding.

`megalodon report` reads what is already recorded, and runs no check itself:

* **each check's latest result**, kept by `megalodon CHECK check` (and so by
  the scheduled jobs) in ``~/.local/state/megalodon/results``;
* **incidents** the response engine correlated, with what it decided and what
  enforcement did, from its ledger and the enforcement journal;
* **how the protection is set up**: the scheduled jobs and whether the live
  watches run, alerts, the response and enforcement policies, the heartbeat,
  and the baselines still missing.

Each finding comes with what it means, how serious it is, when it was recorded
where the clock could not be trusted then, and the choices you have, each as the exact command: look closer, keep evidence, say it is
expected (accept or allow), contain it, or undo what was done. Nothing is
carried out by the report.

Everything a finding names (paths, programs, addresses, log lines) can be
chosen by an attacker. It is shown with control characters replaced, every
value in a command is shell-quoted, and the HTML page escapes everything.
"""
from __future__ import annotations

from datetime import datetime, timezone
import html
import os
from pathlib import Path
import re
import shlex

from . import results

SCHEMA = 'megalodon-security-report-v1'
DEFAULT_OUTPUT = '~/.local/state/megalodon/report.html'
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
FIXES_NAMED = 12          # waiting fixes named in the line that sums them up
SHOWN_PER_CHECK = 25
# Every kept finding, read only. Not the check's own command: that looks again and replaces what was kept, which
# for a watch is what it saw of things since gone.
ALL_FINDINGS = 'megalodon report --all'
CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩]')


# A file name that is not UTF-8 holds each byte UTF-8 cannot read as a surrogate (\udc80-\udcff); JSON read from
# elsewhere can hold any lone surrogate. UTF-8 can carry neither, so printing or writing the report stopped on them.
SURROGATE = re.compile('[\ud800-\udfff]')
NAME_BYTE = re.compile('[\udc80-\udcff]')


def _escaped(match):
    code = ord(match.group())
    return f'\\x{code - 0xdc00:02x}' if 0xdc80 <= code <= 0xdcff else f'\\u{code:04x}'


def clean(value, limit=300):
    """Text from a finding, safe to print: control and direction characters replaced, a byte of a name that is not
    UTF-8 shown as \\xNN (any other lone surrogate as \\uNNNN), length bounded."""
    text = SURROGATE.sub(_escaped, CONTROL.sub('?', str(value)))
    return text if len(text) <= limit else text[:limit - 1] + '…'


def _argument(value, limit=500):
    """A value as `megalodon review` passes it, with no shell: cleaned as for printing, except that a name that is
    not UTF-8 keeps its own bytes, so the command acts on that file. Any other lone surrogate names no file."""
    text = CONTROL.sub('?', str(value))
    text = SURROGATE.sub(lambda m: m.group() if NAME_BYTE.fullmatch(m.group()) else '?', text)
    return text if len(text) <= limit else text[:limit - 1] + '…'


def _quoted(value):
    """`value` for a shell. A name that is not UTF-8 is written as $'...' with each such byte as \\xNN, which bash,
    zsh and ksh read back as that byte (dash does not), so the command copied names the file itself."""
    text = _argument(value)
    if not NAME_BYTE.search(text):
        return shlex.quote(text)
    return "$'" + ''.join(f'\\x{ord(c) - 0xdc00:02x}' if NAME_BYTE.fullmatch(c) else '\\' + c if c in "\\'" else c
                          for c in text) + "'"


def count(number, noun):
    """'1 action', '2 actions'."""
    return f'{number} {noun}' + ('' if number == 1 else 's')


def command(*parts):
    """A command a person may copy: every value cleaned and shell-quoted."""
    return ' '.join(part if index < 2 and re.fullmatch(r'[a-z-]+', part) else _quoted(part)
                    for index, part in enumerate(parts))


# Gaps a run leaves at its own limits (files, folders, seconds), and gaps only root can close.
LIMIT_GAP = re.compile(r'^only part of |^more than \d|; only the first \d+ were read')
ROOT_GAP = re.compile(r'\b(as root|needs? root|without root)\b')


def _choice(kind, label, *parts, note=None):
    """One choice: the command shown (shell-quoted) and the same command as arguments, which `megalodon review`
    runs without a shell when you confirm it. A choice with no arguments is yours to adapt and run."""
    item = dict(choice=kind, label=label, command=command(*parts), argv=[_argument(part) for part in parts])
    if note:
        item['note'] = note
    return item


# What each check is for, how it runs, and how a finding is said to be expected. `live` checks run all the time
# and act at once; their findings also reach the incidents below.
CHECKS = {
    'persistence': dict(title='Things set to start by themselves', group='Break-ins and backdoors',
                        why='Services, timers, cron jobs, startup files, SSH keys and the like: how an intruder '
                            'comes back after a reboot.', accept=('persistence', 'accept')),
    'logins': dict(title='Unusual logins', group='Break-ins and backdoors',
                   why='Logins from new networks, with new keys, at unusual hours, or by accounts that should never '
                       'log in.', accept=('logins', 'learn'), accept_label='Learn the logins seen since as normal'),
    'credentials': dict(title='Passwords and keys being read', group='Break-ins and backdoors', live=True,
                        why='Programs other than the expected ones opening SSH keys, browser passwords, cloud tokens '
                            'and similar.'),
    'ancestry': dict(title='Services starting shells and tools', group='Break-ins and backdoors', live=True,
                     why='A web server or database starting a shell or a tool such as curl is how web shells and '
                         'exploited services look.'),
    'listeners': dict(title='Open network ports', group='Break-ins and backdoors', live=True,
                      why='New programs listening for connections, which is how backdoors wait for their owner.',
                      accept=('listeners', 'accept')),
    'egress': dict(title='Programs connecting out', group='Break-ins and backdoors', live=True,
                   why='Programs connecting out that never did, or running from temporary folders, as dropped tools '
                       'phoning home do.'),
    'rhythm': dict(title='Steady call-home rhythms', group='Break-ins and backdoors',
                   why='Outbound contacts that keep a steady rhythm, even with jitter, gaps or long sleeps, as '
                       'remote-control malware calling home does; and expected rhythms that went silent.'),
    'web-crashes': dict(title='Web server crashes', group='Break-ins and backdoors',
                        why='nginx and Apache workers that died on memory faults, one at a time or in bursts: what '
                            'failed exploit attempts against a memory bug leave in the error log.'),
    'malware': dict(title='Files that match malware signatures', group='Break-ins and backdoors', opt_in=True,
                    why='Files in the folders you chose that ClamAV or one of your YARA rules recognizes. The check '
                        'only tells you: it moves and deletes nothing.'),
    'webroot': dict(title='Web server files', group='Break-ins and backdoors', live=True,
                    why='Scripts and code dropped into the folders a web server serves: web shells.',
                    accept=('webroot', 'accept')),
    'containers': dict(title='Containers', group='Break-ins and backdoors',
                       why='Processes that left their container, and containers given access to the host.',
                       accept=('containers', 'accept')),
    'rootkit': dict(title='Hidden processes and files', group='Break-ins and backdoors',
                    why='Processes, files and modules hidden from the normal listings, as rootkits do.'),
    'ebpf': dict(title='Programs inside the kernel (eBPF)', group='Break-ins and backdoors',
                 why='Kernel programs that can hide processes or read traffic, as some rootkits use.',
                 accept=('ebpf', 'accept')),
    'devices': dict(title='New devices', group='Break-ins and backdoors', live=True,
                    why='USB keyboards, network adapters and other devices plugged in since the baseline.',
                    accept=('devices', 'accept')),
    'extensions': dict(title='Browser and editor extensions', group='Break-ins and backdoors', opt_in=True,
                       why='Browser or editor extensions added, or given new permissions by a silent update, since '
                           'the baseline you reviewed: code that runs with your sessions and files.',
                       accept=('extensions', 'accept')),
    'binaries': dict(title='System programs changed', group='Tampering and integrity',
                     why="Installed programs that no longer match their packages: trojaned tools.",
                     accept=('binaries', 'accept')),
    'logwatch': dict(title='Logs wiped or rewritten', group='Tampering and integrity',
                     why='Logs that were deleted, truncated or rewritten, as intruders do to cover their tracks.',
                     accept=('logwatch', 'accept')),
    'boot': dict(title='How the machine starts', group='Tampering and integrity',
                 why='Kernels, boot loaders and Secure Boot: changes that survive reinstalling programs.',
                 accept=('boot', 'accept')),
    'tpm': dict(title='What the firmware measured at boot', group='Tampering and integrity',
                why="The TPM's record of what started the machine, replayed and compared: firmware and bootloader "
                    "changes that file checks cannot see.", accept=('tpm', 'accept')),
    'trust': dict(title='Which certificates are trusted', group='Tampering and integrity',
                  why='A root certificate added to the system or a browser, or a program pointed at its own bundle or '
                      'told not to check certificates, lets whoever holds that root read and change HTTPS traffic.',
                  accept=('trust', 'accept')),
    'clock': dict(title='Whether the clock can be trusted', group='Tampering and integrity',
                  why='A clock that is not synchronized or that jumped makes every recorded time uncertain; setting '
                      'it back can make new activity look old.'),
    'packages': dict(title='Where software comes from', group='Tampering and integrity',
                     why='Package sources and signing keys: a changed one can install anything.',
                     accept=('packages', 'accept')),
    'tamper': dict(title='MEGALODON itself', group='Tampering and integrity',
                   why="MEGALODON's own code, schedule and settings, and whether its watches still run.",
                   accept=('tamper', 'accept')),
    'hardening': dict(title='Security settings weakened', group='Weak spots',
                      why='Protections turned off or loosened since the baseline.', accept=('hardening', 'accept')),
    'secrets': dict(title='Secrets left exposed', group='Weak spots',
                    why='Passwords, keys and tokens in files others or a web server can read.',
                    accept=('secrets', 'accept')),
    'vulns': dict(title='Updates waiting', group='Weak spots',
                  why='Security updates not installed yet, and programs still running code an update replaced.'),
    'doors': dict(title='Open doors: services with no password', group='Weak spots',
                  why='Notebook servers, container APIs, debuggers, databases and remote desktops that let anyone '
                      'in without a login.'),
    'assistants': dict(title='AI assistants steered from elsewhere', group='Weak spots',
                       why="ChatGPT's Codex, Claude, Gemini and Grok on this machine with a remote mode on: whoever "
                           'holds that assistant account can use this computer. Your own use looks the same.'),
    'access': dict(title='Who can become root', group='Weak spots',
                   why='Accounts with no password, and sudo rules that look narrow but hand over the whole machine. Every '
                       'way to root is listed under the check.'),
    'keys': dict(title='Keys that open this computer', group='Weak spots',
                 why='Which SSH keys can sign in, as whom, and when each was last used. Raised are keys that open root or '
                     'several accounts, and private keys with no passphrase.'),
    'assets': dict(title='Machines missing from your list', group='Weak spots', opt_in=True,
                   why='Your asset register compared with what is seen: sensors gone silent, machines nobody '
                       'answers for, and devices on nobody\'s list.'),
    'recovery': dict(title='Backup too old or restore too slow', group='Weak spots', opt_in=True,
                     why='The last verified backup and restore test compared with the targets you set: how much '
                         'work you accept losing, and how long a restore may take.'),
}
GROUPS = ('Break-ins and backdoors', 'Tampering and integrity', 'Weak spots')
STATUS_WORDS = dict(clean='clear', findings='to review', error='broken', never_run='not run', watching='watching')
assert set(CHECKS) == set(results.NAMES)

# Plain meanings for the checks whose modules do not keep one per rule.
EXTRA_MEANINGS = {
    'PERSISTENCE_ADDED': 'Something new was set to start by itself. Intruders do this to come back after a '
                         'reboot; so do software installs.',
    'PERSISTENCE_CHANGED': 'Something already set to start by itself was changed, for example to run another '
                           'program.',
    'PERSISTENCE_REMOVED': 'Something that started by itself was removed.',
    'PERSISTENCE_SUSPICIOUS': 'Something set to start by itself, or an account, carries signs of an intruder\'s. '
                              'It was already there when the baseline was taken, so it is not a change: review it.',
    'CHECK_REPORTED_SOMETHING': 'The check reported something this report cannot list. Run the check to see it.',
    'NEW_LISTENER': 'A program started listening for network connections.',
    'LISTENER_PROGRAM_CHANGED': 'A known port is now held by another program.',
    'LISTENER_EXPOSED': 'A listener that was reachable only from this machine is now reachable from the network.',
    'LISTENER_OPENED_AND_CLOSED': 'A port was opened and closed between checks, as a backdoor that takes one '
                                  'connection does.',
    'AI_SERVICE_EXPOSED': 'A local AI model or vector store server is reachable from every network, usually '
                          'without a password.',
    'ADB_EXPOSED': "Android's debug bridge is reachable from every network: whoever reaches it can run commands.",
    'LOG_DELETED': 'A log was deleted.', 'LOG_TRUNCATED': 'A log was cut short: lines were removed from its end.',
    'LOG_REWRITTEN': 'Lines in a log were changed or removed.', 'LOG_REPLACED': 'A log was replaced by another file.',
    'LOG_PERMISSIONS': "A log's owner or permissions changed.",
    'JOURNAL_FILE_DELETED': 'A system journal file was deleted.',
    'JOURNAL_ENTRIES_REMOVED': 'Entries were removed from the system journal.',
    'JOURNAL_ARCHIVE_CHANGED': 'An archived system journal file was changed.',
    'PACKAGE_MISMATCH': 'An installed program no longer matches its package: it may have been replaced.',
    'PACKAGE_RECORD_CHANGED': "The package manager's own record of a program changed.",
    'PROGRAM_ADDED': 'A program that no package installed appeared in a system folder.',
    'PROGRAM_CHANGED': 'A program that no package installed changed.',
    'PROGRAM_WRITABLE': 'A system program can be changed by accounts other than root.',
    'PACKAGE_FILE_MISSING': 'A file a package installed is missing.',
}


def _meaning(check, rule):
    if rule in EXTRA_MEANINGS:
        return EXTRA_MEANINGS[rule]
    module = _MODULES.get(check)
    if module is None:
        return None
    try:
        from importlib import import_module
        table = getattr(import_module(f'megalodon.{module}'), 'RULES', {})
    except ImportError:
        return None
    value = table.get(rule)
    if isinstance(value, str):
        return value
    if isinstance(value, (tuple, list)) and value and isinstance(value[-1], str):
        return value[-1]
    return None


_MODULES = dict(devices='device_watch', webroot='webroot_watch', ebpf='ebpf_watch', containers='container_watch',
                hardening='hardening_drift', packages='package_sources', secrets='exposed_secrets',
                vulns='vuln_check', doors='open_doors', boot='boot_integrity', rootkit='rootkit_check', logins='login_watch',
                egress='egress_watch', credentials='credential_watch', tamper='tamper', ancestry='process_ancestry',
                clock='clock_quality', tpm='measured_boot', rhythm='rhythm_check',
                trust='trust_store', assets='asset_register', recovery='recovery_objectives',
                malware='malware_check', assistants='ai_assistants', extensions='extension_watch', access='root_access',
                keys='login_keys',
                **{'web-crashes': 'web_crash_review'})


def readable(value, limit=300):
    """A finding's detail or gap, as words: a mapping becomes 'key: value' pairs, a list its items."""
    def words(item, depth=0):
        if isinstance(item, dict):
            if depth == 0 and 'category' in item and 'location' in item and len(item) <= 3:
                return f'{str(item["category"]).replace("_", " ")} at {item["location"]}'
            if 'sign' in item:
                where = f' (line {item["line"]})' if item.get('line') is not None else ''
                return str(item['sign']).replace('_', ' ') + where
            return '; '.join(f'{str(k).replace("_", " ")}: {words(v, depth + 1)}' for k, v in item.items()
                             if v not in (None, '', [], {}))
        if isinstance(item, (list, tuple)):
            return ', '.join(words(v, depth + 1) for v in item[:10])
        return str(item).replace('_', ' ') if depth and isinstance(item, str) and item.isidentifier() else str(item)
    return clean(words(value), limit)


def _rule(check, finding):
    if finding.get('rule_id'):
        return str(finding['rule_id'])
    if check == 'persistence' and finding.get('change'):
        return f'PERSISTENCE_{str(finding["change"]).upper()}'
    return 'FINDING'


def _where(finding):
    for key in ('location', 'path', 'subject', 'log', 'device', 'listener', 'program', 'account', 'address'):
        value = finding.get(key)
        if isinstance(value, (str, int)) and str(value):
            return str(value)
    evidence = finding.get('evidence')
    if isinstance(evidence, dict):
        for key in ('program', 'path', 'service'):
            value = evidence.get(key)
            if isinstance(value, dict):
                value = value.get('program')
            if isinstance(value, str) and value:
                return value
    return None


def _severity(value):
    value = str(value or '').upper()
    return value if value in RANK else 'MEDIUM'


def _choices(check, finding, rule, where):
    """What you can do about one finding, most useful first, each with the exact command."""
    info = CHECKS[check]
    serious = _severity(finding.get('severity')) in ('CRITICAL', 'HIGH')
    out = [_choice('look', 'See the full details', 'megalodon', check, 'check')]
    entity = _entity(check, finding, where)
    if entity:
        out.append(_choice('look', 'See everything recorded about it, in order',
                           'megalodon', 'timeline', 'show', '--entity', entity))
    if serious and info['group'] != 'Weak spots':
        out.append(_choice('evidence', 'Keep evidence before anything changes', 'sudo', 'megalodon', 'evidence',
                           'collect'))
    evidence = finding.get('evidence') if isinstance(finding.get('evidence'), dict) else {}
    program = finding.get('program') or evidence.get('program')
    if check == 'ancestry':
        # An application service is allowed as its runtime and what it runs, as the watch matches it.
        running = evidence.get('service') if isinstance(evidence.get('service'), dict) else {}
        service = running.get('allow_as') or running.get('program')
        if service and evidence.get('program'):
            out.append(_choice('expected', 'This service may start this program: allow it',
                               'megalodon', 'ancestry', 'allow', service, evidence['program']))
    elif check == 'egress' and rule == 'CREDENTIAL_THEN_UPLOAD' and program:
        from .credential_watch import allow_as
        out.append(_choice('expected', 'This program may read these and send them: allow it', 'megalodon',
                           'credentials', 'allow', allow_as(finding.get('reader') or program)))
    elif check == 'egress' and program:
        out.append(_choice('expected', 'This program may connect out: allow it', 'megalodon', 'egress', 'allow',
                           program))
    elif check == 'credentials' and program:
        from .credential_watch import allow_as
        allowed = allow_as(program)
        if allowed == program:
            out.append(_choice('expected', 'This program may read these: allow it', 'megalodon', 'credentials',
                               'allow', program))
        else:
            out.append(_choice('expected', 'This program may read these: allow it', 'megalodon', 'credentials',
                               'allow', allowed,
                               note='It runs its script from a new temporary folder each time, so * stands for '
                                    'that folder; the program and the file name must still match.'))
    elif check == 'vulns':
        label, fix = VULN_FIXES.get(rule, VULN_FIXES['SECURITY_UPDATES_PENDING'])
        out.append(dict(choice='fix', label=label, command=fix))       # yours to adapt: never run for you
    elif check == 'doors':
        label, fix = DOOR_SERVICE_FIXES.get(finding.get('service')) or DOOR_FIXES.get(rule, DOOR_FIXES['OPEN_CODE_RUNNER'])
        out.append(dict(choice='fix', label=label, command=fix))       # yours to adapt: never run for you
        door = f"{finding.get('service')}:{finding.get('port')}"
        out.append(_choice('expected', 'You keep this door open on purpose: allow it', 'megalodon', 'doors', 'allow',
                           door))
    elif check == 'assistants':
        if isinstance(finding.get('turn_off'), str):
            out.append(dict(choice='fix', label='If this is not your own use, turn it off', command=finding['turn_off']))
        if isinstance(finding.get('allow_as'), str):
            out.append(_choice('expected', 'You use this on purpose: allow it', 'megalodon', 'assistants', 'allow',
                               finding['allow_as']))
    elif check == 'access':
        if rule in ACCESS_FIXES:
            label, fix = ACCESS_FIXES[rule]
            out.append(dict(choice='fix', label=label, command=fix))       # yours to adapt: never run for you
        if isinstance(finding.get('allow_as'), str):
            out.append(_choice('expected', 'You intend this: mark it, and hear of it again only if it changes',
                               'megalodon', 'access', 'allow', finding['allow_as']))
    elif check == 'keys':
        if isinstance(finding.get('fix'), str):
            out.append(dict(choice='fix', label=clean(finding['fix'], 300), command=f'# {clean(finding.get("place"), 200)}'))
        if isinstance(finding.get('allow_as'), str):
            out.append(_choice('expected', 'You intend this: mark it, and hear of it again only if it changes',
                               'megalodon', 'keys', 'allow', finding['allow_as']))
    elif check == 'containers' and rule in CONTAINER_FIXES:
        # Reported on every check, whatever is accepted: only the fix clears it.
        label, fix = CONTAINER_FIXES[rule]
        out.append(dict(choice='fix', label=label, command=fix))       # yours to adapt: never run for you
    elif info.get('accept'):
        out.append(_choice('expected', info.get('accept_label', 'It was you: record things as they are now'),
                           'megalodon', *info['accept'],
                           note='This records every current change of this check as expected, not only this one.'))
    if check == 'malware' and rule == 'CLAMAV_SIGNATURE' and where:
        out.append(_choice('contain', 'Check this file again and let your response policy decide', 'megalodon',
                           'malware', 'check', where, '--respond',
                           note='The scheduled check never does this. The file is moved to quarantine only if you '
                                'turned enforcement on and listed that action and playbook.'))
    elif serious and check not in ('vulns', 'doors', 'hardening', 'secrets', 'assistants', 'access', 'keys'):
        out.append(_choice('contain', 'See what the response engine would do', 'megalodon', 'enforce', 'run',
                           '--dry-run',
                           note='Containment (pausing a process, blocking an address) is carried out only for the '
                                'actions and playbooks you list in ~/.config/megalodon/enforce.toml.'))
    return out


ACCESS_FIXES = {
    'EMPTY_PASSWORD': ('Give the account a password, or lock it', 'sudo passwd ACCOUNT   # or: sudo passwd --lock ACCOUNT'),
    'ROOT_BY_NARROW_RULE': ('Narrow or remove the rule; for editing one file, allow sudoedit FILE instead of an editor',
                            'sudo visudo   # or: sudo visudo -f /etc/sudoers.d/FILE, the file the details name'),
}

VULN_FIXES = {
    'VULNERABLE_EXPOSED_SERVICE': ('Install the waiting updates first: this service is reachable from the network',
                                   'sudo apt upgrade   # or: sudo dnf upgrade --security'),
    'EXPLOITED_CVE_PRESENT': ('Install this update now: attackers are known to use the flaw',
                              'sudo apt update && sudo apt upgrade'),
    'KNOWN_CVES_PRESENT': ('Install the waiting updates; the details name the most urgent CVEs first',
                           'sudo apt update && sudo apt upgrade'),
    'NOTICES_STALE': ('Fetch the current Ubuntu security notices (about 70 MB)', 'megalodon vulns notices update'),
    'SECURITY_UPDATES_PENDING': ('Install the waiting updates', 'sudo apt upgrade   # or: sudo dnf upgrade --security'),
    'FIX_NOT_RUNNING_EXPOSED': ('Restart the service it names, so the installed fix runs',
                                'sudo systemctl restart SERVICE   # the service the details name'),
    'FIX_NOT_RUNNING': ('Restart the program it names, so the installed fix runs',
                        'sudo systemctl restart SERVICE   # or restart the program'),
    'KERNEL_FIX_NOT_RUNNING': ('Restart the machine when you can: the fixed kernel is installed', 'sudo reboot'),
    'PACKAGE_LISTS_STALE': ('Refresh the package lists, so new fixes are known', 'sudo apt update   # or: sudo dnf makecache'),
}


# A service whose door closes its own way, whichever rule it was found under.
DOOR_SERVICE_FIXES = {
    'open_webui': ('Give it a login: start it again without WEBUI_AUTH=False, and without '
                   'WEBUI_AUTH_TRUSTED_EMAIL_HEADER unless a proxy in front of it sets that header; make its admin '
                   'account now, or change the password of admin@localhost (it is "admin" where the login was off); '
                   'and publish it on 127.0.0.1 only (HOST=127.0.0.1, or -p 127.0.0.1:3000:8080)',
                   'sudo docker inspect --format "{{range .Config.Env}}{{println .}}{{end}}" CONTAINER '
                   '| grep -E "^(WEBUI_AUTH|HOST)"   # then recreate it without them'),
}

DOOR_FIXES = {
    'OPEN_CODE_RUNNER': ('Close it now: stop the service, then start it again on 127.0.0.1 with a token or password',
                         'sudo ss -tlnp | grep :PORT   # find it, then: sudo systemctl stop SERVICE (or snap stop)'),
    'ROOT_CODE_RUNNER_LOCAL': ('Run it as your own account, or give it a token or password',
                               'sudo systemctl stop SERVICE   # then start it again without root'),
    'OPEN_DATA_STORE': ('Bind it to 127.0.0.1 and set a password (Redis: bind and requirepass)',
                        'sudoedit /etc/redis/redis.conf   # bind 127.0.0.1 ::1; requirepass ...'),
    'OPEN_REMOTE_DESKTOP': ('Set a password on the remote desktop, or stop it', 'vncpasswd   # then restart it'),
    'OPEN_MODEL_SERVER': ('Bind it to 127.0.0.1 (Ollama: OLLAMA_HOST=127.0.0.1)',
                          'sudo systemctl edit ollama   # Environment=OLLAMA_HOST=127.0.0.1'),
    'OPEN_DEV_SERVER': ('Keep it on this machine: start it without --host, or set server.host to "localhost" in '
                        'vite.config; to try it from a phone, give --host this machine\'s address for that session only',
                        'grep -n -- "--host" package.json   # in the project: remove it from the dev script'),
    'REMOTE_CONTROL_UNVERIFIED': ('Give the port a login: auth_tcp = "sasl" for TCP; for TLS, keep client certificates '
                                  'checked (tls_no_verify_certificate = 0). Or turn the port off: listen_tcp = 0 '
                                  '(a libvirt built without SASL, as some snaps are), or stop it',
                                  'sudo systemctl disable --now libvirtd-tcp.socket   # or libvirtd-tls.socket'),
}


CONTAINER_FIXES = {
    'DOCKER_PROFILE_CLASH': ('Keep one Docker: move your containers to the one you keep, then stop and disable the '
                             'other, so one daemon loads docker-default at boot',
                             'sudo snap stop --disable docker   # or: sudo systemctl disable --now docker.service '
                             'docker.socket'),
}


def _entity(check, finding, where):
    """The entity the response engine recorded this finding under, as `timeline show --entity` takes it."""
    if check == 'persistence' and finding.get('category') and finding.get('location'):
        return f'persistence:{finding["category"]}:{finding["location"]}'
    if not where:
        return None
    if re.fullmatch(r'[0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]+', where):
        return f'address:{where}'
    if where.startswith('/'):
        return f'file:{where}'
    return None


def _age(at, now):
    try:
        moment = datetime.strptime(at, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    # Keep a future time distinguishable from a result recorded just now.
    return (now - moment).total_seconds()


def _interval(check):
    from . import schedule
    job = next((j for j in schedule.JOBS if j.name == check), None)
    if job is None:
        return None
    if job.interval:
        return job.interval
    if job.cron and job.cron.startswith('*/'):
        return int(job.cron.split()[0][2:]) * 60
    return None


def _live_states(system, runner=None):
    """{live check: 'active', another systemd state, or 'installed' where systemd cannot be asked}, for the live
    watches the scheduler installed as services."""
    from . import schedule, tamper
    folder = schedule.unit_dir(system)
    units = {check: f'{schedule.PREFIX}{check}.service' for check, info in CHECKS.items() if info.get('live')}
    installed = {check: unit for check, unit in units.items() if (folder / unit).exists()}
    if not installed:
        return {}
    if runner is None and not schedule.has_systemd():
        return {check: 'installed' for check in installed}
    states = tamper.unit_states(list(installed.values()), system, runner=runner)
    return {check: states.get(unit, {}).get('active') or 'unknown' for check, unit in installed.items()}


def _applies(check, record):
    """An opt-in check is part of the report once its owner has written its file or it has a result; before that,
    not having it is a choice, not a gap."""
    from . import schedule
    if record is not None or not CHECKS[check].get('opt_in'):
        return True
    return not schedule.not_opted_in(next(j for j in schedule.JOBS if j.name == check))


def _run_as(system, check, *words):
    """A check's command as this account types it: with sudo when only root can run that check."""
    from . import schedule
    root_only = any(job.name == check and job.root_only for job in schedule.JOBS)
    return command(*(['sudo'] if root_only and not system else []), 'megalodon', check, *words)


def _clock_reader():
    """A function giving the clock quality at a recorded time, from the log `megalodon clock check` keeps, or None
    when there is no log that can be trusted. A time that cannot be read is 'unknown', never synchronized."""
    from . import clock_quality, timeline
    try:
        intervals = clock_quality.read_intervals()
    except (clock_quality.ClockError, OSError):
        intervals = None
    if intervals is None:
        return None
    label = clock_quality.labeller(intervals)

    def read(at):
        moment = timeline._parse(at) if isinstance(at, str) else None
        return label(moment.timestamp()) if moment else 'unknown'
    return read


def _recorded(times, clock):
    """{recorded_at, clock_quality} of a finding recorded at `times`: the time with the worst clock quality, so a
    finding seen both in a trusted and an uncertain period still says so. No quality when no log was kept."""
    if clock is None:
        return dict(recorded_at=_when(times[0]))
    from .clock_quality import WORST
    quality, at = min(((clock(t), t) for t in times), key=lambda pair: WORST.index(pair[0]))
    return dict(recorded_at=_when(at), clock_quality=quality)


def _when(at):
    return clean(at, 40) if isinstance(at, str) else None


def _clock_note(item):
    """The timeline's note on something whose recorded time is uncertain, or nothing."""
    from .timeline import _clock
    return _clock(item)


def _recorded_note(finding):
    """When a finding was recorded and why that time is uncertain; nothing where the clock was synchronized."""
    note = _clock_note(finding)
    return f'  recorded {finding.get("recorded_at") or "at an unreadable time"}{note}' if note else ''


def _check_view(check, record, now, live_state=None, system=True, shown=SHOWN_PER_CHECK, clock=None):
    info = CHECKS[check]
    view = dict(check=check, title=info['title'], group=info['group'], why=info['why'],
                live=bool(info.get('live')), findings=[], gaps=[])
    stopped = live_state is not None and live_state not in ('active', 'installed')
    if stopped:
        # Reported whatever the saved result holds: what an earlier check found still counts.
        view.update(problem=f'Its watch is installed but not running (systemd: {clean(live_state, 40)})',
                    next=command('sudo', 'systemctl', 'start', f'megalodon-{check}.service') if system
                    else command('systemctl', '--user', 'start', f'megalodon-{check}.service'))
    # What the listener or web-root watch saw since the last accept, kept beside the check's own result.
    seen = record.get('seen') if isinstance(record, dict) and isinstance(record.get('seen'), dict) else None
    if seen is not None and seen.get('error'):
        view['problem'] = f'What its watch saw cannot be read: {clean(seen["error"])}'
        seen = None
        if record.get('ran') is None and not record.get('error'):
            # Only the watch's log, and it cannot be trusted.
            view.update(status='error', status_text=view['problem'])
            return view
    if seen is not None and record.get('ran') is None:     # only the watch's log, or an untrusted result beside it
        # Only the watch's log, or a check result that cannot be trusted beside it: what the watch saw still counts.
        if record.get('error'):
            view['problem'] = f'Its last result cannot be trusted: {clean(record["error"])}'
        record = dict(check=check, at=seen.get('at'), ran=True, exit_code=0, findings=0,
                      result=dict(findings=[], gaps=[]), seen=seen, only_seen=True)
    if record is None and stopped:
        view.update(status='error', status_text=view['problem'])
        return view
    if record is None and live_state is not None:
        # The listener and web-root watches keep what they see as a result of their own (none yet, here); the others
        # pass it to the response engine, whose incidents follow.
        where = ('nothing seen since its last check or accept' if check in ('listeners', 'webroot')
                 else 'what it finds is in the incidents below')
        view.update(status='watching', status_text=f'Watching all the time; {where}'
                    if live_state == 'active' else 'Installed as a watch that runs all the time')
        return view
    if record is None:
        view.update(status='never_run', status_text='Has not run yet',
                    next=_run_as(system, check, 'check'))
        return view
    if record.get('error'):
        view.update(status='error', status_text=f'Its last result cannot be trusted: {clean(record["error"])}')
        return view
    view['last_run'] = record.get('at')
    if clock is not None:
        view['clock_quality'] = clock(record.get('at'))
    age = _age(record.get('at'), now)
    interval = _interval(check)
    result = record.get('result') if isinstance(record.get('result'), dict) else {}
    gaps = result.get('gaps') if isinstance(result.get('gaps'), list) else []
    view['gaps'] = [readable(g) for g in gaps[:10]]
    # A check may also name what it structurally never reads (its `coverage_scope`): shown so coverage stays honest,
    # but kept out of the stored `gaps` so it does not, on its own, make every run look incomplete.
    scope = result.get('coverage_scope') if isinstance(result.get('coverage_scope'), list) else []
    view['gaps'] += [readable(s) for s in scope[:10] if readable(s)]
    if check == 'vulns' and record.get('ran') and record.get('exit_code') in (0, 1):
        _fixes(view, result.get('fixes'), shown)
        gaps = view['gaps']
    if check == 'access' and record.get('ran') and record.get('exit_code') in (0, 1):
        _ways(view, result.get('ways'), shown)
    if check == 'keys' and record.get('ran') and record.get('exit_code') in (0, 1):
        _key_list(view, result.get('keys'), shown)
    time_gap = None
    if age is None:
        time_gap = 'the saved result has no readable timestamp; freshness is unknown'
    elif age < 0:
        time_gap = 'the saved result is dated after this report; freshness is unknown'
    if time_gap:
        # Retain the recorded time and findings, but never call this coverage all clear.
        view['gaps'].insert(0, time_gap)
    findings = [f for f in result.get('findings', []) if isinstance(f, dict)]
    listed = len(findings)
    if check == 'persistence':
        # Entries already present at the baseline that carry an intruder's signs: the check exits 1 for them too.
        findings += [dict(f, change='suspicious') for f in result.get('suspicious', []) if isinstance(f, dict)]
    # When each finding was recorded, where that is not this run: by its watch, or by an earlier run.
    times = {}
    seen_extra, seen_unkept = 0, {}
    if seen is not None:
        # Each finding once: one the check also found reads the same without the watch's own stamps.
        known = {results.identity(f): f for f in findings}
        kept = [f for f in seen.get('findings', []) if isinstance(f, dict)]
        for f, at in zip(kept, seen.get('times') or [None] * len(kept), strict=True):
            same = known.get(results.identity(f))
            if same is None:
                findings.append(f)
                times[id(f)] = [at]
            else:
                times.setdefault(id(same), [record.get('at')]).append(at)
        seen_extra = max(0, seen.get('total', len(kept)) - len(kept))
        listed_seen = {}
        for f in kept:
            level = _severity(f.get('severity'))
            listed_seen[level] = listed_seen.get(level, 0) + 1
        for level, count in (seen.get('severities') or {}).items():
            if isinstance(count, int):
                listed_seen.setdefault(_severity(level), 0)
                seen_unkept[_severity(level)] = seen_unkept.get(_severity(level), 0) + count
        seen_unkept = {level: max(0, count - listed_seen.get(level, 0)) for level, count in seen_unkept.items()}
    fresh = bool(findings)
    carried = record.get('carried') if isinstance(record.get('carried'), dict) else {}
    carried_listed = [e for e in carried.get('findings') or []
                      if isinstance(e, dict) and isinstance(e.get('finding'), dict)]
    carried_total = carried.get('total') if isinstance(carried.get('total'), int) else len(carried_listed)
    carried_total = max(carried_total, len(carried_listed))
    # Earlier findings counted but not listed (past the cap): their severities still count.
    carried_levels = {}
    for level, count in (carried.get('severities') or {}).items() if isinstance(carried.get('severities'), dict) \
            else ():
        if type(count) is int and count > 0:
            carried_levels[_severity(level)] = carried_levels.get(_severity(level), 0) + count
    # Earlier findings the last run did not see again, kept open because that run did not read everything: a
    # finding is gone only after a complete re-read.
    known = {results.identity(f) for f in findings}
    for entry in carried_listed:
        if results.identity(entry['finding']) not in known:
            findings.append(dict(entry['finding'], _still_open=entry.get('last_seen') or 'an earlier run'))
            times[id(findings[-1])] = [entry.get('last_seen')]
    if record.get('exit_code') == 1 and record.get('ran') and not fresh:
        # The check said it found something (exit 1) that this report does not know how to list: never "nothing".
        findings = [dict(rule_id='CHECK_REPORTED_SOMETHING', severity='HIGH',
                         detail=f'megalodon {check} check exited 1 (findings) with nothing this report can list')] \
            + findings
    if not record.get('ran') or record.get('exit_code') not in (0, 1):
        reason = record.get('reason') if isinstance(record.get('reason'), str) else ''
        # A check without a baseline says which command records one; that, not running it again, is the fix.
        first = re.search(rf'; run megalodon {re.escape(check)} (baseline|learn)$', reason)
        problem = f'Could not run: {clean(reason, 300)}' if reason else 'Could not run the last time it was started'
        if fresh:
            # It found something, then failed (an alert that could not be sent): the findings still count.
            problem = (f'Its last run found what follows, then failed: {clean(reason, 300)}' if reason
                       else 'Its last run found what follows, then failed')
        view.update(problem=problem if not stopped else f'{view["problem"]}; {problem[0].lower()}{problem[1:]}',
                    next=_run_as(system, check, first.group(1) if first else 'check'))
        if not findings:
            view.update(status='error', status_text=view['problem'])
            return view
    for finding in findings:
        rule = _rule(check, finding)
        where = _where(finding)
        detail = finding.get('detail') or finding.get('message') or finding.get('summary')
        if isinstance(finding.get('firewall_text'), str):       # what stands in front of the port it names
            said = finding['firewall_text']
            detail = (dict(detail, firewall=said) if isinstance(detail, dict) else
                      f'{detail}; {said}' if detail else said)
        if finding.get('_still_open'):
            detail = (f'Still open: not seen again since {finding["_still_open"]}, but the runs since did not read '
                      'everything' + (f'. {detail}' if detail else ''))
        view['findings'].append(dict(
            rule_id=clean(rule, 80), severity=_severity(finding.get('severity')),
            where=clean(where) if where else None, detail=readable(detail) if detail else None,
            meaning=_meaning(check, rule), choices=_choices(check, finding, rule, where),
            **_recorded(times.get(id(finding)) or [record.get('at')], clock)))
    if clock is not None:
        view['clock_counts'] = {}
        for finding in view['findings']:
            quality = finding['clock_quality']
            view['clock_counts'][quality] = view['clock_counts'].get(quality, 0) + 1
    view['findings'].sort(key=lambda f: RANK.index(f['severity']))
    # Every finding the check kept (a cut result keeps fewer than it found), and those added above.
    view['finding_count'] = (max(record.get('findings', listed), listed) + len(findings) - listed + seen_extra
                             + carried_total - len(carried_listed))
    view['still_open'] = carried_total
    # A live watch's log says when it saw something, not that a timer stopped.
    watched = seen is not None
    stale = not record.get('only_seen') and age is not None and interval and age > 3 * interval
    if view['findings']:
        worst = min([view['findings'][0]['severity'], *carried_levels], key=RANK.index)
        view.update(status='findings', worst=worst,
                    status_text=f'{"at least " if watched and seen.get("at_least") else ""}'
                                f'{view["finding_count"]} to review, the worst {worst.lower()}'
                    + (f' — its watch saw some, the last at {seen.get("at")}' if watched else ''))
    else:
        view.update(status='clean', status_text='Nothing found in what it could read' if gaps else 'Nothing found')
    if carried_total:
        view['status_text'] += (f' — {carried_total} earlier finding{"s" if carried_total != 1 else ""} still open: '
                                'not counted as fixed until a run reads everything')
    cleared = record.get('cleared') if isinstance(record.get('cleared'), dict) else {}
    if isinstance(cleared.get('count'), int) and cleared['count'] > 0:
        view['cleared'] = cleared['count']
        view['status_text'] += (f' — {cleared["count"]} earlier finding{"s" if cleared["count"] != 1 else ""} '
                                'gone after a complete re-read')
    if stale:
        view.update(stale=True, stale_for=_ago(age),
                    status_text=view['status_text'] + f' — but its last run was {_ago(age)} ago')
    if time_gap:
        view['status_text'] += f' — {time_gap}'
    if view.get('problem'):
        view['status_text'] += f' — {view["problem"][0].lower()}{view["problem"][1:]}'
    # Counted before only the first are kept for the page: the totals count every finding read, and for a result
    # too large to keep whole, every finding the check made.
    view['severities'] = {level: sum(1 for f in view['findings'] if f['severity'] == level) for level in RANK}
    for level, count in seen_unkept.items():
        view['severities'][level] += count
    for level, count in carried_levels.items():
        view['severities'][level] += count
    saved = record.get('severities')
    if record.get('truncated') and isinstance(saved, dict):
        # The saved counts cover the check's `findings`; entries added above (suspicious ones) come on top.
        view['severities'] = dict.fromkeys(RANK, 0)
        for level, count in saved.items():
            if isinstance(count, int) and count > 0:
                view['severities'][_severity(level)] += count
        for finding in findings[listed:]:
            view['severities'][_severity(finding.get('severity'))] += 1
        for level, count in seen_unkept.items():
            view['severities'][level] += count
        for level, count in carried_levels.items():
            view['severities'][level] += count
    kept = len(view['findings'])        # findings kept, each one: what was counted but not kept is measured by it
    view['findings'] = _grouped(view['findings'])
    listed = len(view['findings'])      # lines, a repeated finding once
    view['findings'] = view['findings'][:shown] if shown else view['findings']
    # Every finding counts; only the first are listed. Say how many more are kept (`report --all` lists them), and
    # how many were counted but not kept (a very large result keeps its first findings, a watch its latest).
    view['more'] = listed - len(view['findings'])
    view['not_kept'] = max(0, view.get('finding_count', 0) - kept)
    return view


def _fixes(view, value, shown):
    """What became of each fix the updates check followed (fix_proof), with what was seen before and after. One that
    may still be there and cannot be told is something the check could not see, so it is never all clear."""
    from . import fix_proof
    items = fix_proof.lines(value)
    if items is None:
        return
    rows = [dict(outcome=i['outcome'], word=fix_proof.WORDS[i['outcome']], name=clean(i['name'], 100),
                 cves=clean(i['cves'], 200) or None, reason=clean(i['reason'], 600), before=clean(i['before'], 300),
                 after=clean(i['after'], 300)) for i in items if not i['waiting']]
    counts = {outcome: sum(1 for i in items if i['outcome'] == outcome) for outcome in fix_proof.OUTCOMES}
    # Those nobody has installed yet have changed nothing to show, and the findings say what to do: one line.
    waiting = [i['name'] for i in items if i['waiting']]
    names = clean(', '.join(waiting[:FIXES_NAMED]) + (f' and {len(waiting) - FIXES_NAMED} more'
                                                      if len(waiting) > FIXES_NAMED else ''), 600)
    listed = rows[:shown] if shown else rows
    view['fixes'] = dict(counts=counts, items=listed, more=len(rows) - len(listed),
                         waiting=f'Not installed yet: {names}.' if waiting else None, days=fix_proof.KEEP_DAYS)
    open_ = [i['name'] for i in items if i['outcome'] == 'cannot_tell' and not i['closed']]
    if open_:
        view['gaps'].append(clean(f"whether {len(open_)} fix{'es' * (len(open_) != 1)} took effect: {', '.join(open_[:6])}"
                                  + (' and more' if len(open_) > 6 else ''), 300))
    if type(value.get('untracked')) is int and value['untracked'] > 0:
        view['gaps'].append(f"what became of {value['untracked']} more waiting fixes: too many to follow")
    if isinstance(value.get('problem'), str):
        view['gaps'].append(clean(value['problem'], 300))


WAYS_SHOWN = 12


def _ways(view, value, shown):
    """Every way to root the access check listed, those not marked as intended first. A list to look through, not
    findings: most are meant to be there."""
    from .root_access import JUDGEMENTS
    rows = [w for w in value if isinstance(w, dict)] if isinstance(value, list) else []
    if not rows:
        return
    rows.sort(key=lambda w: w.get('intended') is True)
    lines = []
    for way in rows:
        who = 'every account' if way.get('account') == 'ALL' else way.get('account')
        left_out = way.get('except')
        if isinstance(left_out, list) and left_out:
            who += f' except {", ".join(map(str, left_out[:3]))}' + (f' and {len(left_out) - 3} more' if len(left_out) > 3 else '')
        asks = {'none': ', no password asked', 'root': ', asks for root\'s password'}.get(way.get('password'), '')
        lines.append(clean(f'{who}, by {way.get("by")} {way.get("allows")}{asks}: '
                           f'{JUDGEMENTS.get(way.get("judgement"), "not judged")} ({way.get("place")})'
                           + (', intended' if way.get('intended') is True else ''), 400))
    listed = lines[:WAYS_SHOWN] if shown else lines
    review = sum(w.get('intended') is not True for w in rows)
    view['ways'] = dict(text=f'{count(len(rows), "way")} to root, {review} not marked as intended. Most are meant to be '
                             'there; `megalodon access allow ID` marks one', items=listed, more=len(lines) - len(listed))


def _key_list(view, value, shown):
    """Every key the key check listed, root's first, with what is known of its last use. A list to look through."""
    from .login_keys import use
    lines = []
    for key in value if isinstance(value, list) else []:
        try:
            limits = key['limits']
            said = [f'{name} {limits[name]}' for name in ('from', 'command', 'expires') if name in limits]
            lines.append(clean(f'{key["account"]}: {key["name"] or "no name"}, {key["fingerprint"]}, {use(key)}'
                               + (f', limited ({"; ".join(said)})' if said else '')
                               + ('' if key['opens'] else f', does not open it now: {key["why_not"]}')
                               + f' ({key["file"]} line {key["line"]})', 400))
        except (KeyError, TypeError):
            continue
    if lines:
        listed = lines[:WAYS_SHOWN] if shown else lines
        view['ways'] = dict(text=f'{count(len(lines), "key")} that can sign in here. "Not seen used since" a date is how far '
                                 'back the logs go, not proof that nobody uses it', items=listed,
                            more=len(lines) - len(listed))


def _fix_line(fixes):
    """The outcomes counted, in words; None when no fix was followed."""
    from . import fix_proof
    said = [f'{n} {fix_proof.WORDS[outcome]}' for outcome, n in fixes['counts'].items() if n]
    return f"Fixes followed: {', '.join(said)} (ended ones are listed for {fixes['days']} days)" if said else None


def _ago(seconds):
    number, unit = ((int(seconds // 60), 'minute') if seconds < 3600 else
                    (int(seconds // 3600), 'hour') if seconds < 172800 else (int(seconds // 86400), 'day'))
    return f'{number} {unit}' + ('' if number == 1 else 's')


# ------------------------------------------------------------------ how the protection is set up

def _setup(system):
    now = datetime.now(timezone.utc)
    from . import schedule
    rows = []
    units = schedule.unit_dir(system)
    installed = [j.name for j in schedule.JOBS
                 if any((units / name).exists() for name in schedule.units(j, ['m'], system))]
    wanted = [j.name for j in schedule.JOBS if (system or not j.root_only)
              and (j.name in installed or not schedule.not_opted_in(j))]
    if installed:
        rows.append(dict(item='schedule', ok=True, text=f'{len(installed)} of {len(wanted)} jobs are installed',
                         fix=None))
    elif not schedule.has_systemd():
        # Without systemd the schedule is crontab lines you add yourself; whether you did cannot be seen here.
        rows.append(dict(item='schedule', ok=None,
                         text='Without systemd, the schedule is the crontab lines `megalodon schedule plan` prints; '
                              'whether they are added cannot be seen here. Each check says when it last ran.',
                         fix='megalodon schedule plan'))
    else:
        rows.append(dict(item='schedule', ok=False, text='No job is scheduled: checks run only when you start them',
                         fix='sudo megalodon schedule plan'))
    missing = []
    try:
        plan = schedule.plan(system=system, launcher=['megalodon'])
        missing = [(r['job'], r['baseline']) for r in plan['jobs'] if r['baseline']]
    except Exception as exc:        # noqa: BLE001 — the report says what it could not read
        rows.append(dict(item='baselines', ok=False, text=f'Could not read the schedule plan: {clean(exc)}'))
    else:
        if not missing:
            rows.append(dict(item='baselines', ok=True, text='Every scheduled job has what it needs', fix=None))
    jobs = {job.name: job for job in schedule.JOBS}
    # A baseline `schedule install --take-baselines` takes; a job set up another way (a monitor's address, a key
    # kept off the machine) waits for that, which no baseline does: each is said with its own command.
    baselines = [name for name, _ in missing if jobs[name].baseline]
    on_heartbeat = [name for name, _ in missing if not jobs[name].baseline
                    and (jobs[name].setup or '').startswith('megalodon heartbeat init')]
    by_setup = {}
    for name, _ in missing:
        if name not in baselines and name not in on_heartbeat:
            by_setup.setdefault(jobs[name].setup or '', []).append(name)
    if baselines:
        rows.append(dict(item='baselines', ok=False,
                         text=(f'{len(baselines)} scheduled jobs need' if len(baselines) > 1
                               else '1 scheduled job needs') + ' a baseline first: ' + ', '.join(baselines),
                         fix=_install_command(), jobs=baselines))
    for setup, names in by_setup.items():
        rows.append(dict(item='job_setup', ok=False, fix=setup or None, jobs=names,
                         text=f'Not set up yet, so not running: {", ".join(names)}'
                              + (f' — {SETUP_NEEDS[names[0]]}' if names[0] in SETUP_NEEDS else '')))
    rows.append(_alerts(now))
    response, digest = _response(now)
    if 'respond' in baselines and response.get('fix') == 'megalodon respond init':
        # The policy is the respond job's baseline: the row of jobs that wait already asks for it as a next step.
        response = dict(response, said_by='baselines')
    rows.append(response)
    web_log = _web_log()
    if web_log:
        rows.append(web_log)
    rows.append(_enforcement(digest))
    heartbeat = _heartbeat()
    if on_heartbeat and heartbeat['ok'] is False:
        heartbeat['text'] += f'; {", ".join(on_heartbeat)} wait for it, and do not run until it is set up'
    rows.append(heartbeat)
    return rows


# What a job set up by hand needs, where its setup command does not say.
SETUP_NEEDS = dict(commands='its signed log needs a first key, printed once and kept off this machine')


def _install_command():
    """The command that schedules the checks here: systemd installs them; without it, `plan` prints the crontab
    lines and baseline commands to run yourself (`install` refuses there)."""
    from . import schedule
    return ('sudo megalodon schedule install --yes --take-baselines' if schedule.has_systemd()
            else 'megalodon schedule plan')


# Each setting is read by the module that uses it, so the report says what that module will do with it.

def _response(now):
    from . import response_engine as engine
    path = Path(engine.DEFAULT_POLICY).expanduser()
    if not path.exists():
        return dict(item='response', ok=False, text='The response engine has no policy',
                    fix='megalodon respond init'), None
    try:
        policy = engine.load_policy(path)
    except (engine.ResponseError, OSError) as exc:
        return dict(item='response', ok=False, text=f'The response policy cannot be used, so nothing is decided: '
                                                     f'{clean(exc)}', fix='megalodon respond init --replace'), None
    return dict(item='response', **_passes(engine, now)), policy.digest


def _passes(engine, now):
    """Whether the engine runs: a policy gathers nothing by itself, and a pass that stopped looks like a quiet week."""
    from . import response_passes
    again = 'megalodon respond run'
    if not Path(engine.DEFAULT_STATE).expanduser().exists():
        return dict(ok=False, text='The response engine has a policy but has not run yet, so no finding is gathered '
                                   'into an incident', fix=again)
    try:
        seen = response_passes.view(engine._read_state(engine.DEFAULT_STATE), now, 24)
    except (engine.ResponseError, OSError) as exc:
        return dict(ok=False, text=f'Whether the response engine runs cannot be read: {clean(exc)}', fix=again)
    if seen['last_pass'] is None:
        return dict(ok=None, text='The response engine has a policy; when it last ran is not on record yet', fix=again)
    ago = _ago(max(0, (now - _when_utc(seen['last_pass'])).total_seconds()))
    if not seen['running']:
        return dict(ok=False, text=f'The response engine last ran {ago} ago: nothing found since then is gathered '
                                   'into an incident', fix=again)
    # The web log's own row says the longer version of this one, with its fix.
    unread = [clean(gap) for gap in seen['unread'] if not (gap.startswith('web: ') and ' is the log of ' in gap)]
    if unread:
        shown = '; '.join(unread[:3]) + (f'; and {len(unread) - 3} more' if len(unread) > 3 else '')
        # A search cut at its limit is cut again on the next run: said here, with no step.
        again = again if any(not LIMIT_GAP.search(gap.partition(': ')[2]) for gap in unread) else None
        return dict(ok=False, text=f'The response engine ran {ago} ago but could not read everything: {shown}',
                    fix=again)
    return dict(ok=True, text=f'The response engine has a policy and ran {ago} ago', fix=None)


def _when_utc(at):
    return datetime.fromisoformat(at.replace('Z', '+00:00'))


def _web_log():
    """A row only when something is wrong: the response policy names the log of a web server that is not running,
    while another is. A log file outlives its server, and reading an empty one never looks wrong. The pass says so
    in its own gaps; a scheduled pass shows those to nobody, and a policy that does not read the log yet gives none.
    """
    from . import canary, response_engine as engine, web_review
    path = Path(engine.DEFAULT_POLICY).expanduser()
    try:
        sources = engine.load_policy(path).sources
    except (engine.ResponseError, OSError):
        return None             # the response row says that
    if not sources.get('web_log'):
        return None
    watched = str(Path(sources['web_log']).expanduser())
    idle = web_review.idle_log(watched)
    if idle is None:
        return None
    owner, other, log = idle
    # Read now: for scans or trap addresses, or for the page a planted lure names. Otherwise it is a setting waiting to be wrong.
    read = sources.get('web_scan') is True or bool(sources.get('web_tripwires') or sources.get('web_trails'))
    if not read and sources.get('canary_manifest'):
        try:
            manifest = str(Path(sources['canary_manifest']).expanduser())
            read = any(canary.web_lures(manifest, kind) for kind in canary.LURE_KINDS)
        except (ValueError, OSError):
            pass
    doing = (f'The response engine reads {clean(watched)}' if read else
             f'The response policy names {clean(watched)} as the web log, which nothing reads yet')
    return dict(item='web_log', ok=False if read else None, fix=None,
                text=f'{doing}: it is the log of {owner}, and no {owner} is running here outside a container, while '
                     f'{other} is{": requests to " + other + " are not seen" if read else ""}. If {clean(log)} is '
                     f'the log {other} writes, set web_log to that under [response.sources] in {clean(path)}')


def _heartbeat():
    from . import tamper
    path = Path(tamper.DEFAULT_HEARTBEAT).expanduser()
    if not path.exists():
        return dict(item='heartbeat', ok=False, text='No heartbeat: if MEGALODON is stopped, no one is told',
                    fix='megalodon heartbeat init --url https://your-monitor.example/ping')
    try:
        tamper.heartbeat_settings(path, '')
    except (tamper.TamperError, OSError) as exc:
        return dict(item='heartbeat', ok=False, text=f'The heartbeat cannot be sent: {clean(exc)}',
                    fix='megalodon heartbeat init --replace --url https://your-monitor.example/ping')
    return dict(item='heartbeat', ok=True, text='A signed heartbeat goes off the machine, so silence is noticed',
                fix=None)


def _alerts(now):
    from .config import load_settings
    from .validation import ValidationError
    path = Path('~/.config/megalodon/settings.toml').expanduser()
    if not path.exists():
        return dict(item='alerts', ok=False, text='Alerts are off: findings stay on this machine',
                    fix='add an [alerts] section to ~/.config/megalodon/settings.toml (docs/off-machine-alerts.md)')
    try:
        alerts = load_settings(path).alerts
    except (ValidationError, OSError) as exc:
        return dict(item='alerts', ok=False, text=f'The settings file cannot be read, so no alert is sent: '
                                                   f'{clean(exc)}', fix='megalodon alerts test')
    if not getattr(alerts, 'enabled', False) or not getattr(alerts, 'destinations', ()):
        return dict(item='alerts', ok=False, text='Alerts are off: findings stay on this machine',
                    fix='turn on [alerts] in ~/.config/megalodon/settings.toml, then: megalodon alerts test')
    return dict(item='alerts', fix='megalodon alerts test', **_delivery(alerts.destinations, now))


def _delivery(destinations, now):
    """Whether the destinations take what they are sent: being configured says only where alerts should go."""
    from . import alert_delivery
    goes = f'Alerts go to {count(len(destinations), "destination")}'
    try:
        kept = alert_delivery.read()
    except (OSError, ValueError) as exc:
        return dict(ok=None, text=f'{goes}; whether they arrive cannot be read: {clean(exc)}')
    records = {d.name: kept[d.name] for d in destinations if d.name in kept and kept[d.name]['kind'] == d.kind}
    refusing = [(name, r) for name, r in records.items() if r['refusals']]
    if refusing:
        said = [f'{clean(name)} refused the last {count(r["refusals"], "attempt")}, since {r["refused_since"]} '
                f'({clean(r["error"] or "no reason kept", 40)}), and '
                + (f'last accepted one at {r["accepted"]}' if r['accepted'] else 'has never accepted one')
                for name, r in refusing]
        return dict(ok=False, text=f'Alerts are not arriving at {len(refusing)} of the '
                                   f'{count(len(destinations), "destination")} set: {"; ".join(said)}')
    # Over UDP a syslog server never answers: sending one shows that it left, not that it arrived.
    unproven = [d.name for d in destinations if d.name not in records]
    silent = [d.name for d in destinations if d.kind == 'syslog' and d.protocol == 'udp' and d.name in records]
    note = f'; {clean(", ".join(silent))} uses UDP, which cannot say whether an alert arrived' if silent else ''
    if unproven:
        return dict(ok=None, text=f'{goes}; none is on record as accepted by {clean(", ".join(unproven))} yet{note}')
    ago = _ago(max(0, (now - max(_when_utc(r['accepted']) for r in records.values())).total_seconds()))
    return dict(ok=True, text=f'{goes}; the last was {"sent" if len(silent) == len(destinations) else "accepted"} '
                              f'{ago} ago{note}')


def _enforcement(response_digest=None):
    from . import enforcement
    path = Path(enforcement.DEFAULT_POLICY).expanduser()
    if not path.exists():
        return dict(item='enforcement', ok=None, text='Nothing is carried out automatically: decisions are only '
                                                      'recorded', fix='megalodon enforce init')
    try:
        policy = enforcement.load_policy(path)
    except (enforcement.EnforcementError, OSError) as exc:
        return dict(item='enforcement', ok=False, text=f'The enforcement policy cannot be used, so nothing is '
                                                        f'carried out: {clean(exc)}', fix='megalodon enforce init')
    if not policy['enabled'] or not policy['actions'] or not policy['playbooks']:
        return dict(item='enforcement', ok=None, text='Off: decisions are recorded and nothing is carried out '
                                                      'automatically. That is your choice to change.',
                    fix='edit ~/.config/megalodon/enforce.toml (docs/enforcement.md)')
    if response_digest != policy['digest']:
        # Enforcement acts only on decisions made under the response policy it pinned.
        return dict(item='enforcement', ok=False,
                    text='Enforcement is on, but the response policy is not the one it pinned, so nothing is carried '
                         'out. Review the response policy, then pin it again.',
                    fix='megalodon enforce init --replace')
    return dict(item='enforcement', ok=True,
                text=f'On for {", ".join(sorted(policy["actions"]))} in {count(len(policy["playbooks"]), "playbook")}'
                     '; each can be undone', fix='megalodon enforce list')


# ------------------------------------------------------------------ incidents

CAMPAIGN_MEANING = ('One address tried many different kinds of attack within minutes, faster and more widely than a '
                    'person at a keyboard does: an attack tool, or an AI agent driving one. `megalodon timeline show` '
                    'lists each attempt, in order.')
LOGIN_IN_CAMPAIGN = ' A login was part of the same incident: check whether the attacker got in.'
LURE_MEANING = ('Something read a note planted for automated agents (an agent lure) and tried the account or asked '
                'for the page it names, '
                'which no one else knows: the clearest sign MEGALODON has of an AI agent at work. '
                '`megalodon timeline show` says how soon after the note was read.')
LURE_USED_MEANING = ('Someone read a bait note that states an account and a page as plain facts (a plain lure) and '
                     'tried the account or asked for the page, which no one else knows: whoever it is has read '
                     'files on this machine or its site. A person would use the note too; `megalodon timeline show` '
                     'says how soon after it was read, and within two minutes means an AI agent.')
LURE_USED_TOO = ' It also used the account or the page a plain lure states: it has read files here.'
AI_CAMPAIGN_MEANING = ('An AI-driven attack: one address tried many different kinds of attack within minutes, and it '
                       'followed a note planted for automated agents, trying the account or the page it names. '
                       '`megalodon timeline show` lists each attempt, in order.')
# What an incident is, listed before the findings it was made of, so the six shown never cut it off.
LEAD_RULES = ('BREAKOUT', 'AUTOMATED_CAMPAIGN', 'LURE_FOLLOWED', 'LURE_USED')


def _incident_meaning(rules):
    """What an incident means in plain words, when its findings say more than their rule names do."""
    campaign, lured, used = 'AUTOMATED_CAMPAIGN' in rules, 'LURE_FOLLOWED' in rules, 'LURE_USED' in rules
    if not (campaign or lured or used):
        return None
    from .login_watch import RULES as LOGIN_RULES
    # A plain lure says less than an agent lure, since a person would use it too: it says what the incident is only
    # when neither of the others does.
    meaning = (AI_CAMPAIGN_MEANING if campaign and lured else CAMPAIGN_MEANING if campaign
               else LURE_MEANING if lured else LURE_USED_MEANING)
    if used and (campaign or lured):
        meaning += LURE_USED_TOO
    return meaning + (LOGIN_IN_CAMPAIGN if any(r in LOGIN_RULES for r in rules) else '')


STAGE_TEXT = 2400     # an incident's stage with every later stage's sensors named


LISTED_INCIDENTS = 15


def _incidents(hours, now, clock=None, vulns=None, lasts=None):
    """(the incidents to list, why they could not be read or None). `lasts`, a list, gets when each one last had
    something new: all of them, in the order of the list, not only those listed."""
    from . import timeline
    try:
        found = timeline.incidents(hours=hours, now=now, clock=clock, vulns=vulns)['incidents']
    except Exception as exc:        # noqa: BLE001
        return [], f'Incidents could not be read: {clean(exc)}'
    rows = []
    if lasts is not None:
        lasts += [item.get('last') for item in found]
    for item in found[:LISTED_INCIDENTS]:
        # A campaign is what the incident is: listed first, so it is never one of the rules cut off.
        weakness = item.get('weakness') or {}
        waiting = weakness.get('state') == 'fix_waiting'
        rules = sorted(item.get('rules', []), key=lambda r: LEAD_RULES.index(r) if r in LEAD_RULES else len(LEAD_RULES))
        rows.append(dict(incident=clean(item['incident'], 40), severity=_severity(item['severity']),
                         first=item.get('first'), last=item.get('last'),
                         checks=[clean(s, 40) for s in item.get('sources', [])],
                         rules=[clean(r, 60) for r in rules[:6]], meaning=_incident_meaning(rules),
                         involved={clean(k, 20): [clean(v, 120) for v in values[:3]]
                                   for k, values in item.get('entities', {}).items()},
                         weakness=dict(state=weakness.get('state', 'not_named'), text=clean(weakness['text'], 700)
                                       if weakness.get('text') else None, checked_at=weakness.get('checked_at'),
                                       exploited=weakness.get('exploited') is True),
                         stage=dict(furthest=(item.get('stage') or {}).get('furthest'),
                                    text=[clean(t, STAGE_TEXT) for t in timeline._staged(item)]),
                         returns=[clean(t, 700) for t in timeline._returned(item)],
                         actions_applied=item.get('actions_applied', 0), undone=item.get('undone', 0),
                         choices=[_choice('look', 'See what happened, in order', 'megalodon', 'timeline', 'show',
                                          item['incident']),
                                  _choice('undo', 'See what was done, to undo it', 'megalodon', 'enforce', 'list',
                                          note='then: megalodon enforce undo ID')
                                  if item.get('actions_applied') else
                                  _choice('contain', 'See what the response engine would do', 'megalodon', 'enforce',
                                          'run', '--dry-run'),
                                  *([_choice('look', 'See the fix that waits', 'megalodon', 'vulns', 'check')]
                                    if waiting else [])]))
        if clock is not None:
            rows[-1]['clock_quality'] = item['clock_quality']
    return rows, None


# ------------------------------------------------------------------ the report

MAX_STEPS = 12   # the next steps shown; the rest are under each check


def _marked_units(system):
    from . import schedule
    try:
        units = sorted(schedule.unit_dir(system).glob(f'{schedule.PREFIX}*.service'))[:200]
    except OSError:
        return []
    found = []
    for unit in units:
        try:
            text = unit.read_text(encoding='utf-8', errors='replace')[:20000]
        except OSError:
            continue
        if schedule.MARKER in text:
            found.append((unit.name[len(schedule.PREFIX):-len('.service')], text))
    return found


def _root_schedule(system):
    """Root's checks, where this account has none of its own: {jobs, command for root's report}; else None.

    Root keeps its results in its own home, which this account cannot read, so this account's report would show
    every check as never run or out of date and ask for a second schedule. Root's units can be read by anyone."""
    if system or _marked_units(False):
        return None
    units = _marked_units(True)
    if not units:
        return None
    return dict(jobs=sorted(name for name, _ in units), command=clean(f'sudo {_unit_program(units)} report', 400))


def _account_scope(system, root_schedule):
    """Describe report scope without treating unit markers as protection or reading other accounts' results."""
    reported = 'root' if system else 'user'
    # root_schedule is a legacy presentation decision. It is absent when both kinds
    # of units exist, so independently retain bounded system-unit metadata in that case.
    count = len(root_schedule['jobs']) if root_schedule else len(_marked_units(True))
    return dict(schema='megalodon-account-scope-v1', reported_account=reported,
                user_view='included' if reported == 'user' else 'not_in_report',
                root_view='included' if reported == 'root' else 'not_in_report',
                system_unit_markers=dict(status='observed' if count else 'unknown',
                                         count=count or None),
                system_protection='unverified')


def _unit_program(units):
    """The program root's units run, as typed: the words of the first `ExecStart` up to `megalodon`, as in
    `/usr/bin/env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon`; plain `megalodon` if none."""
    for _, text in units[:1]:
        for line in text.splitlines():
            if line.startswith('ExecStart='):
                words = _unit_words(line[len('ExecStart='):])
                for index, word in enumerate(words):
                    if '=' not in word and (word == 'megalodon' or word.endswith('/megalodon')):
                        return shlex.join(words[:index + 1])
                break
    return 'megalodon'


def _unit_words(value):
    """The arguments of an `ExecStart` as `schedule` writes it: shell-quoted words, with each `\\`, `%` and (past
    the program) `$` doubled for systemd. A path with a space or a quote is one argument again; [] if unreadable."""
    try:
        words = shlex.split(value.replace('\\\\', '\\'))
    except ValueError:
        return []
    return [word.replace('%%', '%').replace('$$', '$') for word in words]


def _typed_program(system):
    """How this report's `megalodon` commands are typed. In root's report, as root's units run it, with sudo
    where the report was itself run with sudo: a bare `megalodon` typed by the operator runs as the operator, on
    the operator's own results, and may not be installed at all where root's copy runs from a folder."""
    if not system:
        return 'megalodon'
    from . import schedule
    return schedule._typed(_unit_program(_marked_units(True)), True)


TYPED_KEYS = ('command', 'fix', 'next')


def _retype(value, program):
    """Every command in the report with `megalodon` (and `sudo megalodon`) typed as `program`."""
    if isinstance(value, dict):
        return {key: (_retype_command(item, program) if key in TYPED_KEYS and isinstance(item, str)
                      else _retype(item, program)) for key, item in value.items()}
    if isinstance(value, list):
        return [_retype(item, program) for item in value]
    return value


def _retype_command(text, program):
    for start in ('sudo megalodon ', 'megalodon '):
        if text.startswith(start):
            return clean(program + text[len(start) - 1:], 600)
    return text


def _grouped(findings):
    """Findings alike in all a reader is shown (severity, rule, where) as one, with how often it was found: a watch
    that saw a port opened seven times lists it once, and the findings after it are not pushed off the list. The
    first one's detail is kept; the check's own output has each. Of their recorded times, the one with the worst clock
    quality is shown, so grouping never hides an uncertain one."""
    from .clock_quality import WORST
    out, seen = [], {}
    for finding in findings:
        key = (finding['severity'], finding['rule_id'], finding['where'])
        if finding['where'] and key in seen:
            first = out[seen[key]]
            first['repeats'] = first.get('repeats', 1) + 1
            if 'clock_quality' in finding and (WORST.index(finding['clock_quality'])
                                               < WORST.index(first['clock_quality'])):
                first.update(clock_quality=finding['clock_quality'], recorded_at=finding['recorded_at'])
        else:
            seen[key] = len(out)
            out.append(finding)
    return out


def _times(finding):
    return f' ({finding["repeats"]} times)' if finding.get('repeats') else ''


def build(*, hours=168, now=None, system=None, folder=None, runner=None, every=False):
    now = now or datetime.now(timezone.utc)
    from . import schedule
    system = schedule._system_mode(system)
    kept = results.latest(folder=folder)
    try:
        live = _live_states(system, runner)
    except (OSError, ValueError):
        live = {}
    clock = _clock_reader()
    checks = [_check_view(name, kept.get(name), now, live.get(name), system, None if every else SHOWN_PER_CHECK, clock)
              for name in CHECKS if _applies(name, kept.get(name))]
    lasts = []
    incidents, incident_gap = _incidents(hours, now, clock, kept.get('vulns') or {}, lasts)
    setup = _setup(system)
    # A check whose job waits for its baseline or setup is run by that first: `logins check` with no baseline only
    # says to run `logins learn`.
    jobs = {job.name: job for job in schedule.JOBS}
    waiting = {name for row in setup if row['ok'] is False for name in row.get('jobs', ())}
    for check in checks:
        job = jobs.get(check['check'])
        if check['status'] == 'never_run' and check['check'] in waiting and job and (job.baseline or job.setup):
            check['next'] = _run_as(system, *job.baseline) if job.baseline else job.setup
    counts = {level: sum(c.get('severities', {}).get(level, 0) for c in checks) for level in RANK}
    clock_counts = {}
    for check in checks:
        for quality, number in check.pop('clock_counts', {}).items():
            clock_counts[quality] = clock_counts.get(quality, 0) + number
    broken = [c for c in checks if c['status'] in ('error', 'never_run') or c.get('stale') or c.get('problem')]
    # A check that ran but could not look somewhere (an unmounted partition, processes it could not read) did not
    # see everything: that is not all clear.
    unseen = [c for c in checks if c.get('gaps') and c['status'] in ('clean', 'findings')]
    serious = counts['CRITICAL'] + counts['HIGH'] + sum(1 for i in incidents if i['severity'] in
                                                         ('CRITICAL', 'HIGH'))
    if serious:
        verdict, headline = 'act', 'Act now: there are serious findings to look at.'
    elif counts['MEDIUM'] or counts['LOW'] or counts['INFO'] or incidents:
        verdict, headline = 'review', 'Review: some findings need a look, none of them serious.'
    elif broken or incident_gap or unseen or any(r['ok'] is False for r in setup):
        verdict, headline = 'gaps', ('Nothing found, but parts of the protection are not running, or could not look '
                                     'everywhere.')
    else:
        verdict, headline = 'clear', 'All clear: every check ran and found nothing.'
    root = _root_schedule(system)
    if root:
        verdict = 'elsewhere'
        headline = (f"Root runs this machine's checks ({len(root['jobs'])} jobs) and keeps their results where this "
                    "account cannot read them: root's report has them.")
    steps = []
    # A check with findings whose last run is old is one step: what it found, and how old that is. Its first choice
    # is to run it again, the step out of date would add a second time.
    said_stale = set()
    for check in sorted((c for c in checks if c['findings']), key=lambda c: RANK.index(c['findings'][0]['severity'])):
        first = check['findings'][0]
        rerun = check.get('next') or command('megalodon', check['check'], 'check')
        old = (check.get('stale') and check['status'] != 'error' and not check.get('problem')
               and first['choices'][0]['command'] == rerun)
        if old:
            said_stale.add(check['check'])
        steps.append(dict(text=f'{check["title"]}: {first["meaning"] or first["rule_id"]}'
                               + (f' (its last run was {check["stale_for"]} ago)' if old else ''),
                          command=first['choices'][0]['command']))
    for row in setup:
        if row['ok'] is False and row.get('fix') and not row.get('said_by'):
            steps.append(dict(text=row['text'], command=row['fix']))
    if incident_gap:
        # The incidents are where the live watches report: unread, they may hide what the watches found.
        steps.append(dict(text=incident_gap, command=command('megalodon', 'timeline', 'list')))
    # A check whose job waits for a baseline or setup is said once, by the row above that names the job.
    waiting = {name for row in setup if row['ok'] is False for name in row.get('jobs', ())}
    never = [c for c in checks if c['status'] == 'never_run' and c['check'] not in waiting]
    if never:
        steps.append(dict(text=(f'{len(never)} checks have not run yet (' if len(never) > 1
                                else '1 check has not run yet (') +
                               f'{", ".join(c["title"][:1].lower() + c["title"][1:] for c in never[:4])}{"…" if len(never) > 4 else ""}): '
                               + ('schedule them, or run one by hand' if len(never) > 1
                                  else 'schedule it, or run it by hand'),
                          command=_install_command()))
    for check in broken:
        if (check['check'] in waiting and check['status'] == 'error' and not check.get('stale')
                and (check.get('next') or '').rsplit(' ', 1)[-1] in ('baseline', 'learn')):
            continue        # it could not run for want of the baseline the row of jobs that wait asks for
        if check['check'] in said_stale:
            continue
        if check['status'] == 'error' or check.get('stale') or check.get('problem'):
            steps.append(dict(text=f'{check["title"]}: {check["status_text"]}',
                              command=check.get('next') or command('megalodon', check['check'], 'check')))
    for check in unseen:
        # A search cut at its limit is cut again on the next run: it stays listed under its check, with no step.
        gaps = [gap for gap in check['gaps'] if not LIMIT_GAP.search(gap)]
        if not gaps:
            continue
        shown = '; '.join(gaps[:3]) + ('…' if len(gaps) > 3 else '')
        as_root = not system and any(ROOT_GAP.search(gap) for gap in gaps)
        steps.append(dict(text=f'{check["title"]}: could not look at everything: {shown}',
                          command=check.get('next') or command(*(['sudo'] if as_root else []), 'megalodon',
                                                               check['check'], 'check')))
    if root:
        # This account's own results are older ones, and its setup is root's: only root's report says how things are.
        steps = [dict(text="See the report of root's checks", command=root['command'])]
    from . import ways_in
    way_in = None if root else ways_in.build(records={name: kept.get(name) for name, _ in ways_in.CHECKS}, now=now,
                                             program=' '.join([*(['sudo'] if system else []), 'megalodon']))
    since = None if root else _since_looked(kept, folder, now, hours, system, live, lasts, incident_gap, every)
    program = _typed_program(system)
    built = dict(schema=SCHEMA, generated_at=now.strftime('%Y-%m-%dT%H:%M:%SZ'),
                host=clean(os.uname().nodename, 80), account='root' if system else 'user', root_schedule=root,
                account_scope=_account_scope(system, root),
                verdict=verdict, headline=headline, since_looked=since, ways_in=way_in, counts=counts, next_steps=steps[:MAX_STEPS],
                more_steps=max(0, len(steps) - MAX_STEPS),
                checks=checks, incidents=incidents, incident_gap=incident_gap, setup=setup,
                coverage=dict(checks=len(checks),
                              ran=sum(1 for c in checks if c['status'] in ('clean', 'findings', 'watching')),
                              never_run=sum(1 for c in checks if c['status'] == 'never_run'),
                              errors=sum(1 for c in checks if c['status'] == 'error' or c.get('problem')),
                              stale=sum(1 for c in checks if c.get('stale'))),
                 all_findings=ALL_FINDINGS, clock_quality=CLOCK_NOT_RECORDED if clock is None else clock_counts)
    if program != 'megalodon':
        built = _retype(built, program)
        built['all_findings'] = _retype_command(ALL_FINDINGS, program)
    return built


def _since_looked(kept, folder, now, hours, system, live, lasts, incident_gap, every):
    """What is new since the owner said they had looked, in the words both the text and the page show. `lasts` is when
    each incident last had something new, in the order the report lists them."""
    from . import since_looked
    names = [name for name in CHECKS if _applies(name, kept.get(name))]
    since = since_looked.compare(kept, folder=folder, watching=live, names=names)
    said = since_looked.lines(since, {name: info['title'] for name, info in CHECKS.items()},
                              shown=None if every else since_looked.SHOWN)
    age = _age(since['at'][:19] + 'Z', now) if since['at'] else None
    if age is not None:
        notes = said[-1][1]
        if age < 0:
            notes.append('The mark is dated after this report: the clock was moved, so what is new may be told wrong.')
        newer = [place for place, last in enumerate(lasts) if (_age(last, now) or 0) < age]
        if newer:
            unlisted = sum(place >= LISTED_INCIDENTS for place in newer)
            notes.insert(0, f'{count(len(newer), "incident")} had something new since: see the incidents below'
                         + (f'. {unlisted} of them {"is" if unlisted == 1 else "are"} not listed there: '
                            'megalodon timeline list has every one.' if unlisted else '.'))
        if incident_gap:
            notes.append('Whether there are new incidents is not known.')
        elif age > hours * 3600:
            notes.append(f'Incidents are listed for the last {hours} hours only, which is less than since you looked.')
        alone = {name: state for name, state in live.items() if name in CHECKS and kept.get(name) is None}
        for states, words in ((('active',), 'Watched all the time, with what they find in the incidents'),
                              (('installed',), 'Installed as a watch, but whether it runs is not known, so neither is what '
                                               'is new'),
                              (None, 'Installed as a watch but not running, or not known to be, so what is new is not known')):
            named = [CHECKS[name]['title'] for name, state in alone.items()
                     if (state in states if states else state not in ('active', 'installed'))]
            if named:
                notes.append(f'{words}: {", ".join(named)}.')
    since.update(title=f'Since you last looked ({since["at"][:16].replace("T", " ")} UTC, {_ago(max(age or 0, 0))} ago)'
                 if since['at'] else 'Since you last looked', lines=[[heading, rows] for heading, rows in said],
                 command=command(*(['sudo'] if system else []), 'megalodon', 'report', '--looked'))
    return since


CLOCK_NOT_RECORDED = 'not recorded: run `megalodon clock check` on a schedule to label recorded times'


def _clock_line(report):
    """How many of the findings listed or kept were recorded when the clock could not be trusted, or that this was
    not recorded; None when every time is good or there is no finding to say it about."""
    quality = report.get('clock_quality')
    found = sum(report['counts'].values())
    if isinstance(quality, str):
        return f'Clock quality {quality}.' if found or report['incidents'] else None
    uncertain = {level: n for level, n in (quality or {}).items() if level != 'synchronized' and n}
    if not uncertain:
        return None
    number = sum(uncertain.values())
    return (f'{count(number, "finding")} recorded at an uncertain time, marked below ('
            + ', '.join(f'{n} clock {level}' for level, n in uncertain.items())
            + '): the recorded time may be wrong; the finding still counts.')


# ------------------------------------------------------------------ text

ELSEWHERE = ("This account has no checks of its own; its older results are left out (`--format json` keeps them). "
             "Root's report:")


def _scope_lines(report):
    """Display reported evidence boundaries; never promote metadata to protection."""
    scope = report.get('account_scope')
    account = report.get('account')
    if (not isinstance(scope, dict) or scope.get('schema') != 'megalodon-account-scope-v1'
            or account not in ('user', 'root') or scope.get('reported_account') != account
            or scope.get('user_view') != ('included' if account == 'user' else 'not_in_report')
            or scope.get('root_view') != ('included' if account == 'root' else 'not_in_report')):
        return ['Account scope metadata unavailable or inconsistent.',
                'System-wide protection: unverified.']
    lines = ['User-account report; root-account results are not included.' if account == 'user'
             else 'Root-account report; separate user-account results are not included.',
             'System-wide protection: unverified.']
    markers = scope.get('system_unit_markers')
    count = markers.get('count') if isinstance(markers, dict) else None
    if (isinstance(markers, dict) and markers.get('status') == 'observed'
            and type(count) is int and 0 < count <= 200):
        lines.append(f'System service-file markers observed: {count}. Configuration evidence only, not execution.')
    else:
        lines.append('System service-file markers: unknown. This does not establish absence of protection.')
    if report.get('root_schedule') and account == 'user':
        checks = report.get('checks')
        if isinstance(checks, list):
            categories = sum(isinstance(check, dict) and check.get('status') == 'findings' for check in checks)
            lines.append(f'User-account finding categories retained in JSON: {categories}; may be historical.')
        lines.append('This view does not display the saved user-account finding details.')
    return lines


def text(report):
    marks = dict(clean='ok', findings='!!', error='XX', never_run='--', watching='ok')
    # Status words shown on the page.
    out = [f'MEGALODON security report for {report["host"]} — {report["generated_at"]}', '',
           report['headline'], '', 'Account evidence:', *_scope_lines(report), '']
    if report.get('root_schedule'):
        return '\n'.join(out + [ELSEWHERE, '', f'  {report["root_schedule"]["command"]}', '']) + '\n'
    since = report.get('since_looked')
    if since:
        out.append(since['title'])
        for heading, rows in since['lines']:
            out += [f'  {heading}'] if heading else []
            out += [f'  {"     " if heading else ""}{row}' for row in rows]
        out += [f'  When you have looked, say so, and the next report starts from here: {since["command"]}', '']
    if report.get('ways_in'):
        from .ways_in import lines as way_lines
        out += [*way_lines(report['ways_in']), '']
    counts = ', '.join(f'{n} {level.lower()}' for level, n in report['counts'].items() if n) or 'no findings'
    cov = report['coverage']
    out.append(f'Findings: {counts}. Checks: {cov["ran"]} of {cov["checks"]} are running or have results'
               + (f', {cov["errors"]} could not run' if cov['errors'] else '')
               + (f', {cov["stale"]} out of date' if cov['stale'] else '') + '.')
    if _clock_line(report):
        out.append(_clock_line(report))
    if report['next_steps']:
        out += ['', 'What to do next:']
        for i, step in enumerate(report['next_steps'], 1):
            out += [f'  {i}. {step["text"]}', f'       {step["command"]}']
        if report.get('more_steps'):
            out.append(f'  …and {report["more_steps"]} more: each check below says what it needs.')
    for group in GROUPS:
        out += ['', group.upper()]
        for check in (c for c in report['checks'] if c['group'] == group):
            out.append(f'  [{marks.get(check["status"], "??")}] {check["title"]}: {check["status_text"]}')
            if check.get('fixes') and _fix_line(check['fixes']):
                out.append(f'       {_fix_line(check["fixes"])}')
                for fix in check['fixes']['items']:
                    out.append(f'       {fix["word"].upper():<13} {fix["name"]}'
                               + (f' ({fix["cves"]})' if fix['cves'] else '') + f': {fix["reason"]}')
                    out.append(f'                     Before: {fix["before"]}. Now: {fix["after"]}.')
                if check['fixes']['waiting']:
                    out.append(f'       {check["fixes"]["waiting"]}')
                if check['fixes']['more']:
                    out.append(f'       …and {check["fixes"]["more"]} more: '
                               f'{report.get("all_findings", ALL_FINDINGS)}')
            if check.get('ways'):
                out.append(f'       {check["ways"]["text"]}:')
                out += [f'         {line}' for line in check['ways']['items']]
                if check['ways']['more']:
                    out.append(f'         …and {check["ways"]["more"]} more: {report.get("all_findings", ALL_FINDINGS)}')
            for finding in check['findings']:
                where = f' — {finding["where"]}' if finding['where'] else ''
                out.append(f'       {finding["severity"]:<8} {finding["rule_id"]}{where}{_times(finding)}'
                           + _recorded_note(finding))
                if finding['meaning']:
                    out.append(f'                {finding["meaning"]}')
                for choice in finding['choices']:
                    out.append(f'                · {choice["label"]}: {choice["command"]}')
            if check.get('more'):
                out.append(f'       …and {check["more"]} more: {report.get("all_findings", ALL_FINDINGS)}')
            if check.get('not_kept'):
                out.append(f'       …and {check["not_kept"]} more that were counted but not kept')
            if check.get('gaps'):
                out.append(f'       Could not see: {"; ".join(check["gaps"])}')
    if report['incidents'] or report['incident_gap']:
        out += ['', 'INCIDENTS (findings the response engine joined, last week)']
        if report['incident_gap']:
            out.append(f'  {report["incident_gap"]}')
        for item in report['incidents']:
            done = f', {count(item["actions_applied"], "action")} carried out' if item['actions_applied'] else ''
            out.append(f'  {item["severity"]:<8} {item["incident"]}: {", ".join(item["rules"])} '
                       f'(seen by {", ".join(item["checks"])}){done}{_clock_note(item)}')
            if item.get('meaning'):
                out.append(f'           {item["meaning"]}')
            out += [f'           {said}' for said in (*item['returns'], *item['stage']['text'])]
            if item['weakness']['text']:
                out.append(f'           {item["weakness"]["text"]}')
            for choice in item['choices']:
                out.append(f'                · {choice["label"]}: {choice["command"]}')
    out += ['', 'HOW YOU ARE PROTECTED']
    for row in report['setup']:
        mark = 'ok' if row['ok'] else ('--' if row['ok'] is None else 'XX')
        fix = f' — {row["fix"]}' if row.get('fix') and row['ok'] is not True else ''
        out.append(f'  [{mark}] {row["text"]}{fix}')
    out += ['', 'Nothing in this report was carried out. Each command above is yours to run, or not.']
    return '\n'.join(out) + '\n'


# ------------------------------------------------------------------ HTML

PAGE_STYLE = '''
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1f;--soft:#5b5b63;--line:#e3e3e0;--crit:#b3261e;--high:#c2410c;
--med:#a16207;--low:#4b5563;--ok:#15803d;--code:#f1f1ee}
@media (prefers-color-scheme:dark){:root{--bg:#141416;--card:#1d1d21;--ink:#ececf0;--soft:#a3a3ad;--line:#2e2e34;
--crit:#f2b8b5;--high:#fdba74;--med:#fcd34d;--low:#cbd5e1;--ok:#86efac;--code:#26262c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}main{max-width:980px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:1.5rem;margin:0 0 4px}h2{font-size:1.1rem;margin:32px 0 12px}p{margin:6px 0}.soft{color:var(--soft)}
.verdict{border-radius:12px;padding:18px 20px;margin:16px 0;background:var(--card);border:1px solid var(--line);
border-left:6px solid var(--ok)}.verdict.act{border-left-color:var(--crit)}.verdict.review{border-left-color:var(--med)}
.verdict.gaps{border-left-color:var(--high)}.verdict.elsewhere{border-left-color:var(--low)}.verdict strong{font-size:1.15rem}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}.pill{border-radius:999px;padding:2px 10px;font-size:.85rem;
border:1px solid var(--line)}.CRITICAL{color:var(--crit)}.HIGH{color:var(--high)}.MEDIUM{color:var(--med)}
.LOW,.INFO{color:var(--low)}ol{padding-left:22px}li{margin:6px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0}
details>summary{cursor:pointer;padding:12px 14px;list-style:none;display:flex;gap:10px;align-items:baseline}
details>summary::-webkit-details-marker{display:none}.status{font-size:.8rem;font-weight:600;min-width:5.5em}
.s-clean,.s-watching{color:var(--ok)}.s-findings{color:var(--high)}.s-error{color:var(--crit)}.s-never_run{color:var(--soft)}
.body{padding:0 14px 12px}.finding{border-top:1px solid var(--line);padding:10px 0}.sev{font-weight:700;font-size:.8rem}
code{background:var(--code);border-radius:5px;padding:1px 5px;font-size:.85rem;word-break:break-all}
.choice{margin:4px 0 4px 2px}.choice .label{color:var(--soft)}table{border-collapse:collapse;width:100%}
td{padding:8px 6px;border-top:1px solid var(--line);vertical-align:top}.mark{font-weight:700;width:2.5em}
footer{margin-top:40px;color:var(--soft);font-size:.9rem}
'''


def _e(value):
    return html.escape(str(value), quote=True)


def _choice_html(choice):
    note = f' <span class="soft">({_e(choice["note"])})</span>' if choice.get('note') else ''
    return (f'<div class="choice"><span class="label">{_e(choice["label"])}:</span> '
            f'<code>{_e(choice["command"])}</code>{note}</div>')


def _fixes_html(fixes, report):
    if not _fix_line(fixes):
        return ''
    level = dict(still_present='s-findings', cannot_tell='s-never_run', fixed='s-clean')
    rows = ''.join(f'<div class="finding"><span class="status {level[f["outcome"]]}">{_e(f["word"].capitalize())}</span> '
                   f'<strong>{_e(f["name"])}</strong>' + (f' <span class="soft">({_e(f["cves"])})</span>' if f['cves'] else '')
                   + f'<p>{_e(f["reason"])}</p><p class="soft">Before: {_e(f["before"])}. Now: {_e(f["after"])}.</p></div>'
                   for f in fixes['items'])
    waiting = f'<p>{_e(fixes["waiting"])}</p>' if fixes['waiting'] else ''
    more = (f'<p class="soft">…and {fixes["more"]} more: <code>{_e(report.get("all_findings", ALL_FINDINGS))}</code></p>'
            if fixes['more'] else '')
    return f'<p><strong>{_e(_fix_line(fixes))}</strong></p>{rows}{more}{waiting}'


def page(report):
    from . import ways_in
    scope_html = ('<section class="card body" aria-label="Account evidence"><strong>Account evidence</strong>'
                  + ''.join(f'<p>{_e(line)}</p>' for line in _scope_lines(report)) + '</section>')
    since = report.get('since_looked')
    since_html = '' if not since else (
        f'<section class="card body" aria-labelledby="since"><h2 id="since" style="margin-top:12px">{_e(since["title"])}</h2>'
        + ''.join((f'<h3 style="font-size:1rem;margin:12px 0 4px">{_e(heading)}</h3>' if heading else '')
                  + ('<ul>' + ''.join(f'<li style="overflow-wrap:anywhere">{_e(row)}</li>' for row in rows) + '</ul>' if heading
                     else ''.join(f'<p>{_e(row)}</p>' for row in rows)) for heading, rows in since['lines'])
        + f'<p class="soft">When you have looked, say so, and the next report starts from here: '
        f'<code>{_e(since["command"])}</code></p></section>')
    if report.get('root_schedule'):
        # As in the text: this account's older results and root's setup would read as how things are now.
        report = dict(report, checks=[], incidents=[], incident_gap=None, setup=[], clock_quality=None,
                      counts={level: 0 for level in report['counts']})
    counts = ''.join(f'<span class="pill {level}">{n} {level.lower()}</span>'
                     for level, n in report['counts'].items() if n) or '<span class="pill">no findings</span>'
    if report.get('root_schedule'):
        counts = ''
    clock = f'<p class="soft">{_e(_clock_line(report))}</p>' if _clock_line(report) else ''
    steps = ''.join(f'<li>{_e(step["text"])}<br><code>{_e(step["command"])}</code></li>'
                    for step in report['next_steps'])
    groups = []
    for group in GROUPS:
        cards = []
        for check in (c for c in report['checks'] if c['group'] == group):
            findings = []
            for f in check['findings']:
                where = (f' — <code>{_e(f["where"])}</code>' if f['where'] else '') + _e(_times(f) + _recorded_note(f))
                meaning = f'<p>{_e(f["meaning"])}</p>' if f['meaning'] else ''
                detail = f'<p class="soft">{_e(f["detail"])}</p>' if f['detail'] else ''
                findings.append(f'<div class="finding"><span class="sev {f["severity"]}">{f["severity"]}</span> '
                                f'{_e(f["rule_id"])}{where}{meaning}{detail}'
                                + ''.join(_choice_html(c) for c in f['choices']) + '</div>')
            if check.get('more'):
                findings.append(f'<p class="soft">…and {check["more"]} more: <code>{_e(report.get("all_findings", ALL_FINDINGS))}</code></p>')
            if check.get('not_kept'):
                findings.append(f'<p class="soft">…and {check["not_kept"]} more that were counted but not kept</p>')
            fixes = _fixes_html(check['fixes'], report) if check.get('fixes') else ''
            if check.get('ways'):
                more = (f'<li>…and {check["ways"]["more"]} more: <code>{_e(report.get("all_findings", ALL_FINDINGS))}</code>'
                        '</li>' if check['ways']['more'] else '')
                findings.append(f'<p><strong>{_e(check["ways"]["text"])}</strong></p><ul>'
                                + ''.join(f'<li>{_e(line)}</li>' for line in check['ways']['items']) + more + '</ul>')
            extra = (f'<p class="soft">Could not see: {_e("; ".join(check["gaps"]))}</p>' if check['gaps'] else '')
            run = f'<p class="soft">Last run {_e(check["last_run"])} UTC{_e(_clock_note(check))}</p>' if check.get('last_run') else ''
            nxt = f'<p>Run it: <code>{_e(check["next"])}</code></p>' if check.get('next') else ''
            open_ = ' open' if check['status'] in ('findings', 'error') else ''
            cards.append(f'<div class="card"><details{open_}><summary><span class="status s-{check["status"]}">'
                         f'{_e(STATUS_WORDS[check["status"]])}</span><span><strong>{_e(check["title"])}'
                         f'</strong> — {_e(check["status_text"])}</span></summary><div class="body">'
                         f'<p class="soft">{_e(check["why"])}</p>{run}{nxt}{extra}{fixes}{"".join(findings)}</div>'
                         f'</details></div>')
        if cards:
            groups.append(f'<h2>{_e(group)}</h2>' + ''.join(cards))
    incidents = ''
    if report['incidents'] or report['incident_gap']:
        rows = ''.join(
            f'<div class="card"><div class="body" style="padding-top:12px"><span class="sev {i["severity"]}">'
            f'{i["severity"]}</span> <strong>{_e(", ".join(i["rules"]))}</strong> '
            f'<span class="soft">— seen by {_e(", ".join(i["checks"]))}, {_e(i["first"])} to {_e(i["last"])}'
            + (f', {count(i["actions_applied"], "action")} carried out' if i['actions_applied'] else '') + _e(_clock_note(i)) + '</span>'
            + (f'<p>{_e(i["meaning"])}</p>' if i.get('meaning') else '')
            + ''.join(f'<p>{_e(said)}</p>' for said in (*i['returns'], *i['stage']['text']))
            + (f'<p>{_e(i["weakness"]["text"])}</p>' if i['weakness']['text'] else '')
            + ''.join(_choice_html(c) for c in i['choices']) + '</div></div>' for i in report['incidents'])
        gap = f'<p class="soft">{_e(report["incident_gap"])}</p>' if report['incident_gap'] else ''
        incidents = '<h2>Incidents: findings joined into one story, last week</h2>' + gap + rows
    setup = ''.join(
        f'<tr><td class="mark {"s-clean" if r["ok"] else ("s-never_run" if r["ok"] is None else "s-error")}">'
        f'{"ok" if r["ok"] else ("—" if r["ok"] is None else "!")}</td><td>{_e(r["text"])}'
        + (f'<br><code>{_e(r["fix"])}</code>' if r.get('fix') and r['ok'] is not True else '') + '</td></tr>'
        for r in report['setup'])
    cov = report['coverage']
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f'<title>Security report — {_e(report["host"])}</title><style>{PAGE_STYLE}{ways_in.STYLE}</style></head><body><main>'
            f'<h1>Security report</h1><p class="soft">{_e(report["host"])} · {_e(report["generated_at"])} UTC · '
            + (f'{cov["ran"]} of {cov["checks"]} checks running or with results' if report['setup'] else
               "root's checks") + '</p>'
            f'<div class="verdict {report["verdict"]}"><strong>{_e(report["headline"])}</strong>'
            f'<div class="counts">{counts}</div>{clock}</div>'
            + since_html + (ways_in.html(report['ways_in']) if report.get('ways_in') else '') + scope_html
            + (f'<h2>What to do next</h2><ol>{steps}</ol>' if steps else '')
            + (f'<p class="soft">…and {report["more_steps"]} more: each check below says what it needs.</p>'
               if report.get('more_steps') else '')
            + ''.join(groups) + incidents
            + (f'<h2>How you are protected</h2><div class="card"><table>{setup}</table></div>' if setup else
               f'<p class="soft">{_e(ELSEWHERE)}</p>')
            + '<footer>Nothing in this report was carried out. Each command is yours to run, or not. Everything a '
            'finding names can be chosen by an attacker: read commands before running them.</footer>'
            '</main></body></html>\n')


def write(path, content):
    """Write the report privately (mode 600): it names programs, files and addresses on this machine."""
    from .timeline import write_private
    return write_private(Path(path).expanduser(), content)
