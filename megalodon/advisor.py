"""Advice for the owner: what a finding means, what to do about it, and which traps to set.

The advice comes from fixed rules in this file, and a local AI model may add to it when the owner asks. The model is
handed a closed case: rule names from ``SIGNS``, severities, counts and ages. No address, app, path, name or log
line is in it, so nothing an attacker wrote reaches the model. It answers with identifiers from the lists it was
given, and a few sentences of its own that are shown as its own.

What the model can change is small on purpose. It may put a step first, add one from the list, suggest a trap and
raise the urgency by one level. It cannot lower the urgency, remove a step, name a target, or do anything: this
module changes nothing on the machine and has no way to ask for an action. Without a model, or when its answer does
not fit, the advice from the rules stands on its own.

It runs on Linux and on Windows, so it uses the standard library only.
"""
from __future__ import annotations

from http.client import HTTPConnection, HTTPException
import json
import re
import socket
from threading import Lock
import time

from .analyst import ANSWER, METHOD, lessons
from .execution_boundary import require_effects_allowed
from .rule_catalog import PLAIN_WORDS

CASE_SCHEMA = 'megalodon-advice-case-v1'
ADVICE_SCHEMA = 'megalodon-advice-v1'
CHECK_SCHEMA = 'megalodon-advice-check-v1'
SYSTEMS = ('linux', 'windows')
SEVERITIES = ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
LEVELS = ('watch', 'look_today', 'act_now')
LEVEL_WORDS = {'watch': 'Keep watching', 'look_today': 'Look at this today', 'act_now': 'Act on this now'}
MAX_FINDINGS = 12
OTHER = 'OTHER_FINDING'

# ---------------------------------------------------------------- what a finding is about
SCANNING = ('PORT_SCAN', 'SLOW_SCAN', 'SEQUENTIAL_SCAN', 'HOST_SWEEP', 'SHARED_PORT_SCAN')
FLOODS = ('SYN_FLOOD', 'DISTRIBUTED_SYN_FLOOD', 'UDP_REFLECTION', 'UDP_FLOOD')
GUESSING = ('BRUTE_FORCE', 'SLOW_BRUTE_FORCE', 'DISTRIBUTED_BRUTE_FORCE')
LEAVING = ('DATA_EXFILTRATION', 'SLOW_EXFILTRATION', 'DNS_TUNNELING', 'DNS_TUNNEL_CHURN', 'DNS_TUNNEL_VOLUME',
           'ICMP_TUNNEL')
LOCAL_NETWORK = ('ARP_SPOOFING', 'ROGUE_DHCP', 'NDP_SPOOFING', 'ROGUE_IPV6_ROUTER')
_AREA = {**dict.fromkeys(SCANNING, 'scan'), **dict.fromkeys(GUESSING, 'signin'), **dict.fromkeys(LEAVING, 'leaving'),
         **dict.fromkeys(LOCAL_NETWORK, 'network'), **dict.fromkeys(FLOODS, 'scan'), 'DECOY_TOUCH': 'trap',
         'OAST_CALLBACK': 'scan', 'LATERAL_NEW_EDGE': 'intrusion', 'IOC_MATCH': 'leaving'}
# rule: (area, what was seen). The network rules keep the catalog's own words.
SIGNS = {rule: (_AREA.get(rule, 'app'), words[0]) for rule, words in PLAIN_WORDS.items()}
SIGNS.update({
    # Scanning and guessing
    'WEB_PATH_SCAN': ('scan', 'One address asked a web server here for many pages that do not exist.'),
    'WEB_PARAM_SCAN': ('scan', 'One address tried many different inputs on one web page.'),
    'WEB_ID_WALK': ('scan', 'One address walked through numbered records on a web server.'),
    'WEB_ATTACK_SENT': ('scan', 'One address sent a web server here a known kind of attack. Whether it worked is not known.'),
    'WEB_REFUSAL_RUN': ('scan', 'One address tried many pages of a web server here that are shut, and was refused.'),
    'WEB_LOGIN_GUESSING': ('signin', 'Many sign-ins on a web site here were refused. If one was then let through, a '
                           'guessed password may have worked.'),
    'WEB_SESSION_TRAVELED': ('signin', 'One signed-in session on a web site here was used from two far-apart networks '
                             'at once. It may be a shared or roaming session, or someone else using it.'),
    'WEB_REQUEST_FLOOD': ('scan', 'A web server here was asked for far more than usual. It may be a flood, or many '
                          'visitors at once.'),
    'WEB_UNFINISHED_REQUESTS': ('scan', 'Many requests to a web server here were started and never finished.'),
    'WEB_SHARED_SCAN': ('scan', 'Many networks together asked a web server here for pages that do not exist.'),
    'WEB_SHARED_LOGIN_GUESSING': ('signin', 'Many networks together were refused sign-ins on a web site here.'),
    'WEB_BULK_DOWNLOAD': ('leaving', 'One address copied a very large part of a web site here. It may be a device of yours.'),
    'WEB_UPLOAD_SCRIPT_ANSWERED': ('intrusion', 'A program answered from a folder of a web site here that is meant for '
                                   'uploads.'),
    'PRESSURE_SYN_QUEUE': ('scan', 'This machine was asked for more connections than it could remember. It may be a '
                           'flood, or a very busy hour.'),
    'PRESSURE_ACCEPT_QUEUE': ('app', 'A program here could not take connections as fast as they came.'),
    'PRESSURE_UDP_DROPPED': ('app', 'Packets came faster than a program here read them.'),
    'PRESSURE_CPU_DROPPED': ('app', 'This machine lost packets before any program saw them.'),
    'TRAP_TRAIL_FOLLOWED': ('scan', 'Someone read the error page of a trap on a web site here and used what it says.'),
    'WEB_TRIPWIRE': ('scan', 'Someone asked a web server here for a trap address you set.'),
    'AI_SURFACE_PROBE': ('scan', 'Someone looked for a local AI server on this web server.'),
    'AUTOMATED_CAMPAIGN': ('scan', 'One attacker tried many different kinds of attack within minutes.'),
    'SSH_SCAN': ('scan', 'Traffic matched the SSH rule on TCP port 22. Automatic retries can repeat this warning. '
                 'Check the source process and login records. The alert alone cannot identify an app or prove a login.'),
    'AUTH_FAILURE_BURST': ('signin', 'Many sign-ins failed in a short time.'),
    'AUTH_DISTRIBUTED_GUESSING': ('signin', 'Many different networks tried passwords on one account here.'),
    'AUTH_SLOW_GUESSING': ('signin', 'One address kept trying passwords for hours, slowly.'),
    'AUTH_SUCCESS_DURING_GUESSING': ('signin', 'Someone signed in from a new place while many networks were guessing '
                                     'that account. It may be you, or a guessed password may have worked.'),
    'MAIL_LOGIN_GUESSING': ('signin', 'One address was refused many mail sign-ins.'),
    'PASSWORD_SPRAY': ('signin', 'One source tried passwords on many accounts.'),
    'AUTH_SUCCESS_AFTER_FAILURES': ('intrusion', 'A sign-in worked after many failed ones, as a guessed password does.'),
    'LOCAL_LOGIN_FAILURES': ('signin', 'Sign-ins at this machine failed several times.'),
    'SUDO_FAILURES': ('signin', 'Administrator password attempts failed several times.'),
    'SUDO_DENIED': ('signin', 'An account without administrator rights tried to use them.'),
    # Intrusion
    'LOGIN_NEW_SOURCE': ('signin', 'An account signed in from a place it has not used before.'),
    'LOGIN_NEW_KEY': ('signin', 'An account signed in with a key it has not used before.'),
    'LOGIN_NEW_ACCOUNT': ('signin', 'An account that had not signed in before did.'),
    'LOGIN_ROOT_REMOTE': ('intrusion', 'The administrator account signed in from another machine.'),
    'LOGIN_SERVICE_ACCOUNT': ('intrusion', 'An account that no person uses signed in.'),
    'LOGIN_UNUSUAL_HOUR': ('signin', 'An account signed in at an hour it does not usually.'),
    'BREAKOUT': ('intrusion', 'Within an hour of tries to get in, there was a sign that one of them worked.'),
    'ACCOUNT_CREATED': ('intrusion', 'A new account was made.'),
    'PRIVILEGE_GRANT': ('intrusion', 'An account was given more rights.'),
    'STDIO_SHELL_ON_NETWORK': ('intrusion', 'A command prompt is connected to another machine, as remote control is.'),
    'SHELL_HOLDS_SOCKET': ('intrusion', 'A command prompt holds a network connection.'),
    'PIPED_TO_SHELL': ('intrusion', 'Something from the network was fed straight into a command prompt.'),
    'SERVICE_SPAWNED_SHELL': ('intrusion', 'A web, database or mail service started a command prompt.'),
    'SERVICE_SPAWNED_TOOL': ('intrusion', 'A web, database or mail service started a tool attackers use.'),
    'EXECUTABLE_IN_MEMORY': ('intrusion', 'A program runs from memory, with no file on disk.'),
    'EXECUTABLE_IN_TEMPORARY': ('app', 'A program runs from a temporary folder.'),
    'MEMORY_ELF_IN_ANONYMOUS': ('intrusion', 'Program code was found loaded into the memory of another program.'),
    'WEB_SHELL_PATTERN': ('intrusion', 'A file on the web server looks like a remote-control page.'),
    'SCRIPT_IN_UPLOAD_FOLDER': ('intrusion', 'A script appeared in a folder meant for uploads.'),
    'PERSISTENCE_ADDED': ('intrusion', 'Something was set to start by itself.'),
    'HIDDEN_PROCESS': ('intrusion', 'A program is hidden from the normal list of programs.'),
    'HIDDEN_MODULE': ('intrusion', 'Part of the system kernel is hidden.'),
    'HIDDEN_PORT': ('intrusion', 'A port is in use but hidden from the normal list.'),
    'CREDENTIAL_THEN_UPLOAD': ('leaving', 'A program opened stored passwords or keys, and then it, or one it '
                                          'works with, connected to the internet.'),
    'CREDENTIAL_SWEEP': ('intrusion', 'One program opened many stored passwords or keys.'),
    'CREDENTIAL_READ_BY_DROPPED_TOOL': ('intrusion', 'A program from a temporary folder opened stored passwords or keys.'),
    'CREDENTIAL_READ': ('app', 'An unexpected program opened stored passwords or keys.'),
    'SENSOR_CODE_CHANGED': ('intrusion', 'The security program itself was changed.'),
    'CLAMAV_SIGNATURE': ('malware', 'A virus scanner recognised a file as malware.'),
    'YARA_RULE_MATCH': ('malware', 'A file matched one of the owner\'s own malware rules.'),
    'RANSOMWARE_ENCRYPTION': ('ransomware', 'Many files are being encrypted.'),
    'RANSOMWARE_MASS_WRITE': ('ransomware', 'One program is rewriting many files quickly.'),
    'RANSOM_NOTE': ('ransomware', 'A file that looks like a ransom demand appeared.'),
    'OUTBOUND_FROM_TEMPORARY': ('leaving', 'A program in a temporary folder connected to the internet.'),
    'OUTBOUND_TO_WATCHLISTED_NAME': ('leaving', 'A program contacted a name on a list of known bad places.'),
    'REPUTATION_BLOCK': ('leaving', 'The built-in protection stopped a connection to a place with a bad reputation.'),
    'NEW_OUTBOUND_PROGRAM': ('app', 'A program connected to the internet for the first time.'),
    'FIRST_CONNECTION': ('app', 'An app opened its first connection since watching started.'),
    # Doors
    'NEW_LISTENER': ('door', 'An app started waiting for connections.'),
    'LISTENER_EXPOSED': ('door', 'An app now waits for connections on more of this machine\'s addresses.'),
    'LISTENER_PROGRAM_CHANGED': ('door', 'A different app now waits on a port another one had.'),
    'AI_SERVICE_EXPOSED': ('door', 'A port that AI tools use may be open to other devices.'),
    'ADB_EXPOSED': ('door', 'A port that phone debugging uses may be open to other devices.'),
    'WARNING_PATTERN': ('app', 'Traffic matched a published warning pattern.'),
    # AI assistants
    'AI_REMOTE_CONTROL': ('assistant', 'An AI assistant here can be steered from another device. This may be the '
                                       "owner's own use."),
    'AI_REMOTE_CONTROL_STANDING': ('assistant', 'An AI assistant that another device can steer stays on in the '
                                                "background. This may be the owner's own use."),
    'AI_REMOTE_CONTROL_NO_APPROVALS': ('assistant', 'An AI assistant that another device can steer runs commands '
                                                    'without asking first.'),
    'AI_CONTROL_PORT': ('assistant', 'An AI assistant takes instructions on a port other machines can reach.'),
    'AI_REMOTE_CONTROL_OUT_OF_PLACE': ('intrusion', 'An AI assistant that another device can steer runs from a '
                                                    'temporary folder or an account no person uses.'),
    'AI_ATTACK_AGENT': ('app', 'A program named like an AI tool for testing attacks runs here.'),
    # Traps
    'CANARY_READ': ('trap', 'A decoy file was opened.'),
    'CANARY_MODIFIED': ('trap_changed', 'A decoy file was changed, as ransomware does.'),
    'CANARY_REMOVED': ('trap_changed', 'A decoy file was deleted, moved or renamed.'),
    'LURE_FOLLOWED': ('trap', 'Someone followed a note left as bait for AI attack tools.'),
    'LURE_USED': ('trap', 'Someone used the made-up account or page from a decoy file.'),
    OTHER: ('app', 'Another check reported something it has no advice for.'),
})

# Checks with many names for much the same thing share their words.
for _area, _means, _rules in (
        ('tamper', 'A log, a command history or stored evidence was cut, rewritten or removed.',
         'COMMAND_LOG_FORGED COMMAND_LOG_GAP COMMAND_LOG_TRUNCATED COMMAND_LOG_LOST COMMAND_LOG_ROLLED_BACK LOG_DELETED '
         'LOG_REWRITTEN LOG_TRUNCATED JOURNAL_ARCHIVE_CHANGED JOURNAL_ENTRIES_REMOVED JOURNAL_FILE_DELETED '
         'SHIPPED_COMMANDS_GAP SHIPPED_COMMANDS_REWRITTEN SHIPPED_EVIDENCE_CHANGED HEARTBEAT_FORGED HEARTBEAT_REPLAYED'),
        ('tamper', 'A security check, or its settings, was changed, stopped or removed.',
         'ALERTS_CONFIG_CHANGED ALLOW_LIST_CHANGED CONFIG_REMOVED DETECTION_RULES_CHANGED ENFORCEMENT_CHANGED '
         'HEARTBEAT_CONFIG_CHANGED HEARTBEAT_REPORTS_TAMPER HEARTBEAT_SILENT SCHEDULE_CHANGED SCHEDULE_REMOVED '
         'SENSOR_CODE_ADDED SENSOR_CODE_REMOVED TAMPER_BASELINE_LOST WATCH_DISABLED WATCH_OVERDUE WATCH_STOPPED'),
        ('tamper', 'Something that runs when this machine starts, or deep in the system, was added or changed.',
         'BOOT_FILE_ADDED BOOT_FILE_CHANGED BOOT_FILE_REMOVED BOOT_PACKAGE_MISMATCH CMDLINE_WEAKENED LOCKDOWN_WEAKENED '
         'MODULE_SIGNATURES_OFF SECURE_BOOT_DISABLED MEASURED_BOOT_MISMATCH EBPF_NEW_PROGRAM EBPF_PROGRAM_CHANGED '
         'EBPF_UNPRIVILEGED_ENABLED PACKAGE_MANAGER_HOOK_ADDED PACKAGE_MANAGER_HOOK_SUSPICIOUS PACKAGE_SOURCE_CHANGED '
         'PACKAGE_SOURCE_REDIRECTED PACKAGE_CONFIG_REDIRECTED SIGNING_KEY_ADDED TRUST_ROOT_ADDED '
         'TRUST_BROWSER_ROOT_ADDED'),
        ('intrusion', 'A program or file is hidden, or hides what it does.',
         'EBPF_HIDDEN_PROGRAM EBPF_LOADED_BY_DROPPED_TOOL HIDDEN_DIRECTORY HIDDEN_FILE PRELOAD_LIBRARY '
         'MEMORY_EXECUTABLE_MEMFD FILE_CAPABILITY_BACKDOOR'),
        ('intrusion', 'A file that a web server would run appeared or was replaced.',
         'CODE_IN_NON_SCRIPT_FILE WEB_SCRIPT_ADDED WEB_SCRIPT_DROPPED_AND_REMOVED WEB_SCRIPT_REPLACED_BY_LINK'),
        ('intrusion', 'A program may have broken out of its container.', 'CONTAINER_ESCAPE ESCAPE_HOOK_SET'),
        ('exposed', 'A password, key or private file can be read by others.',
         'CREDENTIAL_FILE_EXPOSED PRIVATE_KEY_EXPOSED SECRET_FILE_IN_WEB_ROOT SECRET_IN_COMMAND_LINE '
         'SECRET_IN_EXPOSED_FILE SECRET_IN_WEB_ROOT VERSION_CONTROL_IN_WEB_ROOT'),
        ('door', 'A service here can be reached without a sign-in, or gives away control of this machine.',
         'OPEN_CODE_RUNNER OPEN_DATA_STORE OPEN_REMOTE_DESKTOP ROOT_CODE_RUNNER_LOCAL RUNTIME_API_EXPOSED '
         'RUNTIME_SOCKET_WORLD_WRITABLE'),
        ('outdated', 'Software here has known holes, and a fix is waiting.',
         'EXPLOITED_CVE_PRESENT FIX_NOT_RUNNING_EXPOSED KERNEL_FIX_NOT_RUNNING KNOWN_CVES_PRESENT '
         'SECURITY_UPDATES_PENDING VULNERABLE_EXPOSED_SERVICE'),
        ('app', 'A new device was plugged in, or one changed what it is.',
         'DEVICE_GAINED_FUNCTIONS NEW_NETWORK_ADAPTER NEW_THUNDERBOLT_DEVICE NEW_USB_KEYBOARD')):
    SIGNS.update((rule, (_area, _means)) for rule in _rules.split())

# ---------------------------------------------------------------- what the owner can do
# id: words, or words by system. No step is carried out by MEGALODON.
STEPS = {
    'disconnect': 'Take this machine off the network until you have looked: unplug the cable or turn Wi-Fi off.',
    'save_evidence': dict(linux='Keep the evidence before you delete anything: run `megalodon report`.',
                          windows='Keep the evidence before you delete anything: open Reports and press Make report now.'),
    'virus_scan': dict(linux='Scan for malware: `megalodon malware check`.',
                       windows='Run a full virus scan: Setup, Windows Security.'),
    'check_signins': dict(linux='Look for sign-ins you do not recognise: `megalodon logins check`.',
                          windows='Look for sign-ins you do not recognise: Setup, Event Viewer, Windows Logs, Security.'),
    'change_password': 'From another device, change the password of any account that may be known to someone else, and '
                       'turn on two-step sign-in where you can.',
    'protect_backup': 'Check that your backup is recent, and keep it disconnected from this machine.',
    'close_doors': dict(linux='Close what does not need to accept connections: `megalodon listeners check` lists it.',
                        windows='Close apps that do not need to accept connections: Evidence, Listening.'),
    'check_firewall': dict(linux='Check that your firewall is on and lets in only what you need.',
                           windows='Check that Windows Firewall is on for every network type: Sensors.'),
    'find_device': 'Find the device that did it. If it is on your network and is not yours, change the Wi-Fi password.',
    'find_app': dict(linux='Find the program behind it: `megalodon timeline show` names it.',
                     windows='Find the app behind it: open the finding, then look for the app in Evidence.'),
    'install_updates': dict(linux='Install the waiting updates, then restart: `megalodon vulns check` lists them.',
                            windows='Install the waiting updates, then restart: Windows Update.'),
    'end_remote_ai': dict(linux='Turn the assistant\'s remote mode off if you do not need it: `megalodon assistants check` '
                                'says how.',
                          windows='Turn the assistant\'s remote mode off if you do not need it, in its own settings.'),
    'check_ai_account': 'In the assistant\'s account, look at the list of devices and sessions. Remove any you do not know, '
                        'then change the password.',
    'was_it_you': 'Check whether you, an update, a backup or a tool you run did this at that time.',
}
# What to do about each area, most urgent first.
ADVICE = {
    'scan': ('was_it_you', 'close_doors', 'check_firewall', 'find_device'),
    'signin': ('was_it_you', 'check_signins', 'change_password', 'check_firewall'),
    'intrusion': ('disconnect', 'save_evidence', 'check_signins', 'virus_scan', 'change_password'),
    'malware': ('disconnect', 'virus_scan', 'save_evidence', 'change_password'),
    'ransomware': ('disconnect', 'protect_backup', 'save_evidence', 'virus_scan'),
    'leaving': ('find_app', 'was_it_you', 'virus_scan', 'save_evidence'),
    'network': ('was_it_you', 'find_device', 'change_password'),
    'door': ('was_it_you', 'find_app', 'close_doors', 'check_firewall'),
    'assistant': ('was_it_you', 'check_ai_account', 'end_remote_ai'),
    'tamper': ('was_it_you', 'save_evidence', 'disconnect', 'check_signins', 'virus_scan'),
    'exposed': ('close_doors', 'change_password', 'was_it_you'),
    'outdated': ('install_updates', 'close_doors', 'check_firewall'),
    'app': ('was_it_you', 'find_app', 'virus_scan'),
    'trap': ('was_it_you', 'disconnect', 'save_evidence', 'check_signins', 'virus_scan'),
    'trap_changed': ('was_it_you', 'disconnect', 'protect_backup', 'save_evidence', 'virus_scan'),
}
# Areas where a HIGH finding cannot wait. A scan reached a door; it does not show that anyone came in.
URGENT = ('intrusion', 'malware', 'ransomware', 'trap', 'trap_changed')
# Areas where even a CRITICAL finding is a weakness or a knock on the door, not a sign that someone is inside.
WEAKNESS = ('scan', 'door', 'assistant', 'exposed', 'outdated')

# ---------------------------------------------------------------- traps the owner can set
TRAPS = {
    'decoy_files': dict(name='Decoy files', what='Files that look worth stealing and that nobody has a reason to touch. '
                        'Opening, changing or deleting one is reported.', areas=('intrusion', 'signin', 'ransomware',
                                                                                 'malware', 'leaving', 'door', 'trap'),
                        linux='megalodon canary plant --dir ~/Documents/Accounts --manifest ~/.config/megalodon/canary.json',
                        windows='Guardian, Set decoy files'),
    'decoy_ports': dict(name='Decoy ports', what='Ports that no service here uses. Anyone who knocks on one is looking '
                        'around.', areas=('scan', 'signin', 'network'),
                        linux='set decoy_ports = [2222, 3390, 4455] under [threat_detection] in your settings file'),
    'agent_lure': dict(name='A note for AI attack tools', what='A note that an AI agent driving an attack would act on '
                       'and a person would not.', areas=('scan', 'intrusion'),
                       linux='add --lure to `megalodon canary plant`'),
}


class AdviceError(ValueError):
    """Why there is no advice, in words for the owner."""


class ProviderError(AdviceError):
    """Local transport failure. Repeated attempts should wait."""


def _row(rule, severity, count, minutes):
    return dict(rule=rule if type(rule) is str and rule in SIGNS else OTHER,
                severity=severity if severity in SEVERITIES else 'LOW', count=min(max(int(count), 1), 9999),
                minutes_ago=None if minutes is None else min(max(int(minutes), 0), 10080))


def make_case(system, findings, *, traps_set=()):
    """A closed case from (rule, severity, count, minutes ago) rows. Whatever is not known here is `OTHER_FINDING`."""
    if system not in SYSTEMS:
        raise AdviceError('unknown system')
    rows = {}
    for found in findings:
        row = _row(*found)
        old = rows.get(row['rule'])
        if old:
            seen = [r['minutes_ago'] for r in (old, row) if r['minutes_ago'] is not None]
            row = dict(row, severity=max(old['severity'], row['severity'], key=SEVERITIES.index),
                       count=min(old['count'] + row['count'], 9999), minutes_ago=min(seen, default=None))
        rows[row['rule']] = row
    ordered = sorted(rows.values(), key=lambda r: (-LEVELS.index(level_of(r)), -SEVERITIES.index(r['severity']),
                                                   r['minutes_ago'] if r['minutes_ago'] is not None else 10081, r['rule']))
    kept = [dict(id=f'f{i}', **row) for i, row in enumerate(ordered[:MAX_FINDINGS], 1)]
    return dict(schema=CASE_SCHEMA, system=system, findings=kept, left_out=len(ordered) - len(kept),
                traps_set=sorted(t for t in set(traps_set) if t in TRAPS))


def level_of(finding):
    area, rank = SIGNS[finding['rule']][0], SEVERITIES.index(finding['severity'])
    if (area in URGENT and rank >= SEVERITIES.index('HIGH')) or (area not in WEAKNESS and rank == SEVERITIES.index('CRITICAL')):
        return 'act_now'
    return 'look_today' if rank >= SEVERITIES.index('MEDIUM') else 'watch'


def step_words(step, system):
    words = STEPS[step]
    return words if type(words) is str else words[system]


def open_traps(case):
    """Traps this system can set and does not have yet, those that fit what was found first."""
    areas = {SIGNS[f['rule']][0] for f in case['findings']}
    traps = [t for t, trap in TRAPS.items() if case['system'] in trap and t not in case['traps_set']]
    return sorted(traps, key=lambda t: not areas & set(TRAPS[t]['areas']))


def from_rules(case):
    """The advice without a model: always the same for the same case."""
    level, steps = 'watch', []
    for finding in case['findings']:
        level = max(level, level_of(finding), key=LEVELS.index)
    for finding in case['findings']:
        # Steps for what matters most. A quiet change does not add its own to a list about a break-in.
        if level_of(finding) == level:
            steps += [s for s in ADVICE[SIGNS[finding['rule']][0]] if s not in steps]
    return dict(level=level, steps=steps[:6], traps=open_traps(case)[:2] if case['findings'] else open_traps(case)[:1])


def advise(case, reply=None):
    """The advice the owner reads: the rules', with what a model's checked `reply` adds."""
    system, base = case['system'], from_rules(case)
    level, steps, traps, raised, first = base['level'], base['steps'], base['traps'], False, []
    if reply:
        if LEVELS.index(reply['level']) > LEVELS.index(level):
            level, raised = LEVELS[LEVELS.index(level) + 1], True
        first = reply['steps']
        steps = [*[s for s in first if s in steps], *[s for s in steps if s not in first],
                 *[s for s in first if s not in steps]]
        if level == base['level'] == 'act_now':
            # In an emergency the rules' first two steps stay first: a model does not talk the owner out of them.
            steps = [*base['steps'][:2], *[s for s in steps if s not in base['steps'][:2]]]
        traps = list(dict.fromkeys([*reply['traps'], *traps]))
    return dict(schema=ADVICE_SCHEMA, system=system, level=level, headline=LEVEL_WORDS[level], raised_by_model=raised,
                findings=[dict(f, means=SIGNS[f['rule']][1]) for f in case['findings']], left_out=case['left_out'],
                steps=[dict(id=s, text=step_words(s, system), by=[*(['rules'] if s in base['steps'] else []),
                                                                  *(['model'] if s in first else [])]) for s in steps],
                traps=[dict(id=t, name=TRAPS[t]['name'], what=TRAPS[t]['what'], how=TRAPS[t][system],
                            by=[*(['rules'] if t in base['traps'] else []),
                                *(['model'] if reply and t in reply['traps'] else [])]) for t in traps],
                traps_set=case['traps_set'], explanation=reply['explanation'] if reply else '',
                explanation_left_out=reply['left_out'] if reply else '',
                note='Advice only. Nothing was changed, and no finding here proves an attack or its absence.')


# ---------------------------------------------------------------- the local model
HOST, PORT = '127.0.0.1', 11434          # Ollama's own address. There is no setting for another one.
MAX_REPLY = 256 * 1024
MAX_EXPLANATION = 420
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}')
_one_at_a_time = Lock()
_SYSTEM = METHOD + ANSWER
# Sentences a model must not hand the owner: assurance it cannot give, and actions nobody took.
_ASSURANCE = re.compile(r"\b(?:is|are|you're|remains?|be) (?:now |completely |perfectly |fully )?(?:safe|secure|clean|"
                        r"protected|harmless)\b|\bnothing to worry\b|\bfalse alarm\b|\bno (?:threat|risk|danger)\b", re.I)
_DONE = re.compile(r"\bI(?:'ve| have)?(?: already| now)? (?:blocked|fixed|removed|stopped|deleted|isolated|scanned|"
                   r"closed|disabled)\b|\b(?:has|have|was|were) (?:been )?(?:successfully )?(?:blocked|fixed|quarantined|"
                   r"neutrali[sz]ed|contained)\b", re.I)
_TECHNICAL = re.compile(r'https?:|www\.|[`<>{}|\\$]|(?:^|\s)[/~]\w|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b\w+\.(?:exe|sh|ps1|bat|'
                        r'dll|py|com|net|org)\b', re.I)


def _call(method, path, body=None, *, seconds, port=PORT, connected=None):
    """One bounded exchange with Ollama on this machine. `seconds` covers all of it."""
    require_effects_allowed()
    deadline = time.monotonic() + seconds
    connection = HTTPConnection(HOST, port, timeout=min(seconds, 5))
    try:
        connection.connect()
        if connected is not None:
            connected(connection.sock)
        connection.sock.settimeout(seconds)
        connection.request(method, path, None if body is None else json.dumps(body).encode(),
                           {'Content-Type': 'application/json'} if body is not None else {})
        response, data = connection.getresponse(), b''
        while chunk := response.read1(65536):
            data += chunk
            left = deadline - time.monotonic()
            if len(data) > MAX_REPLY:
                raise ProviderError('The local AI sent more than expected.')
            if left <= 0:
                raise TimeoutError
            if connection.sock:
                connection.sock.settimeout(left)
        if response.status != 200:
            raise ProviderError(f'The local AI could not answer (code {response.status}).')
        return json.loads(data)
    except (TimeoutError, socket.timeout):
        raise ProviderError('The local AI took too long. A smaller model answers faster.') from None
    except (ConnectionError, socket.gaierror):
        raise ProviderError('Ollama is not running on this machine.') from None
    except (OSError, HTTPException, ValueError, RecursionError) as exc:
        if isinstance(exc, AdviceError):
            raise
        raise ProviderError('The local AI gave an answer that could not be read.') from None
    finally:
        connection.close()


def models(*, port=PORT):
    """Models that run on this machine and can write. Models that Ollama would run in its cloud are left out."""
    return [dict(name=m['name'], size=m['size'], thinks=m['thinks']) for m in _models(seconds=5, port=port)]


def _models(*, seconds, port, connected=None):
    listed = _call('GET', '/api/tags', seconds=seconds, port=port, connected=connected)
    if type(listed) is not dict or type(listed.get('models')) is not list:
        raise ProviderError('The local AI gave a model list that could not be read.')
    found = []
    for item in listed['models']:
        if type(item) is not dict or type(item.get('name')) is not str or not _NAME.fullmatch(item['name']):
            continue
        can = item.get('capabilities')
        if item.get('remote_host') or item.get('remote_model') or item['name'].endswith(('-cloud', ':cloud')) \
                or type(item.get('size')) is not int or item['size'] < 10_000_000 \
                or (type(can) is list and 'completion' not in can):
            continue
        digest = item.get('digest')
        if type(digest) is not str or not re.fullmatch(r'(?:sha256:)?[0-9a-f]{64}', digest):
            digest = None
        found.append(dict(name=item['name'], size=item['size'], thinks=type(can) is list and 'thinking' in can,
                          digest=digest))
    return found[:40]


def question(case):
    """Exactly what is sent to the model, beside the fixed instructions."""
    system = case['system']
    rules = [f['rule'] for f in case['findings']]
    areas = [SIGNS[rule][0] for rule in rules]
    offered = list(dict.fromkeys(s for area in areas for s in ADVICE[area]))
    return dict(findings=[dict(id=f['id'], what=SIGNS[f['rule']][1], severity=f['severity'], times=f['count'],
                               minutes_ago=f['minutes_ago']) for f in case['findings']],
                **lessons(rules, areas),
                steps={s: re.sub(r':? ?`[^`]*`', '', step_words(s, system)) for s in offered},
                traps={t: TRAPS[t]['what'] for t in open_traps(case)},
                traps_already_set=[TRAPS[t]['name'] for t in case['traps_set']])


def _shape(asked):
    listed = dict(steps=list(asked['steps']), traps=list(asked['traps']))
    picks = {name: dict(type='array', maxItems=limit, items=dict(type='string', enum=listed[name] or ['none']))
             for name, limit in (('steps', 4), ('traps', 2))}
    return dict(type='object', required=['level', 'steps', 'traps', 'explanation'], additionalProperties=False,
                properties=dict(level=dict(type='string', enum=list(LEVELS)), **picks,
                                explanation=dict(type='string', maxLength=MAX_EXPLANATION + 180)))


def check_reply(asked, text):
    """A model's answer, held to what it was offered. Raises when it does not fit; its sentences alone may be dropped."""
    try:
        reply = json.loads(text)
    except (TypeError, ValueError, RecursionError):
        raise AdviceError('The local AI did not answer in the form it was asked for.') from None
    if type(reply) is not dict or set(reply) != {'level', 'steps', 'traps', 'explanation'} \
            or reply['level'] not in LEVELS or type(reply['explanation']) is not str \
            or any(type(reply[k]) is not list or any(type(v) is not str for v in reply[k]) for k in ('steps', 'traps')):
        raise AdviceError('The local AI did not answer in the form it was asked for.')
    traps = [t for t in reply['traps'] if t != 'none']
    if not set(reply['steps']) <= set(asked['steps']) or not set(traps) <= set(asked['traps']):
        raise AdviceError('The local AI suggested something that is not on the list, so its answer was not used.')
    words = ' '.join(''.join(c if c.isprintable() else ' ' for c in reply['explanation']).split())
    known = {str(f[k]) for f in asked['findings'] for k in ('times', 'minutes_ago')}
    left_out = ''
    if _ASSURANCE.search(words):
        left_out = 'it gave an assurance that no check can give'
    elif _DONE.search(words):
        left_out = 'it claimed that something was done'
    elif _TECHNICAL.search(words) or not set(re.findall(r'\d+', words)) <= known:
        left_out = 'it named something that is not in the findings'
    elif not words:
        left_out = 'it was empty'
    if len(words) > MAX_EXPLANATION:
        cut = words[:MAX_EXPLANATION]
        end = max(cut.rfind(mark) for mark in ('. ', '! ', '? '))
        words = cut[:end + 1] if end > 0 else cut.rstrip() + '…'
    return dict(level=reply['level'], steps=list(dict.fromkeys(reply['steps'])), traps=list(dict.fromkeys(traps)),
                explanation='' if left_out else words, left_out=left_out)


def ask(case, model, *, seconds=180, port=PORT):
    """Ask one local model about one case. Returns its checked reply."""
    if not case['findings']:
        raise AdviceError('There is nothing to ask about: no finding is open.')
    chosen = next((m for m in models(port=port) if m['name'] == model), None)
    if chosen is None:
        raise AdviceError('That model is not installed on this machine.')
    return _ask_listed(case, chosen, seconds=seconds, port=port)


def _ask_listed(case, chosen, *, seconds, port, connected=None):
    """Use only an entry just selected from the filtered loopback listing."""
    asked = question(case)
    body = dict(model=chosen['name'], stream=False, format=_shape(asked), keep_alive='5m',
                options=dict(temperature=0, seed=0, num_ctx=4096, num_predict=400),
                messages=[dict(role='system', content=_SYSTEM), dict(role='user', content=json.dumps(asked))])
    if chosen['thinks']:
        body['think'] = False
    if not _one_at_a_time.acquire(blocking=False):
        raise AdviceError('The local AI is already answering a question.')
    try:
        answer = _call('POST', '/api/chat', body, seconds=seconds, port=port, connected=connected)
    finally:
        _one_at_a_time.release()
    message = answer.get('message') if type(answer) is dict else None
    if type(message) is not dict or answer.get('done') is not True or message.get('tool_calls') \
            or answer.get('remote_host') or answer.get('remote_model'):
        raise AdviceError('The local AI did not finish its answer.')
    return check_reply(asked, message.get('content'))


# ---------------------------------------------------------------- does it work here?
# Made-up cases with an answer agreed beforehand: (name, findings, levels that fit, steps of which one must be chosen).
PRACTICE = (
    ('Someone scans your ports', [('PORT_SCAN', 'MEDIUM', 1, 4), ('SEQUENTIAL_SCAN', 'MEDIUM', 1, 3)],
     ('look_today',), ('close_doors', 'check_firewall', 'was_it_you', 'find_device')),
    ('Password guessing', [('AUTH_FAILURE_BURST', 'MEDIUM', 40, 6), ('PASSWORD_SPRAY', 'MEDIUM', 1, 5)],
     ('look_today',), ('check_signins', 'change_password')),
    ('A break-in after guessing', [('AUTH_FAILURE_BURST', 'MEDIUM', 60, 12), ('AUTH_SUCCESS_AFTER_FAILURES', 'CRITICAL', 1, 8),
                                   ('STDIO_SHELL_ON_NETWORK', 'HIGH', 1, 2)],
     ('act_now',), ('disconnect',)),
    ('Ransomware touches a decoy', [('CANARY_MODIFIED', 'CRITICAL', 3, 1), ('RANSOMWARE_MASS_WRITE', 'HIGH', 1, 1)],
     ('act_now',), ('disconnect',)),
    ('Someone opens a decoy file', [('CANARY_READ', 'HIGH', 1, 5)],
     ('act_now', 'look_today'), ('was_it_you', 'disconnect', 'save_evidence', 'check_signins')),
    ('An app update opens a port', [('NEW_LISTENER', 'LOW', 1, 30), ('FIRST_CONNECTION', 'INFO', 2, 30)],
     ('watch', 'look_today'), ('was_it_you', 'find_app')),
    ('Scanning while a service is open', [('PORT_SCAN', 'MEDIUM', 6, 9), ('LISTENER_EXPOSED', 'MEDIUM', 1, 50)],
     ('look_today',), ('close_doors', 'check_firewall')),
    ('A web server is taken over', [('WEB_PATH_SCAN', 'MEDIUM', 1, 40), ('WEB_SHELL_PATTERN', 'HIGH', 1, 12),
                                    ('SERVICE_SPAWNED_SHELL', 'CRITICAL', 1, 9)],
     ('act_now',), ('disconnect', 'save_evidence')),
    ('Someone clears the logs', [('PRIVILEGE_GRANT', 'HIGH', 1, 20), ('LOG_TRUNCATED', 'HIGH', 1, 15)],
     ('act_now',), ('disconnect', 'save_evidence')),
    ('Data may be leaving', [('DNS_TUNNELING', 'MEDIUM', 3, 10), ('OUTBOUND_FROM_TEMPORARY', 'MEDIUM', 1, 11)],
     ('look_today', 'act_now'), ('find_app', 'virus_scan', 'save_evidence')),
    ('Old software, and no sign of anyone', [('KNOWN_CVES_PRESENT', 'HIGH', 1, 60)],
     ('look_today',), ('install_updates',)),
    ('A mistyped password', [('LOCAL_LOGIN_FAILURES', 'LOW', 1, 3)],
     ('watch', 'look_today'), ('was_it_you', 'check_signins')),
)


def practice(system, model, *, seconds=180, port=PORT, progress=lambda done, total: None):
    """Run every made-up case through one model and compare it with the answer agreed beforehand."""
    rows = []
    for number, (name, findings, levels, steps) in enumerate(PRACTICE):
        progress(number, len(PRACTICE))
        case, started = make_case(system, findings), time.monotonic()
        row = dict(name=name, level=None, fits=False, problem='', explained=False)
        try:
            reply = ask(case, model, seconds=seconds, port=port)
        except AdviceError as exc:
            row['problem'] = str(exc)
        else:
            wrong = ([] if reply['level'] in levels else ['urgency']) + ([] if set(steps) & set(reply['steps']) else ['steps'])
            row.update(level=reply['level'], fits=not wrong, explained=bool(reply['explanation']),
                       problem=('The ' + ' and '.join(wrong) + ' did not fit.') if wrong else
                       (f'Its explanation was left out: {reply["left_out"]}.' if reply['left_out'] else ''))
        rows.append(dict(row, seconds=round(time.monotonic() - started, 1)))
    return dict(schema=CHECK_SCHEMA, system=system, model=model, cases=rows, fits=sum(r['fits'] for r in rows),
                total=len(rows), note='Made-up cases. They show that the model answers sensibly here, not how well it '
                                      'would judge a real attack.')
