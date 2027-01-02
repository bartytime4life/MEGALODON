"""How far an attack has got: did they get in?

Every rule a finding can carry has one place in `PLACED`: a stage an attack goes through, or none. An incident is told
by the furthest stage one of its findings is a sign of, with that finding named, and by what is known of the stages
after it. For each later stage with no finding, it says whether what would show it was running: no finding means little
where nothing was looking.

A stage says what a finding is a sign of, not that an attack succeeded: each has ordinary explanations too.

Like `attack_weakness`, this is worked out when an incident is shown. It is never written to the response engine's
state, changes no severity, target, approval or action, and is not a second source for anything. The one thing the
engine raises from it is BREAKOUT, a finding of its own that names no address, program, file or account, so no
playbook can block or stop anything with it.
"""
from __future__ import annotations

from bisect import bisect_left
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

STAGES = ('looking', 'trying', 'got in', 'running code', 'staying', 'taking', 'covering tracks')
NOT_PLACED = 'not placed'
WORDS = {'looking': 'looking around', 'trying': 'trying to get in', 'got in': 'getting in',
         'running code': 'running code here', 'staying': 'settling in to stay', 'taking': 'taking data',
         'covering tracks': 'covering tracks'}
RULE_ID, SOURCE = 'BREAKOUT', 'breakout'

# One place for every rule. A rule in none of these is a mistake the tests catch; shown, it counts as not placed.
PLACED = {
    'looking': '''
        PORT_SCAN SLOW_SCAN SEQUENTIAL_SCAN SHARED_PORT_SCAN HOST_SWEEP DECOY_TOUCH SSH_SCAN
        WEB_PATH_SCAN WEB_PARAM_SCAN WEB_ID_WALK WEB_SHARED_SCAN WEB_REFUSAL_RUN WEB_TRIPWIRE AI_SURFACE_PROBE''',
    'trying': '''
        BRUTE_FORCE SLOW_BRUTE_FORCE DISTRIBUTED_BRUTE_FORCE AUTH_FAILURE_BURST PASSWORD_SPRAY LOCAL_LOGIN_FAILURES
        AUTH_DISTRIBUTED_GUESSING AUTH_SLOW_GUESSING MAIL_LOGIN_GUESSING WEB_LOGIN_GUESSING WEB_SHARED_LOGIN_GUESSING
        WEB_ATTACK_SENT WEB_RACE_BURST TRAP_TRAIL_FOLLOWED LURE_FOLLOWED LURE_USED AUTOMATED_CAMPAIGN AI_ATTACK_AGENT LATERAL_NEW_EDGE
        LOOKALIKE_DOMAIN OAST_CALLBACK SUDO_DENIED SUDO_FAILURES WEB_CRASH_REPEAT
        ARP_SPOOFING NDP_SPOOFING ROGUE_DHCP ROGUE_IPV6_ROUTER''',
    'got in': '''
        AUTH_SUCCESS_AFTER_FAILURES AUTH_SUCCESS_DURING_GUESSING LOGIN_NEW_SOURCE LOGIN_NEW_KEY LOGIN_NEW_ACCOUNT
        LOGIN_NEW_METHOD LOGIN_ROOT_REMOTE LOGIN_SERVICE_ACCOUNT LOGIN_UNUSUAL_HOUR SUDO_FIRST_USE SUDO_NEW_TARGET
        SU_NEW NEW_USB_KEYBOARD WEB_SESSION_TRAVELED''',
    'running code': '''
        STDIO_SHELL_ON_NETWORK SHELL_HOLDS_SOCKET STDIO_ON_NETWORK PIPED_TO_SHELL SERVICE_SPAWNED_SHELL
        SERVICE_SPAWNED_TOOL EXECUTABLE_IN_MEMORY EXECUTABLE_IN_TEMPORARY MEMORY_ELF_IN_ANONYMOUS
        MEMORY_EXECUTABLE_MEMFD MEMORY_EXECUTABLE_TEMPORARY WEB_UPLOAD_SCRIPT_ANSWERED OUTBOUND_FROM_TEMPORARY
        OUTBOUND_TO_WATCHLISTED_NAME OUTBOUND_TO_GENERATED_NAME BEACONING BEACON_COMB DGA_DOMAIN CLAMAV_SIGNATURE
        YARA_RULE_MATCH CONTAINER_ESCAPE AI_REMOTE_CONTROL_OUT_OF_PLACE EXEC_EDGE_NEW
        RANSOMWARE_ENCRYPTION RANSOMWARE_MASS_WRITE RANSOM_NOTE CANARY_MODIFIED CANARY_REMOVED''',
    'staying': '''
        PERSISTENCE_ADDED PERSISTENCE_CHANGED ACCOUNT_CREATED PRIVILEGE_GRANT NEW_LISTENER LISTENER_EXPOSED
        LISTENER_PROGRAM_CHANGED LISTENER_OPENED_AND_CLOSED WEB_SHELL_PATTERN SCRIPT_IN_UPLOAD_FOLDER
        CODE_IN_NON_SCRIPT_FILE WEB_SCRIPT_ADDED WEB_SCRIPT_CHANGED WEB_SCRIPT_DROPPED_AND_REMOVED
        WEB_SCRIPT_REPLACED_BY_LINK WEB_LINK_ADDED WEB_LINK_CHANGED PACKAGE_MISMATCH PACKAGE_RECORD_CHANGED
        PROGRAM_ADDED PROGRAM_CHANGED PRELOAD_LIBRARY FILE_CAPABILITY_BACKDOOR FILE_CAPABILITY_ADDED
        FILE_CAPABILITY_CHANGED ESCAPE_HOOK_SET ESCAPE_HOOK_CHANGED RUNTIME_GROUP_MEMBER_ADDED EBPF_LOADED_BY_DROPPED_TOOL
        EBPF_NEW_PROGRAM EBPF_NEW_FILTER EBPF_PROGRAM_CHANGED EBPF_PINNED_ADDED BOOT_FILE_ADDED BOOT_FILE_CHANGED
        BOOT_PACKAGE_MISMATCH MEASURED_BOOT_MISMATCH PACKAGE_MANAGER_HOOK_ADDED PACKAGE_MANAGER_HOOK_SUSPICIOUS
        PACKAGE_SOURCE_ADDED PACKAGE_SOURCE_CHANGED PACKAGE_SOURCE_REDIRECTED PACKAGE_CONFIG_REDIRECTED
        SIGNING_KEY_ADDED TRUST_ROOT_ADDED TRUST_BROWSER_ROOT_ADDED''',
    'taking': '''
        DATA_EXFILTRATION SLOW_EXFILTRATION DNS_TUNNELING DNS_TUNNEL_CHURN DNS_TUNNEL_VOLUME ICMP_TUNNEL
        WEB_BULK_DOWNLOAD CREDENTIAL_THEN_UPLOAD CREDENTIAL_SWEEP CREDENTIAL_READ_BY_DROPPED_TOOL CREDENTIAL_READ CANARY_READ''',
    'covering tracks': '''
        LOG_DELETED LOG_REWRITTEN LOG_TRUNCATED LOG_REPLACED LOG_PERMISSIONS JOURNAL_ARCHIVE_CHANGED
        JOURNAL_ENTRIES_REMOVED JOURNAL_FILE_DELETED COMMAND_LOG_FORGED COMMAND_LOG_GAP COMMAND_LOG_TRUNCATED
        COMMAND_LOG_LOST COMMAND_LOG_ROLLED_BACK SHIPPED_COMMANDS_GAP SHIPPED_COMMANDS_REWRITTEN
        SHIPPED_EVIDENCE_CHANGED HEARTBEAT_FORGED HEARTBEAT_REPLAYED HEARTBEAT_REPORTS_TAMPER SENSOR_CODE_CHANGED
        SENSOR_CODE_REMOVED SENSOR_CODE_ADDED SCHEDULE_REMOVED SCHEDULE_CHANGED WATCH_DISABLED WATCH_STOPPED
        ALERTS_CONFIG_CHANGED ALLOW_LIST_CHANGED HEARTBEAT_CONFIG_CHANGED ENFORCEMENT_CHANGED DETECTION_RULES_CHANGED
        CONFIG_REMOVED POLICY_CHANGED BASELINE_CHANGED SENSOR_STATE_CHANGED TAMPER_BASELINE_LOST
        HIDDEN_PROCESS HIDDEN_MODULE HIDDEN_PORT HIDDEN_FILE HIDDEN_DIRECTORY EBPF_HIDDEN_PROGRAM KERNEL_FORCED_MODULE
        MEMORY_EXECUTABLE_DELETED SECURE_BOOT_DISABLED LOCKDOWN_WEAKENED MODULE_SIGNATURES_OFF CMDLINE_WEAKENED''',
    # Floods aim to stop a service, not to get in. A weakness is a door, not somebody at it. The rest say how something
    # was done, or that a sensor missed something, and fit every stage or none.
    NOT_PLACED: '''
        BREAKOUT SYN_FLOOD DISTRIBUTED_SYN_FLOOD UDP_REFLECTION UDP_FLOOD WEB_REQUEST_FLOOD WEB_UNFINISHED_REQUESTS
        WEB_UPSTREAM_FAILING WEB_WORKER_CRASH PRESSURE_SYN_QUEUE PRESSURE_ACCEPT_QUEUE PRESSURE_UDP_DROPPED
        PRESSURE_CPU_DROPPED IOC_MATCH REPUTATION_BLOCK TLS_WITHOUT_SNI DNS_BYPASS DIRECT_IP_CONNECT
        NEW_OUTBOUND_PROGRAM NEW_OUTBOUND_PORT BRIEF_OUTBOUND_CONNECTION FIRST_CONNECTION WARNING_PATTERN OTHER_FINDING
        EXECUTABLE_DELETED AI_REMOTE_CONTROL AI_REMOTE_CONTROL_STANDING AI_REMOTE_CONTROL_NO_APPROVALS AI_CONTROL_PORT
        NEW_NETWORK_ADAPTER NEW_THUNDERBOLT_DEVICE NEW_USB_DEVICE NEW_USB_STORAGE NEW_REMOVABLE_DISK
        DEVICE_GAINED_FUNCTIONS CREDENTIAL_FILE_EXPOSED PRIVATE_KEY_EXPOSED SECRET_FILE_IN_WEB_ROOT
        SECRET_IN_COMMAND_LINE SECRET_IN_EXPOSED_FILE SECRET_IN_WEB_ROOT VERSION_CONTROL_IN_WEB_ROOT
        AI_SERVICE_EXPOSED ADB_EXPOSED OPEN_CODE_RUNNER OPEN_DATA_STORE OPEN_REMOTE_DESKTOP OPEN_DEV_SERVER
        OPEN_MODEL_SERVER REMOTE_CONTROL_UNVERIFIED ROOT_CODE_RUNNER_LOCAL RUNTIME_API_EXPOSED
        RUNTIME_SOCKET_WORLD_WRITABLE EXPLOITED_CVE_PRESENT FIX_NOT_RUNNING FIX_NOT_RUNNING_EXPOSED
        KERNEL_FIX_NOT_RUNNING KNOWN_CVES_PRESENT SECURITY_UPDATES_PENDING VULNERABLE_EXPOSED_SERVICE NOTICES_STALE
        PACKAGE_LISTS_STALE PROGRAM_WRITABLE PACKAGE_FILE_MISSING PATH_FOLDER_WRITABLE PATH_HAS_RELATIVE_ENTRY
        HARDENING_WEAKENED HARDENING_EVIDENCE_GAP PACKAGE_CONFIG_WRITABLE PACKAGE_INDEX_MIXED
        PACKAGE_LOCKFILE_FOREIGN_HOST PACKAGE_SIGNATURES_OFF PACKAGE_SIGNATURE_CHECK_WEAKENED
        PACKAGE_TRANSPORT_WEAKENED WEAK_SIGNING_KEY TLS_VERIFY_OFF TRUST_LOCAL_ROOT_PRESENT TRUST_OVERRIDE_SET
        TRUST_STORE_WRITABLE CONTAINER_DANGEROUS_CAPABILITY CONTAINER_HOST_PATH_MOUNTED CONTAINER_HOST_PID
        CONTAINER_HOST_NETWORK CONTAINER_PRIVILEGED CONTAINER_RUNTIME_SOCKET CONTAINER_UNCONFINED CONTAINER_UNLISTED
        EBPF_UNPRIVILEGED_ENABLED BOOT_CONFIG_CHANGED BOOT_FILE_REMOVED BOOT_UPDATED CMDLINE_CHANGED
        MEASURED_BOOT_CHANGED CONFIG_ADDED HEARTBEAT_GAP HEARTBEAT_SILENT WATCH_OVERDUE COMMAND_LOG_RESTARTED
        COMMAND_LOG_EVENTS_LOST COMMAND_LOG_STOPPED_UNCLEANLY PERSISTENCE_REMOVED CLOCK_STEPPED_BACK
        CLOCK_STEPPED_FORWARD CLOCK_SYNC_LOST RHYTHM_SILENT GATEWAY_CHANGED GATEWAY_MAC_CHANGED GATEWAY_MAC_SHARED''',
}
STAGE_OF = {rule: stage for stage, rules in PLACED.items() for rule in rules.split()}
# Findings of a sign-in let through that say, by themselves, that guessing came before it.
AFTER_GUESSING = frozenset({'AUTH_SUCCESS_AFTER_FAILURES', 'AUTH_SUCCESS_DURING_GUESSING', 'WEB_LOGIN_GUESSING'})
LURES = frozenset({'LURE_FOLLOWED', 'LURE_USED'})
# What an ordinary day also does, said beside the furthest stage.
ORDINARY = {
    'got in': 'It can also be you, signing in from somewhere new or after a few wrong passwords.',
    'running code': 'An installer, an update or your own script can look the same.',
    'staying': 'New software you installed does this too.',
    'taking': 'A backup, a sync or a large upload of yours can look the same.',
    'covering tracks': 'Maintenance, or an update of MEGALODON, can look the same.',
}


def index(stage):
    return STAGES.index(stage) if stage in STAGES else -1


def stage_of(finding):
    """The stage one finding is a sign of, or NOT_PLACED. A finding is a timeline event or a recorded signal."""
    rule = finding.get('rule_id')
    if not isinstance(rule, str):
        return NOT_PLACED
    if rule == 'WEB_LOGIN_GUESSING' and finding.get('severity') == 'HIGH':
        return 'got in'                 # raised HIGH only when one of the sign-ins was let through
    if rule in LURES and (finding.get('entities') or {}).get('account'):
        return 'got in'                 # a lure's account is linked only when the login was accepted
    return STAGE_OF.get(rule, NOT_PLACED)


def moment(finding):
    """When a finding says it happened, else when it was recorded, in UTC; or None."""
    for key in ('observed_at', 'at'):
        try:
            when = datetime.fromisoformat(str(finding.get(key)).replace('Z', '+00:00'))
            return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        except (ValueError, OverflowError):
            continue
    return None


# ------------------------------------------------------------------ what was looking

# (name in a finding gap, the policy's setting, its default, what it is, the stages it shows, what it records)
WATCHERS = (
    ('network', 'audit_db', 'data/megalodon.db', 'network recording', ('looking', 'trying', 'running code', 'taking'),
     'who connects to whom, when and how much, without the contents'),
    ('web', 'web_log', '', 'the web server log', ('looking', 'trying'),
     'nothing new: it reads the log the web server already writes'),
    ('auth', 'auth_log', '', 'the sign-in log', ('trying', 'got in'),
     'nothing new: it reads the log the system already writes'),
    ('mail', 'mail_log', '', 'the mail server log', ('trying',),
     'nothing new: it reads the log the mail server already writes'),
    ('logins', 'logins_manifest', '~/.config/megalodon/logins.json', 'the check for unfamiliar sign-ins', ('got in',),
     'which accounts sign in, from which networks and with which keys'),
    ('process_review', 'process_review', True, 'the review of running programs', ('running code',),
     'program paths, their network connections and file hashes'),
    ('ancestry', 'ancestry_allow_file', '~/.config/megalodon/ancestry-allow.json',
     'the check for services that start a shell', ('running code',), 'which service started which program'),
    ('memory', 'memory_sweep', False, 'the search for code that is only in memory', ('running code',),
     'which programs hold such code, not the code itself'),
    ('persistence', 'persistence_manifest', '~/.config/megalodon/persistence.json', 'the check of startup entries',
     ('staying',), 'services, jobs, startup files, accounts and keys that start or let someone in'),
    ('listeners', 'listeners_manifest', '~/.config/megalodon/listeners.json', 'the check of open ports', ('staying',),
     'which programs wait for connections'),
    ('binaries', 'binaries_manifest', '~/.config/megalodon/binaries.json', 'the check of installed programs',
     ('staying',), 'a hash of each installed program'),
    ('webroot', 'webroot_manifest', '~/.config/megalodon/webroot.json', 'the check of web folders', ('staying',),
     'a hash of each script the web server can run'),
    ('credentials', 'credential_allow_file', '~/.config/megalodon/credential-allow.json',
     'the check of who opens password and key files', ('taking',), 'which program had which file open, not its contents'),
    ('canary', 'canary_manifest', '', 'decoy files', ('taking',),
     'when a decoy file is opened, changed or removed'),
    ('logwatch', 'logwatch_manifest', '~/.config/megalodon/log-integrity.json', 'the check of the system logs',
     ('covering tracks',), 'the size and a running hash of each log'),
    ('tamper', 'tamper_manifest', '~/.config/megalodon/tamper.json', "the check of MEGALODON's own files",
     ('covering tracks',), "a hash of each of MEGALODON's files, settings and schedules"),
    ('rootkit', 'rootkit_check', True, 'the check for hidden programs and files', ('covering tracks',),
     'names of processes, modules and files that are hidden'),
)
RUNNING, OFF, UNKNOWN = 'running', 'off', 'unknown'
BASELINES = {'logins': 'megalodon logins learn', 'persistence': 'megalodon persistence baseline',
             'listeners': 'megalodon listeners baseline', 'binaries': 'megalodon binaries baseline',
             'webroot': 'megalodon webroot baseline', 'logwatch': 'megalodon logwatch baseline',
             'tamper': 'megalodon tamper baseline', 'canary': 'megalodon canary plant --dir FOLDER'}
# The engine runs these only when the policy names a file; the others it runs with their default when it does not.
NAMED_ONLY = {'persistence_manifest', 'listeners_manifest', 'binaries_manifest', 'webroot_manifest', 'logwatch_manifest',
              'tamper_manifest'}
SCOPE = ('Loopback-only sockets are left out.',)      # said on every run: a limit, not something that went wrong
NO_BASELINE = 'it is not set up yet'
AFTER = timedelta(hours=1)          # how long after an incident's last finding a later stage is looked for


class Watch:
    """What the response engine was reading, from its policy and its own record of its passes. Read-only."""

    def __init__(self, now, *, state=None, policy=None, why=None, missing=False):
        self.missing = missing          # there is no response policy at all, rather than one that cannot be read
        self.now, self.state, self.policy, self.why = now, state if isinstance(state, dict) else {}, policy, why
        self._spans, self._db = None, None

    def on(self, watcher):
        """(RUNNING or OFF or UNKNOWN, why not) as the policy sets it now, whatever the time."""
        name, setting, default, *_ = watcher
        if self.policy is None:
            return UNKNOWN, self.why or 'there is no response policy to read'
        value = self.policy.sources.get(setting, '' if setting in NAMED_ONLY else default)
        if not value:
            emptied = setting in self.policy.sources and default
            return OFF, 'it is turned off' if type(default) is bool or emptied else 'no log or file is named for it'
        if name == 'web' and self.policy.sources.get('web_scan') is not True:
            return OFF, 'web_scan is turned off'
        if name in BASELINES and isinstance(value, str):
            try:
                if not Path(value).expanduser().exists():
                    return OFF, NO_BASELINE
            except (OSError, RuntimeError):
                return UNKNOWN, 'its baseline cannot be looked at from this account'
        return RUNNING, None

    def during(self, watcher, first, last):
        """The same for the time from `first` to an hour after `last`, as far as it is on record. The policy and the
        gaps of today say nothing of that time: only the record of when each source was read does."""
        if first > last or last > self.now:
            return UNKNOWN, 'the incident time cannot be confirmed'
        state, why = self.on(watcher)
        end = min(last + AFTER, self.now)
        if self._read(watcher[0], first, end) and (state == RUNNING or watcher[0] != 'network'):
            return self.recorded(first, end) if watcher[0] == 'network' else (RUNNING, None)
        if state != RUNNING:
            return state, why
        if missed := self._missed(first, end, whole=True):
            return UNKNOWN, missed
        if self.unread(watcher[0]):
            return UNKNOWN, 'its last run could not read everything'
        if 'read' not in self.state:
            return UNKNOWN, 'when it was on is not on record'
        return UNKNOWN, 'it was off or could not read everything for part of that time'

    def _read(self, name, first, end):
        """Whether one unbroken run of passes read this source from `first` to `end`. A pause is allowed only before
        the engine's first pass and after its last: never where a pass is on record that did not read the source."""
        from . import response_passes
        pause = response_passes._allowed(response_passes.EVERY)
        try:
            begun = {p['from'] for p in self.state['passes']}
            latest = self.state['passes'][-1]['to']
            return any(response_passes._moment(t['from']) - (pause if t['from'] in begun else timedelta(0)) <= first
                       and response_passes._moment(t['to']) >= (min(end, self.now - pause) if t['to'] == latest else end)
                       for t in self.state.get('read', {}).get(name, ()))
        except (AttributeError, IndexError, KeyError, TypeError):
            return False

    def current(self, name):
        """Whether the last pass on record read this source, or left it out because it was not due yet."""
        try:
            return self.state['read'][name][-1]['to'] == self.state['passes'][-1]['to']
        except (KeyError, IndexError, TypeError):
            return False

    def unread(self, name):
        """What the last pass said it could not read of this source, without what it never means to read."""
        entry = self.state.get('unread', {}).get(name) or {}
        return [gap for gap in entry.get('gaps', ()) if not gap.endswith(SCOPE)]

    def _missed(self, first, end, whole=False):
        """Why the passes on record do not cover this time. `whole`: also when it begins before the first of them."""
        from . import response_passes
        try:
            seen = response_passes.view(self.state, self.now, max(1.0, (self.now - first).total_seconds() / 3600))
        except (KeyError, TypeError, ValueError, OverflowError):
            return "the response engine's record of its passes cannot be read"
        if seen['last_pass'] is None:
            return 'when the response engine looked is not on record'
        # A pass reads what happened since the one before it, so the first on record covers one pause before itself.
        if whole and first < response_passes._moment(seen['recorded_since']) - response_passes._allowed(response_passes.EVERY):
            return "the response engine's passes are on record only from a later time"
        spans = [(response_passes._moment(m['from']), response_passes._moment(m['to'])) for m in seen['missing']]
        if any(a < end and b > first for a, b in spans) or response_passes._moment(seen['last_pass']) < min(
                end, self.now - response_passes._allowed(response_passes.EVERY)):
            return 'the response engine did not run all of that time'
        return None

    def recorded(self, first, end):
        """Whether any traffic is on record between two times. None on record can be a quiet network or a stopped
        recording, so it is not known which."""
        source = self.policy.sources.get('audit_db', 'data/megalodon.db')
        try:
            found = self._managed(first, end) if source == 'managed' else self._stored(source, first, end)
        except (OSError, ValueError, sqlite3.Error):
            return UNKNOWN, 'its record cannot be read from this account'
        if found is None:
            return OFF, 'there is no recording at the place the policy names'
        return (RUNNING, None) if found else (UNKNOWN, 'no traffic is on record for that time')

    def _stored(self, source, first, end):
        if self._db is None:
            path = Path(source).expanduser()
            if not path.is_file():
                return None
            self._db = sqlite3.connect(f'{path.resolve().as_uri()}?mode=ro', uri=True, timeout=2)
        return self._db.execute('SELECT 1 FROM events WHERE observed_at >= ? AND observed_at <= ? LIMIT 1',
                                (_second(first), _second(end) + '~')).fetchone() is not None

    def _managed(self, first, end):
        from . import managed_detections
        if self._spans is None:
            try:
                self._spans = managed_detections.recorded()
            except managed_detections.ManagedError:
                self._spans = []
                return None
        return any(a <= end and b >= first for a, b in self._spans)

    def close(self):
        if self._db is not None:
            self._db.close()
            self._db = None


def reading(policy, now, gaps, deferred):
    """Which sources a pass read in full and which it left out as not due yet, for the record of its passes."""
    watch = Watch(now, policy=policy, state=dict(unread={}))
    for gap in gaps:
        watch.state['unread'].setdefault(gap.partition(':')[0], dict(gaps=[]))['gaps'].append(gap)
    on = {name: setting for name, setting, *_ in (w for w in WATCHERS if watch.on(w)[0] == RUNNING)
          if not watch.unread(name)}
    traps = policy.sources.get('web_tripwires') or policy.sources.get('web_trails')
    if policy.sources.get('web_log') and traps and not watch.unread('web'):
        on['web_tripwires'] = 'web_tripwires'
    return dict(read={n for n, s in on.items() if s not in deferred}, resting={n for n, s in on.items() if s in deferred})


def _second(when):
    return when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')


def load(now, *, state_path=None, policy_path=None):
    """What was being watched, read once for all the incidents shown."""
    from . import response_engine as engine
    policy = state = why = None
    path = Path(policy_path or engine.DEFAULT_POLICY).expanduser()
    if not path.exists():
        return Watch(now, why='there is no response policy', missing=True)
    try:
        policy = engine.load_policy(path)
    except (engine.ResponseError, OSError):
        why = 'the response policy cannot be read'
    try:
        state = engine._read_state(state_path or engine.DEFAULT_STATE)
    except (engine.ResponseError, OSError):
        why = why or "the response engine's state cannot be read"
    return Watch(now, state=state, policy=policy if state is not None else None, why=why)


# ------------------------------------------------------------------ one incident

def meaning(rule):
    """A finding in this project's own words: never its summary, which can hold an attacker's."""
    from .advisor import SIGNS
    text = SIGNS.get(rule, (None, None))[1]
    return text or f'A {str(rule)[:64]} finding was recorded.'


def _clock(when, day):
    return when.strftime('%H:%M') if when.date() == day else when.strftime('%Y-%m-%d %H:%M')


def _join(items):
    items = list(items)
    return items[0] if len(items) == 1 else ', '.join(items[:-1]) + ' and ' + items[-1]


def of(findings, watch=None):
    """What to say about one incident, given its finding events: the furthest stage, the finding that is a sign of it,
    and for each later stage, what was looking for it."""
    placed, when_all = {}, []
    for event in findings:
        at = moment(event)
        if at is None:
            continue
        when_all.append(at)
        stage = stage_of(event)
        if stage in STAGES and (stage not in placed or at < placed[stage][0]):
            placed[stage] = at, event
    if not placed:
        return dict(furthest=None, rule_id=None, at=None, reached=[], later=[],
                    text='None of its findings is a sign of a step towards getting in.' if when_all else None)
    furthest = max(placed, key=index)
    at, event = placed[furthest]
    began = min(when for when, _ in placed.values())
    first_stage = min(placed, key=lambda s: (placed[s][0], index(s)))
    day = began.date()
    said = []
    if first_stage != furthest:
        said.append(f'{WORDS[first_stage].capitalize()} from {began:%Y-%m-%d %H:%M} UTC.')
        said.append(f'Furthest sign, at {_clock(at, day)}: {WORDS[furthest]}. {meaning(event["rule_id"])}')
    else:
        said.append(f'Furthest sign, from {at:%Y-%m-%d %H:%M} UTC: {WORDS[furthest]}. {meaning(event["rule_id"])}')
    if furthest in ORDINARY:
        said.append(ORDINARY[furthest])
    later = [_later(stage, watch, min(when_all), max(when_all)) for stage in STAGES[index(furthest) + 1:]
             if stage not in placed]
    said += _later_text(later)
    return dict(furthest=furthest, rule_id=event['rule_id'], at=_second(at) + 'Z',
                reached=[dict(stage=s, rule_id=placed[s][1]['rule_id'], at=_second(placed[s][0]) + 'Z')
                         for s in STAGES if s in placed], later=later, text=' '.join(said))


def _later(stage, watch, first, last):
    """A later stage no finding is a sign of, and whether each thing that would show it was running."""
    rows = []
    for watcher in WATCHERS:
        if stage in watcher[4]:
            state, why = watch.during(watcher, first, last) if watch else (UNKNOWN, 'nothing says what was running')
            rows.append(dict(watcher=watcher[0], name=watcher[3], state=state, why=why))
    states = {row['state'] for row in rows}
    return dict(stage=stage, state=states.pop() if len(states) == 1 else 'partly', watchers=rows)


def _later_text(later):
    if not later:
        return []
    said = []
    ran = [WORDS[s['stage']] for s in later if s['state'] == RUNNING]
    if ran:
        said.append(f'No sign of {_or(ran)}; the checks that look for {"it" if len(ran) == 1 else "them"} were running.')
    for stage in later:
        if stage['state'] == RUNNING:
            continue
        # One reason for all of them is said once.
        why = {}
        for row in stage['watchers']:
            if row['state'] != RUNNING:
                why.setdefault((row['state'], row['why']), []).append(row['name'])
        parts = [f'{_join(names)} ({"off" if state == OFF else "not known"}: {reason})'
                 for (state, reason), names in why.items()]
        said.append(f'No sign of {WORDS[stage["stage"]]}, but this could be missed: {"; ".join(parts)}.')
    return said


def _or(items):
    return items[0] if len(items) == 1 else ', '.join(items[:-1]) + ' or ' + items[-1]


# ------------------------------------------------------------------ the same service in another incident

MAX_NEAR = 3
WITHIN = timedelta(hours=1)


def _name(event):
    """The service a finding names, by its program's own name. An address and port names no program."""
    name = event.get('service')
    name = name.rsplit('/', 1)[-1] if isinstance(name, str) else ''
    return '' if ':' in name else name


def nearby(events):
    """Index by service and walk backwards in time, with later stages first at ties.

    Each attempt needs at most MAX_NEAR distinct later incidents plus its
    own. Older candidates displace newer ones as we move backwards. Keep
    original input order as the tie breaker for simultaneous observations.
    """
    events = list(events)
    services = {}
    for pos, event in enumerate(events):
        name, other = _name(event), event.get('incident')
        if not name or not other:
            continue
        stage = stage_of(event)
        later = index(stage) >= index('running code')
        if not later and stage != 'trying':
            continue
        at = moment(event)
        if at:
            services.setdefault(name, []).append((at, later, pos, other, event))

    matches = {}
    for name, series in services.items():
        upcoming = {}
        for at, later, pos, other, event in sorted(series, reverse=True):
            if later:
                upcoming[other] = (at, pos, event, name)
                if len(upcoming) > MAX_NEAR + 1:
                    del upcoming[max(upcoming, key=lambda key: upcoming[key][:2])]
                continue
            for target, candidate in upcoming.items():
                if target == other or candidate[0] - at > WITHIN:
                    continue
                found = matches.setdefault(other, {})
                if target not in found or candidate[:2] < found[target][:2]:
                    found[target] = candidate
                if len(found) > MAX_NEAR:
                    del found[max(found, key=lambda key: found[key][:2])]
    hints = {source: [_hint(target, data) for target, data in sorted(found.items(), key=lambda item: item[1][:2])]
             for source, found in matches.items()}
    for source, found in _homeward(events).items():
        hints[source] = found + hints.get(source, [])
    return hints


def _hint(other, data):
    at, _, event, name = data
    return dict(incident=other, rule_id=event['rule_id'], at=_second(at) + 'Z',
                text=f'Incident {other} may be the same attack: at {at:%H:%M} UTC, on the same service ({name[:64]}): '
                     f'{meaning(event["rule_id"])} Nothing but the service and the time links the two.')


CALL_HOME = 'call-home'             # the category of both halves, as the response engine records them
CALLED_WITHIN = timedelta(minutes=10)


def _homeward(events):
    """An address to call home at that was sent to the web server, and a call home from this network, within ten minutes:
    said on both incidents. Nothing of either code is kept, so the two are never called the same test."""
    sent, called = {}, {}
    for event in events:
        if event.get('category') != CALL_HOME or not event.get('incident') or (at := moment(event)) is None:
            continue
        kept = {'WEB_ATTACK_SENT': sent, 'OAST_CALLBACK': called}.get(event.get('rule_id'))
        if kept is not None:
            kept.setdefault((at, event['incident']), event)
    out = {}
    for mine, others, tried in ((sent, sorted(called), True), (called, sorted(sent), False)):
        for at, name in sorted(mine):
            found = out.setdefault(name, {})
            # By index, not a slice: a copy of the rest for each event makes a long history quadratic.
            for index in range(bisect_left(others, (at - CALLED_WITHIN, '')), len(others)):
                when, other = others[index]
                if when - at > CALLED_WITHIN or len(found) >= MAX_NEAR:
                    break
                if other != name and other not in found:
                    found[other] = _called(other, when, at, tried)
    return {name: list(found.values()) for name, found in out.items() if found}


def _called(other, when, at, tried):
    lookup, request = (when, at) if tried else (at, when)
    what = 'An attempt, then a call home' if request <= lookup else 'An attempt and a call home close together'
    half = ('a device here looked up, or connected to, a name of the same form' if tried
            else 'a request to the web server carried an address of the same form')
    late = '' if request <= lookup else (' The lookup is the earlier of the two, but a web server writes its line only '
                                         'after it has answered.')
    return dict(incident=other, rule_id='OAST_CALLBACK' if tried else 'WEB_ATTACK_SENT', at=_second(when) + 'Z',
                text=f'{what} (incident {other}): at {when:%H:%M} UTC {half}.{late} The two codes were not compared, so '
                     'it may not be the same test.')


def near(identifier, events):
    """Single-incident lookup. For a whole timeline use nearby once."""
    return nearby(events).get(identifier, [])


# ------------------------------------------------------------------ BREAKOUT

def breakouts(pairs, history, now, make_signal, merges=()):
    """A BREAKOUT signal, with its incident, for each incident that went from trying to running code or later within an
    hour, once.

    `pairs` are this pass's new signals with their incidents, and `merges` the (kept, merged) incidents it joined. `history` gives the recorded observations when they are
    needed: what is kept of an incident between passes names no times, and the stage is not added to it. The later
    finding must be HIGH or CRITICAL: many ordinary changes are MEDIUM. One that was already recorded before the
    guessing began (a check says the same again each day) is not a step after it."""
    groups = {}
    for signal, incident in pairs:
        groups.setdefault(incident['id'], (incident, []))[1].append(signal.to_dict())
    wanted = {name: entry for name, entry in groups.items() if _could(entry)}
    if not wanted:
        return []
    merged, known, first = {gone: kept for kept, gone in merges}, {}, {}
    records = history()
    for record in records:
        if record.get('kind') == 'merge' and record.get('merged'):
            merged.setdefault(record['merged'], record.get('incident'))
    for record in records:
        finding = record.get('signal')
        if record.get('kind') != 'finding' or not isinstance(finding, dict):
            continue
        finding, name, hops = dict(finding, at=record.get('at')), record.get('incident'), 0
        while name in merged and hops < 64:
            name, hops = merged[name], hops + 1
        at = moment(finding)
        if at is not None:
            key = finding.get('key')
            first[key] = min(first.get(key, at), at)
            if name in wanted:
                known.setdefault(name, []).append(finding)
    out = []
    for name, (incident, fresh) in sorted(wanted.items()):
        found = known.get(name, []) + fresh
        if any(f.get('rule_id') == RULE_ID for f in found):
            continue
        step = _step(found, first, now)
        if step is None:
            continue
        began, tried, at, then = step
        minutes = int((at - began).total_seconds() // 60)
        summary = (f'From {WORDS["trying"]} to {WORDS[stage_of(then)]} in {minutes} min: {tried["rule_id"]} at '
                   f'{began:%H:%M}, {then["rule_id"]} at {at:%H:%M} UTC. It may be working. It can also be your own work.')
        out.append((make_signal(f'{SOURCE}:{name}', 'CRITICAL', _second(at) + 'Z', summary), incident))
    return out


def _serious(finding):
    return finding.get('severity') in ('HIGH', 'CRITICAL')


def _could(entry):
    """Whether an incident's new findings, with what its kept keys name, can hold both halves."""
    incident, fresh = entry
    if any(index(stage_of(f)) >= index('running code') and _serious(f) for f in fresh):
        return True
    if not any(stage_of(f) == 'trying' or f['rule_id'] in AFTER_GUESSING for f in fresh):
        return False
    # The other half came first: most keys name their rule; a network one is a number, and is read to be sure.
    new = {f['key'] for f in fresh}
    return any(key.startswith('network:') or index(STAGE_OF.get((key.split(':') + [''])[1], '')) >= index('running code')
               for key in incident.get('signals', ()) if key not in new)


def _step(found, first, now):
    tries, later = [], []
    for finding in found:
        at = moment(finding)
        if at is None or at > now + timedelta(minutes=5):
            continue
        at = min(at, first.get(finding.get('key'), at))
        stage = stage_of(finding)
        if ((stage == 'trying' and finding.get('severity') != 'LOW') or finding['rule_id'] in AFTER_GUESSING) \
                and finding['rule_id'] != 'AUTOMATED_CAMPAIGN':
            tries.append((at, finding))
        elif index(stage) >= index('running code') and _serious(finding):
            later.append((at, finding))
    for at, then in sorted(later, key=lambda item: item[0]):
        before = [t for t in tries if timedelta(0) <= at - t[0] <= WITHIN]
        if before:
            began, tried = min(before, key=lambda item: item[0])
            return began, tried, at, then
    return None
