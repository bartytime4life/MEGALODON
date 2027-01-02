"""Automated response engine, shadow mode: decide what would be done, record it, do nothing.

``megalodon respond`` turns findings into response decisions under an
owner-written policy, so the decisions can be reviewed for weeks before any
action is ever allowed to run:

1. **Collect** findings from the network audit store, the process-network
   review (reverse shells, programs run from memory or temporary folders),
   and the listener, persistence, program-integrity, log and canary checks.
   Other findings, such as the ransomware watch's, can be piped in.
2. **Correlate** them into incidents by what they share: an address, a
   program, a file, a port, a persistence location or an account.
3. **Match** each new finding against the policy's playbooks.
4. **Plan** each playbook's actions against concrete targets, and run every
   plan through the guards: never-touch lists, the gateway and DNS servers,
   this machine's own addresses, system folders, rate limits and maximum
   durations.
5. **Record** each decision in an append-only, owner-only ledger, with the
   policy's SHA-256, as ``would_apply`` or ``refused`` with the guard's reason.

Shadow mode is the only mode. This module cannot act: it starts no process,
sends no signal, changes no firewall, file or account. Carrying decisions out
is the separate ``megalodon enforce`` step (:mod:`megalodon.enforcement`),
which acts only on the actions and playbooks its own policy allows.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import socket
import sqlite3
import stat
import tempfile
import tomllib

from . import attack_stage
from . import campaign as campaigns
from . import response_passes
from . import response_support as support
from .rule_catalog import RULES
from .validation import is_public_address, reached_ipv4

SCHEMA = 'megalodon-response-decision-v2'
REPORT_SCHEMA = 'megalodon-response-run-v1'
DEFAULT_POLICY = '~/.config/megalodon/response-policy.toml'
DEFAULT_LEDGER = '~/.local/state/megalodon/response-shadow.jsonl'
# Beside the ledger: every new finding with its incident, and incident merges, for `megalodon timeline`.
OBSERVATIONS_NAME = 'observations.jsonl'
OBSERVATION_SCHEMA = 'megalodon-observation-v1'
DEFAULT_STATE = '~/.local/state/megalodon/response-state.json'
# How often a pass runs each slow check, in minutes, as its own timer does (`megalodon schedule`): every pass would
# read hundreds of thousands of files every five minutes. 0 runs it on every pass.
# Programs whose process-review flags were reviewed and allowed, each pinned to the program file's SHA-256.
PROCESS_ALLOW = '~/.config/megalodon/process-allow.json'
PROCESS_ALLOW_SCHEMA = 'megalodon-process-allow-v1'
MAX_PROGRAM_HASHES = 32                     # hashes of allowed programs kept between passes, by file identity
SOURCE_MINUTES = {'binaries_manifest': 1440, 'secrets_manifest': 1440, 'hardening_manifest': 60,
                  'packages_manifest': 60, 'rootkit_check': 60}
RANK = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
MAX_POLICY_BYTES = 256 * 1024
MAX_PLAYBOOKS = 64
MAX_LIMIT_PORTS = 16
MAX_SESSIONS = 1_024                        # remote sessions looked at for the addresses signed in
MAX_LEDGER_BYTES = 16 * 1024 * 1024
# The state's own bounds (seen keys, incidents, recent actions) keep it far below this.
MAX_STATE_BYTES = 64 * 1024 * 1024
MAX_SEEN = 20_000
MAX_INCIDENTS = 2_000
MAX_LINKS = 256                             # entities one incident is joined through
MAX_DB_ROWS = 5_000
MAX_INGEST_LINES = 10_000
SEEN_HOURS = 24
# Checks that say what is there now. One of their findings that a check no longer reports, and a later one does, came
# back. Other sources report events: theirs are always gone at the next pass.
STANDING = {'webroot_manifest': 'webroot', 'persistence_manifest': 'persistence', 'binaries_manifest': 'binaries'}

# The closed action set. Shadow mode only describes them; nothing here performs one.
ACTIONS = {
    'collect_evidence': dict(entity=None, effect='Save a hashed, read-only snapshot of the involved programs, '
                                                 'sockets and files before anything else happens',
                             reversible=True),
    'notify': dict(entity=None, effect='Send a summary to the off-machine alert destinations', reversible=True),
    'block_address': dict(entity='address', effect='Drop traffic to and from this address for a limited time',
                          reversible=True),
    # The target is one TCP port of this machine that the owner listed in limit_ports.
    'limit_service': dict(entity='port of this machine to limit',
                          effect='Slow down new connections from each network to this port for a limited time; '
                                 'connections already open are not touched', reversible=True),
    # Targets are processes ('pid@start:program'), so a shared program such as a shell is never paused
    # everywhere. A program-wide target is planned only for an unshared program outside system folders.
    'suspend_process': dict(entity='process', effect='Pause (SIGSTOP) this process, or the processes running this '
                                                     'program, keeping them for investigation', reversible=True),
    'quarantine_file': dict(entity='file', effect='Move the file aside with no permissions, recording its hash',
                            reversible=True),
    'disable_persistence': dict(entity='persistence', effect='Disable this service, job or startup entry without '
                                                             'deleting it', reversible=True),
    'lock_account': dict(entity='account', effect='Lock this account\'s password and logins', reversible=True),
    # Targets are one plug-in of one USB device ('port#number@identity'), so a device plugged in again, or the
    # same model in another port, is never cut off by a decision about this one.
    'block_device': dict(entity='device', effect='Cut this USB device off (deauthorize it): its drivers let go, so '
                                                 'it can no longer type, store files or carry traffic',
                         reversible=True),
}
# 'peer' links incidents but is never an action target (a finding's other addresses).
# 'process_id' is 'pid@start:program': the PID with its start time names one process, not a reused PID.
ENTITY_KINDS = ('address', 'peer', 'process', 'process_id', 'file', 'port', 'persistence', 'account', 'device',
                'namespace_address', 'name')
# Egress rules whose domain name is the finding itself: it is kept as a `name` entity, which links incidents.
NAME_RULES = ('OUTBOUND_TO_WATCHLISTED_NAME', 'OUTBOUND_TO_GENERATED_NAME')
# An address seen from another network namespace (a container): 'ADDRESS@net:[ID]'. It is blocked in that
# namespace only, since this machine's own blocks do not stop traffic routed for the container.
NAMESPACE_ADDRESS = re.compile(r'([0-9A-Fa-f:.]{2,45})@(net:\[[0-9]{1,20}\])')
PROCESS_ID = re.compile(r'([0-9]{1,10})@([0-9]{1,20}):(/.{0,4095})', re.S)
SOURCES = ('network', 'process_review', 'ancestry', 'rootkit', 'listeners', 'persistence', 'binaries', 'logwatch',
           'devices', 'webroot', 'tamper', 'egress', 'credentials', 'logins', 'boot', 'ebpf', 'containers', 'hardening',
           'packages', 'secrets', 'memory', 'canary', 'ingest', 'campaign', 'auth', 'web', 'malware',
           'assistants', 'breakout')
# Network findings that name no address to act on, only the host attacked.
SHARED_NETWORK_RULES = frozenset(r.rule_id for r in RULES if r.response_party == 'none')
# Links password guessing over SSH from many networks as the network shows it with the same guessing as the login log
# shows it: one attack, one incident.
SPREAD_SSH = 'ssh sign-ins from many networks'
# The playbook for requests the owner approves one by one (`megalodon guardian`). No finding ever matches it.
GUARDIAN_PLAYBOOK = 'guardian-request'
# Sources made from other findings, not sensors of their own: they never count as a second, independent source.
DERIVED_SOURCES = frozenset({'campaign', 'breakout'})
# Where a web server answers unless told otherwise: what a finding in its log is about.
WEB_PORTS = ('80', '443')
# Never acted on whatever a policy says: losing these cuts the machine off or breaks it.
# Auth-review findings about a real local account: the account is linked. Failed logins name what was tried, not an
# account of this machine's, so they are not.
AUTH_ACCOUNT_RULES = frozenset({'AUTH_SUCCESS_AFTER_FAILURES', 'SUDO_DENIED', 'SUDO_FAILURES', 'PRIVILEGE_GRANT',
                                'ACCOUNT_CREATED', 'LOCAL_LOGIN_FAILURES', 'AUTH_DISTRIBUTED_GUESSING',
                                'AUTH_SUCCESS_DURING_GUESSING'})
# From OpenSSH 9.8 each connection runs sshd-session (and from 10.0, sshd-auth), from the folder the
# distribution keeps helper programs in, where before it ran sshd itself: Debian and Ubuntu, Fedora and RHEL,
# Arch and Alpine, openSUSE. Arch, and Fedora from 42, keep sshd in /usr/bin.
SSHD_PROGRAMS = ('/usr/sbin/sshd', '/usr/bin/sshd',
                 *(folder + name for folder in ('/usr/lib/openssh/', '/usr/libexec/openssh/', '/usr/lib/ssh/',
                                                '/usr/libexec/ssh/') for name in ('sshd-session', 'sshd-auth')))
SYSTEM_PROGRAMS = frozenset({'/sbin/init', '/usr/sbin/init', '/lib/systemd/systemd', '/usr/lib/systemd/systemd',
                             '/usr/lib/systemd/systemd-journald', '/usr/lib/systemd/systemd-logind',
                             *SSHD_PROGRAMS, '/usr/sbin/dbus-daemon', '/usr/bin/dbus-daemon'})
SYSTEM_FOLDERS = ('/usr/', '/bin/', '/sbin/', '/lib/', '/lib64/', '/etc/', '/boot/', '/var/log/', '/var/lib/', '/proc/',
                  '/sys/', '/dev/')
DEFAULT_QUARANTINE_ROOTS = ('/tmp/', '/var/tmp/', '/dev/shm/', '/home/', '/root/', '/srv/', '/opt/', '/var/www/')
AUTH_LOGS = ('/var/log/auth.log', '/var/log/secure')
# Where Dovecot and Postfix log: Debian and Ubuntu, and the RHEL family.
MAIL_LOGS = ('/var/log/mail.log', '/var/log/maillog')
# The first pass over an auth log looks back this far: a week of old log is history, not news.
AUTH_FIRST_HOURS = 24
# `auth_log = "journal"`: the systemd journal's auth and authpriv messages, which /var/log/auth.log holds where kept.
# auth-review reads it with journalctl, which only reads: the engine itself still runs nothing.
JOURNAL = 'journal'
JOURNALD_RUNNING = '/run/systemd/journal'
# The journal is read from this long before the cursor, so auth-review sees each window and cooldown with the
# attempts before it, as it does in a whole log file.
JOURNAL_CONTEXT_HOURS = 24
# Auth-log findings taken in one pass, as the network store's rows are; the rest are taken the next.
MAX_AUTH_SIGNALS = 5_000
# The findings decided within auth-review's cooldown, kept across passes: at most this many.
MAX_AUTH_RECENT = 10_000
# A lure's account tried within this long of the lure being read: an agent, which acts on text in seconds.
LURE_MACHINE_SECONDS = 120
# A lure acted on: an agent lure's note of instructions followed, or what a plain lure states as facts used.
LURE_RULES = ('LURE_FOLLOWED', 'LURE_USED')
LURE_ACCEPTED = ' The login was accepted: the account exists, so check it and who has it at once.'
PROCESS_SEVERITY = {'STDIO_SHELL_ON_NETWORK': 'HIGH', 'SHELL_HOLDS_SOCKET': 'HIGH', 'PIPED_TO_SHELL': 'HIGH',
                    'EXECUTABLE_IN_MEMORY': 'HIGH', 'STDIO_ON_NETWORK': 'MEDIUM', 'EXECUTABLE_DELETED': 'MEDIUM',
                    'EXECUTABLE_IN_TEMPORARY': 'MEDIUM'}

DEFAULT_POLICY_TEXT = '''# MEGALODON response policy (shadow mode). Decisions are recorded, never carried out.
# Review `megalodon respond report` for a few weeks before trusting any playbook.
[response]
mode = "shadow"
correlation_minutes = 30
# Evidence older than this stays in history but cannot authorize a consequential action.
max_observation_age_minutes = 10
max_actions_per_hour = 20
max_actions_per_target_per_day = 3
max_block_minutes = 60
# Never acted on, in addition to the gateway, DNS servers, this machine's own
# addresses, init, systemd, sshd and dbus, root and the account running MEGALODON.
never_touch_addresses = []
never_touch_programs = []
never_touch_accounts = []
# The brake for floods (`limit_service`, playbook flood-brake): the TCP ports of this machine whose new connections may
# be limited, such as [80, 443]. Empty: none ever is. Each network (IPv4 /24, IPv6 /64) may then open this many new
# connections a minute. Your own networks and the addresses signed in here are never limited.
limit_ports = []
limit_new_per_minute = 120
# Files outside these folders are never quarantined.
quarantine_roots = ["/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/srv/", "/opt/", "/var/www/"]

[response.sources]
# The network audit store: the database `megalodon run` writes (use an absolute path when running from a timer), or
# "managed" for the evidence the installed HUD keeps. `respond init` writes "managed" where a HUD has recorded for
# this account and no database is in the folder it is run from. The HUD's segments are read once it has sealed them,
# so its findings arrive up to an hour after they were made. "" turns a source off.
audit_db = "data/megalodon.db"
process_review = true
# Programs whose process-review flags you reviewed and allowed (`megalodon respond allow`), each only while the
# program file is the one you allowed. "" allows none.
process_allow_file = "~/.config/megalodon/process-allow.json"
# Every process's memory for code that lives only there (`megalodon memory sweep`). Off here: programs that run from
# memory on purpose would be reported on every pass. Turn it on with memory_sweep = true.
memory_sweep = false
# Services starting shells or attack tools; the allow file is from `megalodon ancestry allow`.
ancestry_allow_file = "~/.config/megalodon/ancestry-allow.json"
# Rootkit cross-checks (processes, modules, folders, preloaded libraries). The port check briefly binds every
# free port, so it is off here; turn it on with rootkit_ports = true or run `megalodon rootkit check`.
rootkit_check = true
rootkit_ports = false
listeners_manifest = "~/.config/megalodon/listeners.json"
persistence_manifest = "~/.config/megalodon/persistence.json"
binaries_manifest = "~/.config/megalodon/binaries.json"
logwatch_manifest = "~/.config/megalodon/log-integrity.json"
devices_manifest = "~/.config/megalodon/devices.json"
webroot_manifest = "~/.config/megalodon/webroot.json"
tamper_manifest = "~/.config/megalodon/tamper.json"
# Programs connecting out for the first time; `megalodon egress learn` takes the baseline.
egress_manifest = "~/.config/megalodon/egress.json"
# Programs holding credential files open; the live `credentials watch` can be piped into ingest.
credential_allow_file = "~/.config/megalodon/credential-allow.json"
# Successful logins that do not fit; `megalodon logins learn` takes the baseline. The engine reads the auth log
# with its own position, separate from `logins check`.
logins_manifest = "~/.config/megalodon/logins.json"
boot_manifest = "~/.config/megalodon/boot.json"
ebpf_manifest = "~/.config/megalodon/ebpf.json"
containers_manifest = "~/.config/megalodon/containers.json"
hardening_manifest = "~/.config/megalodon/hardening.json"
# Package sources, signing keys and package manager hooks (`megalodon packages baseline`).
packages_manifest = "~/.config/megalodon/packages.json"
# Keys, tokens and passwords others can read (`megalodon secrets baseline`).
secrets_manifest = "~/.config/megalodon/secrets.json"
canary_manifest = ""
# Failed logins, password spraying and sudo misuse from the system's auth log (`megalodon auth-review`): they count
# toward automated campaigns too. `respond init` writes the log this system keeps, if any; "" turns it off.
# "journal" reads the systemd journal instead, for systems that keep logins only there. Reading either usually
# needs membership in the adm group (the journal: adm or systemd-journal).
auth_log = ""
# The mail server's log, read for refused Dovecot and Postfix sign-ins (MAIL_LOGIN_GUESSING). `respond init` writes the
# one this system keeps, if any; "" turns it off.
mail_log = ""
# The web server's access log (nginx's or Apache's), read for requests for the page a lure names (that needs
# canary_manifest with a lure) and, with web_scan, for scans. `respond init` writes the log of the server running
# here outside a container, or else the first of those logs this system keeps, if any; "" turns it off. One log is
# read: where another server answers this machine's requests, name its log here.
web_log = ""
# WEB_PATH_SCAN: one address answered "not found" for 40 different pages within ten minutes, as a scanner working
# through a list of paths is. It counts toward automated campaigns too. Turn it off where the server logs a
# proxy's address for every visitor: their missing pages would all count as that one address's. It also turns on
# WEB_PARAM_SCAN (40 different query parameter names asked of one page) and WEB_ID_WALK (40 object numbers in order
# under one path), probing of pages that exist, and AI_SURFACE_PROBE (a request for a local AI server's API path
# this site does not serve), and WEB_ATTACK_SENT (a known attack, such as a database command, in the address asked for),
# WEB_REFUSAL_RUN (refused at 25 pages) and WEB_LOGIN_GUESSING (25 sign-ins refused), and what the spread-web-attack
# playbook lists: floods, scans and password guessing shared between many addresses, and bulk downloads.
web_scan = true
# A file, or a folder of files, with the addresses of search engines or of a scanner you ordered, as they publish them
# (JSON with prefixes, or one network a line). Their scans are LOW. "" knows none.
web_known = ""
# Trap addresses: paths nothing on the site leads to any more, such as "/old-admin/" (everything below it) or
# "/export.csv". Any request for one is WEB_TRIPWIRE (MEDIUM). These work with web_scan off too.
web_tripwires = []
# The private manifests of trap trails made with `megalodon trap new`. Somebody who reads the trap's error page and uses
# what it says is TRAP_TRAIL_FOLLOWED (HIGH). Opening its first page is only counted.
web_trails = []
# Read an opaque session label from the end of each log line, and tell you (WEB_SESSION_TRAVELED, MEDIUM) when one
# signed-in session is used from two far-apart networks and back within minutes. Needs your web server set up to write
# that label and never the cookie itself: see docs/web-session-label.md. Off until you have done that.
web_session_label = false
# AI assistants here that another device can steer (`megalodon assistants check`). For the incident's record and the
# guardian's advice only: these findings name nothing an action could be aimed at.
ai_assistants = true

[response.source_minutes]
# How often a pass runs each of these checks, in minutes: each reads a great many files, and has a timer of its own
# that runs it as often. Between runs a pass leaves it out and lists it as deferred. 0 runs it on every pass.
binaries_manifest = 1440
secrets_manifest = 1440
hardening_manifest = 60
packages_manifest = 60
rootkit_check = 60

[response.campaign]
# One address trying many different attacks within minutes (scans, password guesses, decoys, login bursts) is an
# automated campaign: an attack tool, or an AI agent driving one. It is raised as AUTOMATED_CAMPAIGN when, within
# window_seconds, there are min_attempts different attempts of min_kinds different kinds; it is CRITICAL with
# broad_kinds kinds or when two sensors saw it. Raised again for the same address after cooldown_minutes.
enabled = true
window_seconds = 600
min_attempts = 8
min_kinds = 3
broad_kinds = 5
cooldown_minutes = 30
# Your own scanners and test machines (addresses or networks): never counted toward a campaign.
ignore_addresses = []
# One campaign spread over several addresses of one network (a /24, or an IPv6 /64), as an attacker rotating
# through a cloud range does: judged as one when at least min_addresses of them took part. It names those
# addresses, never the network, so only they are blocked. false judges each address alone.
networks = true
min_addresses = 3
network_prefix_v4 = 24
network_prefix_v6 = 64

[[response.playbook]]
name = "reverse-shell"
rules = ["STDIO_SHELL_ON_NETWORK", "SHELL_HOLDS_SOCKET", "PIPED_TO_SHELL"]
min_severity = "MEDIUM"
actions = ["collect_evidence", "suspend_process", "block_address", "notify"]
block_minutes = 15

[[response.playbook]]
name = "ransomware"
rules = ["RANSOMWARE_ENCRYPTION", "RANSOMWARE_MASS_WRITE"]
min_severity = "HIGH"
actions = ["collect_evidence", "suspend_process", "notify"]

[[response.playbook]]
name = "bind-shell-or-dropped-listener"
rules = ["NEW_LISTENER", "LISTENER_PROGRAM_CHANGED"]
min_severity = "HIGH"
actions = ["collect_evidence", "suspend_process", "notify"]

[[response.playbook]]
name = "web-shell-or-exploited-service"
rules = ["SERVICE_SPAWNED_SHELL", "SERVICE_SPAWNED_TOOL"]
min_severity = "HIGH"
actions = ["collect_evidence", "suspend_process", "notify"]

[[response.playbook]]
name = "rootkit"
rules = ["HIDDEN_PROCESS", "HIDDEN_MODULE", "HIDDEN_PORT", "HIDDEN_DIRECTORY", "HIDDEN_FILE", "PRELOAD_LIBRARY"]
min_severity = "HIGH"
# A machine that hides things from itself cannot be trusted to clean itself: preserve and escalate.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "web-shell-file"
rules = ["SCRIPT_IN_UPLOAD_FOLDER", "CODE_IN_NON_SCRIPT_FILE", "WEB_SHELL_PATTERN"]
min_severity = "HIGH"
actions = ["collect_evidence", "quarantine_file", "notify"]

[[response.playbook]]
name = "infected-file"
rules = ["CLAMAV_SIGNATURE"]
min_severity = "HIGH"
# ClamAV recognized this file's contents (`megalodon malware check --respond`). It is moved aside, not deleted.
actions = ["quarantine_file", "notify"]

[[response.playbook]]
name = "yara-rule-match"
rules = ["YARA_RULE_MATCH"]
min_severity = "MEDIUM"
# One of your own YARA rules matched. A rule can describe harmless files too: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "code-loaded-into-memory"
rules = ["MEMORY_ELF_IN_ANONYMOUS"]
min_severity = "CRITICAL"
actions = ["collect_evidence", "suspend_process", "notify"]

[[response.playbook]]
name = "code-run-from-memory"
rules = ["MEMORY_EXECUTABLE_MEMFD", "MEMORY_EXECUTABLE_TEMPORARY"]
min_severity = "HIGH"
# Some sandboxes and runtimes run from memory on purpose: preserve and ask.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "secret-exposed"
rules = ["SECRET_FILE_IN_WEB_ROOT", "VERSION_CONTROL_IN_WEB_ROOT", "SECRET_IN_WEB_ROOT", "PRIVATE_KEY_EXPOSED",
         "CREDENTIAL_FILE_EXPOSED", "SECRET_IN_COMMAND_LINE", "SECRET_IN_EXPOSED_FILE"]
min_severity = "HIGH"
# The fix is to restrict or move the secret and replace it; nothing on the machine needs preserving.
actions = ["notify"]

[[response.playbook]]
name = "package-trust-changed"
rules = ["PACKAGE_SIGNATURES_OFF", "PACKAGE_CONFIG_WRITABLE", "SIGNING_KEY_ADDED", "PACKAGE_SOURCE_REDIRECTED",
         "PACKAGE_SOURCE_CHANGED", "PACKAGE_CONFIG_REDIRECTED", "PACKAGE_MANAGER_HOOK_ADDED",
         "PACKAGE_MANAGER_HOOK_SUSPICIOUS", "PACKAGE_SIGNATURE_CHECK_WEAKENED"]
min_severity = "HIGH"
# Keys, sources and hooks are the administrator's to put back: preserve and ask.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "hardening-drift"
rules = ["FILE_CAPABILITY_BACKDOOR", "FILE_CAPABILITY_ADDED", "PROGRAM_WRITABLE", "PATH_FOLDER_WRITABLE",
         "PATH_HAS_RELATIVE_ENTRY", "HARDENING_WEAKENED"]
min_severity = "HIGH"
# Settings and permissions are the administrator's to put back: preserve and ask.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "container-escape"
rules = ["CONTAINER_ESCAPE", "ESCAPE_HOOK_SET", "RUNTIME_API_EXPOSED", "RUNTIME_SOCKET_WORLD_WRITABLE"]
min_severity = "CRITICAL"
# The escaped process, when there is one; the rest is preserved and reported.
actions = ["collect_evidence", "suspend_process", "notify"]

[[response.playbook]]
name = "container-exposure"
rules = ["CONTAINER_PRIVILEGED", "CONTAINER_RUNTIME_SOCKET", "CONTAINER_HOST_PATH_MOUNTED",
         "CONTAINER_DANGEROUS_CAPABILITY", "CONTAINER_HOST_PID", "ESCAPE_HOOK_CHANGED", "RUNTIME_GROUP_MEMBER_ADDED"]
min_severity = "HIGH"
# Monitoring agents and CI runners are set up this way on purpose: preserve and ask.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "ebpf-rootkit"
rules = ["EBPF_HIDDEN_PROGRAM", "EBPF_LOADED_BY_DROPPED_TOOL"]
min_severity = "CRITICAL"
actions = ["collect_evidence", "suspend_process", "notify"]

[[response.playbook]]
name = "ebpf-change"
rules = ["EBPF_NEW_PROGRAM", "EBPF_PROGRAM_CHANGED", "EBPF_UNPRIVILEGED_ENABLED"]
min_severity = "HIGH"
# Tracing and network tools load programs too: preserve and ask.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "boot-tampering"
rules = ["BOOT_PACKAGE_MISMATCH", "SECURE_BOOT_DISABLED", "LOCKDOWN_WEAKENED", "MODULE_SIGNATURES_OFF",
         "CMDLINE_WEAKENED", "BOOT_FILE_CHANGED", "BOOT_FILE_ADDED"]
min_severity = "HIGH"
# What runs before every defense cannot be fixed from inside: preserve and tell you.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "service-account-login"
rules = ["LOGIN_SERVICE_ACCOUNT"]
min_severity = "CRITICAL"
actions = ["collect_evidence", "lock_account", "block_address", "notify"]
block_minutes = 60

[[response.playbook]]
name = "unusual-login"
rules = ["LOGIN_NEW_KEY", "LOGIN_NEW_SOURCE", "LOGIN_ROOT_REMOTE", "LOGIN_NEW_ACCOUNT", "SUDO_FIRST_USE"]
min_severity = "HIGH"
# It may be you, travelling: preserve and ask.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "credential-theft"
rules = ["CREDENTIAL_SWEEP", "CREDENTIAL_READ_BY_DROPPED_TOOL"]
min_severity = "HIGH"
actions = ["collect_evidence", "suspend_process", "notify"]

[[response.playbook]]
name = "credential-read"
rules = ["CREDENTIAL_READ"]
min_severity = "HIGH"
# Backups and migrations also read credentials: preserve and ask.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "credentials-then-upload"
rules = ["CREDENTIAL_THEN_UPLOAD"]
min_severity = "HIGH"
# One process read passwords it should not and then connected out. An online backup you have not allowed yet does both
# too, so this keeps the evidence and tells you, and never pauses or blocks anything.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "dropped-tool-phoning-home"
rules = ["OUTBOUND_FROM_TEMPORARY"]
min_severity = "HIGH"
actions = ["collect_evidence", "suspend_process", "block_address", "notify"]
block_minutes = 60

[[response.playbook]]
name = "watchlisted-name"
rules = ["OUTBOUND_TO_WATCHLISTED_NAME"]
min_severity = "CRITICAL"
actions = ["collect_evidence", "suspend_process", "block_address", "notify"]
block_minutes = 60

[[response.playbook]]
name = "new-outbound-program"
rules = ["NEW_OUTBOUND_PROGRAM"]
min_severity = "HIGH"
# New software also does this: preserve and ask.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "sensor-tampering"
rules = ["SENSOR_CODE_CHANGED", "SENSOR_CODE_REMOVED", "SENSOR_CODE_ADDED", "SCHEDULE_REMOVED", "SCHEDULE_CHANGED",
         "WATCH_DISABLED", "WATCH_STOPPED", "WATCH_OVERDUE", "ALERTS_CONFIG_CHANGED", "ALLOW_LIST_CHANGED",
         "HEARTBEAT_CONFIG_CHANGED", "ENFORCEMENT_CHANGED", "DETECTION_RULES_CHANGED", "CONFIG_REMOVED"]
min_severity = "HIGH"
# Whoever is blinding the sensor may also be reading its alerts: preserve, and tell you elsewhere.
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "new-hardware"
rules = ["NEW_USB_KEYBOARD", "NEW_NETWORK_ADAPTER", "NEW_THUNDERBOLT_DEVICE", "DEVICE_GAINED_FUNCTIONS"]
min_severity = "HIGH"
# Only you know whether you plugged it in. A new USB keyboard or network adapter is cut off until you say it is
# yours (`megalodon enforce undo ID`, then `megalodon devices accept`); a Thunderbolt or built-in adapter is reported.
actions = ["block_device", "notify"]

[[response.playbook]]
name = "program-from-memory"
rules = ["EXECUTABLE_IN_MEMORY"]
min_severity = "HIGH"
actions = ["collect_evidence", "notify"]

[[response.playbook]]
name = "automated-campaign"
rules = ["AUTOMATED_CAMPAIGN"]
min_severity = "HIGH"
# The address behind a machine-speed campaign: what it touched is kept, you are told, and it is shut out for an hour.
actions = ["collect_evidence", "block_address", "notify"]
block_minutes = 60

[[response.playbook]]
name = "lure-followed"
rules = ["LURE_FOLLOWED", "LURE_USED"]
min_severity = "HIGH"
# A login tried as the account an agent lure names (`megalodon canary plant --lure`), or a request for the page it
# names: something read a note written for automated agents and acted on it. No one else knows either. LURE_USED is
# the same of a plain lure (`--plain-lure`), which states its account and page as facts: someone read it.
actions = ["collect_evidence", "block_address", "notify"]
block_minutes = 60

[[response.playbook]]
name = "guessed-login"
rules = ["AUTH_SUCCESS_AFTER_FAILURES"]
min_severity = "HIGH"
# A login that succeeded from an address that had just failed many times: the password may have been guessed. The
# account is a real person's, so it is not locked here; change its password, then `megalodon enforce undo ID`.
actions = ["collect_evidence", "block_address", "notify"]
block_minutes = 60

[[response.playbook]]
name = "spread-login-guessing"
rules = ["AUTH_DISTRIBUTED_GUESSING", "AUTH_SUCCESS_DURING_GUESSING", "AUTH_SLOW_GUESSING", "MAIL_LOGIN_GUESSING"]
min_severity = "MEDIUM"
# Passwords guessed from many networks, slowly, or at the mail server; or a login while that went on. The address can be
# a phone with an old password, or you on a journey: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "login-screen-guessing"
rules = ["LOCAL_LOGIN_FAILURES"]
min_severity = "MEDIUM"
# Wrong passwords typed again and again at this machine's own login screen or console: someone at the keyboard, or
# you. There is no address to block and the account is a real person's: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "sudo-misuse"
rules = ["SUDO_FAILURES", "SUDO_DENIED"]
min_severity = "MEDIUM"
# Wrong sudo passwords again and again, or sudo tried by an account not allowed it: someone at a session of this
# machine, or you. There is no address to block and the account is a real person's: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "privilege-granted"
rules = ["PRIVILEGE_GRANT"]
min_severity = "HIGH"
# An account added to sudo, wheel, admin, root, adm, docker, lxd, libvirt, disk or shadow: you, an installer, or a
# foothold being kept. Only you know: tell the owner. A new account (ACCOUNT_CREATED) is left undecided, as
# installing a package creates system accounts.
actions = ["notify"]

[[response.playbook]]
name = "attacker-at-the-door"
rules = ["BRUTE_FORCE", "SLOW_BRUTE_FORCE", "HOST_SWEEP", "LATERAL_NEW_EDGE", "DECOY_TOUCH", "SYN_FLOOD", "PORT_SCAN", "SLOW_SCAN", "SEQUENTIAL_SCAN", "AUTH_FAILURE_BURST",
         "PASSWORD_SPRAY", "WEB_PATH_SCAN", "WEB_PARAM_SCAN", "WEB_ID_WALK", "AI_SURFACE_PROBE", "WEB_RACE_BURST",
         "WEB_UPSTREAM_FAILING"]
min_severity = "HIGH"
actions = ["block_address", "notify"]
block_minutes = 30

[[response.playbook]]
name = "web-attack-tries"
rules = ["WEB_ATTACK_SENT"]
min_severity = "HIGH"
# One address sent this machine's web server several kinds of attack within minutes. The log shows what was tried,
# not whether it worked, and many people can share the address: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "web-login-guessing"
rules = ["WEB_LOGIN_GUESSING", "WEB_REFUSAL_RUN"]
min_severity = "HIGH"
# One address was refused many sign-ins on this machine's web site, and then one was let through. It may have worked,
# or be a colleague's behind the same address: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "flood-brake"
rules = ["DISTRIBUTED_SYN_FLOOD", "WEB_REQUEST_FLOOD", "WEB_UNFINISHED_REQUESTS"]
min_severity = "MEDIUM"
# A flood from many addresses: blocking them one by one does not stop it, and many can be real visitors. Only new
# connections are slowed, per network, and only to a port in limit_ports. A full internet line needs your provider.
# Keep this playbook above spread-web-attack and spread-network-attack: the first one that lists a rule decides.
actions = ["limit_service", "notify"]
limit_minutes = 15

[[response.playbook]]
name = "spread-web-attack"
rules = ["WEB_REQUEST_FLOOD", "WEB_UNFINISHED_REQUESTS", "WEB_SHARED_SCAN", "WEB_SHARED_LOGIN_GUESSING",
         "WEB_BULK_DOWNLOAD", "WEB_UPLOAD_SCRIPT_ANSWERED"]
min_severity = "MEDIUM"
# A flood, a scan or password guessing shared between many addresses, a large copy of the site, or a script answering
# from an upload folder. Many visitors at once, or your own new device, can look the same: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "spread-network-attack"
rules = ["DISTRIBUTED_SYN_FLOOD", "UDP_REFLECTION", "UDP_FLOOD", "SHARED_PORT_SCAN", "DISTRIBUTED_BRUTE_FORCE",
         "ICMP_TUNNEL"]
min_severity = "MEDIUM"
# A flood, a scan or password guessing shared between many addresses, or data hidden in pings. The senders can be
# forged or are misused servers, and blocking them helps nobody: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "break-in-under-way"
rules = ["BREAKOUT"]
min_severity = "CRITICAL"
# Somebody was trying to get in, and within an hour a finding of the same incident is a sign that code runs here, or
# worse. It names the incident, not an address or a program, so no action has a target: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "web-tripwire"
rules = ["WEB_TRIPWIRE"]
min_severity = "MEDIUM"
# Somebody asked this machine's web site for a trap address you named (web_tripwires). A scanner can guess one, and an
# old bookmark can lead there: only tell the owner. An address on your web_known lists is LOW, and is not told.
actions = ["notify"]

[[response.playbook]]
name = "trap-trail-followed"
rules = ["TRAP_TRAIL_FOLLOWED"]
min_severity = "HIGH"
# Somebody read the error page of a trap trail on your web site (web_trails) and used what it says. A curious person
# can do that, and the address can be shared or another victim's: only tell the owner. The finding names no address an
# action could be aimed at, so no playbook can block one because of it.
actions = ["notify"]

[[response.playbook]]
name = "web-session-traveled"
rules = ["WEB_SESSION_TRAVELED"]
min_severity = "MEDIUM"
# One signed-in session on your web site (web_session_label) was used from two far-apart networks and back within
# minutes. It may be a session in use from two places at once, but a shared or roaming session, a load balancer's own
# egresses, or one device on two networks can look the same, and the address may be a bystander: only tell the owner.
actions = ["notify"]

[[response.playbook]]
name = "command-and-control-or-exfiltration"
rules = ["BEACONING", "DATA_EXFILTRATION", "IOC_MATCH", "DGA_DOMAIN", "DNS_TUNNELING", "DNS_TUNNEL_CHURN",
         "OAST_CALLBACK", "SLOW_EXFILTRATION", "DNS_TUNNEL_VOLUME", "DIRECT_IP_CONNECT", "LOOKALIKE_DOMAIN"]
min_severity = "HIGH"
# Act only when a second, independent source agrees, such as a host finding about the same address.
require_corroboration = true
actions = ["collect_evidence", "block_address", "notify"]
block_minutes = 60

[[response.playbook]]
name = "new-backdoor-account"
rules = ["PERSISTENCE_ADDED", "PERSISTENCE_CHANGED"]
categories = ["account"]
min_severity = "CRITICAL"
actions = ["collect_evidence", "lock_account", "notify"]

[[response.playbook]]
name = "new-persistence-entry"
# A service, job or startup file the persistence baseline did not have. Disabling moves it aside, kept for undo;
# entries that existed before and were changed are never moved.
rules = ["PERSISTENCE_ADDED"]
categories = ["systemd", "cron", "at", "autostart", "shell_startup", "ssh", "preload", "sudoers", "pam", "init",
              "module_config"]
min_severity = "MEDIUM"
actions = ["collect_evidence", "disable_persistence", "notify"]

[[response.playbook]]
name = "trojaned-program-or-wiped-log"
rules = ["PACKAGE_MISMATCH", "PACKAGE_RECORD_CHANGED", "PROGRAM_ADDED", "PROGRAM_WRITABLE",
         "LOG_DELETED", "LOG_TRUNCATED", "LOG_REWRITTEN",
         "JOURNAL_FILE_DELETED", "JOURNAL_ENTRIES_REMOVED", "JOURNAL_ARCHIVE_CHANGED",
         "CANARY_MODIFIED", "CANARY_REMOVED", "CANARY_READ"]
min_severity = "HIGH"
actions = ["collect_evidence", "notify"]
'''


class ResponseError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# ------------------------------------------------------------------ policy

@dataclass(frozen=True)
class Playbook:
    name: str
    rules: frozenset
    min_severity: str
    actions: tuple
    block_minutes: int = 15
    require_corroboration: bool = False
    sources: frozenset = frozenset()
    categories: frozenset = frozenset()
    suspend_minutes: int = 0              # 0: a paused process stays paused until it is undone
    limit_minutes: int = 15


@dataclass(frozen=True)
class Policy:
    digest: str
    playbooks: tuple
    correlation_minutes: int = 30
    max_actions_per_hour: int = 20
    max_actions_per_target_per_day: int = 3
    max_block_minutes: int = 60
    never_touch_addresses: frozenset = frozenset()
    never_touch_programs: frozenset = frozenset()
    never_touch_accounts: frozenset = frozenset()
    quarantine_roots: tuple = DEFAULT_QUARANTINE_ROOTS
    sources: dict = field(default_factory=dict)
    campaign: campaigns.Settings = field(default_factory=campaigns.Settings)
    source_minutes: dict = field(default_factory=lambda: dict(SOURCE_MINUTES))
    max_observation_age_minutes: int = 10
    limit_ports: frozenset = frozenset()  # the TCP ports whose new connections may be limited
    limit_new_per_minute: int = 120       # from each source network


def _strings(value, name, limit=256):
    if not isinstance(value, list) or len(value) > limit or not all(isinstance(v, str) and 0 < len(v) <= 512
                                                                     for v in value):
        raise ResponseError(f'{name} must be a list of up to {limit} strings')
    return value


def _integer(table, name, default, low, high):
    value = table.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ResponseError(f'response.{name} must be an integer from {low} to {high}')
    return value


def _playbook(raw, index):
    known = {'name', 'rules', 'min_severity', 'actions', 'block_minutes', 'require_corroboration', 'sources',
             'categories', 'suspend_minutes', 'limit_minutes'}
    if not isinstance(raw, dict):
        raise ResponseError(f'playbook {index} must be a table ([[response.playbook]])')
    if set(raw) - known:
        raise ResponseError(f'playbook {index} has unsupported settings: {", ".join(sorted(set(raw) - known))}')
    name = raw.get('name')
    if not isinstance(name, str) or not 0 < len(name) <= 64:
        raise ResponseError(f'playbook {index} needs a name')
    rules = _strings(raw.get('rules', []), f'playbook {name} rules')
    if not rules:
        raise ResponseError(f'playbook {name} must list at least one rule')
    severity = raw.get('min_severity', 'HIGH')
    if not isinstance(severity, str) or severity not in RANK:
        raise ResponseError(f'playbook {name} min_severity must be LOW, MEDIUM, HIGH or CRITICAL')
    actions = _strings(raw.get('actions', []), f'playbook {name} actions', 16)
    unknown = [a for a in actions if a not in ACTIONS]
    if not actions or unknown:
        raise ResponseError(f'playbook {name} actions must come from {", ".join(ACTIONS)}'
                            + (f'; unknown: {", ".join(unknown)}' if unknown else ''))
    sources = _strings(raw.get('sources', []), f'playbook {name} sources', 8)
    if set(sources) - set(SOURCES):
        raise ResponseError(f'playbook {name} sources must come from {", ".join(SOURCES)}')
    minutes = raw.get('block_minutes', 15)
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= 1440:
        raise ResponseError(f'playbook {name} block_minutes must be 1 to 1440')
    corroboration = raw.get('require_corroboration', False)
    if not isinstance(corroboration, bool):
        raise ResponseError(f'playbook {name} require_corroboration must be true or false')
    pause = raw.get('suspend_minutes', 0)
    if isinstance(pause, bool) or not isinstance(pause, int) or not 0 <= pause <= 10080:
        raise ResponseError(f'playbook {name} suspend_minutes must be 0 (until undone) to 10080 (a week)')
    limit = raw.get('limit_minutes', 15)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1440:
        raise ResponseError(f'playbook {name} limit_minutes must be 1 to 1440')
    return Playbook(name, frozenset(rules), severity, tuple(dict.fromkeys(actions)), minutes, corroboration,
                    frozenset(sources), frozenset(_strings(raw.get('categories', []), f'playbook {name} categories')),
                    pause, limit)


def _private_file(path, what, limit=MAX_POLICY_BYTES):
    """Bytes of a regular file owned by this account and writable by no one else."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise ResponseError(f'no {what} at {path}') from None
    except OSError as exc:
        raise ResponseError(f'{what} {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ResponseError(f'{what} {path} must be a regular file owned by you and writable only by you')
        chunks, size = [], 0
        while size <= limit:
            chunk = os.read(fd, min(1 << 20, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        data = b''.join(chunks)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ResponseError(f'{what} {path} is too large')
    return data


def load_policy(path=DEFAULT_POLICY):
    path = Path(path).expanduser()
    return _parse_policy(_private_file(path, 'response policy'), path)


def _parse_policy(data, path):
    if len(data) > MAX_POLICY_BYTES:
        raise ResponseError(f'response policy {path} is larger than {MAX_POLICY_BYTES} bytes')
    try:
        document = tomllib.loads(data.decode('utf-8'))
    # ValueError: a decoding error, and a whole number past 4300 digits, which Python will not turn into an int.
    except (ValueError, RecursionError) as exc:
        raise ResponseError(f'response policy {path} is not valid TOML: {exc}') from None
    if set(document) - {'response'} or not isinstance(document.get('response'), dict):
        raise ResponseError('the response policy must contain only a [response] table')
    table = document['response']
    known = {'mode', 'correlation_minutes', 'max_actions_per_hour', 'max_actions_per_target_per_day',
             'max_block_minutes', 'never_touch_addresses', 'never_touch_programs', 'never_touch_accounts',
             'quarantine_roots', 'sources', 'playbook', 'campaign', 'source_minutes', 'max_observation_age_minutes',
             'limit_ports', 'limit_new_per_minute'}
    if set(table) - known:
        raise ResponseError('response has unsupported settings: ' + ', '.join(sorted(set(table) - known)))
    mode = table.get('mode', 'shadow')
    if mode != 'shadow':
        raise ResponseError(f'response mode "{mode}" is not available: the response engine only records decisions; '
                            '`megalodon enforce` carries out the ones its own policy allows')
    playbooks = table.get('playbook', [])
    if not isinstance(playbooks, list) or len(playbooks) > MAX_PLAYBOOKS:
        raise ResponseError(f'up to {MAX_PLAYBOOKS} [[response.playbook]] entries are allowed')
    parsed = tuple(_playbook(raw, i) for i, raw in enumerate(playbooks, 1))
    if len({p.name for p in parsed}) != len(parsed):
        raise ResponseError('playbook names must be distinct')
    try:
        addresses = frozenset(str(ipaddress.ip_network(a, strict=False))
                              for a in _strings(table.get('never_touch_addresses', []), 'never_touch_addresses'))
    except ValueError:
        raise ResponseError('never_touch_addresses contains an invalid address or network') from None
    roots = tuple(r if r.endswith('/') else r + '/'
                  for r in _strings(table.get('quarantine_roots', list(DEFAULT_QUARANTINE_ROOTS)), 'quarantine_roots'))
    if any(not r.startswith('/') for r in roots):
        raise ResponseError('quarantine_roots must be absolute folders')
    ports = table.get('limit_ports', [])
    if not isinstance(ports, list) or len(ports) > MAX_LIMIT_PORTS or any(
            type(port) is not int or not 0 < port < 65536 for port in ports):
        raise ResponseError(f'limit_ports must be a list of up to {MAX_LIMIT_PORTS} port numbers from 1 to 65535')
    sources = table.get('sources', {})
    allowed = {'audit_db', 'process_review', 'process_allow_file', 'ancestry_allow_file', 'rootkit_check', 'rootkit_ports',
               'listeners_manifest', 'persistence_manifest', 'binaries_manifest', 'logwatch_manifest',
               'devices_manifest', 'webroot_manifest', 'tamper_manifest', 'egress_manifest',
               'credential_allow_file', 'logins_manifest', 'boot_manifest', 'ebpf_manifest', 'containers_manifest',
               'hardening_manifest', 'packages_manifest', 'secrets_manifest', 'memory_sweep',
               'canary_manifest', 'auth_log', 'mail_log', 'web_log', 'web_scan', 'web_known', 'web_tripwires',
               'web_trails', 'web_session_label', 'ai_assistants'}
    # web_scan left out is off: a policy written before it existed reads the web log for a lure's page alone. So is
    # ai_assistants and web_session_label.
    switches = ('process_review', 'rootkit_check', 'rootkit_ports', 'memory_sweep', 'web_scan', 'web_session_label',
                'ai_assistants')
    if not isinstance(sources, dict) or set(sources) - allowed:
        raise ResponseError('response.sources has unsupported settings')
    for name, value in sources.items():
        if name == 'web_tripwires':
            from .validation import ValidationError
            from .web_review import tripwires
            try:
                tripwires(_strings([] if value == '' else value, 'response.sources.web_tripwires'))     # "" is off
            except ValidationError as exc:
                raise ResponseError(f'response.sources.web_tripwires: {exc}') from None
            continue
        if name == 'web_trails':
            from .trap_trail import MAX_TRAILS
            _strings([] if value == '' else value, 'response.sources.web_trails', MAX_TRAILS)      # "" is off
            continue
        if name in switches and not isinstance(value, bool):
            raise ResponseError(f'response.sources.{name} must be true or false')
        if name not in switches and (not isinstance(value, str) or len(value) > 1024):
            raise ResponseError(f'response.sources.{name} must be a path')
    return Policy(
        digest=hashlib.sha256(data).hexdigest(), playbooks=parsed,
        correlation_minutes=_integer(table, 'correlation_minutes', 30, 1, 1440),
        max_actions_per_hour=_integer(table, 'max_actions_per_hour', 20, 1, 1000),
        max_actions_per_target_per_day=_integer(table, 'max_actions_per_target_per_day', 3, 1, 100),
        max_block_minutes=_integer(table, 'max_block_minutes', 60, 1, 1440),
        never_touch_addresses=addresses,
        never_touch_programs=frozenset(_strings(table.get('never_touch_programs', []), 'never_touch_programs')),
        never_touch_accounts=frozenset(_strings(table.get('never_touch_accounts', []), 'never_touch_accounts')),
        quarantine_roots=roots, sources=dict(sources), campaign=_campaign(table.get('campaign', {})),
        source_minutes=_source_minutes(table.get('source_minutes', {})),
        max_observation_age_minutes=_integer(table, 'max_observation_age_minutes', 10, 1, 1440),
        limit_ports=frozenset(ports),
        limit_new_per_minute=_integer(table, 'limit_new_per_minute', 120, 30, 100_000))


def _source_minutes(table):
    """[response.source_minutes]: how often a pass runs each slow check; the defaults for those it leaves out."""
    if not isinstance(table, dict) or set(table) - set(SOURCE_MINUTES):
        raise ResponseError('response.source_minutes takes only ' + ', '.join(sorted(SOURCE_MINUTES)))
    for name, value in table.items():
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10080:
            raise ResponseError(f'response.source_minutes.{name} must be a number of minutes from 0 to 10080')
    return dict(SOURCE_MINUTES, **table)


def _campaign(table):
    """[response.campaign]: when one address trying many kinds of attack is an automated campaign."""
    if not isinstance(table, dict):
        raise ResponseError('response.campaign must be a table')
    unknown = set(table) - {'enabled', 'networks', 'ignore_addresses', *campaigns.BOUNDS}
    if unknown:
        raise ResponseError('response.campaign has unsupported settings: ' + ', '.join(sorted(unknown)))
    enabled, networks = table.get('enabled', True), table.get('networks', True)
    if not isinstance(enabled, bool):
        raise ResponseError('response.campaign.enabled must be true or false')
    if not isinstance(networks, bool):
        raise ResponseError('response.campaign.networks must be true or false')
    values = {}
    for name, (low, high) in campaigns.BOUNDS.items():
        value = table.get(name, getattr(campaigns.Settings, name))
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ResponseError(f'response.campaign.{name} must be an integer from {low} to {high}')
        values[name] = value
    if values['broad_kinds'] < values['min_kinds']:
        raise ResponseError('response.campaign.broad_kinds must be at least min_kinds')
    try:
        ignore = tuple(str(ipaddress.ip_network(a, strict=False))
                       for a in _strings(table.get('ignore_addresses', []), 'response.campaign.ignore_addresses'))
    except ValueError:
        raise ResponseError('response.campaign.ignore_addresses contains an invalid address or network') from None
    return campaigns.Settings(enabled=enabled, networks=networks, ignore_addresses=ignore, **values)


def _toml_string(text):
    """`text` as a TOML basic string. JSON's escapes are TOML's, except that JSON writes a character beyond the
    Basic Multilingual Plane as two surrogate escapes, which TOML refuses, and leaves DEL alone, which TOML
    forbids unescaped."""
    out = json.dumps(text, ensure_ascii=False).replace('\x7f', '\\u007f')
    out.encode('utf-8')          # a lone surrogate (an undecodable file name byte) cannot be written
    return out


def write_default_policy(path=DEFAULT_POLICY, *, replace=False):
    path = Path(path).expanduser()
    if path.exists() and not replace:
        raise ResponseError(f'{path} exists; edit it, or pass --replace to start again from the defaults')
    # The network audit store as `megalodon run` started here creates it, written out in full: the scheduled pass
    # runs from another folder, where the relative default names nothing. Where there is no such database here and a
    # HUD keeps managed evidence for this account, that is the store: the HUD writes no single database, and a path
    # would name a file that never exists.
    from . import managed_detections
    text = DEFAULT_POLICY_TEXT
    if not Path('data/megalodon.db').is_file() and managed_detections.kept():
        text = text.replace('audit_db = "data/megalodon.db"', f'audit_db = "{managed_detections.NAME}"', 1)
    else:
        try:
            text = text.replace('audit_db = "data/megalodon.db"',
                                f'audit_db = {_toml_string(str(Path("data/megalodon.db").resolve()))}', 1)
        except UnicodeEncodeError:
            pass    # a folder name that is not UTF-8 cannot be written in TOML: the relative default stays
    # The auth log this system keeps: Debian and Ubuntu's, or the RHEL family's; or else the journal, if journald runs.
    log = next((log for log in AUTH_LOGS if os.path.isfile(log)), '')
    if not log and os.path.isdir(JOURNALD_RUNNING):
        from .auth_review import JOURNALCTL
        log = JOURNAL if any(os.path.isfile(program) for program in JOURNALCTL) else ''
    text = text.replace('auth_log = ""', f'auth_log = {_toml_string(log)}', 1)
    text = text.replace('mail_log = ""',
                        f'mail_log = {_toml_string(next((log for log in MAIL_LOGS if os.path.isfile(log)), ""))}', 1)
    # The access log of the web server running here; or else the first known log this system keeps. A log outlives
    # its server, so the first file found may be one nothing writes any more.
    from . import web_review
    text = text.replace('web_log = ""', f'web_log = {_toml_string(web_review.default_log())}', 1)
    _atomic_write(path, text.encode('utf-8'))
    return dict(action='init', policy=str(path), playbooks=len(load_policy(path).playbooks),
                note='Shadow mode: decisions are recorded, never carried out. Review the playbooks before use.')


def default_playbook_blocks():
    """The default policy's playbooks in its order: each one's name, rules and TOML block, as `respond init` writes
    them."""
    lines = DEFAULT_POLICY_TEXT.splitlines()
    starts = [i for i, line in enumerate(lines) if line == '[[response.playbook]]']
    blocks = []
    for n, start in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else len(lines)
        text = '\n'.join(lines[start:end]).rstrip() + '\n'
        playbook = _playbook(tomllib.loads(text)['response']['playbook'][0], n + 1)
        blocks.append(dict(name=playbook.name, rules=sorted(playbook.rules), toml=text))
    return blocks


def missing_playbooks(path=DEFAULT_POLICY):
    """The default playbooks a policy has none of by name: a policy keeps the playbooks it was written with, and
    those added to the defaults later reach it only by hand. Read only: the policy is not changed.

    `toml` is them as `respond missing --toml` prints them to append, and `appendable` says whether the policy, with
    them appended, would still load: within the playbook and size limits and every other rule of the loader."""
    path = Path(path).expanduser()
    data = _private_file(path, 'response policy')
    policy = _parse_policy(data, path)
    have = {playbook.name for playbook in policy.playbooks}
    defaults = default_playbook_blocks()
    missing = [block for block in defaults if block['name'] not in have]
    room = MAX_PLAYBOOKS - len(policy.playbooks)
    toml = ''.join('\n' + block['toml'] for block in missing)
    refused = ''
    try:
        _parse_policy(data + toml.encode('utf-8'), path)
    except ResponseError as exc:
        refused = str(exc)
    note = ('Review each, then append those you want to the policy; `respond missing --toml` prints them as written.'
            if missing else 'The policy has every default playbook by name.')
    if len(missing) > room:
        note += f' A policy holds at most {MAX_PLAYBOOKS} playbooks: {room} more fit in this one.'
    # Appended, a playbook comes after those already there, and the first that lists a rule decides.
    for index, block in enumerate(defaults):
        below = {later['name'] for later in defaults[index + 1:]}
        first = block['name'] not in have and next(
            (p.name for p in policy.playbooks if p.name in below and p.rules & set(block['rules'])), None)
        if first:
            note += f' Put {block["name"]} above {first}, not at the end: the first playbook that lists a rule decides.'
    if refused:
        note += f' Appended all at once they would not load ({refused}): choose some, and add those by hand.'
    return dict(action='missing', policy=str(path), playbooks=len(policy.playbooks), room=room, missing=missing,
                appendable=not refused, refused=refused, toml=toml, note=note)


def _atomic_write(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.response-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


# ------------------------------------------------------------------ signals

@dataclass
class Signal:
    key: str
    source: str
    rule_id: str
    severity: str
    observed_at: str
    summary: str
    entities: dict
    category: str = ''
    # The address the finding says the activity came from, when it names more than one (a finding piped in names
    # both ends): what an automated campaign is counted against. Empty: its one address, if it names only one.
    actor: str = ''
    collection_complete: bool = True
    # The service of this machine the finding says was attacked: its program's path, its name ('sshd', 'nginx') or
    # 'address:port'. Recorded for the reader (`attack_weakness`) only: not an entity, so it never joins incidents,
    # supports an action or names a target.
    service: str = ''

    def to_dict(self):
        return dict(key=self.key, source=self.source, rule_id=self.rule_id, severity=self.severity,
                    observed_at=self.observed_at, summary=self.summary[:300], category=self.category,
                    entities={k: sorted(v)[:16] for k, v in self.entities.items() if v},
                    collection_complete=self.collection_complete,
                    **({'service': self.service[:512]} if self.service else {}))


def _entities(**values):
    out = {kind: set() for kind in ENTITY_KINDS}
    for kind, items in values.items():
        for raw_item in items:
            if not raw_item:
                continue
            item = raw_item
            if kind in ('address', 'peer'):
                try:
                    parsed = ipaddress.ip_address(str(raw_item))
                except ValueError:
                    continue
                if parsed.is_unspecified:
                    continue
                item = str(parsed.ipv4_mapped or parsed) if parsed.version == 6 else str(parsed)
            out[kind].add(str(item)[:512])
    return out


def _host(endpoint):
    """The address of 'ip:port' or '[ip]:port'."""
    host = endpoint.rsplit(':', 1)[0] if endpoint.count(':') == 1 or endpoint.startswith('[') else endpoint
    host = host.strip('[]')
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def _plain_address(value):
    """An address as `_entities` spells it, or None."""
    return next(iter(_entities(address=[value])['address']), None)


def _severity(value):
    # A finding piped in can give any JSON as its severity: a list or an object is no known one either.
    return value if isinstance(value, str) and value in RANK else 'MEDIUM'


def network_signals(db_path, cursor, now):
    """Unsuppressed network detections after `cursor`, read-only."""
    path = Path(db_path).expanduser()
    if not path.is_file():
        from . import managed_detections
        hint = '' if path.is_absolute() else (
            f' ({db_path} is looked for from {Path.cwd()}: set audit_db in the response policy to the full path of '
            "the database `megalodon run` writes)")
        if managed_detections.kept():
            # The installed HUD writes no single database: its findings are in its managed evidence.
            hint = (f'. A HUD keeps managed evidence for this account: set audit_db = "{managed_detections.NAME}" '
                    'in the response policy to read its findings')
        raise ResponseError(f'no audit store at {path.resolve()}{hint}')
    connection = sqlite3.connect(f'{path.resolve().as_uri()}?mode=ro', uri=True, timeout=5)
    try:
        rows = connection.execute(
            'SELECT id, detected_at, rule_id, severity, src_ip, dst_ip, message, evidence_json FROM detections '
            'WHERE id > ? AND suppressed_reason IS NULL ORDER BY id LIMIT ?', (cursor, MAX_DB_ROWS)).fetchall()
    finally:
        connection.close()
    return [_detection_signal(f'network:{row[0]}', row) for row in rows], (rows[-1][0] if rows else cursor)


def unread_store(db_path, cursor):
    """Why nothing in the audit store can come after `cursor`, or None. Its numbers only go up, so a store that never
    reached the cursor is another one: a new, restored or moved database, whose findings are not being read."""
    path = Path(db_path).expanduser().resolve()
    connection = sqlite3.connect(f'{path.as_uri()}?mode=ro', uri=True, timeout=5)
    try:
        reached = connection.execute("SELECT max((SELECT coalesce(max(id), 0) FROM detections), "
                                     "coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'detections'), 0))"
                                     ).fetchone()[0]
    finally:
        connection.close()
    if reached >= cursor:
        return None
    return (f'the audit store {path} is not the one read before: its findings go up to number {reached}, and '
            f'{cursor} was already read. Findings in it are not read until their numbers pass {cursor}')


def _detection_signal(key, row):
    """One row of a `detections` table as a signal: the same from the single audit store and from a HUD's segment."""
    _row_id, detected_at, rule, severity, src, dst, message, evidence_json = row
    try:
        evidence = json.loads(evidence_json)
    except (TypeError, ValueError):
        evidence = {}
    target = evidence.get('response_target') if isinstance(evidence, dict) else None
    # The flood of connection requests names its TCP port `attacked_port`; so do the UDP rules, whose port is no TCP
    # service and is left out.
    named = 'attacked_port' if rule == 'DISTRIBUTED_SYN_FLOOD' else 'service_port'
    port = evidence.get(named) if isinstance(evidence, dict) else None
    service = f'{_plain_address(dst)}:{port}' if type(port) is int and 0 < port < 65536 and _plain_address(dst) else ''
    if rule in SHARED_NETWORK_RULES:
        # Its senders are many or can be forged, and its target is the host attacked: none is an address to act on.
        one = isinstance(evidence, dict) and evidence.get('sources_at_least', 1) == 1 and 'networks' not in evidence
        return Signal(key, 'network', rule, _severity(severity), detected_at, message,
                      _entities(peer=[src, dst] if one else [dst]), service=service)
    home = rule == 'OAST_CALLBACK' and isinstance(evidence, dict) and evidence.get('name_form') == attack_stage.CALL_HOME
    return Signal(key, 'network', rule, _severity(severity), detected_at, message,
                  _entities(address=[target or src], peer=[src, dst]), service=service,
                  category=attack_stage.CALL_HOME if home else '')


def managed_signals(cursor, now, *, home=None):
    """Unsuppressed network detections of the installed HUD's sealed segments, not read before.

    Returns (signals, cursor, notes). A segment's rows are numbered from 1 in each segment, so a signal is named by
    its segment and its row."""
    from . import managed_detections
    rows, cursor, notes = managed_detections.read(cursor, now, home=home, limit=MAX_DB_ROWS, hours=AUTH_FIRST_HOURS)
    return [_detection_signal(f'network:{segment[:12]}:{row[0]}', row) for segment, row in rows], cursor, notes


def _program_sha256(path):
    """The SHA-256 of a program file, or a ResponseError: a link, a FIFO or a device is not read (O_NONBLOCK keeps a
    FIFO with no writer from hanging the open), nor a file larger than the process review hashes for an allowed
    program, whose running copy it reports as too large and so could never match a pin."""
    from .process_network import allowed_hash_limit
    MAX_HASH_FILE = allowed_hash_limit()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise ResponseError(f'{path} could not be read as a regular file to pin it') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ResponseError(f'{path} could not be read as a regular file to pin it')
        if info.st_size > MAX_HASH_FILE:
            raise ResponseError(f'{path} is larger than the process review hashes for an allowed program '
                                f'({MAX_HASH_FILE >> 20} MiB): its running copy is never hashed, so its flags cannot '
                                'be allowed')
        digest = hashlib.sha256()
        while chunk := os.read(fd, 1 << 20):
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def load_process_allow(path=PROCESS_ALLOW):
    """{(program, flag): sha256} from the allow file; none if it does not exist. Owner-only, like the others."""
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ResponseError(f'{path}: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ResponseError(f'{path} must be a regular file owned by you and writable only by you')
        raw = os.read(fd, 1 << 20)
    finally:
        os.close(fd)
    try:
        data = json.loads(raw.decode('utf-8'))
        if data.get('schema') != PROCESS_ALLOW_SCHEMA:
            raise ValueError
        entries = {}
        for item in data['allow']:
            program, flag, digest = item['program'], item['flag'], item['sha256']
            if not (isinstance(program, str) and program.startswith('/') and flag in PROCESS_SEVERITY
                    and isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest)):
                raise ValueError
            entries[(program, flag)] = digest
        return entries
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError):
        raise ResponseError(f'{path} is not a valid process allow list') from None


def allow_process(program, flag, *, path=PROCESS_ALLOW):
    """After review, allow one process-review flag for one program, as the program file is now: a changed or
    replaced file is flagged again."""
    if not program.startswith('/'):
        raise ResponseError('the program must be an absolute path, as the finding names it')
    if flag not in PROCESS_SEVERITY:
        raise ResponseError('the flag must be one of ' + ', '.join(sorted(PROCESS_SEVERITY)))
    digest = _program_sha256(program)
    entries = load_process_allow(path)
    entries[(program, flag)] = digest
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    document = dict(schema=PROCESS_ALLOW_SCHEMA, allow=[dict(program=p, flag=f, sha256=d)
                                                        for (p, f), d in sorted(entries.items())])
    _atomic_write(path, json.dumps(document, indent=2, sort_keys=True).encode())
    return dict(schema=PROCESS_ALLOW_SCHEMA, action='allow', file=str(path), program=program, flag=flag,
                sha256=digest, entries=len(entries),
                note='The engine leaves this flag out for this program while the file has this SHA-256. Anything '
                     'that runs as this program is left out with it.')


def process_signals(review, allowed=None, left_out=None):
    """Signals for the review's flags. A flag `allowed` pins for the program is left out (and listed in `left_out`)
    only when the file the process runs, as the review hashed it through /proc/<pid>/exe, has the pinned SHA-256:
    not the file now at the path, which can be put back after another one was started from it."""
    signals = []
    for row in review.get('programs', []):
        for flag in row.get('flags', []):
            if flag not in PROCESS_SEVERITY:
                continue
            remotes = [_host(r) for r in row.get('remotes', [])]
            exe = row.get('executable', '')
            pinned = (allowed or {}).get((exe, flag))
            if pinned and row.get('hash_status') == 'hashed' and row.get('sha256') == pinned:
                if left_out is not None:
                    left_out.append(f'{flag} {exe}')
                continue
            ids = [f'{i}:{exe}' for i in row.get('flag_processes', {}).get(flag, [])] if exe.startswith('/') else []
            signals.append(Signal(
                f'process:{flag}:{exe}:{",".join(sorted(r for r in remotes if r))}', 'process_review', flag,
                PROCESS_SEVERITY[flag], review.get('reviewed_at', ''),
                f"{row.get('program', '?')} ({exe}) {flag.lower().replace('_', ' ')}",
                _entities(process=[exe], process_id=ids, address=remotes),
                collection_complete=not bool(review.get('gaps'))))
    return signals


def ancestry_signals(report):
    signals = []
    for f in report.get('findings', []):
        evidence = f.get('evidence', {})
        program, service = evidence.get('program', ''), evidence.get('service', {}).get('program', '')
        ids = [f"{evidence['pid']}@{evidence['start']}:{program}"] if (
            isinstance(evidence.get('pid'), int) and isinstance(evidence.get('start'), int)
            and program.startswith('/')) else []
        signals.append(Signal(f"ancestry:{f['rule_id']}:{service}:{ids[0] if ids else program}", 'ancestry',
                              f['rule_id'], _severity(f.get('severity')), report.get('checked_at', ''),
                              f.get('message', ''), _entities(process=[program], process_id=ids),
                              service=service if isinstance(service, str) and service.startswith('/') else ''))
    return signals


def rootkit_signals(report):
    signals = []
    for f in report.get('findings', []):
        program = f.get('program') or ''
        signals.append(Signal(f"rootkit:{f['rule_id']}:{f.get('subject', '')}", 'rootkit', f['rule_id'],
                              _severity(f.get('severity')), report.get('checked_at', ''), f.get('detail', ''),
                              _entities(process=[program] if program.startswith('/') else [],
                                        port=[f['subject']] if f['rule_id'] == 'HIDDEN_PORT' else [],
                                        file=[f['subject']] if f['rule_id'] == 'HIDDEN_FILE' else [])))
    return signals


def _inside(address, namespace):
    """['ADDRESS@net:[ID]'] for an address seen from another network namespace, or [] when either is malformed."""
    try:
        shown = str(ipaddress.ip_address(str(address)))
    except ValueError:
        return []
    target = f'{shown}@{namespace}'
    return [target] if NAMESPACE_ADDRESS.fullmatch(target) else []


def egress_signals(report):
    signals = []
    for f in report.get('findings', []):
        process = (f.get('evidence', {}).get('processes') or [{}])[0]
        program = process.get('program', '')
        ids = [f"{process['pid']}@{process['start']}:{program}"] if (
            type(process.get('pid')) is int and type(process.get('start')) is int and program.startswith('/')) else []
        where = f"{f.get('protocol')}/{f.get('port')}"
        # From another network namespace (a container), this machine's own address blocks do not stop the traffic,
        # which is routed rather than sent from here: the address links incidents as a peer, and is blocked inside
        # that namespace instead.
        remote = (dict(peer=[f.get('address')], namespace_address=_inside(f.get('address'), f.get('namespace')))
                  if f.get('namespace') else dict(address=[f.get('address')]))
        if f['rule_id'] == 'CREDENTIAL_THEN_UPLOAD':
            # The address may be a service millions use. It links the incident, and is never one an action, or the
            # support another finding needs for an action, can be aimed at.
            remote = dict(peer=[f.get('address')], file=f.get('files') or [])
        named = [str(f['name']).lower().rstrip('.')] if f['rule_id'] in NAME_RULES and f.get('name') else []
        signals.append(Signal(f"egress:{f['rule_id']}:{f.get('program')}:{where}:{f.get('address')}", 'egress',
                              f['rule_id'], _severity(f.get('severity')), report.get('checked_at', ''),
                              f.get('detail', ''), _entities(process=[program], process_id=ids,
                                                             port=[where], name=named, **remote),
                              collection_complete=not bool(report.get('gaps'))))
    return signals


def credential_signals(report):
    signals = []
    for f in report.get('findings', []):
        process = (f.get('evidence', {}).get('processes') or [{}])[0]
        program = process.get('program', '')
        ids = [f"{process['pid']}@{process['start']}:{program}"] if (
            type(process.get('pid')) is int and type(process.get('start')) is int and program.startswith('/')) else []
        signals.append(Signal(f"credentials:{f['rule_id']}:{f.get('program')}:{f.get('path')}", 'credentials',
                              f['rule_id'], _severity(f.get('severity')), report.get('checked_at', ''),
                              f.get('detail', ''), _entities(process=[program], process_id=ids,
                                                             file=f.get('files') or [f.get('path')])))
    return signals


def _auth_at(finding):
    """A finding's time as the engine writes times (UTC, to the second), or '' when it has none."""
    try:
        when = datetime.fromisoformat(str(finding.get('observed_at')))
    except ValueError:
        return ''
    return _iso(when) if when.tzinfo and when.utcoffset() is not None else ''


def _lure_summary(address, user, lure, at, *, page=None, plain=False):
    """What a lure followed means, with how soon after the lure was read: an agent acts on text in seconds.

    A `plain` lure states its account and page as facts, which a person who found the note would use too: only
    how soon it was used says an AI agent did."""
    name = Path(lure['path']).name if lure else 'a plain lure' if plain else 'an agent lure'
    verb = 'states' if plain else 'names'
    head = (f'{address} asked this site for {page}, the page {name} {verb}' if page
            else f'{address} tried {user}, the account {name} {verb}')
    unknown = (': someone read a bait note and used what it states, a person or an AI agent.' if plain
               else ': something read a note written for automated agents and acted on it.')
    read = lure.get('read_at') if lure else None
    if not read:
        return head + unknown
    gap = (datetime.fromisoformat(at.replace('Z', '+00:00'))
           - datetime.fromisoformat(read.replace('Z', '+00:00'))).total_seconds()
    if gap < 0:
        return head + unknown
    if gap <= LURE_MACHINE_SECONDS:
        return (head + f', {int(gap)} s after it was read: an AI agent reading text and acting on it, '
                       'at machine speed.')
    if plain:
        return (head + f', {int(gap // 60)} min after it was read: someone read the note and used it, '
                       'a person or an AI agent.')
    return head + f', {int(gap // 60)} min after it was read: something read the note and acted on it.'


def _link_decoys(signals, decoys):
    """Join each DECOY_TOUCH to the bait note that names the touched address, when the note was read before it.

    `decoys` is {address: dict(path, read_at)}. The note's file is what the touch then shares with the note's own
    CANARY_READ, so both are one incident. Nothing else about the touch changes, and one with no such read before it
    stays as it was."""
    for signal in signals:
        if signal.rule_id != 'DECOY_TOUCH' or signal.source != 'network':
            continue
        # The source is the finding's address; the decoy is the other end.
        for address in sorted(signal.entities['peer'] - signal.entities['address']):
            note = decoys.get(address)
            read, touched = support.moment(note['read_at']) if note else None, support.moment(signal.observed_at)
            if read is None or touched is None or touched < read:
                continue
            seconds = int((touched - read).total_seconds())
            gap = (f'{seconds} s' if seconds <= 120 else f'{seconds // 60} min' if seconds < 7200
                   else f'{seconds // 3600} h')
            signal.entities['file'].add(note['path'][:512])
            signal.summary = (f"{signal.summary[:140]}. That was {gap} after {Path(note['path']).name[:40]}, a bait note "
                              'that names this address, was read. A scan of the whole network can touch it too.')


def _log_cursor(state, key, now):
    """The cursor `state[key]` of a log read whole each pass, or a first pass's when there is none.

    A review takes no line dated after tomorrow, but a state written before it did can hold a cursor years ahead,
    which would hold back every finding until then: such a cursor is dropped, and the log read as a first pass reads
    it."""
    cursor = state.get(key)
    if cursor and str(cursor.get('at') or '') > _iso(now + timedelta(days=1)):
        cursor = None
    return cursor or dict(at=_iso(now - timedelta(hours=AUTH_FIRST_HOURS)))


def _log_signals(report, cursor, source, cooldown_seconds, describe, service=lambda evidence: '',
                 category=lambda evidence: ''):
    """Findings from a review of a log read whole each pass (the auth log, a web log) newer than `cursor`, as
    signals from `source`, and the new cursor. `describe(rule, finding, evidence, at)` gives each one's summary
    and entities, and `service(evidence)` the service that was attacked, when the log says.

    The same findings come back each pass: `cursor` is the latest finding's time and the keys of the findings at
    that time, so none is decided twice, even after the engine's daily dedupe forgets it. A review holds back a
    repeat of a finding within its cooldown, but only within one read; a read that starts elsewhere (the journal's,
    which moves with the cursor, or a rotated log's) repeats at other times. So `cursor` also keeps when each
    finding was last decided, and a repeat within the cooldown after it is held back as the review would have held
    it back in one whole read.
    """
    cursor = cursor if isinstance(cursor, dict) else {}
    after, done = str(cursor.get('at') or ''), set(cursor.get('keys') or ())
    signals, latest, keys = [], after, set(done)
    cooldown = timedelta(seconds=cooldown_seconds)
    recent = cursor.get('recent') if isinstance(cursor.get('recent'), dict) else {}
    recent = {str(k): str(v) for k, v in recent.items()}

    def moment(text):
        return datetime.fromisoformat(text.replace('Z', '+00:00'))
    timed = sorted(((_auth_at(f), n, f) for n, f in enumerate(report.get('findings', []))), key=lambda t: t[:2])
    for at, _, f in timed:
        rule = f.get('rule_id')
        if not at or not isinstance(rule, str):
            continue
        if len(signals) >= MAX_AUTH_SIGNALS:
            break                   # the rest next pass: the cursor stops at the last one taken
        evidence = f.get('evidence') if isinstance(f.get('evidence'), dict) else {}
        # The review's own identity of the finding (address and account, account and group, address and page) and
        # its own time, to the fraction: two accounts in one second, or one account joining two groups, are two.
        identity = f.get('identity') or f"{f.get('subject', '')}:{evidence.get('user', '')}"
        key = f"{source}:{rule}:{str(identity)[:192]}:{str(f.get('observed_at'))[:40]}"
        if at < after or (at == after and key in done):
            continue
        same = f"{rule}:{str(identity)[:192]}"
        last = recent.get(same)
        if last and last < at and moment(at) - moment(last) < cooldown:
            continue                # a repeat the review would have held back in one whole read
        recent[same] = at
        if at > latest:
            latest, keys = at, set()
        if at == latest:
            keys.add(key)
        summary, entities = describe(rule, f, evidence, at)
        signals.append(Signal(key, source, rule[:64], _severity(f.get('severity')), at, summary, entities,
                              category=category(evidence), collection_complete=not bool(report.get('gaps')),
                              service=service(evidence)))
    # Every key at the cursor's second: one dropped would be decided again once the daily dedupe forgets it.
    # Of those last decided, only what a repeat could still fall within the cooldown of; the most recent first.
    horizon = _iso(moment(latest) - cooldown) if latest else ''
    kept = sorted(((v, k) for k, v in recent.items() if v >= horizon), reverse=True)[:MAX_AUTH_RECENT]
    return signals, dict(at=latest, keys=sorted(keys), recent={k: v for v, k in sorted(kept)})


def auth_signals(report, cursor=None, lures=None):
    """Findings from `megalodon auth-review` over the auth log newer than `cursor`, and the new cursor.

    An address the attacker used is linked; the usernames it tried are not, since every attacker tries `root`, and
    linking on them would join unrelated attackers into one incident. A real local account is linked.
    """
    from .auth_review import ADDRESS_RULES, AuthReviewSettings

    def describe(rule, f, evidence, at):
        summary, files = str(f.get('message', ''))[:300], []
        if rule in LURE_RULES:
            # The lure's file links this attempt to the lure's own read finding: one incident, both halves.
            lure = next((v for k, v in (lures or {}).items()
                         if k.casefold() == str(evidence.get('user', '')).casefold()), None)
            summary = _lure_summary(evidence.get('source'), evidence.get('user'), lure, at,
                                    plain=rule == 'LURE_USED')
            files = [lure['path']] if lure else []
        # A lure account let in exists after all: it is a real account now, to be checked, and so linked.
        accepted = rule in LURE_RULES and evidence.get('accepted') is True
        if accepted:
            summary = summary[:300 - len(LURE_ACCEPTED)] + LURE_ACCEPTED
        return summary, _entities(address=[evidence.get('source')] if rule in ADDRESS_RULES else [],
                                  account=[evidence.get('user')] if rule in AUTH_ACCOUNT_RULES or accepted else [],
                                  port=[SPREAD_SSH] if rule == 'AUTH_DISTRIBUTED_GUESSING' else [],
                                  file=files)
    # The review names a `source` address for what sshd wrote, and for a mail server's refusals, which it marks with a
    # `service`. Which program took those (dovecot, postfix) is not known by its listening name, so none is named.
    return _log_signals(report, cursor, 'auth', AuthReviewSettings().cooldown_seconds, describe,
                        lambda evidence: 'sshd' if evidence.get('source') and not evidence.get('service') else '')


def web_signals(report, cursor=None, lures=None, path=None):
    """Requests for a lure's page and path scans, from `megalodon web-review` over a web access log, newer than
    `cursor`, and the new cursor. The address that asked is linked, and so is a lure's file: its read and the
    request are one incident. The server is named when the log is the one a known server writes."""
    from .web_attack import CALL_HOME, KINDS
    from .web_load import BULK_RULE, MANY, RULES as LOAD_RULES, UPLOAD_RULE
    from .web_review import (AI_PATHS, AI_RULE, ATTACK_RULE, COOLDOWN_SECONDS, FAIL_RULE, ID_RULE, LOGIN_RULE,
                             PARAM_RULE, RACE_RULE, REFUSAL_RULE, SCAN_RULE, SESSION_RULE, TRAIL_RULE, TRIPWIRE_RULE,
                             WEB_SERVERS)
    server = next((name for name, log in WEB_SERVERS if log == path), '')

    def describe(rule, f, evidence, at):
        if rule == AI_RULE:
            # Only a path from the review's own fixed list is named: anything else is the prober's words.
            page = evidence.get('page') if evidence.get('page') in AI_PATHS else 'an AI API path'
            return (f"{evidence.get('source')} asked this site for {page}: looking for a local AI service to use."[:300],
                    _entities(address=[evidence.get('source')]))
        if rule in (PARAM_RULE, ID_RULE):
            # From the review's own counts alone, as for a path scan: names and paths are the prober's words.
            count = evidence.get('distinct_params' if rule == PARAM_RULE else 'distinct_ids')
            span = evidence.get('span_seconds')
            what = ('different query parameters of one page: guessing parameter names from a list' if rule == PARAM_RULE
                    else 'object numbers in order under one path: walking objects to find ones it should not see')
            counted = type(count) is int and type(span) is int
            return ((f"{evidence.get('source')} asked this site for {count} {what}, within {span} s." if counted
                     else f"{evidence.get('source')} probed many pages of this site.")[:300],
                    _entities(address=[evidence.get('source')]))
        if rule == RACE_RULE:
            # From the review's own counts and fixed method list alone: the page is the sender's words.
            count, method = evidence.get('requests'), evidence.get('method')
            method = method if method in ('POST', 'PUT', 'PATCH', 'DELETE') else 'state-changing'
            return ((f"{evidence.get('source')} sent {count} {method} requests to one page of this site within one "
                     "second: trying to win a race in what the page changes." if type(count) is int
                     else f"{evidence.get('source')} sent a burst of state-changing requests to this site.")[:300],
                    _entities(address=[evidence.get('source')]))
        if rule == FAIL_RULE:
            count, pages = evidence.get('failures'), evidence.get('pages')
            counted = type(count) is int and type(pages) is int
            tail = (' Other addresses failed in the same minute: more likely a backend outage.'
                    if evidence.get('outage') is True else ' Check the backend and the web-crashes review.')
            return ((f"{evidence.get('source')} got {count} failed-backend answers in a row on {pages} pages of this "
                     "site." if counted else f"{evidence.get('source')} kept getting failed-backend answers.")
                    + tail)[:300], _entities(address=[evidence.get('source')])
        if rule == SCAN_RULE:
            # From the review's own counts alone: the pages asked for are the scanner's words, and stay in the review.
            count, span = evidence.get('distinct_paths'), evidence.get('span_seconds')
            counted = type(count) is int and type(span) is int
            return ((f"{evidence.get('source')} asked this site for {count} different pages that are not there "
                     f"within {span} s: a scanner working through a list of paths." if counted
                     else f"{evidence.get('source')} asked this site for many pages that are not there.")[:300],
                    _entities(address=[evidence.get('source')]))
        if rule == TRIPWIRE_RULE:
            # The trap as the owner named it, never the address below it that was asked for.
            return (f"{evidence.get('source')} asked this site for the trap address "
                    f"{str(evidence.get('tripwire'))[:128]}: nothing on the site should lead there."[:300],
                    _entities(address=[evidence.get('source')]))
        if rule == TRAIL_RULE:
            # The review's own words. The address is told and never linked: linked, it would count toward a campaign or
            # stand as the second source for another playbook, and both of those block.
            return str(f.get('message', ''))[:400], _entities()
        if rule == REFUSAL_RULE:
            count, span = evidence.get('refused_pages'), evidence.get('span_seconds')
            return ((f"{evidence.get('source')} was refused at {count} different pages of this site within {span} s: "
                     "trying doors that are shut." if type(count) is int and type(span) is int
                     else f"{evidence.get('source')} was refused at many pages of this site.")[:300],
                    _entities(address=[evidence.get('source')]))
        if rule == LOGIN_RULE:
            count = evidence.get('refused_sign_ins')
            many = count if type(count) is int else 'many'
            worked = (' and then one was let through: it may have worked, or be a colleague behind the same address.'
                      if f.get('severity') == 'HIGH' else ': guessing passwords, or trying stolen ones.')
            return (f"{evidence.get('source')} was refused {many} sign-ins on this site{worked}"[:300],
                    _entities(address=[evidence.get('source')]))
        if rule == ATTACK_RULE:
            # Kinds from the review's own fixed list, and its count: what was sent, and where, is the sender's words.
            given = evidence.get('kinds') if isinstance(evidence.get('kinds'), list) else []
            if given == [CALL_HOME]:
                # The address is told and never linked, as for a trail: an address somebody sends proves nothing, and
                # must not count toward a campaign or stand as the second source for a lookup. Both of those block.
                return (f"{evidence.get('source')} sent this site {KINDS[CALL_HOME]}, in the form ARTEX uses."[:160]
                        + ' The log does not show whether it worked. A test of your own looks the same.', _entities())
            words = '; '.join(text for kind, text in KINDS.items() if kind in given) or 'a known attack'
            count = evidence.get('requests')
            many = f"{count} requests" if type(count) is int and count > 1 else 'a request'
            return (f"{evidence.get('source')} sent this site {many} with an attack in the address: {words}."[:240]
                    + ' The log does not show whether it worked.', _entities(address=[evidence.get('source')]))
        if rule in LOAD_RULES:
            # The review's own words and counts. A script's name is the sender's words, and stays in the review.
            who = evidence.get('source')
            if rule == UPLOAD_RULE:
                return (f"{who} was answered by a script in a folder for uploads on this site. If you did not put it "
                        "there, somebody's upload may be running: megalodon webroot check."[:300],
                        _entities(address=[who]))
            # Many networks are no one address, and who copies a lot may be the owner's own new device: neither is
            # linked, so neither counts toward a campaign, whose playbook blocks.
            linked = who and rule != BULK_RULE and f.get('subject') != MANY
            return str(f.get('message', ''))[:300], _entities(address=[who] if linked else [])
        if rule == SESSION_RULE:
            # The two networks from the review's own words, never the session label, which it never reports. The
            # address below is the one that asked last; the finding names both networks.
            nets = evidence.get('networks') if isinstance(evidence.get('networks'), list) else []
            pair = ' and '.join(str(n)[:64] for n in nets[:2]) or 'two networks'
            return (f"A signed-in session on this site was used from {pair}, far apart, and back within "
                    f"{evidence.get('window_seconds')} s: in use from both at once, or a shared or roaming session. "
                    "Look before you act."[:300],
                    _entities(address=[evidence.get('source')]))
        if rule not in LURE_RULES:
            # A rule with no words of its own here is never told as a followed lure.
            return (f"{evidence.get('source')} was reported by the web log review ({str(rule)[:64]})."[:300],
                    _entities(address=[evidence.get('source')]))
        page = str(evidence.get('page', ''))[:64]
        lure = (lures or {}).get(page)
        return (_lure_summary(evidence.get('source'), None, lure, at, page=page, plain=rule == 'LURE_USED'),
                _entities(address=[evidence.get('source')], file=[lure['path']] if lure else []))
    return _log_signals(report, cursor, 'web', COOLDOWN_SECONDS, describe, lambda evidence: server,
                        lambda evidence: attack_stage.CALL_HOME if evidence.get('kinds') == [CALL_HOME] else '')


def login_signals(report):
    signals = []
    for f in report.get('findings', []):
        signals.append(Signal(f"logins:{f['rule_id']}:{f.get('user')}:{f.get('src_ip')}:{f.get('when')}", 'logins',
                              f['rule_id'], _severity(f.get('severity')), f.get('when', ''), f.get('detail', ''),
                              _entities(account=[f.get('user')], address=[f.get('src_ip')]),
                              collection_complete=not bool(report.get('gaps')),
                              service='sshd' if f.get('src_ip') else ''))      # only sshd's logins name an address
    return signals


def ebpf_signals(report):
    signals = []
    for f in report.get('findings', []):
        processes = f.get('evidence', {}).get('processes') or f.get('processes') or []
        ids = [f"{p['pid']}@{p['start']}:{p['program']}" for p in processes
               if type(p.get('pid')) is int and type(p.get('start')) is int and str(p.get('program')).startswith('/')]
        signals.append(Signal(f"ebpf:{f['rule_id']}:{f.get('subject')}", 'ebpf', f['rule_id'],
                              _severity(f.get('severity')), report.get('checked_at', ''), f.get('detail', ''),
                              _entities(process=[p.get('program') for p in processes if p.get('program')],
                                        process_id=ids)))
    return signals


def container_signals(report):
    signals = []
    for f in report.get('findings', []):
        processes = f.get('evidence', {}).get('processes') or []
        ids = [f"{p['pid']}@{p['start']}:{p['program']}" for p in processes
               if type(p.get('pid')) is int and type(p.get('start')) is int and str(p.get('program')).startswith('/')]
        signals.append(Signal(f"containers:{f['rule_id']}:{f.get('subject')}", 'containers', f['rule_id'],
                              _severity(f.get('severity')), report.get('checked_at', ''), f.get('detail', ''),
                              _entities(process=[p['program'] for p in processes
                                                 if str(p.get('program', '')).startswith('/')],
                                        process_id=ids, account=[f['account']] if f.get('account') else (),
                                        file=[f['path']] if f.get('path') else ())))
    return signals


def listener_signals(report):
    signals = []
    for f in report.get('findings', []):
        programs = [p.get('path', '') for p in f.get('programs', [])]
        signals.append(Signal(f"listeners:{f['rule_id']}:{f['listener']}:{','.join(sorted(programs))}", 'listeners',
                              f['rule_id'], _severity(f.get('severity')), report.get('checked_at', ''),
                              f"{f['rule_id']} {f['listener']} ({', '.join(programs) or 'owner unknown'})",
                              _entities(process=programs, port=[f['listener']])))
    return signals


def persistence_signals(report):
    signals = []
    for f in report.get('findings', []):
        rule = f"PERSISTENCE_{f.get('change', 'changed').upper()}"
        location, category = f.get('location', ''), f.get('category', '')
        # A startup file in another account's home (~NAME/...) joins that account's other findings, such as its logins.
        owner = location[1:].partition('/')[0] if location.startswith('~') and not location.startswith('~/') else None
        entities = _entities(persistence=[f'{category}:{location}'],
                             account=[location] if category == 'account' else [owner] if owner else [],
                             file=[location] if location.startswith('/') else [])
        signals.append(Signal(f'persistence:{rule}:{category}:{location}', 'persistence', rule,
                              _severity(f.get('severity')), report.get('checked_at', ''),
                              f'{f.get("change")} {category} {location}', entities, category))
    return signals


def device_signals(report):
    """Device findings. Each plug-in is its own finding: a device unplugged and plugged in again is decided again."""
    signals = []
    for f in report.get('findings', []):
        device = str(f.get('device', ''))
        plugged = [t for t in f.get('targets', []) if isinstance(t, str)]
        signals.append(Signal(f"devices:{f['rule_id']}:{device}:{','.join(sorted(plugged))}"[:600], 'devices',
                              f['rule_id'], _severity(f.get('severity')), report.get('checked_at', ''),
                              f"{f['rule_id']} {f.get('detail', device)}"[:300], _entities(device=plugged)))
    return signals


def path_signals(report, source, key_field):
    signals = []
    for f in report.get('findings', []):
        path = f.get(key_field, '')
        signals.append(Signal(f"{source}:{f['rule_id']}:{path}", source, f['rule_id'], _severity(f.get('severity')),
                              report.get('checked_at', ''), f"{f['rule_id']} {path}", _entities(file=[path])))
    return signals


def memory_signals(report):
    signals = []
    for f in report.get('findings', []):
        processes = f.get('evidence', {}).get('processes') or []
        ids = [f"{p['pid']}@{p['start']}:{p['program']}" for p in processes
               if type(p.get('pid')) is int and type(p.get('start')) is int and str(p.get('program')).startswith('/')]
        signals.append(Signal(f"memory:{f['rule_id']}:{f.get('subject')}", 'memory', f['rule_id'],
                              _severity(f.get('severity')), report.get('checked_at', ''), f.get('detail', ''),
                              _entities(process=[p['program'] for p in processes
                                                 if str(p.get('program', '')).startswith('/')], process_id=ids)))
    return signals


def hardening_signals(report):
    return [Signal(f"hardening:{f['rule_id']}:{f.get('subject')}", 'hardening', f['rule_id'],
                   _severity(f.get('severity')), report.get('checked_at', ''), f.get('detail', ''),
                   _entities(file=[f['path']] if f.get('path') else ()))
            for f in report.get('findings', [])]


def package_signals(report):
    return [Signal(f"packages:{f['rule_id']}:{f.get('subject')}", 'packages', f['rule_id'],
                   _severity(f.get('severity')), report.get('checked_at', ''), f.get('detail', ''),
                   _entities(file=[f['path']] if str(f.get('path', '')).startswith('/') else ()))
            for f in report.get('findings', [])]


def secret_signals(report):
    return [Signal(f"secrets:{f['rule_id']}:{f.get('subject')}", 'secrets', f['rule_id'],
                   _severity(f.get('severity')), report.get('checked_at', ''), f.get('detail', ''),
                   _entities(file=[f['path']] if str(f.get('path', '')).startswith('/') else ()))
            for f in report.get('findings', [])]


def malware_signals(report):
    """Files `megalodon malware check` confirmed: each names the one file whose contents matched."""
    return [Signal(f"malware:{f['rule_id']}:{f['key']}", 'malware', f['rule_id'], f['severity'], f['observed_at'],
                   f"{f['rule_id']}: {f['match']}", _entities(file=[f['path']])) for f in report['findings']]


def assistant_signals(report):
    """AI assistants with a remote mode on. No entity is named, so no action has a target: whether it is your own use
    is not known here, and stopping it is yours to do."""
    return [Signal(f"assistants:{f['rule_id']}:{f['subject']}", 'assistants', f['rule_id'], _severity(f.get('severity')),
                   report.get('checked_at', ''), f.get('detail', ''), _entities()) for f in report.get('findings', [])]


def ingest_signals(lines, now):
    """Findings piped in as JSON lines, such as `megalodon ransomware watch` output."""
    signals, refused = [], 0
    for number, raw_line in enumerate(lines):
        if number >= MAX_INGEST_LINES:
            break
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            # A line nested past Python's limit does not parse either: refused, and the pipe goes on.
            refused += 1
            continue
        if not isinstance(item, dict) or not isinstance(item.get('rule_id'), str):
            refused += 1
            continue
        evidence = item.get('evidence') if isinstance(item.get('evidence'), dict) else {}
        listed = evidence.get('processes') if isinstance(evidence.get('processes'), list) else []
        # A process the finding says was not writing (the ransomware watch lists readers too, such as a viewer
        # or a backup) is evidence only, never a target.
        listed = [p for p in listed if isinstance(p, dict) and p.get('writing') is not False]
        processes = [p.get('program') for p in listed]
        # A process named with its start time (as the ancestry watch writes it) is a suspension target.
        ids = [f"{p['pid']}@{p['start']}:{p['program']}" for p in listed
               if type(p.get('pid')) is int and type(p.get('start')) is int
               and isinstance(p.get('program'), str) and p['program'].startswith('/')]
        folder = evidence.get('folder')
        detected = item.get('detected_at') if isinstance(item.get('detected_at'), str) else ''
        digest = hashlib.sha256(line.encode()).hexdigest()[:16]
        addresses = [item.get('src_ip'), item.get('dst_ip')]
        # A finding from another network namespace (a container): its addresses link incidents, as for egress, and
        # its destination is blocked inside that namespace.
        remote = (dict(peer=addresses, namespace_address=_inside(item.get('dst_ip'), item.get('namespace')))
                  if item.get('namespace') else dict(address=addresses))
        files = [folder] if isinstance(folder, str) else []
        if item['rule_id'] == 'CREDENTIAL_THEN_UPLOAD':     # its address is no target, as in egress_signals
            remote = dict(peer=addresses)
            files += [f for f in item['files'] if isinstance(f, str)] if isinstance(item.get('files'), list) else []
        # The finding's source is who acted; from a container's namespace, it is no address of this machine's.
        actor = '' if item.get('namespace') else next(iter(_entities(address=[item.get('src_ip')])['address']), '')
        signals.append(Signal(f"ingest:{item['rule_id']}:{digest}", 'ingest', item['rule_id'][:64],
                              _severity(item.get('severity')), detected, str(item.get('message', ''))[:300],
                              _entities(process=processes, process_id=ids,
                                        file=files, **remote), actor=actor))
    return signals, refused


LEGACY_LOGINS_CURSOR = '~/.local/state/megalodon/respond-logins-cursor.json'


def _legacy_logins():
    """Where the cursor file of earlier versions left the login check, so an upgrade decides no login twice."""
    from . import login_watch
    path = Path(LEGACY_LOGINS_CURSOR).expanduser()
    if not path.exists():
        return None
    return login_watch._read(path, login_watch.SCHEMA + '-cursor', 'login cursor').get('last')


def _not_understood(name, path, report):
    """The gap of a log that was opened and not read: its server writes another format, or a login service's words are
    not known. Without it a pass over such a log looks like a quiet one."""
    said = report.get('not_understood')
    if not said:
        return []
    fix = {'web': '. Have the server write one of those formats, or name a log that is in one as web_log in the '
                  'response policy',
           'auth': '. Where the systemd journal is kept here, auth_log = "journal" in the response policy reads it '
                   'instead',
           'mail': '. Name the log Dovecot or Postfix writes through syslog as mail_log in the response policy'}[name]
    # Another log does not teach a login service's words, and the journal cannot be swapped for itself.
    return [f"{name}: {path}: {said}{fix if said.startswith('this log') and path != JOURNAL else ''}"]


def collect(policy, state, now, *, root='/'):
    """Signals from every configured source, and the gaps of those that could not be read."""
    signals, gaps = [], []
    sources = policy.sources
    # When each slow check last ran, and those this pass leaves out (`run` lists them and keeps only the times).
    checked, state['deferred'] = state.setdefault('source_checked', {}), []
    state['looked'] = []

    def due(setting):
        every, last = policy.source_minutes.get(setting, 0), checked.get(setting)
        if every and last:
            since = now - datetime.fromisoformat(last.replace('Z', '+00:00'))
            if timedelta(0) <= since < timedelta(minutes=every):     # a clock set back runs it again
                state['deferred'].append(setting)
                return False
        return True

    if sources.get('audit_db', 'data/megalodon.db') == 'managed':
        # The installed HUD's evidence: its sealed segments, read without a lock. Not the one it is writing.
        from .managed_detections import ManagedError
        try:
            found, state['managed_cursor'], notes = managed_signals(state.get('managed_cursor'), now)
            signals += found
            gaps += [f'network: {note}' for note in notes]
        except (ManagedError, OSError) as exc:
            gaps.append(f'network: {exc}')
    elif sources.get('audit_db', 'data/megalodon.db'):
        try:
            found, state['cursor'] = network_signals(sources.get('audit_db', 'data/megalodon.db'),
                                                     state.get('cursor', 0), now)
            signals += found
            replaced = unread_store(sources.get('audit_db', 'data/megalodon.db'), state['cursor'])
            gaps += [f'network: {replaced}'] if replaced else []
        except (ResponseError, sqlite3.Error, OSError) as exc:
            gaps.append(f'network: {exc}')
    if sources.get('process_review', True):
        state['allowed'] = []
        try:
            allowed = load_process_allow(sources.get('process_allow_file', PROCESS_ALLOW)) \
                if sources.get('process_allow_file', PROCESS_ALLOW) else {}
        except ResponseError as exc:
            allowed = {}                    # an allow list that can't be trusted allows nothing
            gaps.append(f'process_allow: {exc}')
        try:
            from . import process_network
            if allowed:
                # Allowed programs are hashed up to the review's larger limit, and each running file's hash is kept
                # by its identity, so a large one is read once, not on every pass.
                known = dict(state.get('program_hashes') or {})
                review = process_network.review(root, with_pids=True, large={p for p, _f in allowed},
                                                kept_hashes=known)
                state['program_hashes'] = dict(list(known.items())[-MAX_PROGRAM_HASHES:])
            else:
                review = process_network.review(root, with_pids=True)
            signals += process_signals(review, allowed, state['allowed'])
            gaps += [f'process_review: {gap}' for gap in review.get('gaps', [])]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            gaps.append(f'process_review: {exc}')
    if sources.get('memory_sweep', False):
        from . import memory_capture
        try:
            report = memory_capture.sweep(root)
            signals += memory_signals(report)
            gaps += [f'memory: {gap}' for gap in report.get('gaps', [])]
        except (memory_capture.MemoryCaptureError, OSError) as exc:
            gaps.append(f'memory: {exc}')
    if sources.get('ancestry_allow_file', '~/.config/megalodon/ancestry-allow.json'):
        from . import process_ancestry
        try:
            report = process_ancestry.check(
                root, allow_path=Path(sources.get('ancestry_allow_file',
                                                  '~/.config/megalodon/ancestry-allow.json')).expanduser())
            signals += ancestry_signals(report)
            gaps += [f'ancestry: {gap}' for gap in report.get('gaps', [])]
        except (process_ancestry.AncestryError, OSError) as exc:
            gaps.append(f'ancestry: {exc}')
    if sources.get('credential_allow_file', '~/.config/megalodon/credential-allow.json'):
        from . import credential_watch
        try:
            report = credential_watch.check(root=root, allow_path=Path(sources.get(
                'credential_allow_file', '~/.config/megalodon/credential-allow.json')).expanduser())
            signals += credential_signals(report)
            gaps += [f'credentials: {gap}' for gap in report.get('gaps', [])]
        except (credential_watch.CredentialError, OSError) as exc:
            gaps.append(f'credentials: {exc}')
    if sources.get('logins_manifest', '~/.config/megalodon/logins.json'):
        from . import login_watch
        manifest = Path(sources.get('logins_manifest', '~/.config/megalodon/logins.json')).expanduser()
        if manifest.exists():
            try:
                # Kept in the state and saved with the pass, as the other log cursors are: a pass that fails, or one
                # run with another state, never moves the scheduled pass past logins it has not decided.
                # `seen` names the lines read at the cursor's time, which a later line in the same second shares.
                kept = state.get('logins_cursor')
                if isinstance(kept, str) and kept > _iso(now + timedelta(days=1)):
                    kept = None             # left years ahead by an earlier release: as the auth cursor
                report = login_watch.check(manifest, cursor=None, after=kept or _legacy_logins(),
                                           seen=state.get('logins_seen') if kept else None)
                signals += login_signals(report)
                if report.get('last'):
                    state['logins_cursor'] = report['last']
                    if report.get('seen') is not None:
                        state['logins_seen'] = report['seen']
                    else:
                        state.pop('logins_seen', None)
            except (login_watch.LoginError, ValueError, OSError) as exc:
                gaps.append(f'logins: {exc}')
        else:
            gaps.append(f'logins: no baseline at {manifest}; run megalodon logins learn')
    if sources.get('rootkit_check', True) and due('rootkit_check'):
        from . import rootkit_check
        try:
            report = rootkit_check.check(root, ports=sources.get('rootkit_ports', False))
            signals += rootkit_signals(report)
            gaps += [f'rootkit: {gap}' for gap in report.get('gaps', [])]
            checked['rootkit_check'] = _iso(now)
        except (rootkit_check.RootkitError, OSError) as exc:
            gaps.append(f'rootkit: {exc}')
    if sources.get('ai_assistants') is True:
        from . import ai_assistants
        try:
            report = ai_assistants.check(root)
            signals += assistant_signals(report)
            gaps += [f'assistants: {gap}' for gap in report.get('gaps', [])]
        except (ai_assistants.AssistantError, OSError) as exc:
            gaps.append(f'assistants: {exc}')
    checks = (('listeners_manifest', 'listener_watch', 'ListenerError', listener_signals),
              ('persistence_manifest', 'persistence_watch', 'PersistenceError', persistence_signals),
              ('binaries_manifest', 'binary_integrity', 'BinaryIntegrityError',
               lambda r: path_signals(r, 'binaries', 'path')),
              ('logwatch_manifest', 'log_integrity', 'LogIntegrityError',
               lambda r: path_signals(r, 'logwatch', 'log')),
              ('devices_manifest', 'device_watch', 'DeviceError', device_signals),
              ('webroot_manifest', 'webroot_watch', 'WebrootError', lambda r: path_signals(r, 'webroot', 'path')),
              ('tamper_manifest', 'tamper', 'TamperError', lambda r: path_signals(r, 'tamper', 'subject')),
              ('egress_manifest', 'egress_watch', 'EgressError', lambda r: egress_signals(r)),
              ('boot_manifest', 'boot_integrity', 'BootError', lambda r: path_signals(r, 'boot', 'subject')),
              ('ebpf_manifest', 'ebpf_watch', 'EbpfError', lambda r: ebpf_signals(r)),
              ('containers_manifest', 'container_watch', 'ContainerError', lambda r: container_signals(r)),
              ('hardening_manifest', 'hardening_drift', 'HardeningError', lambda r: hardening_signals(r)),
              ('packages_manifest', 'package_sources', 'PackageSourcesError', lambda r: package_signals(r)),
              ('secrets_manifest', 'exposed_secrets', 'SecretsError', lambda r: secret_signals(r)))
    import importlib
    for setting, module_name, error_name, convert in checks:
        manifest = sources.get(setting, '')
        if not manifest or not due(setting):
            continue
        module = importlib.import_module(f'.{module_name}', __package__)
        try:
            report = module.check(Path(manifest).expanduser())
            signals += convert(report)
            # A check that ran but could not see everything says so; keep that in the run's gaps.
            gaps += [f'{setting.removesuffix("_manifest")}: {gap}' for gap in report.get('gaps', [])]
            if setting in policy.source_minutes:
                checked[setting] = _iso(now)
            # A check that could not see everything cannot say that something is gone.
            if setting in STANDING and all(isinstance(gap, dict) and gap.get('category') == 'home'
                                           for gap in report.get('gaps', [])):
                state['looked'].append(STANDING[setting])
        except (getattr(module, error_name), OSError) as exc:
            gaps.append(f'{setting.removesuffix("_manifest")}: {exc}')
    lures = {}          # lures' accounts, agent and plain: {account: dict(path, read_at, plain)}
    pages = {}          # and their pages: {page: dict(path, read_at, plain)}
    if sources.get('canary_manifest'):
        from . import canary
        try:
            manifest = str(Path(sources['canary_manifest']).expanduser())
            report = canary.check(manifest)
            signals += path_signals(dict(report, checked_at=_iso(now)), 'canary', 'path')
            read = {f['path']: f.get('read_at') for f in report['findings'] if f['rule_id'] == 'CANARY_READ'}
            for kind in canary.LURE_KINDS:
                lures.update({account: dict(path=path, read_at=read.get(path), plain=kind == 'plain')
                              for account, path in canary.lures(manifest, kind).items()})
                pages.update({page: dict(path=path, read_at=read.get(path), plain=kind == 'plain')
                              for page, path in canary.web_lures(manifest, kind).items()})
            _link_decoys(signals, {address: dict(path=path, read_at=read.get(path))
                                   for address, path in canary.decoys(manifest).items()})
        except (ValueError, OSError) as exc:
            gaps.append(f'canary: {exc}')
    if sources.get('auth_log'):
        from . import auth_review
        from .validation import ValidationError
        try:
            cursor = _log_cursor(state, 'auth_cursor', now)
            if sources['auth_log'] == JOURNAL:
                path = JOURNAL
                # From a day before the cursor, but never a cursor older than a first pass looks back: a quiet
                # server's cursor stands still, and its journal would be read further back every pass.
                at = datetime.fromisoformat(cursor['at'].replace('Z', '+00:00'))
                since = max(at, now - timedelta(hours=AUTH_FIRST_HOURS)) - timedelta(hours=JOURNAL_CONTEXT_HOURS)
                notes = []
                lines = auth_review.read_journal(since, notes)
                gaps += [f'auth: {note}' for note in notes]
            else:
                path = str(Path(sources['auth_log']).expanduser())
                lines = auth_review.read_lines(path)
            fresh = []
            # Every finding as it is made, not the report's first 500: those the cursor has not passed yet.
            plain = [a for a, lure in lures.items() if lure['plain']]
            report, _ = auth_review.review(lines, source=path, lure_users=[a for a, lure in lures.items() if not lure['plain']],
                               **(dict(plain_lure_users=plain) if plain else {}),
                               on_finding=lambda f: fresh.append(f) if _auth_at(f) >= cursor['at'] else None)
            gaps += _not_understood('auth', path, report)
            found, state['auth_cursor'] = auth_signals(dict(findings=fresh), cursor, lures)
            signals += found
        except (ValidationError, OSError) as exc:
            gaps.append(f'auth: {exc}')
    if sources.get('mail_log'):
        from . import auth_review
        from .validation import ValidationError
        try:
            cursor = _log_cursor(state, 'mail_cursor', now)
            path = str(Path(sources['mail_log']).expanduser())
            fresh = []
            report, _ = auth_review.review(auth_review.read_lines(path), source=path,
                               on_finding=lambda f: fresh.append(f) if _auth_at(f) >= cursor['at'] else None)
            gaps += _not_understood('mail', path, report)
            found, state['mail_cursor'] = auth_signals(dict(findings=fresh), cursor)
            signals += found
        except (ValidationError, OSError) as exc:
            gaps.append(f'mail: {exc}')
    scan = sources.get('web_scan') is True
    traps = sources.get('web_tripwires') or []
    session = sources.get('web_session_label') is True
    trails = {}
    if sources.get('web_trails'):
        from .trap_trail import load
        from .validation import ValidationError
        for manifest in sources['web_trails']:
            try:
                trail = load(Path(manifest).expanduser())
                trails[trail.id] = trail
            except (ValidationError, OSError) as exc:
                gaps.append(f'web: {exc}; the trap trail of {manifest} is not watched')
        if not sources.get('web_log'):
            gaps.append('web: web_trails names trap trails, and web_log names no log to watch them in')
    if sources.get('web_log') and (pages or scan or traps or session or trails):
        from . import web_review
        from .validation import ValidationError
        path = str(Path(sources['web_log']).expanduser())
        try:
            cursor = _log_cursor(state, 'web_cursor', now)
            fresh = []
            plain = [p for p, lure in pages.items() if lure['plain']]
            known = {}
            if (scan or traps or trails) and sources.get('web_known'):
                try:
                    known = dict(known=web_review.KnownAddresses([sources['web_known']]))
                except (ValidationError, OSError) as exc:
                    gaps.append(f'web: {exc}; scans by addresses you know are not told apart')
            report, _ = web_review.review(web_review.read_lines(path), source=path,
                              lure_pages=[p for p, lure in pages.items() if not lure['plain']],
                              **(dict(plain_lure_pages=plain) if plain else {}), **({} if scan else dict(scan=False)),
                              reference=now, **known, **(dict(traps=traps) if traps else {}),
                              **(dict(session_label=True) if session else {}),
                              **(dict(trails=trails.values()) if trails else {}),
                              on_finding=lambda f: fresh.append(f) if _auth_at(f) >= cursor['at'] else None)
            gaps += _not_understood('web', path, report)
            used = report.get('tripwires', {}).get('may_be_in_use')
            if used:
                gaps.append(f"web: the trap address {', '.join(used)[:256]} was served to visitors of several networks, "
                            'so it may still be in use: check it, or take it out of web_tripwires')
            # Said while requests newer than the cursor go unread; the log is read whole each pass.
            unread = report['path_scan'].get('last_not_read_for_attacks')
            if unread is not None and _auth_at(dict(observed_at=unread)) >= cursor['at']:
                gaps.append('web: more text was sent in addresses than one pass reads for attacks, so attacks in the '
                            'newest requests may have been missed')
            found, state['web_cursor'] = web_signals(dict(findings=fresh), cursor, pages, os.path.normpath(path))
            signals += found
        except (ValidationError, OSError) as exc:
            gaps.append(f'web: {exc}')
        # The log is read as the policy names it, even when nothing writes it: but that is said. A machine that had
        # nginx and now runs Apache keeps nginx's log, empty and readable, and nothing else would tell.
        idle = web_review.idle_log(path, os.path.join(root, 'proc'))
        if idle is not None:
            owner, other, log = idle
            gaps.append(f'web: {path} is the log of {owner}, and no {owner} is running here outside a container, '
                        f'while {other} is: requests to {other} are not seen. If {log} is the log it writes, set '
                        'web_log to that in the response policy')
    if traps and not sources.get('web_log'):
        gaps.append('web: web_tripwires names trap addresses, and web_log names no log to watch them in')
    if sources.get('web_log') and not pages and sources.get('canary_manifest') and lures:
        gaps.append('web: the canary manifest\'s lures name no page (planted before pages were named): plant a lure '
                    'again with `megalodon canary plant --lure` for the web log to watch')
    return signals, gaps


# ------------------------------------------------------------------ guards

# The servers this machine asks for names. Where a local stub answers (systemd-resolved's 127.0.0.53, or
# NetworkManager's dnsmasq), resolv.conf names only the stub, and the servers it forwards to are in the stub's own
# list, in resolv.conf's form.
RESOLV_FILES = ('etc/resolv.conf', 'run/systemd/resolve/resolv.conf', 'run/NetworkManager/no-stub-resolv.conf')


def _nameserver(value):
    """The address a resolv.conf `nameserver` line names, as glibc reads it, or None for one it skips.

    glibc takes an IPv4 address in any form inet_aton takes (`1.1.257` is 1.1.1.1), else an IPv6 address with an
    optional `%scope`. It skips a line it cannot read, such as a host name, and still reads the lines after it."""
    try:
        return socket.inet_ntoa(socket.inet_aton(value))
    except (OSError, ValueError):     # not one, or not text inet_aton can be given
        pass
    try:
        return str(ipaddress.IPv6Address(value.split('%', 1)[0]))
    except ValueError:
        return None


def _protected_addresses(root='/'):
    """This machine's gateways, DNS servers and own addresses: blocking them cuts the machine off."""
    found = set()
    try:
        for line in Path(root, 'proc/net/route').read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) > 2 and fields[1] == '00000000' and fields[2] != '00000000':
                found.add(str(ipaddress.IPv4Address(int(fields[2], 16).to_bytes(4, 'little'))))
    except (OSError, ValueError):
        pass
    for name in RESOLV_FILES:
        try:
            lines = Path(root, name).read_text('utf-8', 'replace').splitlines()
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == 'nameserver':
                address = _nameserver(parts[1])
                if address:
                    found.add(address)
    return found | own_addresses(root)


def own_addresses(root='/'):
    """This machine's own addresses, as far as /proc tells them."""
    found = set()
    try:
        for line in Path(root, 'proc/net/if_inet6').read_text().splitlines():
            hexed = line.split()[0]
            found.add(str(ipaddress.IPv6Address(bytes.fromhex(hexed))))
    except (OSError, ValueError, IndexError):
        pass
    try:
        lines = Path(root, 'proc/net/fib_trie').read_text().splitlines()
        for previous, line in zip(lines, lines[1:], strict=False):
            if line.strip() == '/32 host LOCAL':
                found.add(str(ipaddress.IPv4Address(previous.split()[-1])))
    except (OSError, ValueError, IndexError):
        pass
    return found


OWNER_SETTINGS = '~/.config/megalodon/settings.toml'


def owner_networks(path=OWNER_SETTINGS):
    """The owner's own networks outside private space ([threat_detection] internal_networks).

    () with no settings file; None when the file is there but cannot be read or validated: the guards then refuse
    every block rather than guess which addresses are the owner's own.
    """
    path = Path(path).expanduser()
    try:
        path.lstat()
    except FileNotFoundError:
        return ()
    except OSError:
        return None
    from .config import load_settings
    from .threat_detector import internal_networks
    try:
        return internal_networks(load_settings(path).threat.internal_networks)
    except (ValueError, OSError):
        return None


def signed_in_addresses(root='/'):
    """The addresses remote sessions of this machine are signed in from, or None when that cannot be told.

    From systemd's session files, or else the login record (utmp). A session whose record holds a name in place of
    an address also gives None: whose address it is cannot be told, and a guess could leave the owner out."""
    hosts, folder = [], Path(root, 'run/systemd/sessions')
    try:
        names = sorted(os.listdir(folder))
        if len(names) > MAX_SESSIONS * 2:                       # each session has a file and a .ref beside it
            return None
        for name in names:
            if name.endswith('.ref'):
                continue
            try:
                fd = os.open(folder / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            except FileNotFoundError:
                continue                                        # signed out since it was listed
            with os.fdopen(fd, 'rb') as stream:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    continue
                fields = dict(line.partition('=')[::2]
                              for line in stream.read(65_536).decode('utf-8', 'replace').splitlines())
            if fields.get('REMOTE') == '1':
                hosts.append(fields.get('REMOTE_HOST', ''))
    except FileNotFoundError:
        from . import evidence
        sessions, gaps = evidence.sessions(root)
        if gaps or len(sessions) > MAX_SESSIONS:
            return None
        # A local screen (:0) and a terminal inside tmux or screen are not sign-ins from elsewhere.
        hosts = [s['host'] for s in sessions if s['type'] == 'user' and s['host']
                 and not s['host'].startswith(':') and '(' not in s['host']]
    except OSError:
        return None
    found = set()
    for host in hosts:
        try:
            address = ipaddress.ip_address((host.split() or [''])[0].split('%', 1)[0])
        except ValueError:
            return None
        found.add(str(getattr(address, 'ipv4_mapped', None) or address))
    return found


class Guards:
    def __init__(self, policy, state, now, *, root='/', protected=None, own=None, internal=()):
        self.policy, self.state, self.now = policy, state, now
        self.root = root                # the machine's files: a persistence target is looked up there
        self.protected = set(protected if protected is not None else _protected_addresses(root))
        self.own = set(own if own is not None else own_addresses(root))     # without gateways and DNS servers
        self.networks = [ipaddress.ip_network(n) for n in policy.never_touch_addresses]
        # The owner's own networks numbered outside private space; None: they could not be read.
        self.internal = None if internal is None else tuple(ipaddress.ip_network(n) for n in internal)
        self.me = {'root', _account_name()}
        day, ahead = now - timedelta(days=1), now + timedelta(days=1)
        # An action counted more than a day ahead was counted by a clock since set back: it would hold the limit
        # until then.
        state['recent_actions'] = [r for r in state.get('recent_actions', [])
                                   if day <= datetime.fromisoformat(r['at'].replace('Z', '+00:00')) <= ahead
                                   ][-10_000:]

    def check(self, action, target):
        """None when the plan may proceed, else the guard's reason."""
        policy = self.policy
        if action == 'block_address':
            inside = NAMESPACE_ADDRESS.fullmatch(target)
            try:
                address = ipaddress.ip_address(inside.group(1) if inside else target)
            except ValueError:
                return 'not an address'
            target = str(address) if inside else target
            # On a NAT64 network 64:ff9b::a.b.c.d is how this machine reaches a.b.c.d: what protects one protects both.
            if not is_public_address(address):
                return 'not a public address: local attackers need switch-level controls'
            forms = [address, *filter(None, [reached_ipv4(address)])]
            if self.internal is None:
                return 'your own networks (internal_networks) could not be read from settings.toml'
            if any(form in network for form in forms for network in self.internal):
                return 'one of your own networks (internal_networks): local attackers need switch-level controls'
            if target in self.protected or any(str(form) in self.protected for form in forms):
                return 'this machine\'s gateway, DNS server or own address'
            if any(form in network for form in forms for network in self.networks):
                return 'listed in never_touch_addresses'
        elif action == 'limit_service':
            if not re.fullmatch(r'[1-9][0-9]{0,4}', target) or int(target) not in policy.limit_ports:
                return f'port {target[:8]} is not listed in limit_ports'
            if self.internal is None:
                return 'your own networks (internal_networks) could not be read from settings.toml'
            if signed_in_addresses(self.root) is None:
                return 'who is signed in from elsewhere cannot be told, so your own session could be limited'
        elif action == 'suspend_process':
            match = PROCESS_ID.fullmatch(target)
            program = match.group(3) if match else target
            if program in SYSTEM_PROGRAMS or program in policy.never_touch_programs:
                return 'a system program or listed in never_touch_programs'
            if match and int(match.group(1)) <= 1:
                return 'the init process'
            if not program.startswith('/'):
                return 'program path unknown'
            if not match:
                from .process_network import _program_kind
                if _program_kind(program, '') or program.startswith(SYSTEM_FOLDERS):
                    return ('a shared program: pausing it would pause every process running it, and the finding '
                            'names no specific process')
        elif action == 'quarantine_file':
            if target.startswith(SYSTEM_FOLDERS):
                return 'a system file: reinstall the package or restore it instead'
            if not target.startswith(policy.quarantine_roots):
                return 'outside quarantine_roots'
        elif action == 'block_device':
            from .device_watch import TARGET
            if not TARGET.fullmatch(target):
                return 'not one plug-in of one USB device (port, device number and identity)'
        elif action == 'lock_account':
            if target in self.me or target in policy.never_touch_accounts:
                return 'root, the account running MEGALODON, or listed in never_touch_accounts'
        elif action == 'disable_persistence':
            from .persistence_watch import why_not_disabled
            category, _, location = target.partition(':')
            if why := why_not_disabled(category, location, root=self.root):
                return why
        return self._rate(action, target)

    def _rate(self, action, target):
        if action in ('collect_evidence', 'notify'):
            return None
        recent = [r for r in self.state.get('recent_actions', [])
                  if self.now - datetime.fromisoformat(r['at'].replace('Z', '+00:00')) < timedelta(days=1)]
        last_hour = [r for r in recent if self.now - datetime.fromisoformat(r['at'].replace('Z', '+00:00'))
                     < timedelta(hours=1)]
        if len(last_hour) >= self.policy.max_actions_per_hour:
            return f'rate limit: {self.policy.max_actions_per_hour} actions in the last hour'
        if sum(1 for r in recent if (r['action'], r['target']) == (action, target)) >= \
                self.policy.max_actions_per_target_per_day:
            return f'rate limit: {self.policy.max_actions_per_target_per_day} times on this target today'
        return None

    def count(self, action, target):
        if action not in ('collect_evidence', 'notify'):
            self.state.setdefault('recent_actions', []).append(dict(at=_iso(self.now), action=action, target=target))


def _account_name():
    try:
        import pwd
        return pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError):
        return ''


# ------------------------------------------------------------------ correlation and decisions

def _keep_links(incident, keys, excluded):
    """Add a signal's `keys` to what links findings to this incident, at most MAX_LINKS of them.

    Over the limit, the finding just seen keeps its own, then what is on this machine (a program, a file, an account),
    then addresses: whoever is attacking chooses how many addresses there are, and must not be able to push out the
    program that ties their findings together. The incident records that it is full, and the run says so.
    """
    known = set(incident['entities']) | keys
    if len(known) > MAX_LINKS:
        order = sorted(known, key=lambda key: (key in excluded, key not in keys, key.startswith('address:'), key))
        incident['links_full'] = True
        known = order[:MAX_LINKS]
    incident['entities'] = sorted(known)


def _keep_incidents(incidents, open_):
    """Forget incidents over MAX_INCIDENTS: closed ones first, then those only one source saw, the longest quiet first.

    By age alone, one that is still going on would be forgotten once enough others had opened after it, which a flood
    from made-up addresses does in minutes, and its next finding would start again as a new incident. Returns how many
    that were still open are forgotten.
    """
    if len(incidents) <= MAX_INCIDENTS:
        return 0
    live = {id(i) for i in open_}
    order = sorted(incidents, key=lambda i: (id(i) in live, len(i['sources']) > 1, i['last_seen']))
    gone = {id(i) for i in order[:len(incidents) - MAX_INCIDENTS]}
    incidents[:] = [i for i in incidents if id(i) not in gone]
    return len(gone & live)


def correlate(state, signals, now, window_minutes, merges=None, *, exclude=frozenset(), notes=None):
    """Attach each signal to an open incident sharing an entity, or open a new one. Returns {key: incident}.

    When one signal links two incidents they are merged, and (kept ID, merged ID) is added to `merges`.
    Addresses in `exclude` remain evidence, but never join incidents: unrelated flows can share this machine,
    its gateway or its DNS server without corroborating each other. What a limit made it leave out is added to `notes`.
    """
    incidents = state.setdefault('incidents', [])
    excluded_keys = {f'address:{address}' for address in exclude}
    scope = hashlib.sha256('\n'.join(sorted(excluded_keys)).encode()).hexdigest()
    cutoff, ahead = now - timedelta(minutes=window_minutes), now + timedelta(days=1)
    # Older incidents may already contain false joins through these addresses.
    # The capped entity list may have lost the address that joined them, so its
    # absence is not proof of safety. Preserve history, but with exclusions in
    # force, inherit sources only from incidents correlated under this scope.
    # One seen more than a day ahead was seen by a clock since set back: it is not open until then.
    open_ = [i for i in incidents if cutoff <= datetime.fromisoformat(i['last_seen'].replace('Z', '+00:00')) <= ahead
             and (not excluded_keys or i.get('correlation_exclusions_sha256') == scope)]
    assigned = {}
    for signal in signals:
        # An address links incidents whichever role it had in each finding.
        keys = {f"{'address' if kind == 'peer' else kind}:{value}"
                for kind, values in signal.entities.items() for value in values}
        join_keys = keys - excluded_keys
        # A finding that names nothing still belongs with the incident it opened, or each run would open another.
        matches = [i for i in open_ if join_keys & set(i['entities']) or (not keys and signal.key in i['signals'])]
        if matches:
            incident = matches[0]
            for other in matches[1:]:  # One signal links two incidents: merge them.
                if merges is not None:
                    merges.append((incident['id'], other['id']))
                incident['entities'] = sorted(set(incident['entities']) | set(other['entities']))
                incident['sources'] = sorted(set(incident['sources']) | set(other['sources']))
                incident['signals'] = list(dict.fromkeys(incident['signals'] + other['signals']))[-64:]
                open_.remove(other)
                incidents.remove(other)
                for key, previous in assigned.items():
                    if previous is other:
                        assigned[key] = incident
        else:
            # A signal's key can hold a file name that is not UTF-8 (its odd bytes kept as surrogates), or any lone
            # surrogate a finding piped in as JSON holds: surrogatepass encodes them, where plain UTF-8 stops.
            seed = f'{signal.key}{_iso(now)}'.encode('utf-8', 'surrogatepass')
            incident = dict(id=hashlib.sha256(seed).hexdigest()[:12],
                            opened_at=_iso(now), entities=[], sources=[], signals=[])
            incidents.append(incident)
            open_.append(incident)
        _keep_links(incident, keys, excluded_keys)
        incident['sources'] = sorted(set(incident['sources']) | {signal.source})
        incident['signals'] = list(dict.fromkeys(incident['signals'] + [signal.key]))[-64:]
        incident['last_seen'] = _iso(now)
        incident['correlation_exclusions_sha256'] = scope
        assigned[signal.key] = incident
    forgotten = _keep_incidents(incidents, open_)
    if notes is not None:
        full = sorted({i['id'] for i in assigned.values() if i.get('links_full')})
        if full:
            notes.append(f'incidents: {len(full)} (such as {full[0]}) name more than {MAX_LINKS} things, so a later '
                         'finding that shares only an address with one may start an incident of its own')
        if forgotten:
            notes.append(f'incidents: more than {MAX_INCIDENTS} are open, so {forgotten} seen by fewest sources and '
                         'quiet longest were forgotten; a new finding about one starts a new incident')
    return assigned


def _targets(action, signal, incident, own=frozenset()):
    entity = ACTIONS[action]['entity']
    if entity is None:
        return [None]
    if action == 'limit_service':
        if signal.source == 'web':
            return list(WEB_PORTS)          # the web server's own log: it does not say which port was asked
        host, _, port = signal.service.rpartition(':')
        return [port] if signal.source == 'network' and port.isdecimal() and host in own else []
    if action == 'suspend_process' and signal.entities.get('process_id'):
        # The processes behind the finding, rather than every process running the same program.
        return sorted(signal.entities['process_id'])[:8]
    if action == 'block_address' and signal.entities.get('namespace_address'):
        # Seen from a container: blocked in its own network namespace, which this machine's table never reaches.
        return sorted(signal.entities['namespace_address'])[:8]
    return sorted(signal.entities.get(entity, ()))[:8]


def _campaign_signal(key, severity, observed_at, summary, addresses):
    """A campaign: of one address, or of the addresses of one network that took part."""
    addresses = [addresses] if isinstance(addresses, str) else list(addresses)
    return Signal(key, campaigns.SOURCE, campaigns.RULE_ID, severity, observed_at, summary, _entities(address=addresses))


def _breakout_signal(key, severity, observed_at, summary):
    """An incident that went from trying to running code: it names no entity, so no action has a target."""
    return Signal(key, attack_stage.SOURCE, attack_stage.RULE_ID, severity, observed_at, summary, _entities())


def decide(policy, state, signals, now, *, guards=None, observations=None, incomplete_sources=(), notes=None,
           history=None, looked=()):
    """Shadow decisions for the signals not decided in the last day, the most severe first: they share one hourly limit.

    With an `observations` list, every new signal is added to it with its incident, and so is every merge, so the
    timeline can tell the whole story, not only the findings a playbook decided on. `history` gives the observations
    already recorded, for BREAKOUT, which needs the times of an incident's earlier findings. `looked` names the
    STANDING sources whose check ran: a finding already decided that was gone at one and is back is observed again, with
    when it was gone, and is not decided again.
    """
    guards = guards or Guards(policy, state, now)
    seen = state.setdefault('seen', {})
    cutoff, ahead = now - timedelta(hours=SEEN_HOURS), now + timedelta(days=1)
    # A finding decided more than a day ahead was decided by a clock since set back: it is decided again.
    for key in [k for k, at in seen.items()
                if not cutoff <= datetime.fromisoformat(at.replace('Z', '+00:00')) <= ahead]:
        del seen[key]
    current = list({s.key: s for s in signals}.values())
    for signal in current:
        host, _, port = signal.service.rpartition(':')
        if signal.rule_id == 'DISTRIBUTED_BRUTE_FORCE' and port in ('22', '2222') and host in guards.own:
            signal.entities['port'].add(SPREAD_SSH)     # this machine's own: its login log tells the other half
    # One address trying many kinds of attack at machine speed is a campaign: raised from the new findings, it joins
    # their incident through the address and is decided like any other finding.
    current += campaigns.observe(state, [s for s in current if s.key not in seen], now, policy.campaign,
                                 _campaign_signal, exclude=guards.protected)
    max_age = timedelta(minutes=policy.max_observation_age_minutes)
    target_support = support.remember(state, current, now, max_age, policy.digest, blocked=incomplete_sources)
    # Every current observation keeps its incident alive; only new ones are decided.
    merges = []
    assigned = correlate(state, current, now, policy.correlation_minutes, merges, exclude=guards.protected,
                         notes=notes)
    fresh = [s for s in current if s.key not in seen]
    for found, incident in attack_stage.breakouts([(s, assigned[s.key]) for s in fresh], history or list, now,
                                                  _breakout_signal, merges):
        # Added after the incidents are made: it names nothing, joins nothing and is no source of its incident.
        if found.key not in seen:
            assigned[found.key] = incident
            fresh.append(found)
    if observations is not None:
        observations += [dict(schema=OBSERVATION_SCHEMA, kind='merge', at=_iso(now), incident=kept, merged=merged)
                         for kept, merged in merges]
        observations += [dict(schema=OBSERVATION_SCHEMA, kind='finding', at=_iso(now),
                              incident=assigned[s.key]['id'], signal=s.to_dict()) for s in fresh]
        gone, here = state.setdefault('gone', {}), {s.key for s in current}
        observations += [dict(schema=OBSERVATION_SCHEMA, kind='finding', at=_iso(now), gone=gone[s.key],
                              incident=assigned[s.key]['id'], signal=s.to_dict())
                         for s in current if s.key in seen and s.key in gone]
        state['gone'] = {key: gone.get(key, _iso(now)) for key in seen if key not in here and
                         (key in gone or key.partition(':')[0] in looked)}
    decisions = []
    for signal in sorted(fresh, key=lambda s: -RANK[s.severity]):
        seen[signal.key] = _iso(now)
        incident = assigned[signal.key]
        playbook = next((p for p in policy.playbooks
                         if p.name != GUARDIAN_PLAYBOOK
                         and signal.rule_id in p.rules and RANK[signal.severity] >= RANK[p.min_severity]
                         and (not p.sources or signal.source in p.sources)
                         and (not p.categories or signal.category in p.categories)), None)
        if playbook is None:
            continue
        corroborated = False
        plans = []
        for action in playbook.actions:
            targets = _targets(action, signal, incident, guards.own)
            if not targets:
                plans.append(dict(action=action, target=None, status='refused',
                                  guard=f'the finding names no {ACTIONS[action]["entity"]}'))
                continue
            for target in targets:
                plan = dict(action=action, target=target, effect=ACTIONS[action]['effect'],
                            reversible=ACTIONS[action]['reversible'])
                if action == 'block_address':
                    plan['minutes'] = min(playbook.block_minutes, policy.max_block_minutes)
                elif action == 'limit_service':
                    plan['minutes'] = min(playbook.limit_minutes, policy.max_block_minutes)
                elif action == 'suspend_process' and playbook.suspend_minutes:
                    plan['minutes'] = playbook.suspend_minutes     # resumed by enforcement when the time is up
                reason = None
                if action not in ('collect_evidence', 'notify'):
                    proof = support.proof(target_support, action, target)
                    unsupported = support.refusal(proof, action, target, now, max_age)
                    corroborated = corroborated or unsupported is None
                    reason = support.freshness(signal.observed_at, now, max_age)
                    if playbook.require_corroboration:
                        plan['support'] = proof
                        reason = reason or ('the triggering collection is incomplete'
                                            if signal.collection_complete is not True else unsupported)
                reason = reason or (guards.check(action, target) if target else None)
                if reason:
                    plan.update(status='refused', guard=reason)
                else:
                    plan['status'] = 'would_apply'
                    guards.count(action, target)
                plans.append(plan)
        decisions.append(dict(
            schema=SCHEMA, decided_at=_iso(now), mode='shadow', policy_sha256=policy.digest,
            playbook=playbook.name, signal=signal.to_dict(),
            incident=dict(id=incident['id'], sources=incident['sources'], signals=len(incident['signals']),
                          corroborated=corroborated),
            actions=plans, carried_out=False))
    seen_items = sorted(seen.items(), key=lambda kv: kv[1])
    state['seen'] = dict(seen_items[-MAX_SEEN:])
    return decisions


# ------------------------------------------------------------------ ledger and state

def _read_state(path):
    path = Path(path).expanduser()
    if not path.exists():
        return {}
    try:
        value = json.loads(_private_file(path, 'response state', MAX_STATE_BYTES))
    except (ValueError, RecursionError):
        raise ResponseError(f'response state {path} is not valid JSON') from None
    if not isinstance(value, dict) or not _state_kept(value):
        # A state changed by hand or by someone else stops the pass with this message, not a traceback.
        raise ResponseError(f'response state {path} has an unsupported format; move it aside to start a new one '
                            '(findings already decided may then be decided again)')
    return value


def _moment(text):
    """Whether `text` is a time the pass can read back."""
    try:
        datetime.fromisoformat(text.replace('Z', '+00:00'))
        return True
    except (AttributeError, TypeError, ValueError):
        return False


def _state_kept(state):
    """Whether each part of the response state that a pass reads has its type, and each of its times can be read."""
    def times(book):
        return type(book) is dict and all(_moment(at) for at in book.values())

    def books(book):
        return type(book) is dict and all(
            type(entry) is dict and type(entry.get('attempts', [])) is list
            and all(type(attempt) is list and len(attempt) >= 4 for attempt in entry.get('attempts', []))
            for entry in book.values())

    def cursor(value):
        return value is None or (type(value) is dict and (not value.get('at') or _moment(value['at'])) and \
            type(value.get('keys') or []) is list and type(value.get('recent') or {}) is dict)
    return (all(times(state[key]) for key in ('seen', 'source_checked', 'gone') if key in state)
            and all(books(state[key]) for key in ('campaigns', 'campaign_networks') if key in state)
            and all(cursor(state.get(key)) for key in ('auth_cursor', 'mail_cursor', 'web_cursor'))
            and type(state.get('incidents', [])) is list
            and all(type(i) is dict and _moment(i.get('last_seen'))
                    and all(type(i.get(key)) is list for key in ('entities', 'sources', 'signals'))
                    for i in state.get('incidents', []))
            and type(state.get('recent_actions', [])) is list
            and all(type(r) is dict and _moment(r.get('at')) for r in state.get('recent_actions', []))
            and type(state.get('program_hashes') or {}) is dict
            and type(state.get('logins_cursor', '')) is str
            # A count (the form written before the digests were kept) is read as no digests: its second is taken as read.
            and (type(state.get('logins_seen')) is int
                 or (type(state.get('logins_seen', [])) is list
                     and all(type(m) is str for m in state.get('logins_seen', []))))
            and response_passes.kept(state)
            and type(state.get('unwritten', [])) is list
            and all(type(u) is dict and u.get('kind') in ('observations', 'ledger') and type(u.get('lines')) is list
                    and all(type(line) is dict for line in u['lines']) for u in state.get('unwritten', [])))


class _StateLock:
    """Held while one pass reads the state, decides, and writes the ledger and the state."""

    def __init__(self, state_path):
        self.path = Path(state_path).expanduser().with_name(Path(state_path).name + '.lock')

    def __enter__(self):
        import fcntl
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)        # closing releases the lock


def observations_path(ledger=DEFAULT_LEDGER):
    path = Path(ledger).expanduser()
    # A folder with no name (. or /) is not a ledger: reading it as one says so.
    return path.with_name(OBSERVATIONS_NAME) if path.name else path / OBSERVATIONS_NAME


def _append_ledger(path, decisions):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists() and path.stat().st_size > MAX_LEDGER_BYTES:
        os.replace(path, path.with_name(path.name + '.1'))
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ResponseError(f'response ledger {path} must be a mode-600 file owned by you')
        data = _encoded(decisions)
        if not data:
            return
        if info.st_size and os.pread(fd, 1, info.st_size - 1) != b'\n':
            # A line torn by a crash stays a line of its own: a decision written onto it would never be read.
            data = b'\n' + data
        try:
            done = 0
            while done < len(data):
                written = os.write(fd, data[done:])
                if written <= 0:
                    raise OSError(errno.EIO, 'a write to the response ledger made no progress')
                done += written
            os.fsync(fd)
        except OSError:
            # A disk that fills part way writes what fits and raises nothing; only the next write fails. Only the line
            # left torn is taken back: whole lines may already have been read, and the next pass writes the rest.
            os.ftruncate(fd, info.st_size + data.rfind(b'\n', 0, done) + 1)
            raise
    finally:
        os.close(fd)


def _encoded(items):
    return b''.join(json.dumps(d, sort_keys=True, separators=(',', ':')).encode() + b'\n' for d in items)


def _ends_with(path, data):
    """Whether the file at `path` ends with `data`."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    try:
        size = os.fstat(fd).st_size
        return size >= len(data) and os.pread(fd, len(data), size - len(data)) == data
    finally:
        os.close(fd)


def _finish_unwritten(state, ledger):
    """Write the lines an earlier pass saved as about to be written but could not record as written.

    Lines its file already ends with are not written again: lines carry their pass's time and only findings not
    decided before, so a file that ends with some of them got those from that pass.
    """
    for item in state.pop('unwritten', []):
        path = observations_path(ledger) if item['kind'] == 'observations' else Path(ledger).expanduser()
        lines = item['lines']
        written = next((count for count in range(len(lines), 0, -1) if _ends_with(path, _encoded(lines[:count]))), 0)
        _append_ledger(path, lines[written:])


def _summary(decisions, signals, gaps, policy, extra=None):
    actions = [a for d in decisions for a in d['actions']]
    return dict(schema=REPORT_SCHEMA, mode='shadow', policy_sha256=policy.digest, signals=len(signals),
                decisions=len(decisions), would_apply=sum(1 for a in actions if a['status'] == 'would_apply'),
                refused=sum(1 for a in actions if a['status'] == 'refused'), gaps=gaps,
                carried_out=0, note='Shadow mode: nothing was carried out.', **(extra or {}),
                latest=[dict(playbook=d['playbook'], rule_id=d['signal']['rule_id'],
                             actions=[f"{a['action']} {a['target'] or ''}".strip() + f" [{a['status']}]"
                                      for a in d['actions']]) for d in decisions[:10]])


def run(*, policy_path=DEFAULT_POLICY, ledger=DEFAULT_LEDGER, state_path=DEFAULT_STATE, now=None, root='/',
        signals=None, protected=None, internal=None, every=response_passes.EVERY, looked=()):
    """One shadow pass over every source (or the given signals). `every`: seconds until the caller runs the next.
    `looked`: for given signals, the STANDING sources they are all of."""
    fixed_time, full = now is not None, signals is None
    now = now or _now()
    policy = load_policy(policy_path)
    gaps, collected = [], {}
    if signals is None:
        # Collecting can take a while, so it is done outside the lock; it only moves the network cursor.
        collected = _read_state(state_path)
        signals, gaps = collect(policy, collected, now, root=root)
        if not fixed_time:
            now = _now()              # collector event times may be later than the pass's starting time
    incomplete_sources = {g.partition(':')[0] for g in gaps}
    if 'process_allow' in incomplete_sources:
        incomplete_sources.add('process_review')
    for signal in signals:
        if signal.source in incomplete_sources:
            signal.collection_complete = False
    # A live watch (the ransomware watch) and the timer can decide at the same moment: one at a time, each on the
    # state the last one wrote, so neither loses the other's incidents, seen findings or rate counts.
    with _StateLock(state_path):
        state = _read_state(state_path)
        _finish_unwritten(state, ledger)
        # How far the network store and the logs were read, and when each slow check last ran.
        for cursor in ('cursor', 'managed_cursor', 'auth_cursor', 'mail_cursor', 'web_cursor', 'logins_cursor',
                       'source_checked',
                       'program_hashes'):
            if cursor in collected:
                state[cursor] = collected[cursor]
        if 'logins_cursor' in collected:  # `seen` goes with the login cursor it was read at, or not at all.
            if 'logins_seen' in collected:
                state['logins_seen'] = collected['logins_seen']
            else:
                state.pop('logins_seen', None)
        observed = []
        decisions = decide(policy, state, signals, now,
                           guards=Guards(policy, state, now, root=root, protected=protected,
                                         internal=owner_networks() if internal is None else internal),
                           observations=observed,
                           incomplete_sources=incomplete_sources, notes=gaps, history=lambda: _recorded(ledger, gaps),
                           looked=collected.get('looked', ()) if full else looked)
        if full:            # signals handed over by a live watch say nothing about the other sources
            response_passes.note(state, now, gaps, deferred=collected.get('deferred', ()), every=every,
                                 **attack_stage.reading(policy, now, gaps, collected.get('deferred', ())))
        # A pass that wrote its lines is never taken back: enforcement may already have read and carried out a decision,
        # and it follows the ledger by its size. So the state, with what the pass decided, is saved first together
        # with the lines it is about to write, and saved again once they are written. A pass stopped in between (a
        # full disk) leaves its findings decided; the next pass writes whatever of its lines is still missing.
        unwritten = [dict(kind=kind, lines=lines) for kind, lines in (('observations', observed), ('ledger', decisions))
                     if lines]
        state_file = Path(state_path).expanduser()
        if unwritten:
            _atomic_write(state_file, json.dumps(dict(state, unwritten=unwritten), sort_keys=True).encode())
        _append_ledger(observations_path(ledger), observed)
        _append_ledger(ledger, decisions)
        _atomic_write(state_file, json.dumps(state, sort_keys=True).encode())
    return _summary(decisions, signals, gaps, policy, dict(deferred=collected.get('deferred', []),
                                                           allowed=collected.get('allowed', [])))


def _recorded(ledger, notes):
    """The observations recorded by earlier passes. Unreadable, they are said to be: BREAKOUT then sees this pass only."""
    from . import timeline
    try:
        # One observed again is for the reader: BREAKOUT decides on first findings only.
        return [r for r in timeline._records(observations_path(ledger)) if not r.get('gone')]
    except (ResponseError, OSError) as exc:
        notes.append(f'breakout: earlier findings cannot be read: {exc}')
        return []


def ingest(lines, **options):
    now = options.pop('now', None) or _now()
    signals, refused = ingest_signals(lines, now)
    result = run(signals=signals, now=now, **options)
    result['refused_lines'] = refused
    return result


def report(*, ledger=DEFAULT_LEDGER, hours=168, now=None):
    """What the engine would have done over the last `hours`."""
    now = now or _now()
    path = Path(ledger).expanduser()
    decisions, skipped = [], 0
    # A full ledger is set aside as `.1` and a new one started: both are read, or a busy week would look quiet.
    recorded = [part for part in ([path.with_name(path.name + '.1')] if path.name else []) + [path] if part.exists()]
    cutoff = now - timedelta(hours=hours)
    for part in recorded:
        for line in _private_file_lines(part):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except (ValueError, RecursionError):
                item = None
            # A line that is not a decision with the parts counted below, of their types (one changed by hand or by
            # someone else, or torn by a crash), is counted here rather than stopping the report with a traceback.
            if not _reported(item):
                skipped += 1
            elif support.moment(item['decided_at']) >= cutoff:
                decisions.append(item)
    by_playbook, by_action, guards, targets = {}, {}, {}, {}
    for d in decisions:
        by_playbook[d['playbook']] = by_playbook.get(d['playbook'], 0) + 1
        for a in d['actions']:
            key = f"{a['action']} {a['status']}"
            by_action[key] = by_action.get(key, 0) + 1
            if a['status'] == 'refused':
                guards[a['guard']] = guards.get(a['guard'], 0) + 1
            elif a['target']:
                targets[f"{a['action']} {a['target']}"] = targets.get(f"{a['action']} {a['target']}", 0) + 1
    top = sorted(targets.items(), key=lambda kv: -kv[1])[:10]
    # A pass that decides nothing writes no line, so no ledger is not proof that no pass ran.
    gaps = [] if recorded else [f'there is no ledger at {path}: either no pass has decided anything yet or the '
                                'response engine has never run (`megalodon respond run --once`)']
    return dict(schema='megalodon-response-report-v1', mode='shadow', hours=hours, decisions=len(decisions),
                skipped_lines=skipped, gaps=gaps,
                by_playbook=dict(sorted(by_playbook.items())), actions=dict(sorted(by_action.items())),
                refused_by=dict(sorted(guards.items(), key=lambda kv: -kv[1])), top_targets=dict(top),
                policies=sorted({d['policy_sha256'] for d in decisions}),
                note='Shadow mode: every action listed here was recorded, none was carried out.')


def _reported(item):
    """Whether one ledger line is a decision with the parts the report counts, of the types the engine writes."""
    plans = item.get('actions') if type(item) is dict else None
    return (type(plans) is list and support.moment(item.get('decided_at')) is not None
            and type(item.get('playbook')) is str and type(item.get('policy_sha256')) is str
            and all(type(a) is dict and type(a.get('action')) is str and type(a.get('status')) is str
                    and type(a.get('target')) in (str, type(None))
                    and (a['status'] != 'refused' or type(a.get('guard')) is str) for a in plans))


def _private_file_lines(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ResponseError(f'response ledger {path} must be a mode-600 file owned by you')
        data = os.read(fd, MAX_LEDGER_BYTES + 1024 * 1024)
    finally:
        os.close(fd)
    return data.decode('utf-8', 'replace').splitlines()
