"""Fixed local companion configuration actions; no browser-selected commands."""
from __future__ import annotations
import argparse
from copy import deepcopy
from dataclasses import replace
from functools import partial
from hashlib import sha256
from http.client import HTTPConnection
from ipaddress import ip_network
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
from threading import Event, Lock, RLock, Thread
import time

from . import execution_boundary
from .companion_automation import _run_fixed
from .managed_capture import ManagedCapture, now
from .zeek_session import ZeekSession, scope as zeek_scope
from .live_geography import Geography
from .live_connections import LiveConnections
from .background_monitor import BackgroundMonitor
from .support_sensors import SupportSensors, zeek_binary
from .support_services import QWEN_LOCAL_SCRIPT, SURICATA_SCRIPT
from .desktop_notifications import DesktopNotifications
from .suricata_rules import SuricataRules
from .host_security import HostSecurity
from . import backup_evidence, gateway_review, hardening_review, host_tripwires, persistence_review, process_network, recovery_readiness
from .tool_locations import EXECUTABLES, load_directories, save_directory, valid_directory


def _owned_directory(path, *, private):
    from .local_install import _owned_directory as owned_directory
    return owned_directory(path, private=private)


def _regular_owned_file(path, *, maximum):
    from .local_install import _regular_owned_file as regular_owned_file
    return regular_owned_file(path, maximum=maximum)


def _atomic_write(path, value, mode):
    from .local_install import _atomic_write as atomic_write
    return atomic_write(path, value, mode)

SCHEMA = 'megalodon-support-config-v1'
COMMAND = '~/.local/share/megalodon/current/venv/bin/python -I -m megalodon.support_config'
WIRESHARK_EXECUTABLE = Path('/usr/bin/wireshark')
HARDENING_TTL = 60
# A persistence review reads and hashes up to its item bound, so it refreshes less often.
PERSISTENCE_TTL = 300
# The gateway review reads two small kernel tables, so it can follow the setup view's polling.
GATEWAY_TTL = 10
# The process review walks this account's open files, so it also refreshes off the request path.
PROCESS_TTL = 15
# Canary checks are stat-only; auth logs are bounded at 64 MiB and read in the background.
TRIPWIRES_TTL = 120
ACTION_FIELDS = {
    'startup_check':set(), 'startup_enable':set(), 'startup_disable':set(), 'startup_services':set(),
    'security_audit':set(), 'security_baseline':set(), 'security_check':set(), 'security_refresh':set(),
    'persistence_baseline':set(),
    'capture_permissions': {'interface'}, 'capture_start': {'interface'}, 'capture_stop': set(),
    'wireshark_inspect': set(), 'wireshark_open': {'interface'}, 'wireshark_stop': set(),
    'nmap_configure': {'nmap_target'}, 'clamav_configure': {'scan_folder'},
    'clamav_self_check': set(), 'signature_update': set(), 'osquery_configure': set(), 'qwen_check': set(),
    'zeek_check': set(), 'suricata_check': set(),
    'zeek_start': {'interface', 'seconds', 'packets'}, 'zeek_stop': {'session'},
    'tool_directory_set': {'tool_id', 'directory'},
    'background_start': {'interface'}, 'background_stop': set(),
    'geography_refresh': set(), 'geography_disable': set(),
    'model_select': {'model','model_digest','compute_mode'}, 'model_refresh':set(), 'model_cancel':set(),
    'model_policy': {'keep_ready'}, 'model_load': set(),
    'model_test': set(), 'model_test_cancel': set(),
    'model_role_set': {'role','model','model_digest'}, 'model_role_clear': {'role'},
    'model_library_check': set(), 'model_stage_download': {'catalog_id'}, 'model_stage_cancel': set(),
    'model_library_reuse': {'store_id', 'model', 'model_digest', 'verification_profile'},
    'qwen_configure': set(), 'suricata_configure': {'interface'},
    'desktop_notifications': {'enabled'},
    'suricata_rules_stage': {'interface', 'home_net'},
    'suricata_rules_activate': {'generation'},
    'suricata_rules_check': set(), 'suricata_rules_rollback': set(),
}
TOOL_NAMES = {'security':'Host security and threat context', 'persistence':'Persistence review', 'wireshark':'Wireshark / capture access', 'tshark':'TShark', 'nftables':'nftables', 'capture':'HUD packet metadata',
              'nmap':'Nmap / Zenmap', 'clamav':'ClamAV / ClamTk', 'osquery':'osquery',
              'qwen':'Local AI / Ollama', 'zeek':'Zeek', 'suricata':'Suricata',
              'background':'Background traffic', 'geography':'IP geography', 'startup':'Startup settings',
              'desktop':'Desktop notifications'}
# Only a root-owned packaged capture helper gains two packet capabilities.
# PKEXEC_UID is supplied by pkexec, never by an HTTP parameter. ACL access is
# immediate for this user, so a desktop logout/group refresh is unnecessary.
PERMISSION_SCRIPT = r'''set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
case "${PKEXEC_UID:-}" in ''|*[!0-9]*) exit 2;; esac
[ "$PKEXEC_UID" -gt 0 ]
[ -f /usr/bin/dumpcap ]
[ ! -L /usr/bin/dumpcap ]
[ "$(stat -c %u /usr/bin/dumpcap)" = 0 ]
[ -z "$(find /usr/bin/dumpcap -maxdepth 0 -perm /022 -print)" ]
dpkg-query -S /usr/bin/dumpcap | /usr/bin/grep -q '^wireshark-common:'
/usr/bin/chmod u-s,g-s /usr/bin/dumpcap
/usr/bin/setfacl -m "u:${PKEXEC_UID}:r-x,m::r-x,o::---" /usr/bin/dumpcap
/usr/sbin/setcap cap_net_raw,cap_net_admin=ep /usr/bin/dumpcap
'''


class ConfigBusy(Exception):
    pass


def interfaces():
    try:
        available = socket.if_nameindex()
    except OSError:
        # Restricted sessions can still open Setup. No interface is eligible
        # until a later read succeeds.
        return []
    default = ''
    try:
        for row in Path('/proc/net/route').read_text().splitlines()[1:]:
            fields = row.split()
            if len(fields) >= 4 and fields[1] == '00000000' and int(fields[3], 16) & 2:
                default = fields[0]
                break
    except (OSError, ValueError):
        pass
    values = []
    for _, name in available[:32]:
        if not re.fullmatch(r'[A-Za-z0-9_.:@-]{1,15}', name):
            continue
        try:
            up = (Path('/sys/class/net') / name / 'operstate').read_text().strip() == 'up'
        except OSError:
            up = False
        values.append(dict(name=name, default=name == default, up=up))
    return sorted(values, key=lambda row: (not row['default'], not row['up'], row['name']))


def valid_interface(value):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_.:@-]{1,15}', value) or value not in {row['name'] for row in interfaces()}:
        raise ValueError('Choose an existing local network interface.')
    return value


def valid_target(value):
    if type(value) is not str or len(value) > 32:
        raise ValueError('Choose a private IPv4 target or range of at most 256 addresses.')
    network = ip_network(value, strict=False)
    allowed = [ip_network(item) for item in ('127.0.0.0/8','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
    if network.version != 4 or network.num_addresses > 256 or not any(network.subnet_of(item) for item in allowed):
        raise ValueError('Choose a private IPv4 target or range of at most 256 addresses.')
    return str(network)


def capture_tools_available():
    return all(Path(path).is_file() for path in ('/usr/bin/dumpcap', '/usr/bin/tshark'))


def local_qwen_models():
    """Bounded retries while a freshly restarted daemon binds its local socket."""
    for attempt in range(20):
        execution_boundary.require_effects_allowed()
        connection = HTTPConnection('127.0.0.1',11434,timeout=2)
        try:
            connection.request('GET','/api/tags')
            response = connection.getresponse()
            raw = response.read(32769)
            if response.status != 200 or len(raw)>32768:
                raise ValueError('Local model inventory unavailable.')
            models = json.loads(raw).get('models')
            if type(models) is not list or len(models)>256:
                raise ValueError('Invalid local model inventory.')
            return models
        except OSError:
            if attempt==19:
                raise ValueError('Ollama has not become available on this PC; retry its configuration.') from None
            time.sleep(.5)
        finally:
            connection.close()


def _wireshark_installed():
    """Check the exact executable used by the managed desktop action."""
    return WIRESHARK_EXECUTABLE.is_file() and os.access(WIRESHARK_EXECUTABLE, os.X_OK)


def validate_action(value):
    if type(value) is not dict or type(value.get('action')) is not str or value['action'] not in ACTION_FIELDS:
        raise ValueError('Choose a supported configuration action.')
    action = value['action']
    if set(value) not in ({'action'} | ACTION_FIELDS[action], {'action','timeout_seconds'} | ACTION_FIELDS[action]) or ('timeout_seconds' in value and action!='model_select'):
        raise ValueError('Unexpected configuration fields.')
    if 'timeout_seconds' in value and (type(value['timeout_seconds']) is not int or not 1<=value['timeout_seconds']<=1800):
        raise ValueError('Choose an AI response limit from 1 to 1800 seconds.')
    if action=='model_policy' and type(value['keep_ready']) is not bool:
        raise ValueError('Choose whether to keep the selected model ready.')
    if action=='desktop_notifications' and type(value['enabled']) is not bool:
        raise ValueError('Choose whether to enable local desktop notifications.')
    if action=='suricata_rules_stage':
        from .suricata_rules import validate_scope
        validate_scope(value['interface'], value['home_net'])
    if action=='suricata_rules_activate' and (type(value['generation']) is not str or not re.fullmatch(r'[a-f0-9]{32}',value['generation'])):
        raise ValueError('Stage and review an exact rules generation before activation.')
    if action == 'zeek_start':
        zeek_scope(value['interface'], value['seconds'], value['packets'])
    elif action == 'zeek_stop':
        if type(value['session']) is not str or not re.fullmatch('[0-9a-f]{32}', value['session']):
            raise ValueError('Select a session.')
    elif 'interface' in value:
        valid_interface(value['interface'])
    if 'nmap_target' in value:
        valid_target(value['nmap_target'])
    if 'scan_folder' in value and (type(value['scan_folder']) is not str or value['scan_folder'] not in {'Downloads','Documents'}):
        raise ValueError('Choose Downloads or Documents for the file scan.')
    if action=='tool_directory_set':
        if type(value['tool_id']) is not str or value['tool_id'] not in EXECUTABLES or type(value['directory']) is not str:
            raise ValueError('Choose a supported tool and installation directory.')
        if value['directory']:
            valid_directory(value['directory'])
    if action=='model_select':
        from .config import valid_model_name
        if (not valid_model_name(value['model']) or type(value['model_digest']) is not str
                or not re.fullmatch(r'[a-f0-9]{64}',value['model_digest']) or value['compute_mode'] not in ('cpu','auto')):
            raise ValueError('Choose one installed model and a supported compute mode.')
    if action in ('model_role_set','model_role_clear'):
        from .config import valid_model_name
        from .model_roles import valid_role
        if not valid_role(value['role']):
            raise ValueError('Choose Explain, Long read or Search.')
        if action=='model_role_set' and (not valid_model_name(value['model']) or type(value['model_digest']) is not str
                or not re.fullmatch(r'[a-f0-9]{64}',value['model_digest'])):
            raise ValueError('Choose one installed model for this role.')
    if action=='model_stage_download':
        from .model_library import artifact
        artifact(value['catalog_id'])
    if action=='model_library_reuse':
        from .model_library import local_request
        local_request(value['store_id'], value['model'], value['model_digest'], value['verification_profile'])
    return dict(value)


class SupportConfiguration:
    def __init__(self, settings, companions=None, startup=None, on_ready=None, *, home=None, run=_run_fixed):
        execution_boundary.require_effects_allowed()
        self.settings, self.companions, self.startup = settings, companions, startup
        self.home = Path.home() if home is None else Path(home)
        self.run = run
        self.root = self.home / '.local/share/megalodon/support'
        self.profile = self.home / '.config/megalodon/support-config.json'
        self.token = secrets.token_urlsafe(24)
        self._lock = Lock()
        # Serializes each profile write with the in-memory commit of its values.
        self._persist_lock = RLock()
        self._thread = None
        self._cancel_capture_start = False
        choices = interfaces()
        self._settings = dict(interface=next((r['name'] for r in choices if r['default']), ''),
                              nmap_target='127.0.0.1/32', scan_folder='Downloads')
        self._configured = set()
        self._background_enabled = False
        self._geography_enabled = False
        self._tools = {}
        self._scanner_stop = Event()
        self._scanner_check = dict(run_id=None, state='idle', message='No check has run in this session.', finished_at=None)
        self._job = dict(state='idle', action=None, message='Choose an app to configure.', started_at=None, finished_at=None)
        self.geography = Geography(self.home)
        self.connections = LiveConnections(self.geography)
        self.capture = ManagedCapture(settings, self.root / 'analyzer', on_ready, connections=self.connections)
        self.background = BackgroundMonitor(self.capture, self.geography, lambda:self._geography_enabled)
        self.sensors = SupportSensors(self.home)
        self.zeek_session = ZeekSession(self.home)
        self.notifications = DesktopNotifications(home=self.home)
        self.notifications.bootstrap({})
        self.suricata_rules = SuricataRules(run=run)
        self.host_security = HostSecurity(self.home)
        # Cached read-only reviews; one run per TTL window, even when several HUD requests arrive together.
        self._reviews = {}
        self._review_locks = dict(hardening=Lock(), persistence=Lock(), gateway=Lock(), process=Lock(), tripwires=Lock())
        # First MAC address seen for each gateway in this HUD session; never written to disk.
        self._gateway_session = {}
        # Reviews that read many files refresh off the request path. A generation bump
        # discards a refresh that started before a newer value was stored.
        self._refreshing, self._generations = {}, {}
        self.qwen_status = dict(state='needs_setup',message='Select a local model to enable bounded background advice.',updated_at=None,metrics=[])
        self.evidence = None
        self.flow_ingestor = None
        try:
            self._load()
        except (OSError, ValueError, TypeError, RecursionError):
            self._job.update(state='failed', message='Saved setup could not be validated. Review the private support configuration file.')
        self._model_keep_ready = True
        policy = self.home / '.config/megalodon/model-ready.json'
        if os.path.lexists(policy):
            try:
                from .ai_provider import _strict_pairs
                value = json.loads(_regular_owned_file(policy,maximum=256),object_pairs_hook=_strict_pairs)
                if (type(value) is not dict or set(value)!={'schema','enabled'}
                        or value['schema']!='megalodon-model-ready-v1' or type(value['enabled']) is not bool):
                    raise ValueError('Invalid model readiness preference')
                self._model_keep_ready = value['enabled']
            except (OSError,ValueError,TypeError,RecursionError):
                self._model_keep_ready = False
                self._tool('qwen','needs_setup','Saved model readiness preference is unsafe; review it in Setup.')
        self.settings = replace(self.settings,ai=replace(self.settings.ai,keep_warm=self._model_keep_ready))
        self._model_selection_state = 'configured' if self.settings.ai.enabled else 'none'
        self._load_qwen()
        self._load_roles()
        if self.companions:
            self.companions.ai=self.settings.ai
        from .model_telemetry import ModelTelemetry
        self.model_telemetry=ModelTelemetry(lambda:self.settings.ai)
        from .model_lifecycle import ModelLifecycle
        self.model_lifecycle=ModelLifecycle(lambda:self.settings.ai,on_change=self.model_telemetry.invalidate)
        from .model_library import ModelLibrary
        self.model_library=ModelLibrary(self.home)
        from .model_test import ModelTest
        self.model_test=ModelTest(lambda:self.settings.ai)
        from .startup_policy import StartupPolicy
        self.startup_policy=StartupPolicy(run=run)

    def _load_qwen(self):
        from .config import AISettings, valid_model_name
        if not os.path.lexists(self.home/'.config/megalodon/qwen-profile.json'):
            return
        try:
            from .ai_provider import _strict_pairs
            raw = _regular_owned_file(self.home/'.config/megalodon/qwen-profile.json',maximum=1024)
            value = json.loads(raw, object_pairs_hook=_strict_pairs)
            if type(value) is not dict:
                raise ValueError('Invalid local model profile')
            legacy=set(value)=={'model','model_digest'} and value.get('model_digest')==AISettings.model_digest
            selected=(((set(value)=={'schema','model','model_digest','compute_mode'} and value.get('schema')=='megalodon-local-model-v1') or
                       (set(value)=={'schema','model','model_digest','compute_mode','timeout_seconds'} and value.get('schema')=='megalodon-local-model-v2' and type(value['timeout_seconds']) is int and 1<=value['timeout_seconds']<=1800))
                      and value.get('compute_mode') in ('cpu','auto'))
            if (not (legacy or selected) or not valid_model_name(value.get('model')) or type(value.get('model_digest')) is not str
                    or not re.fullmatch(r'[a-f0-9]{64}',value['model_digest'])):
                raise ValueError('Unrecognized local model profile')
            ai = replace(self.settings.ai,enabled=True,keep_warm=self._model_keep_ready,**{k:v for k,v in value.items() if k!='schema'})
            self.settings = replace(self.settings,ai=ai)
            self._model_selection_state = 'restored'
            if self.companions:
                self.companions.ai = ai
            from .local_model_runtime import binding_failure
            if binding_failure() is not None:
                self.qwen_status.update(state='needs_setup',message='Saved model choice restored. Model loading and responses remain paused pending acceptance.',updated_at=now())
            else:
                self.qwen_status.update(state='ready',message='Pinned local model configured; a completed response is required to confirm advice.',updated_at=now())
        except (OSError,ValueError,TypeError,RecursionError):
            self._model_selection_state = 'invalid'
            self.settings = replace(self.settings, ai=replace(self.settings.ai, enabled=False))
            if self.companions:
                self.companions.ai = self.settings.ai
            self.qwen_status.update(state='needs_setup',message='Saved model profile could not be validated; select a local model in Setup again.')

    def _load_roles(self):
        # One saved model per help role. A preference only: nothing is loaded or asked.
        from . import model_roles
        self._model_roles, self._model_roles_state = {}, 'none'
        path = self.home/'.config/megalodon'/model_roles.FILENAME
        if not os.path.lexists(path):
            return
        try:
            self._model_roles = model_roles.decode(_regular_owned_file(path,maximum=model_roles.MAX_BYTES))
            self._model_roles_state = 'restored'
        except (OSError,ValueError,TypeError,RecursionError):
            self._model_roles_state = 'invalid'

    def _paths(self):
        _owned_directory(self.root, private=True)
        _owned_directory(self.root / 'analyzer', private=True)
        _owned_directory(self.profile.parent, private=True)

    def _load(self):
        if not os.path.lexists(self.profile):
            return
        from .ai_provider import _strict_pairs
        value = json.loads(_regular_owned_file(self.profile, maximum=2048), object_pairs_hook=_strict_pairs)
        if (type(value) is not dict or not {'schema','settings','configured'} <= set(value)
                or set(value)-{'schema','settings','configured','background_enabled','geography_enabled'} or value['schema'] != SCHEMA):
            raise ValueError('saved profile')
        enabled = value.get('background_enabled',False)
        if type(enabled) is not bool:
            raise ValueError('saved background mode')
        geography_enabled = value.get('geography_enabled',False)
        if type(geography_enabled) is not bool:
            raise ValueError('saved geography mode')
        settings = value['settings']
        if type(settings) is not dict or set(settings) != set(self._settings):
            raise ValueError('saved settings')
        valid_target(settings['nmap_target'])
        if (type(settings['scan_folder']) is not str or settings['scan_folder'] not in {'Downloads','Documents'}
                or type(settings['interface']) is not str or not re.fullmatch(r'[A-Za-z0-9_.:@-]{0,15}', settings['interface'])):
            raise ValueError('saved scope')
        configured = value['configured']
        if type(configured) is not list or len(configured) > 3 or any(type(item) is not str or item not in {'nmap','clamav','osquery'} for item in configured):
            raise ValueError('saved collectors')
        self._settings = dict(settings)
        self._configured = set(configured)
        self._background_enabled = enabled
        self._geography_enabled = geography_enabled
        if self.companions:
            updates = self._collector_updates()
            self.companions.configure(updates)

    def _collector_updates(self):
        updates = {}
        if 'nmap' in self._configured:
            updates['nmap_target'] = self._settings['nmap_target']
        if 'clamav' in self._configured:
            folder = self.home / self._settings['scan_folder']
            if folder.is_symlink() or not folder.is_dir():
                raise ValueError('saved scan folder unavailable')
            updates['clamav_paths'] = (folder,)
        if 'osquery' in self._configured:
            updates['osquery_enabled'] = True
        return updates

    def _save(self, **changes):
        """Persist current state plus changes; memory takes the changes only after the write."""
        with self._persist_lock:
            with self._lock:
                state = dict(settings=dict(self._settings), configured=set(self._configured),
                             background_enabled=self._background_enabled, geography_enabled=self._geography_enabled)
            state.update(changes)
            self._paths()
            if os.path.lexists(self.profile):
                _regular_owned_file(self.profile, maximum=2048)
            value = dict(schema=SCHEMA, settings=state['settings'], configured=sorted(state['configured']),
                         background_enabled=state['background_enabled'], geography_enabled=state['geography_enabled'])
            _atomic_write(self.profile, json.dumps(value, sort_keys=True).encode(), 0o600)
            with self._lock:
                for name, item in changes.items():
                    setattr(self, '_' + name, dict(item) if name == 'settings' else set(item) if name == 'configured' else item)

    def _cached(self, name, ttl, compute, unavailable):
        with self._review_locks[name]:
            moment = time.monotonic()
            entry = self._reviews.get(name)
            if entry is None or moment - entry[1] >= ttl:
                try:
                    value = compute()
                except (OSError, ValueError, TypeError, KeyError, RecursionError):
                    value = dict(unavailable, state='unavailable', action_authority='none')
                entry = self._reviews[name] = (value, moment)
            return deepcopy(entry[0])

    def _hardening_snapshot(self):
        """Read-only posture checks, run at most once per HARDENING_TTL seconds."""
        return self._cached('hardening', HARDENING_TTL, hardening_review.review,
                            dict(schema=hardening_review.SCHEMA, checks=[]))

    def _gateway_snapshot(self):
        """Read-only gateway review, against a recorded baseline or this session's first observation."""
        return self._cached('gateway', GATEWAY_TTL, lambda: gateway_review.GatewayReview(self.home).review(self._gateway_session),
                            dict(schema=gateway_review.SCHEMA))

    def _background(self, name, ttl, compute, schema):
        """The last value, or a pending state; a stale value is refreshed by one background thread."""
        with self._review_locks[name]:
            entry = self._reviews.get(name)
            if (entry is None or time.monotonic() - entry[1] >= ttl) and not self._refreshing.get(name):
                self._refreshing[name] = True
                Thread(target=self._refresh, args=(name, compute, schema, self._generations.get(name, 0)), daemon=True,
                       name=f'megalodon-{name}-review').start()
            if entry is None:
                return dict(schema=schema, state='pending', action_authority='none')
            return deepcopy(entry[0])

    @staticmethod
    def _computed(compute, schema):
        try:
            return compute()
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return dict(schema=schema, state='unavailable', action_authority='none')

    def _refresh(self, name, compute, schema, generation):
        try:
            execution_boundary.require_effects_allowed()
        except execution_boundary.Stage0Denied:
            return
        value = None
        try:
            value = self._computed(compute, schema)
        finally:
            with self._review_locks[name]:
                self._refreshing[name] = False
                if value is not None and generation == self._generations.get(name, 0):
                    self._reviews[name] = (value, time.monotonic())

    def _review_persistence(self):
        return persistence_review.summary(persistence_review.PersistenceReview(self.home).review())

    def _persistence_snapshot(self):
        """The persistence summary, refreshed at most once per PERSISTENCE_TTL seconds in the background."""
        return self._background('persistence', PERSISTENCE_TTL, self._review_persistence, persistence_review.SUMMARY_SCHEMA)

    def _process_snapshot(self):
        """This account's programs with network sockets, refreshed at most once per PROCESS_TTL seconds in the background."""
        return self._background('process', PROCESS_TTL, process_network.review, process_network.SCHEMA)

    def _tripwires_snapshot(self):
        """Canary files and auth-log review, refreshed at most once per TRIPWIRES_TTL seconds in the background."""
        return self._background('tripwires', TRIPWIRES_TTL, lambda: host_tripwires.review(self.home),
                                host_tripwires.SCHEMA)

    def scanner_check_status(self):
        with self._lock:
            return dict(self._scanner_check)

    def snapshot(self, include_token=False):
        execution_boundary.require_effects_allowed()
        backups = backup_evidence.snapshot(self.home)
        hardening = self._hardening_snapshot()
        persistence = self._persistence_snapshot()
        gateway = self._gateway_snapshot()
        process = self._process_snapshot()
        tripwires = self._tripwires_snapshot()
        try:
            tool_directories = load_directories(self.home)
            tool_directories_status = 'ready'
        except ValueError:
            tool_directories = {}
            tool_directories_status = 'unavailable'
        zeek_session = self.zeek_session.snapshot()
        with self._lock:
            host_security = self.host_security.snapshot()
            value = dict(schema=SCHEMA, interfaces=interfaces(), settings=dict(self._settings),
                         tool_directories=tool_directories, tool_directories_status=tool_directories_status,
                         job=dict(self._job), capture=self.capture.snapshot(), background=self.background.snapshot(),
                         wireshark_installed=_wireshark_installed(), zeek_session=zeek_session,
                         geography_enabled=self._geography_enabled, model=self.model_telemetry.snapshot(),
                         model_library=self.model_library.snapshot(), startup=self.startup_policy.snapshot(),
                         desktop_notifications=self.notifications.snapshot(),
                         suricata_rules=self.suricata_rules.snapshot(),
                         configured_collectors=sorted(self._configured),
                         host_security=host_security, recovery_readiness=recovery_readiness.review(host_security),
                         backup_evidence=backups,
                         hardening=hardening, persistence=persistence, gateway=gateway, process_network=process,
                         host_tripwires=tripwires,
                         tools=deepcopy(list(self._tools.values())), command=COMMAND)
            value['model']['keep_ready'] = self._model_keep_ready
            value['model']['lifecycle'] = self.model_lifecycle.snapshot()
            value['model']['response_test'] = self.model_test.snapshot()
            value['model']['selection_state'] = self._model_selection_state
            from . import model_roles
            value['model']['roles'] = model_roles.snapshot(self._model_roles, self._model_roles_state)
            if include_token:
                value['token'] = self.token
            return value

    def start(self, request):
        execution_boundary.require_effects_allowed()
        request = validate_action(request)
        if request['action'] == 'zeek_stop':
            self.zeek_session.stop(request['session'])
            return {'schema': SCHEMA, 'zeek_session': self.zeek_session.snapshot()}
        if request['action'] in {'capture_stop','background_stop'}:
            with self._persist_lock, self._lock:
                self._cancel_capture_start = True
                was_enabled = self._background_enabled
                self._background_enabled = False
            # A slow capture shutdown still reports its error, but the user's stop
            # is persisted so the next launch does not resume collection. The
            # first failure is the one reported; later cleanup still runs.
            error = None
            for step in (self.background.stop, self.sensors.stop, self._save if was_enabled else None):
                if step is None:
                    continue
                try:
                    step()
                except BaseException as exc:
                    error = error or exc
            if error is not None:
                raise error
            self._tool('capture', 'ready', 'HUD capture stopped; stored metadata remains available.')
            with self._lock:
                if self._job['state'] != 'running':
                    self._job.update(state='finished',action=request['action'],message='Background and HUD traffic capture stopped; stored metadata remains available.',started_at=now(),finished_at=now())
            return self.snapshot()
        if request['action']=='model_cancel':
            from .ai_provider import cancel_current
            cancel_current()
            return self.snapshot()
        if request['action']=='model_test_cancel':
            self.model_test.cancel()
            return self.snapshot()
        if request['action']=='model_stage_cancel':
            self.model_library.cancel()
            return self.snapshot()
        installer = getattr(self.startup, 'installer', None)
        if installer is not None and installer.status()['state'] == 'running':
            raise ConfigBusy('Another support action is running.')
        with self._lock:
            if self._job['state'] == 'running' or (self.startup and self.startup.snapshot()['state'] == 'running'):
                raise ConfigBusy('Another support action is running.')
            if request['action'] == 'zeek_start':
                self.zeek_session.start(request['interface'], request['seconds'], request['packets'], self.evidence)
                return {'schema': SCHEMA, 'zeek_session': self.zeek_session.snapshot()}
            if request['action'] == 'clamav_self_check':
                check_id = secrets.token_hex(8)
                self._scanner_check = dict(run_id=check_id, state='running', message='Checking the ordinary file and the EICAR test file…', finished_at=None)
            self._job.update(state='running', action=request['action'], message='Applying the selected configuration…', started_at=now(), finished_at=None)
            if request['action'] in {'capture_start','background_start'}:
                self._cancel_capture_start = False
            if request['action'] in {'model_library_check','model_stage_download','model_library_reuse'}:
                self.model_library.prepare()
            if request['action']=='model_test':
                self.model_test.prepare()
            self._thread = Thread(target=self._work, args=(request,), daemon=True, name='megalodon-support-config')
            self._thread.start()
        response = self.snapshot()
        if request['action'] == 'clamav_self_check':
            response['scanner_check_id'] = check_id
        return response

    def _tool(self, identifier, state, message):
        with self._lock:
            self._tools[identifier] = dict(id=identifier, name=TOOL_NAMES[identifier], state=state,
                                          message=message, checked_at=now())

    def _execute(self, argv, timeout=30):
        raw, code = self.run(argv, 8192, timeout)
        if code != 0:
            raise ValueError('The tool did not complete successfully. Check its installed configuration or system authorization prompt.')
        return raw

    def _gui(self, action, interface=None):
        execution_boundary.require_effects_allowed()
        unit = 'megalodon-wireshark-capture.service'
        if action == 'stop':
            self._execute(['systemctl','--user','stop',unit])
            return 'Managed Wireshark window stopped; manually opened windows are unchanged.'
        if action not in {'open', 'inspect'}:
            raise ValueError('Choose a supported Wireshark action.')
        if action == 'inspect' and not _wireshark_installed():
            raise ValueError('Install the Wireshark desktop package, then try again.')
        execution_boundary.require_effects_allowed()
        _, code = self.run(['systemctl','--user','is-active','--quiet',unit], 8192, 5)
        if code == 0:
            raise ValueError('A managed Wireshark window is already open. Use it or close it before opening another.')
        execution_boundary.require_effects_allowed()
        if action == 'open':
            interface = valid_interface(interface)
            self._paths()
        config_directory = self.home / '.config/wireshark'
        directory = config_directory / 'profiles/MEGALODON'
        _owned_directory(directory, private=True)
        from . import wireshark_profile
        managed = wireshark_profile.files()
        preferences = managed.pop('preferences')
        path = directory / 'preferences'
        # The pinned capture preferences are exact: ours, or the two lines earlier releases wrote.
        if os.path.lexists(path) and _regular_owned_file(path, maximum=4096) not in (
                preferences, wireshark_profile.LEGACY_PREFERENCES):
            raise ValueError('The MEGALODON Wireshark profile was edited; preserve it and review it before launch.')
        _atomic_write(path, preferences, 0o600)
        for name, content in managed.items():
            path = directory / name
            if not os.path.lexists(path):
                _atomic_write(path, content, 0o600)
            elif name == 'colorfilters':
                from .local_install import InstallError
                # Repair only the exact original generated palette. Keep
                # customized, unreadable, and non-regular files as before.
                try:
                    previous = _regular_owned_file(path, maximum=4096)
                except (InstallError, OSError):
                    continue
                if sha256(previous).hexdigest() == wireshark_profile.LEGACY_COLORFILTERS_SHA256:
                    _atomic_write(path, content, 0o600)
        command = ['systemd-run', '--user', '--collect', '--unit='+unit, '--property=Type=exec', '--',
                   str(WIRESHARK_EXECUTABLE), '-P', f'persconf:{config_directory}', '-C', 'MEGALODON', '-n']
        if action == 'open':
            command += ['-i', interface, '-k', '-p', '-s', '256', '-a', 'duration:900', '-c', '50000']
        else:
            command += ['-o', 'gui.update.enabled:FALSE']
        execution_boundary.require_effects_allowed()
        self._execute(command)
        if action == 'inspect':
            return 'Wireshark launch requested with MEGALODON filters. In Wireshark, choose File → Open to review a saved capture.'
        return 'Live Wireshark launch requested for the selected interface (15 minutes / 50,000 packets). Its own capture buffer is separate from HUD metadata.'

    def _work(self, request):
        execution_boundary.require_effects_allowed()
        action = request['action']
        tool = 'capture' if action.startswith('capture_') else action.split('_')[0]
        tool = {'signature':'clamav','wireshark':'wireshark','model':'qwen'}.get(tool, tool)
        if action == 'tool_directory_set':
            tool = request['tool_id']
        failed = False
        scanner_result = None
        try:
            if action in {'capture_permissions','capture_start','wireshark_open','background_start','suricata_configure'}:
                valid_interface(request['interface'])
                with self._lock:
                    settings = dict(self._settings, interface=request['interface'])
                self._save(settings=settings)
            if action.startswith('suricata_rules_'):
                operation = action.removeprefix('suricata_rules_')
                if operation == 'stage':
                    result = self.suricata_rules.stage(request['interface'], request['home_net'])
                elif operation == 'activate':
                    result = self.suricata_rules.activate(request['generation'])
                elif operation == 'check':
                    result = self.suricata_rules.check()
                else:
                    result = self.suricata_rules.rollback()
                message = result['message']
            elif action == 'desktop_notifications':
                if not self.notifications.configure(enabled=request['enabled']):
                    raise ValueError('Desktop notification preference could not be saved. Review local state access.')
                message = ('Local desktop hints enabled for new detector findings and priority 1–2 sensor alerts while the HUD runs. '
                           'Desktop delivery is not verified.' if request['enabled'] else 'Local desktop hints disabled.')
            elif action in {'model_library_check','model_stage_download'}:
                message = self.model_library.execute(request.get('catalog_id'))
            elif action == 'model_library_reuse':
                ai = self.settings.ai
                if not ai.enabled or (request['model'], request['model_digest']) != (ai.model, ai.model_digest):
                    raise ValueError('Save and review the exact model selection before checking existing files.')
                from .tool_locations import trusted_executable
                directories = load_directories(self.home)
                candidates = (directories['qwen'],) if 'qwen' in directories else ('/usr/local/bin', '/usr/bin')
                provider = next((Path(folder) / 'ollama' for folder in candidates if trusted_executable(folder, 'ollama')), None)
                if provider is None:
                    raise ValueError('Choose a trusted Ollama installation directory before checking its files.')
                message = self.model_library.reuse(request['store_id'], ai.model, ai.model_digest, provider,
                    profile=request['verification_profile'])
            elif action.startswith('security_'):
                message = self.host_security.execute(action.removeprefix('security_'))
            elif action == 'persistence_baseline':
                result = persistence_review.PersistenceReview(self.home).record_baseline(initial=True)
                # This job thread is already off the request path; a refresh begun earlier is discarded.
                value = self._computed(self._review_persistence, persistence_review.SUMMARY_SCHEMA)
                with self._review_locks['persistence']:
                    self._generations['persistence'] = self._generations.get('persistence', 0) + 1
                    self._reviews['persistence'] = (value, time.monotonic())
                message = (f"Initial persistence baseline recorded from {result['items']} items present now. "
                           'It is not a known-clean state; later additions, changes and removals appear as review items.')
            elif action == 'capture_permissions':
                self._execute(['/usr/bin/pkexec','/bin/sh','-c',PERMISSION_SCRIPT], 90)
                self._execute(['/usr/bin/dumpcap','-i',request['interface'],'-L'], 10)
                message = 'Capture permissions configured for this user and interface access verified. Wireshark and the HUD run as your normal user.'
                tool = 'wireshark'
            elif action == 'capture_start':
                if self.background.snapshot()['enabled']:
                    raise ValueError('Background monitoring already owns traffic collection. Stop monitoring before starting a manual session.')
                with self._lock:
                    if self._cancel_capture_start:
                        raise ValueError('Capture start was cancelled.')
                    if not capture_tools_available():
                        raise ValueError('Install Wireshark / TShark before starting HUD capture.')
                    self.capture.start(request['interface'])
                message = 'HUD capture requested. Watch accepted metadata counts to confirm the data connection.'
            elif action == 'background_start':
                if not capture_tools_available():
                    raise ValueError('Install Wireshark / TShark before starting background traffic.')
                self.background.stop()
                self.sensors.stop()
                # A stop takes the persistence lock to cancel, so it either
                # precedes this check or follows the started monitor. The
                # opt-in is saved only once both parts started; any failure
                # stops them, so the failed action never resumes at launch.
                with self._persist_lock:
                    try:
                        with self._lock:
                            if self._cancel_capture_start:
                                raise ValueError('Background start was cancelled.')
                            self.background.start(request['interface'])
                            self.sensors.start(request['interface'])
                        self._save(background_enabled=True)
                    except BaseException:
                        try:
                            self.sensors.stop()
                        finally:
                            self.background.stop()
                        raise
                if self.companions:
                    self.companions.request_collection()
                message = 'Background traffic enabled and configured inventory collectors queued. Monitoring resumes automatically with the local HUD.'
            elif action == 'geography_refresh':
                self._save(geography_enabled=True)
                self.background.refresh_geography()
                message = 'Location refresh requested. Peer addresses stay on this PC; the public internet address lookup identifies this connection only.'
            elif action == 'geography_disable':
                self._geography_enabled = False
                self._save()
                message = 'Automatic location updates disabled. Saved local location data remains available.'
            elif action == 'capture_stop':
                self.capture.stop()
                message = 'HUD capture stopped; stored metadata remains available.'
            elif action == 'wireshark_inspect':
                message = self._gui('inspect')
            elif action == 'wireshark_open':
                message = self._gui('open', request['interface'])
            elif action == 'wireshark_stop':
                message = self._gui('stop')
            elif action in {'nmap_configure','clamav_configure','osquery_configure'}:
                if self.companions is None:
                    raise ValueError('Automatic companions are disabled in this HUD. Enable them at the next launch.')
                proposed = dict(self._settings)
                if action == 'nmap_configure':
                    proposed['nmap_target'] = valid_target(request['nmap_target'])
                    updates = {'nmap_target':proposed['nmap_target']}
                elif action == 'clamav_configure':
                    proposed['scan_folder'] = request['scan_folder']
                    folder = self.home / request['scan_folder']
                    _owned_directory(folder, private=False)
                    updates = {'clamav_paths':(folder,)}
                else:
                    updates = {'osquery_enabled':True}
                configured = self._configured | {tool}
                self.companions.configure(updates, before_apply=lambda: self._save(settings=proposed, configured=configured))
                states = self.companions.request_collection({tool})
                message = f'Configuration saved. Collector {states[tool]}; results appear in its HUD panel.'
            elif action == 'clamav_self_check':
                from .clamav_check import run_check
                runner = partial(_run_fixed, cancel=self._scanner_stop) if self.run is _run_fixed else self.run
                scanner_result = run_check(self.home, runner)
                message = scanner_result['message']
                failed = scanner_result['state'] != 'recognized'
                # The self-test has its own result. Never replace a normal scan or setup receipt.
                return
            elif action == 'signature_update':
                self._execute(['/usr/bin/pkexec','/usr/bin/systemctl','start','clamav-freshclam.service'],90)
                self._execute(['systemctl','is-active','--quiet','clamav-freshclam.service'])
                message = 'ClamAV signature updater is active. Signature download completion and database freshness have not been verified.'
            elif action == 'model_policy':
                self._paths()
                path = self.home / '.config/megalodon/model-ready.json'
                if os.path.lexists(path):
                    _regular_owned_file(path,maximum=256)
                value = dict(schema='megalodon-model-ready-v1',enabled=request['keep_ready'])
                _atomic_write(path,json.dumps(value).encode(),0o600)
                self._model_keep_ready=request['keep_ready']
                self.settings=replace(self.settings,ai=replace(self.settings.ai,keep_warm=self._model_keep_ready))
                if self.companions:
                    self.companions.ai=self.settings.ai
                from .local_model_runtime import binding_failure
                if binding_failure() is None:
                    self.model_lifecycle.request()
                    message=('Selected model will load automatically and recover its local connection.' if self._model_keep_ready else
                             'Selected model loads on demand. An existing memory lease expires within five minutes after its last use.')
                else:
                    message='Model readiness preference saved. Automatic loading remains paused pending model acceptance.'
                tool='qwen'
            elif action == 'model_load':
                if not self.settings.ai.enabled:
                    raise ValueError('Choose an installed model first.')
                if not self._model_keep_ready:
                    raise ValueError('Enable Keep model ready, or use Verify response to load on demand.')
                self.model_lifecycle.request()
                message='Selected-model load requested. Watch its loaded state; no inference response is implied.'
                tool='qwen'
            elif action == 'qwen_configure':
                from .config import AISettings, valid_model_name
                from .ai_provider import status
                self._execute(['/usr/bin/pkexec','/bin/sh','-c',QWEN_LOCAL_SCRIPT],90)
                models = local_qwen_models()
                configured=self.settings.ai if self.settings.ai.enabled else AISettings()
                matches = [r for r in models if type(r) is dict and r.get('digest')==configured.model_digest
                           and valid_model_name(r.get('name'))]
                if not matches:
                    raise ValueError('Ollama access configured. Choose an installed model under Local AI in Setup.')
                chosen = sorted(matches,key=lambda r:r['name'] != configured.model)[0]
                value = dict(schema='megalodon-local-model-v2',model=chosen['name'],model_digest=configured.model_digest,compute_mode=configured.compute_mode,timeout_seconds=configured.timeout_seconds)
                self._paths()
                path = self.home/'.config/megalodon/qwen-profile.json'
                if os.path.lexists(path):
                    _regular_owned_file(path,maximum=1024)
                _atomic_write(path,json.dumps(value).encode(),0o600)
                self._load_qwen()
                result = status(self.settings.ai,probe=True)
                verified = result['inference_verified']
                self.model_telemetry.invalidate()
                message = ('The selected model generated a verified response; completed collector summaries can receive bounded advice.' if verified
                           else 'Local Ollama configured; model response is not verified yet ('+result['state']+'). Retry Verify selected model.')
                self.qwen_status.update(state='connected' if verified else 'ready',message=message,updated_at=now())
            elif action == 'suricata_configure':
                self._execute(['/usr/bin/pkexec','/bin/sh','-c',SURICATA_SCRIPT,'megalodon-suricata',request['interface']],90)
                message = 'Passive Suricata service configured for the selected interface; the HUD reads bounded recent EVE summaries while monitoring runs.'
            elif action == 'model_select':
                from .ai_provider import _admitted, model_choices, status, AIProviderError
                from .local_model_runtime import binding_failure
                candidate=replace(self.settings.ai,enabled=True,model=request['model'],model_digest=request['model_digest'],compute_mode=request['compute_mode'],timeout_seconds=request.get('timeout_seconds',self.settings.ai.timeout_seconds))
                unbound=binding_failure() is not None
                if unbound:
                    # Fresh tag identity before saving preferences; no show, ps or generation.
                    options=model_choices() if candidate.provider=='ollama' else model_choices(candidate)
                    match=next((row for row in options if row['name']==candidate.model),None)
                    if match is None:
                        raise AIProviderError('MODEL_MISSING')
                    if match['digest']!=candidate.model_digest:
                        raise AIProviderError('MODEL_MISMATCH')
                else:
                    _admitted(candidate)
                self._paths();path=self.home/'.config/megalodon/qwen-profile.json'
                if os.path.lexists(path):_regular_owned_file(path,maximum=1024)
                value=dict(schema='megalodon-local-model-v2',model=candidate.model,model_digest=candidate.model_digest,compute_mode=candidate.compute_mode,timeout_seconds=candidate.timeout_seconds)
                _atomic_write(path,json.dumps(value).encode(),0o600)
                self._load_qwen();self.model_telemetry.invalidate()
                if self._model_selection_state!='restored' or self.settings.ai!=candidate:
                    raise ValueError('The written model choice could not be restored. Review the private saved profile.')
                self._model_selection_state = 'saved'
                if unbound:
                    message='Saved model preference. Local AI execution remains paused pending model acceptance. No model was loaded and no prompt was sent.'
                    self.qwen_status.update(state='needs_setup',message=message,updated_at=now())
                else:
                    self.model_lifecycle.request()
                    result=status(self.settings.ai,probe=True)
                    message='Model selected. '+('Response verified; HUD analysis and collector advice now use this model.' if result['inference_verified'] else
                        'Selection saved; response verification failed ('+result['state']+'). Retry Verify selected model.')
            elif action in {'model_role_set','model_role_clear'}:
                from . import model_roles
                from .ai_provider import model_choices, AIProviderError
                from .local_model_runtime import binding_failure
                roles=dict(self._model_roles);name=model_roles.label(request['role'])
                if action=='model_role_set':
                    # Fresh list identity before saving; no show, ps, load or generation.
                    ai=self.settings.ai
                    options=model_choices() if ai.provider=='ollama' else model_choices(ai)
                    match=next((row for row in options if row['name']==request['model']),None)
                    if match is None:
                        raise AIProviderError('MODEL_MISSING')
                    if match['digest']!=request['model_digest']:
                        raise AIProviderError('MODEL_MISMATCH')
                    roles[request['role']]=dict(model=request['model'],model_digest=request['model_digest'])
                else:
                    roles.pop(request['role'],None)
                self._paths();path=self.home/'.config/megalodon'/model_roles.FILENAME
                if os.path.lexists(path):_regular_owned_file(path,maximum=model_roles.MAX_BYTES)
                _atomic_write(path,model_roles.encode(roles),0o600)
                self._load_roles()
                if (self._model_roles_state!='restored'
                        or self._model_roles!=model_roles.decode(model_roles.encode(roles))):
                    raise ValueError('The written role choice could not be restored. '
                                     'Review the private saved role file.')
                self._model_roles_state='saved'
                held=(' Roles stay off until local AI is accepted for this build.'
                      if binding_failure() is not None else '')
                message=('Saved model for '+name+'. No model was loaded and no prompt was sent.'+held
                         if action=='model_role_set' else name+' is off. No model is saved for this role.')
            elif action == 'model_test':
                message=self.model_test.run()
            elif action == 'startup_check':
                self.startup_policy.check()
                message='Startup settings refreshed. No service was started or changed.'
            elif action in {'startup_enable','startup_disable'}:
                message=self.startup_policy.login(action=='startup_enable')
            elif action == 'startup_services':
                message=self.startup_policy.enable_services(clamav_configured='clamav' in self._configured)
            elif action == 'model_refresh':
                from .local_model_runtime import binding_failure
                self.model_telemetry.refresh_installed_models()
                from .config import AI_RUNTIMES
                runtime=AI_RUNTIMES.get(self.settings.ai.provider,'Ollama')
                message=('Installed '+runtime+' list refreshed. No model was downloaded or loaded and no prompt was sent.'
                         if binding_failure() is not None else 'Refreshing installed Ollama models and current availability. No model was downloaded or loaded.'
                         if self.settings.ai.enabled else 'Installed local models refreshed by your request. No model was downloaded or loaded.')
            elif action == 'qwen_check':
                from .ai_provider import status
                result=status(self.settings.ai,probe=True);self.model_telemetry.invalidate()
                message='Selected model '+('accepted a bounded verification response.' if result['inference_verified'] else 'response verification failed ('+result['state']+').')
                if not result['inference_verified']:raise ValueError(message)
            elif action == 'tool_directory_set':
                saved = save_directory(self.home, request['tool_id'], request['directory'])
                message = ('Installation directory saved. Check this computer again; if background monitoring is enabled, retry background tools to use the new location.'
                           if request['tool_id'] in saved else
                           'Custom directory cleared. Automatic discovery will be used on the next check or tool start.')
            elif action == 'zeek_check':
                binary = zeek_binary(self.home)
                if binary is None:
                    raise ValueError('Zeek was not found in the selected directory, PATH or known install locations.')
                output = self._execute([binary, '--version'])
                name = output.strip().rsplit(b' version ', 1)
                match = re.fullmatch(rb'([0-9]+[.][0-9]+[.][0-9]+[a-zA-Z0-9.+_-]{0,48})', name[-1])
                if len(name) != 2 or name[0] not in (b'zeek', os.fsencode(binary)) or not match:
                    raise ValueError('Unexpected Zeek version output. Check the executable directory in Setup.')
                version = match.group(1).decode('ascii')
                self._paths()
                _owned_directory(self.root / 'zeek', private=True)
                message = f'Zeek {version} verified. Sampler folder ready. Enable or retry background monitoring to collect samples, then check Sensors.'
            elif action == 'suricata_check':
                self._paths()
                logs = self.root / 'suricata-check'
                _owned_directory(logs, private=True)
                self._execute(['suricata','-T','-c','/etc/suricata/suricata.yaml','-l',str(logs)],60)
                message = 'Installed Suricata configuration passed its native validation. Start support apps can start the configured service; HUD evidence intake is separate.'
            else:
                raise ValueError('Unsupported setup action.')
            self._tool(tool, result['state'] if action.startswith('suricata_rules_') else 'ready', message)
        except (OSError, ValueError, ConfigBusy, subprocess.SubprocessError) as exc:
            failed = True
            from .local_install import InstallError
            message = ('A private MEGALODON file or folder is unsafe; review its ownership and permissions.' if isinstance(exc, InstallError) else
                       str(exc)[:512] if isinstance(exc, (ValueError, ConfigBusy)) else 'This setup action could not complete. Check the installed tool and system authorization.')
            self._tool(tool, 'needs_setup', message)
        except Exception as exc:
            failed = True
            from .ai_provider import AIProviderError
            if isinstance(exc, AIProviderError):
                # Same operator wording the HUD shows for this provider state.
                from .model_telemetry import ERROR_STATES, MESSAGES
                message = MESSAGES.get(ERROR_STATES.get(exc.code), 'The local model check could not complete. Retry it from Setup.')
                self._tool(tool, 'needs_setup', message)
            else:
                message = 'Setup stopped unexpectedly. Completed settings are preserved; check the local service.'
                self._tool(tool, 'failed', message)
        finally:
            with self._lock:
                if action == 'clamav_self_check':
                    self._scanner_check = dict(scanner_result or dict(state='unavailable',message='The scanner check could not finish.'),
                                               run_id=self._scanner_check['run_id'], finished_at=now())
                self._job.update(state='failed' if failed else 'finished', message=message, finished_at=now())

    def close(self):
        self.zeek_session.close()
        self.notifications.close()
        self._scanner_stop.set()
        self.model_library.cancel()
        self.model_test.cancel()
        self.model_lifecycle.close()
        from .ai_provider import cancel_current
        cancel_current()
        if self._thread:self._thread.join(3)
        self.sensors.stop()
        self.background.stop()
        self.geography.close()

    def resume(self):
        execution_boundary.require_effects_allowed()
        self.notifications.start()
        self.model_lifecycle.start()
        if self._background_enabled:
            try:
                self._paths()
                self.background.start(valid_interface(self._settings['interface']))
                self.sensors.start(self._settings['interface'])
            except (OSError,ValueError):
                self._tool('background','needs_setup','Saved monitoring could not resume; review interface and private paths.')

    def live_snapshot(self):
        result=self.connections.snapshot(self.capture.snapshot(),self.background.snapshot())
        result['recording_mode']=self.evidence.recording_mode if self.evidence is not None else 'packet_metadata'
        return result

    def start_background_tools(self):
        """Shared startup action, with no desktop processes or caller commands."""
        execution_boundary.require_effects_allowed()
        with self._lock:
            if self._job['state']=='running':
                raise ConfigBusy('Configuration is already running.')
            if self.background.snapshot()['enabled'] and self.background.snapshot()['state']!='failed':
                if self.sensors.snapshot().get('zeek',{}).get('state') in {'error', 'needs_setup', 'stopped'}:
                    self.sensors.stop()
                    self.sensors.start(self._settings['interface'])
                return self.capture.snapshot()
            self._cancel_capture_start = False
            self._job.update(state='running',action='background_start',started_at=now(),finished_at=None)
        self._work(dict(action='background_start',interface=self._settings['interface']))
        if self._job['state']=='failed':
            raise ValueError(self._job['message'])
        return self.capture.snapshot()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Configure local MEGALODON support apps through the running HUD')
    parser.add_argument('action', nargs='?', choices=['status',*(a for a in ACTION_FIELDS if a not in {'zeek_start', 'zeek_stop'})], default='status')
    parser.add_argument('--interface')
    parser.add_argument('--enabled', action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument('--home-net')
    parser.add_argument('--generation')
    parser.add_argument('--tool-id', choices=sorted(EXECUTABLES))
    parser.add_argument('--directory')
    parser.add_argument('--nmap-target')
    parser.add_argument('--scan-folder', choices=['Downloads','Documents'])
    parser.add_argument('--model')
    parser.add_argument('--role', choices=['explain','long_read','search'])
    parser.add_argument('--model-digest')
    from .model_library import CATALOG
    parser.add_argument('--catalog-id', choices=[entry.id for entry in CATALOG])
    parser.add_argument('--compute-mode', choices=['cpu','auto'],default='cpu')
    parser.add_argument('--timeout-seconds',type=int)
    parser.add_argument('--config', type=Path)
    args = parser.parse_args(argv)
    from .config import load_settings
    from .dashboard import loopback_host
    try:
        path = args.config or Path.home()/'.config/megalodon/settings.toml'
        settings = load_settings(path)
        host = loopback_host(settings.dashboard.host)
        origin = f'http://{host}:{settings.dashboard.port}'
        def call(method='GET', value=None, token=None):
            connection = HTTPConnection(host,settings.dashboard.port,timeout=5)
            headers = {'X-Megalodon-Check':'1'}
            if method == 'POST':
                headers.update({'Origin':origin,'Content-Type':'application/json','X-Megalodon-Config-Token':token})
            try:
                connection.request(method,'/api/support-config',body=json.dumps(value) if value else None,headers=headers)
                response = connection.getresponse()
                raw = response.read(65537)
                if len(raw)>65536 or response.status not in (200,202):
                    raise ValueError('Open the local HUD and check setup status (or use its button if sign-in is enabled).')
                data = json.loads(raw)
                if data.get('schema') != SCHEMA:
                    raise ValueError('Update the local HUD before configuring apps.')
                return data
            finally:
                connection.close()
        value = call()
        if args.action != 'status':
            body = {'action':args.action}
            for field in ACTION_FIELDS[args.action]:
                body[field] = getattr(args, field)
            if args.timeout_seconds is not None:
                body['timeout_seconds']=args.timeout_seconds
            validate_action(body)
            value = call('POST',body,value['token'])
            deadline = time.monotonic()+1925
            print('Applying setup. A system authorization prompt may appear.',flush=True)
            while value['job']['state'] == 'running' and time.monotonic()<deadline:
                time.sleep(.5)
                value = call()
        print(value['job']['message'])
        print('HUD capture:',value['capture']['state'],'—',value['capture']['accepted'],'accepted metadata rows')
        for item in value['tools']:
            print(f"- {item['name']}: {item['message']}")
        return 1 if value['job']['state'] in {'failed','running'} else 0
    except (OSError, ValueError, TypeError) as exc:
        print('Support configuration unavailable:',str(exc))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
