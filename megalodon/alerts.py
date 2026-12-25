"""Opt-in alerts for committed findings: webhooks, syslog and the local desktop.

Findings are forwarded only after their audit bundle is saved, from background
threads, so delivery never delays or fails packet processing. Each destination
has its own bounded queue, rate limit and retry budget: a dead SIEM does not
hold back a phone push. Webhook URLs and tokens are read from owner-private
files and never logged. Payloads carry rule, severity, time and (by default)
the two addresses; the finding message, which can name a domain, is sent only
with ``detail = "full"``. An alert is a notice, not evidence and not authority:
the saved finding in the local store stays the record.

A desktop destination shows a pop-up in one user's own desktop session through
``notify-send``: only the rule, its severity and the sensor's name, never the
message or addresses. Run as root, it names that user and the helper runs as
them, with no other groups, on their own session bus.
"""
from __future__ import annotations

import atexit
from collections import deque
from dataclasses import MISSING, dataclass, field
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import stat
import subprocess
import sys
from threading import Condition, Lock, RLock, Thread
import time
import urllib.error
import urllib.parse
import urllib.request

from . import alert_delivery, rule_catalog

SCHEMA = 'megalodon-alert-v1'
SEVERITIES = ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
DETAILS = ('minimal', 'standard', 'full')
KINDS = ('webhook', 'syslog', 'desktop')
FORMATS = ('json', 'slack', 'discord', 'ntfy')
PROTOCOLS = ('udp', 'tcp')
FACILITIES = {f'local{i}': 16 + i for i in range(8)} | {'user': 1, 'daemon': 3, 'auth': 4, 'security': 4}
NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,31}')
HOST = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?')
ZONE = re.compile(r'[A-Za-z0-9_.-]{1,15}')
MAX_DESTINATIONS = 8
MAX_QUEUE = 256
MAX_SECRET_BYTES = 4096
# IPv6 forms that carry an IPv4 host reached over the internet: Teredo and 6to4.
_TUNNELLED = (ipaddress.ip_network('2001::/32'), ipaddress.ip_network('2002::/16'))
TIMEOUT_SECONDS = 5
RETRY_DELAYS = (0, 2, 8)
# A finding a destination refused is held in memory and sent again while the process runs: first after a minute, then
# at growing intervals up to five, and at once when that destination takes another. It is given up after a day.
RESEND_SECONDS, MAX_RESEND_SECONDS = 60, 300
MAX_HOLD_SECONDS = 86400
# How long a check waits to learn whether its alert was accepted: every attempt at one destination, each running
# into its timeout, and a little over.
SETTLE_SECONDS = sum(RETRY_DELAYS) + len(RETRY_DELAYS) * TIMEOUT_SECONDS + 5
SYSLOG_PRIORITY = {'CRITICAL': 2, 'HIGH': 3, 'MEDIUM': 4, 'LOW': 5}
NTFY_PRIORITY = {'CRITICAL': '5', 'HIGH': '4', 'MEDIUM': '3', 'LOW': '2'}
# 32473 is the IANA example enterprise number (RFC 5612), used for structured data.
SD_ID = 'megalodon@32473'
# A fixed helper, never one found on PATH or named in settings; a fixed runtime folder per user.
NOTIFY_SEND = '/usr/bin/notify-send'
RUN_USER = '/run/user'
USER = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
RULE = re.compile(r'[A-Z][A-Z0-9_]{0,63}')
# Not a finding: an assistant's request that waits for the owner (`megalodon guardian`).
GUARDIAN_RULE = 'GUARDIAN_REQUEST'
_WAITING = re.compile(r'[0-9]{1,3} requests? waiting for your answer, until [0-9]{2}:[0-9]{2} UTC')
PROBE_MESSAGE = 'MEGALODON alert test. No finding occurred.'

log = logging.getLogger('megalodon.alerts')


class AlertConfigError(ValueError):
    pass


class NoDesktopSession(OSError):
    """The desktop user has no session bus now: logged out, or never logged in since boot."""


class DesktopHelperFailed(OSError):
    """notify-send ran and did not succeed, or did not finish in time."""


def _syslog_host(host):
    """A host name, an IPv4 address or an IPv6 address (`2001:db8::5`, `fe80::1%eth0`), written bare as the
    address lookup takes it. A zone is an interface name: up to 15 letters, digits, dots, dashes or underscores."""
    if HOST.fullmatch(host):
        return True
    address, _, zone = host.partition('%')
    if '%' in host and not ZONE.fullmatch(zone):
        return False
    try:
        ipaddress.IPv6Address(address)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class AlertDestination:
    name: str
    kind: str
    format: str = 'json'
    url_file: str = ''
    token_file: str = ''
    host: str = ''
    port: int = 514
    protocol: str = 'udp'
    facility: str = 'local0'
    user: str = ''      # desktop only: whose session shows it; required when run as root

    def __post_init__(self):
        if type(self.name) is not str or not NAME.fullmatch(self.name):
            raise AlertConfigError('alert destination names use a-z, 0-9, dash or underscore (max 32)')
        if self.kind not in KINDS:
            raise AlertConfigError(f'alert destination {self.name}: kind must be webhook, syslog or desktop')
        if self.kind != 'desktop' and self.user:
            raise AlertConfigError(f'alert destination {self.name}: user is a desktop setting')
        if self.kind == 'desktop':
            if self.user and not USER.fullmatch(self.user):
                raise AlertConfigError(f'alert destination {self.name}: user must be a login name')
        elif self.kind == 'webhook':
            if self.format not in FORMATS:
                raise AlertConfigError(f'alert destination {self.name}: format must be one of {", ".join(FORMATS)}')
            if type(self.url_file) is not str or not self.url_file:
                raise AlertConfigError(f'alert destination {self.name}: a webhook needs url_file '
                                       '(an owner-private file holding the URL)')
        else:
            if type(self.host) is not str or not _syslog_host(self.host):
                raise AlertConfigError(f'alert destination {self.name}: syslog needs a host name or address')
            if type(self.port) is not int or not 1 <= self.port <= 65535:
                raise AlertConfigError(f'alert destination {self.name}: port must be 1-65535')
            if self.protocol not in PROTOCOLS or self.facility not in FACILITIES:
                raise AlertConfigError(f'alert destination {self.name}: protocol must be udp or tcp '
                                       'and facility a syslog facility such as local0')


@dataclass(frozen=True)
class AlertSettings:
    enabled: bool = False
    min_severity: str = 'HIGH'
    detail: str = 'standard'
    sensor_name: str = ''
    max_per_minute: int = 10
    destinations: tuple[AlertDestination, ...] = field(default_factory=tuple)

    def __post_init__(self):
        if self.min_severity not in SEVERITIES:
            raise AlertConfigError('alerts.min_severity must be LOW, MEDIUM, HIGH or CRITICAL')
        if self.detail not in DETAILS:
            raise AlertConfigError('alerts.detail must be minimal, standard or full')
        if type(self.max_per_minute) is not int or not 1 <= self.max_per_minute <= 120:
            raise AlertConfigError('alerts.max_per_minute must be 1-120')
        if self.sensor_name and not HOST.fullmatch(self.sensor_name):
            raise AlertConfigError('alerts.sensor_name must be a host-name-like label')
        if len(self.destinations) > MAX_DESTINATIONS:
            raise AlertConfigError(f'alerts allows at most {MAX_DESTINATIONS} destinations')
        names = [d.name for d in self.destinations]
        if len(set(names)) != len(names):
            raise AlertConfigError('alert destination names must be unique')
        if self.enabled and not self.destinations:
            raise AlertConfigError('alerts.enabled needs at least one [[alerts.destination]]')


SETTINGS = frozenset({'enabled', 'min_severity', 'detail', 'sensor_name', 'max_per_minute', 'destination'})


def parse_settings(raw):
    """Typed [alerts] table; unknown keys refuse rather than being ignored."""
    if type(raw) is not dict:
        raise AlertConfigError('alerts must be a TOML table')
    if set(raw) - SETTINGS:
        raise AlertConfigError('alerts contains unsupported settings: ' + ', '.join(sorted(set(raw) - SETTINGS)))
    items = raw.get('destination', [])
    if type(items) is not list or not all(type(item) is dict for item in items):
        raise AlertConfigError('alerts.destination must be an array of tables ([[alerts.destination]])')
    fields_ = set(AlertDestination.__dataclass_fields__)
    required = {name for name, field in AlertDestination.__dataclass_fields__.items()
                if field.default is MISSING and field.default_factory is MISSING}
    destinations = []
    for item in items:
        if set(item) - fields_:
            raise AlertConfigError('alerts.destination contains unsupported settings: '
                                   + ', '.join(sorted(set(item) - fields_)))
        if required - set(item):
            raise AlertConfigError('alerts.destination needs ' + ', '.join(sorted(required - set(item))))
        for key, value in item.items():
            # Each setting is text but the port, a whole number: a list or table where text belongs is refused here,
            # not left to fail as a TypeError further on.
            if type(value) is not (int if key == 'port' else str):
                raise AlertConfigError(f'alerts.destination.{key} has the wrong type')
        if item.get('kind') == 'desktop' and set(item) - {'name', 'kind', 'user'}:
            raise AlertConfigError('a desktop alert destination takes only name, kind and user, not '
                                   + ', '.join(sorted(set(item) - {'name', 'kind', 'user'})))
        destinations.append(AlertDestination(**item))
    enabled = raw.get('enabled', False)
    if type(enabled) is not bool:
        raise AlertConfigError('alerts.enabled must be true or false')
    severity, detail, sensor = (raw.get('min_severity', 'HIGH'), raw.get('detail', 'standard'),
                                raw.get('sensor_name', ''))
    if not all(type(v) is str for v in (severity, detail, sensor)):
        raise AlertConfigError('alerts.min_severity, detail and sensor_name must be strings')
    return AlertSettings(enabled=enabled, min_severity=severity.upper(), detail=detail, sensor_name=sensor,
                         max_per_minute=raw.get('max_per_minute', 10), destinations=tuple(destinations))


def read_secret(path, what='alert secret file'):
    """One line from an owner-private regular file; never a link, FIFO or shared file. `what` names the file in
    errors: the same reader takes heartbeat and command log keys, which are not alert secrets."""
    path = os.path.expanduser(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise AlertConfigError(f'{what} {path} cannot be opened ({exc.strerror})') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AlertConfigError(f'{what} {path} is not a regular file')
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise AlertConfigError(f'{what} {path} must be owned by you with mode 600')
        data = os.read(fd, MAX_SECRET_BYTES + 1)
    finally:
        os.close(fd)
    try:
        lines = [line.strip() for line in data.decode('utf-8').splitlines() if line.strip()]
    except UnicodeDecodeError:
        raise AlertConfigError(f'{what} {path} is not UTF-8 text') from None
    if len(data) > MAX_SECRET_BYTES or len(lines) != 1 or any(ord(c) < 33 or ord(c) == 127 for c in lines[0]):
        raise AlertConfigError(f'{what} {path} must hold exactly one line with no spaces')
    return lines[0]


def check_url(url, name):
    """HTTPS anywhere; plain HTTP only to a literal loopback or private address."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        # Such as http://[ : refused like any other unusable URL, not a traceback.
        raise AlertConfigError(f'alert destination {name}: the URL cannot be read') from None
    if parts.username or parts.password or not parts.hostname:
        raise AlertConfigError(f'alert destination {name}: the URL must have a host and no user:password part')
    if parts.scheme == 'https':
        return url
    if parts.scheme == 'http':
        try:
            address = ipaddress.ip_address(parts.hostname)
        except ValueError:
            address = None
        if address is not None and address.version == 6 and address.ipv4_mapped:
            # [::ffff:a.b.c.d] reaches a.b.c.d, so it follows that address's rule. Python versions differ on
            # how they class a mapped address: some call ::ffff:169.254.1.1 private and not link-local.
            address = address.ipv4_mapped
        if address is not None and address.version == 6 and any(address in net for net in _TUNNELLED):
            address = None      # is_private is true for these, yet a packet to one crosses the internet
        if address is not None and (address.is_loopback or address.is_private) and not address.is_link_local:
            return url
    raise AlertConfigError(f'alert destination {name}: use https, or http only to a literal private or loopback address')


# ---------------------------------------------------------------- payloads

@dataclass(frozen=True)
class HostNotice:
    """A host-side finding (no address pair), e.g. from the ransomware watch."""
    rule_id: str
    severity: str
    detected_at: datetime
    message: str
    attack: tuple[str, ...] = ()
    summary: str = ''
    # A SHA-256 the receiver must see whatever the detail level, e.g. an evidence manifest's.
    digest: str = ''
    src_ip: None = None
    dst_ip: None = None


def _sendable(text):
    """`text` as every format can send it. A file name that is not UTF-8 holds its odd bytes as surrogates, which
    UTF-8 cannot encode: ntfy and syslog refused the whole alert, and JSON sent a lone surrogate escape. Each such
    byte is shown as \\xNN instead, and any other lone surrogate as \\uNNNN, one character at a time, so text that
    holds both kinds still shows each byte as \\xNN."""
    return _SURROGATE.sub(_escaped, text)


_SURROGATE = re.compile('[\ud800-\udfff]')


def _escaped(match):
    code = ord(match.group())
    return f'\\x{code - 0xdc00:02x}' if 0xdc80 <= code <= 0xdcff else f'\\u{code:04x}'


def record(detection, detail='standard', sensor='', suppressed=0):
    rule = rule_catalog.BY_ID.get(detection.rule_id)
    attack = list(rule.attack) if rule else list(getattr(detection, 'attack', ()))
    summary = rule.summary if rule else getattr(detection, 'summary', '')
    value = dict(schema=SCHEMA, sensor=sensor or socket.gethostname()[:253] or 'megalodon',
                 rule_id=detection.rule_id, severity=detection.severity,
                 detected_at=detection.detected_at.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                 attack=attack, summary=summary, suppressed_before=suppressed)
    if detail in ('standard', 'full') and detection.src_ip is not None:
        value.update(src_ip=detection.src_ip, dst_ip=detection.dst_ip)
    if detail == 'full':
        value['message'] = _sendable(detection.message)
    digest = getattr(detection, 'digest', '')
    if isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest):
        value['digest'] = digest
    return value


def _asks(value):
    """What to say of an assistant's request, or None for a finding. A finding that another tool named like this is
    one too: only the exact sentence counts."""
    if value['rule_id'] != GUARDIAN_RULE or not _WAITING.fullmatch(value.get('summary', '')):
        return None
    return (f"{value['summary']}. Read what it would do before you answer: Findings in the HUD, or megalodon guardian "
            'status in a terminal')


def text(value):
    asks = _asks(value)
    if asks:
        return f"MEGALODON on {value['sensor']}: an assistant is asking. {asks}."
    line = f"MEGALODON {value['severity']} {value['rule_id']} on {value['sensor']} at {value['detected_at']}"
    if 'src_ip' in value:
        line += f": {value['src_ip']} -> {value['dst_ip']}"
    if 'message' in value:
        line += f". {value['message']}"
    if 'digest' in value:
        line += f". SHA-256 {value['digest']}"
    if value['suppressed_before']:
        line += f" (+{value['suppressed_before']} earlier findings not sent: rate limit or full queue)"
    return line + '. Review the evidence in the MEGALODON HUD.'


def webhook_request(destination, url, token, value):
    """(body, headers) for one webhook format. Mentions and markup are neutralized."""
    headers = {'User-Agent': 'MEGALODON-alerts/1'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    line = text(value)
    if destination.format == 'json':
        body, headers['Content-Type'] = json.dumps(value, separators=(',', ':')), 'application/json'
    elif destination.format == 'slack':
        safe = line.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        body, headers['Content-Type'] = json.dumps({'text': safe}), 'application/json'
    elif destination.format == 'discord':
        body = json.dumps({'content': line[:2000], 'allowed_mentions': {'parse': []}})
        headers['Content-Type'] = 'application/json'
    else:  # ntfy: plain text body, metadata in headers
        body, headers['Content-Type'] = line, 'text/plain; charset=utf-8'
        headers.update(Title=f"MEGALODON {value['severity']} {value['rule_id']}",
                       Priority=NTFY_PRIORITY[value['severity']], Tags='warning')
    return body.encode('utf-8'), headers


def syslog_message(destination, value, now=None):
    """RFC 5424 with structured data; plain ASCII values, escaped per the RFC."""
    pri = FACILITIES[destination.facility] * 8 + SYSLOG_PRIORITY[value['severity']]
    stamp = (now or datetime.now(timezone.utc)).strftime('%Y-%m-%dT%H:%M:%SZ')
    host = re.sub(r'[^!-~]', '-', value['sensor'])[:255] or '-'

    def param(v):
        return str(v).replace('\\', '\\\\').replace('"', '\\"').replace(']', '\\]')
    params = [('rule', value['rule_id']), ('severity', value['severity']), ('detected', value['detected_at'])]
    params += [(k, value[k]) for k in ('src_ip', 'dst_ip', 'digest') if k in value]
    if value['suppressed_before']:
        params.append(('suppressed', value['suppressed_before']))
    data = f'[{SD_ID} ' + ' '.join(f'{k}="{param(v)}"' for k, v in params) + ']'
    return f'<{pri}>1 {stamp} {host} megalodon - {value["rule_id"]} {data} {text(value)}'.encode('utf-8')


# ---------------------------------------------------------------- transports

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # A redirect is a failure: the URL could otherwise move a secret.


def post(url, body, headers, timeout=TIMEOUT_SECONDS):
    """Use the HTTP status, then close without waiting for the unused response body."""
    request = urllib.request.Request(url, data=body, headers=headers, method='POST')
    opener = urllib.request.build_opener(_NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        if not 200 <= response.status < 300:
            raise OSError(f'HTTP {response.status}')


def send_syslog(destination, message, timeout=TIMEOUT_SECONDS):
    family = socket.SOCK_DGRAM if destination.protocol == 'udp' else socket.SOCK_STREAM
    infos = socket.getaddrinfo(destination.host, destination.port, type=family)
    error = None
    for af, kind, proto, _, address in infos:
        try:
            with socket.socket(af, kind, proto) as sock:
                sock.settimeout(timeout)
                if destination.protocol == 'udp':
                    sock.sendto(message[:2048], address)
                else:
                    # RFC 6587 octet counting, so a message never splits on newlines.
                    sock.connect(address)
                    sock.sendall(str(len(message)).encode() + b' ' + message)
            return
        except OSError as exc:
            error = exc
    raise error or OSError('no address')


def desktop_target(destination, euid=None):
    """(uid, gid, switch) of the one session a desktop destination shows in, checked as the channel starts:
    a job given --alert then refuses at once, as for a missing webhook secret file, not on its first finding.
    Run as root, the destination names its user and the helper runs as them; otherwise it is the caller's own."""
    name = destination.name
    if sys.platform != 'linux':
        raise AlertConfigError(f'alert destination {name}: desktop alerts need Linux')
    try:
        info = os.stat(NOTIFY_SEND)
    except OSError:
        info = None
    if info is None or not stat.S_ISREG(info.st_mode) or not os.access(NOTIFY_SEND, os.X_OK):
        raise AlertConfigError(f'alert destination {name}: desktop alerts need {NOTIFY_SEND} (package libnotify-bin)')
    import pwd      # POSIX only: imported here, past the Linux check, so the module still imports on Windows
    euid = os.geteuid() if euid is None else euid
    if euid == 0:
        if not destination.user:
            raise AlertConfigError(f'alert destination {name}: as root, a desktop destination names the user whose '
                                   'desktop shows it (user = "login name")')
        try:
            entry = pwd.getpwnam(destination.user)
        except KeyError:
            raise AlertConfigError(f'alert destination {name}: there is no user {destination.user}') from None
        if entry.pw_uid == 0:
            raise AlertConfigError(f'alert destination {name}: the desktop user cannot be root')
        return entry.pw_uid, entry.pw_gid, True
    if destination.user:
        try:
            own = pwd.getpwuid(euid).pw_name
        except KeyError:
            own = None
        if destination.user != own:
            raise AlertConfigError(f'alert destination {name}: only root can show alerts on another user\'s desktop')
    return euid, os.getegid(), False


def desktop_notice(value, probe=False):
    """(title, body, urgency) of a desktop alert: the rule, its severity and the sensor's name, each from a closed
    set or checked to be a plain label. Never the message, addresses or other text a finding carries, which a
    desktop could show to anyone at the screen and keep in its notification history."""
    if probe:
        return 'MEGALODON alert test', 'A test from MEGALODON alerts test. No finding occurred.', 'low'
    severity = value['severity'] if value['severity'] in SEVERITIES else 'HIGH'
    rule = value['rule_id'] if isinstance(value['rule_id'], str) and RULE.fullmatch(value['rule_id']) else 'FINDING'
    sensor = value['sensor'] if isinstance(value['sensor'], str) and HOST.fullmatch(value['sensor']) else 'this computer'
    body = f'A new {severity} finding on {sensor}. Open MEGALODON (the HUD, or timeline list) to review it.'
    asks = _asks(value)
    if asks:
        return 'MEGALODON: an assistant is asking', f'On {sensor}: {asks}.', 'critical'
    suppressed = value.get('suppressed_before')
    if type(suppressed) is int and suppressed > 0:
        body += f' {suppressed} earlier findings were not shown (rate limit or full queue).'
    return f'MEGALODON {severity} {rule}', body, 'critical' if severity == 'CRITICAL' else 'normal'


def send_desktop(target, notice, *, runner=None, timeout=TIMEOUT_SECONDS):
    """Show one notice on the user's own session bus, through the fixed helper with a fixed environment."""
    uid, gid, switch = target
    runtime = f'{RUN_USER}/{uid}'
    bus = f'{runtime}/bus'
    try:
        info = os.lstat(bus)
    except OSError:
        info = None
    # Their own bus: a socket the user owns, not a link or a file another account placed there.
    if info is None or not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
        raise NoDesktopSession('the desktop user has no session bus now')
    title, body, urgency = notice
    argv = [NOTIFY_SEND, '--app-name=MEGALODON', f'--urgency={urgency}', '--expire-time=10000', '--', title, body]
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'XDG_RUNTIME_DIR': runtime,
           'DBUS_SESSION_BUS_ADDRESS': f'unix:path={bus}'}
    # As root: the helper runs as the desktop user alone, with none of root's groups.
    switched = dict(user=uid, group=gid, extra_groups=[]) if switch else {}
    try:
        result = (runner or subprocess.run)(argv, env=env, cwd='/', stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, close_fds=True, timeout=timeout, check=False, **switched)
    except subprocess.TimeoutExpired:
        raise DesktopHelperFailed('notify-send did not finish in time') from None
    except subprocess.SubprocessError:
        raise DesktopHelperFailed('notify-send could not be run') from None
    if result.returncode != 0:
        raise DesktopHelperFailed(f'notify-send exited {result.returncode}')


_CRITICAL = SEVERITIES.index('CRITICAL')


def _rank(detection):
    # A severity of another name counts as HIGH, as it does in a desktop notice.
    return SEVERITIES.index(detection.severity if detection.severity in SEVERITIES else 'HIGH')


class Channel:
    """One destination: its bounded queue, rate limit, retries and counters."""

    def __init__(self, destination, settings, *, transport=None, clock=time.monotonic, sleep=time.sleep):
        self.destination, self.settings = destination, settings
        self.recorded = transport is None       # another transport says nothing about the real destination
        self.url = self.token = self.target = None
        if destination.kind == 'webhook':
            self.url = check_url(read_secret(destination.url_file), destination.name)
            self.token = read_secret(destination.token_file) if destination.token_file else None
        elif destination.kind == 'desktop':
            self.target = desktop_target(destination)
        self.transport = transport or self._send
        self.clock, self.sleep = clock, sleep
        self.queue = deque()
        lock = RLock()
        self.condition = Condition(lock)    # work for the sending thread
        self.idle = Condition(lock)         # that work is done
        self.sending = None
        self.held = deque()                 # (finding, when it was first refused), oldest first
        self.resend_at, self.resend_delay = 0.0, RESEND_SECONDS
        # The latest notices this destination took, and those it did not: a check that ends after its alert asks
        # whether anyone was told. Bounded, as a watch runs for months.
        self.accepted, self.refused = deque(maxlen=MAX_QUEUE), deque(maxlen=MAX_QUEUE)
        self.closed = False
        self.tokens, self.refilled = float(settings.max_per_minute), clock()
        self.suppressed = 0
        self.stats = dict(sent=0, failed=0, dropped=0, rate_limited=0, last_error=None)
        self.thread = None

    def _send(self, value):
        if self.destination.kind == 'webhook':
            body, headers = webhook_request(self.destination, self.url, self.token, value)
            post(self.url, body, headers)
        elif self.destination.kind == 'desktop':
            send_desktop(self.target, desktop_notice(value, value.get('test') is True))
        else:
            send_syslog(self.destination, syslog_message(self.destination, value))

    def start(self):
        self.thread = Thread(target=self._run, name=f'megalodon-alerts-{self.destination.name}', daemon=True)
        self.thread.start()

    def offer(self, detection):
        with self.condition:
            if self.closed:
                return
            if len(self.queue) >= MAX_QUEUE:
                self.stats['dropped'] += 1
                self.suppressed += 1
                least = min(self.queue, key=_rank)      # the oldest of the least severe
                if _rank(least) >= _rank(detection):
                    return
                self.queue.remove(least)
            self.queue.append(detection)
            self.condition.notify()

    def _kept_for_worse(self, detection):
        """Sends this finding must leave in the rate limit for more severe ones, so that a flood of lesser findings,
        which anyone who can reach this machine can cause, never uses up the alert that matters: a quarter of the
        limit below CRITICAL and half of it below HIGH, rounded down."""
        limit, rank = self.settings.max_per_minute, _rank(detection)
        return 0 if rank >= _CRITICAL else limit // 4 if rank == _CRITICAL - 1 else limit // 2

    def _allow(self, spare=0):
        """Take one send from the rate limit, if that leaves `spare` for others."""
        now = self.clock()
        rate = self.settings.max_per_minute / 60
        self.tokens = min(float(self.settings.max_per_minute), self.tokens + (now - self.refilled) * rate)
        self.refilled = now
        if self.tokens >= 1 + spare:
            self.tokens -= 1
            return True
        return False

    def _count(self, **changes):
        # offer() runs on the capture thread; every counter change shares its lock.
        with self.condition:
            for name, amount in changes.items():
                if name == 'suppressed':
                    self.suppressed += amount
                else:
                    self.stats[name] += amount

    def deliver(self, detection, *, test=False, delays=None, hold=False):
        """Send one finding now, with retries; True when the destination accepted it. test marks the probe of
        `alerts test` only, never a finding: a desktop shows it as a test. hold: the caller keeps a refused finding
        to send again, so it is not yet one the next alert reports as missed."""
        with self.condition:
            reported = self.suppressed
        value = record(detection, self.settings.detail, self.settings.sensor_name, reported)
        if test is True and self.destination.kind == 'desktop':
            value['test'] = True    # said so on the screen; the other kinds keep their payloads
        for delay in RETRY_DELAYS if delays is None else delays:
            if delay:
                self.sleep(delay)
            try:
                self.transport(value)
            except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException) as exc:
                # Only the error class: messages can echo the URL and its token. A reply that is not HTTP (a bad
                # status line, a body cut short) is an HTTPException, not an OSError: uncaught, it would end this
                # destination's thread, and every later finding would wait in its queue unsent.
                self.stats['last_error'] = type(exc).__name__
                continue
            # Clear only what this alert reported; drops counted meanwhile stay for the next one.
            self._count(sent=1, suppressed=-reported)
            self._record(True)
            return True
        self._count(failed=1, suppressed=0 if hold else 1)
        log.warning('alert destination %s did not accept a finding (%s)', self.destination.name,
                    self.stats['last_error'])
        self._record(False)
        return False

    def _record(self, accepted):
        """Keep the outcome for `megalodon report`. An outcome that cannot be kept never stops an alert."""
        if not self.recorded:
            return
        try:
            alert_delivery.keep(self.destination.name, self.destination.kind, accepted,
                                None if accepted else self.stats['last_error'])
        except (OSError, ValueError, RuntimeError) as exc:
            log.debug('the outcome of an alert was not kept (%s)', type(exc).__name__)

    def _due(self):
        return bool(self.held) and not self.closed and self.clock() >= self.resend_at

    def _run(self):
        while True:
            with self.condition:
                while not self.queue and not self.closed and not self._due():
                    self.condition.wait(max(0, self.resend_at - self.clock()) if self.held else None)
                if self.queue:                  # new findings first
                    self.sending, since = self.queue.popleft(), None
                elif self.closed:
                    if self.held:
                        log.warning('alert destination %s: %d findings it did not accept were not sent again before '
                                    'the end', self.destination.name, len(self.held))
                    return
                else:
                    self.sending, since = self.held.popleft()
            try:
                self._send_new(self.sending) if since is None else self._send_held(self.sending, since)
            finally:
                with self.condition:
                    self.sending = None
                    self.idle.notify_all()

    def _send_new(self, detection):
        if not self._allow(spare=self._kept_for_worse(detection)):
            self._count(rate_limited=1, suppressed=1)
            return
        # One attempt while others are held: the destination is likely still down, and this one is held too if so.
        accepted = self.deliver(detection, delays=RETRY_DELAYS[:1] if self.held else None, hold=True)
        with self.condition:
            if accepted:
                self.accepted.append(detection)
                self.resend_at, self.resend_delay = self.clock(), RESEND_SECONDS
                return
            self.refused.append(detection)
            if not self.held:
                self.resend_at, self.resend_delay = self.clock() + RESEND_SECONDS, RESEND_SECONDS
            self.held.append((detection, self.clock()))
            if len(self.held) > MAX_QUEUE:
                self.held.remove(min(self.held, key=lambda held: _rank(held[0])))   # the oldest of the least severe
                self.stats['dropped'] += 1
                self.suppressed += 1

    def _send_held(self, detection, since):
        """Send one held finding again. Half the rate limit stays free for new ones."""
        if self.clock() - since >= MAX_HOLD_SECONDS:        # before anything else: never sent late, or kept on
            self._count(dropped=1, suppressed=1)
            return
        limit = self.settings.max_per_minute
        if not self._allow(spare=(limit - 1) / 2):
            with self.condition:
                self.held.appendleft((detection, since))
                self.resend_at = self.clock() + 60 / limit
            return
        accepted = self.deliver(detection, delays=RETRY_DELAYS[:1], hold=True)
        with self.condition:
            if accepted:
                self.accepted.append(detection)
                self.resend_at, self.resend_delay = self.clock(), RESEND_SECONDS
                return
            # To the back: one finding a destination never accepts does not hold up the rest.
            self.held.append((detection, since))
            self.resend_delay = min(MAX_RESEND_SECONDS, self.resend_delay * 2)
            self.resend_at = self.clock() + self.resend_delay

    def outcome(self, timeout):
        """(accepted, not accepted) of the latest notices, once the queue is empty or the time is up. What is
        still waiting then is not accepted. One the rate limit held back on purpose is in neither."""
        with self.condition:
            self.idle.wait_for(lambda: not self.queue and self.sending is None and not self._due(), timeout)
            waiting = ([] if self.sending is None else [self.sending]) + list(self.queue)
            return list(self.accepted), list(self.refused) + waiting

    def close(self, timeout):
        with self.condition:
            self.closed = True
            self.condition.notify_all()
        if self.thread is not None:
            self.thread.join(timeout)


class AlertDispatcher:
    def __init__(self, settings, *, transport=None, start=True, clock=time.monotonic, sleep=time.sleep):
        self.settings = settings
        self.channels = [Channel(d, settings, transport=transport, clock=clock, sleep=sleep)
                         for d in settings.destinations]
        self.minimum = SEVERITIES.index(settings.min_severity)
        if start:
            for channel in self.channels:
                channel.start()

    def submit(self, detections, *, any_severity=False):
        """Queue committed findings at or above the minimum severity; never blocks or raises.
        any_severity is for a notice the operator asked for by name, such as an evidence digest."""
        for detection in detections:
            if not any_severity and SEVERITIES.index(detection.severity) < self.minimum:
                continue
            for channel in self.channels:
                channel.offer(detection)

    def snapshot(self):
        return {c.destination.name: dict(kind=c.destination.kind, queued=len(c.queue), held=len(c.held), **c.stats)
                for c in self.channels}

    def untold(self, timeout=SETTLE_SECONDS):
        """The latest notices that no destination accepted, after waiting for those still being sent. One that
        any destination accepted has reached someone; the destination that missed it is logged and counted."""
        deadline = time.monotonic() + timeout
        outcomes = [c.outcome(max(0, deadline - time.monotonic())) for c in self.channels]
        told = {id(notice) for accepted, _ in outcomes for notice in accepted}
        missed = {id(notice): notice for _, refused in outcomes for notice in refused}
        return [notice for key, notice in missed.items() if key not in told]

    def close(self, timeout=10):
        deadline = time.monotonic() + timeout
        for channel in self.channels:
            channel.close(max(0, deadline - time.monotonic()))


_shared, _shared_lock = {}, Lock()


def dispatcher_for(settings):
    """One process-wide dispatcher per alert configuration, so repeated HUD
    capture runs share rate limits and threads. Refuses startup when a
    configured secret file is missing or unsafe."""
    if not settings.enabled:
        return None
    with _shared_lock:
        if settings not in _shared:
            _shared[settings] = AlertDispatcher(settings)
        return _shared[settings]


def untold(timeout=SETTLE_SECONDS):
    """What this process sent that no destination accepted: for a command that sends and ends."""
    with _shared_lock:
        dispatchers = list(_shared.values())
    deadline = time.monotonic() + timeout
    return [notice for d in dispatchers for notice in d.untold(max(0, deadline - time.monotonic()))]


@atexit.register
def _drain():
    # Short runs (megalodon run on a file) still deliver what they found.
    with _shared_lock:
        dispatchers = list(_shared.values())
    deadline = time.monotonic() + 10
    for dispatcher in dispatchers:
        dispatcher.close(max(0, deadline - time.monotonic()))


def test_destinations(settings, *, transport=None, now=None):
    """Send one synthetic LOW finding to every destination synchronously."""
    from .models import DetectionResult
    probe = DetectionResult(now or datetime.now(timezone.utc), 'IOC_MATCH', 'LOW', '192.0.2.10', '198.51.100.20',
                            PROBE_MESSAGE)
    results = {}
    for destination in settings.destinations:
        try:
            channel = Channel(destination, settings, transport=transport, sleep=lambda _s: None)
        except AlertConfigError as exc:
            results[destination.name] = dict(ok=False, error=str(exc))
            continue
        ok = channel.deliver(probe, test=True)
        results[destination.name] = dict(ok=ok, error=None if ok else channel.stats['last_error'])
    return results
