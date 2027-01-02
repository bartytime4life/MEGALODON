"""Open doors: network services that let anyone in without a password.

A listener is only as safe as the login in front of it. Some services run any
code they are given, and are often started with no login at all: a notebook
server with an empty token, a container engine's API on a TCP port, a program
started for debugging, a database or a remote desktop with no password. A
listener baseline records such a door as normal, once it is there.
`megalodon doors check` asks each one, instead, whether it lets a stranger in:

* ``OPEN_CODE_RUNNER`` (CRITICAL): a Jupyter server, a Docker Engine API, or a
  Node.js or Chrome debugger that answers without a login, from beyond this
  machine. Anyone who reaches it runs code as the account it runs as. So is an
  Open WebUI that makes whoever reaches it an admin: its login turned off, no
  account made yet (the first to sign up becomes its admin), or a login taken
  from a header anyone can send. Its admins add tools and functions, which are
  Python it runs.
* ``OPEN_DATA_STORE`` (HIGH): a Redis server that answers without a password.
  Its own commands can write files where its account can.
* ``OPEN_REMOTE_DESKTOP`` (HIGH): a VNC server that offers a session with no
  password.
* ``ROOT_CODE_RUNNER_LOCAL`` (HIGH): one of these code runners, run as root
  and reachable only from this machine, that needs no login: any program of
  any account here can use it to become root.
* ``OPEN_MODEL_SERVER`` (MEDIUM): an Ollama server reachable from beyond this
  machine with no login: anyone can use, add or delete its models.
* ``OPEN_DEV_SERVER`` (MEDIUM): a Vite development server reachable from
  beyond this machine: it hands the project's files to anyone.
* ``REMOTE_CONTROL_UNVERIFIED`` (MEDIUM): a libvirt remote-control port whose
  login this check cannot confirm: it did not say, and neither do its settings.

Each service is recognised by its program, how it was started and its port,
then asked one harmless question over this machine's own connection: the list
of notebook kernels, the engine's version, the debugger's version, a Redis
PING, the start of a VNC handshake, libvirt's list of the logins it takes, the
settings Open WebUI shows its sign-in page, the script a Vite dev server serves. Nothing is changed, logged into or run:
a door that asks for a login is closed, and is not reported. Answers are not
kept, only whether the door was open. Command lines are read to recognise a
service, and are never stored or printed.

`megalodon doors allow SERVICE:PORT` records a door you keep open on purpose;
it is then listed under ``allowed``, not as a finding.
"""
from __future__ import annotations

from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import ssl
import stat
import struct
import tempfile
import threading
import time

SCHEMA = 'megalodon-doors-report-v1'
ALLOW_SCHEMA = 'megalodon-doors-allowed-v1'
DEFAULT_ALLOWED = '~/.config/megalodon/doors.json'
MAX_PROCESSES = 65536
MAX_FD_LINKS = 1_000_000
MAX_ARGS = 64
MAX_ARG_BYTES = 4096
MAX_LISTED = 200            # open ports named in a result for the map
MAX_PROBES = 64
MAX_ANSWER_BYTES = 64 * 1024
MAX_ALLOWED = 256
TIMEOUT = 3.0
DEADLINE = 2 * TIMEOUT      # wall-clock seconds for one request, however its answer trickles in
CHECK_BUDGET = 300.0        # wall-clock seconds for all the questions of one check
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')

RULES = {
    'OPEN_CODE_RUNNER': ('CRITICAL', ['T1190', 'T1059'],
                         'A service reachable from the network runs code for anyone who reaches it, with no '
                         'password: a door straight in.'),
    'OPEN_DATA_STORE': ('HIGH', ['T1190'], 'A database reachable from the network answers without a password; its '
                                           'own commands can read everything in it and write files.'),
    'OPEN_REMOTE_DESKTOP': ('HIGH', ['T1021.005'], 'A remote desktop reachable from the network offers a session '
                                                   'with no password.'),
    'ROOT_CODE_RUNNER_LOCAL': ('HIGH', ['T1068'], 'A service running as root runs code for any program on this '
                                                  'machine, with no password: any account can become root through '
                                                  'it.'),
    'OPEN_MODEL_SERVER': ('MEDIUM', ['T1190'], 'An AI model server reachable from the network answers without a '
                                               'login: anyone can use, add or delete its models.'),
    'OPEN_DEV_SERVER': ('MEDIUM', ['T1190', 'T1005'], "A development server reachable from the network hands this "
                                                     "project's files to anyone who reaches it, with no login. It is "
                                                     "made for this machine only, and Vite's has had flaws that let a "
                                                     "stranger read any file its account can read."),
    'REMOTE_CONTROL_UNVERIFIED': ('MEDIUM', ['T1021'], "A remote-control port is reachable from the network and "
                                                       "its login could not be confirmed: it did not say, and neither do its settings."),
}

# Each service: the rule when it is open from the network, the ports it uses by default, and the program names that
# serve it. A debugger is recognised by how it was started, a notebook server by its command, the rest by name.
SERVICES = {
    'jupyter': dict(rule='OPEN_CODE_RUNNER', ports=range(8888, 8900), names=(), runner=True),
    'docker': dict(rule='OPEN_CODE_RUNNER', ports=(2375, 2376), names=('dockerd', 'podman'), runner=True),
    'debugger': dict(rule='OPEN_CODE_RUNNER', ports=(9222, 9229), names=(), runner=True),
    # Its image serves 8080, often published on 3000 by a proxy that does not name it.
    'open_webui': dict(rule='OPEN_CODE_RUNNER', ports=(3000, 8080), names=('open-webui',), runner=True),
    'redis': dict(rule='OPEN_DATA_STORE', ports=(6379,), names=('redis-server', 'valkey-server'), runner=False),
    'vnc': dict(rule='OPEN_REMOTE_DESKTOP', ports=range(5900, 5911),
                # TigerVNC's server that shares a running desktop: x0vncserver, which Debian names X0tigervnc.
                names=('Xvnc', 'x11vnc', 'Xtigervnc', 'vncserver', 'wayvnc', 'Xvnc-core', 'vino-server',
                       'x0vncserver', 'X0tigervnc'),
                runner=False),
    'ollama': dict(rule='OPEN_MODEL_SERVER', ports=(11434,), names=('ollama',), runner=False),
    # Vite's dev server takes 5173, or the next free port; it runs as node, so it is known by its command.
    'vite': dict(rule='OPEN_DEV_SERVER', ports=range(5173, 5200), names=(), runner=False),
    'libvirt': dict(rule='REMOTE_CONTROL_UNVERIFIED', ports=(16509, 16514), names=('libvirtd', 'virtproxyd'),
                    runner=False),
}
LIBVIRT_SETTINGS = dict(libvirtd='etc/libvirt/libvirtd.conf', virtproxyd='etc/libvirt/virtproxyd.conf')
# libvirt's remote protocol (src/remote/remote_protocol.x): its program number, version, and the call that lists the
# logins a port takes (REMOTE_PROC_AUTH_LIST), which libvirt answers before any login.
LIBVIRT_PROGRAM, LIBVIRT_VERSION, LIBVIRT_AUTH_LIST = 0x20008086, 1, 66
_SNAP = re.compile(r'/snap/([a-z0-9][a-z0-9_-]{0,63})/')
# libvirtd's and virtproxyd's long options, and whether each takes a value (src/remote/remote_daemon.c).
_LIBVIRT_OPTIONS = {'verbose': False, 'daemon': False, 'listen': False, 'config': True, 'timeout': True,
                    'pid-file': True, 'version': False, 'help': False}
# Node takes "_" for "-" inside its option names (--inspect_brk); Chromium takes one "-" before a switch as well
# as two (-remote-debugging-port), but no "_" for "-".
_DEBUG_FLAG = re.compile(r'^(--inspect([-_](brk|wait))?|--?remote-debugging-(port|address|pipe))(=|$)')
_BASE_URL = re.compile(r'^--(?:(?:ServerApp|NotebookApp)\.)?base[_-]url(?:=(.*))?$')


class DoorsError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# ------------------------------------------------------------------ who listens where

def _process(proc):
    """The parts of one process needed to recognise its service: program, name, account and arguments."""
    def read(name, limit):
        with open(proc / name, 'rb') as stream:
            return stream.read(limit)
    try:
        program = os.readlink(proc / 'exe').removesuffix(' (deleted)')
    except OSError:
        program = None
    try:
        name = read('comm', 256).decode('utf-8', 'replace').strip()
    except OSError:
        name = ''
    try:
        args = [a.decode('utf-8', 'replace')[:MAX_ARG_BYTES]
                for a in read('cmdline', MAX_ARGS * MAX_ARG_BYTES).split(b'\0') if a][:MAX_ARGS]
    except OSError:
        args = []
    try:
        uid = os.stat(proc).st_uid
    except OSError:
        uid = None
    return dict(pid=int(proc.name), program=program, name=name, args=args, uid=uid)


def _endpoint(address):
    """Which door a listening address is: 'any' (every address), or the address itself.

    Each loopback address is its own door too: a guarded server on 127.0.0.1 and an open one on 127.0.0.2 share a
    port but not a door.
    """
    mapped = getattr(address, 'ipv4_mapped', None) or address
    if mapped.is_unspecified:
        return 'any'
    return str(mapped)


def group_doors(sockets, holders):
    """[(port, endpoint, addresses, pids)]: listening sockets ({inode: (address, port)}) grouped into doors.

    One port may hold separate doors: a guarded server on loopback and an open one on the network address, or a
    guarded IPv4 server on 0.0.0.0 and an open IPv6-only one on [::]. So each endpoint ('any', or one address,
    loopback included) of each address family is its own door, with only the processes (`holders`: {inode: [pid]}) that hold
    its sockets.
    """
    doors: dict[tuple, dict] = {}
    for inode, (address, port) in sockets.items():
        endpoint = _endpoint(address)
        family = (getattr(address, 'ipv4_mapped', None) or address).version
        item = doors.setdefault((port, endpoint, family), dict(addresses=set(), pids=set()))
        item['addresses'].add(address)
        item['pids'].update(holders.get(inode, ()))
    ordered = sorted(doors.items(), key=lambda pair: (pair[0][0], pair[0][2], str(pair[0][1])))
    return [(port, endpoint, sorted(item['addresses'], key=lambda a: (a.version, int(a))), sorted(item['pids']))
            for (port, endpoint, _family), item in ordered]


def listeners(root='/'):
    """This network namespace's TCP listeners: [{port, endpoint, addresses, scope, processes}], and gaps.

    Each door of a port (group_doors) is its own listener. `scope` is 'loopback' when only this machine can connect,
    else 'network'.
    """
    from .listener_watch import _listening
    from .process_network import _loopback
    found, gaps = _listening(root)
    tcp = {inode: (address, port) for inode, (protocol, address, port) in found.items() if protocol == 'tcp'}
    holders: dict[int, list[int]] = {}
    unreadable = links = 0
    proc = Path(root, 'proc')
    try:
        entries = [e for e in os.scandir(proc) if e.name.isdigit()][:MAX_PROCESSES]
    except OSError:
        return [], gaps + ['/proc could not be listed']
    for entry in entries:
        try:
            descriptors = os.listdir(Path(entry.path, 'fd'))
        except OSError:
            unreadable += 1
            continue
        for fd in descriptors:
            links += 1
            if links > MAX_FD_LINKS:
                break
            try:
                target = os.readlink(Path(entry.path, 'fd', fd))
            except OSError:
                continue
            if target.startswith('socket:[') and target[8:-1].isdigit() and int(target[8:-1]) in tcp:
                holders.setdefault(int(target[8:-1]), []).append(int(entry.name))
    if unreadable and os.geteuid():
        gaps.append(f'{unreadable} process{"es" * (unreadable != 1)} of other accounts '
                    f'{"is" if unreadable == 1 else "are"} not visible; run as root to see every '
                    "listener's program")
    if links > MAX_FD_LINKS:
        gaps.append('too many open files to map every listener to its program')
    out = []
    for port, endpoint, addresses, pids in group_doors(tcp, holders):
        processes = [_process(proc / str(pid)) for pid in pids[:8]]
        scope = 'loopback' if all(_loopback(a) for a in addresses) else 'network'
        out.append(dict(port=port, endpoint=endpoint, addresses=addresses, scope=scope, processes=processes))
    return out, gaps


def _account(uid):
    if uid is None:
        return None
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def recognise(listener):
    """[(service, basis)] this listener may be, most likely first. `basis` is 'name' (its program's name), 'started'
    (how it was started: a notebook server's command, a debugger's flag) or 'port' (its port alone)."""
    found = []
    for process in listener['processes']:
        base = os.path.basename(process['program'] or '')
        args = process['args']
        for service, info in SERVICES.items():
            if base in info['names'] or process['name'] in info['names']:
                found.append((service, 'name'))
        if any(re.fullmatch(r'jupyter([-_][a-z]+)?', os.path.basename(a)) for a in args[:3]):
            found.append(('jupyter', 'started'))
        if any(_DEBUG_FLAG.match(a) for a in args):
            found.append(('debugger', 'started'))
        # npm run dev: node .../node_modules/.bin/vite, or node .../vite/bin/vite.js.
        if any(os.path.basename(a) == 'vite' or a.endswith('/vite/bin/vite.js') for a in args[:3]):
            found.append(('vite', 'started'))
        # Its image: python3 -m uvicorn open_webui.main:app; a pip install: open-webui serve.
        if 'open_webui.main:app' in args or any(os.path.basename(a) == 'open-webui' for a in args[:2]):
            found.append(('open_webui', 'started'))
    for service, info in SERVICES.items():
        if listener['port'] in info['ports']:
            found.append((service, 'port'))
    order = dict(name=0, started=1, port=2)
    out, seen = [], set()
    for service, basis in sorted(found, key=lambda pair: order[pair[1]]):
        if service not in seen:
            seen.add(service)
            out.append((service, basis))
    return out


def _base_url(listener):
    """The path a Jupyter server is served under (its base_url), '/' when not given."""
    for process in listener['processes']:
        args = process['args']
        for i, arg in enumerate(args):
            match = _BASE_URL.match(arg)
            if match:
                value = match.group(1) if match.group(1) is not None else (args[i + 1] if i + 1 < len(args)
                                                                           else '')
                value = value.strip().strip('/')
                return f'/{value}/' if value else '/'
    return '/'


def local_addresses():
    """This network namespace's own addresses other than loopback: {4: [...], 6: [...]}, as strings.

    A listener on every address is asked on one of these, as the network reaches it. Asked on loopback, a service
    that trusts loopback (Redis in protected mode) would answer what it refuses to the network.
    """
    found = {4: [], 6: []}
    try:
        lines = Path('/proc/net/fib_trie').read_text('ascii', 'replace').splitlines()
    except OSError:
        lines = []
    leaf = None
    for line in lines:
        text = line.strip()
        if text.startswith('|-- '):
            leaf = text[4:].strip()
        elif text.startswith('/32 host LOCAL') and leaf:
            try:
                address = ipaddress.ip_address(leaf)
            except ValueError:
                continue
            if not address.is_loopback and leaf not in found[4]:
                found[4].append(leaf)
    try:
        lines = Path('/proc/net/if_inet6').read_text('ascii', 'replace').splitlines()
    except OSError:
        lines = []
    for line in lines:
        fields = line.split()
        if len(fields) >= 4 and len(fields[0]) == 32 and fields[3] == '00':      # global scope only
            try:
                address = ipaddress.ip_address(bytes.fromhex(fields[0]))
            except ValueError:
                continue
            if not address.is_loopback and str(address) not in found[6]:
                found[6].append(str(address))
    return found


def link_local_interfaces(path='/proc/net/if_inet6'):
    """{IPv6 link-local address: [index of each interface that has it]}, as strings.

    A link-local address is reached only through its interface, and /proc/net/tcp6 gives a listener's address without
    it: the interface's index is the zone to ask in (fe80::1%2).
    """
    found = {}
    try:
        lines = Path(path).read_text('ascii', 'replace').splitlines()
    except OSError:
        return found
    for line in lines:
        fields = line.split()
        if len(fields) >= 2 and len(fields[0]) == 32:
            try:
                address, index = ipaddress.ip_address(bytes.fromhex(fields[0])), int(fields[1], 16)
            except ValueError:
                continue
            zones = found.setdefault(str(address), []) if address.is_link_local else None
            if zones is not None and str(index) not in zones:
                zones.append(str(index))
    return found


def _target(listener, local=None):
    """The address to ask on: a listener on every address is asked on one of this machine's own network addresses
    (`local`, from local_addresses()), or on loopback when there is none; any other on its own address."""
    addresses = listener['addresses']
    for address in addresses:
        mapped = getattr(address, 'ipv4_mapped', None)
        if address.is_loopback or (mapped and mapped.is_loopback):
            return str(mapped or address)
    for address in addresses:
        if address.is_unspecified:
            own = (local or {}).get(address.version)
            return own[0] if own else ('127.0.0.1' if address.version == 4 else '::1')
    address = addresses[0]
    mapped = getattr(address, 'ipv4_mapped', None)
    return str(mapped or address)


def _targets(listener, local=None, zones=None):
    """Where to ask: [_target()], or for a door on an IPv6 link-local address, that address in the zone of each
    interface that has it (`zones`, from link_local_interfaces()); none when no interface has it now."""
    target = _target(listener, local)
    address = ipaddress.ip_address(target)
    if address.version == 6 and address.is_link_local:
        return [f'{target}%{index}' for index in (zones or {}).get(target, [])]
    return [target]


def _ask(question, targets, port, base):
    """`question`'s answer at `targets`: 'open' when any of them is.

    A link-local address can be on several interfaces, each with its own service on the port, and /proc/net/tcp6
    doesn't say which: a guarded one in one zone must not hide an open one in another, so every zone is asked.
    """
    answers = [question(target, port, base) for target in targets]
    if 'open' in answers:
        return answers[answers.index('open')]
    return next((answer for answer in answers if answer != 'no_answer'), 'no_answer')


# ------------------------------------------------------------------ the questions

class Open(str):
    """'open', with why, for a service whose door can be open in more than one way."""
    def __new__(cls, why):
        door = super().__new__(cls, 'open')
        door.why = why
        return door


def _get(host, port, path, tls=False, raw=False):
    """(status, parsed JSON or None) of one GET, or None when nothing answered as HTTP.

    With `tls`, over TLS with no client certificate and no check of the server's: only whether it lets a stranger in
    is asked. A server that refuses the handshake for want of a client certificate answers 'certificate required'.

    TLS 1.2 is tried first. There, a server's demand for a client certificate is part of the handshake, so its refusal
    always arrives as one. In TLS 1.3 it comes after the handshake, and on a busy machine it can arrive as a reset
    connection instead, which says nothing. TLS 1.3 is used for a server that refuses 1.2, and after a generic
    handshake failure in 1.2: OpenSSL refuses a missing client certificate with the same alert as ciphers that don't
    match, and TLS 1.3 tells the two apart. If TLS 1.3 then says nothing, or isn't spoken, the 1.2 refusal stands.
    """
    if not tls:
        return _get_once(_connection(http.client.HTTPConnection, host, port), host, port, path, False, raw)
    refused_in_1_2 = None
    for newest in (ssl.TLSVersion.TLSv1_2, None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        if newest is not None:
            context.maximum_version = newest
        answer = _get_once(_connection(http.client.HTTPSConnection, host, port, context=context), host, port, path,
                           True, raw)
        if answer == 'handshake failed':
            if newest is None:
                return 'certificate required'
            refused_in_1_2 = 'certificate required'
            continue
        if answer == 'protocol refused':
            continue
        if answer is None and refused_in_1_2:
            return refused_in_1_2
        return answer
    return refused_in_1_2


class _Deadline:
    """Ends one request after DEADLINE seconds of wall-clock time.

    The socket timeout bounds each read, not the answer: a service that sends a byte every second never trips it, and
    could hold the check forever. When the deadline passes, the socket is shut down, which wakes a blocked read (plain
    or TLS, in the handshake or after), and `passed` says the answer doesn't count.
    """

    def __init__(self, socket_of):
        self.socket_of, self.passed, self.held = socket_of, False, None
        self.timer = threading.Timer(DEADLINE, self._stop)
        self.timer.daemon = True

    def hold(self, sock):
        """Keep `sock` to shut down: an answer that closes its connection takes the socket from the connection, and
        the body is read through the response, out of the connection's sight."""
        self.held = sock

    def _stop(self):
        self.passed = True
        held = self.held or self.socket_of()   # one handed over: a TLS socket takes its stream's descriptor
        if held is not None:
            try:
                socket.socket.shutdown(held, socket.SHUT_RDWR)   # the descriptor itself, also under TLS
            except (OSError, TypeError, ValueError):
                pass

    def __enter__(self):
        self.timer.start()
        return self

    def __exit__(self, *exc):
        self.timer.cancel()
        return False


def _connection(kind, host, port, **options):
    """An http.client connection to `host`. An IPv6 zone (fe80::1%2) is used to connect, and kept out of the name the
    connection gives the server: the TLS server name, as for any other address."""
    name, _, zone = host.partition('%')
    connection = kind(name, port, timeout=TIMEOUT, **options)
    if zone:
        connection._create_connection = lambda _address, *rest: socket.create_connection((host, port), *rest)
    return connection


def _get_once(connection, host, port, path, tls, raw=False):
    deadline = _Deadline(lambda: connection.sock)
    try:
        with deadline:
            _ask_http(connection, host, port, path)
            deadline.hold(connection.sock)
            response = connection.getresponse()
            body = response.read(MAX_ANSWER_BYTES)
    except ssl.SSLError as exc:
        if deadline.passed:
            return None
        reason = str(getattr(exc, 'reason', '') or '')
        if tls and ('PROTOCOL_VERSION' in reason or 'UNSUPPORTED_PROTOCOL' in reason):
            return 'protocol refused'
        if tls and 'CERTIFICATE' in reason:
            return 'certificate required'
        # A generic handshake failure: a demanded client certificate, or ciphers that don't match (see _get).
        return 'handshake failed' if tls and 'HANDSHAKE' in reason else None
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        connection.close()
    if deadline.passed:
        return None
    if raw:
        return response.status, body
    try:
        parsed = json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        # The answer is the service's, not ours: deeply nested JSON must not end the check.
        parsed = None
    return response.status, parsed


def _ask_http(connection, host, port, path):
    host = host.partition('%')[0]           # a zone names this machine's interface: it is no part of the server's name
    connection.request('GET', path, headers={'Host': f'{"[" + host + "]" if ":" in host else host}:{port}',
                                             'User-Agent': 'megalodon-doors', 'Accept': 'application/json',
                                             'Connection': 'close'})


def _exchange(host, port, send, receive, tls=False):
    """Connect, send `send` (or nothing), and return what `receive(stream)` reads; None when nothing answered.

    With `tls`, `receive(stream, deadline)`: a TLS socket it makes from the stream is handed to `deadline.hold`."""
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as connection:
            with _Deadline(lambda: connection) as deadline:
                if send:
                    connection.sendall(send)
                answer = receive(connection, deadline) if tls else receive(connection)
            return None if deadline.passed else answer
    except OSError:
        return None


def _read_exactly(connection, size):
    data = b''
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _get_plain_or_tls(host, port, path):
    """_get over plain HTTP, and again over TLS when the port didn't take plain HTTP: no answer, or a 400 (what a
    TLS server such as Docker's answers to plain HTTP). TLS alone is not a login: only a server that demands a client
    certificate is closed ('certificate required')."""
    answer = _get(host, port, path)
    if answer is None or answer[0] == 400:
        return _get(host, port, path, tls=True)
    return answer


def ask_jupyter(host, port, base='/'):
    answer = _get_plain_or_tls(host, port, f'{base}api/kernels')
    if answer == 'certificate required':
        return 'closed'
    if answer is None:
        return 'no_answer'
    status, parsed = answer
    if status == 200 and isinstance(parsed, list):
        return 'open'
    # A redirect to the login page, or a refusal, is a door that asks for a login. Not found is another path.
    return 'closed' if status in (301, 302, 303, 307, 401, 403) else 'no_answer'


def ask_docker(host, port, base='/'):
    # A daemon on TLS answers plain HTTP with 400. TLS alone is not a login (`--tls` without `--tlsverify`): only a
    # daemon that demands a client certificate is closed.
    answer = _get_plain_or_tls(host, port, '/version')
    if answer == 'certificate required':
        return 'closed'
    if answer is None:
        return 'no_answer'
    status, parsed = answer
    if status == 200 and isinstance(parsed, dict) and 'ApiVersion' in parsed:
        return 'open'
    return 'closed' if status in (401, 403) else 'no_answer'


def ask_debugger(host, port, base='/'):
    answer = _get(host, port, '/json/version')
    if answer is None:
        return 'no_answer'
    status, parsed = answer
    if status == 200 and isinstance(parsed, dict) and ({'Browser', 'V8-Version', 'Protocol-Version'} & set(parsed)):
        return 'open'
    return 'closed' if status in (401, 403, 500) else 'no_answer'


def ask_ollama(host, port, base='/'):
    answer = _get(host, port, '/api/tags')
    if answer is None:
        return 'no_answer'
    status, parsed = answer
    if status == 200 and isinstance(parsed, dict) and 'models' in parsed:
        return 'open'
    return 'closed' if status in (401, 403) else 'no_answer'


def ask_vite(host, port, base='/'):
    # The script every page of a Vite dev server loads, served to any visitor; a built site has no such path.
    answer = _get(host, port, '/@vite/client', raw=True)
    if answer is None or answer[0] == 400:
        answer = _get(host, port, '/@vite/client', tls=True, raw=True)      # vite --https
    if answer is None or answer == 'certificate required':
        return 'closed' if answer else 'no_answer'
    status, body = answer
    if status == 200 and b'[vite]' in body:
        return 'open'
    return 'closed' if status in (401, 403) else 'no_answer'


# What Open WebUI's sign-in page is told before any login (GET /api/config, open_webui/main.py), and what each means
# in its sign-in code (routers/auths.py).
OPEN_WEBUI_WAYS = (
    ('auth', False, 'its login is turned off (WEBUI_AUTH=False), so every visitor is signed in as its admin'),
    ('onboarding', True, 'it has no account yet, so the first visitor to sign up becomes its admin'),
    ('auth_trusted_header', True, 'it takes the login from a header (WEBUI_AUTH_TRUSTED_EMAIL_HEADER) that anyone '
                                  'who reaches it can send, naming any account, its admin too'),
)


def ask_open_webui(host, port, base='/'):
    answer = _get_plain_or_tls(host, port, '/api/config')
    if answer == 'certificate required':
        return 'closed'
    if answer is None:
        return 'no_answer'
    status, parsed = answer
    if status != 200 or not isinstance(parsed, dict):
        return 'closed' if status in (401, 403) else 'no_answer'
    features = parsed.get('features')
    if parsed.get('status') is not True or not isinstance(features, dict) or not isinstance(features.get('auth'), bool):
        return 'no_answer'
    said = dict(features, onboarding=parsed.get('onboarding'))
    untold = False
    for name, value, why in OPEN_WEBUI_WAYS:
        if said.get(name) is not value:
            continue
        if name == 'onboarding' and features.get('enable_login_form') is False:
            # With its sign-in form off, the first account is signed up only where ENABLE_INITIAL_ADMIN_SIGNUP, which it
            # does not show, allows it, or by single sign-on, whose provider decides who: that way is not told. A login
            # from a header is still asked: sign-in takes it whatever the form.
            untold = True
            continue
        return Open(f'{why}; an admin can run Python on it')
    return 'no_answer' if untold else 'closed'


def ask_redis(host, port, base='/'):
    def receive(connection):
        line = b''
        while not line.endswith(b'\n') and len(line) < 512:
            chunk = connection.recv(512 - len(line))
            if not chunk:
                break
            line += chunk
        return line
    line = _exchange(host, port, b'PING\r\n', receive)
    if not line:
        return 'no_answer'
    if line.startswith(b'+PONG'):
        return 'open'
    # It asks for a password (older Redis said so as `-ERR operation not permitted`), or protected mode refuses this
    # address. Any other error says nothing of a login: `-ERR max number of clients reached` from a full server, or
    # `-ERR unknown command` where PING was renamed.
    if line.startswith((b'-NOAUTH', b'-DENIED', b'-WRONGPASS', b'-ERR operation not permitted')):
        return 'closed'
    return 'no_answer'


VNC_NONE, VENCRYPT = 1, 19                       # RFB security types
VENCRYPT_TLS_NONE, VENCRYPT_X509_NONE = 257, 260  # VeNCrypt's own: TLS, and then no password


def _vencrypt(connection, deadline, result_follows):
    """'open' or 'closed' for a VNC server that offers VeNCrypt, which lists logins of its own.

    VeNCrypt's list is read and nothing in it is chosen, unless X509None is all that may be open: TLS with the server's
    certificate and no password, which is a login only where the server also demands a certificate of the client. That
    is chosen, TLS is spoken with no client certificate, and only the server's verdict on the login step is read (RFB
    3.8 sends it). A server that demands a certificate ends the handshake, or the connection after it."""
    connection.sendall(bytes([VENCRYPT]))
    if _read_exactly(connection, 2) != b'\0\2':
        return 'closed'                          # not VeNCrypt 0.2, whose list this reads
    connection.sendall(b'\0\2')
    if _read_exactly(connection, 1) != b'\0':
        return 'closed'
    count = _read_exactly(connection, 1)
    listed = _read_exactly(connection, 4 * count[0]) if count else b''
    if not count or not count[0] or len(listed) != 4 * count[0]:
        return 'closed'
    offered = set(struct.unpack(f'>{count[0]}I', listed))
    if VNC_NONE in offered:
        return Open('it offers VeNCrypt with no password')
    if VENCRYPT_TLS_NONE in offered:
        return Open('it offers VeNCrypt TLSNone: anonymous TLS, with no certificate and no password')
    if VENCRYPT_X509_NONE not in offered or not result_follows:
        return 'closed'
    connection.sendall(struct.pack('>I', VENCRYPT_X509_NONE))
    if _read_exactly(connection, 1) != b'\1':
        return 'closed'
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2   # Python's own default since 3.10, said outright
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        # The handshake waits until the deadline holds the TLS socket: wrapping detaches the plain one, and a deadline
        # that passes in between would shut down nothing.
        with context.wrap_socket(connection, do_handshake_on_connect=False) as tls:
            deadline.hold(tls)
            if deadline.passed:
                return 'no_answer'
            tls.do_handshake()
            verdict = _read_exactly(tls, 4)
    except (ssl.SSLError, OSError, ValueError):
        return 'closed'
    if verdict != b'\0\0\0\0':
        return 'closed'
    return Open('it took VeNCrypt X509None, TLS with no client certificate, and asked no password')


def ask_vnc(host, port, base='/'):
    """The RFB handshake up to the server's offer of security types. None is chosen, and nothing is sent after,
    except where it offers VeNCrypt, which lists logins of its own (see `_vencrypt`)."""
    def receive(connection, deadline):
        banner = _read_exactly(connection, 12)
        match = re.fullmatch(rb'RFB (\d{3})\.(\d{3})\n', banner)
        if not match:
            return 'no_answer'
        major, minor = int(match.group(1)), int(match.group(2))
        if (major, minor) < (3, 7):
            connection.sendall(b'RFB 003.003\n')
            offered = _read_exactly(connection, 4)
            if len(offered) != 4:
                return 'no_answer'
            kind = int.from_bytes(offered, 'big')
            return 'open' if kind == VNC_NONE else 'closed'
        connection.sendall(b'RFB 003.008\n' if (major, minor) >= (3, 8) else b'RFB 003.007\n')
        count = _read_exactly(connection, 1)
        if len(count) != 1 or count[0] == 0:
            return 'closed' if count else 'no_answer'
        kinds = _read_exactly(connection, count[0])
        if VNC_NONE in kinds:
            return 'open'
        if len(kinds) == count[0] and VENCRYPT in kinds:
            return _vencrypt(connection, deadline, (major, minor) >= (3, 8))
        return 'closed'
    return _exchange(host, port, None, receive, tls=True) or 'no_answer'


def ask_libvirt(host, port, base='/'):
    """libvirt's own question before any login: the logins its port takes (REMOTE_PROC_AUTH_LIST). It answers with
    one, none or SASL. No connection to a hypervisor is opened, and no login is tried."""
    call = struct.pack('>7I', 28, LIBVIRT_PROGRAM, LIBVIRT_VERSION, LIBVIRT_AUTH_LIST, 0, 1, 0)

    def receive(connection):
        head = _read_exactly(connection, 28)
        if len(head) != 28:
            return 'no_answer'
        size, program, version, procedure, kind, serial, status = struct.unpack('>7I', head)
        # A reply (kind 1) to this call (serial 1) that succeeded (status 0), with a list of at most 20 logins.
        if (program, version, procedure, kind, serial, status) != (LIBVIRT_PROGRAM, LIBVIRT_VERSION,
                                                                   LIBVIRT_AUTH_LIST, 1, 1, 0) \
                or not 32 <= size <= 112:
            return 'no_answer'
        body = _read_exactly(connection, size - 28)
        count = int.from_bytes(body[:4], 'big') if len(body) == size - 28 else 0
        if not count or len(body) != 4 + 4 * count:
            return 'no_answer'
        logins = set(struct.unpack(f'>{count}I', body[4:]))
        if 0 in logins:                 # REMOTE_AUTH_NONE
            return 'open'
        return 'closed' if logins <= {1, 2} else 'no_answer'    # SASL or polkit; a login this check doesn't know
    return _exchange(host, port, call, receive) or 'no_answer'


QUESTIONS = dict(jupyter=ask_jupyter, docker=ask_docker, debugger=ask_debugger, open_webui=ask_open_webui,
                 ollama=ask_ollama, redis=ask_redis, vnc=ask_vnc, libvirt=ask_libvirt, vite=ask_vite)


def _libvirt_tls_port(root, daemon, holder):
    """The port the listening daemon's settings give TLS (16514 unless `tls_port` moves it)."""
    name = _libvirt_settings_file(daemon, holder)[0] if daemon in LIBVIRT_SETTINGS else None
    values = (None if name is None else _libvirt_settings(root, name)) or {}
    return values.get('tls_port', '16514')


_VIRCONF_NAME = re.compile(r'[A-Za-z][A-Za-z0-9_]*')
_VIRCONF_NUMBER = re.compile(r'([+-]?)[0-9]+')
_LINE_REST = re.compile(r'[^\n\r]*')


class _Signed(int):
    """A number libvirt read with a `-` before it (a signed one), which its yes-or-no settings refuse, even -0."""


def _virconf(text):
    """The settings in a libvirt file, read as libvirt's own reader (virConfParse) reads it: {name: value}, a value
    being a str, an int (a _Signed one when written with `-`) or a list; None for a file libvirt refuses.

    A statement is `name = value`, ended by a line end (\\n or \\r), a `;` or the file's end, and a `#` comment may
    follow the value. A name is an ASCII letter, then letters, digits or `_`. A string is in '...', "..." or
    \"\"\"...\"\"\" (which may span lines). A number is digits, with `+` or `-` before them. A list is [value, ...].
    Where a name is set more than once, the first one counts: libvirt looks a setting up from the top
    (virConfGetValue).
    """
    end, values = len(text), {}

    def skip(at, chars=' \t'):
        while at < end and text[at] in chars:
            at += 1
        return at

    def string(at, quote):
        close = text.find(quote, at + len(quote))
        if close < 0 or (len(quote) == 1 and any(c in text[at + 1:close] for c in '\n\r')):
            raise ValueError('unterminated string')
        return text[at + len(quote):close].split('\0', 1)[0], close + len(quote)

    def value(at):
        at = skip(at)
        if at >= end:
            raise ValueError('expecting a value')
        if text[at] == "'":
            return string(at, "'")
        if at + 6 < end and text.startswith('"""', at):
            return string(at, '"""')
        if text[at] == '"':
            return string(at, '"')
        if text[at] == '[':
            items, at = [], skip(at + 1, ' \t\n\r')
            if at < end and text[at] != ']':
                item, at = value(at)
                items.append(item)
                at = skip(at, ' \t\n\r')
            while at < end and text[at] != ']':
                if text[at] != ',':
                    raise ValueError('expecting a separator in list')
                at = skip(at + 1, ' \t\n\r')
                if at < end and text[at] == ']':
                    break
                item, at = value(at)
                items.append(item)
                at = skip(at, ' \t\n\r')
            if at >= end:
                raise ValueError('list is not closed with ]')
            return items, at + 1
        number = _VIRCONF_NUMBER.match(text, at)
        if number:
            return (_Signed if number.group(1) == '-' else int)(int(number.group(0))), number.end()
        raise ValueError('expecting a value')

    at = 0
    try:
        while at < end:
            at = skip(at, ' \t\n\r')
            if at < end and text[at] == '#':
                at = _LINE_REST.match(text, at).end()
            else:
                name = _VIRCONF_NAME.match(text, at)
                if not name:
                    raise ValueError('expecting a name')
                at = skip(name.end())
                if at >= end or text[at] != '=':
                    raise ValueError('expecting an assignment')
                found, at = value(at + 1)
                values.setdefault(name.group(0), found)
                at = skip(at)
                if at < end and text[at] == '#':
                    at = _LINE_REST.match(text, at).end()
            at = skip(at)
            if at < end:
                if text[at] not in '\n\r;':
                    raise ValueError('expecting a separator')
                at = skip(at + 1, ' \t\n\r')
    except ValueError:
        return None
    return values


def _libvirt_text(root, name):
    try:
        return Path(root, name).read_bytes().decode('latin-1')
    except OSError:
        return None


def _libvirt_settings(root, name=None, text=None):
    """The settings this check reads from a libvirt daemon's file ({name: str}), or None when there is no file or
    libvirt would refuse it (_virconf), so the daemon would not start with it: its syntax, a port or login that isn't
    a string, a login it doesn't know (none, sasl or polkit), or a tls_no_verify_certificate that isn't 0 or 1.
    """
    text = _libvirt_text(root, name) if text is None else text
    values = None if text is None else _virconf(text)
    if values is None:
        return None
    if any(key in values and not isinstance(values[key], str) for key in ('tcp_port', 'tls_port', 'auth_tcp',
                                                                           'auth_tls')):
        return None
    if any(values.get(key, 'none') not in ('none', 'sasl', 'polkit') for key in ('auth_tcp', 'auth_tls')):
        return None
    verify = values.get('tls_no_verify_certificate', 0)
    if type(verify) is not int or verify not in (0, 1):
        return None
    values['tls_no_verify_certificate'] = str(verify)
    return values


def _libvirt_given_settings(args):
    """The settings file a libvirt daemon was given, read as its own getopt_long reads its options (optstring
    "ldf:p:t:vVh"): the last -f/--config wins; the values of -p/--pid-file and -t/--timeout are skipped; short options
    may be joined (-lf FILE) and long ones abbreviated (--conf=FILE); arguments that aren't options are passed over;
    `--` ends them. None when it was given none.
    """
    given, index = None, 1
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == '--':
            break
        if arg.startswith('--'):
            name, has_value, value = arg[2:].partition('=')
            options = [o for o in _LIBVIRT_OPTIONS if o == name] or [o for o in _LIBVIRT_OPTIONS if name and
                                                                     o.startswith(name)]
            if len(options) != 1:
                continue
            if _LIBVIRT_OPTIONS[options[0]] and not has_value:
                value, index = (args[index] if index < len(args) else ''), index + 1
            if options[0] == 'config':
                given = value
        elif arg.startswith('-') and len(arg) > 1:
            for position, letter in enumerate(arg[1:], 2):
                if letter in 'fpt':
                    value = arg[position:]
                    if not value:
                        value, index = (args[index] if index < len(args) else ''), index + 1
                    if letter == 'f':
                        given = value
                    break
    return given


def _libvirt_settings_file(daemon, holder=None):
    """Where a libvirt daemon reads its settings, relative to the root, and whether libvirt's built-in defaults are
    known; (None, known) for a file this check can't place.

    A file given to it (its last `-f FILE` or `--config FILE`) comes first. A daemon from a snap reads its snap's own
    folder (/var/snap/NAME/common/etc), and its libvirt is the snap's own build: built without SASL, as some are, its
    TCP port takes no login by default, so the default isn't known. Otherwise the system's file, and the default is a
    SASL login, as every distribution builds it.
    """
    program = (holder or {}).get('program') or ''
    snap = _SNAP.match(program)
    known = snap is None
    given = _libvirt_given_settings((holder or {}).get('args') or [])
    if given is not None:
        return (given.lstrip('/'), known) if given.startswith('/') else (None, known)
    if snap:
        return f'var/snap/{snap.group(1)}/common/etc/libvirt/{daemon}.conf', known
    return LIBVIRT_SETTINGS[daemon], known


def _libvirt_port_login(values, port, known=True):
    """'none', 'set' or None for one daemon's settings and the port it listens on.

    The TCP port (`tcp_port`, 16509) is judged by `auth_tcp`, whose default is a SASL login where libvirt is built
    with SASL (`known`). The TLS port (`tls_port`, 16514) checks a client certificate unless
    `tls_no_verify_certificate = 1`; only then does `auth_tls`, whose default is none, decide. Another port can't be
    placed, so it can't be judged.
    """
    if str(port) == values.get('tcp_port', '16509'):
        login = values.get('auth_tcp', 'sasl' if known else None)
        return None if login is None else 'none' if login == 'none' else 'set'
    if str(port) == values.get('tls_port', '16514'):
        if values.get('tls_no_verify_certificate', '0') == '0':
            return 'set'
        return 'none' if values.get('auth_tls', 'none') == 'none' else 'set'
    return None


def libvirt_login(root='/', daemon=None, port=16509, holder=None):
    """'none' when the listening libvirt daemon's settings take connections on `port` with no login, 'set' when they
    ask for one, or None when they can't say.

    `daemon` is the program holding the port ('libvirtd' or 'virtproxyd'), and `holder` its process; only its own
    settings file counts (_libvirt_settings_file). When it is not known (a socket systemd holds, or a program of
    another account), both of the system's files must agree.
    """
    if daemon in LIBVIRT_SETTINGS:
        name, known = _libvirt_settings_file(daemon, holder)
        values = None if name is None else _libvirt_settings(root, name)
        return None if values is None else _libvirt_port_login(values, port, known)
    # A file there is, but libvirt would refuse, can't say: it doesn't count as agreeing.
    said = set()
    for name in LIBVIRT_SETTINGS.values():
        text = _libvirt_text(root, name)
        if text is not None:
            values = _libvirt_settings(root, text=text)
            said.add(None if values is None else _libvirt_port_login(values, port))
    return said.pop() if len(said) == 1 else None


# ------------------------------------------------------------------ allowed doors

def _allowed_path(path=None):
    return Path(path or DEFAULT_ALLOWED).expanduser()


def allowed(path=None):
    target = _allowed_path(path)
    try:
        info = target.lstat()
    except FileNotFoundError:
        return set()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
        raise DoorsError(f'{target} is not a regular file of allowed doors')
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise DoorsError(f'{target} can be changed by another account: refusing to trust it')
    try:
        data = json.loads(target.read_text('utf-8'))
    except (OSError, ValueError) as exc:
        raise DoorsError(f'{target} could not be read: {exc}') from exc
    if not isinstance(data, dict) or data.get('schema') != ALLOW_SCHEMA or not isinstance(data.get('allowed'), list):
        raise DoorsError(f'{target} is not a list of allowed doors')
    return {str(k) for k in data['allowed'][:MAX_ALLOWED] if isinstance(k, str)}


def _key(service, port):
    return f'{service}:{port}'


def allow(key, path=None):
    """Record SERVICE:PORT as a door kept open on purpose."""
    service, _, port = str(key).partition(':')
    # str.isdigit() takes "²", which int() refuses: ASCII digits only, as `doors check` names a port.
    if service not in SERVICES or not (port.isascii() and port.isdigit()) or not 0 < int(port) < 65536:
        raise DoorsError(f'{key!r} is not SERVICE:PORT; services: {", ".join(SERVICES)}')
    keys = allowed(path) | {_key(service, int(port))}
    if len(keys) > MAX_ALLOWED:
        raise DoorsError(f'more than {MAX_ALLOWED} allowed doors')
    target = _allowed_path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temporary = tempfile.mkstemp(prefix='.doors-', dir=target.parent)
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(dict(schema=ALLOW_SCHEMA, allowed=sorted(keys)), stream, indent=2)
            stream.write('\n')
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return dict(schema=ALLOW_SCHEMA, action='allow', allowed=sorted(keys), file=str(target))


# ------------------------------------------------------------------ the check

def _subject(listener):
    """listener:tcp:PORT, or listener:tcp:ADDRESS:PORT for a door on one address other than every address and the
    usual loopback (127.0.0.1, ::1): a port may have several."""
    endpoints = {_endpoint(a) for a in listener['addresses']}
    if len(endpoints) == 1 and not endpoints & {'any', '127.0.0.1', '::1'}:
        [address] = endpoints
        return f'listener:tcp:[{address}]:{listener["port"]}' if ':' in address else \
            f'listener:tcp:{address}:{listener["port"]}'
    return f'listener:tcp:{listener["port"]}'


def _finding(rule, listener, service, account, program, note=''):
    severity, techniques, summary = RULES[rule]
    shown = [f'[{a}]:{listener["port"]}' if a.version == 6 else f'{a}:{listener["port"]}'
             for a in listener['addresses']][:8]
    who = f' as {account}' if account else ''
    reach = 'from this machine only' if listener['scope'] == 'loopback' else 'from the network'
    detail = (f'{service} on port {listener["port"]} ({", ".join(shown)}), run by {program or "an unseen program"}'
              f'{who}, is reachable {reach}{note}')
    return dict(rule_id=rule, severity=severity, techniques=techniques, summary=summary, detail=detail,
                subject=_subject(listener), service=service, port=listener['port'],
                evidence=dict(program=program, account=account, addresses=shown, scope=listener['scope']))


def _listening(found):
    """Each port open to other computers, with the program behind it and the accounts it runs as, for the map from the
    network to root (ways_in). None where the program cannot be seen."""
    ports = {}
    for each in found:
        if each['scope'] != 'loopback':
            ports.setdefault(each['port'], []).extend(each['processes'])
    return [dict(port=port, program=next((p['program'] for p in held if p.get('program')), None),
                 accounts=sorted({name for p in held if (name := _account(p.get('uid')))}))
            for port, held in sorted(ports.items())][:MAX_LISTED]


def _in_front(found, view=None):
    """What this computer's own firewall does in front of each of these listeners. It is said beside a door, and never
    takes one off the list or lowers it: rules change, and a door is still open to whatever gets past them."""
    from . import firewall_view
    return firewall_view.beside([('tcp', each['port'], each['addresses']) for each in found
                                 if each['scope'] != 'loopback'], view=view)


def check(root='/', *, allowed_file=None, questions=None, found=None, view=None):
    """Ask every door this machine's listeners may be whether it lets a stranger in. Nothing is changed.

    `questions` replaces the probes ({service: ask(host, port, base)}), and `found` the listeners, for tests.
    """
    questions = dict(QUESTIONS, **(questions or {}))
    gaps = []
    try:
        permitted = allowed(allowed_file)
    except DoorsError as exc:
        permitted, gaps = set(), [str(exc)]
    if found is None:
        found, more = listeners(root)
        gaps += more
    local, zones = local_addresses(), link_local_interfaces()
    findings, kept_open, closed, asked = [], [], [], 0
    unasked_from_network, not_asked = set(), set()
    made = {}
    started = time.monotonic()

    def ask(listener, service):
        """The door's answer as `service` ('open', 'closed' or 'no_answer'), or None when it was not asked."""
        nonlocal asked
        targets = _targets(listener, local, zones)
        if not targets:
            gap = (f'port {listener["port"]} listens on {_target(listener)}, a link-local address no interface here '
                   'has now, so it was not asked')
            if gap not in gaps:
                gaps.append(gap)
            return None
        asked += 1
        if ipaddress.ip_address(targets[0]).is_loopback and listener['scope'] == 'network':
            unasked_from_network.add(listener['port'])
        try:
            return _ask(questions[service], targets, listener['port'], _base_url(listener))
        except Exception as exc:  # noqa: BLE001 - one service's answer must not end the check for the rest
            gaps.append(f'port {listener["port"]} could not be asked as {service}: {type(exc).__name__}')
            return None

    for index, listener in enumerate(found):
        if time.monotonic() - started > CHECK_BUDGET:
            left = sorted({str(rest['port']) for rest in found[index:]}, key=int)
            gaps.append(f'the questions took over {CHECK_BUDGET:.0f} seconds, so ports {", ".join(left)} were not '
                        'asked')
            not_asked.update(rest['port'] for rest in found[index:] if rest['scope'] != 'loopback')
            break
        candidates = recognise(listener)
        root_run = any(p['uid'] == 0 for p in listener['processes'])
        if listener['scope'] == 'loopback':
            # From this machine only, a door matters when it lets any account act as root: a code runner known by its
            # program or how it was started (not guessed from its port), run as root.
            candidates = [(s, b) for s, b in candidates if SERVICES[s]['runner'] and b != 'port' and root_run]
        process = listener['processes'][0] if listener['processes'] else {}
        program, account = process.get('program'), _account(process.get('uid'))
        settled, cut = False, False         # whether an answer was had, and whether a question could not be asked
        for service, _ in candidates:
            key = _key(service, listener['port'])
            if service == 'libvirt':
                if listener['scope'] == 'loopback':
                    continue
                holders = [p for p in listener['processes'] if os.path.basename(p['program'] or '') in LIBVIRT_SETTINGS]
                daemons = {os.path.basename(p['program']) for p in holders}
                daemon = daemons.pop() if len(daemons) == 1 else None
                holder = holders[0] if daemon else None
                answer = None
                # Its TLS port is not asked: the question, in plain text, would only break a TLS handshake there.
                if asked < MAX_PROBES and str(listener['port']) != _libvirt_tls_port(root, daemon, holder):
                    answer = ask(listener, service)
                if answer == 'open':
                    rule, note = 'OPEN_CODE_RUNNER', ', and answered without a login'
                elif answer == 'closed':
                    closed.append(key)
                    break
                else:
                    login = libvirt_login(root, daemon, listener['port'], holder)
                    if login == 'set':
                        closed.append(key)
                        break
                    rule = 'OPEN_CODE_RUNNER' if login == 'none' else 'REMOTE_CONTROL_UNVERIFIED'
                    note = ('; its settings take connections with no login' if login == 'none'
                            else "; it did not say whether it asks for a login, and neither do its settings")
            else:
                if asked >= MAX_PROBES:
                    cut = True
                    break
                answer = ask(listener, service)
                cut |= answer is None
                if answer in (None, 'no_answer'):
                    continue
                settled = True
                if answer != 'open':
                    closed.append(key)
                    break
                rule = 'ROOT_CODE_RUNNER_LOCAL' if listener['scope'] == 'loopback' else SERVICES[service]['rule']
                why = getattr(answer, 'why', None)
                note = f'; {why}' if why else ', and answered without a login'
            item = _finding(rule, listener, service, account, program, note)
            same = (item['subject'], rule, service)
            if same in made:
                # The same door on both address families (a program on 0.0.0.0 and [::]): one finding, both addresses.
                place, earlier = made[same]
                both = dict(earlier, addresses=earlier['addresses'] + [a for a in listener['addresses']
                                                                       if a not in earlier['addresses']])
                item = _finding(rule, both, service, account, program, note)
                if key in permitted:
                    kept_open[place] = dict(key=key, rule_id=item['rule_id'], detail=item['detail'])
                else:
                    findings[place] = item
                made[same] = place, both
                break
            if key in permitted:
                kept_open.append(dict(key=key, rule_id=item['rule_id'], detail=item['detail']))
                made[same] = len(kept_open) - 1, listener
            else:
                findings.append(item)
                made[same] = len(findings) - 1, listener
            break
        if cut and not settled and listener['scope'] != 'loopback':
            not_asked.add(listener['port'])
        if asked >= MAX_PROBES and (index < len(found) - 1 or (cut and not settled)):
            gaps.append(f'only the first {MAX_PROBES} services were asked')
            not_asked.update(rest['port'] for rest in found[index + 1:] if rest['scope'] != 'loopback')
            break
    if unasked_from_network:
        gaps.append('this machine has no network address to ask from, so ports ' +
                    ', '.join(map(str, sorted(unasked_from_network))) + ' were asked on loopback; a service that '
                    'trusts loopback, such as Redis in protected mode, may be reported open, and a separate loopback '
                    'listener on the same port answers in its place')
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['port']))
    front = _in_front(found, view)
    for finding in findings:
        said = front['ports'].get(f'tcp:{finding["port"]}')
        if said and finding['rule_id'] != 'ROOT_CODE_RUNNER_LOCAL':
            finding.update(firewall=said['answer'], firewall_text=said['text'])
    return dict(firewall=front, listening=_listening(found), schema=SCHEMA, action='check', checked_at=_now(),
                findings=findings, allowed=kept_open,
                closed=sorted(set(closed)), asked=asked, not_asked=sorted(not_asked), gaps=gaps,
                note='Each open door: bind it to 127.0.0.1, give it a password or token, or stop it. '
                     '`megalodon doors allow SERVICE:PORT` records one you keep open on purpose. Nothing was changed.')
