"""AI assistants on this machine that another device can steer: ChatGPT's Codex, Claude, Gemini's Antigravity, Grok.

Each of these assistants has a remote mode of its own. The owner starts a task at the desk and goes on from a phone:
the assistant keeps running here, with the files and commands of the account it runs as. Whoever holds that assistant
account, or a paired phone, can do the same. `check` says where such a mode is on, and what makes one worth a look.

What can be told, and what cannot:

* A remote mode given on the command line, kept as a background service, or turned on for every session in a settings
  file, is seen. So is a control port that the network can reach.
* One turned on inside a running session (`/remote-control`, `/remote`) leaves nothing here to read, so a running
  assistant without a visible mode is listed as `cannot_tell`, never as safe.
* Whether anyone is connected, and who, is not known here. The connection is an outgoing HTTPS one to the same
  provider that ordinary use reaches, so neither traffic nor a port tells the two apart.
* A program is known by its own name and arguments. One that was renamed is missed, and one that borrows a name is not.

ARTEX is an AI-driven penetration testing platform. It runs on the attacker's machine, so a machine it attacks sees its
scans and probes (`docs/automated-campaigns.md`) and never its model traffic. Only a copy running *here* is named here.

Read-only. Command lines hold session names and may hold secrets: they are read to recognise a mode, and are never
kept or printed. Nothing is stopped or changed.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import pwd
import re
import stat
import tempfile
import tomllib

from .process_network import TEMPORARY, _program_kind, _short, folded, runs

SCHEMA = 'megalodon-ai-assistants-v1'
ALLOW_SCHEMA = 'megalodon-ai-assistants-allow-v1'
DEFAULT_ALLOWED = '~/.config/megalodon/ai-assistants.json'
MAX_PROCESSES = 65536
MAX_ARGV = 32768
MAX_SETTINGS = 1024 * 1024
MAX_HOMES = 256
MAX_ALLOWED = 256
MAX_PIDS = 8
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
LEAD = 'It is a lead, not a sign of an attack: using it yourself looks the same.'

# Worst first. rule: (severity, ATT&CK techniques, meaning)
RULES = {
    'AI_REMOTE_CONTROL_OUT_OF_PLACE': (
        'HIGH', ['T1219'],
        'An AI assistant that another device can steer runs where a person would not put it: from a temporary folder, '
        'or under an account no person uses. Intruders use ordinary remote tools this way.'),
    'AI_ATTACK_AGENT': (
        'HIGH', ['T1588.007'],
        'A program named like ARTEX, an AI-driven penetration testing platform, runs on this machine. That is expected '
        'only if you test your own systems with it.'),
    'AI_REMOTE_CONTROL_NO_APPROVALS': (
        'HIGH', ['T1219'],
        'An AI assistant that another device can steer runs commands without asking. Whoever holds the assistant '
        'account can run anything here that this account can. ' + LEAD),
    'AI_CONTROL_PORT': (
        'MEDIUM', ['T1219', 'T1133'],
        'An AI assistant takes instructions on a port that other machines can reach. ' + LEAD),
    'AI_REMOTE_CONTROL_STANDING': (
        'MEDIUM', ['T1219'],
        'An AI assistant that another device can steer keeps running with no terminal to see it in, runs as root, or '
        'is set to turn its remote mode on by itself. ' + LEAD),
    'AI_REMOTE_CONTROL': (
        'LOW', ['T1219'],
        'An AI assistant here can be steered from another device signed in to the same assistant account. ' + LEAD),
}
_WORST = tuple(RULES)
# What an allow entry covers: KIND:ACCOUNT, KIND:ACCOUNT:no-approvals or KIND:ACCOUNT:port. No entry covers an
# assistant that is out of place.
_SCOPES = {'': {'AI_REMOTE_CONTROL', 'AI_REMOTE_CONTROL_STANDING', 'AI_ATTACK_AGENT'},
           'no-approvals': {'AI_REMOTE_CONTROL', 'AI_REMOTE_CONTROL_STANDING', 'AI_REMOTE_CONTROL_NO_APPROVALS'},
           'port': {'AI_REMOTE_CONTROL', 'AI_REMOTE_CONTROL_STANDING', 'AI_CONTROL_PORT'}}

# The assistants, as their own documentation and command-line help describe them in December 2026.
# names: how the program is called; package: a folder in the path of a script it is run from; valued: options before
# the subcommand that take the next argument; unasked: options that turn approvals off; off: how to turn it off.
ASSISTANTS = {
    'claude': dict(
        label='Claude (Claude Code)', names=('claude',), package='/@anthropic-ai/claude-code/',
        folder='/claude/versions/',
        valued=('--model', '--settings', '--permission-mode', '--add-dir', '--agent', '--effort', '-n', '--name',
                '--mcp-config', '--debug-file', '--session-id'),
        unasked=('--dangerously-skip-permissions',),
        off='press Ctrl+C where `claude remote-control` runs, or run /remote-control in the session and disconnect. To '
            'keep it off, set "disableRemoteControl": true in ~/.claude/settings.json',
        look='type /remote-control in the session, or see the session list at claude.ai/code'),
    'codex': dict(
        label='ChatGPT (Codex)', names=('codex', 'codex.js'), package='/@openai/codex/', folder=None,
        valued=('-c', '--config', '--enable', '--disable', '-m', '--model', '-p', '--profile', '-s', '--sandbox', '-C',
                '--cd', '--add-dir', '-a', '--ask-for-approval', '--local-provider', '--remote',
                '--remote-auth-token-env', '-i', '--image'),
        unasked=('--dangerously-bypass-approvals-and-sandbox', '--yolo'),
        off='codex remote-control stop',
        look='type /daemon in the session, or see Connections in the ChatGPT app\'s settings'),
    'gemini': dict(
        label='Gemini (Antigravity)', names=('agy',), package=None, folder=None,
        valued=('--mode', '--model', '--effort', '--agent', '--add-dir', '--settings', '--log-file', '--conversation',
                '--project'),
        unasked=('--dangerously-skip-permissions',),
        off='agy remote-control stop, or /remote-control off in the session',
        look='run `agy remote-control status`, or type /remote-control in the session'),
    'grok': dict(
        label='Grok (Grok Build)', names=('grok',), package='/@xai-official/grok/', folder=None,
        valued=(), unasked=('--always-approve', '--yolo', '--dangerously-skip-permissions'),
        off='run /remote in the session, select Remote Control and press x. To keep it off, set remote_control = false '
            'under [features] in ~/.grok/config.toml',
        look='type /remote in the session: it lists the paired devices'),
}
ARTEX_NAMES = frozenset({'artex', 'artex-runner', 'artex-egress-proxy', 'artex-mcp-server', 'artex-mcp-bridge',
                         'artex-nmap'})
ARTEX_OFF = 'if you did not start it, take the machine off the network and keep the evidence before you stop it'
KINDS = (*ASSISTANTS, 'artex')
ANTIGRAVITY_SERVICE = 'antigravity-cli-daemon'
_CONTAINER = re.compile(r'docker|containerd|libpod|kubepods|crio|lxc')
_ACCOUNT = re.compile(r'[A-Za-z0-9_.][A-Za-z0-9_.@-]{0,63}')


class AssistantError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# ---------------------------------------------------------------- what one command line says

def recognise(argv, exe=''):
    """(kind, its own arguments) for an assistant's process, or None.

    The name it was started under decides, not its file: Claude's program also runs as `rg` and `ugrep`, whose
    arguments are search text."""
    if not argv:
        return None
    started = argv[0]
    name = started.rsplit('/', 1)[-1]
    if name in ARTEX_NAMES:
        return 'artex', argv[1:]
    for kind, about in ASSISTANTS.items():
        if name in about['names'] or (about['folder'] and about['folder'] in started):
            return kind, argv[1:]
    program = exe or started
    if _program_kind(program, name) is None:
        return None
    found = runs(program, argv)
    if not found or found[0] != 'file' or not found[1] or found[1] not in argv:
        return None
    script = found[1]
    base = script.rsplit('/', 1)[-1]
    for kind, about in ASSISTANTS.items():
        if base in about['names'] or (about['package'] and about['package'] in script):
            return kind, argv[argv.index(script, 1) + 1:]
    return None


def _subcommand(args, valued):
    """(the first argument that is no option, those after it)."""
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == '--':
            return None, []
        if not arg.startswith('-'):
            return arg, args[index + 1:]
        index += 2 if arg in valued else 1
    return None, []


def _option(args, name):
    """Whether option `name` is among `args`, before `--`, and its value when written with `=` or as the next one."""
    for index, arg in enumerate(args):
        if arg == '--':
            break
        if arg == name:
            return True, args[index + 1] if index + 1 < len(args) else None
        if arg.startswith(name + '='):
            return True, arg[len(name) + 1:]
    return False, None


def _open_address(url):
    """The address of a ws:// listener that other machines can reach, or None."""
    match = re.fullmatch(r'wss?://(\[[0-9A-Fa-f:.]+\]|[^:/\[\]]+)(?::[0-9]{1,5})?/?', url or '')
    if not match:
        return None
    host = match.group(1).strip('[]')
    return None if host == 'localhost' or host == '::1' or host.startswith('127.') else host


def modes(kind, args):
    """What an assistant's arguments say: a set of 'remote', 'unasked', 'port' and 'port_no_login'."""
    if kind == 'artex':
        return set()
    about, found = ASSISTANTS[kind], set()
    command, rest = _subcommand(args, about['valued'])
    if kind == 'claude':
        if command in ('remote-control', 'rc') or any(_option(args, n)[0] for n in ('--remote-control', '--rc')):
            found.add('remote')
    elif kind == 'codex':
        # `remote-control stop` and `pair` end at once. `codex --remote` steers another machine from here.
        if command == 'remote-control' and not {'stop', 'pair', 'help'} & set(rest[:1]):
            found.add('remote')
        if command == 'app-server':
            if _option(rest, '--remote-control')[0]:
                found.add('remote')
            if _open_address(_option(rest, '--listen')[1]):
                found |= {'remote', 'port'}
                if not _option(rest, '--ws-auth')[0]:
                    found.add('port_no_login')
    elif kind == 'gemini':
        if (command == 'remote-control' and not {'stop', 'status', 'help'} & set(rest[:1])) \
                or _option(args, '--remote-control')[0]:
            found.add('remote')
    if any(_option(args, name)[0] for name in about['unasked']) \
            or _option(args, '--permission-mode')[1] == 'bypassPermissions':
        found.add('unasked')
    return found


# ---------------------------------------------------------------- the processes

def _account(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)


def _script(proc, argv, index):
    """The full path of the assistant's own file, `argv[index]`, or '' when the command line does not give one."""
    started = argv[index]
    if started.startswith('/'):
        return started
    if index == 0 and '/' not in started:
        return ''                                               # a name, not a path
    try:
        return os.path.normpath(os.path.join(os.readlink(proc / 'cwd'), started))
    except OSError:
        return ''


def _process(proc):
    """One assistant process as a row, or None. Its arguments go no further than this function."""
    with open(proc / 'cmdline', 'rb') as stream:
        raw = stream.read(MAX_ARGV)
    argv = [part.decode('utf-8', 'replace') for part in raw.rstrip(b'\0').split(b'\0')] if raw else []
    try:
        exe = os.readlink(proc / 'exe').removesuffix(' (deleted)')
    except OSError:
        exe = ''                                                # another account's: its command line is still readable
    known = recognise(argv, exe)
    if known is None:
        return None
    kind, args = known
    text = (proc / 'stat').read_text('utf-8', 'replace')
    fields = text[text.rindex(')') + 2:].split()
    uid = os.stat(proc).st_uid
    try:
        group = (proc / 'cgroup').read_text('utf-8', 'replace')
    except OSError:
        group = ''
    said = modes(kind, args)
    if kind == 'gemini' and ANTIGRAVITY_SERVICE in group:
        said |= {'remote', 'service'}
    if int(fields[4]) == 0:
        said.add('no_terminal')
    if uid == 0:
        said.add('root')
    ran = exe if exe and _program_kind(exe, '') is None else _script(proc, argv, len(argv) - len(args) - 1) or exe
    if folded(ran or '/').startswith(TEMPORARY):
        said.add('temporary')
    # A container numbers its accounts as it likes, so only this machine's own are judged.
    if (0 < uid < 1000 or uid == 65534) and not _CONTAINER.search(group):
        said.add('service_account')
    return dict(kind=kind, account=_account(uid), pid=int(proc.name), said=said, program=_short(ran) if ran else None)


def processes(root='/'):
    """The assistants running now, and what could not be read."""
    rows, gaps, unread = [], [], 0
    try:
        pids = sorted(int(e.name) for e in os.scandir(Path(root, 'proc')) if e.name.isdigit())
    except OSError:
        return rows, ['/proc could not be listed, so running assistants are unknown']
    if len(pids) > MAX_PROCESSES:
        gaps.append(f'only the first {MAX_PROCESSES} processes were read')
    for pid in pids[:MAX_PROCESSES]:
        try:
            row = _process(Path(root, 'proc', str(pid)))
        except (FileNotFoundError, ProcessLookupError):
            continue                                            # it ended
        except (OSError, ValueError, IndexError):
            unread += 1
            continue
        if row:
            rows.append(row)
    if unread:
        gaps.append(f'{unread} process{"es" * (unread != 1)} could not be read')
    return rows, gaps


# ---------------------------------------------------------------- the settings files

def _settings(path, parse, *, follow):
    """A settings file as a mapping, None when there is none. Raises AssistantError when it cannot be told."""
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | (0 if follow else os.O_NOFOLLOW))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise AssistantError(f'{path} could not be read ({exc.strerror})') from None
    with os.fdopen(handle, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise AssistantError(f'{path} is not a regular file')
        data = stream.read(MAX_SETTINGS + 1)
    try:
        value = parse(data.decode('utf-8')) if len(data) <= MAX_SETTINGS else None
    except (ValueError, RecursionError):
        value = None
    if type(value) is not dict:
        raise AssistantError(f'{path} could not be understood')
    return value


def _homes(root):
    """(account, home folder) of the accounts whose settings this account may read."""
    if os.geteuid() != 0:
        try:
            me = pwd.getpwuid(os.getuid())
            return [(me.pw_name, me.pw_dir)]
        except KeyError:                                        # an account with no entry, as in some containers
            return [(str(os.getuid()), os.environ.get('HOME', ''))]
    people = [(p.pw_name, p.pw_dir) for p in pwd.getpwall() if p.pw_uid == 0 or 1000 <= p.pw_uid < 65534]
    return list(dict.fromkeys(people))


def _service(folder):
    """What Antigravity's service file says: 'on' when it starts by itself, 'off' when it is masked, 'cannot_tell'
    when it is only there, None when it is not. One that runs now is seen among the processes."""
    unit = folder / f'{ANTIGRAVITY_SERVICE}.service'
    if not os.path.lexists(unit):
        return None
    if unit.is_symlink() and os.readlink(unit) == '/dev/null':
        return 'off'
    started = any(os.path.lexists(link / unit.name) for kind in ('wants', 'requires') for link in folder.glob(f'*.{kind}'))
    return 'on' if started else 'cannot_tell'


def settings(root='/', homes=None):
    """[(kind, account, 'on', 'off' or 'cannot_tell')] from the settings files, and what could not be read. Nothing else in a
    settings file is looked at."""
    found, gaps = [], []
    follow = os.geteuid() != 0                                  # root does not follow a link an account made

    def read(path, parse):
        try:
            return _settings(Path(root, str(path).lstrip('/')), parse, follow=follow) or {}
        except AssistantError as exc:
            gaps.append(str(exc))
            return {}

    managed = read('/etc/claude-code/managed-settings.json', json.loads)
    homes = _homes(root) if homes is None else homes
    if len(homes) > MAX_HOMES:
        gaps.append(f'only the settings of the first {MAX_HOMES} of {len(homes)} accounts were read')
    for account, home in homes[:MAX_HOMES]:
        if not home.startswith('/'):
            gaps.append(f'the home folder of {account} is not known, so its settings were not read')
            continue
        mine = read(f'{home}/.claude/settings.json', json.loads)
        if managed.get('disableRemoteControl') is True or mine.get('disableRemoteControl') is True:
            found.append(('claude', account, 'off'))
        elif managed.get('remoteControlAtStartup', mine.get('remoteControlAtStartup')) is True:
            found.append(('claude', account, 'on'))
        features = read(f'{home}/.grok/config.toml', tomllib.loads).get('features')
        if type(features) is dict and features.get('remote_control') is False:
            found.append(('grok', account, 'off'))
        try:
            service = _service(Path(root, f'{home}/.config/systemd/user'.lstrip('/')))
        except OSError as exc:
            gaps.append(f'the background services of {account} could not be read ({exc.strerror})')
            service = None
        if service:
            found.append(('gemini', account, service))
    return found, gaps


# ---------------------------------------------------------------- what the owner allows

def _allowed_path(path=None):
    return Path(path or DEFAULT_ALLOWED).expanduser()


def _key(text):
    kind, _, rest = str(text).partition(':')
    account, _, scope = rest.partition(':')
    if kind not in KINDS or not _ACCOUNT.fullmatch(account) or scope not in _SCOPES or (':' in rest) != bool(scope) \
            or (kind == 'artex' and scope) or (scope == 'port' and kind != 'codex'):
        raise AssistantError(f'{text!r} is not ASSISTANT:ACCOUNT, ASSISTANT:ACCOUNT:no-approvals or codex:ACCOUNT:port; '
                             f'assistants: {", ".join(KINDS)}')
    return f'{kind}:{account}' + (f':{scope}' if scope else '')


def allowed(path=None):
    """The recorded entries. A file another account could have written is refused."""
    target = _allowed_path(path)
    try:
        info = target.lstat()
    except FileNotFoundError:
        return set()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SETTINGS:
        raise AssistantError(f'{target} is not a list of allowed assistants')
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise AssistantError(f'{target} can be changed by another account: refusing to trust it')
    try:
        data = json.loads(target.read_text('utf-8'))
        if data['schema'] != ALLOW_SCHEMA or type(data['allowed']) is not list or len(data['allowed']) > MAX_ALLOWED:
            raise ValueError
        return {_key(entry) for entry in data['allowed']}
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise AssistantError(f'{target} is not a list of allowed assistants') from None


def allow(entry, path=None):
    """Record a remote mode you use on purpose."""
    keys = allowed(path) | {_key(entry)}
    if len(keys) > MAX_ALLOWED:
        raise AssistantError(f'more than {MAX_ALLOWED} allowed assistants')
    target = _allowed_path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temporary = tempfile.mkstemp(prefix='.ai-assistants-', dir=target.parent)
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(dict(schema=ALLOW_SCHEMA, allowed=sorted(keys)), stream, indent=2)
            stream.write('\n')
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return dict(schema=ALLOW_SCHEMA, action='allow', allowed=sorted(keys), file=str(target))


# ---------------------------------------------------------------- the check

_WORDS = (('service', 'it is a background service'), ('no_terminal', 'it runs with no terminal'),
          ('at_startup', 'a setting turns its remote mode on by itself'), ('root', 'it runs as root'),
          ('unasked', 'it was started not to ask before it runs a command'),
          ('port', 'it listens on an address other machines can reach'),
          ('port_no_login', 'no login for that port is on its command line'),
          ('temporary', 'its program is in a temporary folder'),
          ('service_account', 'no person uses the account it runs as'))


def _rules(kind, processes_said, at_startup):
    """The rules one assistant of one account meets. Signs count together only within one process."""
    found = set()
    if kind == 'artex':
        return {'AI_ATTACK_AGENT'} if processes_said else set()
    if at_startup:
        found.add('AI_REMOTE_CONTROL_STANDING')
    for said in processes_said:
        if 'remote' not in said:
            continue
        found.add('AI_REMOTE_CONTROL')
        if said & {'service', 'no_terminal', 'root'}:
            found.add('AI_REMOTE_CONTROL_STANDING')
        if 'unasked' in said:
            found.add('AI_REMOTE_CONTROL_NO_APPROVALS')
        if 'port' in said:
            found.add('AI_CONTROL_PORT')
        if said & {'temporary', 'service_account'}:
            found.add('AI_REMOTE_CONTROL_OUT_OF_PLACE')
    return found


def _allow_as(rule, subject):
    if rule == 'AI_REMOTE_CONTROL_OUT_OF_PLACE':
        return None
    return subject + {'AI_REMOTE_CONTROL_NO_APPROVALS': ':no-approvals', 'AI_CONTROL_PORT': ':port'}.get(rule, '')


def check(root='/', *, allowed_file=None, found=None, configured=None):
    """Which assistants run here, and which of them another device can steer. Nothing is changed.

    `found` replaces the processes and `configured` the settings, for tests."""
    gaps = []
    try:
        permitted = allowed(allowed_file)
    except AssistantError as exc:
        permitted, gaps = set(), [str(exc)]
    if found is None:
        found, more = processes(root)
        gaps += more
    if configured is None:
        configured, more = settings(root)
        gaps += more
    switches = {(kind, account): state for kind, account, state in configured}
    groups = {}
    for row in found:
        groups.setdefault((row['kind'], row['account']), []).append(row)
    findings, kept, listed = [], [], []
    for kind, account in sorted(set(groups) | {key for key, state in switches.items() if state != 'off'}):
        rows, switch = groups.get((kind, account), []), switches.get((kind, account))
        label = ASSISTANTS[kind]['label'] if kind in ASSISTANTS else 'ARTEX'
        subject = f'{kind}:{account}'
        remote = [row for row in rows if 'remote' in row['said']]
        met = _rules(kind, [row['said'] for row in rows], switch == 'on')
        state = 'on' if met else 'off' if switch == 'off' else 'cannot_tell'
        if kind != 'artex':
            seen = dict(assistant=label, account=account, processes=len(rows), remote_control=state)
            if state == 'cannot_tell':
                seen['look'] = ASSISTANTS[kind]['look']
            listed.append(seen)
        if not met:
            continue
        covered = set().union(*(_SCOPES[scope] for scope in _SCOPES
                                if subject + (f':{scope}' if scope else '') in permitted))
        left = met - covered
        if not left:
            kept.append(dict(key=subject, rules=sorted(met)))
            continue
        rule = min(left, key=_WORST.index)
        severity, techniques, summary = RULES[rule]
        shown = remote or (rows if kind == 'artex' else [])
        signs = set().union(*(row['said'] for row in shown)) if shown else set()
        if switch == 'on':
            signs.add('at_startup')
        if rule == 'AI_CONTROL_PORT' and 'port_no_login' in signs:
            severity = 'HIGH'
        why = [words for sign, words in _WORDS if sign in signs and kind != 'artex']
        off = ASSISTANTS[kind]['off'] if kind in ASSISTANTS else ARTEX_OFF
        opening = (f'A program named like ARTEX runs as {account}' if kind == 'artex' else
                   f'{label} of account {account} can be steered from another device' if remote else
                   f'{label} of account {account} is set to accept other devices whenever it runs')
        findings.append(dict(
            rule_id=rule, severity=severity, techniques=techniques, summary=summary,
            detail=opening + (f': {"; ".join(why)}' if why else ''), subject=subject, assistant=kind, account=account,
            turn_off=off, allow_as=_allow_as(rule, subject),
            evidence=dict(program=shown[0]['program'] if shown else None, pids=[row['pid'] for row in shown[:MAX_PIDS]],
                          processes=len(shown), signs=sorted(signs))))
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['subject']))
    if os.geteuid() != 0:
        gaps.append('only this account\'s settings were read, and other accounts\' programs may be hidden; run as root '
                    'to cover every account')
    return dict(schema=SCHEMA, action='check', checked_at=_now(), findings=findings, allowed=kept, assistants=listed,
                gaps=gaps, action_authority='none',
                note='This says which assistants can be steered from elsewhere, not that anyone is connected or who. '
                     'cannot_tell means a remote mode may have been turned on inside the session. Assistants in a web '
                     'browser, and desktop apps with no program of these names, are not covered. '
                     '`megalodon assistants allow` records one you use on purpose. Nothing was changed.')
