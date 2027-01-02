"""Which secrets could a broken-into account read? The list to replace after a break-in.

`exposed_secrets` reports secrets that people other than their owner can read. After a break-in the question is
another one: a web server's own key file, closed to everybody else, is lost with the web server. `megalodon secrets
reach` takes an account, a service or an incident, and lists what that account could read, in the order to replace it.

Read-only. It shows the kind of a secret, its file, and why the account can read it: never a value, its length or a
fingerprint. It cannot show that something was read, and an empty list does not say nothing was stolen.
"""
from __future__ import annotations

import contextlib
import glob
import itertools
import os
from pathlib import Path
import re
import stat
import time

from . import credential_watch, exposed_secrets as sc

SCHEMA = 'megalodon-secret-reach-v1'
MAX_LISTED = 2000
UNIT_FOLDERS = ('/etc/systemd/system', '/run/systemd/system', '/usr/local/lib/systemd/system', '/usr/lib/systemd/system',
                '/lib/systemd/system')
UNIT_NAME = re.compile(r'[A-Za-z0-9:_.@\\-]{1,200}')
# In the order to replace them: what opens the most other doors first.
GROUPS = (
    ('passwords', 'Password stores',
     'Change the master password, or the passphrase of the key for `pass`. A copy that was taken still opens with the old '
     'one, so replace the passwords in it too, mail and bank first.'),
    ('cloud', 'Cloud and code-hosting keys',
     'Make a new key, switch to it, then delete the old one. Turning a key off may not end sessions and temporary '
     'access already made with it: revoke those too. Then read the provider\'s own log for what the key did.'),
    ('sign_in', 'Sign-in and signing keys',
     'Make a new key or password, and remove the old public key everywhere it is accepted. Replacing a key that signs '
     'sessions signs everybody out, which is what you want here. Revoke a certificate whose key is listed.'),
    ('ai', 'AI service keys',
     'Make a new key, delete the old one, and look at the usage and the bill.'),
    ('database', 'Databases and passwords in addresses',
     'Change the password, then end the connections that are already open. Look for accounts you did not add.'),
    ('other', 'Everything else',
     'Replace it where it was issued, and end any session made with it.'),
)
ADVICE = {name: advice for name, _, advice in GROUPS}
TITLES = {name: title for name, title, _ in GROUPS}
KINDS = {'AWS access key': 'cloud', 'GitHub token': 'cloud', 'GitLab token': 'cloud', 'npm token': 'cloud',
         'PyPI token': 'cloud', 'Google API key': 'cloud', 'Anthropic API key': 'ai', 'password in a URL': 'database',
         'private key': 'sign_in', 'encrypted private key': 'sign_in'}
FILES = (('cloud', ('/.aws/', '/.docker/', '/.kube/', '/.config/gcloud/', '/.config/gh/', '/.azure/', '/.terraform.d/',
                    '/.git-credentials', '/.npmrc', '/.pypirc', '/.vault-token', '/etc/rancher/', '/etc/kubernetes/')),
         ('database', ('/.pgpass', '/.my.cnf', '/etc/mysql/')))
# A setting whose name says it holds a secret. Only its name is kept.
SETTING = re.compile(
    r'''^[ \t]*(?:(?:export[ \t]+)?(?:(?:const|let|var)[ \t]+)?|define\([ \t]*|[-$][ \t]?)?['"]?(?P<name>[A-Za-z_][A-Za-z0-9_.-]{0,80})['"]?[ \t]*'''
    r'''(?:=>|[:=,])[ \t]*(?P<quote>['"]?)(?P<value>[^\s'"#]{6,})''', re.M)
SECRET_NAME = re.compile(r'passw|passphrase|(?:^|[_.-])pass$|secret|token|(?:api|access|private|signing|encryption|app|auth|master|'
                         r'account|service)[_.-]?key|(?:^|[_.-])(?:jwt|salt)(?:$|[_.-])', re.I)
NOT_A_VALUE = re.compile(r'(?:file|path|url|uri|dir|name|id|ttl|expiry|expires|length|policy|type|timeout|endpoint|'
                         r'enabled|required|min|max|days|host|namespace)$', re.I)
# In a program, `token = next_token` is a variable. Only a quoted value that looks made, not a word, is a setting.
PROGRAMS = ('.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.php', '.rb', '.pl', '.java', '.go', '.rs', '.c', '.h',
            '.cs', '.lua', '.kt', '.scala', '.inc')
REFERENCE = re.compile(r'[${(<\[]|^%[({]|^(?:true|false|null|none|nil|undefined)[,;]?$', re.I)
SETTING_GROUPS = (
    ('ai', re.compile(r'openai|anthropic|claude|gemini|mistral|openrouter|hugging|cohere|deepseek|(?:^|_)hf_', re.I)),
    ('cloud', re.compile(r'aws|azure|gcp|google|github|gitlab|cloudflare|digitalocean|hetzner|docker|npm|vault', re.I)),
    ('database', re.compile(r'(?:^|[_.-])db(?:$|[_.-])|database|mysql|maria|postgres|(?:^|_)pg|redis|mongo|sql', re.I)),
    ('sign_in', re.compile(r'jwt|sign|session|secret_?key|app_?key|salt|oauth|sso|saml|ldap|auth', re.I)),
)
# What the credential watch knows beside that: (its kind, group, what). Such a file is named and never opened.
WATCHED = (('ai', 'ai', 'login of an AI tool'), ('passwords', 'passwords', 'password store'),
           ('cloud', 'cloud', 'credential file'), ('slack', 'other', 'Slack sign-in'),
           ('signal', 'other', 'Signal messages and their key'))
MORE = (('.config/solana/id.json', 'other', 'wallet key: move what it holds to a new wallet'),
        ('/run/NetworkManager/system-connections/*', 'sign_in', 'saved Wi-Fi password'),
        ('/etc/netplan/90-NM-*.yaml', 'sign_in', 'saved Wi-Fi password'))
CANNOT_SEE = (
    'keys in a running program\'s memory or environment, including ones it fetched from elsewhere',
    'secrets in a format this does not know, in binary files, or past the first MiB of a file',
    'folders of installed code and history, such as .git, vendor and node_modules',
    'keys kept on other computers that this one can sign in to',
    'whether anything was read',
)


class ReachError(ValueError):
    pass


# ------------------------------------------------------------------ whose reach

def _unit(root, name):
    """A systemd service's own settings: [(key, value)], drop-ins after the unit, or None when there is no such unit."""
    if not UNIT_NAME.fullmatch(name):
        raise ReachError(f'not a service name: {sc._shown_path("/" + name[:40], "/")[1:]!r}')
    name = name if name.endswith('.service') else name + '.service'
    template = name.partition('@')[0] + '@.service'          # of app@site.example.service, app@.service
    names = [name] + ([template] if '@' in name and name != template else [])
    texts, drop = [], {}
    for candidate in names:
        for folder in UNIT_FOLDERS:
            try:
                texts.append(Path(root, folder.lstrip('/'), candidate).read_text('utf-8', 'replace'))
                break
            except OSError:
                continue
        if texts:
            break
    if not texts:
        return None
    for candidate in names:
        for folder in UNIT_FOLDERS:
            try:
                for path in Path(root, folder.lstrip('/'), candidate + '.d').glob('*.conf'):
                    drop.setdefault(path.name, path)     # the first folder wins for one file name, as in systemd
            except OSError:
                continue
    for _, path in sorted(drop.items()):
        try:
            texts.append(path.read_text('utf-8', 'replace'))
        except OSError:
            continue
    settings, section = [], ''
    for text in texts:
        for raw in re.sub(r'\\\n[ \t]*', ' ', text).splitlines():
            line = raw.strip()
            if line.startswith('['):
                section = line
            elif section == '[Service]' and '=' in line and line[0] not in '#;':
                key, _, value = line.partition('=')
                settings.append((key.strip(), value.strip()))
    return settings


def _last(settings, key, default=''):
    return next((v for k, v in reversed(settings) if k == key), default)


def _service(root, accounts, name):
    """(account name, extra group IDs, files systemd reads for it, folders to add, notes,
    whether Group= takes the place of the account's own group)."""
    settings = _unit(root, name)
    if settings is None:
        raise ReachError(f'no service {name} is installed here; name the account it runs as with --account')
    user, notes, files, given = _last(settings, 'User'), [], [], []
    dynamic = _last(settings, 'DynamicUser').lower() in ('yes', 'true', '1', 'on', 'y', 't')
    # An account made at start is named after the service when no name is given, unless one of that name exists.
    user = user or (name.removesuffix('.service') if dynamic else 'root')
    if dynamic and user not in {person[0] for person in accounts.people}:
        raise ReachError(f'{name} runs as an account made when it starts, which cannot be looked up here')
    if user == 'root' or user == '0':
        notes.append(f'{name} starts as root. Programs such as nginx and Apache then do their work as another account, '
                     'often www-data: run this again with --account for that one')
    by_name = {label: gid for gid, label in accounts.names.items()}
    def numbers(value):
        return {by_name[g] if g in by_name else int(g) for g in value.split() if g in by_name or g.isdecimal()}

    groups = set()
    for key, value in settings:
        if key == 'SupplementaryGroups':
            groups = groups | numbers(value) if value else set()       # an empty one clears those before it
        elif key == 'EnvironmentFile':
            files = [*files, value.lstrip('-').strip('"\'')] if value else []
        elif key in ('LoadCredential', 'LoadCredentialEncrypted') and ':' in value:
            given.append(value.partition(':')[2])
    if any(k == 'Environment' and SECRET_NAME.search(v.partition('=')[0]) for k, v in settings):
        notes.append(f'{name} also has a setting in its own unit file that looks like a secret (Environment=): any '
                     'account here can read it there')
    own = numbers(_last(settings, 'Group'))
    groups |= own
    for path in files:
        if any(c in path for c in '*?['):
            found = glob.iglob(os.path.join(glob.escape(root), path.lstrip('/')))
            given += [sc._shown_path(p, root) for p in sorted(itertools.islice(found, MAX_LISTED))]
        else:
            given.append(path)
    if any('%' in path for path in given):
        notes.append(f'{name} is given a file whose name systemd fills in (%), which is not followed here: read '
                     '`systemctl cat` for it')
    folder = _last(settings, 'WorkingDirectory').lstrip('-')
    return user, frozenset(groups), [g for g in given if g.startswith('/')], [folder] if folder.startswith('/') else [], notes, bool(own)


@contextlib.contextmanager
def _as_its_owner(ledger):
    """With sudo, read a ledger of the person who typed it as that person: the check that a private file belongs to
    who reads it then stays as strict as it is, and root opens nothing of theirs. Anyone else's stays refused."""
    import pwd

    from . import response_engine
    owner = None
    if ledger and os.geteuid() == 0 and os.environ.get('SUDO_UID', '').isdecimal():
        for path in (os.path.expanduser(ledger), response_engine.observations_path(ledger)):
            with contextlib.suppress(OSError):
                owner = os.lstat(path).st_uid
                break
    if not owner or owner != int(os.environ['SUDO_UID']):
        yield
        return
    try:
        person = pwd.getpwuid(owner)
    except KeyError:
        raise ReachError('the account that owns the ledger is not on this computer') from None
    groups, group, home = os.getgroups(), os.getegid(), os.environ.get('HOME')
    try:
        os.setgroups([person.pw_gid])
        os.setegid(person.pw_gid)
        os.seteuid(owner)
        os.environ['HOME'] = person.pw_dir       # the other records beside an incident are theirs too
        yield
    finally:
        os.seteuid(0)
        os.setegid(group)
        os.setgroups(groups)
        os.environ.pop('HOME', None)
        if home is not None:
            os.environ['HOME'] = home


def _incident(identifier, accounts, paths):
    """(account names an incident names or whose service it names, the incident's ID, notes)."""
    from . import timeline
    with _as_its_owner(paths.get('ledger')):
        story = timeline.show(identifier, **paths)
    known = {name: uid for name, uid, _ in accounts.people}
    chosen, programs = set(), set()
    for event in story['events']:
        if event['kind'] != 'finding':
            continue
        entities = event.get('entities') or {}
        chosen |= {a for a in entities.get('account', ()) if a in known}
        service = event.get('service')
        if isinstance(service, str) and service.startswith('/'):
            programs.add(service)
    running = set()
    for program in programs:
        running |= _running_as(program)
    chosen |= {name for name, uid in known.items() if uid in running and uid}
    notes = []
    if running and not running - {0}:
        chosen.add('root')
    if not chosen:
        raise ReachError(f'incident {story["incident"]} names no account or running service of this computer: give the '
                         'account with --account, such as www-data for many web servers')
    return sorted(chosen), story['incident'], notes


def _running_as(program, proc='/proc'):
    found = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdecimal()]
    except OSError:
        return found
    for pid in pids:
        try:
            if os.readlink(f'{proc}/{pid}/exe').removesuffix(' (deleted)') == program:
                found.add(os.stat(f'{proc}/{pid}').st_uid)
        except OSError:
            continue
    return found


# ------------------------------------------------------------------ what it can read

def _why(reach, shown, info, uid, groups, accounts):
    """Why this account can open the file, or None when it cannot."""
    if uid == 0:
        return 'root can read every file'
    acl = reach._acl(shown)
    if not reach._allowed(info, uid, groups, 0o4, acl) or not reach._can_enter(os.path.dirname(shown), uid, groups):
        return None
    if info.st_uid == uid:
        return 'the account owns it'
    if info.st_mode & 0o004:
        return 'every account can read it'
    if acl and info.st_gid not in groups:
        return 'its access list lets the account in'
    return f'the account is in the group {accounts.name(info.st_gid)}'


def _watched():
    kinds = credential_watch.CATEGORIES
    for kind, group, what in WATCHED:
        yield [*kinds[kind].get('home', ()), *kinds[kind].get('absolute', ())], group, what
    for place, group, what in MORE:
        yield [place], group, what


def _setting_group(name):
    return next((group for group, pattern in SETTING_GROUPS if pattern.search(name)), 'other')


def _settings_in(text, program=False):
    """(name, line) of each setting whose name says it is a secret and whose value is neither empty nor a stand-in."""
    for match in SETTING.finditer(text):
        name, value = match.group('name', 'value')
        if not SECRET_NAME.search(name) or NOT_A_VALUE.search(name) or sc._placeholder(value) or value.isdecimal() \
                or value.strip('\'",;') == name or REFERENCE.match(value):
            continue
        if not program or (match.group('quote') and len(value) >= 8 and re.search(r'[0-9]', value)
                           and re.search(r'[A-Za-z]', value) and not REFERENCE.search(value)):
            yield name, text.count('\n', 0, match.start('name')) + 1


def _in_file(shown, text, credential):
    """(group, what, line) for each secret in one file. A credential file is one even where no shape is known."""
    rows, lines = [], set()
    name = os.path.basename(shown).lower()
    plain = name.endswith((*sc.CONFIG_TYPES, *sc.SCRIPTS)) or sc._history(name) or '.' not in name.lstrip('.') \
        or sc._sensitive_name(name) is not None
    for kind, _, _, line in sc.secrets_in(text or '', passwords=plain):
        rows.append((KINDS.get(kind, 'other'), kind, line))
        lines.add(line)
    if text and (plain or name.endswith(PROGRAMS)):
        rows += [(_setting_group(setting), f'setting {setting}', line) for setting, line in _settings_in(text, name.endswith(PROGRAMS))
                 if line not in lines]
    if not rows and credential:
        rows.append((next((g for g, marks in FILES if any(m in shown for m in marks)), 'sign_in'), 'credential file', None))
    return rows


def reach(*, account=None, service=None, incident=None, root='/', search=sc.SEARCH, budget=sc.MAX_SECONDS, **paths):
    """What the accounts behind an account name, a service or an incident could read."""
    if sum(bool(v) for v in (account, service, incident)) != 1:
        raise ReachError('give one of --account, --service or --incident')
    real = os.path.realpath(root)
    accounts = sc._Accounts(real)
    given, notes, extra, folders, replaced = [], [], frozenset(), [], False
    if service:
        name, extra, given, folders, notes, replaced = _service(real, accounts, service)
        names = [name]
    elif incident:
        names, incident, notes = _incident(incident, accounts, paths)
    else:
        names = [account]
    people = []
    for name in names:
        person = next((p for p in accounts.people if p[0] == name or str(p[1]) == name), None)
        if person is None:
            raise ReachError(f'no account {sc._shown_path("/" + str(name)[:60], "/")[1:]!r} is in /etc/passwd here')
        groups = frozenset(accounts.listed.get(person[0], ())) if replaced else person[2]
        people.append((person[0], person[1], groups | extra))
    homes = {line.split(':')[5] for line in sc._text(real, '/etc/passwd').splitlines()
             if line.count(':') >= 6 and line.split(':')[0] in {p[0] for p in people}}
    homes = {h for h in homes if h.count('/') >= 2 and not h.startswith(('/usr/', '/proc', '/sys', '/dev', '/run'))}
    reader = sc._Reach(real, accounts)
    rows, gaps, unread, done, seen = [], [], 0, set(), 0
    started = time.monotonic()
    if os.geteuid() != 0:
        gaps.append('run it with sudo: as an ordinary account it cannot look into files that are closed to you')

    def look(shown, credential=False, why=None, known=None):
        nonlocal unread
        if shown in done:
            return
        done.add(shown)
        path = os.path.join(real, shown.lstrip('/'))
        try:
            info = os.lstat(path)
        except OSError:
            return
        if not stat.S_ISREG(info.st_mode) or not info.st_size:
            return
        readers = {}
        for name, uid, groups in people:
            because = why or _why(reader, shown, info, uid, groups, accounts)
            if because:
                readers[name] = because
        if not readers:
            return
        listed = [dict(account=n, because=b) for n, b in sorted(readers.items())]
        if known:
            rows.append(dict(group=known[0], what=known[1], file=shown, line=None, readable_by=listed))
            return True
        if not os.access(path, os.R_OK):
            unread += 1
            if not credential:
                return
            text = None
        else:
            text = sc._read(path)
        if text is None and not credential:
            return
        for group, what, line in _in_file(shown, text, credential):
            rows.append(dict(group=group, what=what, file=shown, line=line, readable_by=listed))

    for path in given:
        look(os.path.normpath(path), True, 'systemd reads it for the service when it starts')
    for path in sc._credential_files(real, homes):
        look(sc._shown_path(path, real), True)
    for places, group, what in _watched():
        # A store of many files is named once in each folder. Other files side by side are each something to replace.
        one = set()
        for path in sc._credential_files(real, homes, [p for p in places if p[0] != '/'], [p for p in places if p[0] == '/']):
            many = '/.password-store/' in path or '/leveldb/' in path
            if many and os.path.dirname(path) in one:
                done.add(sc._shown_path(path, real))
            elif look(sc._shown_path(path, real), known=(group, what)):
                one.add(os.path.dirname(path))
    starts = dict.fromkeys([*sc._web_roots(real), *folders, *sorted(homes), *search])
    for start in sorted(starts, key=lambda s: s == '/home' or s.startswith('/home/')):
        top = os.path.join(real, start.lstrip('/'))
        if start == '/' or not os.path.isdir(top) or os.path.islink(top):
            continue
        for folder, dirs, files in os.walk(top, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in sc.SKIP_DIRS)
            shown = sc._shown_path(folder, real)
            for name in sorted(files):
                seen += 1
                if seen > sc.MAX_FILES or time.monotonic() - started > budget:
                    break
                look(os.path.join(shown, name))
            if seen > sc.MAX_FILES or time.monotonic() - started > budget:
                break
        if seen > sc.MAX_FILES or time.monotonic() - started > budget:
            gaps.append(f'only part of the folders were searched ({seen - 1} files)')
            break
    if unread:
        gaps.append(f'{unread} file{"" if unread == 1 else "s"} the account can read could not be looked into')
    order = [g for g, _, _ in GROUPS]
    rows = list({(r['file'], r['what'], r['line']): r for r in rows}.values())
    rows.sort(key=lambda r: (order.index(r['group']), r['file'], r['line'] or 0, r['what']))
    if len(rows) > MAX_LISTED:
        gaps.append(f'{len(rows) - MAX_LISTED} more were found and are not listed')
    return dict(schema=SCHEMA, action='reach', checked_at=sc._now(), accounts=[p[0] for p in people], service=service,
                incident=incident, root=any(p[1] == 0 for p in people), secrets=rows[:MAX_LISTED],
                advice={g: ADVICE[g] for g in order if any(r['group'] == g for r in rows[:MAX_LISTED])},
                notes=notes, gaps=gaps, cannot_see=list(CANNOT_SEE))


def text(result):
    from .security_report import clean
    who = ', '.join(clean(a, 60) for a in result['accounts'])
    out = [f'What {who} could read, in the order to replace it. Use another, clean computer to make the new ones.']
    if result['root']:
        out.append('root can read and change everything: treat every secret on this computer as stolen, and reinstall it '
                   'rather than clean it.')
    else:
        out.append('If the account could become root (`megalodon access check`), every secret here is lost, not only these.')
    for name, title, advice in GROUPS:
        rows = [r for r in result['secrets'] if r['group'] == name]
        if not rows:
            continue
        out += ['', f'{title} ({len(rows)})', f'  {advice}']
        for row in rows:
            where = clean(row['file'], 300) + (f" line {row['line']}" if row['line'] else '')
            because = '; '.join(dict.fromkeys(clean(r['because'], 120) for r in row['readable_by']))
            out.append(f"  - {clean(row['what'], 120)}: {where} ({because})")
    if not result['secrets']:
        out += ['', 'No secret it knows was found in a file this account can read. That does not mean nothing was stolen.']
    for note in result['notes']:
        out += ['', clean(note, 400) + '.']
    for gap in result['gaps']:
        out += ['', f'Could not tell: {clean(gap, 300)}.']
    out += ['', 'This cannot see: ' + '; '.join(result['cannot_see']) + '.']
    return '\n'.join(out) + '\n'
