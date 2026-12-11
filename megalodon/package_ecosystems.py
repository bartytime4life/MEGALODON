"""Package sources beyond apt and dnf: pip, npm, flatpak and snap.

Each of these installs code from a server its settings name, with checks its settings can turn off, so an
intruder who changes the settings gets their code installed by the next routine install or update:

* **pip** installs from `index-url`, and from every `extra-index-url` too, taking whichever offers the
  higher version. A public index next to a private one is how a package with an internal name gets
  replaced (dependency confusion). pip packages are not signed: TLS is their only check, so a
  `trusted-host` or a plain-HTTP index is as good as no check.
* **npm** installs from `registry` and from a registry per scope (`@company:registry`). Its packages are
  checked only by TLS too, so `strict-ssl=false` or a plain-HTTP registry leaves them unchecked.
* **flatpak** installs from remotes whose summaries and commits are signed by the keys in the remote's
  trusted keyring, unless `gpg-verify` or `gpg-verify-summary` is turned off.
* **snap** installs from the Snap Store, signed by its assertions. `snap install --dangerous` skips that
  (the revision then starts with `x`), and snapd can be pointed at another store through its environment.

The settings are read the way each tool reads them: system files first, then each account's own, the last
value winning. Accounts without settings of their own use the system ones and are not listed separately.
"""
from __future__ import annotations

import configparser
from collections import deque
import json
import optparse
import os
import re
import shlex
import tomllib
from urllib.parse import urlsplit

# In the order pip reads them, the later winning: /etc/pip.conf over the XDG one, ~/.config over the legacy ~/.pip.
PIP_SYSTEM = ('/etc/xdg/pip/pip.conf', '/etc/pip.conf')
PIP_USER = ('.pip/pip.conf', '.config/pip/pip.conf')
PIP_PROGRAMS = ('usr/bin/pip', 'usr/bin/pip3', 'usr/local/bin/pip', 'usr/local/bin/pip3')
# Where the system's Pythons live (`sys.prefix`): pip reads `<prefix>/pip.conf` after every account's own files.
# /usr for the distribution's Python, /usr/local for one built there, as the python container images are.
PIP_PREFIXES = ('/usr', '/usr/local')
PYPI = 'https://pypi.org/simple'
# npm reads its own built-in settings, then the global file under its prefix, then the account's own.
NPM_SYSTEM = ('/usr/lib/node_modules/npm/npmrc', '/usr/local/lib/node_modules/npm/npmrc', '/etc/npmrc',
              '/usr/etc/npmrc', '/usr/local/etc/npmrc')
NPM_USER = ('.npmrc',)
NPM_PROGRAMS = ('usr/bin/npm', 'usr/local/bin/npm')
NPM_DEFAULT = 'https://registry.npmjs.org/'
FLATPAK_SYSTEM = '/var/lib/flatpak/repo'
FLATPAK_USER = '.local/share/flatpak/repo'
SNAP_FOLDER = '/var/lib/snapd/snaps'
SNAPD_UNIT = 'snapd.service'
# Where systemd looks for a system unit and its drop-ins, first to last, as systemd 255's `systemd-analyze unit-paths`
# lists them; /lib/systemd/system too, where /usr is not merged.
UNIT_PATHS = ('/etc/systemd/system.control', '/run/systemd/system.control', '/run/systemd/transient',
              '/run/systemd/generator.early', '/etc/systemd/system', '/etc/systemd/system.attached',
              '/run/systemd/system', '/run/systemd/system.attached', '/run/systemd/generator',
              '/usr/local/lib/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system',
              '/run/systemd/generator.late')
# snapd's own variables that send it to another store or stop it checking what it installs.
SNAPD_REDIRECTS = ('SNAPPY_FORCE_API_URL', 'SNAPPY_FORCE_CPI_URL', 'SNAPPY_FORCE_SAS_URL', 'SNAPPY_FORCE_AUTH_URL',
                   'SNAPPY_USE_STAGING_STORE', 'SNAPPY_TESTING')
TLS_ONLY = 'nothing but TLS: packages are not signed'

# Environment variables override pip's and npm's own files. They are read where a login sets them: the system's
# environment and shell startup files, then each account's own. Values are taken as written: one built from other
# variables or commands cannot be known without running the shell, and is listed as a gap.
ENV_SYSTEM = ('/etc/environment', '/etc/environment.d/', '/etc/profile', '/etc/profile.d/', '/etc/bash.bashrc',
              '/etc/zsh/zshenv')
ENV_USER = ('.pam_environment', '.config/environment.d/', '.profile', '.bash_profile', '.bashrc', '.zshenv', '.zshrc')
PIP_ENV = {'PIP_INDEX_URL': 'index-url', 'PIP_EXTRA_INDEX_URL': 'extra-index-url', 'PIP_TRUSTED_HOST': 'trusted-host'}
NPM_ENV = {'npm_config_registry': 'registry', 'npm_config_strict_ssl': 'strict-ssl'}
# Variables that point pip or npm at another configuration file, read as if it were theirs.
PIP_CONFIG_ENV = 'PIP_CONFIG_FILE'
NPM_CONFIG_ENV = ('npm_config_userconfig', 'npm_config_globalconfig')
_ASSIGNMENT = re.compile(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$')
_WANTED = {name.lower() for name in (*PIP_ENV, *NPM_ENV, PIP_CONFIG_ENV, *NPM_CONFIG_ENV)}

# Projects and virtual environments have settings of their own, which win over the system's and the account's: a
# virtual environment's pip.conf, a project's .npmrc, and the index options in a requirements file. They are looked
# for in each home folder and the folders applications are usually kept in, to a bounded depth and count.
PROJECT_PLACES = ('/opt', '/srv', '/var/www', '/app')
MAX_WALK_FOLDERS = 20000
MAX_WALK_DEPTH = 6
SKIP_FOLDERS = frozenset(('node_modules', '__pycache__', 'site-packages', 'dist-packages', 'bower_components'))
KEEP_HIDDEN = frozenset(('.venv', '.virtualenvs'))
REQUIREMENTS = re.compile(r'(requirements|constraints)[\w.-]*\.(txt|in)')
# The pip options a requirements file can give, and what each one sets.
# Files that name where a project's packages come from, apart from settings files.
LOCKFILES = ('package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock')
# npm fetches a lockfile's registry.npmjs.org URLs from the registry configured instead; yarn's default host serves the
# same packages. Any other host in a lockfile is fetched as written.
NPM_DEFAULT_HOSTS = frozenset(('registry.npmjs.org', 'registry.yarnpkg.com'))
_YARN_RESOLVED = re.compile(r'^\s+resolved\s+"?([^"\s#]+)', re.M)
_YARN_RESOLUTION = re.compile(r'^\s+resolution:\s+"[^"]*?@(https?://[^"#\s]+)', re.M)
# The options pip takes in a requirements file (pip's req_file.build_parser), each with the setting it records or
# None. pip reads them with optparse, so several share a line, a short one takes its value attached (-ihttps://...)
# and a long one may be cut to any unique start (--extra-index).
REQUIREMENT_OPTIONS = (
    (('-i', '--index-url', '--pypi-url'), 'index-url'), (('--extra-index-url',), 'extra-index-url'),
    (('--trusted-host',), 'trusted-host'), (('-f', '--find-links'), 'find-links'), (('-c', '--constraint'), None),
    (('-r', '--requirement'), None), (('-e', '--editable'), None), (('--no-binary',), None),
    (('--only-binary',), None), (('--all-releases',), None), (('--only-final',), None), (('--use-feature',), None),
    (('--hash',), None), (('-C', '--config-settings'), None))
REQUIREMENT_FLAGS = ('--no-index', '--prefer-binary', '--require-hashes', '--no-require-hashes', '--pre')
# A comment starts at a # at the start of a line or after white space; a line ending in \ goes on in the next.
_REQUIREMENT_COMMENT = re.compile(r'(^|\s+)#.*$')


def _homes(root):
    """(account, home) for root and every folder in /home, inside the root scanned."""
    found = [('root', '/root')]
    try:
        names = sorted(os.listdir(os.path.join(root, 'home')))
    except OSError:
        names = []
    found += [(name, f'/home/{name}') for name in names if os.path.isdir(os.path.join(root, 'home', name))]
    return found


def _exists(root, path):
    return os.path.exists(os.path.join(root, path.lstrip('/')))


def _false(value):
    return str(value).strip().lower() in ('false', 'no', 'off', '0')


# A section header is one line, so no section is named by a line break: as the default section, it makes `[DEFAULT]`
# a section like any other, as GLib reads one.
_NO_DEFAULT = '\n'


def _ini(raw, default_section=configparser.DEFAULTSECT):
    parser = configparser.ConfigParser(interpolation=None, strict=False, delimiters=('=', ':'),
                                       default_section=default_section)
    parser.optionxform = lambda name: name.strip().lower().replace('_', '-')
    parser.read_string(raw.decode('utf-8', 'replace'))
    return parser


def _plain(uri):
    return uri.lower().startswith(('http://', 'ftp://'))


# ------------------------------------------------------------------ environment variables

def _env_files(root, listing, places, home=''):
    files = []
    for place in places:
        path = f'{home}/{place}' if home else place
        if path.endswith('/'):
            files += sorted(listing(path.strip('/'), ('.conf', '.sh')) if _exists(root, path) else [])
        elif _exists(root, path):
            files.append(path)
    return files


def _environment(root, read, listing, gaps, home=''):
    """{variable: (value, file)} for the pip and npm variables a login sets, the last assignment winning.

    npm reads its variables in any letter case. pip reads any variable whose name starts with an upper-case PIP_,
    whatever the case of the rest (PIP_Index_Url sets index-url), but PIP_CONFIG_FILE only as written.
    """
    found = {}
    for path in _env_files(root, listing, ENV_USER if home else ENV_SYSTEM, home):
        for line in (read(path) or b'').decode('utf-8', 'replace').splitlines():
            match = _ASSIGNMENT.match(line)
            if not match or match.group(1).lower() not in _WANTED:
                continue
            name, value = match.group(1), match.group(2).strip()
            value = value.split(' #', 1)[0].strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
                value = value[1:-1]
            if any(mark in value for mark in ('$', '`')):
                gaps.append(f'{name} in {path} is built from other variables or commands: its value is not known')
                continue
            if not name.startswith('PIP_'):
                canonical = name.lower()
            elif name.upper() == PIP_CONFIG_ENV and name != PIP_CONFIG_ENV:
                continue    # pip reads PIP_Config_File as an option of that name, not as its settings file
            else:
                canonical = name.upper()
            found[canonical] = (value, path)
    return found


# ------------------------------------------------------------------ projects and virtual environments

def _projects(root, homes, gaps):
    """Virtual environments with a pip.conf, folders with a project .npmrc, and requirements files:
    {'venvs': [(folder, account)], 'npm': [(folder, account)], 'requirements': [(file, account)],
    'python': [(pyproject.toml or Pipfile, account)], 'lockfiles': [(folder, file, account)]}.

    `account` is the account whose home holds it, or None. Symbolic links are not followed, hidden folders other
    than virtual environments are skipped, and nothing inside a virtual environment or node_modules is read."""
    found, budget, seen = dict(venvs=[], npm=[], requirements=[], python=[], lockfiles=[]), MAX_WALK_FOLDERS, set()
    # Every place is walked together, shallowest folders first: one home full of projects only leaves out the
    # deepest folders, not the other homes and application folders after it.
    queue = deque([(home, 0, account, True, home) for account, home in homes]
                  + [(place, 0, None, False, place) for place in PROJECT_PLACES])
    while queue:
        folder, depth, account, is_home, start = queue.popleft()
        if folder in seen:
            continue
        seen.add(folder)
        if budget <= 0:
            gaps.append(f'more than {MAX_WALK_FOLDERS} folders under the homes and application folders: '
                        f'projects and virtual environments {depth} or more folders down were not all '
                        'looked for')
            return found
        budget -= 1
        try:
            with os.scandir(os.path.join(root, folder.lstrip('/'))) as listing:
                entries = sorted(listing, key=lambda entry: entry.name)
        except OSError:
            continue
        names = {entry.name: entry for entry in entries}

        def is_file(name):
            entry = names.get(name)
            try:
                return entry is not None and entry.is_file(follow_symlinks=False)
            except OSError:
                return False
        if is_file('pyvenv.cfg'):
            if is_file('pip.conf'):
                found['venvs'].append((folder, account))
            continue                        # the environment's own packages: not projects
        if is_file('.npmrc') and not (is_home and folder == start):    # a home's own .npmrc is the account's
            found['npm'].append((folder, account))
        found['requirements'] += [(f'{folder}/{e.name}', account) for e in entries
                                  if REQUIREMENTS.fullmatch(e.name) and is_file(e.name)]
        found['python'] += [(f'{folder}/{name}', account) for name in ('pyproject.toml', 'Pipfile')
                            if is_file(name)]
        found['lockfiles'] += [(folder, f'{folder}/{name}', account) for name in LOCKFILES if is_file(name)]
        if depth >= MAX_WALK_DEPTH:
            continue
        for entry in entries:
            name = entry.name
            if name in SKIP_FOLDERS or (name.startswith('.') and name not in KEEP_HIDDEN):
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    queue.append((f'{folder.rstrip("/")}/{name}', depth + 1, account, is_home, start))
            except OSError:
                continue
    return found


def _requirement_lines(text):
    """The lines of a requirements file as pip reads them: continued lines joined, comments and blank lines left
    out (pip's req_file.join_lines and ignore_comments)."""
    joined, pending = [], []
    for line in text.splitlines():
        if not line.endswith('\\') or _REQUIREMENT_COMMENT.match(line):
            # A comment line ends what it continues, and stays a comment (the space keeps it one once joined).
            joined.append(''.join(pending) + (' ' + line if _REQUIREMENT_COMMENT.match(line) else line))
            pending = []
        else:
            pending.append(line.strip('\\'))
    if pending:
        joined.append(''.join(pending))
    return [line for line in (_REQUIREMENT_COMMENT.sub('', line).strip() for line in joined) if line]


class _RequirementParser(optparse.OptionParser):
    def error(self, msg):
        raise ValueError(msg)


def _requirement_parser():
    parser = _RequirementParser(add_help_option=False)
    for index, (names, _name) in enumerate(REQUIREMENT_OPTIONS):
        parser.add_option(*names, dest=f'option{index}', action='append')
    for flag in REQUIREMENT_FLAGS:
        parser.add_option(flag, action='store_true')
    return parser


def _requirement_options(read, path, gaps):
    """{setting: ([values], path)} from the pip options in one requirements file, read as pip reads them."""
    found = {}
    parser = _requirement_parser()
    for line in _requirement_lines((read(path) or b'').decode('utf-8', 'replace')):
        if not line.startswith('-'):
            continue                    # a requirement: options after one are its own (--hash), not the index's
        try:
            options, _args = parser.parse_args(shlex.split(line))
        except ValueError as exc:
            gaps.append(f'{path} has a line pip would refuse ({str(exc)[:120]}); it was not read')
            continue
        for index, (names, name) in enumerate(REQUIREMENT_OPTIONS):
            for value in getattr(options, f'option{index}') or ():
                if name is None or not value:
                    continue
                if '${' in value:
                    option = next(n for n in names if n.startswith('--'))
                    gaps.append(f'{option} in {path} is built from an environment variable: its value is not known')
                    continue
                found.setdefault(name, ([], path))[0].append(value)
    if 'index-url' in found:
        found['index-url'] = (found['index-url'][0][-1:], path)    # the last one wins
    return found


def _toml(read, path, gaps):
    raw = read(path)
    if raw is None:
        return None
    try:
        return tomllib.loads(raw.decode('utf-8', 'replace'))
    except tomllib.TOMLDecodeError as exc:
        gaps.append(f'{path} is not valid TOML: {str(exc)[:120]}')
        return None
    except ValueError:
        # A whole number past 4300 digits, which Python will not turn into an int: any account can write one.
        gaps.append(f'{path} is not valid TOML: a number longer than Python reads')
        return None
    except RecursionError:
        # Any account writes its own projects' files: one nested past Python's limit is a gap, not the end of the check.
        gaps.append(f'{path} is not valid TOML: nested deeper than Python reads')
        return None


def _table(value, *keys):
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _python_project(path, read, gaps, weaken, add_source):
    """The package indexes a pyproject.toml (Poetry, uv, PDM) or a Pipfile (Pipenv) names, as pip sources."""
    document = _toml(read, path, gaps)
    if document is None:
        return
    indexes = []          # (tool, setting, url, checks certificates)

    def listed(value):
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
    if path.endswith('Pipfile'):
        for item in listed(document.get('source')):
            indexes.append(('pipenv', f"source {item.get('name', '?')}", item.get('url'),
                            item.get('verify_ssl') is not False))
    for item in listed(_table(document, 'tool', 'poetry', 'source')):
        indexes.append(('poetry', f"source {item.get('name', '?')}", item.get('url'), True))
    for item in listed(_table(document, 'tool', 'pdm', 'source')):
        kind = 'find-links' if item.get('type') == 'find_links' else 'source'
        indexes.append(('pdm', f"{kind} {item.get('name', '?')}", item.get('url'), item.get('verify_ssl') is not False))
    uv_insecure = []
    for table in (_table(document, 'tool', 'uv'), _table(document, 'tool', 'uv', 'pip')):
        if not isinstance(table, dict):
            continue
        for item in listed(table.get('index')):
            indexes.append(('uv', f"index {item.get('name', '?')}", item.get('url'), True))
        for name in ('index-url', 'extra-index-url', 'find-links'):
            values = table.get(name)
            for value in values if isinstance(values, list) else [values] if values else []:
                indexes.append(('uv', name, value, True))
        hosts = table.get('allow-insecure-host')
        uv_insecure += hosts if isinstance(hosts, list) else []
    for tool, setting, url, verified in indexes:
        label = f'{tool} for {path}'
        if not isinstance(url, str) or not url:
            continue
        if '${' in url or '$' in url.split('://', 1)[0]:
            gaps.append(f'{setting} in {path} is built from an environment variable: its value is not known')
            continue
        add_source('pip', label, url, setting, TLS_ONLY, path)
        if _plain(url):
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'{tool}:{path}:plain:{url}',
                   f'{label} installs from {url} over an unencrypted connection: Python packages are not signed, so '
                   f'nothing checks them', path, 'HIGH')
        elif not verified:
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'{tool}:{path}:verify_ssl:{url}',
                   f'{label} installs from {url} without checking its certificate (verify_ssl = false): Python '
                   f'packages are not signed, so TLS is their only check', path, 'HIGH')
    for host in uv_insecure:
        weaken('PACKAGE_TRANSPORT_WEAKENED', f'uv:{path}:allow-insecure-host:{host}',
               f'uv for {path} trusts {host} without checking its certificate: Python packages are not signed, so '
               f'TLS is their only check', path, 'HIGH')
    # Most of these tools take each package from one index. uv does with its default strategy, and PDM does once
    # told to respect source order; otherwise they compare versions across indexes, as pip does with an extra index.
    uv = [i for i in indexes if i[0] == 'uv' and i[1] != 'find-links' and isinstance(i[2], str)]
    strategy = {_table(document, 'tool', 'uv', 'index-strategy'), _table(document, 'tool', 'uv', 'pip',
                                                                         'index-strategy')}
    if 'unsafe-best-match' in strategy and uv:
        weaken('PACKAGE_INDEX_MIXED', f'uv:{path}:unsafe-best-match',
               f'uv for {path} takes the highest version across its indexes ({", ".join(i[2] for i in uv)}, '
               f'and PyPI unless one is the default), set by index-strategy = "unsafe-best-match"', path)
    pdm = [i for i, item in zip([i for i in indexes if i[0] == 'pdm'],
                                listed(_table(document, 'tool', 'pdm', 'source')), strict=False)
           if i[1].startswith('source') and not item.get('include_packages') and item.get('name') != 'pypi']
    if pdm and _table(document, 'tool', 'pdm', 'resolution', 'respect-source-order') is not True:
        weaken('PACKAGE_INDEX_MIXED', f'pdm:{path}:sources',
               f'pdm for {path} takes the highest version across its sources ({", ".join(i[2] for i in pdm)}, '
               f'and PyPI unless a source named pypi replaces it): set [tool.pdm.resolution] '
               f'respect-source-order = true, or include_packages on each source', path)


# ------------------------------------------------------------------ npm lockfiles

def _lockfile_hosts(read, path, gaps):
    """{(scheme, host): number of packages} for the URLs a lockfile downloads packages from."""
    raw = read(path)
    if raw is None:
        return {}
    urls = []
    if path.endswith('yarn.lock'):
        text = raw.decode('utf-8', 'replace')
        urls = _YARN_RESOLVED.findall(text) + _YARN_RESOLUTION.findall(text)
    else:
        try:
            document = json.loads(raw)
        except (ValueError, RecursionError):        # including JSON nested past Python's limit
            gaps.append(f'{path} is not valid JSON')
            return {}
        stack = [document]
        while stack:
            node = stack.pop()
            if not isinstance(node, dict):
                continue
            if isinstance(node.get('resolved'), str):
                urls.append(node['resolved'])
            for key in ('packages', 'dependencies'):        # lockfile version 2 and 3, and version 1
                if isinstance(node.get(key), dict):
                    stack.extend(node[key].values())
    hosts = {}
    for url in urls:
        try:
            parts = urlsplit(url.strip())
        except ValueError:
            continue
        if parts.scheme in ('http', 'https') and parts.hostname:
            key = (parts.scheme, parts.hostname.lower())
            hosts[key] = hosts.get(key, 0) + 1
    return hosts


def _host(uri):
    """The host a registry URL names, or '' for one Python cannot read (such as `http://[`): any account can write
    that in a project's .npmrc, and it stopped the check of every package source on the machine."""
    try:
        return (urlsplit(uri).hostname or '').lower()
    except ValueError:
        return ''


def _lockfile_report(path, hosts, registries, weaken, add_source):
    """Record a lockfile's download hosts, and report one no registry of the project names."""
    label = f'npm lockfile {path}'
    known = set(NPM_DEFAULT_HOSTS) | {_host(uri) for uri in registries}
    for (scheme, host), count in sorted(hosts.items()):
        uri = f'{scheme}://{host}/'
        packages = f"{count} package{'' if count == 1 else 's'}"
        # A new project downloading from the registry it uses adds no source; one from elsewhere is reported below.
        add_source('npm', label, uri, 'resolved', TLS_ONLY, path, expected=scheme == 'https' and host in known)
        if scheme == 'http':
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'npm:lockfile {path}:plain:{host}',
                   f'{label} downloads {packages} from {uri} over an unencrypted connection: npm packages are '
                   f'not signed, so nothing checks them', path, 'HIGH')
        if host not in known:
            weaken('PACKAGE_LOCKFILE_FOREIGN_HOST', f'npm:lockfile {path}:{host}',
                   f'{label} downloads {packages} from {uri}, which none of the project\'s registries '
                   f'({", ".join(sorted(registries))}) names: npm ci fetches them as written', path)


# ------------------------------------------------------------------ pip

def _pip_settings(read, paths, gaps):
    """index-url, extra-index-url, trusted-host and where each was set, the last file winning. pip merges the files
    first and the sections after: a value under [install] in any file wins over one under [global] in any file. A
    value the merged files leave empty is dropped before that (pip's `if v`), so it hides nothing."""
    found, install = {}, {}
    for path in paths:
        raw = read(path)
        if raw is None:
            continue
        try:
            parser = _ini(raw)
        except configparser.Error as exc:
            gaps.append(f'{path} is not a valid pip configuration: {exc.__class__.__name__}')
            continue
        for section in ('global', 'install'):
            if not parser.has_section(section):
                continue
            for name in ('index-url', 'extra-index-url', 'trusted-host'):
                if parser.has_option(section, name):
                    (install if section == 'install' else found)[name] = (parser.get(section, name).split(), path)
    merged = {name: value for name, value in found.items() if value[0]}
    merged.update((name, value) for name, value in install.items() if value[0])
    return merged


def _with_environment(settings, env, names, split=True):
    """Settings from files, overridden by the environment variables that set the same thing."""
    out = dict(settings)
    for variable, name in names.items():
        if variable in env:
            value, path = env[variable]
            out[name] = (value.split() if split else value, f'{path} ({variable})')
    return out


def _pip(root, read, gaps, weaken, add_source, listing=None, projects=None):
    listing = listing or (lambda folder, suffixes: [])
    system = [p for p in PIP_SYSTEM if _exists(root, p)]
    system_env = _environment(root, read, listing, gaps)
    accounts = [(account, [f'{home}/{p}' for p in PIP_USER if _exists(root, f'{home}/{p}')],
                 _environment(root, read, listing, gaps, home))
                for account, home in _homes(root)]
    accounts = [(a, files, {k: v for k, v in env.items() if k.startswith('PIP_')}) for a, files, env in accounts]
    system_env = {k: v for k, v in system_env.items() if k.startswith('PIP_')}
    sites = [(prefix, f'{prefix}/pip.conf') for prefix in PIP_PREFIXES
             if _exists(root, f'{prefix}/pip.conf') and _exists(root, f'{prefix}/bin/python3')]
    if not system and not system_env and not sites and not any(files or env for _a, files, env in accounts) and \
            not any(_exists(root, p) for p in PIP_PROGRAMS) and not (projects or {}).get('venvs') and \
            not (projects or {}).get('requirements') and not (projects or {}).get('python'):
        return
    scopes = [('the system', [], system_env)] + [
        (f'account {a}', files, {**system_env, **env}) for a, files, env in accounts if files or env]
    for scope, files, env in scopes:
        settings = _with_environment(_pip_settings(read, _pip_files(root, system, files, env, gaps), gaps), env,
                                     PIP_ENV)
        _pip_report(scope, settings, weaken, add_source)
    # A system Python's own pip.conf, like a virtual environment's, wins over every account's files.
    for prefix, own in sites:
        settings = _with_environment(_pip_settings(read, _pip_files(root, system, [], system_env, gaps, own), gaps),
                                     system_env, PIP_ENV)
        _pip_report(f'Python under {prefix}', settings, weaken, add_source, own=own)
    # A virtual environment's pip.conf is read after the account's files, and the environment still wins over it.
    inherited = {account: (files, env) for account, files, env in accounts}
    for folder, account in (projects or {}).get('venvs', ()):
        files, env = inherited.get(account, ([], {}))
        env = {**system_env, **env}
        own = f'{folder}/pip.conf'
        settings = _with_environment(_pip_settings(read, _pip_files(root, system, files, env, gaps, own), gaps),
                                     env, PIP_ENV)
        _pip_report(f'virtual environment {folder}', settings, weaken, add_source, own=own)
    # A requirements file's options apply to `pip install -r` on it, over every settings file.
    for path, _account in (projects or {}).get('requirements', ()):
        options = _requirement_options(read, path, gaps)
        if options:
            _pip_report(f'requirements {path}', options, weaken, add_source, own=path)
    for path, _account in (projects or {}).get('python', ()):
        _python_project(path, read, gaps, weaken, add_source)


def _pip_files(root, system, user, env, gaps, site=None):
    """The settings files in the order pip ranks them: the system's, the account's, the Python's own (`site`: a
    virtual environment's, or a system Python's), and last the one PIP_CONFIG_FILE names. When that file exists
    pip does not read the account's own."""
    extra = None
    if PIP_CONFIG_ENV in env:
        extra, where = env[PIP_CONFIG_ENV]
        if not (extra.startswith('/') and _exists(root, extra)):
            if extra:
                gaps.append(f'{PIP_CONFIG_ENV} in {where} names {extra}, which could not be read')
            extra = None
    return system + ([] if extra else user) + ([site] if site else []) + ([extra] if extra else [])


def _pip_report(scope, settings, weaken, add_source, own=None):
    """Record one scope's pip sources and weakened settings. With `own`, only what that file sets: the rest is
    the account's or the system's, recorded there."""
    label = f'pip for {scope}'

    def mine(where):
        return own is None or where == own
    index, where = settings.get('index-url', ([PYPI], '(default)'))
    if mine(where):
        add_source('pip', label, (index or [PYPI])[0], 'index-url', TLS_ONLY, where)
    extras, extras_where = settings.get('extra-index-url', ([], None))
    if mine(extras_where):
        for uri in extras:
            add_source('pip', label, uri, 'extra-index-url', TLS_ONLY, extras_where)
            weaken('PACKAGE_INDEX_MIXED', f'pip:{scope}:extra-index-url',
                   f'{label} installs from {uri} as well as {index[0] if index else PYPI}, set in {extras_where}: '
                   f'pip takes whichever index offers the higher version', extras_where, value=uri)
    for uri in (index or []) + extras:
        here = where if uri in (index or []) else extras_where
        if _plain(uri) and mine(here):
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'pip:{scope}:plain:{uri}',
                   f'{label} installs from {uri} over an unencrypted connection: pip packages are not signed, '
                   f'so nothing checks them', here, 'HIGH')
    links, links_where = settings.get('find-links', ([], None))
    for uri in links if mine(links_where) else ():
        add_source('pip', label, uri, 'find-links', TLS_ONLY, links_where)
        if _plain(uri):
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'pip:{scope}:plain:{uri}',
                   f'{label} looks for packages at {uri} over an unencrypted connection: pip packages are not '
                   f'signed, so nothing checks them', links_where, 'HIGH')
    hosts, hosts_where = settings.get('trusted-host', ([], None))
    if mine(hosts_where):
        for host in hosts:
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'pip:{scope}:trusted-host:{host}',
                   f'{label} trusts {host} without checking its certificate, set in {hosts_where}: pip packages '
                   f'are not signed, so TLS is their only check', hosts_where, 'HIGH')


# ------------------------------------------------------------------ npm

# The characters JavaScript's trim() removes, as npm's ini reader trims names and values.
_JS_BLANKS = ' \t\n\v\f\r\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a' \
             '\u2028\u2029\u202f\u205f\u3000\ufeff'


def _npm_value(text):
    """A name or value from an .npmrc line, as npm's ini reader (ini 5, in npm 10.9) takes it: trimmed; quoted in
    "..." or '...', the inside as JSON reads it (else as written); otherwise cut at the first `;` or `#` not escaped
    with `\\`."""
    text = text.strip(_JS_BLANKS)
    if len(text) and text[0] == text[-1] and text[0] in '"\'':
        inner = text[1:-1] if text[0] == "'" else text
        try:
            value = json.loads(inner)
        except ValueError:
            return inner
        return value if isinstance(value, str) else json.dumps(value)
    out, escaped = [], False
    for char in text:
        if escaped:
            out.append(char if char in '\\;#' else '\\' + char)
            escaped = False
        elif char in ';#':
            break
        elif char == '\\':
            escaped = True
        else:
            out.append(char)
    return (''.join(out) + ('\\' if escaped else '')).strip(_JS_BLANKS)


def _npm_settings(read, paths):
    """registry, strict-ssl and each scope's registry, as npm reads its .npmrc files: names as written (npm knows
    `Registry` as no setting), the last value winning; a value after a `[section]` line belongs to that section,
    which npm does not read."""
    found = {}
    for path in paths:
        raw = read(path)
        in_section = False
        for line in re.split(r'[\r\n]+', (raw or b'').decode('utf-8', 'replace')):
            if not line.strip(_JS_BLANKS) or line.lstrip(_JS_BLANKS).startswith((';', '#')):
                continue
            if re.fullmatch(r'\[[^\]]*\][' + _JS_BLANKS + ']*', line):
                in_section = True
                continue
            name, sep, value = line.partition('=')
            name = _npm_value(name)
            if in_section or not name:
                continue
            if name in ('registry', 'strict-ssl') or re.fullmatch(r'@[^:\s]+:registry', name):
                found[name] = (_npm_value(value) if sep else 'true', path)
    return found


def _npm(root, read, gaps, weaken, add_source, listing=None, projects=None):
    listing = listing or (lambda folder, suffixes: [])
    system = [p for p in NPM_SYSTEM if _exists(root, p)]
    system_env = {k: v for k, v in _environment(root, read, listing, gaps).items() if k.startswith('npm_')}
    accounts = [(account, [f'{home}/{p}' for p in NPM_USER if _exists(root, f'{home}/{p}')],
                 {k: v for k, v in _environment(root, read, listing, gaps, home).items() if k.startswith('npm_')})
                for account, home in _homes(root)]
    if not system and not system_env and not any(files or env for _a, files, env in accounts) and \
            not any(_exists(root, p) for p in NPM_PROGRAMS) and not (projects or {}).get('npm') and \
            not (projects or {}).get('lockfiles'):
        return
    scopes = [('the system', system, system_env)] + [
        (f'account {a}', system + files, {**system_env, **env}) for a, files, env in accounts if files or env]
    for scope, paths, env in scopes:
        settings = _with_environment(_npm_settings(read, _npm_config_files(root, paths, env, gaps)), env, NPM_ENV,
                                     split=False)
        _npm_report(scope, settings, weaken, add_source, gaps)
    # A project's .npmrc is read after the account's own; the environment still wins over it.
    inherited = {account: (files, env) for account, files, env in accounts}
    for folder, account in (projects or {}).get('npm', ()):
        files, env = inherited.get(account, ([], {}))
        env = {**system_env, **env}
        own = f'{folder}/.npmrc'
        settings = _with_environment(_npm_settings(read, _npm_config_files(root, system + files, env, gaps) + [own]),
                                     env, NPM_ENV, split=False)
        _npm_report(f'project {folder}', settings, weaken, add_source, gaps, own=own)
    # A lockfile names the URL of every package. It is judged against the registries its project uses.
    for folder, path, account in (projects or {}).get('lockfiles', ()):
        files, env = inherited.get(account, ([], {}))
        env = {**system_env, **env}
        own = [f'{folder}/.npmrc'] if _exists(root, f'{folder}/.npmrc') else []
        settings = _with_environment(_npm_settings(read, _npm_config_files(root, system + files, env, gaps) + own),
                                     env, NPM_ENV, split=False)
        registries = [settings.get('registry', (NPM_DEFAULT, None))[0]] + [
            uri for name, (uri, _path) in settings.items() if name.endswith(':registry')]
        hosts = _lockfile_hosts(read, path, gaps)
        if hosts:
            _lockfile_report(path, hosts, registries, weaken, add_source)


def _npm_config_files(root, paths, env, gaps):
    for variable in NPM_CONFIG_ENV:
        if variable in env:
            extra, where = env[variable]
            if extra.startswith('/') and _exists(root, extra):
                paths = paths + [extra]
            elif extra:
                gaps.append(f'{variable} in {where} names {extra}, which could not be read')
    return paths


def _npm_report(scope, settings, weaken, add_source, gaps, own=None):
    """Record one scope's npm registries and weakened settings; with `own`, only what that file sets."""
    label = f'npm for {scope}'

    def mine(where):
        return own is None or where == own
    registry, where = settings.get('registry', (NPM_DEFAULT, '(default)'))
    registries = [(registry, where)] + sorted((uri, path) for name, (uri, path) in settings.items()
                                              if name.endswith(':registry'))
    for name, (uri, path) in [('registry', (registry, where))] + sorted(
            (name, value) for name, value in settings.items() if name.endswith(':registry')):
        if not mine(path):
            continue
        if '${' in uri:
            gaps.append(f'{name} in {path} is built from an environment variable: its value is not known')
            continue
        add_source('npm', label, uri, name, TLS_ONLY, path)
    for uri, path in registries:
        if _plain(uri) and mine(path):
            weaken('PACKAGE_TRANSPORT_WEAKENED', f'npm:{scope}:plain:{uri}',
                   f'{label} installs from {uri} over an unencrypted connection, set in {path}: npm packages '
                   f'are not signed, so nothing checks them', path, 'HIGH')
    strict, path = settings.get('strict-ssl', ('true', None))
    if _false(strict) and mine(path):
        weaken('PACKAGE_TRANSPORT_WEAKENED', f'npm:{scope}:strict-ssl',
               f'{label} does not check registry certificates (strict-ssl={strict}), set in {path}: npm '
               f'packages are not signed, so TLS is their only check', path, 'HIGH')


# ------------------------------------------------------------------ flatpak

# The white space GLib takes around a value. Python's configparser and str.strip take any Unicode space as well.
_NOT_GLIB_SPACE = re.compile(r'[^\S \t\n\r\f]')


def _glib_keys(raw):
    """The configuration as flatpak's GLib reads it: a key keeps its case, and a repeated key's last value wins.
    `[DEFAULT]` is a group like any other, which lends no remote its keys. White space GLib does not take (a
    no-break space, a vertical tab) stays in a value, so `true` followed by one is not true.

    None when this stricter reading fails; no remote then counts as disabled, so every one is still checked.
    """
    parser = configparser.ConfigParser(interpolation=None, strict=False, delimiters=('=',),
                                       default_section=_NO_DEFAULT)
    parser.optionxform = str
    try:
        parser.read_string(_NOT_GLIB_SPACE.sub('\ufffd', raw.decode('utf-8', 'replace')))
    except configparser.Error:
        return None
    return parser


def _flatpak_disabled(exact, section):
    """Whether flatpak skips the remote: only xa.disable turns one off (flatpak-remote(5)), and GLib reads a
    boolean as true only when it is exactly true or 1. A plain disable= key, True or yes leaves it in use."""
    if exact is None or not exact.has_section(section):
        return False
    return exact[section].get('xa.disable', 'false').strip() in ('true', '1')


def _flatpak(root, read, gaps, weaken, add_source, keyring):
    repos = [('the system', FLATPAK_SYSTEM)] + [(f'account {a}', f'{home}/{FLATPAK_USER}')
                                                for a, home in _homes(root)]
    for scope, repo in repos:
        config = f'{repo}/config'
        raw = read(config)
        if raw is None:
            continue
        try:
            # GLib lends no group the keys of `[DEFAULT]`: there, a remote's own keys are all it has.
            parser = _ini(raw, _NO_DEFAULT)
        except configparser.Error as exc:
            gaps.append(f'{config} is not a valid flatpak configuration: {exc.__class__.__name__}')
            continue
        exact = _glib_keys(raw)
        for section in parser.sections():
            match = re.fullmatch(r'remote\s+"(.+)"', section.strip())
            if not match:
                continue
            name, options = match.group(1), parser[section]
            if _flatpak_disabled(exact, section):
                continue                    # a disabled remote installs nothing
            uri = options.get('url', '')
            keys_file = f'{repo}/{name}.trustedkeys.gpg'
            trusted = keyring(keys_file) if _exists(root, keys_file) else []
            verify = options.get('gpg-verify', 'true')
            signed_by = keys_file if trusted else ('signature checks off' if _false(verify) else
                                                   'the keys flatpak was given for it')
            add_source('flatpak', config, uri, name, signed_by, config, trusts=trusted)
            if _false(verify):
                weaken('PACKAGE_SIGNATURES_OFF', f'flatpak:{scope}:{name}:gpg-verify',
                       f'flatpak remote {name} ({uri}) for {scope} sets gpg-verify={verify} in {config}: what it '
                       f'installs is not checked', config)
            summary = options.get('gpg-verify-summary', 'true')
            if _false(summary):
                weaken('PACKAGE_SIGNATURE_CHECK_WEAKENED', f'flatpak:{scope}:{name}:gpg-verify-summary',
                       f'flatpak remote {name} ({uri}) for {scope} sets gpg-verify-summary={summary} in {config}: '
                       f'its list of apps and versions is not checked', config)


# ------------------------------------------------------------------ snap

def _snapd_files(root, listing):
    """The files systemd builds snapd's service from, and the drop-in folders it reads them from.

    The unit file is the first found along UNIT_PATHS. Drop-ins are snapd.service.d/*.conf in every one of those
    folders, then the service.d/*.conf every service takes. Of drop-ins with the same name only the first is read:
    one in /etc hides one in /usr/lib, and any snapd.service.d one hides a service.d one.
    """
    unit = next((f'{folder}/{SNAPD_UNIT}' for folder in UNIT_PATHS if _exists(root, f'{folder}/{SNAPD_UNIT}')), None)
    folders = [f'{folder}/{SNAPD_UNIT}.d' for folder in UNIT_PATHS] + [f'{folder}/service.d' for folder in UNIT_PATHS]
    chosen = {}
    for folder in folders:
        for path in listing(folder.lstrip('/'), ('.conf',)):
            chosen.setdefault(os.path.basename(path), path)
    files = ([unit] if unit else []) + [chosen[name] for name in sorted(chosen)]
    return files, [folder for folder in folders if _exists(root, folder)]


def _snap(root, read, gaps, weaken, listing, snapd_files):
    if not _exists(root, '/var/lib/snapd'):
        return
    for path in listing(SNAP_FOLDER.lstrip('/'), ('.snap',)):
        match = re.fullmatch(r'(.+)_(x\d+)\.snap', os.path.basename(path))
        if match:
            weaken('PACKAGE_SIGNATURES_OFF', f'snap:{match.group(1)}',
                   f'snap {match.group(1)} revision {match.group(2)} was installed with --dangerous: its signature '
                   f'and the store assertions were not checked', path, value=match.group(2))
    for path in snapd_files:
        raw = read(path)
        for line in (raw or b'').decode('utf-8', 'replace').splitlines():
            for name in SNAPD_REDIRECTS:
                found = re.search(rf'\b{name}=("?)([^"\s]*)\1', line)
                if found and not line.lstrip().startswith('#'):
                    weaken('PACKAGE_CONFIG_REDIRECTED', f'snapd:{name}',
                           f'{path} sets {name}={found.group(2)} for snapd: it is sent to another store or stops '
                           f'checking what it installs', path, value=found.group(2))


def collect(root, gaps, *, read, listing, weaken, add_source, keyring):
    """Record the sources and weakened settings of pip, npm, flatpak and snap; returns the system-wide files
    whose write access matters (accounts' own files are theirs to change)."""
    projects = _projects(root, _homes(root), gaps)
    _pip(root, read, gaps, weaken, add_source, listing, projects)
    _npm(root, read, gaps, weaken, add_source, listing, projects)
    gaps[:] = list(dict.fromkeys(gaps))     # pip and npm read the same login files: each gap once
    _flatpak(root, read, gaps, weaken, add_source, keyring)
    snapd_files, snapd_folders = _snapd_files(root, listing)
    _snap(root, read, gaps, weaken, listing, snapd_files)
    guarded = [*PIP_SYSTEM, *NPM_SYSTEM, f'{FLATPAK_SYSTEM}/config', *snapd_files, *snapd_folders,
               *(f'/root/{p}' for p in PIP_USER + NPM_USER),
               # Whoever can change the system's environment or login scripts can point every install elsewhere.
               *_env_files(root, listing, ENV_SYSTEM)]
    try:
        guarded += [f'{FLATPAK_SYSTEM}/{n}' for n in os.listdir(os.path.join(root, FLATPAK_SYSTEM.lstrip('/')))
                    if n.endswith('.trustedkeys.gpg')]
    except OSError:
        pass
    return [p for p in guarded if _exists(root, p)]
