"""The updates zypper, pacman and apk already know of, from what is cached here. Nothing is refreshed or fetched.

* zypper: the security patches that openSUSE's and SUSE's update repositories describe. Asking zypper about a source
  with no cached list makes it download one even with `--no-refresh`, so only sources that have one are named to it.
* pacman and apk: which packages have a newer version. Neither Arch's nor Alpine's lists say which of them fix a
  security flaw, so that is reported as something that cannot be told, never as nothing waiting. apk 3 refreshes its
  lists on almost any command, which `--no-network` stops.
"""
from __future__ import annotations

import configparser
import os
from pathlib import Path
import re
import subprocess
import time
from xml.etree import ElementTree

from . import package_managers

NAMED = 12
MAX_OUTPUT = 64 * 1024 * 1024
_PACMAN = re.compile(r'^(\S+) (\S+) -> (\S+)(?: \[ignored\])?$')
_APK = re.compile(r'^(\S+)-(\d\S*-r\d+)\s+<\s+(\S+)\s*$')
_APK_UNREAD = re.compile(r'(?:WARNING|ERROR): .*?(?:opening|Ignoring)\b[^:]*?((?:https?://|/)\S+?)/[^/\s]+/APKINDEX')
_CONFLICT = re.compile(r'^\s+(\S+)\.([a-z0-9_]+) < (\S+)$')


def run(argv):
    """(output, what it said on standard error), or (None, why not)."""
    try:
        result = subprocess.run(argv, capture_output=True, timeout=300, check=False, stdin=subprocess.DEVNULL,
                                env=dict(os.environ, LC_ALL='C', LANG='C'))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    return result.stdout[:MAX_OUTPUT].decode('utf-8', 'replace'), result.stderr[:MAX_OUTPUT].decode('utf-8', 'replace')


def manager(root='/'):
    """zypper, pacman or apk when this machine uses it, else None."""
    if Path(root, 'etc/zypp/repos.d').is_dir():
        return 'zypper'
    if Path(root, 'var/lib/pacman/local').is_dir():
        return 'pacman'
    if any(Path(root, name).exists() for name in ('lib/apk/db/installed', 'usr/lib/apk/db/installed')):
        return 'apk'
    return None


def _age(paths):
    times = []
    for path in paths:
        try:
            times.append(path.stat().st_mtime)
        except OSError:
            continue
    return (time.time() - max(times)) / 86400 if times else None


def _named(values):
    values = sorted(values)
    return ', '.join(values[:NAMED]) + (' and more' if len(values) > NAMED else '')


def _error(name, text):
    lines = [line for line in (text or '').splitlines() if line.lower().startswith(('error', 'fatal'))]
    return [f'{name} could not read all of its lists: {lines[0][:200]}'] if lines else []


def _cannot_tell(updates, system):
    if not updates:
        return []
    count = len(updates)
    return [f'{count} update{" is" if count == 1 else "s are"} waiting ({_named(updates)}), and {system} lists do not '
            'say which updates fix a security flaw: cannot tell whether '
            + ('it does' if count == 1 else 'any of them do')]


# ------------------------------------------------------------------ dnf

def dnf_not_cached(root, cache):
    """The enabled sources with no metadata in dnf's cache. With --cacheonly dnf passes over them without a word."""
    missing = []
    for path in sorted(Path(root, 'etc/yum.repos.d').glob('*.repo')):
        parser = configparser.RawConfigParser(strict=False)
        try:
            parser.read_string(path.read_text('utf-8', 'replace'))
        except (OSError, configparser.Error):
            continue                                                 # `megalodon packages` reports it
        for section in parser.sections():
            enabled = parser.get(section, 'enabled', fallback='1').strip().lower()
            if section != 'main' and enabled in ('1', 'yes', 'true', 'on', 'enabled') and '$' not in section and \
                    not any(re.fullmatch(re.escape(section) + r'(?:-[0-9a-f]{16})?', entry.parent.parent.name)
                            for entry in cache.glob('*/repodata/repomd.xml')):
                missing.append(section)
    return missing


# ------------------------------------------------------------------ zypper

def zypper_sources(root, gaps):
    """([cached], [not cached]) names of the enabled sources, and the cached ones' repomd.xml files."""
    cached, missing, lists = [], [], []
    for path in sorted(Path(root, 'etc/zypp/repos.d').glob('*.repo')):
        try:
            sections = package_managers.zypp_ini(path.read_bytes())
        except (OSError, ValueError) as exc:
            gaps.append(f'/etc/zypp/repos.d/{path.name} could not be read: {exc}')
            continue
        for alias, settings in sections.items():
            if package_managers.zypp_bool(settings.get('enabled', ['1'])[-1]) is False:
                continue
            index = Path(root, 'var/cache/zypp/raw', alias.replace('/', '_'), 'repodata/repomd.xml')
            if index.is_file():
                cached.append(alias)
                lists.append(index)
            else:
                missing.append(alias)
    return cached, missing, lists


def _xml(text, gaps):
    """zypper's answer, or None. A document type is refused: zypper writes none, and none is expanded here."""
    if text is None or '<!DOCTYPE' in text:
        return None
    try:
        tree = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return None
    for message in tree.iter('message'):
        if message.get('type') == 'error':
            gaps.append(f'zypper could not read all of its lists: {" ".join((message.text or "").split())[:200]}')
    return tree


def zypper_patches(tree):
    """{patch: {available, security, severity, summary}} from `zypper --xmlout list-patches`."""
    found = {}
    for update in tree.iter('update'):
        if update.get('kind') == 'patch' and update.get('status', 'needed') == 'needed' and update.get('name'):
            found[update.get('name')] = dict(available=f"{update.get('name')}-{update.get('edition', '1')}",
                                             security=update.get('category') == 'security',
                                             advisory=update.get('name'), severity=update.get('severity') or 'Unknown',
                                             summary=(update.findtext('summary') or '')[:200])
    return found


def patch_packages(text):
    """{patch: {package: fixed version}} from `zypper info -t patch --conflicts`: a patch conflicts with every older
    version of the packages it fixes, installed or not."""
    found, patch, listing = {}, None, False
    for line in (text or '').splitlines():
        name, colon, value = line.partition(':')
        if colon and name.strip() == 'Name' and not line.startswith(' '):
            patch, listing = value.strip(), False
        elif line.startswith('Conflicts'):
            listing = True
        elif listing and (match := _CONFLICT.match(line)) and patch:
            found.setdefault(patch, {})[match.group(1)] = match.group(3)
        elif not line.startswith(' '):
            listing = False
    return found


def _zypper(root, runner):
    gaps = []
    cached, missing, lists = zypper_sources(root, gaps)
    if not cached:
        return {}, None, gaps + ['no zypper package lists are cached here, so waiting security updates cannot be '
                                 'told: run `sudo zypper refresh`']
    if missing:
        gaps.append(f'zypper has no cached list for {_named(missing)}, so what waits there is not known: run '
                    '`sudo zypper refresh`')
    only = [word for alias in cached for word in ('-r', alias)]
    base = ['zypper', '--non-interactive', '--no-refresh', '--xmlout']
    text, error = runner([*base, 'list-patches', *only])
    tree = _xml(text, gaps)
    if tree is None or tree.find('update-status') is None:
        return {}, _age(lists), gaps + ['zypper could not list its patches, so waiting security updates cannot be '
                                        f'told: {" ".join((error or "").split())[:200]}']
    patches = zypper_patches(tree)
    described = False
    for index in lists:
        try:
            described = described or b'updateinfo' in index.read_bytes()
        except OSError:
            continue
    if not described:
        # openSUSE Tumbleweed publishes no patches: a new version is a new version.
        text, _error_text = runner([*base, 'list-updates', '--all', *only])
        newer = _xml(text, gaps)
        if newer is None or newer.find('update-status') is None:
            return {}, _age(lists), gaps + ['zypper could not list its updates, so what waits cannot be told']
        updates = {u.get('name'): dict(available=u.get('edition', '?'), installed=u.get('edition-old'), security=False)
                   for u in newer.iter('update') if u.get('kind') == 'package' and u.get('name')}
        return updates, _age(lists), gaps + _cannot_tell(updates, "these sources'")
    security = sorted(name for name, patch in patches.items() if patch['security'])
    if security:
        text, _error_text = runner([*base, 'info', *only, '-t', 'patch', '--conflicts', *security])
        tree = _xml(text, [])
        named = patch_packages('\n'.join(m.text or '' for m in tree.iter('message'))) if tree is not None else {}
        from . import package_files
        installed = {item.name for item in package_files.files('rpm', root, [], runner)} \
            if 'rpm' in package_files.present(root) else set()
        for patch in security:
            packages = {name: version for name, version in named.get(patch, {}).items() if name in installed}
            if packages:
                # Named by package, as the other managers' updates are, so that a service can be tied to its fix.
                kept = patches.pop(patch)
                for name, version in packages.items():
                    patches[name] = dict(kept, available=version)
    return patches, _age(lists), gaps


# ------------------------------------------------------------------ pacman

def pacman_updates(text):
    found = {}
    for line in (text or '').splitlines():
        if match := _PACMAN.match(line.strip()):
            found[match.group(1)] = dict(installed=match.group(2), available=match.group(3), security=False)
    return found


def _pacman(root, runner):
    gaps = []

    def read(path):
        try:
            return Path(root, path.lstrip('/')).read_bytes()
        except OSError:
            return None
    sections, _options, _files = package_managers._pacman_conf(str(root), gaps, read)
    names = [section.name for section in sections]
    folder = Path(root, 'var/lib/pacman/sync')
    lists = [folder / f'{name}.db' for name in names]
    missing = [path.stem for path in lists if not path.is_file()]
    age = _age(lists)
    if age is None:
        return {}, None, gaps + ['no pacman package lists are here, so waiting updates cannot be told: update with '
                                 '`sudo pacman -Syu`']
    if missing:
        gaps.append(f'pacman has no list for {_named(missing)}, so what waits there is not known')
    text, error = runner(['pacman', '-Qu'])
    if text is None:
        return {}, age, gaps + [f'pacman could not compare versions, so waiting updates cannot be told: {error}']
    updates = pacman_updates(text)
    return updates, age, gaps + _error('pacman', error) + _cannot_tell(updates, "Arch's")


# ------------------------------------------------------------------ apk

def apk_updates(text):
    found = {}
    for line in (text or '').splitlines():
        if match := _APK.match(line):
            found[match.group(1)] = dict(installed=match.group(2), available=match.group(3), security=False)
    return found


def _apk(root, runner):
    lists = [path for folder in ('etc/apk/cache', 'var/cache/apk')
             for path in Path(root, folder).glob('APKINDEX.*.tar.gz')]
    age = _age(lists)
    if age is None:
        return {}, None, ['no apk package lists are cached here, so waiting updates cannot be told: run `apk update`']
    text, error = runner(['apk', '--no-network', 'version', '-l', '<'])
    if text is None:
        return {}, age, [f'apk could not compare versions, so waiting updates cannot be told: {error}']
    unread = {re.sub(r'//[^/@]*@', '//', address) for address in _APK_UNREAD.findall(f'{text}\n{error}')}
    gaps = [f'apk has no cached list for {_named(unread)}, so what waits there is not known: run `apk update`'] \
        if unread else _error('apk', error)
    updates = apk_updates(text)
    return updates, age, gaps + _cannot_tell(updates, "Alpine's")


def pending(name, root='/', runner=run):
    """(updates, manager, how many days old the newest list is, gaps)."""
    updates, age, gaps = dict(zypper=_zypper, pacman=_pacman, apk=_apk)[name](root, runner)
    return updates, name, age, gaps
