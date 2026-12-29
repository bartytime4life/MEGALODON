"""This machine's installed packages as one CycloneDX 1.7 JSON file, for `megalodon packages inventory`.

It copies what the package managers say is installed: dpkg, RPM, pacman and apk. It is an inventory. Being listed says
nothing about a package being safe, wanted, current or unchanged, and a program that no package put there is not in it.
The file names the operating system and its version, and not the machine.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
from typing import NamedTuple
from urllib.parse import quote
import uuid

from . import __version__, fix_proof, package_files
from .siem_export import write_new_file
from .ubuntu_notices import os_release

SPEC = '1.7'
STATEMENT = ('An inventory of what the package managers say is installed. It does not say that any of it is safe, '
             'current or unchanged.')
NOT_COVERED = ('programs no package put there', 'Snap, Flatpak and AppImage', 'Python, Node and other language packages',
               'container images')
RPM_QUERY = '%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n'
_KINDS = {'dpkg': ('deb', 'debian'), 'rpm': ('rpm', ''), 'pacman': ('alpm', 'arch'), 'apk': ('apk', 'alpine')}
_SURROGATES = re.compile('[\ud800-\udfff]')


class InventoryError(ValueError):
    """Nothing can be written, in words for the owner."""


class Package(NamedTuple):
    manager: str
    name: str
    version: str
    arch: str = ''
    source: str = ''        # the package it was built from, when that has another name
    epoch: str = ''         # RPM only: it is not part of the version in a package URL
    state: str = 'installed'


def _dpkg(root, gaps):
    rows = fix_proof.dpkg(root)
    if rows is None:
        gaps.append("dpkg's list of packages could not be read, so its packages are not listed")
        return []
    return [Package('dpkg', name, version, arch, source, state=state)
            for name, arch, source, _source_version, version, state in rows]


def rpm_packages(text):
    found = []
    for line in text.split('\n'):
        fields = line.split('\t')
        if len(fields) == 5 and fields[0] and fields[0] != 'gpg-pubkey':        # a signing key, kept as if a package
            name, epoch, version, arch, source = fields
            source = source.rsplit('-', 2)[0] if source.count('-') >= 2 else ''
            found.append(Package('rpm', name, version, '' if arch == '(none)' else arch, source,
                                 '' if epoch in ('0', '(none)') else epoch))
    return found


def _rpm(root, gaps, runner):
    text, error = package_files.rpm_answer(root, RPM_QUERY, runner)
    if text is None:
        gaps.append(f'the RPM packages are not listed: {error}')
        return []
    return rpm_packages(text)


def _pacman(root, gaps):
    found, unread = [], []
    for folder in sorted(Path(root, package_files.PACMAN_LOCAL).iterdir()):
        if folder.is_symlink() or not folder.is_dir():
            continue
        fields, key = {}, ''
        try:
            for line in package_files._read(folder / 'desc').decode('utf-8', 'replace').split('\n'):
                if re.fullmatch('%[A-Z0-9]+%', line):
                    key = line
                elif line and key:
                    fields.setdefault(key, line)
            found.append(Package('pacman', fields['%NAME%'], fields['%VERSION%'], fields.get('%ARCH%', ''),
                                 fields.get('%BASE%', '')))
        except (OSError, KeyError):
            unread.append(folder.name)
    if unread:
        gaps.append(f'{len(unread)} pacman records could not be read, so those packages are not listed: '
                    f'{", ".join(unread[:10])}')
    return found


def _apk(root, gaps):
    try:
        text = package_files.apk_database(root)
    except OSError as exc:
        gaps.append(f"apk's list of packages could not be read, so its packages are not listed: {exc}")
        return []
    found, unread = [], 0
    for paragraph in text.split('\n\n'):
        fields = {}
        for line in paragraph.split('\n'):
            if line[1:2] == ':':
                if line[0] in 'PVAo':
                    fields.setdefault(line[0], line[2:])
                elif line[0] == 'f' and 'f' in line[2:]:
                    fields['broken'] = True
        if fields.get('P') and fields.get('V'):
            found.append(Package('apk', fields['P'], fields['V'], fields.get('A', ''), fields.get('o', ''),
                                 state='not fully installed' if fields.get('broken') else 'installed'))
        else:
            unread += bool(paragraph.strip())
    if unread:
        gaps.append(f"{unread} entries in apk's list have no name or version and are not listed")
    return found


def packages(root='/', runner=package_files.run):
    """(packages, managers read, gaps)."""
    gaps, found = [], []
    managers = (['dpkg'] if Path(root, 'var/lib/dpkg/status').exists() else []) + package_files.present(root)
    for manager in managers:
        if manager == 'rpm':
            found += _rpm(root, gaps, runner)
        else:
            found += {'dpkg': _dpkg, 'pacman': _pacman, 'apk': _apk}[manager](root, gaps)
    return found, managers, gaps


def _word(text):
    return quote(text, safe='.-_~:')


def purl(package, release):
    """The package URL (purl) for one package, by the rules for its type."""
    kind, namespace = _KINDS[package.manager]
    system = release.get('ID', '').lower()
    # openSUSE's two editions are one vendor to purl. A derivative keeps its own name.
    namespace = 'opensuse' if system.startswith('opensuse') else system or namespace
    name = package.name.lower() if kind in ('deb', 'alpm', 'apk') else package.name
    distro = f"{system}-{release['VERSION_ID']}" if system and release.get('VERSION_ID') else system
    qualifiers = '&'.join(f'{key}={_word(value)}' for key, value in
                          (('arch', package.arch), ('distro', distro), ('epoch', package.epoch)) if value)
    return (f'pkg:{kind}/' + (f'{_word(namespace)}/' if namespace else '') + f'{_word(name)}@{_word(package.version)}'
            + (f'?{qualifiers}' if qualifiers else ''))


def _properties(**values):
    return [dict(name=f'megalodon:{key}', value=str(value)) for key, value in values.items() if value]


def build(found, managers, gaps, release, *, now=None, serial=None):
    """(CycloneDX document, summary)."""
    if not found:
        raise InventoryError('no installed package could be listed, so no file was written: ' + (
            '; '.join(gaps) or 'no dpkg, RPM, pacman or apk list is on this machine'))
    now = now or datetime.now(timezone.utc)
    components, repeated = {}, 0
    for package in sorted(found):
        reference = purl(package, release)
        if reference in components:
            repeated += 1
            continue
        properties = _properties(manager=package.manager, state=package.state,
                                 source='' if package.source == package.name else package.source)
        version = f'{package.epoch}:{package.version}' if package.epoch else package.version
        # CycloneDX asks for `library` where the kind is not known, and no package manager says which it is.
        components[reference] = {'type': 'library', 'bom-ref': reference, 'name': package.name, 'version': version,
                                 'purl': reference, 'properties': properties}
    system = {'type': 'operating-system', 'bom-ref': 'operating-system',
              'name': release.get('NAME') or release.get('ID') or 'Linux'}
    if release.get('VERSION_ID') or release.get('BUILD_ID'):
        system['version'] = release.get('VERSION_ID') or release['BUILD_ID']
    document = {
        '$schema': f'http://cyclonedx.org/schema/bom-{SPEC}.schema.json', 'bomFormat': 'CycloneDX',
        'specVersion': SPEC, 'serialNumber': f'urn:uuid:{serial or uuid.uuid4()}', 'version': 1,
        'metadata': {
            'timestamp': now.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
            'lifecycles': [{'phase': 'operations'}],
            'tools': {'components': [{'type': 'application', 'name': 'megalodon', 'version': __version__}]},
            'component': system,
            'properties': _properties(statement=STATEMENT, not_covered='; '.join(NOT_COVERED))
            + [dict(name='megalodon:gap', value=gap) for gap in gaps]},
        'components': list(components.values()),
        # What no package manager knows of is missing, so the list never claims to be the whole system.
        'compositions': [{'aggregate': 'incomplete', 'assemblies': ['operating-system']}],
    }
    return document, dict(
        schema='megalodon-package-inventory-v1', format=f'CycloneDX {SPEC} JSON', packages=len(components),
        by_manager={name: sum(1 for p in found if p.manager == name) for name in managers}, repeated=repeated,
        not_fully_installed=sorted(p.name for p in found if p.state != 'installed')[:50], gaps=list(gaps),
        not_covered=list(NOT_COVERED), statement=STATEMENT, sent=False)


def _clean(value):
    """A name with bytes that are no text still has to make a file other programs can read."""
    if isinstance(value, str):
        return _SURROGATES.sub('\ufffd', value)
    if isinstance(value, dict):
        return {key: _clean(item) for key, item in value.items()}
    return [_clean(item) for item in value] if isinstance(value, list) else value


def export(path, *, root='/', runner=package_files.run):
    """Write the inventory to a new file and return the summary."""
    if runner is package_files.run and not shutil.which('rpm') and 'rpm' in package_files.present(root):
        def runner(_argv):
            return None, 'an RPM database is here but no rpm program'
    release = os_release(root)
    document, summary = build(*packages(root, runner), release)
    payload = (json.dumps(_clean(document), indent=2) + '\n').encode()
    write_new_file(payload, path)
    return dict(summary, output=str(path), output_bytes=len(payload))
