"""Trusted root certificates and the settings that point programs at other ones.

Whoever can add a root certificate to what a machine trusts can read and change its HTTPS traffic without a
warning: an interception proxy signs a certificate for every site with its own root, and every program that
trusts that root accepts it (ATT&CK T1553.004, Install Root Certificate; T1557, Adversary-in-the-Middle). The
same is done for one program at a time by pointing it at another certificate bundle, as ARTEX does for wget with
a ``WGETRC`` file naming its recording authority, or by turning certificate checks off. `megalodon trust`
records and compares:

* the system's trusted roots: every certificate in the bundles OpenSSL, GnuTLS and most programs read
  (``/etc/ssl/certs/ca-certificates.crt`` on Debian and Ubuntu, ``/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem``
  on Fedora and RHEL), each traced to where it came from: the distribution's own set
  (``/usr/share/ca-certificates``, or p11-kit's trust files under ``/usr/share`` on Fedora, openSUSE and Arch), a
  local addition (``/usr/local/share/ca-certificates``, ``/etc/pki/ca-trust/source/anchors``) or nowhere, which means
  the bundle itself was edited. Where the distribution's own set cannot be read, that is one gap: nothing is said of
  each root;
* roots that the browsers' NSS certificate databases (``~/.pki/nssdb``, Firefox profiles) trust to identify
  websites, and Firefox enterprise policies that install or import roots;
* settings that send programs to another bundle (``SSL_CERT_FILE``, ``REQUESTS_CA_BUNDLE``, ``NODE_EXTRA_CA_CERTS``,
  ``CURL_CA_BUNDLE``, ``GIT_SSL_CAINFO``, ``WGETRC``, wget's ``ca_certificate``, curl's ``cacert``, pip's ``cert``,
  npm's ``cafile``, git's ``http.sslCAInfo``) or turn certificate checks off (``NODE_TLS_REJECT_UNAUTHORIZED=0``,
  ``GIT_SSL_NO_VERIFY``, wget's ``check_certificate = off``, curl's ``insecure``, git's ``http.sslVerify=false``),
  in system and user environment and shell files (pip's ``trusted-host`` and npm's ``strict-ssl`` are package
  source settings, which `megalodon packages` reports);
* local root folders and bundles that an ordinary account can change.

A root added by a ``ca-certificates`` update is shown at LOW severity; one added locally, one found in no source,
and one trusted by a browser database are HIGH. Read-only: files and databases are only read (the browser
databases through SQLite in read-only mode), nothing is installed, removed or re-trusted.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import tempfile

SCHEMA = 'megalodon-trust-store-v1'
REPORT_SCHEMA = 'megalodon-trust-store-report-v1'
DEFAULT_MANIFEST = '~/.config/megalodon/trust.json'
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_CERTS = 4096
MAX_FILES = 2048
MAX_HOMES = 64
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
BUNDLES = ('etc/ssl/certs/ca-certificates.crt', 'etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem',
           'etc/pki/tls/certs/ca-bundle.crt', 'etc/ssl/ca-bundle.pem', 'etc/ssl/cert.pem')
PACKAGE_FOLDERS = ('usr/share/ca-certificates', 'usr/share/pki/ca-trust-source', 'usr/share/pki/ca-trust-legacy',
                   'usr/share/pki/trust')
LOCAL_FOLDERS = ('usr/local/share/ca-certificates', 'etc/pki/ca-trust/source/anchors',
                 'etc/ca-certificates/trust-source/anchors', 'etc/pki/trust/anchors')
# The folders p11-kit's `trust` reads (trust(1), and each distribution's `trust_paths`: Fedora's ca-trust, Arch's
# ca-certificates/trust-source, openSUSE's pki/trust), each holding the anchors folder above. In them a file's name says
# nothing, so all are read; what lies in a blocklist folder is refused, never trusted.
P11_LOCAL_FOLDERS = ('etc/pki/ca-trust/source', 'etc/ca-certificates/trust-source', 'etc/pki/trust')
P11_FOLDERS = P11_LOCAL_FOLDERS + ('usr/share/pki/ca-trust-source', 'usr/share/pki/trust',
                                   'usr/share/ca-certificates/trust-source')
REFUSED_FOLDERS = ('blocklist', 'blacklist')
P11_OBJECT = b'[p11-kit-object-v1]'
SYSTEM_ENVIRONMENT = ('etc/environment', 'etc/profile', 'etc/bash.bashrc', 'etc/zsh/zshenv', 'etc/zshenv',
                      'etc/systemd/system.conf', 'etc/systemd/user.conf', 'etc/security/pam_env.conf')
SYSTEM_ENVIRONMENT_FOLDERS = ('etc/profile.d', 'etc/environment.d', 'etc/systemd/system.conf.d',
                              'etc/systemd/user.conf.d')
USER_ENVIRONMENT = ('.profile', '.bash_profile', '.bash_login', '.bashrc', '.zshenv', '.zprofile', '.zshrc',
                    '.pam_environment', '.config/fish/config.fish')
USER_ENVIRONMENT_FOLDERS = ('.config/environment.d',)
FIREFOX_POLICIES = ('etc/firefox/policies/policies.json', 'usr/lib/firefox/distribution/policies.json',
                    'usr/lib64/firefox/distribution/policies.json', 'usr/lib/firefox-esr/distribution/policies.json',
                    'etc/firefox-esr/policies/policies.json')
NSS_DATABASES = ('.pki/nssdb/cert9.db', '.mozilla/firefox/*/cert9.db', 'snap/firefox/common/.mozilla/firefox/*/cert9.db',
                 'snap/chromium/current/.pki/nssdb/cert9.db', '.var/app/org.mozilla.firefox/.mozilla/firefox/*/cert9.db')
# Variables that point a program at a certificate bundle or folder of its own.
CA_VARIABLES = frozenset({'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS',
                          'GIT_SSL_CAINFO', 'GIT_SSL_CAPATH', 'WGETRC', 'PIP_CERT', 'NPM_CONFIG_CAFILE',
                          'AWS_CA_BUNDLE', 'HTTPLIB2_CA_CERTS', 'GRPC_DEFAULT_SSL_ROOTS_FILE_PATH'})
# Variables that switch certificate checks off, with the values that do it.
# pip's trusted-host and npm's strict-ssl are package-source settings: `megalodon packages` reports them.
VERIFY_OFF_VARIABLES = {'NODE_TLS_REJECT_UNAUTHORIZED': {'0'}, 'GIT_SSL_NO_VERIFY': None,
                        'PYTHONHTTPSVERIFY': {'0'}, 'CURL_INSECURE': None}
ASSIGNMENT = re.compile(r'^\s*(?:export\s+|set\s+-gx\s+|setenv\s+|Environment\s*=\s*"?|DefaultEnvironment\s*=\s*"?)?'
                        r'([A-Z_][A-Z0-9_]*)(?:\s*=\s*|\s+DEFAULT\s*=\s*|\s+)(.*)$')
PEM = re.compile(rb'-----BEGIN (?:TRUSTED )?CERTIFICATE-----\s*([A-Za-z0-9+/=\s]{1,65536}?)-----END (?:TRUSTED )?'
                 rb'CERTIFICATE-----')
CKO_CERTIFICATE = b'\x00\x00\x00\x01'
CKO_NSS_TRUST = bytes.fromhex('ce534353')
CKT_NSS_TRUSTED_DELEGATOR = bytes.fromhex('ce534352')
TRUSTED_UID = 0

RULES = {
    'TRUST_ROOT_ADDED': ('HIGH', ['T1553.004', 'T1557'],
                         'A new root certificate is trusted for the whole system: whoever holds its key can read and '
                         'change this machine\'s HTTPS traffic without a warning.'),
    'TRUST_BROWSER_ROOT_ADDED': ('HIGH', ['T1553.004', 'T1557'],
                                 'A browser certificate database now trusts a new root to identify websites.'),
    'TRUST_LOCAL_ROOT_PRESENT': ('MEDIUM', ['T1553.004'],
                                 'A root certificate was added on this machine, not by the distribution: confirm it '
                                 'is yours (a company proxy, a home lab) and not an interception root.'),
    'TLS_VERIFY_OFF': ('HIGH', ['T1553.004', 'T1557'],
                       'A program is told not to check certificates: anyone in the middle can answer for any site.'),
    'TRUST_OVERRIDE_SET': ('MEDIUM', ['T1553.004'],
                           'A program is pointed at a certificate bundle of its own, so roots in it are trusted '
                           'without being in the system store.'),
    'TRUST_STORE_WRITABLE': ('HIGH', ['T1553.004'],
                             'A trusted root folder or bundle can be changed by an ordinary account.'),
}


class TrustStoreError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _finding(rule, subject, detail, severity=None, **extra):
    default, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity or default, techniques=techniques, subject=subject, detail=detail,
                summary=summary, **extra)


def _under(root, path):
    return os.path.join(root, path.lstrip('/'))


def _read(root, path, gaps, limit=MAX_FILE_BYTES):
    """A regular file's bytes; a pipe, a folder or an oversized file is a gap, never waited on or half-read."""
    try:
        fd = os.open(_under(root, path), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        gaps.append(f'/{path.lstrip("/")} could not be read: {exc.strerror}')
        return None
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        gaps.append(f'/{path.lstrip("/")} is larger than {limit // 1024 // 1024} MB and was not read')
        return None
    return raw


def _files(root, folder, gaps, suffixes=None):
    """Regular files under a folder, recursively, as paths relative to root; bounded."""
    found, base = [], _under(root, folder)
    for current, dirs, names in os.walk(base, onerror=lambda exc: exc.errno != 2 and gaps.append(
            f'/{folder} could not be listed: {exc.strerror}')):
        dirs.sort()
        for name in sorted(names):
            if suffixes and not name.endswith(suffixes):
                continue
            if len(found) >= MAX_FILES:
                gaps.append(f'/{folder} holds more than {MAX_FILES} files; the rest were not read')
                return found
            found.append(os.path.relpath(os.path.join(current, name), root))
    return found


# ------------------------------------------------------------------ certificates

def _der_item(data, at):
    """(tag, start of content, end of content) of the DER item at `at`; ValueError when malformed."""
    if at + 2 > len(data):
        raise ValueError('short')
    tag, length, at = data[at], data[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7f
        if not 1 <= count <= 4 or at + count > len(data):
            raise ValueError('length')
        length = int.from_bytes(data[at:at + count], 'big')
        at += count
    if at + length > len(data):
        raise ValueError('overrun')
    return tag, at, at + length


def _name(data, start, end):
    """'CN, O' of an X.501 name, best effort."""
    parts, at = {}, start
    while at < end:
        _, set_start, set_end = _der_item(data, at)
        at = set_end
        inner = set_start
        while inner < set_end:
            _, seq_start, seq_end = _der_item(data, inner)
            inner = seq_end
            _, oid_start, oid_end = _der_item(data, seq_start)
            _, value_start, value_end = _der_item(data, oid_end)
            oid = data[oid_start:oid_end]
            if oid in (b'\x55\x04\x03', b'\x55\x04\x0a') and oid not in parts:
                parts[oid] = data[value_start:value_end].decode('utf-8', 'replace')
    text = ', '.join(v for k, v in sorted(parts.items(), key=lambda item: item[0] != b'\x55\x04\x03'))
    return ''.join(c for c in text if c.isprintable())[:160]


def describe(der):
    """Subject and fingerprint of one DER certificate. A certificate that cannot be parsed keeps its fingerprint."""
    info = dict(sha256=hashlib.sha256(der).hexdigest(), subject='')
    try:
        _, cert_start, _ = _der_item(der, 0)
        _, tbs_start, tbs_end = _der_item(der, cert_start)
        at, fields = tbs_start, []
        while at < tbs_end and len(fields) < 6:
            tag, start, end = _der_item(der, at)
            if not (tag == 0xa0 and not fields):
                fields.append((start, end))
            at = end
        info['subject'] = _name(der, *fields[4])          # serial, signature, issuer, validity, subject
    except (ValueError, IndexError):
        info['subject'] = '(certificate could not be parsed)'
    return info


def certificates(raw):
    """DER certificates in PEM text or a single DER file; at most MAX_CERTS."""
    found = []
    for match in PEM.finditer(raw):
        try:
            found.append(base64.b64decode(b''.join(match.group(1).split()), validate=True))
        except ValueError:
            continue
        if len(found) >= MAX_CERTS:
            break
    if not found and raw[:1] == b'\x30':
        found.append(raw)
    return found


def _exact(der):
    """(fingerprint of the certificate alone, what follows it): OpenSSL's TRUSTED form carries its settings behind."""
    try:
        end = _der_item(der, 0)[2]
    except ValueError:
        end = len(der)
    return hashlib.sha256(der[:end]).hexdigest(), der[end:]


def _p11_trusted(raw, anchors):
    """(the certificates p11-kit trusts in one file of its folders, whether the file's trust was understood).

    Its rules, seen in `trust extract` on Fedora 43, openSUSE 15.6 and Arch: in an `anchors` folder a certificate is
    trusted unless marked distrusted; elsewhere only one that says it is trusted. An object says so with
    `trusted: true`, OpenSSL's TRUSTED form with a list of purposes; a plain certificate says nothing."""
    found, understood = [], False
    if P11_OBJECT not in raw:
        for der in certificates(raw):
            settings, understood = _exact(der)[1], True
            try:
                _, start, end = _der_item(settings, 0)
                purposes = start < end and settings[start] == 0x30 and _der_item(settings, start)
                trusted = bool(purposes and purposes[1] < purposes[2])
            except ValueError:
                trusted = not settings and anchors
            if trusted:
                found.append(der)
        return found, understood
    # A list of objects, each a header line, `name: value` fields and, in a certificate's, a PEM block.
    for item in re.split(rb'(?m)^\[p11-kit-object-v1\][ \t]*\r?$', raw)[1:]:
        fields = item.partition(b'-----BEGIN')[0]
        refused = re.search(rb'(?m)^x-distrusted:[ \t]*true[ \t]*\r?$', fields)
        says = re.search(rb'(?m)^trusted:[ \t]*(true|false)[ \t]*\r?$', fields)
        ders = certificates(item)[:1]
        if refused or (ders and not anchors and not (says and says.group(1) == b'true')):
            understood = True
        elif ders:
            found += ders
        elif says and says.group(1) == b'true':
            return found, False                 # a root it trusts, which could not be read
        if len(found) >= MAX_CERTS:
            break
    return found, understood or bool(found)


def _sources(root, folders, gaps):
    """{fingerprint: file} of the roots the files under `folders` add to what the system trusts."""
    found, base = {}, os.path.realpath(root)
    packaged = tuple(os.path.join(base, folder) + os.sep for folder in PACKAGE_FOLDERS)
    for folder in folders:
        for path in _files(root, folder, gaps):
            within = os.path.dirname(path)
            p11 = any(within == f or within.startswith(f + '/') for f in P11_FOLDERS)
            if any(part in REFUSED_FOLDERS for part in within.split('/')) or not (
                    p11 or path.endswith(('.crt', '.pem', '.cer'))):
                continue
            # Fedora links /etc/pki/ca-trust/source/ca-bundle.legacy.crt to its package's own file: not an addition.
            if folders is not PACKAGE_FOLDERS and os.path.realpath(_under(root, path)).startswith(packaged):
                continue
            raw = _read(root, path, gaps) or b''
            if p11:
                ders, understood = _p11_trusted(raw, 'anchors' in within.split('/'))
                if not understood and P11_OBJECT in raw:
                    gaps.append(f'/{path} holds trust settings this check could not read')
            else:
                ders = certificates(raw)
            for der in ders:
                found.setdefault(_exact(der)[0], '/' + path)
    return found


def _system_roots(root, gaps):
    unread = []
    packaged = _sources(root, PACKAGE_FOLDERS, unread)
    gaps += unread
    local = _sources(root, LOCAL_FOLDERS[:1] + P11_LOCAL_FOLDERS, gaps)
    roots, bundles, alone = {}, [], {}
    for bundle in BUNDLES:
        raw = _read(root, bundle, gaps)
        if raw is None:
            continue
        bundles.append('/' + bundle)
        for der in certificates(raw):
            info = describe(der)
            alone[info['sha256']] = _exact(der)[0]  # a root keeps the name baselines know; its source may be plain
            entry = roots.setdefault(info['sha256'], dict(subject=info['subject'], bundles=[]))
            if '/' + bundle not in entry['bundles']:
                entry['bundles'].append('/' + bundle)
    for name, entry in roots.items():
        fingerprint = alone[name]
        # `unknown` accuses the bundle, so it needs the distribution's own set, read whole, to compare with.
        entry['origin'] = 'local' if fingerprint in local else 'package' if fingerprint in packaged else \
            'unverified' if unread or not packaged else 'unknown'
        entry['source'] = local.get(fingerprint) or packaged.get(fingerprint)
    unverified = sum(entry['origin'] == 'unverified' for entry in roots.values())
    if unverified:
        gaps.append(f"where {unverified} of {len(roots)} trusted roots come from cannot be told: the distribution's own "
                    'set of roots was not ' + ('read whole' if packaged else 'found in the places this check reads'))
    # A local root not yet copied into a bundle (update-ca-certificates not run) is still recorded.
    bundled = set(alone.values())
    pending = {f: p for f, p in local.items() if f not in bundled}
    if not bundles:
        gaps.append('no system certificate bundle was found in the usual places')
    return roots, pending, bundles


def _nss_roots(path, gaps):
    """Certificates an NSS database trusts to identify websites (CKT_NSS_TRUSTED_DELEGATOR for server auth)."""
    try:
        uri = Path(path).resolve().as_uri() + '?mode=ro'
        db = sqlite3.connect(uri, uri=True, timeout=1)
    except (sqlite3.Error, OSError, ValueError):
        gaps.append(f'{path} could not be opened')
        return {}
    try:
        db.execute('PRAGMA query_only=1')
        columns = {row[1] for row in db.execute('PRAGMA table_info(nssPublic)')}
        if not {'a0', 'a11', 'ace536358', 'ace5363b4'} <= columns:
            gaps.append(f'{path} is not an NSS certificate database this check reads')
            return {}
        trusted = {bytes(row[0]) for row in db.execute(
            'SELECT ace5363b4 FROM nssPublic WHERE a0=? AND ace536358=? LIMIT ?',
            (CKO_NSS_TRUST, CKT_NSS_TRUSTED_DELEGATOR, MAX_CERTS)) if row[0] is not None}
        found = {}
        for (value,) in db.execute('SELECT a11 FROM nssPublic WHERE a0=? LIMIT ?', (CKO_CERTIFICATE, MAX_CERTS)):
            if value is None:
                continue
            der = bytes(value)
            if hashlib.sha1(der).digest() in trusted:  # noqa: S324 - NSS links trust records by SHA-1, not security
                info = describe(der)
                found[info['sha256']] = info['subject']
        return found
    except sqlite3.Error as exc:
        gaps.append(f'{path} could not be read: {exc}')
        return {}
    finally:
        db.close()


def _homes(root):
    """The current account's home folder; as root, also every home under /home and /root's."""
    homes = [str(Path.home())] if root == '/' else []
    if os.geteuid() == 0 or root != '/':
        homes += sorted(glob.glob(_under(root, 'home/*')))[:MAX_HOMES] + [_under(root, 'root')]
    seen, result = set(), []
    for home in homes:
        real = os.path.realpath(home)
        if real not in seen and os.path.isdir(real):
            seen.add(real)
            result.append(home)
    return result


def _browser_roots(root, gaps):
    found = {}
    for home in _homes(root):
        for pattern in NSS_DATABASES:
            for path in sorted(glob.glob(os.path.join(home, pattern)))[:32]:
                for fingerprint, subject in _nss_roots(path, gaps).items():
                    entry = found.setdefault(fingerprint, dict(subject=subject, databases=[]))
                    entry['databases'].append(path)
    return found


# ------------------------------------------------------------------ settings

def _unquote(value):
    value = value.strip().rstrip(';').strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
        value = value[1:-1]
    return value.strip()


def _systemd_assignments(line):
    """Split a systemd Environment= list by its quoting rules: each word, quoted or not, is one assignment."""
    rest = line.split('=', 1)[1] if '=' in line else ''
    try:
        words = shlex.split(rest, comments=False, posix=True)
    except ValueError:  # Unbalanced quotes: fall back to splitting before each NAME=.
        words = re.split(r'\s+(?=["\']?[A-Z_][A-Z0-9_]*=)', rest.strip())
    return [w.strip('"\'') for w in words]


def environment_settings(text, path):
    """CA overrides and verification switches set as variables in an environment, shell or systemd file."""
    found = []
    for number, line in enumerate(text.splitlines()[:20000], start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(('#', ';')):
            continue
        for part in _systemd_assignments(stripped) if stripped.startswith(('Environment', 'DefaultEnvironment')) \
                else [stripped]:
            match = ASSIGNMENT.match(part)
            if not match:
                continue
            name, value = match.group(1), _unquote(match.group(2).split(' #')[0]).strip('"\'')
            if name in CA_VARIABLES and value:
                found.append(dict(kind='ca', name=name, value=value[:300], path=path, line=number))
            elif name in VERIFY_OFF_VARIABLES:
                values = VERIFY_OFF_VARIABLES[name]
                if (values is None and value and value.lower() not in ('0', 'false', 'no')) or \
                        (values is not None and value.lower() in values):
                    found.append(dict(kind='verify_off', name=name, value=value[:300], path=path, line=number))
    return found


def _ini(text):
    """(section, key, value) from wgetrc, curlrc, pip.conf, npmrc and gitconfig-like text."""
    section = ''
    for number, line in enumerate(text.splitlines()[:20000], start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(('#', ';')):
            continue
        header = re.fullmatch(r'\[\s*([A-Za-z0-9_.-]+)(?:\s+"[^"]*")?\s*\]', stripped)
        if header:
            section = header.group(1).lower()
            continue
        match = re.match(r'(-{0,2}[A-Za-z0-9_.-]+)\s*(?:[=:]\s*|\s+|$)(.*)$', stripped)
        if match:
            yield section, match.group(1).lstrip('-').lower(), _unquote(match.group(2).split(' #')[0]), number


TOOL_FILES = {
    'wget': ('etc/wgetrc', '.wgetrc'),
    'curl': ('etc/curlrc', '.curlrc', '.config/curlrc'),
    'pip': ('etc/pip.conf', '.config/pip/pip.conf', '.pip/pip.conf'),
    'npm': ('etc/npmrc', 'usr/etc/npmrc', '.npmrc'),
    'git': ('etc/gitconfig', '.gitconfig', '.config/git/config'),
}


def tool_settings(tool, text, path):
    found = []
    for section, key, value, number in _ini(text):
        item = dict(path=path, line=number, name=f'{tool}:{key}', value=value[:300])
        lowered = value.lower()
        if tool == 'wget':
            if key in ('ca_certificate', 'ca_directory', 'ca-certificate', 'ca-directory') and value:
                found.append(dict(item, kind='ca'))
            elif key in ('check_certificate', 'check-certificate') and lowered in ('off', 'no', '0', 'false'):
                found.append(dict(item, kind='verify_off'))
        elif tool == 'curl':
            if key in ('cacert', 'capath') and value:
                found.append(dict(item, kind='ca'))
            elif key in ('insecure', 'k'):
                found.append(dict(item, kind='verify_off'))
        elif tool == 'pip':
            if key == 'cert' and value:
                found.append(dict(item, kind='ca'))
        elif tool == 'npm':
            if key in ('cafile', 'ca') and value and lowered not in ('null', '""'):
                found.append(dict(item, kind='ca'))
        elif tool == 'git' and section == 'http':
            if key in ('sslcainfo', 'sslcapath') and value:
                found.append(dict(item, kind='ca', name='git:http.' + key))
            elif key == 'sslverify' and lowered in ('false', 'no', 'off', '0'):
                found.append(dict(item, kind='verify_off', name='git:http.' + key))
    return found


def _policy_settings(root, gaps):
    found = []
    for path in FIREFOX_POLICIES:
        raw = _read(root, path, gaps, 1024 * 1024)
        if raw is None:
            continue
        try:
            policies = json.loads(raw).get('policies', {})
            certs = policies.get('Certificates', {}) if isinstance(policies, dict) else {}
        except (ValueError, RecursionError, AttributeError):
            gaps.append(f'/{path} is not valid JSON')
            continue
        if not isinstance(certs, dict):
            continue
        if certs.get('ImportEnterpriseRoots') is True:
            found.append(dict(kind='ca', name='firefox:ImportEnterpriseRoots', value='true', path='/' + path, line=None))
        install = certs.get('Install')
        if isinstance(install, list) and install:
            found.append(dict(kind='ca', name='firefox:Certificates.Install',
                              value=', '.join(str(i)[:120] for i in install[:5]), path='/' + path, line=None))
    return found


def _settings(root, gaps):
    found = []
    system_files = list(SYSTEM_ENVIRONMENT)
    for folder in SYSTEM_ENVIRONMENT_FOLDERS:
        system_files += _files(root, folder, gaps, ('.sh', '.conf', '.env'))
    system_files += _files(root, 'etc/systemd/system', gaps, ('.service', '.conf'))
    for path in system_files:
        raw = _read(root, path, gaps, 1024 * 1024)
        if raw is not None:
            found += environment_settings(raw.decode('utf-8', 'replace'), '/' + path.lstrip('/'))
    for tool, paths in TOOL_FILES.items():
        for path in paths:
            if path.startswith('.'):
                continue
            raw = _read(root, path, gaps, 1024 * 1024)
            if raw is not None:
                found += tool_settings(tool, raw.decode('utf-8', 'replace'), '/' + path)
    for home in _homes(root):
        names = list(USER_ENVIRONMENT)
        for folder in USER_ENVIRONMENT_FOLDERS:
            names += [os.path.relpath(p, home) for p in sorted(glob.glob(os.path.join(home, folder, '*.conf')))[:64]]
        for name in names:
            raw = _read('/', os.path.join(home, name), gaps, 1024 * 1024)
            if raw is not None:
                found += environment_settings(raw.decode('utf-8', 'replace'), os.path.join(home, name))
        for tool, paths in TOOL_FILES.items():
            for path in paths:
                if not path.startswith('.'):
                    continue
                raw = _read('/', os.path.join(home, path), gaps, 1024 * 1024)
                if raw is not None:
                    found += tool_settings(tool, raw.decode('utf-8', 'replace'), os.path.join(home, path))
    found += _policy_settings(root, gaps)
    return {f"{item['kind']}|{item['path']}|{item['name']}|{item['value']}": item for item in found}


def _writable(root, gaps):
    from .package_sources import _who, _writable as writable
    found = {}
    for path in LOCAL_FOLDERS + BUNDLES:
        full = _under(root, path)
        try:
            info = os.stat(full)
        except FileNotFoundError:
            continue
        except OSError as exc:
            gaps.append(f'/{path} could not be checked: {exc.strerror}')
            continue
        if writable(info, full):
            found['/' + path] = dict(writable_by=_who(info, full))
    return found


def snapshot(*, root='/'):
    gaps = []
    roots, pending, bundles = _system_roots(root, gaps)
    return dict(roots=roots, pending=pending, bundles=bundles, browser=_browser_roots(root, gaps),
                settings=_settings(root, gaps), writable=_writable(root, gaps) if root == '/' else {}, gaps=gaps)


# ------------------------------------------------------------------ comparison

def _setting_text(entry):
    where = f"{entry['path']}" + (f" line {entry['line']}" if entry.get('line') else '')
    return f"{entry['name']} = {entry['value']} in {where}"


def compare(old, new):
    """Findings for what changed since `old`; with old None, what is already worth a look."""
    findings, first = [], old is None
    old = old or dict(roots={}, pending={}, browser={}, settings={}, writable={})
    for fingerprint, entry in sorted(new['roots'].items()):
        label = f"{entry['subject'] or '(no subject)'} sha256:{fingerprint[:16]}…"
        # An unreadable catalog could not establish the origin at baseline.
        if first or old['roots'].get(fingerprint, {}).get('origin') == 'unverified':
            if entry['origin'] in ('local', 'unknown'):
                where = f"from {entry['source']}" if entry['source'] else 'found in no source folder: the bundle was edited'
                findings.append(_finding('TRUST_LOCAL_ROOT_PRESENT', f'root:{fingerprint}', f'{label} {where}',
                                         'HIGH' if entry['origin'] == 'unknown' else None, fingerprint=fingerprint))
        elif fingerprint not in old['roots']:
            where = {'package': f"shipped by the distribution ({entry['source']})",
                     'local': f"added locally ({entry['source']})",
                     'unverified': "from a source this check could not tell: the distribution's own set was not read",
                     'unknown': 'found in no source folder: the bundle itself was edited'}[entry['origin']]
            findings.append(_finding('TRUST_ROOT_ADDED', f'root:{fingerprint}', f"{label}: {where}",
                                     'LOW' if entry['origin'] == 'package' else None, fingerprint=fingerprint))
    for fingerprint, path in sorted(new['pending'].items()):
        if first or (fingerprint not in old.get('pending', {}) and fingerprint not in old['roots']):
            findings.append(_finding('TRUST_LOCAL_ROOT_PRESENT', f'root:{fingerprint}',
                                     f'sha256:{fingerprint[:16]}… in {path}, not yet in a bundle '
                                     '(update-ca-certificates would add it)', fingerprint=fingerprint))
    for fingerprint, entry in sorted(new['browser'].items()):
        # Browsers' built-in roots live in a separate module, never in these databases: every root here was added.
        text = (f"{entry['subject'] or '(no subject)'} sha256:{fingerprint[:16]}… trusted to identify websites in "
                f"{', '.join(entry['databases'][:3])}")
        if first:
            findings.append(_finding('TRUST_LOCAL_ROOT_PRESENT', f'browser-root:{fingerprint}', text,
                                     fingerprint=fingerprint))
        else:
            # A root already trusted in one profile and now trusted in another is still an addition.
            added = sorted(set(entry['databases']) - set(old['browser'].get(fingerprint, {}).get('databases', ())))
            if added:
                text = (f"{entry['subject'] or '(no subject)'} sha256:{fingerprint[:16]}… newly trusted to identify "
                        f"websites in {', '.join(added[:3])}")
                findings.append(_finding('TRUST_BROWSER_ROOT_ADDED', f'browser-root:{fingerprint}', text,
                                         fingerprint=fingerprint))
    for key, entry in sorted(new['settings'].items()):
        if key in old['settings']:
            continue
        if entry['kind'] == 'verify_off':
            findings.append(_finding('TLS_VERIFY_OFF', f'setting:{key}', _setting_text(entry), path=entry['path']))
        else:
            findings.append(_finding('TRUST_OVERRIDE_SET', f'setting:{key}', _setting_text(entry),
                                     'LOW' if first else None, path=entry['path']))
    from .hardening_drift import _before, _wider
    for path, entry in sorted(new['writable'].items()):
        was = old['writable'].get(path)
        if _wider(was, entry):
            findings.append(_finding('TRUST_STORE_WRITABLE', f'file:{path}',
                                     f"{path} can be changed by {entry['writable_by']}{_before(was)}",
                                     'CRITICAL' if entry['writable_by'] == 'everyone' else None, path=path))
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['subject']))
    return findings


def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.trust-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _load(path):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise TrustStoreError(f'no trust store baseline at {path}; run megalodon trust baseline') from None
    except OSError as exc:
        raise TrustStoreError(f'trust store baseline {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise TrustStoreError(f'trust store baseline {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise TrustStoreError('trust store baseline is not valid JSON') from None
    if type(value) is not dict or value.get('schema') != SCHEMA or any(
            type(value.get(k)) is not dict for k in ('roots', 'pending', 'browser', 'settings', 'writable')) or \
            type(value.get('root', '/')) is not str:
        raise TrustStoreError('trust store baseline has an unsupported format')
    return value


def _counts(state):
    origins = [r['origin'] for r in state['roots'].values()]
    return dict(roots=len(origins), local_roots=origins.count('local'), unknown_roots=origins.count('unknown'),
                unverified_roots=origins.count('unverified'),
                browser_roots=len(state['browser']), settings=len(state['settings']), bundles=state['bundles'])


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, root='/'):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise TrustStoreError(f'{path} exists; use accept to record the reviewed state')
    state = snapshot(root=root)
    _write(path, dict(schema=SCHEMA, recorded_at=_now(), root=os.path.realpath(root),
                      **{k: v for k, v in state.items() if k != 'gaps'}))
    # Roots added locally, checks already off and bundles anyone can change are reported now, not taken as normal.
    return dict(schema=REPORT_SCHEMA, action='baseline', manifest=str(path), findings=compare(None, state),
                **_counts(state), gaps=state['gaps'])


def check(manifest=DEFAULT_MANIFEST, *, root=None):
    old = _load(manifest)
    new = snapshot(root=root or old.get('root', '/'))
    return dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()), checked_at=_now(),
                baseline_recorded_at=old.get('recorded_at'), findings=compare(old, new),
                removed=dict(roots=sorted(set(old['roots']) - set(new['roots'])),
                             browser_roots=sorted(set(old['browser']) - set(new['browser'])),
                             settings=sorted(set(old['settings']) - set(new['settings']))),
                **_counts(new), gaps=new['gaps'],
                note='After review, `megalodon trust accept` records the current state.')


def accept(manifest=DEFAULT_MANIFEST, *, root=None):
    old = _load(manifest)
    return dict(baseline(manifest, replace=True, root=root or old.get('root', '/')), action='accept')
