"""Exposed secrets: keys, tokens and passwords other people can read.

Secrets are meant to sit where only their owner can read them. They leak when:
- a private key or credential file can be read by other accounts;
- a token sits in a file, or a shell history, that others can read;
- a password is passed on a command line, which every local user can see;
- a copy of a configuration file, a database dump, an `.env` file or a `.git`
  folder is left under a web root, where a server may hand it to anyone.

Intruders look for exactly these (ATT&CK T1552.001, T1552.003, T1552.004).
`megalodon secrets` finds them and reports where each one is and who can read
it.

Read-only. A file is read only when someone other than its owner can reach and
read it, or when it is under a web root. Secret values never appear in a
report: a finding names the kind of secret, where it is, its length and, for
tokens, a keyed fingerprint scoped to the scan or protected baseline.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import glob
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from . import posix_acl

LEGACY_SCHEMA = 'megalodon-secrets-scan-v1'
SCHEMA = 'megalodon-secrets-scan-v2'
REPORT_SCHEMA = 'megalodon-secrets-report-v1'
DEFAULT_MANIFEST = '~/.config/megalodon/secrets.json'
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_READ = 1024 * 1024
MAX_FILES = 500_000
MAX_SECONDS = 120
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
# Where secrets are kept, and where they are left behind.
SEARCH = ('/etc', '/home', '/root', '/srv', '/opt', '/var/www', '/usr/local/etc', '/var/backups', '/var/lib/jenkins',
          '/tmp', '/var/tmp', '/dev/shm')
WEB_ROOTS = ('/var/www', '/srv/www', '/srv/http', '/usr/share/nginx/html', '/var/lib/tomcat*/webapps',
             '/opt/tomcat*/webapps')
# Installed code, caches and test data: libraries and SDKs ship sample keys and example passwords by the hundred.
SKIP_DIRS = frozenset({'node_modules', '__pycache__', 'site-packages', 'dist-packages', '.cache', '.npm', '.cargo',
                       '.rustup', '.venv', 'venv', '.tox', 'vendor', '.git', '.svn', '.hg', 'gems', 'third_party',
                       'tests', 'test', 'testdata', 'test_data', 'fixtures', 'spec', 'examples', 'doc', 'docs',
                       '.rbenv', '.pyenv', '.nvm', 'go', '.gradle', '.m2'})
# A password in a URL is reported in these, not in library code and documentation, where examples are everywhere.
CONFIG_TYPES = ('.env', '.conf', '.cfg', '.ini', '.yml', '.yaml', '.json', '.toml', '.properties', '.xml', '.txt',
                '.sh', '.bash', '.zsh', '.cnf', '.rc', '.tfvars', '.service', '.timer', '.netrc', '.npmrc', '.pypirc')
EXAMPLE_HOSTS = re.compile(r'(?:^|\.)(?:example\.(?:com|org|net)|example|host|hostname|server|domain\.tld)$', re.I)
# Groups whose members are meant to read these files: shadow for the password files, ssl-cert for TLS keys.
DESIGNED_GROUPS = frozenset({'shadow', 'ssl-cert'})

HOME_CREDENTIALS = ('.ssh/id_*', '.aws/credentials', '.docker/config.json', '.kube/config', '.netrc', '.pgpass',
                    '.my.cnf', '.git-credentials', '.npmrc', '.pypirc', '.vault-token',
                    '.config/gcloud/credentials.db', '.config/gcloud/application_default_credentials.json',
                    '.config/gh/hosts.yml', '.azure/accessTokens.json', '.azure/msal_token_cache.json',
                    '.terraform.d/credentials.tfrc.json')
SYSTEM_CREDENTIALS = ('/etc/shadow', '/etc/shadow-', '/etc/gshadow', '/etc/gshadow-', '/var/backups/shadow.bak',
                      '/var/backups/gshadow.bak', '/etc/ssh/ssh_host_*_key', '/etc/NetworkManager/system-connections/*',
                      '/etc/wpa_supplicant/*.conf', '/etc/ppp/chap-secrets', '/etc/ppp/pap-secrets',
                      '/etc/ipsec.secrets', '/etc/wireguard/*.conf', '/etc/openvpn/*.key', '/etc/openvpn/*/*.key',
                      '/etc/letsencrypt/archive/*/privkey*.pem', '/etc/letsencrypt/keys/*', '/etc/krb5.keytab',
                      '/etc/ldap.secret', '/etc/pam_ldap.secret', '/etc/ssl/private/*', '/etc/mysql/debian.cnf',
                      '/etc/rancher/k3s/k3s.yaml', '/etc/kubernetes/admin.conf', '/etc/kubernetes/pki/*.key')

# Token shapes that are specific enough to report on sight.
TOKENS = (
    ('AWS access key', re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')),
    ('GitHub token', re.compile(r'\bgh[pousr]_[A-Za-z0-9]{36}\b')),
    ('GitHub token', re.compile(r'\bgithub_pat_[A-Za-z0-9_]{82}\b')),
    ('GitLab token', re.compile(r'\bglpat-[A-Za-z0-9_-]{20}\b')),
    ('Slack token', re.compile(r'\bxox[abprs]-[A-Za-z0-9-]{10,}')),
    ('Slack webhook', re.compile(r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}')),
    ('Stripe live key', re.compile(r'\b[rs]k_live_[A-Za-z0-9]{24,}')),
    # Often public by design (browser and SDK client keys); see LOOSE.
    ('Google API key', re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b')),
    ('Anthropic API key', re.compile(r'\bsk-ant-[a-z0-9]+-[A-Za-z0-9_-]{32,}')),
    ('npm token', re.compile(r'\bnpm_[A-Za-z0-9]{36}\b')),
    ('PyPI token', re.compile(r'\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}')),
)
# Reported only in configuration files and histories: program code ships these as examples and public client keys.
LOOSE = frozenset({'Google API key', 'password in a URL'})
# Text each token shape must contain: a pattern is only run over a file that has it, which is most of the cost saved.
MARKERS = {'AWS access key': ('AKIA', 'ASIA'), 'GitHub token': ('gh', 'github_pat_'), 'GitLab token': ('glpat-',),
           'Slack token': ('xox',), 'Slack webhook': ('hooks.slack.com',), 'Stripe live key': ('_live_',),
           'Google API key': ('AIza',), 'Anthropic API key': ('sk-ant-',), 'npm token': ('npm_',),
           'PyPI token': ('pypi-',)}
PRIVATE_KEY = re.compile(r'-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----\s*'
                         r'([\s\S]{0,16384}?)-----END')
KEY_HEADER = re.compile(r'^[A-Za-z-]+: .*$')
URL_PASSWORD = re.compile(r'\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@\'"]{1,64}:([^\s/@\'"]{3,128})@([A-Za-z0-9.-]+)')
PLACEHOLDERS = frozenset({'password', 'passwd', 'pass', 'secret', 'changeme', 'change_me', 'example', 'xxx', 'xxxx',
                          'yourpassword', 'your_password', 'redacted', 'none', 'null', 'test', 'token'})
# Command-line options that take a secret as their value.
SECRET_OPTIONS = frozenset({'--password', '--passwd', '--pass', '--token', '--api-key', '--apikey', '--api-token',
                            '--secret', '--client-secret', '--access-token', '--auth-token'})
PASSWORD_DASH_P = frozenset({'mysql', 'mysqldump', 'mariadb', 'mariadb-dump', 'mysqladmin'})
# Programs whose --password takes no value (PostgreSQL's tools: it asks for one) or only one written after `=`
# (MySQL's: alone, it asks too). The argument after it is something else, such as a database name.
LIBPQ_TOOLS = frozenset({
    'psql', 'pg_dump', 'pg_dumpall', 'pg_restore', 'pg_basebackup', 'pg_receivewal', 'pg_recvlogical', 'pg_amcheck',
    'createdb', 'dropdb', 'createuser', 'dropuser', 'vacuumdb', 'reindexdb', 'clusterdb', 'pgbench'})
PASSWORD_ATTACHED = PASSWORD_DASH_P | LIBPQ_TOOLS
# A keyword in a libpq connection string (`host=db password=...`): libpq refuses any it does not know.
LIBPQ_KEYWORD = re.compile(r'[a-z_]+')
# curl's short options that take a value: alone, each one "requires parameter" (curl 8.5). Every other letter is a
# switch, and curl reads switches written together as getopt does: `-sSu user:pass` and `-sume:pass` give -u its value,
# the rest of the word or else the next argument.
CURL_VALUE_LETTERS = frozenset('ACDEFHKPQTUXYbcdemortuwxyz')
# curl's options whose value holds a secret: for a login (`user:password`), the part after the first colon; for a
# client certificate (`file[:password]`), the part after the first colon not escaped with a backslash.
CURL_SECRETS = {'--user': 'login', '--proxy-user': 'login', '--oauth2-bearer': 'value', '--pass': 'value',
                '--proxy-pass': 'value', '--tlspassword': 'value', '--proxy-tlspassword': 'value',
                '--cert': 'certificate', '--proxy-cert': 'certificate'}
CURL_LETTERS = {'u': '--user', 'U': '--proxy-user', 'E': '--cert'}
# curl's long options, from curl 8.5's own table (tool_getparam.c): those that take the next argument as their
# value, whatever it looks like, and the rest. curl finds a name in any case, or a unique start of one, an exact name
# winning over longer ones; after `--no-` or `--expand-` only the exact name.
CURL_VALUE_OPTIONS = frozenset('''
    abstract-unix-socket alt-svc aws-sigv4 cacert capath cert cert-type ciphers config connect-timeout connect-to
    continue-at cookie cookie-jar create-file-mode crlfile curves data data-ascii data-binary data-raw data-urlencode
    delegation dns-interface dns-ipv4-addr dns-ipv6-addr dns-servers dump-header egd-file engine etag-compare etag-save
    expect100-timeout form form-string ftp-account ftp-alternative-to-user ftp-method ftp-port ftp-ssl-ccc-mode
    happy-eyeballs-timeout-ms haproxy-clientip header hostpubmd5 hostpubsha256 hsts interface ipfs-gateway json
    keepalive-time key key-type krb krb4 libcurl limit-rate local-port login-options mail-auth mail-from mail-rcpt
    max-filesize max-redirs max-time netrc-file noproxy oauth2-bearer output output-dir parallel-max pass pinnedpubkey
    preproxy proto proto-default proto-redir proxy proxy-cacert proxy-capath proxy-cert proxy-cert-type proxy-ciphers
    proxy-crlfile proxy-header proxy-key proxy-key-type proxy-pass proxy-pinnedpubkey proxy-service-name
    proxy-tls13-ciphers proxy-tlsauthtype proxy-tlspassword proxy-tlsuser proxy-user proxy1.0 pubkey quote random-file
    range rate referer request request-target resolve retry retry-delay retry-max-time sasl-authzid service-name socks4
    socks4a socks5 socks5-gssapi-service socks5-hostname speed-limit speed-time stderr telnet-option tftp-blksize
    time-cond tls-max tls13-ciphers tlsauthtype tlspassword tlsuser trace trace-ascii trace-config unix-socket
    upload-file url url-query user user-agent variable write-out
'''.split())
CURL_SWITCH_OPTIONS = frozenset('''
    alpn anyauth append basic buffer ca-native cert-status clobber compressed compressed-ssh create-dirs crlf digest
    disable disable-eprt disable-epsv disallow-username-in-url doh-cert-status doh-insecure eprt epsv fail fail-early
    fail-with-body false-start form-escape ftp-create-dirs ftp-pasv ftp-pret ftp-skip-pasv-ip ftp-ssl ftp-ssl-ccc
    ftp-ssl-control ftp-ssl-reqd get globoff haproxy-protocol head help http0.9 http1.0 http1.1 http2
    http2-prior-knowledge http3 http3-only ignore-content-length include insecure ipv4 ipv6 junk-session-cookies
    keepalive list-only location location-trusted mail-rcpt-allowfails manual metalink negotiate netrc netrc-optional
    next npn ntlm ntlm-wb parallel parallel-immediate path-as-is post301 post302 post303 progress-bar progress-meter
    proxy-anyauth proxy-basic proxy-ca-native proxy-digest proxy-http2 proxy-insecure proxy-negotiate proxy-ntlm
    proxy-ssl-allow-beast proxy-ssl-auto-client-cert proxy-tlsv1 proxytunnel raw remote-header-name remote-name
    remote-name-all remote-time remove-on-error retry-all-errors retry-connrefused sessionid show-error silent
    socks5-basic socks5-gssapi socks5-gssapi-nec ssl ssl-allow-beast ssl-auto-client-cert ssl-no-revoke ssl-reqd
    ssl-revoke-best-effort sslv2 sslv3 styled-output suppress-connect-headers tcp-fastopen tcp-nodelay test-event
    tftp-no-options tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 tr-encoding trace-ids trace-time use-ascii verbose version
    wdebug xattr
'''.split())
# wget's options that take a password (wget 1.21), besides --password: it keeps them on its command line all along.
WGET_SECRETS = ('--http-password', '--http-passwd', '--proxy-password', '--proxy-passwd', '--ftp-password')
# wget's short options that take a value (wget 1.21): written together with switches (`-qe CMD`), the first of these
# takes the rest of the word or else the next argument.
WGET_VALUE_LETTERS = frozenset('aeilnotwABDIOPQRTUXY')
# The .wgetrc commands that set a password, which `-e`/`--execute` runs as given: wget reads a command's name in any
# case and without its `_` and `-` (`Http-PassWord`), so these are the names so read.
WGET_PASSWORD_COMMANDS = frozenset({'password', 'httppassword', 'httppasswd', 'ftppassword', 'ftppasswd',
                                    'proxypassword', 'proxypasswd'})
_WGETRC_SPACE = ' \t\n\v\f\r'
# Container tools whose own --secret names a secret rather than holding it: `docker build --secret id=npmrc,src=FILE`
# (BuildKit's reference to a file or variable), `podman run --secret NAME`, `docker service create --secret NAME`.
# A token in such a value is still found by its shape.
SECRET_REFERENCES = frozenset({'docker', 'docker-buildx', 'podman', 'buildah', 'nerdctl', 'buildctl'})
# The words that pick a container tool's command (`docker buildx build`, `podman container run`).
CONTAINER_COMMANDS = frozenset({'build', 'buildx', 'builder', 'image', 'container', 'run', 'create', 'service',
                                'update', 'exec', 'compose', 'up'})
# The keys of a BuildKit or Podman secret reference: `id=npmrc,src=FILE`, `id=token,env=VAR`, `NAME,type=env`.
_REFERENCE_KEYS = frozenset({'id', 'src', 'source', 'env', 'type', 'target', 'required', 'uid', 'gid', 'mode'})
# Under a web root, anything but a server-side script may be handed out as it is.
SCRIPTS = ('.php', '.py', '.rb', '.jsp', '.asp', '.aspx', '.cgi', '.pl')
COPY_SUFFIXES = ('.bak', '.old', '.orig', '.save', '.swp', '~', '.backup', '.copy', '.1', '.tmp')
# The suffixes GNU tar's -a (--auto-compress) compresses by, and its one-word names for a compressed archive.
COMPRESSED = ('.gz', '.z', '.bz2', '.lz', '.lzma', '.lzo', '.xz', '.zst')
ARCHIVES = ('.zip', '.tar', *('.tar' + s for s in COMPRESSED),
            '.tgz', '.taz', '.tbz', '.tbz2', '.tz2', '.tlz', '.txz', '.tzst', '.7z', '.rar')
CONFIG_NAMES = ('config', 'settings', 'database', 'wp-config', 'local_settings', 'configuration', '.env')

RULES = {
    'SECRET_FILE_IN_WEB_ROOT': ('CRITICAL', ['T1552.001'],
                                'A file that holds secrets is under a web root, where a server may hand it to '
                                'anyone: an .env file, a copy of a configuration script, a database dump or a key.'),
    'VERSION_CONTROL_IN_WEB_ROOT': ('CRITICAL', ['T1552.001'],
                                    'A .git, .svn or .hg folder is under a web root: anyone who can fetch it gets the '
                                    'source code, its history and the secrets ever committed.'),
    'SECRET_IN_WEB_ROOT': ('CRITICAL', ['T1552.001'],
                           'A token or private key is in a file a web server may hand out as it is.'),
    'PRIVATE_KEY_EXPOSED': ('CRITICAL', ['T1552.004'], 'A private key can be read by other accounts.'),
    'CREDENTIAL_FILE_EXPOSED': ('CRITICAL', ['T1552.001'],
                                'A password file or credential store can be read by other accounts.'),
    'SECRET_IN_COMMAND_LINE': ('HIGH', ['T1552'],
                               'A password or token was passed on a command line, which every local user can see.'),
    'SECRET_IN_EXPOSED_FILE': ('HIGH', ['T1552.001', 'T1552.003'],
                               'A token or password is in a file, or a shell history, that other accounts can read.'),
}


class SecretsError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _finding(rule, subject, detail, severity=None, **extra):
    default, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity or default, techniques=techniques, subject=subject, detail=detail,
                summary=summary, **extra)


def _a(text):
    return ('an ' if text[:1].lower() in 'aeiou' else 'a ') + text


def _lower(severity):
    return RANK[min(RANK.index(severity) + 1, len(RANK) - 1)]


# ------------------------------------------------------------------ what a secret looks like, without showing it

def _placeholder(value):
    plain = value.strip('\'"').lower()
    return (plain in PLACEHOLDERS or 'example' in plain or len(set(plain)) < 4
            or re.fullmatch(r'[x*.#-]+|\$\{?[\w.]+\}?|<[^>]*>|%\(?\w+\)?s?|\{\{.*\}\}|\$\(.*\)', plain) is not None)


def _fingerprint(value, key):
    """An opaque token identifier, not an unkeyed digest or a password verifier."""
    return hmac.new(key, value.encode(), 'sha256').hexdigest()[:32]


def _shown(kind, length, *, fingerprint=None):
    """Format only metadata; this function never receives the secret value."""
    text = f'{kind} ({length} characters'
    return text + (f', hmac-sha256 {fingerprint})' if fingerprint is not None else ')')


def _openssh_encrypted(body):
    try:
        data = base64.b64decode(''.join(body.split()), validate=False)
    except ValueError:
        return None
    if not data.startswith(b'openssh-key-v1\x00') or len(data) < 19:
        return None
    size = int.from_bytes(data[15:19], 'big')
    return data[19:19 + size] != b'none'


def _key_body(body):
    """Whether a private key block holds key material: base64 lines, not a header string in code or documentation."""
    lines = [line.strip() for line in body.strip().splitlines() if line.strip()]
    data = ''.join(line for line in lines if not KEY_HEADER.match(line))
    return len(data) >= 64 and re.fullmatch(r'[A-Za-z0-9+/=]+', data) is not None


def secrets_in(text, *, passwords=True, fingerprint_key=None):
    """[(kind, shown, fingerprint or None, line)] for every secret in a text; tokens only are fingerprinted.

    passwords=False leaves out the LOOSE kinds: library code and documentation are full of example passwords in
    URLs, and SDKs ship Google API keys that are public by design.
    """
    found = []
    key = os.urandom(32) if fingerprint_key is None else fingerprint_key

    def line_of(index):
        return text.count('\n', 0, index) + 1
    for match in PRIVATE_KEY.finditer(text) if 'PRIVATE KEY' in text else ():
        label, body = match.group(1), match.group(2)
        if not _key_body(body):
            continue
        encrypted = 'ENCRYPTED' in label or 'Proc-Type: 4,ENCRYPTED' in body or bool(
            label.startswith('OPENSSH') and _openssh_encrypted(body))
        kind = ('encrypted ' if encrypted else '') + 'private key'
        found.append((kind, kind, None, line_of(match.start())))
    tokens = []
    for kind, pattern in TOKENS:
        if (kind in LOOSE and not passwords) or not any(marker in text for marker in MARKERS[kind]):
            continue
        for match in pattern.finditer(text):
            value = match.group(0)
            tokens.append(value)
            if not _placeholder(value[4:]):
                fingerprint = _fingerprint(value, key)
                found.append((kind, _shown(kind, len(value), fingerprint=fingerprint), fingerprint,
                              line_of(match.start())))
    for match in URL_PASSWORD.finditer(text) if passwords and '://' in text and '@' in text else ():
        # A token used as the password in a URL is one secret, already reported as the token.
        if any(token in match.group(1) for token in tokens):
            continue
        if not _placeholder(match.group(1)) and not EXAMPLE_HOSTS.search(match.group(2)):
            found.append(('password in a URL', _shown('password in a URL', len(match.group(1))), None,
                          line_of(match.start())))
    return found


# ------------------------------------------------------------------ who can read a file

_NSS_NUMBER = re.compile(r'[ \t\n\v\f\r]*([+-]?)([0-9]+)')


def _nss_number(field):
    """A user or group ID as glibc's files backend reads it (base 10), or None where it rejects the line: blanks and
    a sign may come first, any number of leading zeros, and nothing may follow the digits in the field. glibc 2.39
    rejects an ID past 4294967295 and a negative one other than -0. A superscript or other non-ASCII digit is not a
    digit to it."""
    match = _NSS_NUMBER.fullmatch(field)
    if not match:
        return None
    digits = match.group(2).lstrip('0') or '0'
    if len(digits) > 10:  # past 32 bits, and maybe too long for int() to read
        return None
    value = int(digits)
    return None if value > 0xffffffff or (match.group(1) == '-' and value) else value


class _Accounts:
    """The accounts on the machine scanned and the groups each is in, from its passwd and group files."""

    def __init__(self, root):
        self.names, people = {}, []
        for line in _text(root, '/etc/passwd').splitlines():
            fields = line.split(':')
            if len(fields) > 3 and (uid := _nss_number(fields[2])) is not None \
                    and (gid := _nss_number(fields[3])) is not None:
                people.append((fields[0], uid, gid))
        members = {}
        for line in _text(root, '/etc/group').splitlines():
            fields = line.split(':')
            if len(fields) > 3 and (gid := _nss_number(fields[2])) is not None:
                self.names[gid] = fields[0]
                # glibc drops the white space before a member's name: `deploy:x:2000:alice, bob` lists bob.
                for name in {member.lstrip(' \t\n\v\f\r') for member in fields[3].split(',')} - {''}:
                    members.setdefault(name, set()).add(gid)
        self.listed = members       # {name: the groups /etc/group puts it in}, without its own from /etc/passwd
        # (name, uid, every group the account is in)
        self.people = [(name, uid, frozenset({gid} | members.get(name, set()))) for name, uid, gid in people]

    def name(self, gid):
        return self.names.get(gid, str(gid))


def _text(root, path):
    try:
        return Path(root, path.lstrip('/')).read_text('utf-8', 'replace')
    except OSError:
        return ''


class _Reach:
    """Who other than a file's owner and root can reach and read it.

    Every account is judged the way the kernel judges it: by the owner bits if it owns a file or folder, by the
    group bits if it is in its group, and by the other bits otherwise. That covers a world-readable file inside a
    folder only one group can enter, as well as a file readable by its own group.
    """

    def __init__(self, root, accounts):
        self.root, self.accounts, self.stats, self.through = root, accounts, {}, {}

    def _stat(self, path):
        if path not in self.stats:
            try:
                self.stats[path] = os.stat(os.path.join(self.root, path.lstrip('/')))
            except OSError:
                self.stats[path] = None
        return self.stats[path]

    def _acl(self, path):
        """The file's access ACL as [(tag, permissions, id)], or None when it has none beyond its mode."""
        key = ('acl', path)
        if key not in self.stats:
            try:
                self.stats[key] = posix_acl.read(os.path.join(self.root, path.lstrip('/')))
            except (OSError, ValueError):
                self.stats[key] = None
        return self.stats[key]

    @staticmethod
    def _allowed(info, uid, groups, bit, acl=None):
        if uid == info.st_uid:
            return bool(info.st_mode & (bit << 6))
        # Linux reads an ACL only while the group bits, its mask, allow something (acl_permission_check).
        if acl and info.st_mode & 0o070:
            return posix_acl.allows(acl, uid, groups, info.st_gid, bit)
        if info.st_gid in groups:
            return bool(info.st_mode & (bit << 3))
        return bool(info.st_mode & bit)

    def _can_enter(self, folder, uid, groups):
        """Whether the account can pass through this folder and every one above it."""
        key = (folder, uid)
        if key not in self.through:
            info = self._stat(folder)
            above = True if folder == '/' else self._can_enter(os.path.dirname(folder), uid, groups)
            self.through[key] = above and info is not None and self._allowed(info, uid, groups, 0o1,
                                                                             self._acl(folder))
        return self.through[key]

    def who(self, path, info):
        """'everyone', 'accounts A, B', or None."""
        # With an ACL, the group bits are its mask: every entry but the owner's and other's is cut to them.
        if not info.st_mode & 0o044:
            return None
        folder = os.path.dirname(path)
        # Any account in none of the groups involved: the other bits, all the way down.
        if info.st_mode & 0o004 and self._can_enter(folder, -1, frozenset()):
            return 'everyone'
        acl = self._acl(path)
        readers = []
        for name, uid, groups in self.accounts.people:
            if uid in (0, info.st_uid) or not self._allowed(info, uid, groups, 0o4, acl):
                continue
            # Members of shadow and ssl-cert are meant to read the password files and TLS keys.
            if info.st_gid in groups and self.accounts.name(info.st_gid) in DESIGNED_GROUPS:
                continue
            if self._can_enter(folder, uid, groups):
                readers.append(name)
        if not readers:
            return None
        readers.sort()
        return 'accounts ' + ', '.join(readers[:4]) + (f' and {len(readers) - 4} more' if len(readers) > 4 else '')


def _severity(rule, who, encrypted=False):
    severity = RULES[rule][0] if who == 'everyone' else _lower(RULES[rule][0])
    return _lower(severity) if encrypted else severity


# ------------------------------------------------------------------ the scan

def _web_roots(root):
    found = []
    for pattern in WEB_ROOTS:
        for path in sorted(glob.glob(os.path.join(root, pattern.lstrip('/')))):
            if os.path.isdir(path) and not os.path.islink(path):
                shown = _shown_path(path, root)
                if shown not in found:
                    found.append(shown)
    return found


def _shown_path(path, root):
    """The path as it is on the machine scanned: relative to the root, with a leading slash."""
    relative = os.path.relpath(path, root)
    return '/' if relative == '.' else '/' + relative


def _sensitive_name(name):
    """Why a file name under a web root holds secrets, or None."""
    lower = name.lower()
    if lower == '.env' or lower.startswith('.env.') or lower.endswith('.env'):
        return 'an environment file'
    if lower in ('.htpasswd', '.git-credentials', '.netrc', '.pgpass', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519'):
        return 'a credential file'
    if lower.endswith(('.p12', '.pfx', '.ppk', '.jks', '.keystore', '.kdbx')):
        return 'a key store'
    if lower.endswith(('.sql', *('.sql' + s for s in COMPRESSED), '.sqlite', '.sqlite3', '.db', '.dump')):
        return 'a database file or dump'
    for suffix in COPY_SUFFIXES:
        if lower.endswith(suffix) and len(lower) > len(suffix):
            base = lower[:-len(suffix)]
            if base.endswith(SCRIPTS) or os.path.splitext(base)[0] in CONFIG_NAMES or base in CONFIG_NAMES:
                return 'a copy of a script or configuration file, served as plain text'
    if ('backup' in lower or 'dump' in lower) and lower.endswith(ARCHIVES):
        return 'a backup archive'
    return None


def _read(path):
    """Up to MAX_READ bytes of a regular file as text, without following a symlink; None if binary or unreadable."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, MAX_READ)
    except OSError:
        return None
    finally:
        os.close(fd)
    if b'\x00' in data[:8192]:
        return None
    return data.decode('utf-8', 'replace')


def _history(name):
    return name in ('.bash_history', '.zsh_history', '.sh_history', '.history', '.python_history', '.psql_history',
                    '.mysql_history', '.sqlite_history', '.node_repl_history', '.lesshst', '.viminfo')


def _credential_files(real, more_homes=(), home=HOME_CREDENTIALS, system=SYSTEM_CREDENTIALS):
    """The credential files that are there, by name, in every home and in the system's own places."""
    homes = {'/root', *more_homes} | {line.split(':')[5] for line in _text(real, '/etc/passwd').splitlines()
                                      if line.count(':') >= 6 and line.split(':')[5].startswith('/home/')}
    try:
        homes |= {f'/home/{n}' for n in os.listdir(os.path.join(real, 'home'))}
    except OSError:
        pass
    named = [p for h in sorted(homes) for pattern in home
             for p in glob.glob(os.path.join(real, h.lstrip('/'), pattern)) if not p.endswith('.pub')]
    named += [p for pattern in system for p in glob.glob(os.path.join(real, pattern.lstrip('/')))]
    return sorted(set(named))


def scan_files(root='/', *, search=SEARCH, budget=MAX_SECONDS, fingerprint_key=None):
    """Findings for files, and gaps."""
    fingerprint_key = os.urandom(32) if fingerprint_key is None else fingerprint_key
    real = os.path.realpath(root)
    accounts = _Accounts(real)
    reach = _Reach(real, accounts)
    findings, gaps, seen, done = [], [], 0, set()
    web = _web_roots(real)
    started = time.monotonic()

    def under_web(shown):
        return next((w for w in web if shown == w or shown.startswith(w + '/')), None)

    def look(shown, info):
        name = os.path.basename(shown)
        served = under_web(shown)
        if served:
            why = _sensitive_name(name)
            if why:
                findings.append(_finding('SECRET_FILE_IN_WEB_ROOT', f'file:{shown}',
                                         f'{shown} is {why}, under the web root {served}',
                                         'HIGH' if name.lower() == '.htpasswd' else None, path=shown))
        who = reach.who(shown, info)
        handed_out = bool(served) and not name.lower().endswith(SCRIPTS)
        if not who and not handed_out:
            return
        text = _read(os.path.join(real, shown.lstrip('/')))
        if text is None:
            return
        lower = name.lower()
        configuration = lower.endswith(CONFIG_TYPES) or _history(name) or '.' not in lower.lstrip('.') \
            or _sensitive_name(name) is not None
        reported = set()
        for kind, said, fingerprint, line in secrets_in(text, passwords=configuration, fingerprint_key=fingerprint_key):
            # One finding per secret kind and file: a dump with a hundred keys is one exposure to fix.
            if (kind, fingerprint) in reported:
                continue
            reported.add((kind, fingerprint))
            key = kind.endswith('private key')
            if handed_out:
                findings.append(_finding('SECRET_IN_WEB_ROOT', f'file:{shown}',
                                         f'{shown} line {line} holds {_a(said)}, under the web root {served}',
                                         path=shown, line=line, kind=kind, fingerprint=fingerprint))
            elif who and key:
                findings.append(_finding('PRIVATE_KEY_EXPOSED', f'file:{shown}',
                                         f'{shown} holds {_a(said)} that {who} can read',
                                         _severity('PRIVATE_KEY_EXPOSED', who, 'encrypted' in kind),
                                         path=shown, line=line, kind=kind, readable_by=who))
            elif who:
                where = 'a shell history' if _history(name) else 'a file'
                findings.append(_finding('SECRET_IN_EXPOSED_FILE', f'file:{shown}:{line}',
                                         f'{shown} ({where}) line {line} holds {_a(said)} that {who} can read',
                                         _severity('SECRET_IN_EXPOSED_FILE', who), path=shown, line=line, kind=kind,
                                         fingerprint=fingerprint, readable_by=who))

    # Credential files by name: their whole content is the secret.
    for path in _credential_files(real):
        shown = _shown_path(path, real)
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        done.add(shown)
        who = reach.who(shown, info)
        if who:
            text = _read(path) or ''
            key = next((m for m in PRIVATE_KEY.finditer(text) if _key_body(m.group(2))), None)
            if key:
                encrypted = 'ENCRYPTED' in key.group(1) or bool(
                    key.group(1).startswith('OPENSSH') and _openssh_encrypted(key.group(2)))
                findings.append(_finding('PRIVATE_KEY_EXPOSED', f'file:{shown}',
                                         f'{shown} holds {"an encrypted" if encrypted else "a"} private key that {who} '
                                         f'can read', _severity('PRIVATE_KEY_EXPOSED', who, encrypted), path=shown,
                                         readable_by=who))
            else:
                findings.append(_finding('CREDENTIAL_FILE_EXPOSED', f'file:{shown}',
                                         f'{shown} can be read by {who}',
                                         _severity('CREDENTIAL_FILE_EXPOSED', who), path=shown, readable_by=who))

    # Every other file in the folders searched and the web roots.
    # Homes hold the most files: searched last, so a cut there does not leave out root's home, the service and
    # backup folders or the temporary ones. A baseline's own order is kept for the rest.
    starts = sorted(dict.fromkeys([*web, *search]), key=lambda start: start == '/home' or start.startswith('/home/'))
    # A default folder that is not there (no /var/lib/jenkins) is nothing to search; one named for this scan is a
    # gap, so a mistyped or since-removed --path is never read as a clean result.
    chosen = set(search) - set(SEARCH)
    for start in starts:
        top = os.path.join(real, start.lstrip('/'))
        if not os.path.isdir(top) or os.path.islink(top):
            if start in chosen:
                gaps.append(f'{start} was not searched: it is not a folder here (a link is not followed)')
            continue
        for folder, dirs, files in os.walk(top, followlinks=False):
            shown_folder = _shown_path(folder, real)
            if under_web(shown_folder):
                for d in dirs:
                    if d in ('.git', '.svn', '.hg'):
                        found = os.path.join(shown_folder, d)
                        findings.append(_finding('VERSION_CONTROL_IN_WEB_ROOT', f'file:{found}',
                                                 f'{found} is under the web root {under_web(shown_folder)}',
                                                 path=found))
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                seen += 1
                if seen > MAX_FILES or time.monotonic() - started > budget:
                    gaps.append(f'only part of the folders were searched ({seen - 1} files in '
                                f'{int(time.monotonic() - started)} s)')
                    return _unique(findings), gaps
                shown = os.path.join(shown_folder, name)
                if shown in done:
                    continue
                done.add(shown)
                try:
                    info = os.lstat(os.path.join(folder, name))
                except OSError:
                    continue
                if stat.S_ISREG(info.st_mode) and info.st_size:
                    look(shown, info)
    return _unique(findings), gaps


def _unique(findings):
    out, keys = [], set()
    for f in findings:
        # Two tokens of one kind in one file are two secrets: each keeps its fingerprint.
        key = (f['rule_id'], f['subject'], f.get('kind'), f.get('fingerprint'))
        if key not in keys:
            keys.add(key)
            out.append(f)
    return out


# The proc mount options that keep other users' processes from being read: `noaccess` (1) and `invisible` (2), and
# Linux 5.8's `ptraceable`, which hides every process its reader could not trace (any other user's, for one without
# privilege). Since 5.8 the kernel writes the names in /proc/mounts; older kernels wrote the numbers.
HIDING_PROC = frozenset({'hidepid=1', 'hidepid=2', 'hidepid=noaccess', 'hidepid=invisible', 'hidepid=ptraceable'})


def _hidden_processes(root):
    """Whether the proc ps reads at /proc hides other users' processes. A file system mounted on /proc covers the one
    under it, and /proc/mounts lists mounts in the order they were made, so the last /proc line is the one read.

    The kernel ends each line with a line feed and puts one space between fields, escaping only a space, a tab, a
    line feed and a backslash: a carriage return, a no-break space or a Unicode separator in a mount's source is part
    of it, and ends neither a line nor a field."""
    hidden = False
    try:
        text = Path(root, 'proc/mounts').read_bytes().decode('utf-8', 'replace')
    except OSError:
        text = ''
    for line in text.split('\n'):
        fields = line.split(' ')
        if len(fields) > 3 and fields[1] == '/proc':
            hidden = fields[2] == 'proc' and bool(HIDING_PROC & set(fields[3].split(',')))
    return hidden


def _long_option(word, names):
    """The option of ``names`` that ``word`` names: itself or, as curl and getopt allow, an abbreviation of it.

    An abbreviation that fits another of the program's options too (curl's `--use`: --user and --user-agent) makes
    the program stop at once, so it is read here either way."""
    if word in names:
        return word
    fits = [name for name in names if name.startswith(word)]
    return fits[0] if len(word) > 2 and len(fits) == 1 else None


def _curl_long_option(arg):
    """(option, whether it takes the next argument as its value) for the long option ``arg`` as curl 8.5 reads it.

    An unknown or ambiguous name makes curl stop at once, before it runs; one that fits a single secret option among
    others (`--use`: --user and --user-agent) is read as that option either way."""
    word, exact = arg[2:], False
    for prefix in ('no-', 'expand-'):
        if word.startswith(prefix):
            word, exact = word[len(prefix):], True
            break
    word = word.lower()
    if word in CURL_VALUE_OPTIONS or word in CURL_SWITCH_OPTIONS:
        return f'--{word}', word in CURL_VALUE_OPTIONS and not arg.startswith('--no-')
    if exact or not word:
        return None, False
    fits = [name for name in CURL_VALUE_OPTIONS | CURL_SWITCH_OPTIONS if name.startswith(word)]
    if len(fits) == 1:
        return f'--{fits[0]}', fits[0] in CURL_VALUE_OPTIONS
    secrets = [name for name in fits if f'--{name}' in CURL_SECRETS]
    return (f'--{secrets[0]}', True) if len(secrets) == 1 else (None, False)


def _curl_values(argv):
    """[(option, value, option's argument, value's argument, where the value starts in it)] as curl reads argv."""
    found, index = [], 1
    while index < len(argv):
        arg, at = argv[index], index
        if arg == '--':
            break  # the rest are URLs
        if arg.startswith('--'):
            name, takes_value = _curl_long_option(arg)
            if name is None and '=' in arg:
                # curl 8.16 and later also take a long option's value after `=`, in the same argument.
                option, _, value = arg.partition('=')
                name, takes_value = _curl_long_option(option)
                if takes_value and name in CURL_SECRETS:
                    found.append((name, value, at, at, len(option) + 1))
                index += 1
                continue
            if takes_value and index + 1 < len(argv):
                if name in CURL_SECRETS:
                    found.append((name, argv[index + 1], at, index + 1, 0))
                index += 1
        elif arg.startswith('-'):
            for offset, letter in enumerate(arg[1:], 1):
                if letter not in CURL_VALUE_LETTERS:
                    continue
                if offset + 1 < len(arg):
                    value, holder, start = arg[offset + 1:], index, offset + 1
                elif index + 1 < len(argv):
                    value, holder, start = argv[index + 1], index + 1, 0
                    index += 1
                else:
                    break
                if letter in CURL_LETTERS:
                    found.append((CURL_LETTERS[letter], value, at, holder, start))
                break
        index += 1
    return found


def _certificate_password(value):
    r"""Where the password starts in curl's `--cert file[:password]`, or None, as curl 8.5 splits the value.

    A PKCS#11 URI (`pkcs11:...`) is a name as a whole. Otherwise a backslash keeps the character after it in the file
    name (`cli\:x.pem` is the file `cli:x.pem`), and the first colon left ends the name: the rest is the password."""
    if value[:7].lower() == 'pkcs11:':
        return None
    index = 0
    while index < len(value):
        if value[index] == '\\':
            index += 2
        elif value[index] == ':':
            return index + 1
        else:
            index += 1
    return None


def _wget_commands(argv):
    """[(command, option's argument, command's argument, where the command starts in it)] for wget's `-e`."""
    found, index = [], 1
    while index < len(argv):
        arg, at = argv[index], index
        if arg == '--':
            break
        if arg.startswith('--'):
            option, sep, inline = arg.partition('=')
            if _long_option(option, ('--execute',)):
                if sep:
                    found.append((inline, at, at, len(option) + 1))
                elif index + 1 < len(argv):
                    found.append((argv[index + 1], at, index + 1, 0))
                    index += 1
        elif arg.startswith('-'):
            for offset, letter in enumerate(arg[1:], 1):
                if letter not in WGET_VALUE_LETTERS:
                    continue
                if offset + 1 < len(arg):
                    value, holder, start = arg[offset + 1:], index, offset + 1
                elif index + 1 < len(argv):
                    value, holder, start = argv[index + 1], index + 1, 0
                    index += 1
                else:
                    break
                if letter == 'e':
                    found.append((value, at, holder, start))
                break
        index += 1
    return found


def _wget_password(command):
    """(name, where the password starts, where it ends) if a .wgetrc command sets a password, as wget 1.21 reads
    the line: blanks around it, its name and its value are dropped; a quote is part of the value."""
    start, end = 0, len(command)
    while start < end and command[start] in _WGETRC_SPACE:
        start += 1
    while end > start and command[end - 1] in _WGETRC_SPACE:
        end -= 1
    name = re.match(r'[A-Za-z0-9_-]*', command[start:end]).group()
    at = start + len(name)
    while at < end and command[at] in _WGETRC_SPACE:
        at += 1
    if at == end or command[at] != '=' or name.replace('_', '').replace('-', '').lower() not in WGET_PASSWORD_COMMANDS:
        return None
    at += 1
    while at < end and command[at] in _WGETRC_SPACE:
        at += 1
    return name, at, end


def _secret_reference(program, argv, index, value):
    """Whether `--secret VALUE` at argv[index] is a container tool's reference to a secret, not the secret.

    A BuildKit reference (`id=npmrc,src=FILE`, `id=token,env=VAR`) is one wherever it is. A bare name (`podman run
    --secret db_password IMAGE`) is one only among the tool's own options, before the image or any other argument:
    after it, the words are the container's command, and its `--secret VALUE` may well be a secret."""
    if program not in SECRET_REFERENCES or not value:
        return False
    parts = value.split(',')
    pairs = [part.partition('=') for part in parts]
    if all(sep and key in _REFERENCE_KEYS for key, sep, _ in pairs) and {'id', 'src', 'source', 'env'} & {
            key for key, _, _ in pairs}:
        return True
    if not re.fullmatch(r'[\w.-]+', parts[0]) or not all(sep and key in _REFERENCE_KEYS for key, sep, _ in pairs[1:]):
        return False
    return all(word.startswith('-') or word in CONTAINER_COMMANDS for word in argv[1:index])


SSHPASS_VALUED = 'fdpP'    # sshpass's own options that take a value: getopt("+f:d:p:P:heVv")


def _sshpass_passwords(argv):
    """sshpass's -p values, read as its getopt does: options may be grouped (`-vp`), a value may be attached
    (`-pPASS`), and its options end at `--` or at the first word that is not an option, the command it runs, whose
    own `-p` (ssh's port) is not sshpass's."""
    found, index = [], 1
    while index < len(argv):
        arg = argv[index]
        if arg == '--' or not arg.startswith('-') or arg == '-':
            break
        option, at = index, 1
        while at < len(arg) and arg[at] not in SSHPASS_VALUED:
            at += 1
        if at + 1 < len(arg):
            value, holder, start = arg[at + 1:], option, at + 1
        elif at < len(arg) and index + 1 < len(argv):
            index += 1
            value, holder, start = argv[index], index, 0
        else:
            value = None
        if value is not None and arg[at] == 'p':
            found.append(('password given with sshpass -p', value, option, holder, start))
        index += 1
    return found


def _option_values(argv, program):
    """[(kind, value, option's argument, value's argument, where the value starts in it)] on one command line."""
    found = []
    if program == 'curl':
        for name, value, index, holder, start in _curl_values(argv):
            if CURL_SECRETS[name] == 'value':
                found.append((f'value of {name}', value, index, holder, start))
            elif CURL_SECRETS[name] == 'certificate':
                at = _certificate_password(value)
                if at is not None:
                    found.append((f'password given with {name}', value[at:], index, holder, start + at))
            elif ':' in value:
                user = value.split(':', 1)[0]
                found.append((f'password given with {name}', value[len(user) + 1:], index, holder,
                              start + len(user) + 1))
        return found
    commands = _wget_commands(argv) if program == 'wget' else []
    for command, index, holder, start in commands:
        password = _wget_password(command)
        if password:
            name, begin, end = password
            found.append((f'password given with -e {name}', command[begin:end], index, holder, start + begin))
    # A command is read as one, not as options: `-e --password=X` runs the .wgetrc command `--password`.
    run = {holder for _, at, holder, _ in commands if holder != at}
    if program == 'sshpass':
        found += _sshpass_passwords(argv)
    for index, arg in enumerate(argv[1:], 1):
        if index in run:
            continue
        option, sep, inline = arg.partition('=')
        if option in SECRET_OPTIONS:
            if sep:
                value, holder, start = inline, index, len(option) + 1
            elif index + 1 < len(argv) and program not in PASSWORD_ATTACHED:
                value, holder, start = argv[index + 1], index + 1, 0
            else:
                continue
            if not (option == '--secret' and _secret_reference(program, argv, index, value)):
                found.append((f'value of {option}', value, index, holder, start))
        elif program in PASSWORD_DASH_P and arg.startswith('-p') and len(arg) > 2 and not arg.startswith('--'):
            found.append(('password given with -p', arg[2:], index, index, 2))
        elif program == 'wget' and option.startswith('--') and _long_option(option, WGET_SECRETS + ('--password',)):
            name = _long_option(option, WGET_SECRETS + ('--password',))
            if sep:
                found.append((f'value of {name}', inline, index, index, len(option) + 1))
            elif index + 1 < len(argv):
                found.append((f'value of {name}', argv[index + 1], index, index + 1, 0))
        elif program == 'wget' and option in ('-u', '--user'):
            # `--user user:pass` takes the next argument; `--user=name` holds its value itself, and the next argument
            # is something else, often a URL whose port follows a colon.
            given, holder, start = ((inline, index, len(option) + 1) if sep else
                                    (argv[index + 1], index + 1, 0) if index + 1 < len(argv) else ('', index, 0))
            if ':' in given:
                user = given.split(':', 1)[0]
                found.append(('password given with --user', given[len(user) + 1:], index, holder,
                              start + len(user) + 1))
    if program in LIBPQ_TOOLS:
        for index, arg in enumerate(argv[1:], 1):
            for value, start in _libpq_passwords(arg):
                found.append(('password in a connection string', value, index, index, start))
    return found


def _libpq_passwords(arg):
    """[(password, where it starts)] in an argument libpq reads as a connection string: a URI's `?password=`, or
    `keyword=value` pairs as libpq's conninfo_parse reads them, a value 'quoted' or not, with backslash escapes.
    A password in a URI's `user:password@` is found by its shape, as on any command line."""
    offset = 0
    for prefix in ('--dbname=', '-d'):
        if arg.startswith(prefix) and not (prefix == '-d' and arg.startswith('--')):
            offset = len(prefix)
            break
    text = arg[offset:]
    if text.startswith(('postgresql://', 'postgres://')):
        query = text.find('?')
        if query < 0:
            return []
        found, at = [], query + 1
        for pair in text[query + 1:].split('&'):
            if pair.startswith('password='):
                found.append((pair[len('password='):], offset + at + len('password=')))
            at += len(pair) + 1
        return found
    found, at, end = [], 0, len(text)
    while True:
        while at < end and text[at].isspace():
            at += 1
        if at == end:
            return found
        key = LIBPQ_KEYWORD.match(text, at)
        if not key:
            return []
        at = key.end()
        while at < end and text[at].isspace():
            at += 1
        if at == end or text[at] != '=':
            return []
        at += 1
        while at < end and text[at].isspace():
            at += 1
        quoted = at < end and text[at] == "'"
        start = at = at + quoted
        while at < end and (text[at] != "'" if quoted else not text[at].isspace()):
            at += 2 if text[at] == '\\' else 1
        if quoted and at >= end:
            return []    # libpq refuses a value whose quote is not closed
        if key.group(0) == 'password':
            found.append((text[start:min(at, end)], offset + start))
        at += quoted


def command_line_findings(argv, *, fingerprint_key=None):
    """[(kind, shown, fingerprint or None, argument index, where)] in one command line.

    ``where`` is (argument, start, end): the characters that are an option's secret value, which may be in the
    argument after the option's, or None for a token found by its shape, which may be anywhere in the argument."""
    found = []
    key = os.urandom(32) if fingerprint_key is None else fingerprint_key
    program = os.path.basename(argv[0]) if argv else ''
    values = {}
    for kind, value, at, holder, start in _option_values(argv, program):
        values.setdefault(at, []).append((kind, value, holder, start))
    for index, arg in enumerate(argv[1:], 1):
        for kind, value, holder, start in values.get(index, ()):
            if value and not _placeholder(value):
                found.append((kind, _shown(kind, len(value)), None, index,
                              (holder, start, start + len(value))))
        for kind, said, fingerprint, _line in secrets_in(arg, fingerprint_key=key):
            found.append((kind, said, fingerprint, index, None))
    return found


def command_line_secrets(argv, *, fingerprint_key=None):
    """[(kind, shown, fingerprint or None, argument index)] in one command line."""
    return [found[:4] for found in command_line_findings(argv, fingerprint_key=fingerprint_key)]


def scan_processes(root='/', *, fingerprint_key=None):
    """Findings for secrets on command lines, and gaps."""
    key = os.urandom(32) if fingerprint_key is None else fingerprint_key
    if _hidden_processes(root):
        return [], ['process command lines are hidden from other users (hidepid); they were not checked']
    findings = []
    proc = Path(root, 'proc')
    try:
        pids = sorted(int(p.name) for p in proc.iterdir() if p.name.isdigit())
    except OSError:
        return [], ['/proc could not be read']
    for pid in pids:
        try:
            argv = [a.decode('utf-8', 'replace') for a in (proc / str(pid) / 'cmdline').read_bytes().split(b'\0') if a]
        except OSError:
            continue
        if not argv:
            continue
        try:
            program = os.readlink(proc / str(pid) / 'exe')
        except OSError:
            program = argv[0]
        for kind, said, fingerprint, index in command_line_secrets(argv, fingerprint_key=key):
            findings.append(_finding('SECRET_IN_COMMAND_LINE', f'process:{pid}',
                                     f'{program} (pid {pid}) argument {index} holds {_a(said)}; anyone on this machine '
                                     f'can read it with ps', program=program, argument=index, kind=kind,
                                     fingerprint=fingerprint, identity=f'{program}:{index}:{kind}:{fingerprint}',
                                     evidence=dict(processes=[dict(pid=pid, program=program)])))
    return _unique(findings), []


def scan(root='/', *, search=SEARCH, budget=MAX_SECONDS, fingerprint_key=None):
    key = os.urandom(32) if fingerprint_key is None else fingerprint_key
    files, gaps = scan_files(root, search=search, budget=budget, fingerprint_key=key)
    processes, more = scan_processes(root, fingerprint_key=key)
    findings = sorted(files + processes, key=lambda f: (RANK.index(f['severity']), f['subject']))
    if os.geteuid() and root in ('/', ''):
        gaps.append('not run as root: other accounts\' home folders could not be searched')
    return findings, gaps + more


# ------------------------------------------------------------------ baseline, check and accept

def _identity(finding):
    """What stays the same about a finding between scans: never a process ID, never a secret's value."""
    if finding.get('identity'):
        where = finding['identity']
    else:
        # A file's secrets keep their identity when lines above them are added or removed.
        where = f"{finding.get('path')}|{finding.get('kind', '')}|{finding.get('fingerprint') or ''}|" \
                f"{finding.get('readable_by', '')}"
    # A path or program name that is not UTF-8 holds its odd bytes as surrogates (how Python reads file names), which
    # plain UTF-8 cannot encode: surrogatepass encodes them, so such a name is hashed as any other.
    return hashlib.sha256(f"{finding['rule_id']}|{where}".encode('utf-8', 'surrogatepass')).hexdigest()


def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.secrets-', dir=path.parent)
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
        raise SecretsError(f'no secrets baseline at {path}; run megalodon secrets baseline') from None
    except OSError as exc:
        raise SecretsError(f'secrets baseline {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise SecretsError(f'secrets baseline {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise SecretsError('secrets baseline is not valid JSON') from None
    # Each part must have the type the comparison reads: a baseline changed by hand or by someone else is refused
    # with this message, not a traceback.
    if (type(value) is not dict or value.get('schema') not in (SCHEMA, LEGACY_SCHEMA)
            or not _strings(value.get('accepted')) or type(value.get('root', '/')) is not str
            or not _strings(value.get('search') or [])):
        raise SecretsError('secrets baseline has an unsupported format')
    if value['schema'] == SCHEMA and (
            type(value.get('fingerprint_key')) is not str
            or re.fullmatch(r'[0-9a-f]{64}', value['fingerprint_key']) is None):
        raise SecretsError('secrets baseline has an unsupported format')
    return value


def _strings(value):
    return type(value) is list and all(type(item) is str for item in value)


def report(findings, gaps, action, **extra):
    return dict(schema=REPORT_SCHEMA, action=action, checked_at=_now(), findings=findings, gaps=gaps,
                counts={s: sum(1 for f in findings if f['severity'] == s) for s in RANK}, **extra,
                note='Move each secret where only its owner can read it, or out of the web root, and replace '
                     '(rotate) any that others could have read: removing access does not undo a copy already taken.')


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, root='/', search=SEARCH, budget=MAX_SECONDS):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise SecretsError(f'{path} exists; use accept to record the reviewed state')
    return _record_baseline(path, root, search, budget, os.urandom(32), 'baseline')


def _record_baseline(path, root, search, budget, key, action):
    findings, gaps = scan(root, search=search, budget=budget, fingerprint_key=key)
    _write(path, dict(schema=SCHEMA, recorded_at=_now(), root=os.path.realpath(root), search=list(search),
                      fingerprint_key=key.hex(), accepted=sorted({_identity(f) for f in findings})))
    # The key is confined to the owner-only baseline; no report contains it.
    return report(findings, gaps, action, manifest=str(path))


def check(manifest=DEFAULT_MANIFEST, *, root=None, budget=MAX_SECONDS):
    old = _load(manifest)
    legacy = old['schema'] == LEGACY_SCHEMA
    key = os.urandom(32) if legacy else bytes.fromhex(old['fingerprint_key'])
    findings, gaps = scan(root or old.get('root', '/'), search=tuple(old.get('search') or SEARCH),
                          budget=budget, fingerprint_key=key)
    if legacy:
        gaps.append('legacy secrets baseline: review all current findings and run megalodon secrets accept '
                    'to record keyed fingerprints')
    accepted = set() if legacy else set(old['accepted'])
    new = [f for f in findings if _identity(f) not in accepted]
    return report(new, gaps, 'check', manifest=str(Path(manifest).expanduser()),
                  baseline_recorded_at=old.get('recorded_at'), still_present=len(findings) - len(new))


def accept(manifest=DEFAULT_MANIFEST, *, root=None, budget=MAX_SECONDS):
    old = _load(manifest)
    key = os.urandom(32) if old['schema'] == LEGACY_SCHEMA else bytes.fromhex(old['fingerprint_key'])
    return _record_baseline(Path(manifest).expanduser(), root or old.get('root', '/'),
                            tuple(old.get('search') or SEARCH), budget, key, 'accept')
