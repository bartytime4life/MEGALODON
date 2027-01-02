"""Credential access: which program opened an SSH key, a browser password store or a cloud token.

Info-stealers are the most common malware on desktops and developer machines:
they read SSH keys, browser password and cookie stores, cloud and developer
tokens, keyrings and wallets, and ship them out (ATT&CK T1552, T1555, T1539).
Canaries catch reads of decoys; this watches the real files.

As root, the kernel's file-access notifications (fanotify) name the process
behind every open, and the kernel's process events remember programs that exit
at once; with an exec trace (:mod:`megalodon.exec_trace`, eBPF), so are those
gone within microseconds. Without root, opens are seen through inotify and matched to a process
only while it still holds the file. Each kind of file has its expected readers
(`ssh` for keys, the browser for its own stores, `sudo` for /etc/shadow), a
cloud or developer login those of that one file (`curl` for ~/.netrc), and only
when installed in a system folder; anything else is a finding.

Read-only: nothing is blocked. The contents of the files are never read.
"""
from __future__ import annotations

from collections import OrderedDict
import ctypes
import fnmatch
import functools
import glob
import json
import os
from pathlib import Path
import pwd
import re
import select
import stat
import struct
import tempfile
import time

from .credential_upload import _older, _running, _start, helper, pipe
from .egress_watch import _proc_info, script, temporary_script
from .process_network import TEMPORARY

SCHEMA = 'megalodon-credential-watch-v1'
DEFAULT_ALLOW = '~/.config/megalodon/credential-allow.json'
MAX_TRACKED = 65536
COOLDOWN_SECONDS = 3600
SWEEP_WINDOW = 120
REFRESH_SECONDS = 30
SYSTEM_PREFIXES = ('/usr/', '/bin/', '/sbin/', '/lib/', '/lib64/', '/opt/', '/snap/')

_BROWSERS = ('google-chrome', 'google-chrome-beta', 'chromium', 'BraveSoftware/Brave-Browser', 'microsoft-edge',
             'vivaldi', 'opera')
# A profile made by Firefox 162 keeps its saved logins in logins.db; older ones have logins.json.
_FIREFOX_STORES = ('logins.json', 'logins.db', 'key4.db', 'cookies.sqlite', 'formhistory.sqlite')
# Crypto wallets that are browser extensions, by the ID in their own Chrome Web Store page (the second MetaMask is
# Microsoft's Edge Add-ons page). Their storage is inside the browser's profile, which the browser itself opens all
# day and a backup copies with the rest: it is a browser store here, never a kind of its own.
WALLET_EXTENSIONS = {
    'nkbihfbeogaeaoehlefnkodbefgpgknn': 'MetaMask',
    'ejbalbakoplchlghecdalmeeeajnimhm': 'MetaMask',
    'bfnaelmomeimhlpmgjnjophhpkkoljpa': 'Phantom',
    'acmacodkjbdgmoleebolmdjonilkdbch': 'Rabby',
    'dmkamcknogkgcdfhhbddcghachkejeap': 'Keplr',
    'egjidjbpglichdcondbcbdnbeeppgdph': 'Trust Wallet',
    'hnfanknocfeofbddgcijnmhnfnkdnaad': 'Coinbase Wallet',
    'mcohilncbfahbmgdjkbpemcciiolgcge': 'OKX Wallet',
    'ibnejdfjmmkpcnlpebklmnkoeoihofec': 'TronLink',
    'cadiboklkpojfamcoggejbbdjcoiljjk': 'Binance Wallet',
    'fnjhmkhhmkbjkkabndcnnogagogbneec': 'Ronin Wallet',
}
_CHROMIUM_STORES = ('*/Login Data', '*/Cookies', '*/Network/Cookies', '*/Web Data', 'Local State') + tuple(
    f'*/{place}/*' for extension in WALLET_EXTENSIONS
    for place in (f'Local Extension Settings/{extension}', f'IndexedDB/chrome-extension_{extension}_0.indexeddb.leveldb'))
# A Flatpak app keeps its files under ~/.var/app/ID: XDG configuration in config, XDG data in data, and a dot folder
# the app's package asks to keep (Firefox's and Thunderbird's) by its own name.
_FLATPAK = '.var/app'
_FLATPAK_CHROMIUM = {'com.google.Chrome': 'google-chrome', 'org.chromium.Chromium': 'chromium',
                     'com.brave.Browser': 'BraveSoftware/Brave-Browser', 'com.microsoft.Edge': 'microsoft-edge',
                     'com.vivaldi.Vivaldi': 'vivaldi', 'com.opera.Opera': 'opera'}
_FLATPAK_FIREFOX = f'{_FLATPAK}/org.mozilla.firefox'
_TELEGRAM_STORES = ('key_data*', '[0-9A-F]' * 16 + 's', '[0-9A-F]' * 16 + '/*')    # accounts, by Telegram's names
# Each cloud and developer login with the tools that open it. These tools also send files anywhere they are told to
# (`curl -T ~/.aws/credentials URL`), so each is trusted with its own login and the ones it is known to use, never with
# the whole kind. Most were seen opening the file in a real run; aws, gcloud and az write the Kubernetes and Docker
# logins they set up, and helm signs in to registries with Docker's.
_AWS = frozenset({'aws', 'aws_completer', 'terraform'})
_GOOGLE = frozenset({'gcloud', 'gsutil', 'bq'})
_DOCKER = frozenset({'docker', 'dockerd', 'docker-credential-desktop', 'podman', 'helm', 'gcloud', 'terraform'})
# Programs that fetch over the network and look up the host in ~/.netrc. git-remote-https is a link to git-remote-http.
_NETRC = frozenset({'curl', 'wget', 'ftp', 'tnftp', 'lftp', 'git-remote-http', 'git-remote-https', 'pip', 'pip3',
                    'twine', 'terraform'})
_PODMAN = frozenset({'podman', 'buildah', 'skopeo'})
_CLOUD_READERS = {
    '.aws/credentials': _AWS, '.aws/config': _AWS, '.aws/sso/cache/*': _AWS,
    '.config/gcloud/credentials.db': _GOOGLE, '.config/gcloud/access_tokens.db': _GOOGLE,
    '.config/gcloud/application_default_credentials.json': _GOOGLE | {'terraform'},
    '.azure/msal_token_cache.json': frozenset({'az'}), '.azure/accessTokens.json': frozenset({'az'}),
    '.kube/config': frozenset({'kubectl', 'helm', 'k9s', 'kubelogin', 'terraform', 'aws', 'gcloud', 'az'}),
    '.docker/config.json': _DOCKER,
    '.git-credentials': frozenset({'git', 'git-credential-store', 'git-credential-cache--daemon'}),
    '.netrc': _NETRC,
    '.npmrc': frozenset({'npm', 'npx', 'npm-cli', 'npx-cli', 'yarn', 'pnpm'}),
    '.pypirc': frozenset({'twine'}),
    '.config/gh/hosts.yml': frozenset({'gh'}),
    '.terraform.d/credentials.tfrc.json': frozenset({'terraform'}),
    '.vault-token': frozenset({'vault'}),
    '.config/rclone/rclone.conf': frozenset({'rclone'}),
    '.cargo/credentials.toml': frozenset({'cargo'}), '.cargo/credentials': frozenset({'cargo'}),
    '.config/containers/auth.json': _PODMAN,
}
# The logins of AI tools, each with its own tool. Not ~/.cache/huggingface/token: every Python program that uses the
# Hugging Face library opens it, so no reader is unexpected.
_AI_READERS = {
    '.claude/.credentials.json': frozenset({'claude', 'claude.exe'}),     # npm's copy is claude.exe on Linux too
    '.codex/auth.json': frozenset({'codex'}),
    '.gemini/oauth_creds.json': frozenset({'gemini'}), '.gemini/gemini-credentials.json': frozenset({'gemini'}),
    '.gemini/mcp-oauth-tokens.json': frozenset({'gemini'}),
    '.copilot/config.json': frozenset({'copilot'}),
}
# KeePass databases can be anywhere: only the home folder itself and these two folders in it are watched.
_KEEPASS = frozenset({'keepassxc', 'keepassxc-cli'})
# `pass` keeps one encrypted file for each login, in folders, and the whole store in Git.
_PASS = frozenset({'gpg', 'gpg2', 'pass', 'git'})
_BITWARDEN = frozenset({'bitwarden', 'bitwarden-app'})
_PASSWORD_READERS = {
    '*.kdbx': _KEEPASS, 'Documents/*.kdbx': _KEEPASS, 'Desktop/*.kdbx': _KEEPASS,
    '.password-store/*.gpg': _PASS, '.password-store/*/*.gpg': _PASS, '.password-store/*/*/*.gpg': _PASS,
    '.config/Bitwarden/data.json': _BITWARDEN, 'snap/bitwarden/*/.config/Bitwarden/data.json': _BITWARDEN,
    f'{_FLATPAK}/com.bitwarden.desktop/config/Bitwarden/data.json': _BITWARDEN,
    '.config/Bitwarden CLI/data.json': frozenset({'bw'}),
}
# Saved Wi-Fi passwords. Since Ubuntu 23.10 NetworkManager saves them through Netplan: in /etc/netplan, with a copy
# made in /run at each start, and nothing in its own folder in /etc.
_WIFI = frozenset({'NetworkManager', 'netplan', 'generate'})      # /usr/libexec/netplan/generate
_NETWORK_READERS = {
    '/etc/wireguard/*.conf': frozenset({'wg-quick', 'wg'}),
    '/etc/NetworkManager/system-connections/*': _WIFI, '/run/NetworkManager/system-connections/*': _WIFI,
    '/etc/netplan/90-NM-*.yaml': _WIFI,
}
CATEGORIES = {
    'ssh': dict(
        home=['.ssh/id_*', '.ssh/*_rsa', '.ssh/*_ecdsa', '.ssh/*_ed25519', '.ssh/*.pem'],
        # Not scp or sftp: they start ssh to sign in, and open a key themselves only when it is the file being copied.
        readers={'ssh', 'ssh-add', 'ssh-agent', 'ssh-keygen', 'ssh-copy-id', 'sshd', 'sshd-session',
                 'gpg-agent', 'gnome-keyring-daemon', 'seahorse'}),
    'browser': dict(
        # Ubuntu's Firefox and Chromium are snaps, which keep their profiles under ~/snap/NAME/common.
        home=[f'{folder}/*/{p}' for folder in ('.mozilla/firefox', '.config/mozilla/firefox',      # the second since Firefox 147
                            'snap/firefox/common/.mozilla/firefox', 'snap/firefox/common/.config/mozilla/firefox',
                            f'{_FLATPAK_FIREFOX}/.mozilla/firefox', f'{_FLATPAK_FIREFOX}/config/mozilla/firefox')
              for p in _FIREFOX_STORES]
        + [f'.config/{b}/{p}' for b in _BROWSERS for p in _CHROMIUM_STORES]
        + [f'snap/chromium/common/chromium/{p}' for p in _CHROMIUM_STORES]
        + [f'{_FLATPAK}/{app}/config/{b}/{p}' for app, b in _FLATPAK_CHROMIUM.items() for p in _CHROMIUM_STORES],
        readers={'firefox', 'firefox-bin', 'firefox-esr', 'chrome', 'google-chrome', 'chromium', 'chromium-browser',
                 'brave', 'msedge', 'vivaldi-bin', 'opera', 'plugin-container'}),
    'cloud': dict(home=list(_CLOUD_READERS), absolute=['/run/user/*/containers/auth.json'],
                  readers_of={**_CLOUD_READERS, '/run/user/*/containers/auth.json': _PODMAN}),
    'ai': dict(home=list(_AI_READERS), readers_of=_AI_READERS),
    'passwords': dict(home=list(_PASSWORD_READERS), readers_of=_PASSWORD_READERS),
    'keyring': dict(
        home=['.local/share/keyrings/*', '.gnupg/private-keys-v1.d/*', '.gnupg/secring.gpg',
              '.local/share/kwalletd/*'],
        readers={'gnome-keyring-daemon', 'gpg-agent', 'gpg', 'gpg2', 'seahorse', 'kwalletd5', 'kwalletd6',
                 'ksecretd', 'pass', 'keepassxc'}),
    'wallet': dict(
        home=['.bitcoin/wallet.dat', '.bitcoin/wallets/*', '.electrum/wallets/*', '.ethereum/keystore/*',
              '.config/Exodus/exodus.wallet/*', '.config/atomic/Local Storage/leveldb/*', '.config/solana/id.json'],
        readers_of={'.config/solana/id.json': frozenset({'solana', 'solana-keygen'})},
        readers={'bitcoind', 'bitcoin-qt', 'electrum', 'geth', 'exodus', 'atomic', 'monero-wallet-gui'}),
    'ftp': dict(
        home=[f'{folder}/{p}' for folder in ('.config/filezilla', '.filezilla',
                                             f'{_FLATPAK}/org.filezillaproject.Filezilla/config/filezilla')
              for p in ('sitemanager.xml', 'recentservers.xml')],
        readers={'filezilla'}),
    'discord': dict(
        home=[f'{folder}/Local Storage/leveldb/*' for folder in (
            '.config/discord', '.config/discordcanary', '.config/discordptb', 'snap/discord/*/.config/discord',
            f'{_FLATPAK}/com.discordapp.Discord/config/discord',
            f'{_FLATPAK}/com.discordapp.DiscordCanary/config/discordcanary')],
        readers={'Discord', 'discord', 'DiscordCanary', 'DiscordPTB'}),
    'telegram': dict(
        home=[f'{folder}/TelegramDesktop/tdata/{p}' for folder in (
            '.local/share', 'snap/telegram-desktop/*/.local/share', f'{_FLATPAK}/org.telegram.desktop/data')
              for p in _TELEGRAM_STORES],
        readers={'telegram-desktop', 'Telegram'}),
    'slack': dict(
        home=[f'{folder}/{p}' for folder in ('.config/Slack', 'snap/slack/*/.config/Slack',
                                             f'{_FLATPAK}/com.slack.Slack/config/Slack')
              for p in ('Cookies', 'Network/Cookies', 'Local Storage/leveldb/*')],
        readers={'slack'}),
    'signal': dict(
        # The key of the message store, and the store itself.
        home=[f'{folder}/{p}' for folder in ('.config/Signal', 'snap/signal-desktop/*/.config/Signal',
                                             f'{_FLATPAK}/org.signal.Signal/config/Signal')
              for p in ('config.json', 'sql/db.sqlite')],
        readers={'signal-desktop'}),
    'mail': dict(
        home=[f'{folder}/*/{p}' for folder in (
            '.thunderbird', 'snap/thunderbird/common/.thunderbird',
            f'{_FLATPAK}/org.mozilla.[Tt]hunderbird*/.thunderbird') for p in ('logins.json', 'logins.db', 'key4.db')],
        readers={'thunderbird', 'thunderbird-bin', 'thunderbird-esr'}),
    'system': dict(
        absolute=['/etc/shadow', '/etc/gshadow', '/etc/shadow-', '/etc/gshadow-', '/etc/security/opasswd',
                  '/etc/ssh/ssh_host_*_key', *_NETWORK_READERS],
        readers_of=_NETWORK_READERS,
        readers={'sshd', 'sshd-session', 'sshd-auth', 'login', 'passwd', 'su', 'sudo', 'unix_chkpwd',
                 'unix_update', 'chage', 'chpasswd', 'useradd', 'usermod', 'userdel', 'groupadd', 'groupmod',
                 'groupdel', 'gpasswd', 'newusers', 'vipw', 'pwck', 'grpck', 'expiry', 'systemd-logind',
                 'systemd-userdbd', 'systemd-homed', 'cron', 'crond', 'atd', 'polkit-agent-helper-1',
                 'gdm-session-worker', 'lightdm', 'sddm-helper', 'accounts-daemon', 'cockpit-session', 'dpkg',
                 'vsftpd', 'dovecot', 'pam_timestamp_check', 'shadowconfig', 'pwconv', 'grpconv',
                 # Account tools that open shadow or gshadow too, as strace shows: newgrp (and sg, a link to it)
                 # for a group's password, systemd-sysusers when a package adds a system user, and the
                 # counterparts of chpasswd, pwconv and grpconv.
                 'newgrp', 'systemd-sysusers', 'chgpasswd', 'pwunconv', 'grpunconv'}),
}


def readers(category, path):
    """The programs expected to open this credential file: the kind's, or the file's own where a kind has those."""
    spec = CATEGORIES[category]
    for pattern, names in spec.get('readers_of', {}).items():
        if fnmatch.fnmatchcase(path, pattern if pattern.startswith('/') else '*/' + pattern):
            return names
    return spec.get('readers', frozenset())


_SUFFIX_SKIP = ('.pub', '-cert.pub')
# Virus scanners open every file to scan it, credentials included, and keep or send nothing of them: expected readers
# of every kind, under the same rule as the others (installed where packages put programs, never run from a
# temporary folder). A nightly `clamscan -r /home` was otherwise a CRITICAL sweep.
SCANNERS = frozenset({'clamscan', 'clamdscan', 'clamd', 'clamonacc'})

RULES = {
    'CREDENTIAL_SWEEP': ('CRITICAL', ['T1555', 'T1552.001', 'T1539'],
                         'One process opened credentials of several kinds, as an info-stealer collecting everything '
                         'it can find does.'),
    'CREDENTIAL_READ_BY_DROPPED_TOOL': ('CRITICAL', ['T1552.001', 'T1555'],
                                        'A program run from a temporary folder, a deleted file or memory opened a '
                                        'credential file.'),
    'CREDENTIAL_READ': ('HIGH', ['T1552.001', 'T1555'],
                        'A program that is not an expected reader opened a credential file. Backups and '
                        'migration tools also do this; allow them after review.'),
}


class CredentialError(ValueError):
    pass


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# ------------------------------------------------------------------ what is watched

def homes(root='/'):
    """Every user's home as root (UID 0 and 1000+); otherwise only your own."""
    if os.geteuid() != 0:
        return [str(Path.home())]
    found = []
    for entry in pwd.getpwall():
        if (entry.pw_uid == 0 or entry.pw_uid >= 1000) and entry.pw_dir not in ('/', '/nonexistent'):
            path = os.path.join(root, entry.pw_dir.lstrip('/')) if root != '/' else entry.pw_dir
            if os.path.isdir(path) and path not in found:
                found.append(path)
    return found


def patterns(home_dirs, root='/'):
    """[(category, absolute glob pattern)] for every home and the system files."""
    out = []
    for category, spec in CATEGORIES.items():
        for home in home_dirs:
            out += [(category, os.path.join(home, p)) for p in spec.get('home', [])]
        out += [(category, os.path.join(root, p.lstrip('/')) if root != '/' else p) for p in spec.get('absolute', [])]
    return out


def classify(path, watched):
    """The category of a credential file, or None."""
    if path.endswith(_SUFFIX_SKIP):
        return None
    for start, kinds, matcher in _matchers(tuple(watched)):
        if path.startswith(start):
            match = matcher.match(path)
            if match:
                return kinds[match.lastindex - 1]
    return None


@functools.lru_cache(maxsize=8)
def _matchers(watched):
    """The patterns by the plain folder each starts with, as (folder, categories, one expression). A watch tries every
    open in a credential folder against some hundreds of patterns, more than `fnmatch` keeps compiled on older
    Pythons; most opens are of none of these folders, or of one."""
    groups = {}
    for category, pattern in watched:
        groups.setdefault(re.match(r'[^*?[]*/', pattern).group(), []).append((category, pattern))
    return [(start, [c for c, _ in group], re.compile('|'.join(f'({_expression(p)})' for _, p in group)))
            for start, group in groups.items()]


def _expression(pattern):
    """A `*` also matches files in folders further down. Not for KeePass: its patterns start in the home folder itself,
    and a database anywhere else, such as in a synced folder, is not watched."""
    if pattern.endswith('.kdbx'):
        return '[^/]*'.join(re.escape(part) for part in pattern.split('*')) + r'\Z'
    return fnmatch.translate(pattern)


def aliases(watched):
    """{resolved path: (credential path, category)} for credentials that are symbolic links. The kernel names the
    file a descriptor really opened, so a linked key is reported under its target unless it is mapped back."""
    found = {}
    for category, pattern in watched:
        for match in glob.glob(pattern):
            if match.endswith(_SUFFIX_SKIP):
                continue
            real = os.path.realpath(match)
            if real != match and os.path.isfile(real):
                found[real] = (match, category)
    return found


def resolve(path, watched, linked):
    """(category, credential path) for an opened path, through the symlink map; (None, path) otherwise."""
    category = classify(path, watched)
    if category:
        return category, path
    if path in linked:
        return linked[path][1], linked[path][0]
    return None, path


def targets(watched):
    """Existing files to mark, and folders to mark for files created later."""
    files, folders = set(), set()
    for _category, pattern in watched:
        folder = os.path.dirname(pattern)
        for match in glob.glob(folder):
            if os.path.isdir(match):
                folders.add(match)
        for match in glob.glob(pattern):
            if os.path.isfile(match) and not match.endswith(_SUFFIX_SKIP):
                files.add(match)
    return sorted(files), sorted(folders)


# ------------------------------------------------------------------ who may read

def _load_allow(path):
    if path is None:
        return set()
    path = Path(path).expanduser()
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return set()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise CredentialError(f'{path} must be a regular file owned by you and writable only by you')
    try:
        return {(e['program'], e['category']) for e in json.loads(path.read_text('utf-8')).get('allow', [])}
    except (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
        raise CredentialError(f'{path} is not a valid allow list') from None


def _wild_from(program):
    """Where a `*` may start: inside a script run from a temporary folder, never in the program itself."""
    found = [program.find(' ' + prefix) + 1 + len(prefix) for prefix in TEMPORARY if ' ' + prefix in program]
    return min(found) if found else -1


def _wild_ok(program):
    """A `*` stands only for (part of) the one temporary folder a script is unpacked to, right after the temporary
    prefix: the program, the folders below that one and the script's file name are always exact."""
    start = _wild_from(program)
    if start < 0 or '*' in program[:start]:
        return False
    folder, slash, rest = program[start:].partition('/')
    return bool(slash and rest) and '*' in folder and '*' not in rest


def allow_as(program):
    """How to allow a reported program: a script unpacked to a fresh temporary folder each run (an app's helper
    in /tmp/.tmpAbC123/worker.js) is allowed in any such folder, the program and file name still exact."""
    start = _wild_from(program)
    if start < 0 or '*' in program or '/' not in program[start:]:
        return program
    folder, rest = program[start:].split('/', 1)
    return program[:start] + '*' + '/' + rest if folder else program


def allow(path, program, category='any'):
    if category != 'any' and category not in CATEGORIES:
        raise CredentialError(f'category must be any or one of {", ".join(CATEGORIES)}')
    if not program.startswith('/'):
        # A reader is matched by its full path, as `credentials check` reports it: a bare name matches nothing.
        raise CredentialError(f'{program!r} is not a full path: name the program as `megalodon credentials check` '
                              'reports it, such as /usr/bin/ssh, or "/usr/bin/node /opt/app/sync.js" for a script')
    if '*' in program and not _wild_ok(program):
        raise CredentialError('a * may only stand for the temporary folder a script runs from, e.g. '
                              '"/usr/lib/app/node /tmp/*/worker.js"; the program and the script\'s own file name '
                              'are always named exactly')
    entries = _load_allow(path) | {(program, category)}
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temporary = tempfile.mkstemp(prefix='.credential-allow-', dir=path.parent)
    with os.fdopen(handle, 'w', encoding='utf-8') as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump(dict(schema=SCHEMA + '-allow', allow=[dict(program=p, category=c) for p, c in sorted(entries)]),
                  out, indent=2)
    os.replace(temporary, path)
    return len(entries)


def _names(info):
    names = {os.path.basename(info['path'])}
    run = script(info)
    if run and run.startswith('/'):
        names.add(os.path.basename(run).removesuffix('.py').removesuffix('.js'))
    return names


def _dropped(info):
    run = script(info) or ''
    path = info['path']
    return info['deleted'] or path.startswith(TEMPORARY) or path.startswith('/memfd:') or temporary_script(run)


def _installed(info):
    run = script(info)
    places = [info['path']] + ([run] if run and run.startswith('/') else [])
    # A path through `..` is not trusted: /usr/lib/../../home/u/ssh.py is not installed, and nor is a path that
    # only reaches /usr through a link (`/home/u/link/../../../usr/bin/aws`).
    return all(p.startswith(SYSTEM_PREFIXES) and '..' not in p.split('/') for p in places)


def _pattern(program):
    # `*` is one folder name or part of one: it never crosses a `/`.
    return re.compile('[^/]*'.join(re.escape(part) for part in program.split('*')))


# ------------------------------------------------------------------ Flatpak apps

FLATPAK_SYSTEM = '/var/lib/flatpak/app/'        # only root writes here; ~/.local/share/flatpak is the user's own
_DEPLOYED = re.compile(r'(?P<base>/.+/flatpak/app/(?P<app>[A-Za-z0-9_.-]+)/[^/]+/[^/]+)/[0-9a-f]{64}/files')


def flatpak(pid, info, root='/'):
    """`info` of a Flatpak app's process, named by the file on this machine, with the app's ID; else `info` itself.

    Inside its sandbox every app's program is `/app/...`, so that path says nothing, and anyone can make a sandbox
    with an `/app` of their own. The sandbox names the folder Flatpak installed the app in; that the program running
    is the very file in that folder is checked here, and is what makes the name true. The folder of one version is
    written `active`, so an update does not make a new program of it. `exe` keeps the name the kernel gives, which is
    what enforcement compares before it pauses a process."""
    if info is None or not info['path'].startswith('/app/') or info['deleted']:
        return info
    proc = Path(root, 'proc', str(pid))
    try:
        with open(proc / 'root/.flatpak-info', encoding='utf-8') as handle:
            lines = handle.read(65536).splitlines()
        places = [line[len('app-path='):] for line in lines if line.startswith('app-path=')]
        match = _DEPLOYED.fullmatch(places[0]) if len(places) == 1 else None
        inside = info['path'][len('/app/'):]
        if match is None or '..' in (places[0] + '/' + inside).split('/') or not os.path.samefile(
                proc / 'exe', os.path.join(places[0], inside)):
            return info
    except (OSError, UnicodeDecodeError):
        return info
    return dict(info, path=f"{match['base']}/active/files/{inside}", flatpak=match['app'], exe=info['path'])


def _in_sandbox(pid, info, path, home_dirs, root='/'):
    """`path`, as a Flatpak app's process sees it, as the file is named on this machine. Flatpak shows an app its
    own ~/.var/app/ID/.mozilla as ~/.mozilla, and the kernel reports an open by the name inside the sandbox."""
    app = info.get('flatpak') if info else None
    for home in home_dirs if app else ():
        own = os.path.join(home, _FLATPAK, app)
        if path.startswith(own + '/') or not path.startswith(home + '/'):
            continue
        kept = os.path.join(own, path[len(home) + 1:])
        try:
            if os.path.samefile(f"{os.path.join(root, 'proc', str(pid), 'root')}{os.path.dirname(path)}",
                                os.path.dirname(kept)):
                return kept
        except OSError:
            continue
    return path


def _npm(package, command):
    """Where npm puts a tool inside a home folder: under nvm's Node versions, in the two folders people are told to
    use for installs without root, and nowhere else. The package's own programs, its command and its scripts."""
    return (r'(\.nvm/versions/node/v[0-9.]+|\.npm-global|\.local)/'
            rf'(bin/{re.escape(command)}|lib/node_modules/{re.escape(package)}/.+)')


_NODE = re.compile(r'\.nvm/versions/node/v[0-9.]+/bin/node')
# Tools that are often installed in the home folder, where anything running as you can write: {the login in that home:
# where its own tool is installed in the same home}. Each opens its login all day and calls its service, so without
# this every day would be a theft. What it costs: a hostile program put in that exact place is not seen, for this one
# file. Nothing else in the home folder is trusted, and these programs are trusted with no other file.
_HOME_TOOLS = {
    '.claude/.credentials.json': (
        r'\.local/share/claude/versions/[0-9][0-9A-Za-z.-]*', _npm('@anthropic-ai/claude-code', 'claude'),
        r'\.(vscode|vscode-insiders|vscode-server|cursor)/extensions/anthropic\.claude-code-[0-9][0-9a-z.-]*'
        r'/resources/native-binary/claude'),
    '.codex/auth.json': (r'\.codex/packages/standalone/releases/[0-9A-Za-z._-]+/(bin/)?codex',
                         _npm('@openai/codex', 'codex')),
    '.gemini/oauth_creds.json': (_npm('@google/gemini-cli', 'gemini'),),
    '.gemini/gemini-credentials.json': (_npm('@google/gemini-cli', 'gemini'),),
    '.gemini/mcp-oauth-tokens.json': (_npm('@google/gemini-cli', 'gemini'),),
    '.copilot/config.json': (_npm('@github/copilot', 'copilot'),),
    '.config/Bitwarden CLI/data.json': (_npm('@bitwarden/cli', 'bw'),),
    '.cargo/credentials.toml': (r'\.rustup/toolchains/[^/]+/bin/cargo',),
    '.cargo/credentials': (r'\.rustup/toolchains/[^/]+/bin/cargo',),
    '.config/solana/id.json': (
        r'\.local/share/solana/install/releases/[^/]+/solana-release/bin/(solana|solana-keygen)',),
}


def _home_tool(info, path):
    """Whether the program is a tool installed in this home folder, opening its own login there."""
    login = next((name for name in _HOME_TOOLS if path.endswith('/' + name)), None)
    if login is None:
        return False
    home = path[:-len(login)]
    run = script(info)
    if run is not None:        # a script: it must be the tool's, run by the machine's Node or nvm's
        program = info['path']
        known = program == '/usr/bin/node' or program == '/usr/local/bin/node' or (
            program.startswith(home) and _NODE.fullmatch(program[len(home):]))
        if not known:
            return False
    else:
        run = info['path']
    return run.startswith(home) and not {'..', '.'} & set(run.split('/')) and any(
        re.fullmatch(place, run[len(home):]) for place in _HOME_TOOLS[login])


def _updated(info, category):
    """An AI tool that was updated while it runs: the old program is deleted, and npm first renames its package's folder
    (`claude-code` to `.claude-code-1devilah`). These update themselves often and stay open for days, so the program is
    judged by the place it ran from. Any other deleted program stays a dropped tool."""
    if category != 'ai' or not info['deleted']:
        return info
    return dict(info, deleted=False, path=re.sub(r'(/node_modules/(?:@[^/]+/)?)\.([^/]+)-[0-9A-Za-z_-]{8}/',
                                                 r'\1\2/', info['path']))


def _keepass(info, path):
    """KeePass databases are in the user's folders, not the app's: KeePassXC from Flatpak, and KeePass 2, which is the
    first thing Mono is told to run."""
    if not path.endswith('.kdbx'):
        return False
    return (info.get('flatpak') == 'org.keepassxc.KeePassXC' and info['path'].startswith(FLATPAK_SYSTEM)) or (
        info['path'] == '/usr/bin/mono-sgen' and info['argv'][1:2] == ['/usr/lib/keepass2/KeePass.exe'])


def _own_files(info, path, category):
    """Whether the program is an app opening the files it keeps for itself, in the two forms a name alone cannot tell.

    A Flatpak app installed for the whole machine, in its own ~/.var/app/ID. And Discord, which since 2026 installs
    itself in the folder that holds its token (~/.config/discord/app-1.0.9/Discord): that program may read that
    folder's token and nothing else."""
    app = info.get('flatpak')
    if app and info['path'].startswith(FLATPAK_SYSTEM) and f'/{_FLATPAK}/{app}/' in path:
        return True
    if category != 'discord':
        return False
    folder = path.partition('/Local Storage/')[0]
    return re.fullmatch(re.escape(folder) + r'/app-[0-9][0-9.]*/Discord(Canary|PTB)?', info['path']) is not None


def _store(path):
    """The store a file belongs to, for reporting it once: a database kept as a folder of files is one store."""
    folder, name = os.path.split(path)
    whole = folder.endswith('leveldb') or '/Local Extension Settings/' in folder or (
        '/tdata/' in folder and not name.startswith('key_data'))
    return folder if whole else path


def _kind_of(path, category):
    """How a finding names the kind of file: a wallet extension's storage is said to be one."""
    wallet = next((name for extension, name in WALLET_EXTENSIONS.items() if extension in path), None)
    return f'{category} ({wallet} extension)' if wallet else category


class Judge:
    def __init__(self, allowed=frozenset(), *, own_pid=None, notes=None):
        self.allowed = set(allowed)
        # Wildcards count only where `allow` takes them, so a hand-edited `/usr/bin/*` names nothing.
        self.patterns = [(_pattern(p), c) for p, c in self.allowed if '*' in p and _wild_ok(p)]
        self.own_pid = own_pid if own_pid is not None else os.getpid()
        self.notes = notes              # credential_upload.Notes: what the egress watch is told
        self.last: dict = {}
        self.touched: OrderedDict = OrderedDict()      # (pid, start) -> [(time, category, path)]
        self.swept: set = set()

    def judge(self, pid, info, path, category, now):
        if pid == self.own_pid or info is None:
            return []
        identity = info['path'] + (f" {script(info)}" if script(info) else '')
        if (identity, category) in self.allowed or (identity, 'any') in self.allowed:
            return []
        if any(c in (category, 'any') and pattern.fullmatch(identity) for pattern, c in self.patterns):
            return []
        ran = _updated(info, category)
        if not _dropped(ran):
            if _installed(ran) and _names(ran) & (readers(category, path) | SCANNERS):
                return []              # an expected reader, installed where packages put programs
            if _home_tool(ran, path) or _keepass(ran, path):
                return []
            if not script(ran) and _own_files(ran, path, category):
                return []
        dropped = _dropped(info)
        if self.notes is not None:
            # Every unexpected read, also one not reported again within the hour: another process, another theft.
            self.notes.add(pid, info['start'], identity, path, category, dropped, now, info)
        found = []
        key = (pid, info['start'])
        history = self.touched.setdefault(key, [])
        history.append((now, category, path))
        self.touched.move_to_end(key)
        while len(self.touched) > MAX_TRACKED:
            self.touched.popitem(last=False)
        recent = [h for h in history if now - h[0] <= SWEEP_WINDOW]
        history[:] = recent
        kinds = {c for _, c, _ in recent}
        if len(kinds) >= 2 and key not in self.swept:
            self.swept.add(key)
            found.append(self._finding('CREDENTIAL_SWEEP', pid, info, identity, path, category,
                                       f'{identity} (pid {pid}) opened {", ".join(sorted(kinds))} credentials within '
                                       f'{SWEEP_WINDOW} s: ' + ', '.join(sorted({p for _, _, p in recent})[:6]),
                                       files=sorted({p for _, _, p in recent})[:20]))
        rule = 'CREDENTIAL_READ_BY_DROPPED_TOOL' if dropped else 'CREDENTIAL_READ'
        mark = (rule, identity, _store(path))
        if now - self.last.get(mark, -1e18) >= COOLDOWN_SECONDS:
            self.last[mark] = now
            if len(self.last) > MAX_TRACKED:
                self.last.clear()
            found.append(self._finding(rule, pid, info, identity, path, category,
                                       f'{identity} (pid {pid}) opened {_kind_of(path, category)} credential {path}'))
        return found

    @staticmethod
    def _finding(rule, pid, info, identity, path, category, detail, files=None):
        severity, techniques, summary = RULES[rule]
        return dict(schema=SCHEMA, rule_id=rule, severity=severity, techniques=techniques, detected_at=_now(),
                    program=identity, category=category, path=path, detail=detail, summary=summary,
                    files=files or [path],
                    evidence=dict(processes=[dict(program=info.get('exe', info['path']), pid=pid,
                                                  start=info['start'])],
                                  argv=info['argv'][:8], **({'traced': info['traced']} if info.get('traced') else {})))


# ------------------------------------------------------------------ one look: credentials held open now

def check(*, root='/', home_dirs=None, allow_path=DEFAULT_ALLOW):
    home_dirs = home_dirs if home_dirs is not None else homes(root)
    watched = patterns(home_dirs, root)
    linked = aliases(watched)
    judge = Judge(_load_allow(allow_path))
    findings, gaps, unreadable = [], [], 0
    base = Path(root, 'proc')
    for entry in os.scandir(base):
        if not entry.name.isdigit():
            continue
        try:
            fds = os.scandir(base / entry.name / 'fd')
        except OSError:
            unreadable += 1
            continue
        with fds:
            for fd in fds:
                try:
                    target = os.readlink(fd.path)
                except OSError:
                    continue
                category, shown = resolve(target, watched, linked) if target.startswith('/') else (None, target)
                if category:
                    info = flatpak(entry.name, _proc_info(base / entry.name), root)
                    shown = _in_sandbox(entry.name, info, shown, home_dirs, root)
                    findings += judge.judge(int(entry.name), info, shown, category, time.monotonic())
    if unreadable and os.geteuid():
        gaps.append(f'{unreadable} process{"es" * (unreadable != 1)} of other accounts could not be read; run as root '
                    'to see every process')
    findings.sort(key=lambda f: (('CRITICAL', 'HIGH', 'MEDIUM', 'LOW').index(f['severity']), f['path']))
    return dict(schema=SCHEMA, action='check', checked_at=_now(), findings=findings, gaps=gaps,
                note='Only files held open right now are seen; `watch` sees every open as it happens.')


# ------------------------------------------------------------------ live: fanotify (root) or inotify

FAN_CLOEXEC, FAN_NONBLOCK, FAN_CLASS_NOTIF = 0x1, 0x2, 0x0
FAN_MARK_ADD, FAN_OPEN, FAN_EVENT_ON_CHILD, FAN_Q_OVERFLOW = 0x1, 0x20, 0x08000000, 0x4000
O_LARGEFILE = 0o100000
_EVENT = struct.Struct('=IBBHQii')
IN_OPEN, IN_Q_OVERFLOW, IN_IGNORED, IN_NONBLOCK, IN_CLOEXEC = 0x20, 0x4000, 0x8000, 0o4000, 0o2000000


class Fanotify:
    mode = 'file-access notifications'

    def __init__(self, files, folders):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        self.libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int,
                                            ctypes.c_char_p]
        self.fd = self.libc.fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_NOTIF, os.O_RDONLY | O_LARGEFILE)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), 'fanotify is not available')
        self.marked, self.paths = 0, set()
        self.add(files, folders)

    def add(self, files, folders):
        """Mark files and folders; marks follow symbolic links to the file itself. Every one is marked again each
        time, even a path marked before: a mark belongs to the file, not its path, and goes with it, so a credential
        folder deleted and made again (`rm -rf ~/.aws`, then `aws configure`) needs a new one. The kernel may give
        the new folder the old one's inode number, so nothing short of marking tells them apart; marking a file
        that has the mark already changes nothing."""
        for path, mask in [(f, FAN_OPEN) for f in files] + [(d, FAN_OPEN | FAN_EVENT_ON_CHILD) for d in folders]:
            if self.libc.fanotify_mark(self.fd, FAN_MARK_ADD, mask, -100, path.encode()) == 0:
                self.marked += path not in self.paths
                self.paths.add(path)

    def fileno(self):
        return self.fd

    def read(self):
        """[(pid, path)] of the opens queued now; ('lost', None) when the kernel dropped some."""
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        out, offset = [], 0
        while offset + _EVENT.size <= len(data):
            length, _version, _, _, mask, fd, pid = _EVENT.unpack_from(data, offset)
            if length < _EVENT.size:
                break
            if mask & FAN_Q_OVERFLOW:
                out.append(('lost', None))
            if fd >= 0:
                try:
                    out.append((pid, os.readlink(f'/proc/self/fd/{fd}')))
                except OSError:
                    pass
                finally:
                    os.close(fd)
            offset += length
        return out

    def close(self):
        os.close(self.fd)


class Inotify:
    """Without root: opens are seen, and matched to a process only while it still holds the file."""
    mode = 'inotify (without root, a program is named only while it still holds the file open)'

    def __init__(self, files, folders):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.fd = self.libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), 'inotify is not available')
        self.watches, self.marked = {}, 0
        self.libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.add(files, folders)

    def add(self, files, folders):
        """Watch files and folders, every one again each time, as Fanotify.add marks them: a watch goes with its
        file, and watching a file watched already returns the same watch."""
        for path in list(folders) + list(files):
            wd = self.libc.inotify_add_watch(self.fd, path.encode(), IN_OPEN)
            if wd >= 0:
                self.marked += wd not in self.watches
                self.watches[wd] = path

    def fileno(self):
        return self.fd

    def read(self):
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        out, offset = [], 0
        while offset + 16 <= len(data):
            wd, mask, _cookie, length = struct.unpack_from('=iIII', data, offset)
            name = data[offset + 16:offset + 16 + length].split(b'\0', 1)[0].decode('utf-8', 'surrogateescape')
            offset += 16 + length
            if mask & IN_Q_OVERFLOW:
                out.append(('lost', None))
                continue
            if mask & IN_IGNORED:
                self.watches.pop(wd, None)      # the file was deleted and its watch with it: not an open
                continue
            base = self.watches.get(wd)
            if base is not None:
                out.append((None, os.path.join(base, name) if name else base))
        return out

    def close(self):
        os.close(self.fd)


def _holders(path):
    """Processes that hold `path` open now (for the inotify fallback). Descriptors name the resolved file, so a
    credential that is a symbolic link is matched by its target too."""
    wanted = {path, os.path.realpath(path)}
    found = []
    for entry in os.scandir('/proc'):
        if not entry.name.isdigit():
            continue
        try:
            with os.scandir(f'/proc/{entry.name}/fd') as fds:
                if any(_link(fd.path) in wanted for fd in fds):
                    found.append(int(entry.name))
        except OSError:
            continue
    return found


def _link(path):
    try:
        return os.readlink(path)
    except OSError:
        return None


def _same_program(live, traced, record):
    """Whether /proc shows the whole path of a program the trace saw only the end of: a path of more than nine names
    (Codex from npm has thirteen), or one on another mount namespace's mount (buildah starts itself again in one).
    The same process, the same end of the path and the same file, by its inode: another program run since is not it."""
    if live is None or not traced['path'].startswith('…/') or not live['path'].endswith(traced['path'][1:]):
        return False
    try:
        return bool(record.get('exe_file')) and os.stat(f"/proc/{record['pid']}/exe").st_ino == record['exe_file'][1]
    except OSError:
        return False


class Watcher:
    def __init__(self, emit, *, home_dirs=None, allow_path=DEFAULT_ALLOW, source=None, processes=None,
                 clock=time.monotonic, trace=None, notes=None):
        self.home_dirs = home_dirs
        self.homes = home_dirs if home_dirs is not None else homes()
        self.watched = patterns(self.homes)
        self.files, self.folders = targets(self.watched)
        self.linked = aliases(self.watched)
        self.judge = Judge(_load_allow(allow_path), notes=notes)
        self.emit, self.clock = emit, clock
        self.cache: OrderedDict = OrderedDict()
        self.stats = dict(opens=0, findings=0, unattributed=0, lost=0, named_after_exit=0, trace_dropped=0)
        if source is None:
            try:
                source = Fanotify(self.files, self.folders)
            except OSError:
                source = Inotify(self.files, self.folders)
        self.source = source
        # An exec trace (exec_trace.ExecTrace) remembers every program as the kernel starts it, and every forked
        # process as its parent, so a reader gone within microseconds is still named. Only fanotify reports who
        # opened a file, so it is used only with fanotify.
        self.trace = trace if getattr(source, 'mode', '') == 'file-access notifications' else None
        if trace is not None and self.trace is None:
            trace.close()
        # Otherwise the kernel's process events name readers that already exited, unless they exit within
        # microseconds of starting.
        if processes is None and self.trace is None and getattr(source, 'mode', '') == 'file-access notifications':
            try:
                from .process_ancestry import ProcEvents
                processes = ProcEvents()
            except OSError:
                processes = None
        self.processes = processes
        self.mode = source.mode
        self.refreshed = clock()

    def refresh(self):
        """Pick up credential folders and files created since the watch started (a first `aws configure`, a
        new browser profile, a new user's home)."""
        self.homes = self.home_dirs if self.home_dirs is not None else homes()
        self.watched = patterns(self.homes)
        files, folders = targets(self.watched)
        self.linked = aliases(self.watched)
        if hasattr(self.source, 'add'):
            self.source.add(files, folders)
        self.files, self.folders = files, folders
        self.refreshed = self.clock()

    def _remember(self, pid):
        info = flatpak(pid, _proc_info(Path('/proc', str(pid))))
        if info is not None:
            self._started(pid, info)

    def _started(self, pid, info):
        """A program that just started, with the pipes it was given: the reader in `cat key | curl ...` is gone before
        its open is handled."""
        notes = self.judge.notes
        if notes is not None and _start(pid) == info['start']:
            info = dict(info, stdin=pipe(pid, 0), stdout=pipe(pid, 1))
            notes.started(info)
        self._keep(pid, info)

    def _keep(self, pid, info):
        self.cache[pid] = info
        self.cache.move_to_end(pid)
        while len(self.cache) > MAX_TRACKED:
            self.cache.popitem(last=False)

    def _traced(self):
        """Remember each program the exec trace saw start, as the kernel described it then. /proc is read later,
        when the process may run another program (a parent that forked a reader can exec again before the trace
        is read), so it adds only whether the same file was deleted since, which can only make a finding more
        severe. A forked process is remembered as its parent's program at the fork."""
        from .exec_trace import info as traced_info
        records = self.trace.drain()
        # Execs and forks the ring buffer had no room for: a reader among them may be unattributed.
        self.stats['trace_dropped'] = max(self.stats['trace_dropped'], self.trace.dropped())
        # Where a process runs another program later in this batch, /proc already shows that one.
        last_exec = {record['pid']: index for index, record in enumerate(records) if record['kind'] == 'exec'}
        for index, record in enumerate(records):
            pid = record['pid']
            if record['kind'] == 'fork':
                parent = self.cache.get(record['parent'])
                if parent is None:
                    # A parent from before the trace: /proc, unless it has run another program since the fork.
                    if last_exec.get(record['parent'], -1) > index:
                        continue
                    parent = flatpak(record['parent'], _proc_info(Path('/proc', str(record['parent']))))
                    if parent is None:
                        continue
                    self._keep(record['parent'], parent)
                self._keep(pid, dict(parent, start=record['start'], traced=dict(parent=record['parent'],
                                                                                forked=True)))
                continue
            traced = traced_info(record)
            live = flatpak(pid, _proc_info(Path('/proc', str(pid))))
            if live is not None and live['start'] != record['start']:
                live = None                 # Another process with this ID.
            if live is not None and live.get('flatpak') and last_exec[pid] == index:
                found = live                # The kernel's path stops at the sandbox; this one is checked.
            elif traced is None:
                # No path from the kernel: /proc, unless the process runs another program later in this batch.
                found = live if last_exec[pid] == index else None
            else:
                if last_exec[pid] == index and _same_program(live, traced, record):
                    traced['path'] = live['path']
                found = dict(traced, deleted=traced['deleted'] or bool(
                    live is not None and live['path'] == traced['path'] and live['deleted']))
            if found is not None:
                before = self.cache.get(pid) or {}
                if before.get('start') == found['start'] and (before.get('traced') or {}).get('forked'):
                    found = dict(found, parent_program=before['path'])      # what forked it, as it was then
                self._started(pid, found)

    def _elders(self, info):
        """`info` with the process that started it, and the one above a helper shell, as the exec trace saw them."""
        parent = (info.get('traced') or {}).get('parent')
        first = self.cache.get(parent)
        if first is None or None in (first['start'], info['start']) or first['start'] > info['start']:
            return info
        elders = dict(parent=[parent, first['start']], parent_program=info.get('parent_program') or first['path'])
        if helper(first['path'], first['argv']):
            above = (first.get('traced') or {}).get('parent')
            second = self.cache.get(above)
            if second is not None and second['start'] is not None and second['start'] <= first['start']:
                elders.update(above=[above, second['start']], above_program=second['path'])
            elif _older(above, first['start']):         # it ran before the trace did
                elders.update(above=_older(above, first['start']), above_program=_running(above)[0])
        return dict(info, elders=elders)

    def handle(self, pid, path):
        if pid == 'lost':
            self.stats['lost'] += 1
            return []
        category, shown = resolve(path, self.watched, self.linked)
        if category is None:
            return []
        self.stats['opens'] += 1
        pids = [pid] if pid is not None else _holders(path)
        if not pids:
            self.stats['unattributed'] += 1
            return []
        out = []
        for one in pids:
            # Live if it is still running; otherwise as it was when it started (from the process events).
            info = flatpak(one, _proc_info(Path('/proc', str(one))))
            started = self.cache.get(one)
            if info is not None and started is not None and not (started.get('traced') or {}).get('forked') \
                    and (started['start'], started['path']) == (info['start'], info['path']):
                # As it was started. A program can write over its own command line, which names the script: npm does,
                # so that `ps` shows `npm install`, and one that is exiting has none left.
                info = dict(started, deleted=info['deleted'])
                info.pop('traced', None)
            if info is None:
                info = self.cache.get(one)
                if info is None:
                    self.stats['unattributed'] += 1
                    continue
                self.stats['named_after_exit'] += 1
            if self.judge.notes is not None:
                info = self._elders(info)
            seen = _in_sandbox(one, info, shown, self.homes)
            for found in self.judge.judge(one, info, seen, category, self.clock()):
                self.stats['findings'] += 1
                out.append(found)
                self.emit(found)
        return out

    def run(self, stop, timeout=0.5):
        while not stop.is_set():
            if self.clock() - self.refreshed >= REFRESH_SECONDS:
                self.refresh()
            ready, _, _ = select.select([self.source.fileno()] + ([self.processes.sock] if self.processes else [])
                                        + ([self.trace.fileno()] if self.trace else []), [], [], timeout)
            if self.processes is not None:
                # Programs that start are remembered at once, so a reader that exits before its open event is
                # handled is still named. Every queued process event is read before the opens.
                for _ in range(10000):
                    batch = self.processes.events(0)
                    if not batch:
                        break
                    for kind, pid, _parent in batch:
                        if kind == 'exec':
                            self._remember(pid)
            opens = self.source.read() if self.source.fileno() in ready else []
            if self.trace is not None:
                # Read after the opens: a program's exec is in the trace before it can open anything.
                self._traced()
            for pid, path in opens:
                self.handle(pid, path)

    def close(self):
        self.source.close()
        if self.processes is not None:
            self.processes.close()
        if self.trace is not None:
            self.trace.close()
