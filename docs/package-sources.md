# Package sources and signing keys

A repository change can be routine. For example, a vendor may rotate a signing key during a planned upgrade. Compare the old and new key, the affected sources and the approved maintenance record before accepting the change.

`megalodon packages` compares the supported source, key, configuration and hook records described below. A changed hook deserves review because a package manager can run it with elevated privileges. Its presence alone cannot establish that it ran or identify who changed it. The check does not verify the origin of every installed file.

**Choose one operation.** Create a baseline on a trusted system, use `check` for later comparisons and reserve `accept` for reviewed changes. The examples below are separate operations.

```bash
sudo megalodon packages baseline
```

```bash
sudo megalodon packages check
```

```bash
sudo megalodon packages accept
```

* **`baseline`** records the following in `~/.config/megalodon/packages.json`
  (mode 600):
  - package sources found in the supported locations,
  - discovered signing keys, their locations and associated sources,
  - recognized package manager hooks,
  - recognized settings that weaken signature checks.

  Signature checks that are already off, weakened settings, hooks that already
  look wrong, and files an ordinary account can already change are reported at
  once. They are not recorded as normal.
* **`check`** reports what changed, most severe first. It exits 1 on findings
  and 2 on an error. Sources, keys and hooks that went away are listed under
  `removed`.
* **`accept`** records the current state after review, for example after you
  add a vendor's source on purpose.

`megalodon packages inventory` is separate: it writes
[what is installed as a CycloneDX file](package-inventory.md).

With `--alert`, findings also go to the
[off-machine alerts](off-machine-alerts.md). The [scheduler](scheduling.md)
runs the check hourly, and the [response engine](response-engine.md) reads it
on every pass.

Read-only: files are only read. Keys are read straight from the keyring
files, not with `gpg`, which would create files in a home folder. On rpm
systems, the keys imported into rpm are listed with `rpm -q`, which only
reads.

## What is checked

* **apt sources.** It reads `/etc/apt/sources.list` and the `.list` and
  `.sources` files in `sources.list.d`, in both the one-line and the deb822
  formats; deb822 sources set to `Enabled: no` are skipped. For each source it
  records:
  - the server and suite;
  - the key it names with `signed-by`, which can be a file, a fingerprint or an
    inline key.

  A source with `trusted=yes` is not checked at all. `allow-insecure`,
  `allow-downgrade-to-insecure`, `allow-weak` and `check-valid-until=no`
  check it less strictly. Sources and their options are read as apt reads
  them. A line ends only at a newline, and a `#` inside `[...]` does not start
  a comment. An option's quotes are dropped and `%79` is `y`. Yes is also `1`,
  `0x1` or `with`, as apt reads it. A deb822 stanza ends only at an empty line,
  not at a line of spaces or a form feed, and a value may start on the line
  after its field name. A signing key name with `%00` in it cannot be opened,
  so it is listed as a gap.
* **apt keys.** apt trusts keys in `/etc/apt/trusted.gpg` and
  `/etc/apt/trusted.gpg.d` for every source that does not name its own key.
  Keys in `/etc/apt/keyrings` and `/usr/share/keyrings` are used only by the
  sources that name them. Each key is recorded by fingerprint, with its
  algorithm, size and first user ID. Armored and binary keyrings are both
  read. A GnuPG keybox, which apt cannot use, is listed as a gap.
* **apt settings.** `apt.conf.d` (in name order) and then `/etc/apt/apt.conf`
  are read with apt's own rules: nested blocks, lists, comments, and the files
  apt skips. apt reads a name of letters, digits, `_`, `-`, `.` and `:` that
  does not start with a dot and has no extension or `.conf`: it runs a hook in
  `50local:hook`, and skips `60local.cfg`, `.local` and `local.conf.bak`. The
  same rule, with `.list` or `.sources`, picks the files of `sources.list.d`.
  A setting assigned more than once is judged by its last value, the
  one apt uses. Hook lists keep every item.
  apt's two directives are followed as apt follows them:
  - `#include "FILE";` reads that file in place. A name ending in `/` reads
    that folder's files by the rule above. An included file or folder, and
    each folder above it, is checked for who can change it, as the files of
    `apt.conf.d` are, even while it sets nothing yet. A relative path,
    which apt reads from whatever folder it was started in, is not read.
    apt stops with an error on a missing file or folder, an include inside
    a block, or more than 10 levels of includes. Each of these is listed as
    a gap.
  - `#clear NAME;` erases what was set under that name before it. A hook
    list cleared that way is not reported, as apt no longer runs it. A name
    that ends in `::`, as in `#clear DPkg::Pre-Invoke::;`, erases nothing,
    as `apt-config dump` shows, so what was set there is still reported.

  These settings are reported:
  - **Signature checks off:** `APT::Get::AllowUnauthenticated`.
  - **Signature checks weakened:** `Acquire::AllowInsecureRepositories`,
    `Acquire::AllowDowngradeToInsecureRepositories`,
    `Acquire::AllowWeakRepositories`, and `Acquire::Check-Valid-Until "false"`.
  - **Connections not verified:** `Acquire::https::Verify-Peer` or
    `Verify-Host` set to false, for every host or for one.
  - **apt moved elsewhere:** `Dir`, `Dir::Etc`, `Dir::Etc::Trusted`,
    `TrustedParts`, `SourceList` or `SourceParts` set, which makes apt read its
    keys or sources from another folder. The check reads them from there too,
    so sources and keys at the new place are recorded and reported like any
    others. A relocation is recorded with its value, so pointing it somewhere
    else again is reported.

  Yes and no are read as apt reads them. Yes is also `with`, `0x1`, `01` or
  `+1`, and no is also `without`, `0x0` or `00`. apt reads any other value,
  such as `"yes "` with a space, or an empty `""`, as the setting's default.
  Checks are on by default, and what allows more is off.
* **apt hooks.** These are commands run as root:
  - `DPkg::Pre-Invoke`, `Post-Invoke` and `Pre-Install-Pkgs`;
  - `APT::Update::Pre-Invoke`, `Post-Invoke`, `Post-Invoke-Success` and
    `Post-Invoke-Stats`;
  - the `apt` command's own: `APT::Install::Pre-Invoke` and
    `Post-Invoke-Success`, and `AptCli::Hooks` (`Install`, `Upgrade`,
    `Search`);
  - the proxy auto-detect command (`Proxy-Auto-Detect` or `ProxyAutoDetect`);
  - `Dir::Bin`, the programs apt runs in place of dpkg and its download methods.
* **dpkg hooks.** dpkg's own settings can run commands as root too, and apt
  runs dpkg on every install, so they run on routine updates:
  - `pre-invoke` and `post-invoke`, run around every install or removal;
  - `status-logger`, a command dpkg starts to send status updates to.

  They are read from the files dpkg reads: each file in `/etc/dpkg/dpkg.cfg.d`
  whose name is only letters, digits, `_` and `-` (dpkg skips `local.conf`,
  `.local` and `local.dpkg-old`), then `/etc/dpkg/dpkg.cfg`, then root's
  `/root/.dpkg.cfg`. A line is read as dpkg 1.22 reads it: the name, then `=`,
  a space or a tab, then the command, with one pair of quotes taken off.
  `/etc/dpkg`, the folder and these files are also checked for who can change
  them. Limits: a `.dpkg.cfg` in another account's home is not read (dpkg reads
  it only when run with that home), and other dpkg settings, such as
  `admindir` or `force-bad-verify`, are not judged.
* **dnf and yum.** It reads `/etc/dnf/dnf.conf`, `/etc/yum.conf` and the
  enabled sources in the folders dnf reads: `/etc/yum.repos.d`,
  `/etc/yum/repos.d` and `/etc/distro.repos.d`, or the folders `reposdir`
  names in `[main]` in their place; a folder named with a wildcard
  (`reposdir=/etc/yum.repos.*`) stands for every folder it matches, as for
  dnf. Files are read as dnf 4 (libdnf) reads them:
  - A section of `dnf.conf` other than `[main]` is a source too.
  - Names are case-sensitive.
  - `$name` and `${name}` in a source's values are replaced with the first line
    of the file of that name in `/etc/yum/vars` and `/etc/dnf/vars` (or the
    folders `varsdir` names), as in `gpgcheck=$checks`. The values in `[main]`
    keep them as written, because dnf reads `[main]` before its variables.
  - One pair of quotes around a whole value is dropped.
  - A yes-or-no value that dnf does not read as `1`, `yes`, `true` or `on`, or
    as `0`, `no`, `false` or `off` (`enabled=2`, or a variable the scan cannot
    know, such as `$releasever`), counts as not set, as dnf passes it over. So
    a source with such an `enabled` stays on, and one with such a `gpgcheck`
    takes `[main]`'s.
  - Lines that start with a blank continue the value above them.
  - A file dnf cannot parse is a gap.

  These are reported:
  - **Signature checks off:** `gpgcheck=0` on a source, or in `[main]` for
    sources that do not set it. A source with no `gpgcheck` anywhere is also
    reported, because dnf does not check by default. dnf5 from 5.2.7 reads
    `pkg_gpgcheck` as another name for `gpgcheck`, and the one written last
    wins. dnf 4 does not know it, and nor does libdnf, which PackageKit and
    microdnf use. A source is reported if any of these programs on the
    machine would not check. dnf5's version comes from rpm on the running
    system; where it is not known, both readings count. dnf takes only
    `1`, `yes`, `true` or `on`, and `0`, `no`, `false` or `off`, and passes
    over any other value.
  - **Connections not verified:** `sslverify=0`.
  - **Keys over plain connections:** a `gpgkey` fetched over plain HTTP or FTP.

  The keys are those in `/etc/pki/rpm-gpg` and those imported into rpm.
  Hooks are the commands in dnf's post-transaction actions.
* **pip.** It reads `/etc/xdg/pip/pip.conf`, `/etc/pip.conf` and each
  account's own `~/.pip/pip.conf` and `~/.config/pip/pip.conf`, the last value
  winning, as pip does. As in pip, a value under `[install]` in any of them
  wins over one under `[global]` in any of them. A value the last file
  leaves empty (`trusted-host =`) is dropped first, so it hides nothing. A file that
  `PIP_CONFIG_FILE` names is read last, and while it exists the account's own
  files are not read. Accounts with no settings of their own use the
  system's and are not listed apart. It records `index-url`, with PyPI when it
  is not set, and every `extra-index-url`. pip packages are not signed: TLS is
  their only check. So these are reported:
  - an index or a `trusted-host` that pip reaches without checking its
    certificate;
  - an `extra-index-url`. pip takes whichever index offers the higher version,
    so a package with an internal name can be replaced from the other index
    (dependency confusion).
* **npm.** It reads npm's built-in `npmrc`, `/etc/npmrc`, `/usr/etc/npmrc`,
  `/usr/local/etc/npmrc` and each account's `~/.npmrc`. It records `registry`,
  with the npm registry when it is not set, and every scoped registry, such as
  `@corp:registry`. npm packages are checked only by TLS too, so a
  plain-HTTP registry and `strict-ssl=false` are reported. Each line is read
  as npm reads it: a value ends at a `;` or `#` not escaped with `\`
  (`strict-ssl=false ; behind the proxy` is false), quotes around it are
  dropped, names keep their case (npm has no `Registry`), and a value after a
  `[section]` line is not a setting.
* **pip and npm environment variables.** These override the settings files,
  so they are read where a login sets them:
  - for every account: `/etc/environment`, `/etc/environment.d/*.conf`,
    `/etc/profile`, `/etc/profile.d/*.sh`, `/etc/bash.bashrc` and
    `/etc/zsh/zshenv`;
  - for one account: its `~/.pam_environment`,
    `~/.config/environment.d/*.conf`, `~/.profile`, `~/.bash_profile`,
    `~/.bashrc`, `~/.zshenv` and `~/.zshrc`.

  The variables read are `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL` and
  `PIP_TRUSTED_HOST` (as pip reads them: `PIP_` in upper case, the rest in
  any case, so `PIP_Index_Url` is the index too), npm's `npm_config_registry`
  and `npm_config_strict_ssl` in any letter case, and the variables that name
  another settings file: `PIP_CONFIG_FILE` (only in upper case, as pip reads
  it), `npm_config_userconfig` and `npm_config_globalconfig`.
  That file is then read too. A source or setting found this way says where
  it was set, for example `/etc/environment (PIP_INDEX_URL)`. An index set
  for every login is reported like one set in `/etc/pip.conf`: a move away
  from PyPI is a redirect. A value built from other variables or commands,
  such as `"$CORP_INDEX/simple"`, cannot be known without running the shell.
  It is listed as a gap, not guessed.
* **Projects and virtual environments.** These have settings of their own,
  which win over the system's and the account's:
  - a virtual environment's own `pip.conf`, in the folder that holds its
    `pyvenv.cfg`, read after the account's files (a file `PIP_CONFIG_FILE`
    names still wins over it);
  - a system Python's own `pip.conf`, in its `sys.prefix`: `/usr/pip.conf`
    for the distribution's Python and `/usr/local/pip.conf` for one built
    into `/usr/local`, as in the python container images. Each is read only
    where that Python is (`bin/python3` under it). pip reads it after every
    account's files, as it reads a virtual environment's. It is labelled
    `pip for Python under /usr`;
  - a project's own `.npmrc`, read after the account's `~/.npmrc`;
  - the pip options in a `requirements*.txt` or `constraints*.txt` file, or
    a pip-tools `.in` file:
    `-i`/`--index-url` (the last one wins), `--extra-index-url`,
    `--trusted-host` and `-f`/`--find-links`. They apply to
    `pip install -r` on that file, over every settings file.

  Each is labelled with where it is, for example `pip for virtual environment
  /home/dev/app/.venv` or `npm for project /srv/web`. Only what that file
  sets itself is recorded; what it inherits is recorded once, for the
  account or the system. Environment variables still win over these files,
  as they do in pip and npm. A virtual environment or project first seen with
  its own index is reported as an added source. A later change of that index
  is reported as a redirect. Plain HTTP, trusted hosts, extra indexes and
  `strict-ssl=false` are reported as for any other scope. A value built from
  an environment variable, such as `registry=${NPM_REGISTRY}` or
  `--index-url ${CORP_INDEX}`, is listed as a gap.

  They are looked for in each account's home and in `/opt`, `/srv`,
  `/var/www` and `/app`, up to 6 folders deep and 20,000 folders in all.
  All these places are walked together, shallowest folders first, so a home
  full of projects leaves out only the deepest folders, never the other homes
  or `/srv`. Beyond that a gap is listed, saying how deep the walk got. Symbolic links are not followed. Hidden
  folders are skipped, except `.venv` and `.virtualenvs`. Nothing inside a
  virtual environment, `node_modules` or `site-packages` is read. A home's
  own `.npmrc` is the account's, not a project's. On this project's test
  machine, a warm check took 0.2 seconds over 4,500 folders; the first after
  a boot can take much longer on slow disks.
* **Python project files.** In the same folders:
  - **`pyproject.toml`:** Poetry's `[[tool.poetry.source]]`, uv's
    `index-url`, `extra-index-url`, `find-links` and `[[tool.uv.index]]` (also
    under `[tool.uv.pip]`), and PDM's `[[tool.pdm.source]]`;
  - **`Pipfile`:** Pipenv's `[[source]]` entries.

  Each index is recorded as a source labelled with the tool and the file, for
  example `poetry for /srv/api/pyproject.toml`. These are reported:
  - a plain-HTTP index;
  - `verify_ssl = false` (Pipenv, PDM) and uv's `allow-insecure-host`;
  - mixed indexes, only where the tool compares versions across them. That is
    uv with `index-strategy = "unsafe-best-match"`, and PDM without
    `respect-source-order = true` for a source without `include_packages`.
    Poetry, Pipenv and uv's default take each package from one index.
* **npm and yarn lockfiles.** `package-lock.json`, `npm-shrinkwrap.json` and
  `yarn.lock` give a URL for every package, and `npm ci` downloads each one
  from that URL. npm swaps `registry.npmjs.org` for the configured registry,
  but any other host is fetched as written. So an edited lockfile can install
  code from anywhere, whatever the settings say.
  - **Recorded.** The hosts each lockfile downloads from, as sources labelled
    `npm lockfile PATH`. Lockfile versions 1, 2 and 3 are read, and yarn's
    `resolved` and `resolution` URLs. Git and file dependencies are not
    hosts, and are skipped. A new project whose lockfile downloads over
    HTTPS from a registry it already uses (`registry.npmjs.org`, or one its
    settings name) is recorded but not reported as `PACKAGE_SOURCE_ADDED`.
    Cloning or creating a project adds no source.
  - **Foreign hosts.** A host that none of the project's registries names is
    `PACKAGE_LOCKFILE_FOREIGN_HOST`. The registries are the system's,
    account's and project's `.npmrc` and the environment, as for that
    project; `registry.npmjs.org` and `registry.yarnpkg.com` always count.
    It is reported at baseline time too. On this project's test machine it
    found two tool folders built against a private mirror the machine's own
    settings do not name.
  - **Plain HTTP.** A host reached over plain HTTP is reported as
    `PACKAGE_TRANSPORT_WEAKENED`.
  - **Files that do not parse.** A lockfile, `pyproject.toml` or `Pipfile`
    that does not parse is listed as a gap. That includes one nested deeper
    than Python reads. The other projects are still read.
* **flatpak.** It reads the remotes in `/var/lib/flatpak/repo/config` and in
  each account's `~/.local/share/flatpak/repo/config`. Disabled remotes are
  skipped: those set `xa.disable=true` or `xa.disable=1`, read as flatpak's
  GLib reads them, case-sensitive and the last repeated key winning. A plain
  `disable=` key, or `True` or `yes`, leaves a remote in use, so the remote is
  still checked. So does `xa.disable` in a `[DEFAULT]` group, which GLib reads
  as a group like any other, and `true` with a space GLib does not take, such
  as a no-break space. Each remote's trusted keys, `NAME.trustedkeys.gpg`, are
  read and recorded like apt keys, so a key added to a remote is reported.
  `gpg-verify=false` turns signature checks off. `gpg-verify-summary=false`
  leaves the remote's list of apps unchecked. A remote's `url` and these keys
  are its own: a `[DEFAULT]` group lends them to no remote, as in GLib.
* **snap.** A snap installed with `snap install --dangerous` has a revision
  starting with `x`, and its signature was not checked. `SNAPPY_FORCE_API_URL`
  and snapd's other store variables send snapd to another store. They are
  read from every file systemd builds snapd's service from:
  - `snapd.service` itself, the first copy found along systemd's unit
    folders (an `/etc/systemd/system` copy replaces the one shipped in
    `/usr/lib`);
  - the `snapd.service.d/*.conf` drop-ins in each of those folders, then
    the `service.d/*.conf` drop-ins every service takes.

  The folders are those `systemd-analyze unit-paths` lists for systemd 255,
  such as `/etc/systemd/system`, `/run/systemd/system` and
  `/usr/lib/systemd/system`, plus `/lib/systemd/system`. Of two drop-ins with
  the same name, only the first is read. One in `/etc` hides one in
  `/usr/lib`, and any `snapd.service.d` drop-in hides a `service.d` one.
  systemd 255, asked with `systemd-analyze --root verify`, read exactly those
  files.
* **When these tools are present.** pip and npm are recorded when the
  program or a settings file is there, flatpak when it has a repository, and
  snap when snapd has a state folder. A tool's default index, first seen after
  an upgrade, is not reported as added. A move away from it is reported as
  redirected.
* **Who can change it.** These folders, every folder above them and the files
  in them are checked for whether an account other than root can change them.
  So is every keyring a source names, together with the folders above it and,
  for a symlinked keyring, the file it leads to and the folders above that.
  The folders checked are:
  - `/etc/apt` and its folders;
  - `/usr/share/keyrings`;
  - `/etc/yum.repos.d`, `/etc/yum/repos.d`, `/etc/distro.repos.d` and any
    folder `reposdir` names (for a wildcard, the folder above it too), and
    `/etc/dnf`;
  - dnf's variable folders and the files in them;
  - `/etc/pki/rpm-gpg`;
  - the system-wide pip and npm settings, flatpak's repository settings and
    its trusted keys, snapd's unit file and drop-ins with the folders they
    are read from, and root's own pip and npm settings;
  - the system's environment and login files listed above, since whoever
    can change them can point every install elsewhere.

  Other accounts' own settings are theirs to change, and are not reported as
  writable.

  An access ACL entry (`setfacl -m u:bob:rwx`) counts, read as Linux checks
  it: only while the group bits, the ACL's mask, allow writing, and then the
  owning group's own entry, not the group bits, says whether that group can
  write.

* **pacman, zypper and apk.** On Arch, openSUSE and Alpine, and systems made
  from them, the same records are kept for these three:

  | | pacman | zypper | apk |
  | --- | --- | --- | --- |
  | Sources | `pacman.conf` and every file it includes | The `.repo` and `.service` files, in the folders `zypp.conf` names | `/etc/apk/repositories` and the `.list` files in `repositories.d` |
  | Keys | The keyring in `GPGDir`, and the keyrings packages ship | The keys imported into rpm, and key files a source names | Every file in `/etc/apk/keys` |
  | Hooks | The `Exec` of each active hook file, and `XferCommand` | Programs in `/usr/lib/zypp/plugins` | Programs in `commit_hooks.d` |
  | Checks off | `SigLevel` with `Never` for packages | `gpgcheck=0`, or both of its parts off | `allow-untrusted` in apk's `config` |
  | Checked less | `Optional` or `TrustAll` for packages | `repo_gpgcheck=0` or `pkg_gpgcheck=0` | |

  Each value is read as the tool reads it: `never` is a no to zypper, and
  apk passes `allow-untrusted yes` over. The unsigned source databases that
  Arch allows by default are not reported.
  - A hook file or signing key that is byte for byte what an Arch package
    installed is reported as LOW when it is new, because an update brings
    those. The package's own record says so, and whoever is root can change
    that record.
  - A mirror list that changes is one LOW finding for the file. It is HIGH
    where signatures are not fully checked, because the server then decides
    what is installed.
* **A package manager that is not read** is listed as a gap: XBPS, Portage,
  opkg, eopkg, urpmi, swupd, Nix and Guix.

### A baseline made before pacman, zypper and apk were read

`check` does not call everything it now sees added. It lists a gap that says
the changes are not known, and still reports checks that are off, suspicious
hooks and files others can write. Review the sources, then run `accept`.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `PACKAGE_SIGNATURES_OFF` | CRITICAL | A source with `trusted=yes`, `APT::Get::AllowUnauthenticated`, or a dnf, yum, zypper, pacman or apk source that does not check signatures. Reported at baseline time too. |
| `PACKAGE_CONFIG_WRITABLE` | CRITICAL when everyone can write, HIGH otherwise | A source list, keyring, package manager setting or one of their folders can be changed by an ordinary account, or by more of them than the baseline names: by everyone, or by another account. Reported at baseline time too. |
| `PACKAGE_MANAGER_HOOK_ADDED` | CRITICAL when it runs from a temporary folder or fetches from the network, LOW when it is a pacman hook as its package installed it, HIGH otherwise | A new command runs as root when packages are installed or the lists refresh |
| `SIGNING_KEY_ADDED` | HIGH when it is trusted for every source or a source names it, MEDIUM when nothing uses it yet, LOW when an Arch keyring package ships it | A new signing key, or a key moved to where apt trusts it for every source |
| `PACKAGE_SOURCE_REDIRECTED` | HIGH; LOW for a pacman mirror list where signatures are checked | A source in the same file and suite now points at another server |
| `PACKAGE_SOURCE_CHANGED` | HIGH | A source now names another key, or the keyring it names holds other keys |
| `PACKAGE_CONFIG_REDIRECTED` | HIGH | apt, pacman or apk is told to read its keys, sources or settings from another folder. Reported at baseline time too. |
| `PACKAGE_MANAGER_HOOK_SUSPICIOUS` | HIGH | At baseline: a hook already runs from a temporary folder or fetches from the network |
| `PACKAGE_SIGNATURE_CHECK_WEAKENED` | HIGH | Signatures are checked less strictly, or a signing key is fetched over a plain connection. Reported at baseline time too. |
| `PACKAGE_SOURCE_ADDED` | MEDIUM | A new source |
| `PACKAGE_TRANSPORT_WEAKENED` | MEDIUM; HIGH for pip and npm | HTTPS certificates or host names are not checked, or a pip or npm index is reached over plain HTTP. For apt and dnf, signatures still protect packages, but not keys or lists downloaded that way. pip and npm packages have no signatures, so nothing checks them. |
| `PACKAGE_INDEX_MIXED` | MEDIUM | pip installs from an `extra-index-url` as well as its index and takes the higher version: a package with an internal name can be replaced from the other index. Reported at baseline time too. |
| `PACKAGE_LOCKFILE_FOREIGN_HOST` | MEDIUM | A lockfile downloads packages from a host none of its project's registries names, which `npm ci` fetches as written. Reported at baseline time too. |
| `WEAK_SIGNING_KEY` | MEDIUM | A key that is trusted, or used by a source, is RSA or DSA under 2048 bits or an old version 3 key. Keys kept only as removed keys, which nothing uses, are not reported. |

The **package-trust-changed** response playbook covers the HIGH and CRITICAL
rules. It collects evidence and notifies you. Keys, sources and hooks are the
administrator's to put back.

## Limits

* **The settings, not what a run used.** A source added, used and removed
  between checks is not seen. The [program integrity](binary-integrity.md)
  check and package-manager logs cover what got installed.
* **Signatures, not trust.** A source that is signed by the key it names is
  accepted, even if the key and the source were added together by an intruder.
  That is why every added key and source is reported for you to confirm.
* **The settings files, not every way to name an index.** Projects outside
  the folders above, or deeper or past the limit, are not seen. Nor are:
  - an environment variable set anywhere other than the login files above,
    such as a systemd unit, a CI job or a command line;
  - yarn's and pnpm's own settings (`.yarnrc.yml`, `pnpm-workspace.yaml`), or
    pnpm's lockfile;
  - indexes in `setup.cfg`, `tox.ini` or a `uv.toml` outside a project;
  - which host a lockfile's package actually came from, or whether its
    integrity hash matches;
  - a snap store proxy set with `snap set`;
  - container registries.
* **A project's files are its owner's to change.** Write access is checked
  for the system's files only, as for accounts' own settings.
* **A named pipe is not read.** Any account can put one where its own
  `.npmrc`, `pip.conf` or login file goes. Opening it would wait until
  something wrote to it, so it is listed as a gap and the check goes on.
* **pacman's own trust is not worked out.** Every key in its keyring counts
  as trusted, though pacman also asks that the distribution's master keys
  signed it. An old, short key that the keyring package ships is not reported
  as weak. Packages built from the AUR are not checked by any signature.
* **A zypper or apk hook is known by its path.** What the program does is not
  read, so a changed program with the same name is not reported here.
* **No expiry or revocation.** Key signatures are not parsed, so an expired or
  revoked key is reported only by its size and algorithm.
* **The files as written.** Settings given on apt's command line, or a
  configuration file named by `APT_CONFIG`, are not seen.
