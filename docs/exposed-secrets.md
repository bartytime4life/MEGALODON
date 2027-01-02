# Exposed secrets

Secrets belong where only their owner can read them. They leak when:
- a private key or credential file can be read by other accounts;
- a token sits in a file or shell history that others can read;
- a password is passed on a command line, which every local user can see;
- a copy of a configuration file, a database dump, an `.env` file or a `.git`
  folder is left under a web root, where a server may hand it to anyone.

Intruders look for exactly these first (ATT&CK T1552.001, T1552.003,
T1552.004). `megalodon secrets` finds them and says who can read each one.

```bash
sudo megalodon secrets scan
```

```bash
sudo megalodon secrets baseline
```

```bash
sudo megalodon secrets check
```

```bash
sudo megalodon secrets accept
```

* **`scan`** reports every exposed secret now and records nothing. `--path`
  searches a folder of your choice instead of the default ones. One that is
  not a folder (mistyped, or a link) is refused, and a `check` whose baseline
  named a folder that is gone since reports it as a gap, never as clean.
* **`baseline`** scans, reports everything it finds, and records the findings
  in `~/.config/megalodon/secrets.json` (mode 600) as reviewed. An exposed
  secret is never recorded as normal without being reported.
* **`check`** reports exposed secrets that are not in the baseline. It exits 1
  on findings and 2 on an error.
* **`accept`** records the current findings after review.

A file name need not be UTF-8: one with other bytes in it is scanned,
recorded and checked like any other, and the response engine opens an
incident for it as usual.

With `--alert`, findings also go to the
[off-machine alerts](off-machine-alerts.md). The [scheduler](scheduling.md)
runs the check daily at 04:23, and the [response engine](response-engine.md)
reads it on every pass.

## After a break-in: what to replace

`scan` answers "what can other people read?". After a break-in the question is
another one. A web server's own key file, closed to everybody else, is lost
with the web server, and `scan` is right to say nothing about it.

```bash
sudo megalodon secrets reach --account www-data
```

```bash
sudo megalodon secrets reach --service myapp.service
```

```bash
sudo megalodon secrets reach --incident 3f9a1c
```

Each lists the secrets that account could read: the kind of secret or the name
of the setting, the file, and why the account can read it. A value, its length
or a fingerprint is never shown. The commands read only. They change nothing
and save nothing.

| Replace in this order | Beyond changing it |
| --- | --- |
| Password stores: KeePass, `pass`, Bitwarden | Change the master password. A copy that was taken still opens with the old one, so replace the passwords in it too, mail and bank first |
| Cloud and code-hosting keys | Turning a key off may not end sessions and temporary access made with it. Revoke those too, then read the provider's own log |
| Sign-in and signing keys | Remove the old public key everywhere it is accepted. Revoke a certificate whose key is listed |
| AI service keys | Look at the usage and the bill |
| Databases and passwords in addresses | End the connections that are open, and look for accounts you did not add |
| Everything else | Replace it where it was issued, and end any session made with it |

The logins that the [credential watch](credential-watch.md) knows, such as those of AI
tools, password stores, Slack, Signal and saved Wi-Fi, are listed by their file and
never opened. A store of many files is named once in each folder.

Make the new ones on another, clean computer. Otherwise whoever is still there
reads the new ones too.

* `--service` takes the account, groups and folder from the service's systemd
  unit, and adds the files systemd reads for it (`EnvironmentFile=`,
  `LoadCredential=`), which its account often cannot open itself. nginx and
  Apache start as root and work as another account: ask for that one.
* `--incident` uses the accounts an incident names and the account its service
  runs as now. When there is none it says so and asks for `--account`.
  With `sudo`, `--ledger` can name your own ledger: it is read as you, not as
  root. Another person's is refused.
* `--path` searches a folder of your choice instead of the default ones.
* In a program's source, only a quoted value with letters and digits counts as
  a setting, because `token = next_token` is not a secret.

**An empty list does not mean nothing was stolen.** It cannot see keys in a
running program's memory, formats it does not know, folders of installed code
and history such as `.git`, or other computers this one can sign in to, and it
cannot tell whether anything was read. If the account could become root
([`megalodon access check`](root-access.md)), every secret on the computer is
lost.

## Secret values never leave the file

A report names the kind of secret, where it is, its length, and who can read
it. Recognized tokens have a keyed HMAC-SHA-256 fingerprint (128 bits), so
the same token can be recognized within one scan or across checks using the
same baseline. Standalone scans use a fresh, in-memory random key and write
nothing. The baseline uses a random 256-bit key kept in its existing owner-only
mode-600 file; reports and alerts never include that key. Password-only
findings and private keys get no fingerprint. No raw secret value is recorded.

Keep the baseline private: possession of its key removes the protection of
the keyed identifier. Do not share the baseline itself. Older v1 baselines
used unkeyed token fingerprints. Checking one reports all current findings
as unreviewed with a migration gap and leaves the file unchanged. Review
the results before explicitly running `secrets accept` to migrate it.
Previously emitted reports are not rewritten by an upgrade.

## What is checked

* **Who can read a file.** A file counts as exposed only if another account
  can actually reach and read it. Each account other than the owner and root
  is judged as the kernel judges it, by the owner, group or other bits of the
  file and of every folder on the way. A group's members are read from
  `/etc/group` as glibc gives them at login: white space before a name is not
  part of it (`deploy:x:2000:alice, bob` lists bob). User and group IDs are
  read as glibc reads them (`0999` and `+999` are 999). A line whose ID it
  rejects, such as a superscript digit (`²`) or an ID past 32 bits, names
  nobody, and the scan goes on. That covers:
  - a file anyone can read;
  - a file readable by its group;
  - a file anyone could read, inside a folder only one group can enter. Then
    the members of that group can read it;
  - a file or folder with an access ACL (`setfacl -m u:bob:r`). Its entries
    are read in the kernel's order: the account's own entry, else any group
    entry it matches, else other's. A named or group entry is cut to the ACL's
    mask, the group bits. While the mask allows nothing, the kernel ignores
    the ACL, and so does the scan.

  The report names the accounts, or says `everyone`. Members of `shadow`
  reading the password files, and of `ssl-cert` reading TLS keys, do not count:
  those groups exist to be read that way. Files only their owner can read are
  not opened at all.
* **Credential files by name:**
  - **In each home folder:** `.ssh/id_*` (not `.pub`), `.aws/credentials`,
    `.docker/config.json`, `.kube/config`, `.netrc`, `.pgpass`, `.my.cnf`,
    `.git-credentials`, `.npmrc`, `.pypirc`, `.vault-token`, and the gcloud,
    gh, Azure and Terraform credential stores.
  - **System-wide:** `/etc/shadow` and `/etc/gshadow` and their backups, SSH
    host keys, Wi-Fi and VPN secrets, WireGuard configurations,
    Let's Encrypt keys, `/etc/ssl/private`, the Kerberos keytab, LDAP secrets,
    and Kubernetes admin files.
* **Secrets by content.** Files that others can read are searched in `/etc`,
  `/home`, `/root`, `/srv`, `/opt`, `/var/www`, `/usr/local/etc`,
  `/var/backups`, `/var/lib/jenkins`, `/tmp`, `/var/tmp` and `/dev/shm`. Shell
  histories are included. They are searched for:
  - **Private keys** with real key material. PEM, OpenSSH and PGP keys are
    read; an encrypted key is one severity step lower.
  - **Token shapes specific enough to trust:** AWS access keys, GitHub,
    GitLab, Slack, Stripe live, Anthropic, npm and PyPI tokens, and Slack
    webhooks.
  - **In configuration files and histories only:** passwords in URLs (such as
    `postgres://app:...@db`) and Google API keys. Program code and
    documentation are full of example passwords, and SDKs ship Google keys
    that are public by design.

  Placeholders such as `password`, `changeme`, `${VAR}` and `<token>` are
  ignored, as are example hosts and AWS's documented example key.
* **Installed code is skipped.** These folders are not searched, because
  libraries ship sample keys and passwords by the hundred:
  - `node_modules`, `site-packages`, gems and vendored `third_party` code;
  - tests, fixtures, examples and documentation;
  - caches and language version managers.
* **Web roots.** Under `/var/www`, `/srv/www`, `/srv/http`,
  `/usr/share/nginx/html` and Tomcat `webapps`, these are reported:
  - `.env` files;
  - copies of scripts or configuration files, such as `wp-config.php.bak`, which
    a server hands out as plain text;
  - database files and dumps, backup archives, key stores and credential
    files. A dump or archive compressed by any suffix GNU tar's `-a` knows
    counts: `.sql.zst` and `site-backup.tar.xz`, or a short form such as
    `.txz` or `.tbz2`;
  - `.git`, `.svn` and `.hg` folders;
  - tokens or private keys in any file that is not a server-side script.
* **Command lines.** Every process's command line is checked. It flags options
  such as `--password` and `--token`, `mysql -p...`, `sshpass -p`,
  wget's `--user user:pass`, `--http-password`, `--proxy-password` and
  `--ftp-password` (also cut short, `--passw`), the password a `-e` command
  sets (`-e http_password=pass`, its name in any case and with or without
  `_` and `-`, as wget reads it), and any token shape. wget keeps these on its
  command line for the whole download. curl's options are
  read as curl reads them: the password in `-u user:pass`, `-uuser:pass` or
  switches written together (`-su user:pass`, `-sume:pass`), the proxy's in `-U` or
  `--proxy-user`, and the values of `--oauth2-bearer`, `--pass`,
  `--proxy-pass`, `--tlspassword` and `--proxy-tlspassword`, also when the
  name is cut short as curl allows (`--oauth2-b`) or written in capitals
  (`--User`). A client certificate's
  password in `-E`, `--cert` or `--proxy-cert` (`client.pem:pass`) is the part
  after the first colon a backslash does not keep in the file's name
  (`cli\:x.pem:pass`); a `pkcs11:` name has none. The value of an option
  such as `-o`, `-H` or `--header` is not read as an option, and after `--`
  every argument is a URL. sshpass's
  `-p` is read as sshpass reads it: also attached (`-pPASS`) or after
  another switch (`-vp`), and only among sshpass's own options, before the
  command it runs. In `sshpass -f FILE ssh -p 41235 host` the `-p` is ssh's
  port, not a password. For PostgreSQL's
  tools (`psql`, `pg_dump`, ...) and MySQL's, `--password` alone asks for the
  password, so the argument after it is not read as one: only a value written
  as `--password=...` is. Their connection strings are read as libpq reads
  them: the `password` in `"host=db user=app password=..."` (also
  `'quoted'`, given with `-d` or `--dbname=`) and in a URI's
  `?password=...`. A container tool's own `--secret` names a secret
  instead of holding one: a BuildKit reference (`docker build --secret
  id=npmrc,src=FILE`) anywhere, or a name before the image (`podman run
  --secret NAME IMAGE`). Its value is not reported unless it has a token's
  shape. A `--secret` after the image belongs to the container's command
  and is reported. When `/proc`
  is mounted with `hidepid` (`noaccess`, `invisible` or `ptraceable`), other
  users cannot see command lines, and none are reported. When one `/proc` is
  mounted over another, the one on top decides. `/proc/mounts` is read as
  the kernel writes it: a line ends only at a line feed and fields are split
  only at a space. A no-break space, another Unicode space or separator, or
  a carriage return in a mount's source is part of that field.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `SECRET_FILE_IN_WEB_ROOT` | CRITICAL; HIGH for `.htpasswd` | A file that holds secrets is under a web root |
| `VERSION_CONTROL_IN_WEB_ROOT` | CRITICAL | A `.git`, `.svn` or `.hg` folder is under a web root |
| `SECRET_IN_WEB_ROOT` | CRITICAL | A token or private key is in a web-root file that is not a server-side script |
| `PRIVATE_KEY_EXPOSED` | CRITICAL when everyone can read it, HIGH for a group; one step lower when encrypted | A private key can be read by other accounts |
| `CREDENTIAL_FILE_EXPOSED` | CRITICAL when everyone can read it, HIGH for a group | A password file or credential store can be read by other accounts |
| `SECRET_IN_COMMAND_LINE` | HIGH | A password or token is on a running process's command line |
| `SECRET_IN_EXPOSED_FILE` | HIGH when everyone can read it, MEDIUM for a group | A token or password is in a readable file or shell history |

The **secret-exposed** response playbook covers the HIGH and CRITICAL rules
and notifies you. Nothing on the machine needs preserving: the fix is to
restrict or move the secret and then **replace it**. Taking away access does
not undo a copy someone already made.

## Limits

* **Shapes, not proof.** A token shape can be a sample value, and a secret in
  an unknown shape, such as a database password in a custom setting, is not
  recognized. Credential files and keys are found by name and structure, not
  by guessing.
* **Text up to 1 MiB.** Binary files and the rest of larger files are not
  searched. A web-root key store or database file is still reported by name.
* **Root is needed** to search other accounts' home folders. Without it, the
  report says so.
* **The search stops** after 500,000 files or two minutes, and the report
  says so. Homes are searched last, so a cut there still leaves root's home,
  the service, web and backup folders, and the temporary folders searched.
* **Environment variables** are not read: only a process's owner and root
  can read them.
