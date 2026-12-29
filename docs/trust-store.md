# Trusted certificates: roots added, bundles redirected, checks turned off

Whoever can add a root certificate to what a machine trusts can read and
change its HTTPS traffic without a warning: an interception proxy signs a
certificate for every site with its own root (ATT&CK T1553.004, Install Root
Certificate; T1557, Adversary-in-the-Middle). The same can be done for one
program at a time. ARTEX, for example, makes wget trust its recording
authority through a `WGETRC` file. `megalodon trust` records what is trusted
and reports what changed.

```bash
megalodon trust baseline      # record; report local roots and checks already off
megalodon trust check         # exit 1 on findings
megalodon trust accept        # after review, record the current state
```

## What it reads

* **System roots.** Every certificate in the bundles programs read:
  `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu),
  `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` and
  `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, RHEL), `/etc/ssl/ca-bundle.pem`
  and `/etc/ssl/cert.pem`. Each root is traced to where it came from: the
  distribution's own set, a local addition, or nowhere, which means the
  bundle itself was edited. A local root not yet copied into a bundle is
  recorded too. Where each system keeps them:

  | System | The distribution's own set | Local additions |
  | --- | --- | --- |
  | Debian, Ubuntu, Alpine | `/usr/share/ca-certificates` | `/usr/local/share/ca-certificates` |
  | Fedora, RHEL | `/usr/share/pki/ca-trust-source` | `/etc/pki/ca-trust/source` |
  | openSUSE | `/usr/share/pki/trust` | `/etc/pki/trust` |
  | Arch | `/usr/share/ca-certificates/trust-source` | `/etc/ca-certificates/trust-source` |

  The last three use p11-kit's trust files. Only an object marked
  `trusted: true` counts as the distribution's root, and nothing in a
  `blocklist` folder does.
* **When the distribution's own set cannot be read,** the report has one gap
  and counts the roots as `unverified_roots`. It does not accuse the bundle of
  being edited. A root that appears later is still reported.
  After the catalog becomes readable, previously unverified roots are checked
  again. A matching package root stays quiet. An unmatched or local root is
  reported for review even if its bytes were already in the baseline.
* **Browser roots.** NSS certificate databases (`~/.pki/nssdb/cert9.db` for
  Chrome and Chromium, Firefox profiles, including snap and Flatpak ones) are
  opened read-only through SQLite. A certificate counts when its trust record
  says it may identify websites. Browsers keep their built-in roots in a
  separate module, so every root found here was added. Firefox enterprise
  policies that install roots or import the system's are read too.
* **Overrides and switches.** System and user environment, shell and systemd
  files (`/etc/environment`, `/etc/profile.d`, `environment.d`, unit
  `Environment=` lines, `~/.profile`, `~/.bashrc`, `~/.pam_environment` and
  others) for variables that point a program at its own bundle
  (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`,
  `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, `WGETRC`, `PIP_CERT`,
  `NPM_CONFIG_CAFILE`, `AWS_CA_BUNDLE`) or turn checks off
  (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY`,
  `PYTHONHTTPSVERIFY=0`, `CURL_INSECURE`). Tool settings in wgetrc
  (`ca_certificate`, `check_certificate = off`), curlrc (`cacert`, `capath`,
  `insecure`), pip.conf (`cert`), npmrc (`cafile`) and gitconfig
  (`http.sslCAInfo`, `http.sslVerify=false`), system-wide and per user. pip's
  `trusted-host` and npm's `strict-ssl` are package-source settings that
  [`megalodon packages`](package-sources.md) already reports.
* **Writable stores.** Local root folders and bundles that an ordinary account
  can change.

As root, every home under `/home` and `/root` is read; otherwise only your own.

## Findings

| Rule | Severity | When |
| --- | --- | --- |
| `TRUST_ROOT_ADDED` | HIGH; LOW when the distribution shipped it | A root is in a system bundle that the baseline did not have |
| `TRUST_BROWSER_ROOT_ADDED` | HIGH | A browser database now trusts a new root for websites |
| `TRUST_LOCAL_ROOT_PRESENT` | MEDIUM; HIGH when found in no source folder | At baseline: a root added on this machine or in a browser database, to confirm |
| `TLS_VERIFY_OFF` | HIGH | A setting turns certificate checks off |
| `TRUST_OVERRIDE_SET` | MEDIUM; LOW at baseline | A program is pointed at a bundle of its own |
| `TRUST_STORE_WRITABLE` | HIGH; CRITICAL when anyone can write | A root folder or bundle an ordinary account can change |

Removed roots and settings are listed under `removed`, not reported as findings.

## Scheduling and the report

`megalodon schedule` runs `trust check --alert` hourly (minute 47) once a
baseline exists. The result is kept for `megalodon report` under "Which
certificates are trusted", and `megalodon trust accept` is the reviewed fix.

## Limits

Read-only: nothing is installed, removed or re-trusted. Certificates are
parsed only far enough to name their subject; Java keystores and per-application stores other than those above are
not read. Variables set only in a running process's environment, or in a file
this check does not read, are not seen. A company proxy or a home lab root is
a legitimate reason for a finding: confirm it, then accept.
