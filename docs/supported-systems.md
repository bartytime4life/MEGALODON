# Supported systems

Which checks read which systems and logs. A check that cannot read something should say so in its result. This page
lists where that was tested, where it was not, and where the answer is known to be wrong today.

**Basis** · Read from the source and measured on December 28, 2026, against
[`main@6ed19740`](https://github.com/bartytime4life/MEGALODON/tree/6ed19740), in stock container images without a network
and with made-up logs. No row is a result from an owner's machine.

| Word | Means |
| --- | --- |
| **Works** | A test in this repository reads this format or system and finds what was planted |
| **Reports a gap** | Not read, and the result says so |
| **Wrong today** | The result misleads: it is empty where nothing was read, or it reports what is ordinary |
| **Not tested** | Nothing is known |

## Web server logs

`web-review`, and `web_log` in the response policy.

| Log | Reading it | Evidence |
| --- | --- | --- |
| nginx and Apache `combined`, `common` | Works | [`test_web_attack.py`](../tests/test_web_attack.py) |
| Traefik in its CLF format | Works, read as `combined` | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| Apache `vhost_combined` | Reports a gap | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| nginx, Caddy and Traefik as JSON | Reports a gap | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| HAProxy HTTP, IIS W3C | Reports a gap | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| Any other format | Reports a gap when it is most of the log's end | The rule is about form, not a list of servers |

## Login logs

`auth-review`, `logins check`, and `auth_log` in the response policy.

| Log | Reading it | Evidence |
| --- | --- | --- |
| Classic syslog, ISO 8601 syslog, the systemd journal | Works for OpenSSH, sudo, PAM's local logins and account changes | [`test_auth_review.py`](../tests/test_auth_review.py) |
| RFC 5424 syslog, BusyBox syslog | Reports a gap | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| Dropbear, TinySSH, telnetd, vsftpd, ProFTPD, Pure-FTPd, xrdp, Cockpit | Reports a gap naming the service | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| Another login service | **Not named.** Its lines are syslog, so nothing shows that its logins were not read | None |

## Linux distributions

| Check | Debian, Ubuntu | Fedora 43 | openSUSE Leap 15.6 | Arch | Alpine |
| --- | --- | --- | --- | --- | --- |
| Package sources (`packages`) | Works | Works for dnf | Works for zypper ([test](../tests/test_package_managers.py)) | Works for pacman ([test](../tests/test_package_managers.py)) | Works for apk ([test](../tests/test_package_managers.py)) |
| Trusted certificates (`trust`) | Works | Works ([test](../tests/test_trust_store.py)) | Works ([test](../tests/test_trust_store.py)) | Works ([test](../tests/test_trust_store.py)) | A stock image gives no finding; an added root was not tested |
| Waiting updates (`vulns check`) | Works | dnf is read; not tried on a real cache here | Reports a gap | Reports a gap | Reports a gap |
| Packaged programs (`binaries`) | Works | Reports a gap | Reports a gap | Reports a gap | Reports a gap |

Package managers that `packages` does not read (XBPS, Portage, opkg, eopkg, urpmi, swupd, Nix and Guix) are named as a
gap, and so is a system where no package manager was recognized.

Hosted jobs run on Ubuntu 24.04, Windows and macOS. No hosted job runs on Fedora, openSUSE, Arch, Alpine or 64-bit ARM
Linux. For Windows and macOS see the [Windows field guide](windows-field-guide.md) and
[Mac readiness](macos-install-readiness.md); for the selected baselines, the [platform baseline](platform-baseline.md).

## Keep this page true

A change that reads a new system or format moves its row, with the test that shows it. A row says **Works** only when a
test in the repository plants something and finds it.
