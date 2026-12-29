# Supported systems

Which checks read which systems and logs. A check that cannot read something should say so in its result. This page
lists where that was tested, where it was not, and where the answer is known to be wrong today.

**Basis** · First measured on December 28, 2026, against
[`main@6ed19740`](https://github.com/bartytime4life/MEGALODON/tree/6ed19740), in stock container images without a network
and with made-up logs. Read again on December 29 against
[`main@3cf3ba68`](https://github.com/bartytime4life/MEGALODON/tree/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc). No row is a result from an owner's machine.

| Word | Means |
| --- | --- |
| **Works** | A test in this repository reads this format or system and finds what was planted |
| **Reports a gap** | Not read, and the result says so |
| **Wrong today** | The result misleads: it is empty where nothing was read, or it reports what is ordinary |
| **Not tested** | Nothing is known |

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/systems-and-logs-narrow.svg">
  <img src="../assets/docs/features/systems-and-logs.svg" alt="Web server logs, login logs and five Linux families. Most formats work. Logs that cannot be read are reported, except a login service that is not listed. A few Linux results are not known." width="1200">
</picture>

*Drawn from the tables below by `tools/render_feature_guide.py`. If a row changes, the picture must be drawn again.*

## Web server logs

`web-review`, and `web_log` in the response policy.

| Log | Reading it | Evidence |
| --- | --- | --- |
| nginx and Apache `combined`, `common` | Works | [`test_web_attack.py`](../tests/test_web_attack.py) |
| Apache `vhost_combined` | Works | [`test_log_formats.py`](../tests/test_log_formats.py) |
| Caddy JSON | Works. Shapes checked against Caddy 2.11 | [`test_log_formats.py`](../tests/test_log_formats.py) |
| nginx as JSON, with [nginx's own names](host-tripwires.md#other-web-server-formats) | Works. Checked against nginx 1.31 | [`test_log_formats.py`](../tests/test_log_formats.py) |
| nginx as JSON with names the owner made up | Reports a gap | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| Traefik JSON | Works. Checked against Traefik 3.8 | [`test_log_formats.py`](../tests/test_log_formats.py) |
| Traefik in its CLF format | Works, read as `combined`, but the address can be one the visitor sent. [Prefer JSON](host-tripwires.md#other-web-server-formats) | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| HAProxy with `option httplog` | Works. Checked against HAProxy 3.4 | [`test_log_formats.py`](../tests/test_log_formats.py) |
| HAProxy's default and TCP logs | Reports a gap: they hold no request | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| IIS W3C | Works on lines made from Microsoft's description. No IIS server was run | [`test_log_formats.py`](../tests/test_log_formats.py) |
| IIS W3C without its `#Fields:` line or without `c-ip` | Reports a gap | [`test_log_formats.py`](../tests/test_log_formats.py) |
| Caddy or Traefik JSON set up to leave out the request method or the page | Reports a gap | [`test_log_formats.py`](../tests/test_log_formats.py) |
| Any other format | Reports a gap when it is most of the log's end | The rule is about form, not a list of servers |

## Login logs

`auth-review`, `logins check`, and `auth_log` in the response policy.

| Log | Reading it | Evidence |
| --- | --- | --- |
| Classic syslog, ISO 8601 syslog, the systemd journal | Works for OpenSSH, sudo, PAM's local logins and account changes | [`test_auth_review.py`](../tests/test_auth_review.py) |
| RFC 5424 syslog, BusyBox syslog | Works, for the same services | [`test_log_formats.py`](../tests/test_log_formats.py) |
| Dropbear | Works for logins, refusals and unknown names. Messages checked against Dropbear 2026.95 | [`test_log_formats.py`](../tests/test_log_formats.py) |
| OpenWrt's `logread` output | Reports a gap | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| TinySSH, telnetd, vsftpd, ProFTPD, Pure-FTPd, xrdp, Cockpit | Reports a gap naming the service | [`test_log_not_understood.py`](../tests/test_log_not_understood.py) |
| Another login service | **Not named.** Its lines are syslog, so nothing shows that its logins were not read | None |

## Linux distributions

| Check | Debian, Ubuntu | Fedora 43 | openSUSE Leap 15.6 | Arch | Alpine |
| --- | --- | --- | --- | --- | --- |
| Package sources (`packages`) | Works | Works for dnf | Works for zypper ([test](../tests/test_package_managers.py)) | Works for pacman ([test](../tests/test_package_managers.py)) | Works for apk ([test](../tests/test_package_managers.py)) |
| Trusted certificates (`trust`) | Works | Works ([test](../tests/test_trust_store.py)) | Works ([test](../tests/test_trust_store.py)) | Works ([test](../tests/test_trust_store.py)) | A stock image gives no finding; an added root was not tested |
| Waiting updates (`vulns check`) | Works | Works, tried with dnf5 and a made-up source ([test](../tests/test_cached_updates.py)) | Works for patches ([test](../tests/test_cached_updates.py)); Tumbleweed cannot tell | Lists what waits, cannot tell what is security ([test](../tests/test_cached_updates.py)) | Lists what waits, cannot tell what is security ([test](../tests/test_cached_updates.py)) |
| Packaged programs (`binaries`) | Works | Works ([test](../tests/test_package_files.py)) | Works ([test](../tests/test_package_files.py)) | Works ([test](../tests/test_package_files.py)) | Works, except for BusyBox's links ([limits](binary-integrity.md#limits), [test](../tests/test_package_files.py)) |
| `ancestry` in `drill` | Works | Passed in a container, no kept test | Passed in a container, no kept test | Not tested | Works ([test](../tests/test_drill.py)) |
| Installed packages as a file (`packages inventory`) | Works ([test](../tests/test_package_inventory.py)) | Works ([test](../tests/test_package_inventory.py)) | Works, the same RPM reader ([test](../tests/test_package_inventory.py)) | Works ([test](../tests/test_package_inventory.py)) | Works ([test](../tests/test_package_inventory.py)) |

Package managers that `packages` does not read (XBPS, Portage, opkg, eopkg, urpmi, swupd, Nix and Guix) are named as a
gap, and so is a system where no package manager was recognized.

The [weekly job](../.github/workflows/distribution-checks.yml) runs `binaries`, `packages`, `trust`, `vulns` and the
inventory in stock Fedora, openSUSE, Arch and Alpine images without a network. Then it damages the container and needs
`binaries` and `packages` to find it. It also runs Fedora, Alpine and the test suite on 64-bit ARM. All seven
jobs passed in the [first run on GitHub](https://github.com/bartytime4life/MEGALODON/actions/runs/52557666957), started
by hand on December 29, 2026 at `966d47c0`. It is not a required check. To run one image yourself, with Docker: `tools/run_distribution_checks.sh fedora`.

Every other hosted job runs on Ubuntu 24.04, Windows or macOS. For Windows and macOS see the [Windows field guide](windows-field-guide.md) and
[Mac readiness](macos-install-readiness.md); for the selected baselines, the [platform baseline](platform-baseline.md).

## Files for other programs

| File | Standard | Read by another program | Evidence |
| --- | --- | --- | --- |
| [`siem export --format ecs`](siem-export.md) | ECS 9.5.0 | Yes: Elasticsearch 9.2.3, with Elastic's own field templates | [`test_siem_command.py`](../tests/test_siem_command.py) |
| [`siem export --format ocsf`](siem-export.md) | OCSF 1.9.0 | No. Schema-checked only | [`test_siem_command.py`](../tests/test_siem_command.py) |
| [`packages inventory`](package-inventory.md) | CycloneDX 1.7 | Yes: `cyclonedx-python-lib` 11.14.0 | [`test_package_inventory.py`](../tests/test_package_inventory.py) |

## Keep this page true

A change that reads a new system or format moves its row, with the test that shows it. A row says **Works** only when a
test in the repository plants something and finds it.
