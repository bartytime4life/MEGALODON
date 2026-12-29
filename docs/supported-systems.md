# Supported systems and log coverage

A result applies only to the named check and input. “Works” means the linked synthetic regression passed. It does not qualify an installed machine. “Partial” means some inputs are supported. “Reports a gap” means the reader warns about incomplete coverage. “Not tested” leaves the outcome unknown.

| System or input | Check | Result | Evidence or missing gate |
| --- | --- | --- | --- |
| Linux, combined server access records | Web review | Works | [Combined log controls](../tests/test_web_scan.py) |
| Linux, OpenSSH classic syslog | Login review | Works | [OpenSSH controls](../tests/test_auth_review.py) |
| Caddy, nginx and Traefik JSON, IIS, HAProxy or virtual-host prefix | Web review | Partial | [Unread majority](../tests/test_log_coverage.py) |
| RFC 5424 SSH or Dropbear | Login review | Partial | [Apparent login outcomes](../tests/test_log_coverage.py) |
| Debian and Ubuntu | APT source baseline | Works | [File-tree fixtures](../tests/test_package_sources.py) |
| Fedora | DNF source baseline | Works | [DNF fixtures](../tests/test_package_sources.py) |
| Fedora | Packaged certificate inventory | Not tested | Native distribution comparison outstanding |
| Arch | Pacman source baseline | Not tested | No native qualification |
| Arch | Packaged certificate inventory | Not tested | No native qualification |
| openSUSE | Zypper source baseline | Not tested | No native qualification |
| openSUSE | Packaged certificate inventory | Not tested | No native qualification |
| Alpine | APK source baseline | Not tested | No native qualification |
| Linux ARM64 | Installation and review | Not tested | Runner qualification outstanding |

## Reading a log gap

A strict majority of unread nonblank web records triggers a warning. For login logs the denominator is apparent SSH login outcomes, excluding routine service notices. One unread among ten and an even split stay quiet. Two unread among three warn. This heuristic cannot identify every service or format. Empty files do not establish activity or safety. Inspect individual input counters even when no warning appears.

For a warning, check which file the service writes, its timestamp convention and format. Keep the original locally. Supply supported records for another review. Findings from readable lines remain visible. A warning changes neither the exit code nor response authority.

## Additional layouts

The JSON report lists recognized formats. The login header and service counters can overlap. All examples use synthetic records in [the format tests](../tests/test_log_coverage.py).

* Apache vhost combined adds a host and port before the peer. HAProxy HTTP requires an explicit numeric UTC offset in the bracketed date. A zone-free local timestamp remains unread.
* Caddy uses ts, status and request.remote_ip, method and uri. Traefik uses StartUTC, ClientHost, RequestMethod, RequestPath and DownstreamStatus.
* nginx JSON requires time_iso8601, remote_addr, request_method, request_uri and status. Use an explicit time zone. Custom aliases and forwarded headers cannot substitute for these fields.
* IIS W3C needs a #Fields directive with date, time, c-ip, cs-method, cs-uri-stem and sc-status. The separate query column is ignored.
* RFC 5424 support covers version 1 SSH messages with NIL structured data. Dropbear support covers bad password attempts with a peer and port. Other outcomes need separate qualification.

## Pending companion changes

In #1811 the Arch, openSUSE and Alpine source checks report a gap on recognized manager markers. In #1812 Fedora, openSUSE and Arch certificate attribution has partial coverage for PEM-bearing package catalogs and local anchors. These are independent synthetic results pending integration. No stock image or physical system is qualified by those tests.
