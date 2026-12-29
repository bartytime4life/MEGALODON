# Supported systems and log coverage

A result applies only to the named check and input. “Works” means the linked synthetic regression passed. It does not qualify an installed machine. “Partial” means some inputs are supported. “Reports a gap” means the reader warns about incomplete coverage. “Not tested” leaves the outcome unknown.

| System or input | Check | Result | Evidence or missing gate |
| --- | --- | --- | --- |
| Linux, combined server access records | Web review | Works | [Combined log controls](../tests/test_web_scan.py) |
| Linux, OpenSSH classic syslog | Login review | Works | [OpenSSH controls](../tests/test_auth_review.py) |
| Caddy JSON, IIS or virtual-host prefix | Web review | Reports a gap | [Unread majority](../tests/test_log_coverage.py) |
| RFC 5424 SSH or Dropbear | Login review | Reports a gap | [Apparent login outcomes](../tests/test_log_coverage.py) |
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
