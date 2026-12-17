# Known-vulnerable software

Most break-ins use a flaw that already has a fix the machine has not taken.
The fix is published, and often already downloaded, but not installed, not
restarted, or not booted. `megalodon vulns check` lists the fixes that are
waiting, and shows first the ones that matter most: services anyone can
reach, running code with a known flaw (ATT&CK T1190, T1210, T1068).

```bash
sudo megalodon vulns check
```

It exits 1 on findings and sends them to the
[off-machine alerts](off-machine-alerts.md) with `--alert`. The
[scheduler](scheduling.md) runs it daily at 06:41.

## What it reads

Everything comes from the package manager's own local data; nothing is
fetched or installed:
* **Waiting security updates.**
  - On apt systems, from a simulated upgrade (`apt-get -s dist-upgrade`).
    It takes no lock and changes nothing. Security updates are those offered
    from a `-security` suite.
  - On dnf systems, from the cached update notices
    (`dnf --cacheonly updateinfo list --security`), with their severity.
    Both dnf 4 and dnf5 (`dnf` from Fedora 41 on) are read.
* **The kernel.** A newer kernel in `/boot` than the one running, or a
  reboot the system asked for (`/run/reboot-required`), together with the
  packages that asked. Versions are compared up to the flavour name, so
  another flavour of the same version is not newer. Raspberry Pi OS, for
  example, installs `6.6.31+rpt-rpi-v8` and `6.6.31+rpt-rpi-2712` side by
  side. A Debian ABI number after the release name is part of the version:
  `6.1.0-0.deb11.49-amd64` is newer than `6.1.0-0.deb11.48-amd64`.
* **Code still running after an update.** Programs that still map a program
  or library from the system folders which an update has since replaced on
  disk. The fix is installed but not in effect for them until they restart. Replaced data files,
  such as the locale archive, are not counted.
* **What is exposed.** Each process's program and libraries are matched to
  packages through dpkg's file lists, including on merged-`/usr` systems.
  On a machine with more than one architecture, a package is matched by its
  architecture too: a fix waiting for `libssl3:i386` does not mark a service
  that loads the amd64 library. Its sockets show whether it listens beyond
  loopback. A program that binds 127.0.0.1 through an IPv6 socket, as Java
  does, is listed as `::ffff:127.0.0.1`: that is loopback too.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `VULNERABLE_EXPOSED_SERVICE` | CRITICAL | A service that listens beyond this machine runs a program or library whose package has a security update waiting |
| `FIX_NOT_RUNNING_EXPOSED` | HIGH | A service that listens beyond this machine still runs code an update replaced; restart it |
| `KERNEL_FIX_NOT_RUNNING` | HIGH | A newer kernel is installed than the one running, or a reboot was asked for |
| `SECURITY_UPDATES_PENDING` | HIGH | Security updates are waiting, listed by package |
| `FIX_NOT_RUNNING` | MEDIUM | Another program still runs code an update replaced |
| `PACKAGE_LISTS_STALE` | MEDIUM | The package lists are a week or more old, so newer fixes are not known here |

A browser or desktop app runs as dozens of processes of one program. Those
that listen on the same addresses are one finding, even when each maps
different replaced libraries, because one restart of the program fixes them
all. Its `files` field joins every replaced file. Its subject is `program:PATH`, its
`processes` field gives how many there are, and its evidence lists their
process IDs (up to 64). A program that needs a restart in only one process
keeps its own `process:PID` finding. A process that listens beyond this
machine is never merged with its program's other processes.

The report also gives the number of updates, the number of security
updates, the age of the lists in days, and the running and newest kernels.

When a security notice names CVE IDs, [`megalodon epss lookup --from`](epss.md)
ranks them by FIRST's estimate of how likely each is to be exploited. That
ranking does not say whether a flaw is present or reachable here.

## Limits

* **The lists are only as new as the last refresh.** Run `apt update` or
  `dnf makecache` regularly, for example from unattended upgrades. The check
  says how old the lists are, and flags lists older than a week.
* **Packages only.** Software installed outside the package manager, such as
  language packages, containers, `/usr/local` and `/opt`, is not matched. Use
  each ecosystem's own audit, such as `pip-audit` or `npm audit`, and scan
  container images separately.
* **Exposure is per process,** matched to its own program and loaded
  libraries. A flaw in a helper the service starts later is not linked.
* **No CVE numbers on apt systems.** The distribution's security suite
  decides what counts as a security fix. On dnf systems the advisory ID and
  severity are given.
