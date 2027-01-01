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

Everything comes from local data; a check fetches and installs nothing:
* **Waiting security updates.**
  - On apt systems, from a simulated upgrade (`apt-get -s dist-upgrade`).
    It takes no lock and changes nothing. Security updates are those offered
    from a `-security` suite.
  - On dnf systems, from the cached update notices
    (`dnf --cacheonly updateinfo list --security`), with their severity.
    Both dnf 4 and dnf5 (`dnf` from Fedora 41 on) are read. dnf says nothing
    of an enabled source it has no cached list for; the check does.
  - On openSUSE, from zypper's cached patches, named by the installed packages
    they fix. zypper downloads a list it does not have even when told not to
    refresh, so it is asked only about sources with a cached list, and the
    others are named as a gap. Tumbleweed publishes no patches: see below.
  - On Arch and Alpine, from the lists `pacman` and `apk` already have.
    Neither says which updates fix a security flaw. When updates wait, the
    check names them and says that it **cannot tell**, and `security_updates` is
    `null`. No finding is made of it, and it is not a clean result.
  - When there are no lists at all, as on a new or trimmed-down machine, the
    package manager prints nothing, exactly as it does when nothing waits. The
    check reports that as a gap: it cannot tell. Earlier warnings stay open
    until a check with lists shows they are gone.
* **The exact CVEs, on Ubuntu.** Once [Ubuntu's security notices are kept
  here](#name-the-exact-cves), each installed version is compared with the
  version that has the fix.
* **The kernel.** A newer kernel in `/boot` than the one running, or a
  reboot the system asked for (`/run/reboot-required`), together with the
  packages that asked. Versions are compared up to the flavour name, so
  another flavour of the same version is not newer. Raspberry Pi OS, for
  example, installs `6.6.31+rpt-rpi-v8` and `6.6.31+rpt-rpi-2712` side by
  side. A Debian ABI number after the release name is part of the version:
  `6.1.0-0.deb11.49-amd64` is newer than `6.1.0-0.deb11.48-amd64`. Where the
  file in `/boot` has no version in its name, as on Arch and Alpine, the
  installed modules' folder gives it. A rebuild with the same version
  (`-arch1-1` to `-arch1-2`) is not seen as newer.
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
| `VULNERABLE_EXPOSED_SERVICE` | CRITICAL | A service that listens beyond this machine runs a program or library whose package has a security update waiting, from apt's lists or an Ubuntu notice |
| `EXPLOITED_CVE_PRESENT` | CRITICAL | An installed version has a CVE known to be exploited, and an Ubuntu notice gives the version with the fix |
| `KNOWN_CVES_PRESENT` | HIGH | Installed versions are older than the fix in an Ubuntu notice; the CVEs are named, the most urgent first |
| `FIX_NOT_RUNNING_EXPOSED` | HIGH | A service that listens beyond this machine still runs code an update replaced; restart it |
| `KERNEL_FIX_NOT_RUNNING` | HIGH | A newer kernel is installed than the one running, or a reboot was asked for |
| `SECURITY_UPDATES_PENDING` | HIGH | Security updates are waiting, listed by package |
| `FIX_NOT_RUNNING` | MEDIUM | Another program still runs code an update replaced |
| `PACKAGE_LISTS_STALE` | MEDIUM | The package lists are a week or more old, so newer fixes are not known here |
| `NOTICES_STALE` | MEDIUM | The newest kept Ubuntu notice is a week or more old, so newer CVEs are not known here |

A browser or desktop app runs as dozens of processes of one program. Those
that listen on the same addresses are one finding, even when each maps
different replaced libraries, because one restart of the program fixes them
all. Its `files` field joins every replaced file. Its subject is `program:PATH`, its
`processes` field gives how many there are, and its evidence lists their
process IDs (up to 64). A program that needs a restart in only one process
keeps its own `process:PID` finding. A process that listens beyond this
machine is never merged with its program's other processes.

An incident that attacked one of these services
[says so](incident-timeline.md#when-the-attacked-service-has-a-fix-waiting), as
context that decides nothing. For that, the report's `services` field lists each
process it saw listening beyond this machine, where, and whether its program
came from the package manager.

The report also gives the number of updates, the number of security
updates, the age of the lists in days, and the running and newest kernels.

## Proof of fix

A finding that disappears says only that the last look did not see it. So the
check follows each fix from the run that first saw it waiting, and ends it one
of three ways:

| Outcome | What it takes |
| --- | --- |
| **Fixed** | dpkg lists a version at or above the fix, every program that could still run the old code was looked at and none does, and a fix that needs a restart of the machine has had one |
| **Still present** | The old version is still installed, or the fix is installed while a program or the kernel still runs the old code |
| **Cannot tell** | Something needed to say either could not be read |

A fix that was installed but not restarted is therefore still present, and a
package list that merely stops offering an update proves nothing. The report's
`fixes` section gives each outcome with its reason, its CVEs and notices when
they are known, and what was seen `before` and `after`: versions, kernel,
programs and times. [`megalodon report`](security-report.md) and the HUD's Host
checks panel show the same.

It cannot tell, for example, when:

* a program that was already running when the fix was installed cannot be read.
  An ordinary account cannot read other accounts' programs, so run the check
  as root, or restart the machine;
* a program runs replaced code that no installed package lists any more;
* the package ships scripts (Python, Perl, Ruby, PHP, Node or Java) and an
  interpreter older than the fix still runs, because loaded scripts leave no
  trace that shows their version;
* the package was removed;
* the system does not use apt. Installed versions are not compared there, so a fix that
  leaves the list ends as cannot tell.

An update that was installed before any check saw it waiting, as unattended
upgrades do, is followed from the first check that sees old code still running.
One that was installed and restarted between two checks is never seen, and has
no entry. Ended fixes stay listed for 90 days.

The history is `~/.local/state/megalodon/fix-proof.json` (mode 600), one for
each account. It holds package names, versions, program and library paths and
times. It is sent nowhere. If it cannot be trusted, the check says so and starts
again from what waits now. "Fixed" speaks of this package on this machine: not
of copies in containers, snaps or `/opt`, and not of whether the flaw was used
before.

## Name the exact CVEs

apt says that a security update waits, not what it fixes. Canonical publishes
every [Ubuntu Security Notice](https://ubuntu.com/security/notices) as
[OSV data](https://documentation.ubuntu.com/security/security-updates/osv/):
for each release, the source package, the version with the fix and the CVEs it
covers. Keep them once, and `vulns check` compares them with dpkg's own list,
offline:

```bash
sudo megalodon vulns notices update             # one archive, about 70 MB
sudo megalodon vulns notices import osv-all.tar.xz   # or a copy you saved
sudo megalodon vulns notices status
sudo megalodon vulns check
```

Use the same account for all of them: each account keeps its own copy, in
`~/.local/share/megalodon/ubuntu-notices/`. Only this machine's release is
kept, well under 1 MB for 24.04. Canonical's archive can run a day or two
behind its newest notices, so a very recent fix can appear late. `update` asks only for
`https://security-metadata.canonical.com/osv/osv-all.tar.xz`, sends nothing
about this machine, and runs only when you run it. `import` also reads the
`osv/usn` folder of a checkout of
[Canonical's repository](https://github.com/canonical/ubuntu-security-notices).
An archive that is cut short, damaged or not in the documented shape is refused
whole, and an older one never replaces a newer one.

The report's `cves` section lists, for each source package that is behind:
the installed version, the version with the fix, the notices, and each CVE.
The order is:

1. **Exploited:** in the CISA KEV catalogue, or marked `active` in CISA's SSVC
   decision.
2. **Public proof of concept:** SSVC `poc`.
3. **Likelihood:** the [EPSS](epss.md) score, then Ubuntu's own priority.

Those come from copies already kept here: the INTEL library for KEV,
[CVE records](cve-records.md) for SSVC, and EPSS scores. `null` means it is not
known here, never that the answer is no. The `evidence` field says what each
rests on. To fill them in for the CVEs found:

```bash
sudo megalodon vulns notices evidence    # their CVE records, up to 200 a run
sudo megalodon epss update               # today's scores
```

`evidence` asks GitHub for one public record per CVE, so that server can see
which CVEs were asked about. `vulns check` never does this by itself.

`pro_only` lists fixes that Canonical ships only through Ubuntu Pro. They are
shown but raise no finding, because an ordinary upgrade cannot install them.
`unmatched` lists installed source packages that no notice names. Those are
unknown, not safe.

Kernels are installed side by side. Ones older than the running kernel, and
ones a newer installed kernel replaces, are not counted. A fixed kernel that is
installed but not booted is `KERNEL_FIX_NOT_RUNNING`.

When a security notice names CVE IDs, [`megalodon epss lookup --from`](epss.md)
ranks them by FIRST's estimate of how likely each is to be exploited. That
ranking does not say whether a flaw is present or reachable here.

## On a Mac

`megalodon vulns check` reads Linux package managers. On a Mac it checks nothing, says so and exits 2. It used to
report no findings there, which looked like a pass.

Use `megalodon vulns mac` instead. It reads the macOS and Safari versions and says, for each Safari flaw in its own
short list, whether Apple's fix is installed, missing or not known. It knows those flaws and no others.
[Check for known Safari flaws](macos-install-readiness.md#check-for-known-safari-flaws) has the list, the exit
codes and how to add a flaw.

## Limits

* **The lists are only as new as the last refresh.** Run `apt update`,
  `dnf makecache`, `zypper refresh` or `apk update` regularly, for example from unattended upgrades. The check
  says how old the lists are, and flags lists older than a week.
* **Packages only.** Software installed outside the package manager, such as
  language packages, containers, `/usr/local` and `/opt`, is not matched. Use
  each ecosystem's own audit, such as `pip-audit` or `npm audit`, and scan
  container images separately.
* **Exposure is per process,** matched to its own program and loaded
  libraries. A flaw in a helper the service starts later is not linked.
* **CVE numbers need Ubuntu and its kept notices.** Without them the `cves`
  section says `unknown` and why. On Debian the security suite decides what
  counts as a security fix; on dnf and zypper systems the advisory ID and severity are
  given.
* **A notice is about a version.** It does not say the flaw can be reached
  here. It is also only as complete as Canonical's data: a flaw with no fix
  yet has no notice, and FIPS, real-time and other special Ubuntu Pro streams
  are not compared.
* **Snaps are not matched.** Ubuntu's notices cover the `.deb` packages.
