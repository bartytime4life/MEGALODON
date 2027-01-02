# Changelog

What changed on `main`, newest first, in plain words. Each entry says what you can now do or what now works, and links the pull request and the guide.

- **Nothing here is a finished release.** Headings are dates and commits. Version 0.2.0 is still a [proposed source version](docs/release-notes-v0.2.0.md). [What the version number means](docs/current-state.md).
- **"Works" means tested with made-up data** unless an entry says otherwise. Most changes have not been proven on a real person's computer yet. Each guide says what is still unproven.
- **Your copy may be older.** The setup commands in the [README](README.md) install the January 2 source (`1893b45e`), which includes changes through the cutoff below. A copy installed before then does not. [Find out which copy you have](docs/updating.md).

Covers `main` through commit `1893b45e8fd0aaeadbbe2653376cd6bbd74c514f`.

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/features/what-changed-narrow.svg">
  <img src="assets/docs/features/what-changed.svg" alt="Twelve days of changes, December 22 to January 2. 131 merged changes, told as 73 things added, 27 changed, 36 fixed, 2 for security and 26 for docs and tests." width="1200">
</picture>

*Counted from this page by `tools/render_feature_guide.py`, through the cutoff above.*

The line above the picture is the cutoff. From December 22 to the cutoff, 131 changes were merged and every one is listed below. To see what has merged since, run `python tools/changelog_gap.py`. Days are in UTC.

## Newer than the cutoff

- **A theft split between two programs is seen.** When one program reads a saved login and another one sends, as in `cat key | curl`, MEGALODON now joins them and reports it. It joins only programs in one pipeline, or one that started the other, within ten minutes, never for sharing a terminal. With real programs and made-up logins, 105 of 106 such thefts were joined and none of 68 runs of ordinary work was. A backup of your home folder to another computer is reported until you allow it. Two ways around it are known and listed. [#1899] · [One program reads, another sends](docs/credential-watch.md#one-program-reads-another-sends)
- **The setup commands install the January 2 source.** They used to install the source from December 31. New installs now get the changes through the cutoff below, with the checkup, the list of who can become root and the map. It is still a source version, not a release. [#1895] · [What was checked](docs/release-notes-v0.2.0.md#evidence-behind-the-january-2-setup-pin)
- **Asking for findings twice in a row works.** The app answered a read a moment before it noted that the read was finished. A very quick second request could be told that one was still running. It now notes it first. [#1895] · [How the dashboard runs](docs/dashboard-operations.md)
- **Read trap records from a saved GoDaddy log.** `megalodon trap read` finds them in the JSON or text GoDaddy's Node.js Hosting gives you, where `web-review` found none. It says when pages or days are missing, and keeps nothing else from the log. Tested with made-up logs in the documented form, not on a real one. [#1893] · [Guide](docs/trap-trail.md)
- **Find out what an ARTEX proof file holds, safely.** ARTEX 0.7.3 saves the requests that showed a flaw and can repeat them later. `megalodon-evaluate artex-triage` now reads that file, its ZIP or a saved result: which finding, whether the proof is complete, how many requests could change data, and what the result means. "No longer works" is not called fixed. It runs nothing, sends nothing and unpacks nothing to disk. Store such a file like a password. [#1894] · [Proof files and replay results](docs/artex-findings-triage.md#proof-files-and-replay-results)
- **The logins thieves look for now are watched too.** The credential watch covers the logins of Claude Code, Codex, Gemini CLI and Copilot CLI, KeePass, `pass` and Bitwarden, Slack and Signal, Vault, rclone, Cargo, Podman, Solana and WireGuard, and saved Wi-Fi passwords, which Ubuntu 24.04 keeps in a different place. Each app stays silent with its own file. `.env` files and the Hugging Face token are left out on purpose. `megalodon secrets reach` lists these logins too, in the order to replace them. Tested with made-up logins in a container. [#1892] · [What is watched](docs/credential-watch.md#what-is-watched-and-who-may-read-it)
- **The release software list says who made each part.** It now names the producer of all 11 listed parts, the MEGALODON project as the author of the list, and that it was made after the build. That is 11 of the 17 fields CISA asks for, up from 8. It is still unsigned and says so. Packets made before this still verify. [#1897] · [What is present and what is not](docs/cisa-open-source-alignment.md)
- **A whole day of Zeek logs fits in one import.** It now takes up to 100,000 flows instead of 10,000, reads zipped files and several files at once, and names the stretches that no file covers. A computer that looks up names all day is one finding, and too many findings no longer throw the day away: it keeps a selection and says how many it left out. It still looks for a few simple patterns, not the 32 detection rules. Tested with made-up days only. [#1890] · [A whole day of Zeek logs](docs/offline-analysis.md#a-whole-day-of-zeek-logs)

<details>
<summary>What the combined pull request carried</summary>

- [#1896] carried [#1892] to [#1895].

</details>

## January 2, 2027 · through `1893b45e` · 9 merges

### Added

- **One command checks the computer and writes one page that is safe to send.** `megalodon checkup --with-administrator` runs ten read-only checks and prints a page of counts and rule names, with no account, address or folder in it. Everything else stays in a file only you can open. Tested with made-up data, not on a real person's computer. [#1882] · [Read the checkup guide](docs/checkup.md)
- **Calls home to ARTEX are named.** When a device here looks up a name of the form ARTEX 0.7.3 waits at, on any server, that is now `OAST_CALLBACK`, HIGH. An address of that form sent to your web site is a MEDIUM attempt, which blocks nobody. Within ten minutes of each other, the timeline says "an attempt, then a call home". The code and the attacker's server are never kept. Lookups are checked only with DNS names turned on, which stay off by default. [#1881] · [What it sees and misses](docs/host-tripwires.md#an-address-to-call-home-at)
- **One page to follow if you think someone broke in.** Save the evidence, cut off the network, find every way back in, remove them together, replace the secrets and watch for 30 days, each with its command, and what MEGALODON cannot check for you. A HIGH or CRITICAL incident shows the same steps. `megalodon drill --stories` now rehearses a break-in, a block and a return two hours later with made-up files. [#1888] · [If you think someone broke in](docs/after-a-break-in.md)
- **An incident shows how fast a service account started programs.** With the command log on, `megalodon timeline show` gives the busiest ten minutes around an incident and the log lines to read. It is a count and not an alert: measured against real monitoring, builds and a web page, no single limit told an attack from ordinary work, so no rule was added. [#1887] · [How fast is an attack?](docs/command-log.md#how-fast-is-an-attack)
- **Look for names published from real break-ins.** `megalodon timeline names` looks for names such as `zz4470`, and two web clients that name themselves, in recent files, accounts, startup entries, SSH key comments, the command log and web logs. They are listed in the order of their number, and it says when the times disagree. A name is a clue: it has no severity and blocks nothing. `i386` and its like stay quiet, and a name such as `i6084` is shown only beside an incident. Tested with made-up names. [#1886] · [Names published from real break-ins](docs/incident-timeline.md#names-published-from-real-break-ins)
- **After a break-in, list which secrets to replace.** `megalodon secrets reach --account www-data`, `--service` or `--incident` lists the secrets that account could read, in the order to replace them, with what to do beyond changing each one. It includes files nobody else can read, which `secrets scan` rightly leaves out. No value is shown, and an empty list is never called safe. Tested with made-up files. [#1885] · [What to replace](docs/exposed-secrets.md#after-a-break-in-what-to-replace)
- **See when an attacker may have come back.** An incident now says when it shares a file, program or startup entry with one from the last 30 days, or when something taken away is reported again. An address alone is called a weak link. Several new startup entries found in one check are listed together. Incidents are linked, never merged, and blocking decides as before. Tested with made-up records. [#1880] · [Did it come back](docs/incident-timeline.md#did-it-come-back)
- **Find out whether your own trap looks fake.** ARTEX 0.7.3 compares a guessed page with the rest of a site and skips it when it looks like a trap. Record your site, name your traps with `web-exposure --trap` or `--trail`, and it says which headers give one away, or which two traps share a text. It reads the recording and sends nothing. [#1879] · [Does your own trap look fake?](docs/web-exposure.md#does-your-own-trap-look-fake---trap)
- **One picture shows the way from your network to root.** In the HUD under Findings, and on the web page of the report, a map goes from network to firewall, port, program, account and root, with the ways to close first at the top. The same facts are in a table beside it. It is drawn from saved results and opens nothing. A missing or old result is a gap with its age. Where root runs the checks, `sudo megalodon report --format html --output report.html` draws it. [#1876] · [Guide](docs/ways-in.md)
- **The report starts with what is new since you last looked.** It lists new findings, sign-ins that did not fit, programs that started listening, new ways to root, new keys and changed firewall answers. Run `megalodon report --looked` when you have read it. Nothing else moves the mark. What is gone is "not seen again", and a check that did not run is "not checked". [#1874] · [Since you last looked](docs/security-report.md#since-you-last-looked)
- **The Windows app can read two Windows logs for signs of password theft.** It shows when Chrome refused to hand over its key, and scheduled tasks that were deleted within a minute. The second needs protection set up again and one Windows setting that you turn on yourself. Off until you choose it, and not yet tried on a real PC. [#1875] · [How to turn it on](windows/WINDOWS-MONITOR.md#read-two-windows-logs-for-signs-of-password-theft)

### Changed

- **A trusted tool is trusted only with its own login.** `curl` could send your AWS keys out without a word, because every cloud tool was trusted with every cloud login. Each file now has its own readers, and `scp` or `sftp` copying an SSH key is reported too. On made-up cases, 12 of 14 such thefts are now seen, up from none, and two false alarms are gone. A tool sending its own login is still missed. [#1889] · [Who may read what](docs/credential-watch.md#what-is-watched-and-who-may-read-it)

### Fixed

- **The trap trail's hidden link stays hidden on stricter sites.** A site that refuses inline styles showed the link to everybody. New kits hide it in two ways. A kit made before January 2 needs the word `hidden` added to its link. [#1883] · [Guide](docs/trap-trail.md)
- **Stopping a backup or restore never hides a new file.** Pressing Ctrl+C in the instant after the file was created could report that no file had been made. The receipt now says that an incomplete file was left. [#1878] · [Read the contract](docs/sqlite-recovery-contract.md)
- **Findings files from ARTEX 0.7.3 open again.** That version added four columns to its CSV, and MEGALODON refused the file. Both layouts now work. A CWE in its own column helps choose the advice, and a CVSS score is shown as what the report says, without changing the order. [#1877] · [Which files it reads](docs/artex-findings-triage.md)
- **The key list says less where it cannot know.** A `.pub` file beside an older private key no longer counts as its other half unless it is, a `Match` block that can hide a sign-in makes the last use not known, a shared key you accepted is raised again when its options change, and a signing key file named with `~` is read. [#1874] · [Read the key guide](docs/login-keys.md)

### Docs and tests

- **The required test check has room again.** The tests now run four groups at a time in the same check, which still fails if any test fails, is lost or does not run. They had grown to fill almost all of its 20 minutes. [#1878] · [Read the testing guide](CONTRIBUTING.md)
- **Pictures for the newest security guides.** The map from your network to root, password theft, and the five firewall answers each have a picture with made-up data. The current state page now runs to January 2. [#1884] · [How they were made](assets/docs/README.md#root-access-and-password-theft-pictures)

<details>
<summary>What the combined pull requests carried</summary>

- [#1891] carried [#1881], [#1882] and [#1884] to [#1889].

</details>

## January 1, 2027 · through `b22affa2` · 14 merges

### Added

- **The Windows app can look for what a password stealer leaves behind.** Turn it on in Setup. It checks the startup entries and Discord's folder, names what it could not read and removes nothing. Off until you choose it. Tested with made-up data, not yet on a real PC. [#1873] · [What it looks for](windows/WINDOWS-MONITOR.md#check-for-password-stealer-leftovers) · [Plan for Windows logs](docs/windows-log-plan.md)
- **See whether a local AI refuses ordinary defense questions.** Three models answered 20 made-up questions three times each. Without MEGALODON's lessons one answer in 180 was a refusal, with them 12 were, all from the two smaller models. The guide now suggests `qwen2.5:7b` for open questions, and the lessons did not change. Every saved answer is kept, and a small tool repeats the check. [#1867] · [Results](docs/guardian-advice.md#do-the-models-refuse-ordinary-defense-questions)
- **See which SSH keys open this computer.** `megalodon keys check` lists every key that can sign in, for each account, with its limits and its last sign-in in the logs. It raises keys that open root or several accounts, and private keys with no passphrase. A key with no sign-in is "not seen used since" the date the logs start, never "unused". It removes nothing. [#1866] · [Keys that open this computer](docs/login-keys.md)
- **See whether a firewall is in front of an open port.** `listeners`, `doors` and `exposure rank` now say for each port whether this computer's own firewall blocks it, allows it, or lets only some addresses in. Docker's published ports are followed on their own path, past `ufw`. When the rules are too complicated it says "not known". It needs root, and it changes no rule and no severity. [#1863] · [Is a firewall in front of it](docs/firewall-view.md)
- **One button builds the release evidence for one commit.** The owner starts a GitHub workflow by hand. It builds both packages, runs the nine release checks and keeps the results, logs, notices and software list together. If a check fails, the result is marked incomplete. It makes no release. [#1861] · [How to run it](docs/ubuntu-release-evidence.md#build-the-whole-packet-by-hand-on-github)
- **See who can become root, and why.** `megalodon access check` lists every sudo rule and group that gives root, with its file and line. It raises accounts with no password, and rules that look narrow but hand over everything. It runs every hour once root's schedule is installed again, and it changes nothing. [#1859] · [Who can become root](docs/root-access.md)
- **Ten more rules can be scored for accuracy.** A new set of 62 made-up cases covers slow password guessing, suspicious names, connections with no server name, skipped resolvers, and fake gateways and address servers. Each rule has known misses and false alarms listed beside its hits. No rule changed. [#1851] · [Results](docs/detector-accuracy-receipts.md#the-bundled-name-and-network-result)
- **See which findings are waiting for review.** In Setup, compare saved packet alerts with linked incidents, then try a fictional alert through a restart and a gap. Guardian gives fixed advice without a model. [#1855] · [Check my defenses](docs/operator-guide.md#check-my-defenses)
- **Review a saved ARTEX report.** Compare two urgent findings, check what “Fixed” means and see when local evidence is missing. [#1853] · [Five-minute exercise](docs/artex-findings-triage.md#review-evidence-side-by-side)
- **A program that reads your passwords and then sends something gets its own alert.** The credential and egress watches now share what they see, also for programs you already let connect out. It saves evidence and notifies you, and never pauses or blocks anything. A response policy you already have needs one playbook added. Tested on 25 made-up cases. [#1862] · [How it works and what it misses](docs/credential-watch.md#read-then-sent)
- **A Mac tells you whether two known Safari flaws are fixed.** **Check Safari fixes** in the Mac setup view, or `megalodon vulns mac`, reads the macOS and Safari versions and answers fix installed, fix missing or not known for the two flaws behind the d0wnp0ur attacks on iPhones. On macOS 26 and 15 the Safari version decides. It cannot tell whether the Mac was already attacked. Tested with made-up versions. `megalodon vulns check` on a Mac now sends you there instead of passing with Linux advice. [#1871] · [Check for known Safari flaws](docs/macos-install-readiness.md#check-for-known-safari-flaws)

### Changed

- **The terminal hides account and detail fields in findings.** The [root access check](docs/root-access.md) retains those fields in its local report for review. [#1865]
- **Three rules miss less, and two of them cost you something.** If you listed your DHCP servers, a reply that only pretends to come from one is now reported, and so is a DHCP relay until you add its address. If you listed your IPv6 routers, a copy of your router with other hardware is reported, and so is a real router swap, once. Names of Burp's callback services are recognized. [#1854] · [Before and after](docs/detector-accuracy-receipts.md#three-rule-changes-before-and-after)
- **Live PC explains when counters are unavailable.** The standalone dashboard skips repeated reads when there is no collector. The local HUD keeps its normal refresh rate. [#1847] · [Live PC resources](docs/live-pc-telemetry.md)
- **Retry a stalled Mac software check after five seconds.** Late replies can no longer replace your new receipt. [#1846] · [Recover a Mac receipt](docs/macos-install-readiness.md)
- **More saved logins are watched on Linux.** A Firefox profile made by version 147 or later was not covered, because Firefox moved its folder and now keeps passwords in a new file. Both are watched now, and so are FileZilla, Discord, Telegram, Thunderbird, ten crypto wallet extensions and Flatpak browsers. Tested with made-up files. [#1856] · [What is watched](docs/credential-watch.md#what-is-watched-and-who-may-read-it)

### Fixed

- **Missing interface readings stay visible.** [Live PC resources](docs/live-pc-telemetry.md) distinguishes incomplete intervals from quiet adapters and waits for comparable samples after a gap. [#1870]
- **The root list sees `sudoedit` rules with a star.** `sudoedit /etc/*` lets an account edit the password file, and so become root, but was listed as one harmless command. Such rules are now raised, and so is a rule that names the password file second. A rule for a harmless folder, such as `/etc/nginx/*`, stays quiet. [#1868] · [Who can become root](docs/root-access.md)
- **Missing journal evidence stays visible.** The service diagnostic identifies failed recent-record and lifecycle queries beside service and timer results, while keeping valid events and reconstructed shadow reports. [#1864] · [Read the diagnostic](docs/scheduling.md#read-only-workstation-diagnostic)
- **The root list follows exceptions.** A rule for everyone except one account no longer hides what that account can do, settings for one account are followed, a regular expression is matched instead of always being reported, and a container socket that everyone can write is listed. [#1863] · [Who can become root](docs/root-access.md)
- **Zeek logs from a real home network can be read.** Flows that are not TCP, UDP or ping, such as the multicast messages most routers send, are left out and counted instead of stopping the whole file. The summary, the report and the HUD say how many were left out. A log with nothing else in it says so and fails. Rounding of times in JSON logs no longer loses a microsecond. [#1857] · [Flows of other protocols](docs/offline-analysis.md#flows-of-other-protocols)
- **Switching tabs no longer repeats failed tool checks early.** The HUD keeps the remaining retry delay and shows stale observations until a check succeeds. [#1845] · [When checks run](docs/tool-heartbeat.md#when-checks-run)
- **Companion history can recover even if cancellation stalls.** The last saved count stays visible with a warning. A returning result gets its saved label back. [#1848] · [How recovery works](docs/dashboard-operations.md#when-companion-status-refreshes)
- **A broken ARTEX CSV file is refused with a clear reason.** A quoted field that never ends, or a field that is far too long, used to slip through or stop with a Python error. The whole file is now refused as `EXPORT_CSV_INVALID`. [#1860] · [What to do](docs/artex-findings-triage.md)

### Docs and tests

- **Zeek 8.0.12 logs have a recorded comparison.** One container build wrote the same `conn.log` fields, order and types as the 8.0.10 profile, from made-up traffic. Zeek is still not qualified, and the guide lists four smaller differences. [#1852] · [What was compared](contracts/zeek-conn-log/v1/producer-8.0.12/README.md)
- **The accuracy guide names the right rules.** It said that nine threat rules could be scored when 17 could. A test now keeps the list true. [#1850] · [Accuracy receipts](docs/detector-accuracy-receipts.md)

<details>
<summary>What the combined pull requests carried</summary>

- [#1849] carried [#1845], [#1846], [#1847] and [#1848].
- [#1858] carried [#1855], [#1856] and [#1857].
- [#1872] carried [#1864] to [#1871].

</details>

## December 31, 2026 · through `1f86aeea` · 8 merges

### Added

- **See what the dashboard costs during the Linux browser test.** Compare browser, renderer and server memory across navigation, hiding and closing the dashboard. [#1844] · [Read the measurements](docs/performance-lab.md#measure-the-whole-dashboard-during-browser-acceptance)

### Changed

- **Save local receipt is easier to read.** Windows and Mac Setup can select the full text for manual recovery if a download fails. [#1841] · [Check a receipt](docs/gui-quick-start.md)
- **The setup commands install the December 31 source.** They used to install the source from December 22. New installs now get the changes through the cutoff below. [#1840] · [What was checked](docs/release-notes-v0.2.0.md#evidence-behind-the-december-31-setup-pin)
- **A stalled status check now shows a warning.** The open companion panel keeps the last saved result and retries. Closing the panel cancels its read. [#1842] · [When it refreshes](docs/dashboard-operations.md#when-companion-status-refreshes)
- **The Live PC guide and the screen use the same names.** The guide sent you to a section that was not on the screen. It now names the one that holds the memory readings, and Help has a short entry on comparing them. [#1838] · [Guide](docs/live-pc-telemetry.md)

### Fixed

- **The Host checks panel resumes when you return to Findings.** A pending report no longer gets stuck on Reading, and switching views respects the retry delay after a failed read. [#1843] · [When results refresh](docs/dashboard-operations.md#return-to-host-checks-in-findings)
- **A damaged file is named when the HUD cannot start.** You used to get a bare code such as `STORAGE_PATH:UNSAFE_DIRECTORY`. The message now also says which file or folder to look at. [#1839] · [Fix a problem](docs/help-center.md#fix-a-problem)
- **An incomplete saved baseline is explained.** The hardening and log integrity checks now say which part is missing. Before, they stopped with a Python error. [#1839] · [Guide](docs/host-tripwires.md)

<details>
<summary>What else merged</summary>

- [#1837] merged without changing a file.

</details>

## December 30, 2026 · through `6d997e9e` · 2 merges

### Changed

- **Live PC shows the first, last and highest memory reading** of the last ten minutes, and how many readings are missing. [#1835] · [Guide](docs/live-pc-telemetry.md)
- **The HUD does less work in the background.** Several views stop their timers while they are hidden. This was measured with made-up data, and the saving on a real computer is not known. [#1835] · [Performance lab](docs/performance-lab.md)

### Fixed

- **Live Zeek sessions accept the Zeek that Setup builds.** Setup builds 8.0.12, but a session took only 8.0.10. Now both work, and the session must report the version that was checked first. Neither has been proven on a real network yet. [#1836] · [Guide](docs/zeek-hud.md)

## December 29, 2026 · through `148dcee0` · 17 merges

### Added

- **Send findings to a security log tool.** `megalodon siem export` writes your recorded findings to a file in one of two common formats, ECS or OCSF. You load the file into your own tool. Nothing is sent. [#1825] · [Guide](docs/siem-export.md)
- **List what is installed.** `megalodon packages inventory` writes a standard parts list (CycloneDX) of the packages on this computer. [#1825] · [Guide](docs/package-inventory.md)
- **Set a trail of traps on your own web site.** `megalodon trap new` makes two pages and a fake token. A visitor who reads the first page and uses what it says is reported as `TRAP_TRAIL_FOLLOWED`. It only alerts and never blocks. [#1803] · [Guide](docs/trap-trail.md)
- **Name a decoy address inside a bait note.** `megalodon canary plant --plain-lure --decoy-address` writes a note that mentions an address nothing should use. If someone reads the note and then tries the address, both show up as one incident. [#1805] · [Guide](docs/host-tripwires.md)
- **Read more web server logs.** The web log review now reads Caddy, Traefik, HAProxy and IIS logs as well as nginx and Apache. [#1824], [#1825] · [Which formats work](docs/supported-systems.md)
- **Check more kinds of Linux.** Package sources, extra trusted certificates, waiting updates and program checks now cover more of the pacman, zypper and apk families. [#1824], [#1825] · [What works on each system](docs/supported-systems.md)
- **Open a saved Windows test visit.** The diagnostics menu can read the folder or ZIP that the Windows desktop check saves, verify it and show what is missing. [#1804] · [Guide](docs/workstation-validation.md)

### Changed

- **Unread logs are now a warning.** When most lines of a web or SSH log cannot be read, the check says so. Before, that could look like a quiet day. This includes Caddy and Traefik logs set up to leave out the request method. [#1810], [#1824], [#1826] · [Guide](docs/supported-systems.md)
- **Hardware snapshots name the processor and GeForce model** when you agree to take one, so two computers are easier to tell apart. [#1808] · [Guide](docs/workstation-validation.md)
- **The Windows visit report is quicker** and shows when several copies of a program ran at once. In a test with 51,840 made-up rows, processor time for the summary fell from 1.76 to 0.12 seconds. [#1806] · [Benchmark](docs/performance-lab.md)
- **Saved Suricata alert files are read faster.** In a test with 1,000 made-up alerts, the middle time fell from 91 to 71 thousandths of a second. [#1834] · [Guide](docs/offline-analysis.md)
- **Saving a check result no longer looks finished too early.** The Windows and Mac tool check now says the save was requested, names the file and tells you what to do if it is missing. [#1834] · [Guide](docs/macos-install-readiness.md)

### Fixed

- **Repeated wrong SSH passwords are counted on Ubuntu.** Ubuntu's log writer folds equal lines into "message repeated 5 times". The sign-in review skipped those, so six wrong passwords and then a sign-in could show as one failure and no finding. [#1830] · [Guide](docs/host-tripwires.md)
- **"What to close first" no longer trusts old checks.** `megalodon exposure rank` and the HUD now say the list is partial when the open-door or security-fix check is over a week old or could not look everywhere. [#1830] · [Guide](docs/exposure-rank.md)
- **A replaced findings database is now reported.** If the database that `megalodon run` writes is started again or restored, the response engine cannot see the findings in it. Each pass now says so instead of looking quiet. [#1830] · [Guide](docs/response-engine.md#how-a-decision-is-made)
- **`megalodon respond report` says when there is nothing to read.** With no record of decisions it now says so, instead of only showing 0. It also counts decisions set aside in the older of the two record files. [#1830] · [Guide](docs/response-engine.md)
- **An empty fleet no longer looks like a quiet one.** With no computer enrolled, `megalodon fleet status`, `timeline`, `evidence` and `advise` now say that nothing was looked at. [#1830] · [Guide](docs/fleet.md)
- **The web crash check says when a file is not an error log.** Pointed at an access log or any other file, `megalodon web-crashes` used to report no crashes and no problem. [#1830] · [Guide](docs/host-tripwires.md#web-worker-crashes-web-crashes)
- **`megalodon logins learn` says when it learned nothing from a log.** A log in a form it cannot read used to give an empty picture of normal sign-ins with no word about it. [#1830] · [Guide](docs/login-watch.md)
- **Blocking keeps its undo records.** An action `megalodon enforce` carries out now has its undo record on disk before anything is changed. With a full disk or a damaged record file, nothing is changed. A command that hangs no longer loses the records of that run, and enforcement no longer stops for good after about 3,900 actions. Blocking is still off until you turn it on. [#1831] · [Guide](docs/enforcement.md#recovery-records-and-interruptions)

### Docs and tests

- **A weekly job checks four Linux families in containers.** The Mac checks use four machines where they used twenty. The code checker (ruff 0.17.8) and browser test tool (Playwright 1.66.1) were updated. [#1825] · [How the systems are tested](docs/supported-systems.md)
- **This changelog, and guides that match the code again.** The front pages, counts and records were brought up to December 29. [#1827] · [Current state](docs/current-state.md)
- **Pictures of the newer features.** Seven diagrams and three screens with made-up data, each beside its guide. [#1828] · [How they were made](assets/docs/README.md#new-feature-pictures)
- **Two coverage rows caught up with the code.** Tracking who owns each machine is now marked as built, and file restore as partly built. The owner approved both. [#1829] · [Coverage ledger](docs/cybersecurity-coverage.md)
- **The Mac launcher check uses four machines instead of twenty.** All 20 combinations still run. [#1832] · [How to start on a Mac](docs/source-evaluation-setup.md)
- **A dated record of the open safety checks.** It adds a test that a Suricata file at its size limit is read again correctly after a refusal. [#1833] · [Record](docs/stage0-evidence-20261229.md)
- **The offline AI test refuses an incomplete set of cases.** Before, an empty, shortened or repeated set could be counted as a full one. No model is run. [#1834] · [Offline AI limits](docs/local-ai-integrations.md)

<details>
<summary>What the two combined pull requests carried</summary>

- [#1824] carried [#1813], [#1818], [#1819] and [#1820], and the useful parts of [#1810], [#1811] and [#1812].
- [#1825] carried [#1813] and [#1818] to [#1824], the work of [#1807], [#1809] and [#1816] inside those, and [#1817] done again by hand. [#1815] was left out because [#1822] covers it.

</details>

## December 28, 2026 · through `69852872` · 9 merges

### Added

- **Get files back from a backup.** `megalodon recovery files plan`, `restore` and `verify` copy the files you name from a verified backup into a new folder. Live files are never replaced. Nobody has restored from a real backup with it yet. [#1800] · [Guide](docs/file-restore.md)
- **See which open service to close first.** `megalodon exposure rank` gives each service that other computers can reach a score. The HUD shows the same list under Host checks. [#1794], [#1797] · [Guide](docs/exposure-rank.md)
- **Notice new browser and editor extensions.** `megalodon extensions` remembers what is installed and reports new ones, or old ones that ask for more permissions. It can run every hour once you save a starting list. [#1794], [#1797] · [Guide](docs/extensions-check.md)
- **Notice a web login used from two places.** `WEB_SESSION_TRAVELED` reports when one sign-in moves between networks. Your web server must first log a safe label in place of the real session ID. [#1794] · [Guide](docs/web-session-label.md)
- **Pass a warning between your own computers.** `megalodon fleet advise` lists what one of your machines saw that the others have not, with the step to take on each. It sends nothing and changes nothing. [#1794] · [Guide](docs/fleet.md)
- **Measure what MEGALODON costs to run** from one menu, with a practice mode that uses made-up data. [#1796] · [Guide](docs/performance-lab.md)
- **Record a Windows desktop visit** if you choose to, and repeat Setup without building again. [#1801] · [Guide](windows/InstalledDesktopCheck.md)

### Changed

- **Windows Setup checks for a newer version before it downloads one,** and the sample-data Demo is checked on its own terms. [#1802] · [Guide](docs/windows-field-guide.md)

### Fixed

- **Live PC no longer shows an old network speed** after you pause it and switch adapters, and it does less work when its data is stale. [#1795], [#1796] · [Guide](docs/live-pc-telemetry.md)
- **The Windows app clears process figures when it loses its connection.** [#1801] · [Guide](docs/windows-field-guide.md)
- **The HUD's "busy" answer now arrives on Windows.** Before, the connection could close first. [#1800] · [HUD contract](docs/dashboard-http-contract.md)

### Docs and tests

- **The coverage claim check now points out rows that say "Should have" but cite code,** so a person can read them again. It only reports. [#1798] · [Coverage ledger](docs/cybersecurity-coverage.md)
- **The status page gained a December 28 section.** [#1799] · [Current state](docs/current-state.md#december-28-source)

## December 27, 2026 · through `72272f52` · 14 merges

### Added

- **Catch attacks shared between many computers.** Six new network rules report floods, scans and password guessing where each address does only a little. That makes 32 network rules. [#1771] · [Rules](docs/threat-detection.md)
- **Catch web floods, shared scans, bulk downloads and uploaded scripts** in your web server log. [#1768] · [Guide](docs/automated-campaigns.md)
- **Catch slow or spread-out password guessing,** including at the mail server. [#1767] · [Guide](docs/automated-campaigns.md)
- **See how full the computer's network tables are.** `megalodon pressure check` reads the counters that fill up during a flood. [#1771] · [Guide](docs/pressure-check.md)
- **See how far an attack got.** Each incident shows the stages that were seen, and says when a stage was not being watched. `BREAKOUT` marks an attack that spread to a second machine. [#1777] · [Guide](docs/attack-stages.md)
- **See which defenses are on.** `megalodon defense status` lists what is watching, what is set to respond and what is off. [#1777] · [Guide](docs/attack-stages.md)
- **Slow a flood down.** `limit_service` can cap new connections to one port. It stays off until you list a port. It has not been tried on a live network. [#1781] · [Guide](docs/enforcement.md)
- **Check a suspicious email.** `megalodon mail check` reads one saved message offline and lists signs of forgery, such as a false sender or a risky attachment. It opens no link. [#1793] · [Guide](docs/mail-check.md)
- **Keep Windows maintenance notes in one place.** Review Windows Update history, Defender, Store, driver and firmware notes separately. MEGALODON never installs the updates. [#1770], [#1772], [#1777] · [Guide](docs/security-knowledge.md)
- **Practice break-in stories.** `megalodon drill --stories` plays made-up attacks through the real rules. [#1783] · [Guide](docs/self-test-drill.md)
- **Save and replay a Live PC measuring session.** [#1793] · [Guide](docs/performance-lab.md)

### Changed

- **The HUD does less repeated work.** One quiet 100-event page went from 203 database reads to 2. [#1784] · [How it was measured](docs/efficient-recording-reports.md)

### Fixed

- **Three false alarms in the shared web findings are gone.** [#1769] · [Guide](docs/host-tripwires.md)

### Docs and tests

- **Project history, field guide and engineering atlas.** Every commit up to `188ec75f` is listed, with new screens and offline lessons. [#1780], [#1782] · [History](docs/history/2026-12-27/README.md) · [Atlas](docs/engineering-atlas.md)
- **Lab rehearsals for the planned attacks.** [#1783] · [Lab scenarios](docs/lab-scenarios.md)
- **Two animations take less space with the same pixels,** and a tool now shows how much room is left for files. [#1789] · [Size budget](docs/stage0-package-parity.md)

<details>
<summary>What the two combined pull requests carried</summary>

- [#1777] carried [#1773], [#1774], [#1775] and [#1776].
- [#1793] carried [#1785], [#1786], [#1790], [#1791] and [#1792].

</details>

## December 26, 2026 · through `b01c88c6` · 20 merges

### Added

- **Spot attack code in web addresses.** `WEB_ATTACK_SENT` reports requests that carry known attack patterns. A report does not mean the attack worked. [#1759] · [Guide](docs/host-tripwires.md)
- **Spot visitors who are refused again and again, and guessed web passwords.** You can list your own trusted addresses with `--known`. [#1761] · [Guide](docs/automated-campaigns.md)
- **Name trap addresses on your web site.** Anyone who opens one is reported as `WEB_TRIPWIRE`. [#1763] · [Guide](docs/host-tripwires.md)
- **Find private data your site gives to strangers.** `megalodon web-exposure --signed-out` reports an `open_door`. [#1764] · [Guide](docs/web-exposure.md)
- **Teach a local AI how to help.** `megalodon guardian briefing` writes the instructions a local model needs to work like an analyst. General AI stays unbound, and the model still cannot act. [#1758] · [Guide](docs/guardian-advice.md)
- **Follow an Ubuntu security notice by hand,** from the notice in INTEL to before-and-after notes. [#1760] · [Guide](docs/security-knowledge.md)
- **Check one Ubuntu package or your Windows build** with `python -m megalodon.maintenance_check`. [#1765] · [Guide](docs/security-knowledge.md)
- **See what the Windows app itself uses,** apart from the rest of the PC. [#1754] · [Guide](docs/windows-field-guide.md)

### Changed

- **Repeated SSH alerts are grouped for review.** Records from different sensors stay separate. [#1756] · [Guide](docs/ssh-incident-review.md)
- **The HUD and the Windows sensor do less repeated work** when nothing has changed. [#1750], [#1751], [#1753] · [Measurements](docs/performance-lab.md)

### Fixed

- **The AI assistants check closes four gaps** found in review. [#1747] · [Guide](docs/ai-assistants.md)
- **Setup keeps the receipt and the copy message on screen** on Windows and Mac. [#1748], [#1749] · [Install](INSTALL.md)
- **The software guide keeps your place** when the page refreshes. [#1752] · [HUD guide](docs/hud-workflow.md)
- **The Windows HUD refreshes when a repeated SSH finding changes.** [#1757] · [Guide](docs/ssh-incident-review.md)

### Docs and tests

- **A scored attack exercise for a lab.** It only runs in an approved lab. [#1755] · [Guide](docs/redteam.md)
- **Measured what one shared Windows sensor feed would lose** before changing how capture works. Nothing changed for users. [#1762], [#1766] · [Results](docs/ssh-incident-review.md)

## December 25, 2026 · through `9b540329` · 10 merges

### Added

- **Look something up everywhere at once.** `megalodon lookup`, or Look up in the HUD, takes an address, program, package or CVE number and shows every local record about it. [#1745] · [Guide](docs/lookup.md)
- **Get plain advice about a finding.** `megalodon guardian advise` says what it means, what to do first and which traps to set. The standard advice works without any AI. [#1741] · [Guide](docs/guardian-advice.md)
- **Find AI assistants that can be driven from another device.** `megalodon assistants check` reports them, and `allow` accepts the ones you want. [#1746] · [Guide](docs/ai-assistants.md)
- **Follow a security fix to the end.** Each fix shows as fixed, still present or cannot tell. [#1744] · [Guide](docs/known-vulnerable-software.md)
- **See the incident map, security news and website list on Windows.** [#1740] · [Guide](docs/windows-field-guide.md)

### Changed

- **Start the Windows app and its helper apps with one double-click.** [#1739] · [Guide](docs/windows-field-guide.md)
- **The report says when the response engine stopped and when alerts are not arriving.** [#1738] · [Guide](docs/security-report.md)

### Fixed

- **Windows security feeds work on a fresh PC.** Windows can add a publisher's trusted certificate before the feed gives up. [#1743] · [Guide](windows/WINDOWS-MONITOR.md)

### Security

- **A flood of small alerts can no longer hide a serious one.** The per-minute limit keeps room for HIGH and CRITICAL findings. An IPv6 way of writing one of your own addresses can no longer slip past the "never block" rule. [#1737] · [Guide](docs/off-machine-alerts.md)

### Docs and tests

- **A catalog of attack techniques and a scorecard** for testing the guardian in a lab. [#1742] · [Guide](docs/redteam.md)

## December 24, 2026 · through `9fc9d823` · 2 merges

### Added

- **An incident now says when the attacked service has a security fix waiting.** [#1736] · [Guide](docs/incident-timeline.md)

### Docs and tests

- **New front page, help guides, command reference and Wiki,** written for people who are new to the project. [#1735] · [How it works](docs/how-it-works.md)

## December 23, 2026 · through `1a3b9473` · 19 merges

### Added

- **Scan folders for malware every day.** `megalodon malware set` saves the folders and `megalodon malware check` scans them with ClamAV. It alerts and never deletes. [#1707] · [Guide](docs/malware-check.md)
- **Approve or refuse a guardian request in the HUD,** and get a notice when one is waiting. [#1709], [#1713] · [Guide](docs/guardian.md)
- **Let your everyday account answer requests kept by root,** after you turn it on with a passphrase. [#1718] · [Guide](docs/guardian.md)
- **See the exact CVE numbers for Ubuntu packages** with `megalodon vulns notices`. [#1719] · [Guide](docs/known-vulnerable-software.md)
- **Watch more ways into SSH.** The start-up watch now reads certificate, key-command and extra configuration settings. [#1714] · [Guide](docs/persistence-watch.md)
- **Read headlines from NCSC UK and CERT-EU** in INTEL. [#1722] · [Guide](docs/news-tracking.md)
- **Check for Windows app updates and network rule updates separately.** [#1717] · [Guide](docs/updating.md)
- **Set up the Zeek connection log from the HUD,** with a progress view. [#1732], [#1734] · [Guide](docs/zeek-hud.md)
- **Review saved ARTEX evidence as a web page** with `megalodon artex-triage --view html`. [#1734] · [Guide](docs/artex-findings-triage.md)

### Changed

- **The Windows app looks like the Linux one,** and one file sets it up. [#1721], [#1723] · [Guide](docs/windows-field-guide.md)
- **Setup, the operator guides and the in-app Help were redesigned.** Press F1 for Help in the Windows app. [#1724] · [Operator guide](docs/operator-guide.md)
- **The vulnerability check says when it cannot tell.** Before, it could look like good news. [#1719] · [Guide](docs/known-vulnerable-software.md)

### Fixed

- **Refused alerts are sent again.** Scheduled checks and long-running commands try again when no destination took the alert. A running command holds it for up to a day. A restart loses it. [#1713], [#1715] · [Guide](docs/off-machine-alerts.md)
- **Two long SSH account names no longer look the same** when they are compared. [#1716] · [Guide](docs/persistence-watch.md)
- **The HUD shows when a finding was recorded with an unreliable clock,** and on Windows it no longer shares its port with another program. [#1708] · [Guide](docs/clock-quality.md)

### Docs and tests

- **Collect test evidence from your own Windows PC or your own recorded traffic.** [#1708], [#1713], [#1730] · [Windows core](docs/windows-core-acceptance.md) · [Traffic](docs/owner-traffic-receipt.md)
- **Printed answer sheets stay in one piece.** [#1733] · [Findings guide](docs/findings-review.md)
- **Out-of-date test runs stop when a pull request changes.** [#1720] · [Contributing](CONTRIBUTING.md)

## December 22, 2026 · from `0a23b800` through `8cb16c7e` · 7 merges

### Added

- **Type `megalodon` in a Linux terminal.** The installer adds the command. It never replaces one of yours. [#1706] · [Guide](INSTALL.md#run-megalodon-commands-in-a-terminal)
- **Read and move through Windows alert details with the keyboard,** at normal and larger text sizes. [#1705] · [Guide](windows/WINDOWS-MONITOR.md)

### Changed

- **Reports mark findings that were recorded while the clock could not be trusted.** [#1704] · [Guide](docs/clock-quality.md)

### Security

- **The code scanner moved to a version with a security fix.** From reading our setup, the problem it fixes did not affect this project. [#1700] · [Security review](SECURITY_REVIEW.md)

### Docs and tests

- **Setup version.** The setup commands moved to the December 22 source, `0a23b800`. [#1699] · [December 22 log, part 2](docs/documentation-refresh-2026-12-22-part-2.md)
- **A Windows field guide and a review of the whole project.** [#1702] · [Field review](docs/field-review-2026-12-22.md)
- **Windows alert details are tested with real windows.** [#1703] · [Guide](windows/WINDOWS-MONITOR.md)

## Earlier work, September 6 to December 22, 2026

These dated logs were written at the time. The [full commit list](docs/history/2026-12-27/main.tsv) names every commit from the first one through `188ec75f` on December 27.

| When | What happened | Read more |
| --- | --- | --- |
| December 17 to 22 | Your own networks, asset register, recovery goals, supplier evidence in INTEL, first Windows monitor | [Part 1](docs/documentation-refresh-2026-12-22.md) · [Part 2](docs/documentation-refresh-2026-12-22-part-2.md) |
| December 15 to 17 | Rules for slow attacks and for attacks moving inside a network, rhythm check, host checks in the HUD | [Evening of December 17](docs/documentation-refresh-2026-12-17-evening.md) · [December 17](docs/documentation-refresh-2026-12-17.md) · [December 15](docs/documentation-refresh-2026-12-15.md) |
| December 1 to 15 | Coverage ledger, packet inspector, install and uninstall guides, Mac evaluation, first web checks | [December 14](docs/documentation-refresh-2026-12-14.md) · [December 8](docs/documentation-refresh-2026-12-08.md) · [December 6](docs/documentation-refresh-2026-12-06.md) · [December 4](docs/documentation-refresh-2026-12-04.md) |
| November | Host watches, response engine, blocking with your approval, fleet view, security report | [November 11](docs/documentation-refresh-2026-11-11.md) · [Project history](docs/wiki/project-history.md) |
| October | Findings review and the Setup console | [October 27](docs/documentation-refresh-2026-10-27.md) · [October 22](docs/documentation-refresh-2026-10-22.md) · [Project history](docs/wiki/project-history.md) |
| September | First commit on September 6, the local record store, the HUD and the Wiki | [Project history](docs/wiki/project-history.md) |

[#1699]: https://github.com/bartytime4life/MEGALODON/pull/1699
[#1700]: https://github.com/bartytime4life/MEGALODON/pull/1700
[#1702]: https://github.com/bartytime4life/MEGALODON/pull/1702
[#1703]: https://github.com/bartytime4life/MEGALODON/pull/1703
[#1704]: https://github.com/bartytime4life/MEGALODON/pull/1704
[#1705]: https://github.com/bartytime4life/MEGALODON/pull/1705
[#1706]: https://github.com/bartytime4life/MEGALODON/pull/1706
[#1707]: https://github.com/bartytime4life/MEGALODON/pull/1707
[#1708]: https://github.com/bartytime4life/MEGALODON/pull/1708
[#1709]: https://github.com/bartytime4life/MEGALODON/pull/1709
[#1713]: https://github.com/bartytime4life/MEGALODON/pull/1713
[#1714]: https://github.com/bartytime4life/MEGALODON/pull/1714
[#1715]: https://github.com/bartytime4life/MEGALODON/pull/1715
[#1716]: https://github.com/bartytime4life/MEGALODON/pull/1716
[#1717]: https://github.com/bartytime4life/MEGALODON/pull/1717
[#1718]: https://github.com/bartytime4life/MEGALODON/pull/1718
[#1719]: https://github.com/bartytime4life/MEGALODON/pull/1719
[#1720]: https://github.com/bartytime4life/MEGALODON/pull/1720
[#1721]: https://github.com/bartytime4life/MEGALODON/pull/1721
[#1722]: https://github.com/bartytime4life/MEGALODON/pull/1722
[#1723]: https://github.com/bartytime4life/MEGALODON/pull/1723
[#1724]: https://github.com/bartytime4life/MEGALODON/pull/1724
[#1730]: https://github.com/bartytime4life/MEGALODON/pull/1730
[#1732]: https://github.com/bartytime4life/MEGALODON/pull/1732
[#1733]: https://github.com/bartytime4life/MEGALODON/pull/1733
[#1734]: https://github.com/bartytime4life/MEGALODON/pull/1734
[#1735]: https://github.com/bartytime4life/MEGALODON/pull/1735
[#1736]: https://github.com/bartytime4life/MEGALODON/pull/1736
[#1737]: https://github.com/bartytime4life/MEGALODON/pull/1737
[#1738]: https://github.com/bartytime4life/MEGALODON/pull/1738
[#1739]: https://github.com/bartytime4life/MEGALODON/pull/1739
[#1740]: https://github.com/bartytime4life/MEGALODON/pull/1740
[#1741]: https://github.com/bartytime4life/MEGALODON/pull/1741
[#1742]: https://github.com/bartytime4life/MEGALODON/pull/1742
[#1743]: https://github.com/bartytime4life/MEGALODON/pull/1743
[#1744]: https://github.com/bartytime4life/MEGALODON/pull/1744
[#1745]: https://github.com/bartytime4life/MEGALODON/pull/1745
[#1746]: https://github.com/bartytime4life/MEGALODON/pull/1746
[#1747]: https://github.com/bartytime4life/MEGALODON/pull/1747
[#1748]: https://github.com/bartytime4life/MEGALODON/pull/1748
[#1749]: https://github.com/bartytime4life/MEGALODON/pull/1749
[#1750]: https://github.com/bartytime4life/MEGALODON/pull/1750
[#1751]: https://github.com/bartytime4life/MEGALODON/pull/1751
[#1752]: https://github.com/bartytime4life/MEGALODON/pull/1752
[#1753]: https://github.com/bartytime4life/MEGALODON/pull/1753
[#1754]: https://github.com/bartytime4life/MEGALODON/pull/1754
[#1755]: https://github.com/bartytime4life/MEGALODON/pull/1755
[#1756]: https://github.com/bartytime4life/MEGALODON/pull/1756
[#1757]: https://github.com/bartytime4life/MEGALODON/pull/1757
[#1758]: https://github.com/bartytime4life/MEGALODON/pull/1758
[#1759]: https://github.com/bartytime4life/MEGALODON/pull/1759
[#1760]: https://github.com/bartytime4life/MEGALODON/pull/1760
[#1761]: https://github.com/bartytime4life/MEGALODON/pull/1761
[#1762]: https://github.com/bartytime4life/MEGALODON/pull/1762
[#1763]: https://github.com/bartytime4life/MEGALODON/pull/1763
[#1764]: https://github.com/bartytime4life/MEGALODON/pull/1764
[#1765]: https://github.com/bartytime4life/MEGALODON/pull/1765
[#1766]: https://github.com/bartytime4life/MEGALODON/pull/1766
[#1767]: https://github.com/bartytime4life/MEGALODON/pull/1767
[#1768]: https://github.com/bartytime4life/MEGALODON/pull/1768
[#1769]: https://github.com/bartytime4life/MEGALODON/pull/1769
[#1770]: https://github.com/bartytime4life/MEGALODON/pull/1770
[#1771]: https://github.com/bartytime4life/MEGALODON/pull/1771
[#1772]: https://github.com/bartytime4life/MEGALODON/pull/1772
[#1773]: https://github.com/bartytime4life/MEGALODON/pull/1773
[#1774]: https://github.com/bartytime4life/MEGALODON/pull/1774
[#1775]: https://github.com/bartytime4life/MEGALODON/pull/1775
[#1776]: https://github.com/bartytime4life/MEGALODON/pull/1776
[#1777]: https://github.com/bartytime4life/MEGALODON/pull/1777
[#1780]: https://github.com/bartytime4life/MEGALODON/pull/1780
[#1781]: https://github.com/bartytime4life/MEGALODON/pull/1781
[#1782]: https://github.com/bartytime4life/MEGALODON/pull/1782
[#1783]: https://github.com/bartytime4life/MEGALODON/pull/1783
[#1784]: https://github.com/bartytime4life/MEGALODON/pull/1784
[#1785]: https://github.com/bartytime4life/MEGALODON/pull/1785
[#1786]: https://github.com/bartytime4life/MEGALODON/pull/1786
[#1789]: https://github.com/bartytime4life/MEGALODON/pull/1789
[#1790]: https://github.com/bartytime4life/MEGALODON/pull/1790
[#1791]: https://github.com/bartytime4life/MEGALODON/pull/1791
[#1792]: https://github.com/bartytime4life/MEGALODON/pull/1792
[#1793]: https://github.com/bartytime4life/MEGALODON/pull/1793
[#1794]: https://github.com/bartytime4life/MEGALODON/pull/1794
[#1795]: https://github.com/bartytime4life/MEGALODON/pull/1795
[#1796]: https://github.com/bartytime4life/MEGALODON/pull/1796
[#1797]: https://github.com/bartytime4life/MEGALODON/pull/1797
[#1798]: https://github.com/bartytime4life/MEGALODON/pull/1798
[#1799]: https://github.com/bartytime4life/MEGALODON/pull/1799
[#1800]: https://github.com/bartytime4life/MEGALODON/pull/1800
[#1801]: https://github.com/bartytime4life/MEGALODON/pull/1801
[#1802]: https://github.com/bartytime4life/MEGALODON/pull/1802
[#1803]: https://github.com/bartytime4life/MEGALODON/pull/1803
[#1804]: https://github.com/bartytime4life/MEGALODON/pull/1804
[#1805]: https://github.com/bartytime4life/MEGALODON/pull/1805
[#1806]: https://github.com/bartytime4life/MEGALODON/pull/1806
[#1807]: https://github.com/bartytime4life/MEGALODON/pull/1807
[#1808]: https://github.com/bartytime4life/MEGALODON/pull/1808
[#1809]: https://github.com/bartytime4life/MEGALODON/pull/1809
[#1810]: https://github.com/bartytime4life/MEGALODON/pull/1810
[#1811]: https://github.com/bartytime4life/MEGALODON/pull/1811
[#1812]: https://github.com/bartytime4life/MEGALODON/pull/1812
[#1813]: https://github.com/bartytime4life/MEGALODON/pull/1813
[#1815]: https://github.com/bartytime4life/MEGALODON/pull/1815
[#1816]: https://github.com/bartytime4life/MEGALODON/pull/1816
[#1817]: https://github.com/bartytime4life/MEGALODON/pull/1817
[#1818]: https://github.com/bartytime4life/MEGALODON/pull/1818
[#1819]: https://github.com/bartytime4life/MEGALODON/pull/1819
[#1820]: https://github.com/bartytime4life/MEGALODON/pull/1820
[#1822]: https://github.com/bartytime4life/MEGALODON/pull/1822
[#1824]: https://github.com/bartytime4life/MEGALODON/pull/1824
[#1825]: https://github.com/bartytime4life/MEGALODON/pull/1825
[#1826]: https://github.com/bartytime4life/MEGALODON/pull/1826
[#1827]: https://github.com/bartytime4life/MEGALODON/pull/1827
[#1828]: https://github.com/bartytime4life/MEGALODON/pull/1828
[#1829]: https://github.com/bartytime4life/MEGALODON/pull/1829
[#1830]: https://github.com/bartytime4life/MEGALODON/pull/1830
[#1831]: https://github.com/bartytime4life/MEGALODON/pull/1831
[#1832]: https://github.com/bartytime4life/MEGALODON/pull/1832
[#1833]: https://github.com/bartytime4life/MEGALODON/pull/1833
[#1834]: https://github.com/bartytime4life/MEGALODON/pull/1834
[#1835]: https://github.com/bartytime4life/MEGALODON/pull/1835
[#1836]: https://github.com/bartytime4life/MEGALODON/pull/1836
[#1838]: https://github.com/bartytime4life/MEGALODON/pull/1838
[#1839]: https://github.com/bartytime4life/MEGALODON/pull/1839
[#1837]: https://github.com/bartytime4life/MEGALODON/pull/1837
[#1849]: https://github.com/bartytime4life/MEGALODON/pull/1849
[#1850]: https://github.com/bartytime4life/MEGALODON/pull/1850
[#1858]: https://github.com/bartytime4life/MEGALODON/pull/1858
[#1860]: https://github.com/bartytime4life/MEGALODON/pull/1860
[#1872]: https://github.com/bartytime4life/MEGALODON/pull/1872
[#1884]: https://github.com/bartytime4life/MEGALODON/pull/1884
[#1843]: https://github.com/bartytime4life/MEGALODON/pull/1843
[#1845]: https://github.com/bartytime4life/MEGALODON/pull/1845
[#1841]: https://github.com/bartytime4life/MEGALODON/pull/1841
[#1846]: https://github.com/bartytime4life/MEGALODON/pull/1846
[#1844]: https://github.com/bartytime4life/MEGALODON/pull/1844
[#1840]: https://github.com/bartytime4life/MEGALODON/pull/1840
[#1848]: https://github.com/bartytime4life/MEGALODON/pull/1848
[#1842]: https://github.com/bartytime4life/MEGALODON/pull/1842
[#1862]: https://github.com/bartytime4life/MEGALODON/pull/1862
[#1856]: https://github.com/bartytime4life/MEGALODON/pull/1856
[#1852]: https://github.com/bartytime4life/MEGALODON/pull/1852
[#1855]: https://github.com/bartytime4life/MEGALODON/pull/1855
[#1851]: https://github.com/bartytime4life/MEGALODON/pull/1851
[#1847]: https://github.com/bartytime4life/MEGALODON/pull/1847
[#1853]: https://github.com/bartytime4life/MEGALODON/pull/1853
[#1877]: https://github.com/bartytime4life/MEGALODON/pull/1877
[#1879]: https://github.com/bartytime4life/MEGALODON/pull/1879
[#1876]: https://github.com/bartytime4life/MEGALODON/pull/1876
[#1874]: https://github.com/bartytime4life/MEGALODON/pull/1874
[#1863]: https://github.com/bartytime4life/MEGALODON/pull/1863
[#1859]: https://github.com/bartytime4life/MEGALODON/pull/1859
[#1854]: https://github.com/bartytime4life/MEGALODON/pull/1854
[#1857]: https://github.com/bartytime4life/MEGALODON/pull/1857
[#1861]: https://github.com/bartytime4life/MEGALODON/pull/1861
[#1864]: https://github.com/bartytime4life/MEGALODON/pull/1864
[#1865]: https://github.com/bartytime4life/MEGALODON/pull/1865
[#1866]: https://github.com/bartytime4life/MEGALODON/pull/1866
[#1873]: https://github.com/bartytime4life/MEGALODON/pull/1873
[#1875]: https://github.com/bartytime4life/MEGALODON/pull/1875
[#1867]: https://github.com/bartytime4life/MEGALODON/pull/1867
[#1868]: https://github.com/bartytime4life/MEGALODON/pull/1868
[#1870]: https://github.com/bartytime4life/MEGALODON/pull/1870
[#1871]: https://github.com/bartytime4life/MEGALODON/pull/1871
[#1880]: https://github.com/bartytime4life/MEGALODON/pull/1880
[#1885]: https://github.com/bartytime4life/MEGALODON/pull/1885
[#1886]: https://github.com/bartytime4life/MEGALODON/pull/1886
[#1887]: https://github.com/bartytime4life/MEGALODON/pull/1887
[#1888]: https://github.com/bartytime4life/MEGALODON/pull/1888
[#1889]: https://github.com/bartytime4life/MEGALODON/pull/1889
[#1878]: https://github.com/bartytime4life/MEGALODON/pull/1878
[#1890]: https://github.com/bartytime4life/MEGALODON/pull/1890
[#1897]: https://github.com/bartytime4life/MEGALODON/pull/1897
[#1881]: https://github.com/bartytime4life/MEGALODON/pull/1881
[#1882]: https://github.com/bartytime4life/MEGALODON/pull/1882
[#1883]: https://github.com/bartytime4life/MEGALODON/pull/1883
[#1891]: https://github.com/bartytime4life/MEGALODON/pull/1891
[#1895]: https://github.com/bartytime4life/MEGALODON/pull/1895
[#1892]: https://github.com/bartytime4life/MEGALODON/pull/1892
[#1893]: https://github.com/bartytime4life/MEGALODON/pull/1893
[#1894]: https://github.com/bartytime4life/MEGALODON/pull/1894
[#1896]: https://github.com/bartytime4life/MEGALODON/pull/1896
[#1899]: https://github.com/bartytime4life/MEGALODON/pull/1899
