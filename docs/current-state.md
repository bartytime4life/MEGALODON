# Current state and evidence boundaries

## January 2 source

**Review basis** · [Main at 1893b45e](https://github.com/bartytime4life/MEGALODON/tree/1893b45e8fd0aaeadbbe2653376cd6bbd74c514f) · Stage 0 · UNBOUND / HOLD.

`main` gained 29 first-parent merges after the December 31 review basis at `8db225b0`. The README setup commands now install this source. It is a source version, not a release. The [changelog](../CHANGELOG.md) lists the changes. All evidence below is synthetic, hosted or from a container or virtual machine. No result comes from an owner's computer.

| Added | Evidence so far | Still needed |
| --- | --- | --- |
| [Setup version moved to 1893b45e](release-notes-v0.2.0.md#evidence-behind-the-january-2-setup-pin) | Hosted Linux, Windows and Intel Mac checks and one full test run on this exact file tree. Some hosted jobs were still queued on January 2. [Install, update, repair, failed update and uninstall](client-brief.md#install-and-removal-run) in clean Ubuntu containers kept made-up history. | An install or update on the owner's Ubuntu PC. The menu icon and a real desktop session. |
| [One checkup and one page to send](checkup.md) ([#1882](https://github.com/bartytime4life/MEGALODON/pull/1882)) | Made-up results, and runs with administrator rights in Ubuntu 24.04 and 26.04 containers. | A checkup on the owner's Ubuntu PC. |
| [What to do after a break-in](after-a-break-in.md) ([#1888](https://github.com/bartytime4life/MEGALODON/pull/1888)), [which secrets to replace](exposed-secrets.md#after-a-break-in-what-to-replace) ([#1885](https://github.com/bartytime4life/MEGALODON/pull/1885)) and [did it come back](incident-timeline.md#did-it-come-back) ([#1880](https://github.com/bartytime4life/MEGALODON/pull/1880)) | Made-up files, records and a rehearsed return. | A real incident. An empty list does not mean that nothing was taken. |
| [Who can become root](root-access.md) ([#1859](https://github.com/bartytime4life/MEGALODON/pull/1859), [#1863](https://github.com/bartytime4life/MEGALODON/pull/1863)) and [which SSH keys open this computer](login-keys.md) ([#1872](https://github.com/bartytime4life/MEGALODON/pull/1872), [#1874](https://github.com/bartytime4life/MEGALODON/pull/1874)) | 54 and 34 made-up computers with answers written down first. 31 key lines were tried on a real OpenSSH server, and random `sudoedit` rules on a real sudo. | A run on the owner's Ubuntu PC. Fedora, openSUSE and Arch computers. |
| [Is a firewall in front of an open port](firewall-view.md) ([#1863](https://github.com/bartytime4life/MEGALODON/pull/1863)) | 25 set-ups on real firewalls in a small virtual machine, and random rule sets in a real kernel. Anything it cannot follow is "not known". | The owner's own rules. IPv6 was tried only in the 25 set-ups. |
| [The map from your network to root](ways-in.md) ([#1876](https://github.com/bartytime4life/MEGALODON/pull/1876)) and [what is new since you last looked](security-report.md#since-you-last-looked) ([#1874](https://github.com/bartytime4life/MEGALODON/pull/1874)) | 29 made-up sets of results for the map, in a browser at desktop and phone width and by keyboard. | The map of a real computer. It does not show flaws in programs or what a router lets in. |
| [An alert when a program reads saved passwords and then sends data](credential-watch.md#read-then-sent) ([#1862](https://github.com/bartytime4life/MEGALODON/pull/1862)) and [more saved logins watched](credential-watch.md#what-is-watched-and-who-may-read-it) ([#1858](https://github.com/bartytime4life/MEGALODON/pull/1858)) | 25 made-up cases, three of them thefts it is known to miss. It blocks nothing. | A real computer with both watches running, to see how many false alarms come up. |
| [Password stealer leftovers and two Windows logs](../windows/WINDOWS-MONITOR.md#check-for-password-stealer-leftovers) ([#1873](https://github.com/bartytime4life/MEGALODON/pull/1873), [#1875](https://github.com/bartytime4life/MEGALODON/pull/1875)) | Made-up data. Off until the owner turns each one on. | A real Windows PC. |
| [Two known Safari flaws on a Mac](macos-install-readiness.md#check-for-known-safari-flaws) ([#1872](https://github.com/bartytime4life/MEGALODON/pull/1872)) | Made-up version numbers. | A real Mac. It cannot tell whether a Mac was already attacked. |
| [Ten more rules with accuracy receipts](detector-accuracy-receipts.md#the-bundled-name-and-network-result) ([#1851](https://github.com/bartytime4life/MEGALODON/pull/1851)) and [three rules that miss less](detector-accuracy-receipts.md) ([#1854](https://github.com/bartytime4life/MEGALODON/pull/1854)) | Made-up labelled cases, with known misses and false alarms listed. | Accuracy on real traffic is not known. |
| [Zeek logs that hold other protocols](offline-analysis.md) ([#1858](https://github.com/bartytime4life/MEGALODON/pull/1858)) and a [Zeek 8.0.12 comparison](../contracts/zeek-conn-log/v1/producer-8.0.12/README.md) ([#1852](https://github.com/bartytime4life/MEGALODON/pull/1852)) | Made-up home traffic, and one container build of Zeek. | A log from a real home network. Zeek is still not qualified ([#445](https://github.com/bartytime4life/MEGALODON/issues/445)). |
| [Newer ARTEX files](artex-findings-triage.md) ([#1853](https://github.com/bartytime4life/MEGALODON/pull/1853), [#1860](https://github.com/bartytime4life/MEGALODON/pull/1860), [#1877](https://github.com/bartytime4life/MEGALODON/pull/1877)) and [does your own trap look fake](web-exposure.md#does-your-own-trap-look-fake---trap) ([#1879](https://github.com/bartytime4life/MEGALODON/pull/1879)) | Made-up reports and site recordings. | A recording of the owner's own site. |
| [A release packet the owner starts by hand](ubuntu-release-evidence.md#build-the-whole-packet-by-hand-on-github) ([#1861](https://github.com/bartytime4life/MEGALODON/pull/1861)) | Tests of the workflow's steps. | A run started by the owner. It makes no release. |

No coverage row changed. Stage 0 stays offline, general AI remains UNBOUND and release remains on HOLD.

## December 31 source

**Review basis** · [Main at 8db225b0](https://github.com/bartytime4life/MEGALODON/tree/8db225b0b0e02e1935dfcbc79a454680c82e4b28) · Stage 0 · UNBOUND / HOLD.

`main` gained 12 first-parent merges after the December 29 review basis at `3cf3ba68`. The README setup commands installed this source until January 2. It is 102 merges after the December 22 setup version, and the [changelog](../CHANGELOG.md) lists every one. It is a source version, not a release. All evidence below is synthetic, hosted or from a container. No result comes from an owner's computer.

| Changed | Evidence so far | Still needed |
| --- | --- | --- |
| [Setup version moved to 8db225b0](release-notes-v0.2.0.md#evidence-behind-the-december-31-setup-pin) | Hosted Linux, Windows and Mac checks and one full test run on this exact file tree. [Install, update, repair, failed update and uninstall](client-brief.md#install-and-removal-run) in a clean Ubuntu container kept made-up history. | An install or update on the owner's Ubuntu PC. The menu icon and a real desktop session. |
| Checks that say when they could not look ([#1830](https://github.com/bartytime4life/MEGALODON/pull/1830)) and [undo records for blocking](enforcement.md#recovery-records-and-interruptions) ([#1831](https://github.com/bartytime4life/MEGALODON/pull/1831)) | Tests with made-up logs, databases and failures. Blocking stays off until the owner turns it on. | Real logs. No action was carried out on an owner's machine. |
| [Live Zeek sessions](zeek-hud.md) accept 8.0.10 and 8.0.12 ([#1836](https://github.com/bartytime4life/MEGALODON/pull/1836)) | Contract and replay tests, and an offline sampler test with a private 8.0.12 build. | A live session. Neither version is qualified ([#445](https://github.com/bartytime4life/MEGALODON/issues/445)). |
| Less HUD background work and [memory readings in Live PC](live-pc-telemetry.md) ([#1835](https://github.com/bartytime4life/MEGALODON/pull/1835), [#1838](https://github.com/bartytime4life/MEGALODON/pull/1838)) | Simulated timers and a browser check with an empty store. | Savings on a real computer. A rise in memory alone cannot establish a leak. |
| [Damaged files named at HUD start](help-center.md#fix-a-problem) and incomplete baselines explained ([#1839](https://github.com/bartytime4life/MEGALODON/pull/1839)) | Tests with files damaged on purpose. A database with one damaged page in the middle still lets the HUD start. | A damaged file found this way on a real installation. |
| Faster reading of saved Suricata alerts and stricter offline AI replay ([#1834](https://github.com/bartytime4life/MEGALODON/pull/1834)), and a [dated safety record](stage0-evidence-20261229.md) ([#1833](https://github.com/bartytime4life/MEGALODON/pull/1833)) | Synthetic records and cases. No model was run. | Real sensor files. General AI stays **UNBOUND**. |

No coverage row changed. Stage 0 stays offline, general AI remains UNBOUND and release remains on HOLD.

## December 29 source

**Review basis** · [Main at 3cf3ba68](https://github.com/bartytime4life/MEGALODON/tree/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc) · Stage 0 · UNBOUND / HOLD.

`main` gained 13 first-parent merges after the December 28 review basis at [`061cd22e`](https://github.com/bartytime4life/MEGALODON/tree/061cd22e). That is 90 since the [December 22 setup version](release-notes-v0.2.0.md), and the [changelog](../CHANGELOG.md) lists every one. All evidence below is synthetic, hosted or from a container unless a row says otherwise. No result comes from an owner's installed machine.

| Added | Evidence so far | Still needed |
| --- | --- | --- |
| [Copy named files back from a backup](file-restore.md) ([#1800](https://github.com/bartytime4life/MEGALODON/pull/1800)) | Tests with made-up backups and receipts. It writes to a new folder and reads every file back. It never replaces a live file, and `restore_eligible` stays false. | A first restore from a real backup, on the owner's machine. |
| [Trap trail for a web site](trap-trail.md) and a [bait note that names a decoy address](host-tripwires.md#a-note-that-names-a-decoy-address) ([#1803](https://github.com/bartytime4life/MEGALODON/pull/1803), [#1805](https://github.com/bartytime4life/MEGALODON/pull/1805)) | Tests with made-up visitors and logs, and one walk on a test server that only this computer can reach. Both only alert. | A trail on a real site, and a note on a real home network. |
| More [web server logs, login logs and Linux families](supported-systems.md) ([#1824](https://github.com/bartytime4life/MEGALODON/pull/1824), [#1825](https://github.com/bartytime4life/MEGALODON/pull/1825)) | Made-up logs, and stock container images without a network. The weekly distribution job passed its [first hosted run](https://github.com/bartytime4life/MEGALODON/actions/runs/52557666957). | Logs from a real server. IIS was tested only on lines made from Microsoft's description. |
| [A warning when a log could not be read](supported-systems.md) ([#1810](https://github.com/bartytime4life/MEGALODON/pull/1810), [#1824](https://github.com/bartytime4life/MEGALODON/pull/1824), [#1826](https://github.com/bartytime4life/MEGALODON/pull/1826)) | Tests with formats the readers do not know, and with Caddy and Traefik logs that leave out the request method. | Another login service's lines can still go unread without its name being given. |
| [Findings for a security log tool](siem-export.md) and a [list of installed packages](package-inventory.md) ([#1825](https://github.com/bartytime4life/MEGALODON/pull/1825)) | Elasticsearch read the ECS file, and a CycloneDX library read the package list. The OCSF file was only checked against its schema. | A load into the owner's own tool. |
| Windows desktop visit, its report and its reader ([#1801](https://github.com/bartytime4life/MEGALODON/pull/1801), [#1802](https://github.com/bartytime4life/MEGALODON/pull/1802), [#1804](https://github.com/bartytime4life/MEGALODON/pull/1804), [#1806](https://github.com/bartytime4life/MEGALODON/pull/1806)) and [hardware names](workstation-validation.md) ([#1808](https://github.com/bartytime4life/MEGALODON/pull/1808)) | PowerShell fixtures and made-up readings. The hosted Windows job runs the fixtures. | A visit on a real Windows 11 desktop. The checks do not show that MEGALODON uses less of a real PC. |

The [coverage ledger](cybersecurity-coverage.md) now credits two of these features. On December 29 the owner approved ID-06 as implemented and RC-04 as partial or held, because [#1800](https://github.com/bartytime4life/MEGALODON/pull/1800) added a restricted file restore. The other 34 rows keep their December 17 basis, `4f368b5e`. Stage 0 stays offline, general AI remains UNBOUND and release remains on HOLD.

## December 28 source

**Review basis** · [Main at 061cd22e](https://github.com/bartytime4life/MEGALODON/tree/061cd22e), with CI green on that commit · Stage 0 · UNBOUND / HOLD.

`main` gained nine first-parent merges after the December 27 review basis at [`188ec75f`](https://github.com/bartytime4life/MEGALODON/tree/188ec75f759dcaa4953812032f5a2ad2946b9d1d). All evidence below is synthetic, hosted or browser-based unless a row says otherwise; no result comes from an owner's installed machine.

| Added | Evidence so far | Still needed |
| --- | --- | --- |
| [Lab attack rehearsal and break-in stories](redteam.md) ([#1783](https://github.com/bartytime4life/MEGALODON/pull/1783)) | Synthetic rehearsal verified in two network namespaces. `megalodon drill --stories` runs five break-ins through the real detectors with a shadow response pass that writes nothing. | A real lab run is gated on the owner declaring lab targets. One lab's counts are not an accuracy rate. |
| [Offline mail check](mail-check.md) ([#1793](https://github.com/bartytime4life/MEGALODON/pull/1793), [#1794](https://github.com/bartytime4life/MEGALODON/pull/1794)) | Tests with synthetic `.eml` files. Reads one saved message offline and reports phishing and malware marks without opening a link, loading a picture, running an attachment or sending anything. It never says a message is safe. | A check on real mail on the owner's machine. |
| Extension inventory, exposure rank, [cross-host advice](fleet.md) and a traveled-session web rule ([#1794](https://github.com/bartytime4life/MEGALODON/pull/1794)) | Synthetic tests. `extensions` is a kept scheduled check; `exposure rank` shows in the HUD; `fleet advise` offers an on-demand cross-host suggestion that sends nothing; `WEB_SESSION_TRAVELED` (MEDIUM) reports a session label seen from a new place. | An owner run on an installed machine. |
| HUD, scheduling and Live-PC capture guards ([#1795](https://github.com/bartytime4life/MEGALODON/pull/1795), [#1796](https://github.com/bartytime4life/MEGALODON/pull/1796), [#1797](https://github.com/bartytime4life/MEGALODON/pull/1797)) | Synthetic and browser checks: stale counters cleared on adapter changes, redundant dashboard updates skipped, the extension check scheduled, and Live-PC capture and verify guarded. | A check on the owner's desktop. |
| [Coverage claim-check guard](cybersecurity-coverage.md) ([#1798](https://github.com/bartytime4life/MEGALODON/pull/1798)) | A report-only check that surfaces a proposed coverage row still citing a producing test or source file, for a human re-read. It never fails `--check` or rewrites a status. | Tooling only; no capability claim. |

The [coverage ledger](cybersecurity-coverage.md) was last assessed at `4f368b5e` and credits none of these. One row, ID-06 (whole-organization asset ownership and observation gaps), is built (`megalodon fleet assets`) but still reads proposed; its correction is pending an owner edit. (Approved December 29; see the section above.) These are source observations. Stage 0 stays offline, general AI remains UNBOUND and release remains on HOLD.

## December 27 source review

The [December 22 setup pin](release-notes-v0.2.0.md) precedes [65 changes through #1777](https://github.com/bartytime4life/MEGALODON/compare/0a23b800bffc484f646acb30cefed652ba1e1716...188ec75f759dcaa4953812032f5a2ad2946b9d1d). An installed shortcut can still open an older copy. [Identify the running build](updating.md) before comparing its controls with this table.

| Question | Evidence in the December 27 source | Limit |
| --- | --- | --- |
| Why is my Zeek setup different? | [HUD setup](zeek-hud.md) · [Installer tests](../tests/test_zeek_install.py) | The pinned build offers the guide. The later Ubuntu source adds a build option. |
| Can I combine two SSH counts? | [Retry study](ssh-incident-review.md) · [Inspection tests](../windows/tests/test_inspection.py) | Sensor clocks and coverage differ. Counts alone cannot establish duplicates or successful blocks. |
| Was a later stage visible? | [Incident review](attack-stages.md) · [Stage mapping](../megalodon/attack_stage.py) · [Tests](../tests/test_attack_stage.py) | A check that first ran later cannot establish coverage at the time. Unknown coverage leaves the question open. |
| Did maintenance install a fix? | [Windows report](windows-maintenance-kit.md) · [Reader](../megalodon/maintenance_snapshot.py) · [Tests](../tests/test_maintenance_snapshot.py) | The kit collects evidence for review. It performs no installation. Missing providers leave gaps. |

[History and review method](wiki/project-history.md) · [Source inventory](history/2026-12-27/README.md). These are source observations. Stage 0 stays offline, general AI remains UNBOUND and release remains on HOLD.

## December 23 client guides and install run

The [evaluation brief](client-brief.md) collects what has been shown to work and what is still open. It adds one new observation: an install, uninstall and reinstall in a disposable Linux container from `59b5952`, with saved data kept. [Steps and limits](client-brief.md#install-and-removal-run). The accuracy receipts were replayed at the same source on [synthetic edge cases](how-it-works.md#where-the-rules-miss). The Windows pictures show Demo mode drawn on Linux and are not a Windows result. No coverage status changed. Stage 0 offline · general AI UNBOUND · release HOLD.

## December 23 operator guide

[Source reviewed at daaa9858](https://github.com/bartytime4life/MEGALODON/tree/daaa9858d66400d44efdd87231b0a5b01a440c73) includes the packaged Windows updater. [Desktop identity and rule checks](windows-field-guide.md#packaged-desktop-updater) have separate results. The earlier README installation pin remains unchanged. An already running process can predate the selected shortcut.

The [operator handbook](operator-guide.md) and [field exercises](wiki/field-exercises.md) explain how to evaluate the software. Teaching counts, worksheet answers and interface illustrations add no native receipts. The extended history, cleanup and AI features listed as proposals remain proposals. Stage 0 offline · general AI UNBOUND · release HOLD.

**December 22 field review** · [Source at d1ccd0d and 13 open issues](field-review-2026-12-22.md) · [Windows installation evidence](windows-field-guide.md#local-combined-updater). The setup pin below remains unchanged. The local combined updater is outside that pin and the reviewed repository.

## December 22 source

**Review basis** · [Main at 0a23b800](https://github.com/bartytime4life/MEGALODON/tree/0a23b800bffc484f646acb30cefed652ba1e1716), with CI green on that commit · Stage 0 · UNBOUND / HOLD.

`main` gained 11 first-parent commits after `82c7c357`. The [December 22 change log, part 2](documentation-refresh-2026-12-22-part-2.md) lists them. The README setup blocks selected this commit until December 31.

| Added | Evidence so far | Still needed |
| --- | --- | --- |
| [Guardian requests](guardian.md) ([#1695](https://github.com/bartytime4life/MEGALODON/pull/1695)) | Synthetic tests and a scripted rehearsal show that unlisted actions, made-up targets, stale cases and wrong codes are refused, and that one approved action can be undone. | A real incident on an owner's machine. No agent or model is included or accepted. |
| [Agent connection](guardian-connection.md) ([#1698](https://github.com/bartytime4life/MEGALODON/pull/1698)) | A restricted SSH login and a standard test client on one machine. | A second computer and a real agent in the lab. NVIDIA NOCA has not been installed, connected or tested with MEGALODON. |
| [Approval screen](guardian.md#approve-on-screen) ([#1709](https://github.com/bartytime4life/MEGALODON/pull/1709), after this commit) | Synthetic tests, and a real browser on one Linux machine: approve and deny worked, and only the approved file moved. | A real incident. Where root runs the scheduled checks, the screen shows a terminal command and cannot approve. |
| [Malware check](malware-check.md) ([#1695](https://github.com/bartytime4life/MEGALODON/pull/1695)) | Tests with a synthetic signature. | Current ClamAV signatures on your machine. Detection rates are unknown. A later change adds an optional [daily check](malware-check.md#run-it-every-day) that only alerts. |
| Windows rule refresh, clock recovery and grouped alerts ([#1689](https://github.com/bartytime4life/MEGALODON/pull/1689), [#1691](https://github.com/bartytime4life/MEGALODON/pull/1691), [#1697](https://github.com/bartytime4life/MEGALODON/pull/1697)) | Offline and hosted Windows checks. #1691 reports one refresh on an installed copy. | A clean Windows 11 installation, plus display and keyboard review of the new timeline. |
| Setup pin moved to 0.2.0 | Hosted Linux lifecycle and Windows synthetic runs passed on this tree. | The [Mac runs](release-notes-v0.2.0.md#evidence-behind-the-december-22-setup-pin) were still queued on December 22. |

## December 21 source

**Review basis** · [Main at 82c7c357](https://github.com/bartytime4life/MEGALODON/tree/82c7c3579faecbb430df25a0cf163880384da08a), with CI green on that commit · Stage 0 · UNBOUND / HOLD.

`main` gained 24 first-parent commits after the December 20 review ended at `8f2b9f4b`. The [December 22 change log](documentation-refresh-2026-12-22.md) lists them with new pictures of the workspace.

| Added | Evidence so far | Still needed |
| --- | --- | --- |
| [Windows monitoring candidate](../windows/WINDOWS-MONITOR.md) ([#1685](https://github.com/bartytime4life/MEGALODON/pull/1685)) | Hosted Windows checks passed. The pull request reports an upgrade on one existing PC. | A clean Windows 11 installation, consent and driver setup, restart, stop and repair. Independent review. |
| [Your own networks outside private space](threat-detection.md#your-own-networks-outside-private-space) ([#1684](https://github.com/bartytime4life/MEGALODON/pull/1684), [#1686](https://github.com/bartytime4life/MEGALODON/pull/1686)) | Synthetic tests show detection treats them as internal and blocking refuses to target them. | A check on a machine whose network uses such addresses. No firewall was changed in testing. |
| [Asset register](fleet.md#your-asset-register) and [recovery objectives](host-backup-evidence.md#recovery-objectives) ([#1683](https://github.com/bartytime4life/MEGALODON/pull/1683)) | Synthetic tests of the commands and their hourly jobs. | Your own list and targets. Both jobs stay off until you create the files. |
| [Beacon rules on public lab data](public-dataset-cases.md#tqh-c2-results-21-dec-2026) ([#1676](https://github.com/bartytime4life/MEGALODON/pull/1676)) | `BEACON_COMB` fired in 25 of 36 beacon windows and 6 of 36 benign windows. | Representative local data. One lab's counts are not an accuracy rate for your network. |
| HUD capture status, setup guidance and finding timeline ([#1678](https://github.com/bartytime4life/MEGALODON/pull/1678), [#1679](https://github.com/bartytime4life/MEGALODON/pull/1679), [#1681](https://github.com/bartytime4life/MEGALODON/pull/1681), [#1682](https://github.com/bartytime4life/MEGALODON/pull/1682)) | Browser checks with synthetic data. | A check on the owner's desktop. |

The [coverage ledger](cybersecurity-coverage.md) was assessed at `4f368b5e` and credits none of these.

## December 20 defense platform

**Malware Elimination Gateway And Layered Operations Defense Online Network** is a local-first cyber defense platform under development. Its core connects bounded observations to rule findings and an SQLite audit history. Threat intelligence adds context. AI assistance is being tested against evidence that a person can inspect.

[37 commits since the December 17 evening review](https://github.com/bartytime4life/MEGALODON/compare/4f368b5e55eac02da049a1a2930e9e554f62beb7...8f2b9f4b91ba22616a934f0ab57c4b5c03b95818) · [Source at #1654](https://github.com/bartytime4life/MEGALODON/tree/8f2b9f4b91ba22616a934f0ab57c4b5c03b95818) · **Stage 0 · UNBOUND · HOLD**

This is a source comparison. The [setup pin](#which-build-am-i-reading), a running desktop and a tested release each need their own evidence.

### December 20 follow-up through [8346f1e0](https://github.com/bartytime4life/MEGALODON/tree/8346f1e0c1897259906a4229d237551f79ea5e3f)

| Question | Recorded behavior | Limit |
| --- | --- | --- |
| Did the receiver accept an alert? | [Optional webhooks](off-machine-alerts.md) count a 2xx status without waiting for an unused response body. | Delivery is off by default. Acceptance cannot establish that a person saw the alert. |
| Can reviewers rehearse withdrawing a component? | The [synthetic exercise](../contracts/lab-component-review/v1/README.md) uses a fictional case and receipt schema. | No live component change or operator authorization follows. |
| Is the VM exercise approved? | [The M06 packet](lab-vm-review-plan.md) records the proposed environment and limits. | **PROPOSED_HOLD**. The plan grants no execution authority. |

### Follow one investigation

**Illustrative case** · A workstation contacts a different group of destinations after an application update. A supplier notice also appeared today. How much can you conclude?

1. **Check the recording.** Compare the same time window, sensor coverage and units. A larger share of records can coincide with fewer bytes. [HUD comparisons](wiki/visual-tour.md) and [report breakdowns](https://github.com/bartytime4life/MEGALODON/pull/1635) make those distinctions visible.
2. **Test an alternative explanation.** [Layered review](layered-activity-review.md) separates a shift in hourly counts (`VOLUME_SHIFT`) from a change in peers (`DESTINATION_DRIFT`). Check whether the updater explains the timing. Missing baseline history limits the comparison. [#1629](https://github.com/bartytime4life/MEGALODON/pull/1629) and [#1646](https://github.com/bartytime4life/MEGALODON/pull/1646) cover finding review and baseline changes.
3. **Check applicability independently.** Match the exact CVE across Ubuntu notices and supplier records. Compare the affected release with independently verified package evidence. Timing alone cannot connect the advisory to this traffic. [#1641](https://github.com/bartytime4life/MEGALODON/pull/1641) · [#1642](https://github.com/bartytime4life/MEGALODON/pull/1642) · [#1643](https://github.com/bartytime4life/MEGALODON/pull/1643)
4. **Write a defensible handoff.** Record the observed change, the alternative explanation and the missing version check. [#1644](https://github.com/bartytime4life/MEGALODON/pull/1644) rejects unsupported claims of safety in model notes. [#1654](https://github.com/bartytime4life/MEGALODON/pull/1654) preserves findings while reporting unknown freshness for invalid or future result times in the [security report](security-report.md).

### Research and integration boundaries

| Project | What the reviewed source supports | What still requires evidence or approval |
| --- | --- | --- |
| [ARTEX](https://github.com/BaaRai/ARTEX) | [Offline triage](artex-findings-triage.md) reads a saved findings export and checks a defensive plan. | A saved finding cannot establish present exposure or successful remediation. |
| [MISP](https://github.com/MISP/MISP) | [#1631](https://github.com/bartytime4life/MEGALODON/pull/1631) added feed import and local event export. [#1650](https://github.com/bartytime4life/MEGALODON/pull/1650) added [share-check](misp-export.md) for event files. | Review the recipient, fields and sharing authority separately. Checking a file sends nothing. |
| [CVE Project](https://github.com/CVEProject) | [INTEL](cve-records.md) connects exact IDs with dated notices, supplier statements and published versions. Stage 0 refuses remote fetches. | Package presence, applicability and patch status require local verification. |
| [libsignal](https://github.com/signalapp/libsignal) | Research question only. Could a future handoff protect sensitive material while keeping the operator in control? | No integration claimed. Any proposal needs a data-flow review covering recipients, consent, metadata and retention before implementation. |

### What changed on the desktop

| Task | Source change | Evidence limit |
| --- | --- | --- |
| Open or maintain a copy | [Finder launcher](https://github.com/bartytime4life/MEGALODON/pull/1623), [leaner packaging](https://github.com/bartytime4life/MEGALODON/pull/1648) and [app-only maintenance](https://github.com/bartytime4life/MEGALODON/pull/1645) | Verify the selected checkout and running build after an update. |
| Review readiness | [System Health Center](https://github.com/bartytime4life/MEGALODON/pull/1651) explains results and [optional tool checks](https://github.com/bartytime4life/MEGALODON/pull/1652). [Local receipts](https://github.com/bartytime4life/MEGALODON/pull/1653) distinguish Mac checks from manual Windows answers. | [Setup evidence](gui-quick-start.md) cannot establish active sensing or native parity. Linux remains the reference desktop. |
| Summarize activity | [Daily briefing and histories](https://github.com/bartytime4life/MEGALODON/pull/1637) show stored evidence across apps, storage, sensors and AI. | A history can have gaps. A model selection or READY response cannot establish [general AI acceptance](qwen-runtime-unbound.md). |

## Which build am I reading?

| Checkpoint | What it identifies | Where to look |
| --- | --- | --- |
| [56a24439](https://github.com/bartytime4life/MEGALODON/commit/56a244392e1e7a5230f5bb8d871adf6e7f2d933f) | The earlier 34-change review starting at December 15 source `753ec1ab` | [Dated change log](documentation-refresh-2026-12-17.md) |
| [93441c30](https://github.com/bartytime4life/MEGALODON/commit/93441c30d456b3d01cc0b6ff88146e1c5201b3fa) | The earlier README setup target, version **0.1.0**. The 35-change comparison ends here. | [Earlier setup evidence](release-notes-v0.2.0.md#evidence-behind-the-december-17-setup-pin) |
| [7d805a38](https://github.com/bartytime4life/MEGALODON/commit/7d805a3827a27857938b75ee1845cede063ffa74) | **0.2.0** in [package source](../megalodon/__init__.py) following #1611. Includes the Mac shortcut and Finder update workflow. | [Mac launch options](source-evaluation-setup.md#macos-details) and [update choices](updating.md#macos-core-evaluation) |
| [4f368b5e](https://github.com/bartytime4life/MEGALODON/commit/4f368b5e55eac02da049a1a2930e9e554f62beb7) | Latest `main` at the evening review (#1615). The December 17 visual edition and coverage reassessment use this commit. | [Evening change log](documentation-refresh-2026-12-17-evening.md) |
| [82c7c357](https://github.com/bartytime4life/MEGALODON/commit/82c7c3579faecbb430df25a0cf163880384da08a) | `main` through December 21 (#1685). The workspace captures use this commit. | [December 22 change log](documentation-refresh-2026-12-22.md) |
| [0a23b800](https://github.com/bartytime4life/MEGALODON/commit/0a23b800bffc484f646acb30cefed652ba1e1716) | The README setup target from December 22 to 31, version **0.2.0**: `main` through December 22 (#1698). The project timeline and guardian diagram use this commit. | [Setup evidence](release-notes-v0.2.0.md#evidence-behind-the-december-22-setup-pin) and [part 2 change log](documentation-refresh-2026-12-22-part-2.md) |
| [8db225b0](https://github.com/bartytime4life/MEGALODON/commit/8db225b0b0e02e1935dfcbc79a454680c82e4b28) | The README setup target from December 31 to January 2, version **0.2.0**: `main` through December 31 (#1839). | [Setup evidence](release-notes-v0.2.0.md#evidence-behind-the-december-31-setup-pin) and [changelog](../CHANGELOG.md) |
| [1893b45e](https://github.com/bartytime4life/MEGALODON/commit/1893b45e8fd0aaeadbbe2653376cd6bbd74c514f) | README setup target, version **0.2.0**: `main` through January 2 (#1891). | [Setup evidence](release-notes-v0.2.0.md#evidence-behind-the-january-2-setup-pin) and [changelog](../CHANGELOG.md) |

A checkout, a selected installation and a running process can all differ. Record the revision, selected release and full package digest before comparing results. Verify [release provenance](release-provenance.md) independently. Keep Stage 0, UNBOUND and HOLD separate from package versioning.

The [offline Local AI acceptance workbench](local-model-acceptance-workbench.md)
is a separate preparation path for supplied evidence files. It preserves
UNBOUND / HOLD and adds no native observation, model execution or acceptance.
The dated source snapshots, counts and operational results below retain their
original scope.

## December 17 evening: detectors, host checks and one combined PR

**Review basis** · [Main at 4f368b5e](https://github.com/bartytime4life/MEGALODON/tree/4f368b5e55eac02da049a1a2930e9e554f62beb7), with CI green on that commit · Stage 0 · UNBOUND / HOLD.

Seven first-parent commits reached `main` after `56a24439`. The [evening change log](documentation-refresh-2026-12-17-evening.md) lists them. The main additions are:

- **Slow and quiet activity.** The slow-attack rules, `LATERAL_NEW_EDGE`, `DIRECT_IP_CONNECT` and the hourly [rhythm check](rhythm-check.md).
- **Web servers.** An hourly [web-crash check](host-tripwires.md#web-worker-crashes-web-crashes).
- **HUD.** A read-only **Host checks** panel in Findings, which shows the latest kept result of each scheduled check.

Every detector result comes from [synthetic receipts](detector-accuracy-receipts.md). None of them measures accuracy on a real network.

[PR #1617](https://github.com/bartytime4life/MEGALODON/pull/1617) combined the two proposals open that evening. It merged later on December 17 as [`33046295`](https://github.com/bartytime4life/MEGALODON/commit/33046295). The checks below were open at the merge.

| Change | What to check before acceptance |
| --- | --- |
| [Feed warninglists](threat-feeds.md), [CVE records](cve-records.md) in INTEL and the [trusted certificate watch](trust-store.md), from [#1616](https://github.com/bartytime4life/MEGALODON/pull/1616) | Refresh a warninglist and the CVE list once on a networked workstation, then compare a known CVE with its published record. Run `megalodon trust baseline` before relying on `trust check`. Downloads from the container were not tested. |
| TShark reads DNS answers, so `DIRECT_IP_CONNECT` works in HUD capture and in saved-capture replay | Checked with TShark 4.2.2 and a synthetic capture only. Run one HUD capture with DNS names on and confirm the skipped-row count stays small. |
| The rare-letter-pair signal for `DGA_DOMAIN` ([#1612](https://github.com/bartytime4life/MEGALODON/pull/1612)) | It was merged into the #1611 branch after #1611 had already landed, and reached `main` through #1617. Held-out public-suffix names gave 0.7% false positives in that PR's own measurement. |

## December 17 source and Mac evaluation

**What shipped to source.** The [December 17 change log](documentation-refresh-2026-12-17.md)
covers 34 first-parent changes between the December 15 installation pin
and [main at `56a24439`](https://github.com/bartytime4life/MEGALODON/tree/56a244392e1e7a5230f5bb8d871adf6e7f2d933f).
If you followed the December 16 review below, the two later additions are
the offline [three-review comparison](local-ai-first-value.md#compare-three-supplied-reviews-offline)
and the [Ubuntu update center](updating.md#ubuntu-update-center).
At that review the setup blocks selected `93441c30`, the merge of #1603 ([0.2.0 release notes](release-notes-v0.2.0.md)). [Identify your copy](updating.md)
before comparing it with a newer checkout.

**Mac evaluation.** [PR #1603](https://github.com/bartytime4life/MEGALODON/pull/1603),
merged December 17 as `93441c30`, includes the original Mac work from [closed PR #1596](https://github.com/bartytime4life/MEGALODON/pull/1596).
It adds a [Finder launcher](source-evaluation-setup.md#set-up-the-local-mac-app),
a private, signed-in sample with its own loopback port, cancellable version
checks and a grouped install command for selected missing Homebrew tools.
The dashboard checks locations. Use the [private ClamAV and AIDE controls](macos-install-readiness.md#prepare-clamav-and-aide)
in the local app for functional checks.

| Question | Evidence from one Apple Silicon evaluation | Limit |
| --- | --- | --- |
| Will a second dashboard disturb the first? | The synthetic session used 8798 while 8797 was occupied. Its stop and cleanup left the first listener in place. | Session code and loopback HTTP were exercised separately from Finder. |
| Which tools answered? | TShark, Zeek, Suricata, YARA, ClamAV and AIDE returned version results. The check skipped the Lynis script. | Timing and memory apply to those commands. They do not measure continuous monitoring. |
| Can ClamAV load official signatures? | Main and daily CVD verification passed. One generated ordinary file scanned clean. | No personal files or malware samples were scanned. Detection effectiveness remains unmeasured. |
| Does AIDE catch a change? | The baseline matched, a one-byte edit to a disposable copy registered one changed file, and restoring it matched again. A different source revision triggered a mismatch without replacing the baseline. | Four selected MEGALODON source files only. The initial source still needs independent review. |

The initial sandbox blocked the Rosetta query and bundled AppKit startup.
In a later trial of [PR #1596 at `f6e06487`](https://github.com/bartytime4life/MEGALODON/tree/f6e0648763edbf9c76a2743eadd1687afb7f17d6),
Launch Services opened the app and handed off to Chrome on one prepared
Apple Silicon checkout. The Linux operations and history views reported
unavailable data. In the [dedicated Mac sample page](source-evaluation-setup.md#read-the-mac-sample-dashboard)
follow-up, a prepared macOS 26.7.3 run showed 13 stored events, zero
detections and zero action records. Chrome opened the receipt and the
Mac software check without polling Linux operations or history.
A clean first installation, independent operator
review and Intel run remain open under [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254).
Stage 0 stays offline, operational AI stays **UNBOUND** and release acceptance
stays **HOLD**.

### Earlier review snapshot

Before consolidation into #1603 on December 17, GitHub listed 15 open pull requests, including
the Mac work above. These proposals are outside the count of 34 merged
changes. Follow the linked reviews for their current disposition.

| Area | Proposals |
| --- | --- |
| Daily use | [HUD failure states](https://github.com/bartytime4life/MEGALODON/pull/1586), [workspace layout](https://github.com/bartytime4life/MEGALODON/pull/1587), [Help search](https://github.com/bartytime4life/MEGALODON/pull/1592) |
| Sensors and detections | [Rhythm checks](https://github.com/bartytime4life/MEGALODON/pull/1585), [operator-started Zeek sessions](https://github.com/bartytime4life/MEGALODON/pull/1588), [rollback replay tests](https://github.com/bartytime4life/MEGALODON/pull/1597) |
| INTEL and evidence | [KEV changes](https://github.com/bartytime4life/MEGALODON/pull/1589), [replay and gaps](https://github.com/bartytime4life/MEGALODON/pull/1590), [SQLite index](https://github.com/bartytime4life/MEGALODON/pull/1591), [weekly digest](https://github.com/bartytime4life/MEGALODON/pull/1593) |
| Quality and privacy | [Parser testing](https://github.com/bartytime4life/MEGALODON/pull/1594), [saved report summary](https://github.com/bartytime4life/MEGALODON/pull/1595), [release provenance](https://github.com/bartytime4life/MEGALODON/pull/1598), [private contribution details](https://github.com/bartytime4life/MEGALODON/pull/1599) |

## December 16, 2026 Central · workspace review

**Review basis** · [Main at 56a24439](https://github.com/bartytime4life/MEGALODON/tree/56a244392e1e7a5230f5bb8d871adf6e7f2d933f) · Stage 0 · UNBOUND / HOLD.

Open **Reports → Weekly INTEL digest** for up to 64 returned reviews across
seven UTC dates, including today. [How to read the digest](efficient-recording-reports.md#weekly-intel-digest)
explains partial coverage and the local export. The digest works without the
other proposals. Each linked change has its own base comparison, screenshots
and tests. Check the installed revision before looking for its controls.

| Review area | What to check before acceptance |
| --- | --- |
| [Audit and fixes #1586](https://github.com/bartytime4life/MEGALODON/pull/1586) and [workspace layout #1587](https://github.com/bartytime4life/MEGALODON/pull/1587) | Follow links between tabs with the keyboard. Check failure states and the retained disclosures at both widths. |
| [Stories #1590](https://github.com/bartytime4life/MEGALODON/pull/1590) and [KEV news #1589](https://github.com/bartytime4life/MEGALODON/pull/1589) | Compare sampled hours with their source rows. Treat matching product names as leads. Ubuntu notices still need an operator-selected file. |
| [Zeek #1588](https://github.com/bartytime4life/MEGALODON/pull/1588) | Native policy compatibility and capture remain unverified. Keep [producer qualification #445](https://github.com/bartytime4life/MEGALODON/issues/445) open. No packet file is retained. |
| [Metadata index #1591](https://github.com/bartytime4life/MEGALODON/pull/1591) | Review explicit indexing, expiry and isolated recovery. The proposal leaves model enrichment disabled. [#750](https://github.com/bartytime4life/MEGALODON/issues/750) and [#732](https://github.com/bartytime4life/MEGALODON/issues/732) remain separate decisions. |
| [Help #1592](https://github.com/bartytime4life/MEGALODON/pull/1592) | Check task shortcuts with absent tools and confirm glossary and reference results still reach the right tab. |

**Synthetic comparison** · A disposable application of the patches produced
2,116 full static words on HUD, 4,332 in Setup and 2,125 in Help. The base
had 3,825, 8,083 and 4,032 respectively. Counts include folded text. Some
content moved into Evidence and Sensors. These counts cannot measure task
success, production coverage or time saved. The combined local wheel contained
12,473,852 bytes under `megalodon/`, leaving 888,698 bytes with the map allowance.
No installation, host acceptance, live capture or model qualification follows
from this comparison.

## Remaining work after PR 1581

**December 16, 2026 Central** · [Source `93d7a447`](https://github.com/bartytime4life/MEGALODON/tree/93d7a4474c83d23c59ef23851d08b71cdd6a56af) · [CI](https://github.com/bartytime4life/MEGALODON/actions/runs/49976093273) · [Linux browser](https://github.com/bartytime4life/MEGALODON/actions/runs/49976093031)

At this snapshot GitHub listed **14 open issues and no open pull requests**.
[#1581](https://github.com/bartytime4life/MEGALODON/pull/1581) brought the AI receipt viewer, synthetic workspace timeline,
Intrusion Detection exercise and local EPSS ranking together. Keep those
changes together when testing. The [earlier source guide](#december-16-status-and-evidence)
and quick-install commands have different pins. Record the installed package
and selected release before comparing a desktop with this source.

### Proposed order for the next reviews

| Order | Work already in source | What still needs evidence or a change |
| --- | --- | --- |
| 1 · Help quality | [#1481](https://github.com/bartytime4life/MEGALODON/pull/1481) compares two fictional Findings worksheets. [#1575](https://github.com/bartytime4life/MEGALODON/pull/1575) records role decisions and checks desktop prerequisites. | [#1419](https://github.com/bartytime4life/MEGALODON/issues/1419) · Use the [three-way offline comparison](local-ai-first-value.md#compare-three-supplied-reviews-offline) on invented cases first. An independent study must still measure correct answers, mistakes, timeouts and time saved on unseen questions. |
| 2 · INTEL | The [Ubuntu notice view](../megalodon/dashboard_intelligence.py) labels changed rows and can rank by [EPSS](epss.md). [#1548](https://github.com/bartytime4life/MEGALODON/pull/1548) merged into a secondary branch. Its `ki-usn-view` selector is absent at this pin. | Restore just the missing change filter, date ordering and whole-file totals. Test changed, unchanged, new and previous-only notices alongside text search, ranking failure and reset. Check duplicate supplier reports, outages, missing dates and opt-in atlas refresh separately. |
| 3 · Evidence history | [#1553](https://github.com/bartytime4life/MEGALODON/pull/1553) provides a [read-only summary preview](rollup-preview.md). [#1561](https://github.com/bartytime4life/MEGALODON/pull/1561) includes retention and interrupted archive rehearsals. | Show incomplete history and gaps in the HUD. Keep originals protected. Require an independently checked backup, source identity, retention impact and a disposable recovery rehearsal before considering a separate repair decision. |
| 4 · Desktop | [#1511](https://github.com/bartytime4life/MEGALODON/pull/1511) simplifies Ubuntu setup. [#1564](https://github.com/bartytime4life/MEGALODON/pull/1564) covers test directory ownership. The [workstation matrix](workstation-matrix.csv) lists 29 checks. | Start with WS-001 through WS-004. On a disposable installation verify app discovery, permission refusal, update, repair, rollback and removal with history preserved. Check user and system results separately. |
| 5 · Endurance | The [workday profile](workstation-validation.md) exercises a disposable store for eight hours. | Record active time, missing samples and interruptions. Track service memory after warm-up separately from the test process. Compare idle and loaded device writes, database and WAL sizes, retention and controlled restart recovery. |
| 6 · HUD and reports | [#1464](https://github.com/bartytime4life/MEGALODON/pull/1464) consolidates the globe and briefing. [Intrusion Detection](findings-review.md#intrusion-detection) and the [case file](findings-review.md#incident-case-file) support review and export. | Test daily briefing links through Findings, Sensors, Evidence, Setup and Reports with unavailable sources. Verify device relationships against linked metadata, keep simulation and AI notes separate, then test keyboard, touch, narrow screens, reopening exports, page breaks and privacy markings in native print preview. |

### Open decisions by milestone

The issue links below record the remaining decisions at the source pin.
The proposed order above grants no permission for workstation changes,
provider requests, data collection, publication or lab operations.

| Milestone | Remaining gate |
| --- | --- |
| M02 · Telemetry | [#445](https://github.com/bartytime4life/MEGALODON/issues/445) · Resolve the [Zeek 8.0.10 provenance hold](../contracts/zeek-conn-log/v1/qualification/README.md) and verify the producer build and outputs. [#1418](https://github.com/bartytime4life/MEGALODON/issues/1418) · Review the [three synthetic detector receipts](detector-accuracy-receipts.md). Representative accuracy still needs independent labels, a defined population and measured loss. Keep unmeasured rules explicit. |
| M03 · Linux release | [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253) · Assemble [one candidate packet](ubuntu-release-evidence.md) with nine checks, two verified artifacts, installed recovery evidence and separate independent and owner decisions on the same revision. |
| M04 · Local AI | [#750](https://github.com/bartytime4life/MEGALODON/issues/750) · Review [Stage 0 isolation](offline-analysis.md) and work already in progress at the boundary. [#732](https://github.com/bartytime4life/MEGALODON/issues/732) · Verify [model staging](model-library.md), exact artifact identity, cancellation, low space and restart on the intended machine. [#1419](https://github.com/bartytime4life/MEGALODON/issues/1419) · Keep the Help study separate. A saved role or READY reply leaves operational AI **UNBOUND / HOLD**. |
| M05 · Platforms | [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) · [#1485](https://github.com/bartytime4life/MEGALODON/pull/1485) restored setup options. Collect separate same-revision [Apple Silicon and Intel Mac](macos-core-acceptance.md) and [Windows 11 x64](windows-core-acceptance.md) results. Check native launch and the actual setup routes on each. |
| M06 · Isolated lab | [#973](https://github.com/bartytime4life/MEGALODON/issues/973) · Review the mock lifecycle. [#974](https://github.com/bartytime4life/MEGALODON/issues/974) · Record predecessor decisions and the exact [lab plan](lab-gateway-response.md). [#975](https://github.com/bartytime4life/MEGALODON/issues/975) · Passive and alert-only measurements need separate approval. [#976](https://github.com/bartytime4life/MEGALODON/issues/976) · Keep response and rollback qualification on HOLD until the preceding gates and a new explicit decision. |
| M07 · Host evidence | [#1571](https://github.com/bartytime4life/MEGALODON/pull/1571) and [#1573](https://github.com/bartytime4life/MEGALODON/pull/1573) added checks and corrections after the issue descriptions were written. [#1420](https://github.com/bartytime4life/MEGALODON/issues/1420) · Review [boot replay](measured-boot.md) against a known baseline. [#1421](https://github.com/bartytime4life/MEGALODON/issues/1421) · Verify [historical clock uncertainty](clock-quality.md) survives report generation after resynchronization. [#1422](https://github.com/bartytime4life/MEGALODON/issues/1422) · Review [cryptography inventory](crypto-inventory.md) coverage and record gaps for unreadable inputs and abstain on unobserved defaults. |

## December 16 status and evidence

See [remaining work after PR 1581](#remaining-work-after-pr-1581) for the later source snapshot and open decisions.

[Source `6ea337f4`](https://github.com/bartytime4life/MEGALODON/tree/6ea337f4f4d2863d61a165a760adf15a78f0bca6) · [Combined PR #1550](https://github.com/bartytime4life/MEGALODON/pull/1550) · [All documents](documentation-map.md)

**Check your copy first.** This guide covers the December 16 source. The [quick install commands](../README.md#install-directly-from-github) still select December 15 source `753ec1ab`. A new checkout does not update a running desktop. See [which installation you are using](updating.md) before comparing screens or running a test.

| Question | Where to start | What to record |
| --- | --- | --- |
| What triggered this finding? | [Inspect a saved observation](findings-review.md#intrusion-detection) | Source, recorded severity, time range and missing evidence |
| Would a blanket response disrupt ordinary work? | [Read the synthetic comparison](#what-the-simulator-counts) | Cases that must continue, quiet cases and exclusions |
| Why did I get an answer with AI held? | [Trace a manual search](#where-the-answer-came-from) | Returned pages, provider request flag and hold reason |
| Did this process select Stage 0? | [Compare the two launches](#check-the-process-mode) | Mode, filter state and scope |
| Is the installed desktop working? | [Workstation checks](workstation-validation.md) and [assessment limits](workstation-assessment.md) | Installed revision and the result for each exercise actually run |

### Review changes after maintenance

| If a check reports… | Compare it with… | Keep open until… |
| --- | --- | --- |
| [A changed package hook or key](package-sources.md) | Approved source and package maintenance records | The affected source and the reason for the change are clear |
| [A new startup entry](persistence-watch.md) | The service owner and installation history | The entry has an expected purpose |
| [A changed web script](webroot-watch.md) | The deployment manifest and configured roots | The path is accounted for and any coverage gaps are recorded |

### What the simulator counts

![Ten of eighteen synthetic cases matched. Four of six cases meant to continue matched.](../assets/docs/2026-12-16/simulator.svg)

An authorized inventory job is a useful example. A detector can correctly recognize its activity while stopping it would disrupt planned work. The preview counts a case once even if several rules match.

| Synthetic group | Matched | Quiet | Interpretation |
| --- | ---: | ---: | --- |
| Keep running | 4 | 2 | Four potential disruptions |
| Other positive labels | 3 | 5 | Five cases produced no finding from any rule |
| Uncertain labels | 2 | 1 | Excluded from scoring |
| Incomplete replay | 1 | 0 | Excluded after three rows were refused |

The [offline replay](detector-accuracy-receipts.md#shadow-impact-preview) returned 18 cases, 10 matches and four exclusions. Three matches came from excluded cases. It reported `action_status` and `persistence_status` as `not_attempted`. These counts describe the bundled examples only. They cannot estimate how often an installation catches or prevents an intrusion.

### Where the answer came from

From the repository root with the project Python environment active, try a manual search and inspect the separate role record.

```bash
python -m megalodon ai use --use manual --subject reports
python tools/role_binding.py validate config/model-bindings/roles.unbound.json
```

![Manual search returned two guide pages with no provider request. Explain, long_read and search were unbound.](../assets/docs/2026-12-16/manual.svg)

The search returned [recording and reports](efficient-recording-reports.md) and [storage layout](storage-layout.md). The code selected those pages from its index. The response contained `generated: null`, `held: true` and `provider_request_performed: false`. The reason was `OWNER_MODEL_BINDING_NOT_RECORDED`.

The validator returned `VALID` for the **record format**. Each of the three roles was `UNBOUND` and `grants_authority` was false. A saved preference or a successful Setup diagnostic leaves the [binding decision](local-ai-integrations.md#stage-4-the-fence) separate.

### Check the process mode

```bash
python -m megalodon stage0-status
python -m megalodon --stage0-offline stage0-status
```

![The default invocation reported installed_runtime. The explicit Stage 0 invocation reported stage0_offline and an applied seccomp filter.](../assets/docs/2026-12-16/modes.svg)

On the Linux runner, the first command reported `installed_runtime` with the filter `not_selected`. The second reported `stage0_offline`, `effectful_entries_denied: true` and seccomp `applied`. Both reported `acceptance_authority: false`. The mode name alone cannot identify an installed package. Each command describes its own process. Check [platform limits](offline-analysis.md) before comparing a different host.

### Evidence scope

These are source checks on a reconstructed Linux checkout with Python 3.14.4. The diagrams transcribe observed fields and counts. The [station drawing](findings-review.md#intrusion-detection) uses the application's inline artwork with no event selected. No new screenshot, installed-workstation result, model inference, live sensor measurement or release approval accompanies this edition. [Figure sources and checksums](../assets/docs/README.md).

## December 15 status and evidence

[Source `753ec1ab`](https://github.com/bartytime4life/MEGALODON/tree/753ec1ab267e236783987399d96d53c2272b3d91) · [24 changes and checks](documentation-refresh-2026-12-15.md) · [Milestones and open work](documentation-refresh-2026-12-15.md#milestones-and-open-work)

The README setup commands and the [December 15 pictures](wiki/visual-assets.md) both use this commit. At that cutoff, the 14 open issues matched the December 14 list.

| Evidence | What it supports | Remaining decision |
| --- | --- | --- |
| [CI run 49698202569](https://github.com/bartytime4life/MEGALODON/actions/runs/49698202569) | Source tests, wheel and lint passed at this cutoff, with CodeQL, Linux browser, host protection, Stage 0 projection and Qwen zero-effect workflows. | Source checks are not an installed, native or owner acceptance. |
| [Accuracy receipts](detector-accuracy-receipts.md) | Each core rule has a labelled synthetic receipt shown in the Defense Matrix with its uncertainty. The [lab scenario compiler](lab-scenarios.md) sweeps thresholds on a 28-case synthetic corpus. | Operational accuracy stays unknown. DE-06 and [#1418](https://github.com/bartytime4life/MEGALODON/issues/1418) still need representative labelled data. |
| [Web and AI exposure signals](host-tripwires.md#web-log-review-web-review) | Parameter scans, ID walks, AI path probes, exposed AI services and ADB are detected in synthetic replays, with cited defaults in the [ARTEX guide](artex-home-network-defense.md). | No real ARTEX run or home-network capture has been recorded. |
| [ARTEX findings triage](artex-findings-triage.md) | An offline playbook checks an operator's written plan for skipped or misordered urgent steps. | The operator, not MEGALODON, sends any prompt to a model. General Local AI remains **UNBOUND / HOLD**. |
| [Linux tester](megalodon-tester.md) | Checks installed build claims, desktop health and local AI diagnostics from an ordinary account. | A tester report on the owner's PC is separate evidence and not yet recorded here. |
| [Release inventory](open-source-review.md) | Offline wheel inventory comparison, a Reports preview, an SBOM minimum-elements check and recovered package capacity. | The Ubuntu candidate packet in [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253) is still needed. |

## December 14 open-source review

[PR #1486](https://github.com/bartytime4life/MEGALODON/pull/1486) merged at [`4ef97ed0`](https://github.com/bartytime4life/MEGALODON/tree/4ef97ed025b8ca622ed323de5dcad7e8ce615499). The [offline comparison](open-source-review.md#a-comparison-you-can-reproduce) found six groups with 89 bundled file paths in the synthetic image fixture and five with 88 in the older variant. The five common component records matched. Neither fixture establishes release or installation acceptance.

The [CISA-informed plan](open-source-review.md#milestone-plan) covers the 14 open issues in M02–M07. The proposed report, review card and discussion exercise are separate from the implemented packet tools. The earlier source and assessment cutoffs below are unchanged.

## December 14 status and evidence

[Source `b707c30e`](https://github.com/bartytime4life/MEGALODON/tree/b707c30efc4d72306d71cd410d7902a2492ab943) · [75 changes and checks](documentation-refresh-2026-12-14.md) · [Milestones and open work](documentation-refresh-2026-12-14.md#milestones-and-open-work)

| Evidence | What it supports | Remaining decision |
| --- | --- | --- |
| [CI run 49451658219](https://github.com/bartytime4life/MEGALODON/actions/runs/49451658219) | The test, wheel and lint jobs passed at this cutoff. The December 8 dependency failure is historical. | An [Ubuntu candidate packet](ubuntu-release-evidence.md) needs its own recovery and review evidence. |
| [Platform controls](https://github.com/bartytime4life/MEGALODON/pull/1485) | Mac setup can offer a reviewed script download. Windows points to eight publishers. | Native evaluation is open on both Mac architectures and Windows 11 x64. |
| [Review receipts](reference-data.md) | Each core rule has a labelled synthetic result. All three flag one shared authorized example. | DE-06 still needs representative measurements. The exact Zeek producer remains held. |
| [Findings](findings-review.md#offline-guide-pilot-for-issue-1419) | A matched-case guide protocol and source-bound prior context are implemented. | No measured operator benefit or three-way Help result is claimed. |
| [Local AI](local-ai-integrations.md) | Three runtime adapters for Setup, six catalog entries and three saved role choices. | General inference remains UNBOUND / HOLD. Owner acceptance and Stage 0 isolation remain separate. |

Use the [current HUD guide](horizon.md) for the single live connection view. The [December 15 images](wiki/visual-assets.md) use `753ec1ab`. Earlier change logs keep their original cutoffs.

## December 12 setup evidence

| Evidence | What it establishes | What remains open |
| --- | --- | --- |
| [Linux app recipes](https://github.com/bartytime4life/MEGALODON/blob/bb50ad009f3cc7d3ae36aa05669f20b6750170d8/megalodon/tool_installer.py) | 12 standard entries including the runtime. Seven Ubuntu packages, one Python package, two external setup paths and one example model make up the optional set. | A recipe alone cannot establish local availability, service health or data flow. |
| [Mac evaluation builder, PR #1405](https://github.com/bartytime4life/MEGALODON/pull/1405) | An operator-supplied Terminal screenshot shows one successful macOS 26.7.3 (25G342) arm64 run at `68f8e10d`. Seven input checks, icon readback, architecture, ad hoc signature verification and the setup self-test passed. [Merge](https://github.com/bartytime4life/MEGALODON/commit/bb50ad009f3cc7d3ae36aa05669f20b6750170d8) and test head share tree `d016c73cd1a8aeaca2b0b6e85210bdcb21fdf295`. | Screenshot evidence only. Finder launch, Intel, notarization, updates and desktop acceptance remain separate. |

[Choose software](software-downloads.md#choose-a-setup-route) · [Mac readiness](macos-install-readiness.md) · [Evaluation kit design](native-installer-kits.md)

## December 8 status and evidence

The [December 8 change log](documentation-refresh-2026-12-08.md) covers all 66 first-parent commits after the December 6 source cutoff through [`main@7ed6bfb1`](https://github.com/bartytime4life/MEGALODON/commit/7ed6bfb1be996897e5a1474f01176310ec13f34c). The first published the previous log. The other 65 changed the application, packaging, tests or guides. Its [evolution chart](documentation-refresh-2026-12-08.md#the-project-so-far) places this cutoff in the full history since September 6.

Required checks failed at `7ed6bfb1` because [#1203](https://github.com/bartytime4life/MEGALODON/pull/1203) changed one dependency constraint alone. The December 8 review recorded passing push workflows at [`64f8f767`](https://github.com/bartytime4life/MEGALODON/commit/64f8f767234a153f273c7be6c0990a934645e671). [#1217](https://github.com/bartytime4life/MEGALODON/pull/1217) proposed the correction.

| In the application | Verified scope |
| --- | --- |
| Ask the rules-based Evidence assistant about a selected finding while general Local AI analysis is held. | The [Findings guide](findings-review.md#ask-for-another-perspective) lists its fixed questions. It reads returned facts and runs no model. |
| Evaluate the core on a Mac with guided setup and a signed-in readiness view. Linux-only watches refuse on macOS. | [Hosted rows](macos-install-readiness.md#script-and-os-qualification-checklist) cover macOS 15 and 26 on both architectures with Python 3.11 through 3.15. Owned-Mac receipts are still required. |
| Keep the command log, response ledger, quarantine, evidence bundles and fleet history intact when the disk fills. | Source tests passed at `64f8f767`. A current installed run on the owner's PC has its own gate in the [response guide](response-engine.md). |
| Score supplied documentation-help answers offline and compare handoff records. | The [pilot](local-ai-first-value.md) is preparation only. General Local AI remains [UNBOUND](qwen-runtime-unbound.md). |

The [coverage chart](cybersecurity-coverage.md) keeps its December 6 assessment of 36 outcomes. The later commits improve ID-05, DE-04, RS-03, RS-04 and RC-05 inside their existing classifications.

## December 6 status and evidence

The [December 6 change log](documentation-refresh-2026-12-06.md) covers all 60 first-parent commits after the December 4 source cutoff through [`main@ea186ada`](https://github.com/bartytime4life/MEGALODON/commit/ea186ada1f348a428f19aacb60ecd6bae772b5af). The first published the previous log. The other 59 changed the application, packaging, tests or guides.

| In the application | Verified scope |
| --- | --- |
| Follow a saved packet to a matching finding and return to it. Inspect the directional conversation, receipt counters and evidence quality. | [Linux browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/47719344726) used controlled records. Installed-PC capture quality depends on the recording and its receipt. |
| Read account-specific evidence in reports and distinguish it from system schedule metadata. | The [report guide](security-report.md) defines the account boundary. Partial reads and unexamined sources remain visible. |
| Start a Linux desktop update or uninstall from its application menu. | The [update guide](updating.md#linux-application-only) and [removal guide](../UNINSTALL.md#linux-desktop--standard-removal) identify the manager, confirmation and retention rules. Windows and macOS offer [core evaluation](source-evaluation-setup.md). |
| Compare a saved model selection with an offline artifact receipt. | The [workbench](local-model-acceptance-workbench.md) prepares evidence. General Local AI remains [UNBOUND](qwen-runtime-unbound.md). |

The [December 6 coverage chart](cybersecurity-coverage.md) shows each of the 36 assessed outcomes by function and evidence-table ID. Read RS-01 for saved packet review and RC-02 for the scope of tested recovery.

## December 4 status and evidence

The [December 4 refresh](documentation-refresh-2026-12-04.md) pins
[`main@23157a2e`](https://github.com/bartytime4life/MEGALODON/commit/23157a2e205c5bdc8bf8b7bf7e2c779242a93760) and accounts for the 59
commits since the December 2 report. It includes the full commit register and
links the hosted results, artifact metadata and installed-package observation.

| Scope | December 4 readback |
| --- | --- |
| Saved packet review | The **Inspect packets** shortcut and exact linked-packet and conversation views merged. The [Linux browser workflow](https://github.com/bartytime4life/MEGALODON/actions/runs/47393981495) succeeded on synthetic evidence. |
| Installed HUD and native TShark | The installed package visible to this session predates the packet inspector. The TShark version parser correction and temporary-file probe have their own evidence. Native current-installation acceptance stays unverified. |
| Stage 0 and Local AI | Scoped Stage 0 controls and package parity strengthened. Issue #750 stays open and general generation remains UNBOUND. |
| Coverage | [15 Has, 15 Partial / held, 6 Should have](https://github.com/bartytime4life/MEGALODON/blob/e45816423510ac5a6fb9117a0c165d20ca557cdb/docs/cybersecurity-coverage.md) across 36 named outcomes. The December 2 weighted estimate below retains its original basis. |
| Release and owner approval | The Releases collection was empty. The named main ruleset's observed settings and the earlier workflow startup failures are described in the refresh. Effective authorization and deployment require separate evidence. |

## December 3 owner-gate delivery follow-up

At the December 3 readback, the public-repository default blocked
`pull_request_target` before the owner evaluator could start. The active
`main` rules also lacked the required `test` and
`owner-lifecycle-gate/exact-head` checks recorded at the December 2 snapshot
below. The ruleset history records their removal at 5:30 p.m. CT on December 2.
For #1041, the [PR-event run](https://github.com/bartytime4life/MEGALODON/actions/runs/47158563398)
had zero jobs, and the [comment-event run](https://github.com/bartytime4life/MEGALODON/actions/runs/47158796712)
evaluated the same head and posted HOLD for a missing owner record.

The recovery procedure, retired with the gate on December 11 (see the
[retirement record](exact-head-owner-lifecycle.md#the-owner-lifecycle-gate-retired)),
proposed restoring both required checks before applying a one-workflow event
policy. Configuration changes and deliberate hosted canaries require separate
owner approval. Lifecycle approval, technical checks and operational
acceptance remain separate.

## December 2 status and evidence

Source readback, December 2, 2026 (America/Chicago):
[`main@3c218ec1d2f9f33e4a47a5d6d5a130f0efc73368`](https://github.com/bartytime4life/MEGALODON/commit/3c218ec1d2f9f33e4a47a5d6d5a130f0efc73368),
tree `391ae8575b3818e4ecf4ed49f3b8f32220cfc129`, merged through
[PR #1017](https://github.com/bartytime4life/MEGALODON/pull/1017). That tree holds 1,452 tracked files and 238
Markdown paths. This pass adds one document, the [completeness estimate](completeness-vision.md),
so the [catalog](documentation-map.md) indexes 239.

This section records what merged after the [December 1 follow-up](#december-1-follow-up-on-main),
what was checked on December 2, and what works and what does not. The
[December 1 table](#capability-and-remaining-evidence) below still describes each area and links
its guides. **OBSERVED** means source, GitHub state or a hosted result was read. **VERIFIED**
means a named check was run in this pass. A passing check supports only the property and the
environment it exercised.

The TShark failure below is a result at this pinned baseline. The later
[PR #1024 correction](offline-analysis.md#tshark-464-on-ubuntu-26041) accepts
the version line at its own source revision; its real-tool observation and the
remaining AppArmor read limit are recorded separately. This pointer does not
change the baseline result or claim that the owner's installation was updated.

### Merged since the December 1 follow-up

OBSERVED from the source and each pull request. GitHub shows no failed technical check at any of
these merge commits except `wheel-smoke` at #1014's, described in its row.

| Change | What changed | Remaining limit |
| --- | --- | --- |
| [#1004](https://github.com/bartytime4life/MEGALODON/pull/1004) ([`90ac5dd`](https://github.com/bartytime4life/MEGALODON/commit/90ac5dd1a926b254246e0dabbb2f253f255b9661)) | The Stage 0 CI receipt requires a `reader_fixture_probe`: one synthetic input through each in-memory TShark, Zeek and Suricata normalizer, with three input digests, three zero tripwire counts and one control attempt. [Stage 0](offline-analysis.md#stage-0-application-entry-fence--issue-750) | The counts apply during the named normalizer calls. Full reader suites, completed-file I/O, native producers and installed-wheel fixture parity are not covered. |
| [#1005](https://github.com/bartytime4life/MEGALODON/pull/1005) ([`092dda1`](https://github.com/bartytime4life/MEGALODON/commit/092dda1a29b60386810ec1ad36174077f59aef75)), [#1006](https://github.com/bartytime4life/MEGALODON/pull/1006) ([`64e30d2`](https://github.com/bartytime4life/MEGALODON/commit/64e30d2dc03bc6e9f78bc17af7572457d49e2a8b)) | In Stage 0, the dashboard's GET and POST entry methods, its internal POST dispatcher and the exact `POST /api/support-config` route return the fixed HTTP 403 denial before path, header, host, authentication or lock access, also when mode state is unavailable. The receipt adds a `support_route_probe`. [HTTP contract](dashboard-http-contract.md) | In-memory handlers, with a test double capturing the response. The HUD server does not start in Stage 0, so no served request is shown. |
| [#1007](https://github.com/bartytime4life/MEGALODON/pull/1007) ([`1a12a05`](https://github.com/bartytime4life/MEGALODON/commit/1a12a05e8f717a906d21d894778d0834bfe1207d)) | Overlapping Stage 0 confinement calls share the first completed installation result. Status reports `not_applied` until it is published, and each caller gets its own copy. | The Linux x86-64 status command only, as before. |
| [#1008](https://github.com/bartytime4life/MEGALODON/pull/1008) ([`cf77f06`](https://github.com/bartytime4life/MEGALODON/commit/cf77f06694a4d50e91b0d74b49431e900b16c8a9)) | `megalodon drill --fixtures-only` runs network detection in memory and temporary canary, persistence and program-integrity fixtures, and reports the native ransomware, listener, ancestry and alert checks as `SKIPPED`. It cannot be combined with `--alerts`, and Stage 0 refuses it. [Drill](self-test-drill.md) | Controlled fixtures. This profile exercises no live capture, native watcher or alert delivery. |
| [#1009](https://github.com/bartytime4life/MEGALODON/pull/1009) ([`8b3fcb2`](https://github.com/bartytime4life/MEGALODON/commit/8b3fcb249d7c46b37e8626d1bf7f504d3afe2088)) | Threat-feed freshness treats a validation time ahead of the local clock as unknown and stale. A future check or validation time cannot defer a refresh. [Feeds](threat-feeds.md) | The local clock is the reference. |
| [#1012](https://github.com/bartytime4life/MEGALODON/pull/1012) ([`2addea5`](https://github.com/bartytime4life/MEGALODON/commit/2addea520c8ef85cb56c81293b62138db165efe8)) | The service-health diagnostic reads a shadow-response report split over several journal messages, within one service invocation and output stream, and says whether the latest complete report lists coverage gaps. [Diagnostic](scheduling.md#read-only-workstation-diagnostic) | With no complete report visible, shadow coverage stays unverified. |
| [#1014](https://github.com/bartytime4life/MEGALODON/pull/1014) ([`95f881d`](https://github.com/bartytime4life/MEGALODON/commit/95f881d530e369efd990f47ff3e4d0d19c10e8ff)), [#1015](https://github.com/bartytime4life/MEGALODON/pull/1015) ([`73155d7`](https://github.com/bartytime4life/MEGALODON/commit/73155d7d0cf44550721b848a902c13d2345d1ff2)) | `schedule install --system` refuses, before it takes a baseline or writes a unit, when root's units would run code an account other than root could change; `plan` lists that code under `untrusted`. Root's units run the Python that ran `schedule`, as `python3 -s -P -m megalodon`, and every link on the way must be root's. [Scheduling](scheduling.md#roots-units-run-only-code-root-alone-can-change) | Nothing is run to find this out. Units written before the check keep running as written until `install` is run again, and user units are not checked. `wheel-smoke` [failed](https://github.com/bartytime4life/MEGALODON/actions/runs/46833008808) at #1014's merge commit: one test started a child Python with `PYTHONHOME` set to the virtual environment's folder. #1015 fixed the test, and the job has passed from its merge commit on. |
| [#1018](https://github.com/bartytime4life/MEGALODON/pull/1018) ([`f661aae`](https://github.com/bartytime4life/MEGALODON/commit/f661aae05e5fc865a575c252995b97122b0d0f80)) | The HUD opens on **Defense overview**. Its four cards, **Protect this PC**, **Monitor network**, **Review findings** and **Local AI**, open existing views and show the last verified protection state and the current capture or sensor view. A link to a section selects its workspace, opens the section that holds it and restores focus and scroll. [HUD guide](hud-workflow.md) | The cards open existing workflows; host protection still needs its preview and OS authorization. Hosted browser acceptance passed at the merge commit, with controlled fixtures. |
| [#1017](https://github.com/bartytime4life/MEGALODON/pull/1017) ([`3c218ec`](https://github.com/bartytime4life/MEGALODON/commit/3c218ec1d2f9f33e4a47a5d6d5a130f0efc73368)) | With no approved model binding, **Local AI** shows **General AI analysis is paused**, the badge **Analysis paused** and a link to model setup. **Ask** needs a model check that confirmed inference; a token edit, an authorization refusal or a binding failure clears it. A finished request no longer moves focus out of the workspace in use. [UNBOUND fence](qwen-runtime-unbound.md#what-the-hud-shows-while-unbound) | Presentation and readiness controls. The binding and the operator authorization gates decide inference, as before. The pull request reports native browser verification as pending in its sandbox; hosted browser acceptance passed at the merge commit. |
| [#1010](https://github.com/bartytime4life/MEGALODON/pull/1010), [#1011](https://github.com/bartytime4life/MEGALODON/pull/1011), [#1013](https://github.com/bartytime4life/MEGALODON/pull/1013), [#1016](https://github.com/bartytime4life/MEGALODON/pull/1016) | A CodeQL action update; the rootkit IPv6 test picks a port no IPv4 socket holds; the ruff gate adds B007 and B017. [Dependency policy](dependency-policy.md) | Test and tooling changes. |

### What works, with the evidence for it

| Claim | Evidence | What it does not show |
| --- | --- | --- |
| The automated suite passes at this source | OBSERVED: hosted [CI](https://github.com/bartytime4life/MEGALODON/actions/runs/46952405186) at `3c218ec`. The source and packaged suites each logged **10,464 passed, 109 skipped and 768 subtests passed**; lint, wheel smoke and SQLite lock acceptance succeeded. VERIFIED on the owner's PC: the [local run](#local-suite-on-the-owners-pc) logged **10,486 passed, 87 skipped and 768 subtests passed**, with no failure. | Fixtures and synthetic inputs. The skips are opt-in native, live and platform lanes. |
| The scoped hosted lanes pass | OBSERVED at `3c218ec`: [Linux browser](https://github.com/bartytime4life/MEGALODON/actions/runs/46952404942), [CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/46952405208), [host protection](https://github.com/bartytime4life/MEGALODON/actions/runs/46952405160), [Qwen zero-effect](https://github.com/bartytime4life/MEGALODON/actions/runs/46952404817) and [Stage 0 parity](https://github.com/bartytime4life/MEGALODON/actions/runs/46952404842). PR #1017's head `d26d9e7d514f8e6749c426945b73324692a8eb2e` has the same tree; its [Windows synthetic core](https://github.com/bartytime4life/MEGALODON/actions/runs/46945944197), [macOS synthetic sample](https://github.com/bartytime4life/MEGALODON/actions/runs/46945943932), [Linux installer](https://github.com/bartytime4life/MEGALODON/actions/runs/46945944231), [recovery rehearsal](https://github.com/bartytime4life/MEGALODON/actions/runs/46945944094), [installed-wheel recovery](https://github.com/bartytime4life/MEGALODON/actions/runs/46945944275) and [release-subject](https://github.com/bartytime4life/MEGALODON/actions/runs/46945944285) lanes succeeded. | Controlled fixtures, fresh namespaces and packaging. The Windows and macOS lanes are narrow synthetic samples. |
| The detection paths answer controlled inputs on the owner's PC | VERIFIED: `python -m megalodon drill --fixtures-only` from this source. The network, canary, persistence and program-integrity checks passed, the profile skipped the four native and alert checks, and none failed. | The standard drill, with its native watcher checks, was not run in this pass. |
| The scheduled protection is installed and running on the owner's PC | VERIFIED with the [read-only diagnostic](scheduling.md#read-only-workstation-diagnostic) at 2026-12-02 19:41 UTC, on Ubuntu 26.04.1 with systemd 259. Both systemd managers were reachable, with 24 services and 15 timers. The nine always-running services (process ancestry, container escapes, credentials, devices, egress, listeners, ransomware, web root and the HUD) were live with no restart across the 12-second sample. Eleven timers' latest trigger matched a finished service run. | Startup and exit status. Sensor coverage, and the items in the next table, are separate. |
| Repository structure and documentation hold together | VERIFIED: the static audit exits 0 with 290 static controls, no duplicate IDs and no missing anchors. The build-input inventory and the M06 fixture bytes verify. After this pass's edits, the catalog lists each of the 239 Markdown paths once, 1,842 local file and anchor targets resolve with none missing, and the Wiki projection prepares 16 files. | Static structure and navigation targets. External URLs are not crawled, and nothing is published. |

### What does not work, is held, or is not shown

| Item | State at readback | Evidence and tracking |
| --- | --- | --- |
| Offline TShark analysis on the owner's PC | **Not working.** VERIFIED: `python -m megalodon.offline --source tshark` on a synthetic capture ends `failed` with `UNRECOGNIZED_ANALYZER_VERSION`, and the opt-in lane `MEGALODON_TEST_TSHARK=1` fails `test_system_tshark_headers_only` the same way. TShark 4.6.4 prints `TShark (Wireshark) 4.6.4.`, and the adapter expects a space or `(` after the version. Ubuntu 26.04.1's AppArmor profile for `/usr/bin/tshark` also refuses capture files outside temporary folders, even through an inherited descriptor. | No issue filed at readback. The suite's own TShark cases use a fixed 4.6.0 banner, so CI does not show this. [Note in the offline guide](offline-analysis.md#tshark-464-on-ubuntu-26041) |
| Local AI analysis | **Off in this release, by design.** The canonical record is `UNBOUND` with owner decision `NOT_RECORDED`, and generation is refused before provider access. Model selection, staging, verification and the fixed READY diagnostic remain. | [Fence](qwen-runtime-unbound.md) · [#732](https://github.com/bartytime4life/MEGALODON/issues/732) open · open [#1022](https://github.com/bartytime4life/MEGALODON/pull/1022) rewords the HUD's message |
| Zeek producer qualification | Open. The readers accept closed-profile logs; no native Zeek producer is qualified. | [#445](https://github.com/bartytime4life/MEGALODON/issues/445) |
| Stage 0 | Partial: entry fences, and kernel confinement of the Linux x86-64 status command. The owner's PC runs in ordinary mode. The diagnostic lists six always-running watches there as Stage 0 conflicts and reports acceptance as HOLD. | [#750](https://github.com/bartytime4life/MEGALODON/issues/750) |
| Response coverage on the owner's PC | The latest complete shadow report is a pass **with reported gaps**, and no absolute SQLite network input is set, so that engine does not read the HUD's network findings. For the four user watches that answer at once (credentials, devices, egress, ransomware), the diagnostic finds no enforcement policy and no recovery journal in that account. Enforcement is off without a policy, so those watches decide and record. Root's policy was not read. | VERIFIED by the diagnostic. [Naming the HUD's findings](response-engine.md#network-findings-from-the-installed-hud) |
| Installed revision on the owner's PC | Behind `main`. The user units run from the install checkout at `73155d7` (#1015), three commits before this source: #1018, #1016 and #1017. The HUD runs the managed release installed at 2026-12-02 18:41 UTC from that checkout, which was last updated at 16:25 UTC, so it is INFERRED to predate the Defense overview and the Local AI notice. The release record names a package digest, not a commit. The root units run from `/opt/megalodon`, whose commit the unprivileged diagnostic cannot read. | VERIFIED by the diagnostic and the install record; the HUD was not opened in this pass. |
| Sensor coverage on the owner's PC | Unverified for container escapes, devices, the HUD, ransomware and web root: the diagnostic witnessed a start or a running process only. Four daily timers (program integrity, report, exposed secrets, known-vulnerable software) had no trigger in the current boot. The system container and eBPF checks' baselines are not visible without root. | VERIFIED by the diagnostic as gaps |
| Tamper check on the owner's PC | Its timer runs end with exit status 1, the status the checks use for findings. | VERIFIED by the diagnostic; the findings were not read in this pass. [Tamper guide](tamper-detection.md) |
| M06 lab and prevention | Synthetic only: mock intent, expiry and rollback receipts and a fixed packet corpus. No native lab run. | [#973](https://github.com/bartytime4life/MEGALODON/issues/973), [#974](https://github.com/bartytime4life/MEGALODON/issues/974), [#975](https://github.com/bartytime4life/MEGALODON/issues/975), [#976](https://github.com/bartytime4life/MEGALODON/issues/976) open |
| Windows and macOS | Narrow synthetic CI lanes. No native parity. | [Platform gates](platform-baseline.md) |
| Release | None published: GitHub's releases list was empty at readback. | [Release evidence](ubuntu-release-evidence.md) |
| Wiki and Site | The last Wiki publication ran for #1000's source ([run](https://github.com/bartytime4life/MEGALODON/actions/runs/46783549443)). Pages changed in this pass are unpublished until they merge and the publisher runs. Site parity was not read. | [Site scope](../site/README.md) |
| Owner lifecycle gate | Retired December 11, 2026. VERIFIED by ruleset readback at 16:20 UTC: the active main ruleset requires only the `test` status, with strict up-to-date enforcement, and no approving review. The `owner-lifecycle-gate` workflow was removed afterwards. | [Retirement record](exact-head-owner-lifecycle.md) |
| Detection accuracy and host-file restore | Unchanged: no representative labeled measurement, and `restore_eligible` stays false. | [Layered evaluation](layered-evaluation.md) · [backup evidence](host-backup-evidence.md) |

### Local suite on the owner's PC

VERIFIED at `3c218ec`, in a pristine detached copy of the source, on Ubuntu 26.04.1 with Python
3.14.4. The [CONTRIBUTING command](../CONTRIBUTING.md#controlled-pytest-execution-in-ci) ran as an
ordinary desktop user with a private `HOME`, pytest plugin autoload off and inherited and ambient
capabilities dropped: **10,486 passed, 87 skipped and 768 subtests passed** in 349 seconds. None
failed. The skips are the opt-in live PAM, sshd, nginx and journal checks (32), the private
inspector rehearsal (11), cases that need root, eBPF or file capabilities, and single opt-in tool
lanes such as TShark, ClamAV, YARA and Chrome.

An earlier run in this pass moved pytest's temporary folder under the home folder with
`--basetemp`. Ten tests failed there, and all ten pass at the default location. Two bind Unix
sockets whose path became too long. Four expect a program in a temporary folder to be reported as
one. Four hand real TShark a capture that AppArmor then refuses. The suite's result depends on
pytest's temporary folder staying under `/tmp`.

### Open tracking at readback

Seven issues were open: [#445](https://github.com/bartytime4life/MEGALODON/issues/445), [#732](https://github.com/bartytime4life/MEGALODON/issues/732), [#750](https://github.com/bartytime4life/MEGALODON/issues/750), [#973](https://github.com/bartytime4life/MEGALODON/issues/973), [#974](https://github.com/bartytime4life/MEGALODON/issues/974),
[#975](https://github.com/bartytime4life/MEGALODON/issues/975) and [#976](https://github.com/bartytime4life/MEGALODON/issues/976). Four pull requests were open and are not part of this source:
[#1019](https://github.com/bartytime4life/MEGALODON/pull/1019) (a ruff rule), [#1020](https://github.com/bartytime4life/MEGALODON/pull/1020) (the live ancestry test), [#1021](https://github.com/bartytime4life/MEGALODON/pull/1021) (service health reading
root's `-s -P` units, and the install message about eBPF tracers) and [#1022](https://github.com/bartytime4life/MEGALODON/pull/1022) (the Local AI
wording). GitHub counted 938 merged pull requests and 56 closed issues.

The [completeness estimate](completeness-vision.md) turns this table into a rough figure for how
much of MEGALODON is built and how much is proven. It is a judgment, not a measurement.

## December 1 capability and evidence map

Source readback, December 1, 2026 (America/Chicago):
[`main@857bb610d0e470c39dad8a13e1634be90e93b32b`](https://github.com/bartytime4life/MEGALODON/commit/857bb610d0e470c39dad8a13e1634be90e93b32b),
tree `d17c63d54dddc75918af223bac2abedd63b84859`. The reconstructed tree matched
all 1,451 tracked files. The [catalog](documentation-map.md) indexes all 238
tracked Markdown paths, including 14 Wiki source pages. The
[specification](../SPECIFICATION.md) and [security review](../SECURITY_REVIEW.md)
define the governing constraints. The November records below preserve their
original source and test scope.

### Capability and remaining evidence

| Area | OBSERVED in the source | Evidence and work still needed |
| --- | --- | --- |
| Packet admission, rules, and SQLite | Admit bounded metadata, apply three fixed default heuristics, and keep private linked findings, run receipts and retained evidence. Flow summaries and extra configured signals are distinct inputs. [Rules](detector-acceptance.md) · [admission](jsonl-admission.md) · [storage](storage-layout.md) | Unit and acceptance fixtures cover validation and bounds. Representative sensor loss, sustained workload, and independently labeled detection outcomes need measurement. |
| HUD and operator workflows | The Linux loopback HUD presents Findings, Sensors, recorded history, local reports and Setup. Protected controls have their own admission checks. A completed run, current service state and admitted data are separate observations. [Operator guide](wiki/operator-guide.md) · [HTTP contract](dashboard-http-contract.md) | Hosted browser acceptance runs controlled journeys. Repeat on the installed operator PC with actual sources, degraded states, and assistive technology. |
| Detection and campaign review | Pattern reviews and campaign rules join bounded observed evidence. Campaign attribution distinguishes observed actors and shared infrastructure. Grouped signals support review. [Layered evaluation](layered-evaluation.md) · [campaign rules](automated-campaigns.md) | The 25-case replay reports reviews in 8 of 10 investigation-useful and 4 of 10 ordinary cases, with five indeterminate cases excluded from both denominators. Real-world attribution, false-alert workload and detection accuracy require independent labels and exposure measures. |
| Sensor imports and companions | Bounded JSONL, TShark and Zeek readers, closed Suricata producer and consumer contracts, plus separately configured local collectors and optional tools. [Offline analysis](offline-analysis.md) · [integrations](integration-hub.md) · [background tools](background-tools.md) | Reader fixtures and declared producer profiles have scoped tests. Native Zeek identity, loaded scripts and writer settings, same-build outputs and provenance remain open. Suricata and TShark deployment evidence has its own lane. [Zeek #445](https://github.com/bartytime4life/MEGALODON/issues/445) |
| Host checks and reports | Host posture, package and boot integrity, persistence, credentials, listeners, devices, containers, traces, log integrity, auth logs and local review produce scoped records. Native tests for selected logging mechanisms have dated receipts. [Host security](host-security.md) · [report](security-report.md) · [tripwires](host-tripwires.md) | Verify current installed coverage, privileges, journal rotation/vacuum, loss under load and desktop login-manager behavior. Missing sources or unreadable history limit a report's conclusions. |
| Services and notifications | Read-only service-health tool, generated systemd units, optional alert destinations and explicit delivery workflows. [#967](https://github.com/bartytime4life/MEGALODON/pull/967), [#969](https://github.com/bartytime4life/MEGALODON/pull/969), [#970](https://github.com/bartytime4life/MEGALODON/pull/970) and [#998](https://github.com/bartytime4life/MEGALODON/pull/998) cover launcher and alert-error paths. [Scheduling](scheduling.md) | [#993](https://github.com/bartytime4life/MEGALODON/pull/993) supplies the diagnostic. Live manager counters, native timer clocks, service-account settings and delivery on the installed PC need readback. The ransomware alert classification gap at this pin was resolved in the [follow-up](#december-1-follow-up-on-main). |
| Effects and rollback | The network metadata planner records plans. Separate Linux host-input protection and operator controls use bounded approvals. Opt-in host enforcement uses its own policy and recovery ledger. [Host protection](host-protection.md) · [response](response-engine.md) · [recovery](enforcement-recovery-acceptance.md) | Isolated packet tests cover finite cases. Installed policy interaction, service identity, long-running fault recovery and native rollback need their own evidence. M06 prevention has a separate gate. |
| Evidence and incident exchange | Explicit file review, evidence bundles and verification, fleet/timeline and separately configured shipping. Entity lookup matches the relevant action kind. [File inspection](file-inspection.md) · [collection](evidence-collection.md) · [shipping](evidence-shipping.md) · [#991](https://github.com/bartytime4life/MEGALODON/pull/991) | Verify custody, privacy, load and delivery failure handling before operational use. Host bundles may contain local artifacts that fall outside packet metadata. |
| AI and model staging | Explicit fixed-catalog staging and verification, saved model selection, and a fixed no-telemetry response diagnostic. Canonical operational generation remains `UNBOUND` with owner decision `NOT_RECORDED`. [Binding](../config/model-bindings/qwen.unbound.json) · [runtime boundary](qwen-runtime-unbound.md) | Browserless cancellation checks cover request scoping. Live provider cancel/compute release, reviewed model provenance and loaded identity, signed evaluation and owner acceptance are outstanding. [Staging #732](https://github.com/bartytime4life/MEGALODON/issues/732) · [cancellation evidence](ai-control-plane.md#november-28-browserless-cancellation-simulation) |
| Stage 0 | A process-local admission latch refuses named effectful entries. [#997](https://github.com/bartytime4life/MEGALODON/pull/997) adds seccomp to the fresh Linux x86-64 Stage 0 status command. Workflow receipts cover scoped refusal and source/wheel status parity. [Boundary](offline-analysis.md#stage-0-application-entry-fence--issue-750) | Startup and trusted imports precede the filter. Existing writable descriptors retain write capabilities, permitted reads continue, and other processes remain outside the filter. Other architectures, complete entry coverage, independent review, and owner disposition remain open. [#750](https://github.com/bartytime4life/MEGALODON/issues/750) |
| M06 VM lab | Mock intent, expiry and rollback receipts plus a fixed synthetic packet corpus and source oracles. The lab issue records a staged Ubuntu image and package inventory. [Lab guide](lab-gateway-response.md) · [mock #973](https://github.com/bartytime4life/MEGALODON/issues/973) | Predecessor and exact plan disposition, guest sensor and firmware provenance, isolation and resource budgets, and separately authorized native passive and alert-only evidence. Prevention needs its own later decision. [Plan #974](https://github.com/bartytime4life/MEGALODON/issues/974) · [passive #975](https://github.com/bartytime4life/MEGALODON/issues/975) · [prevention #976](https://github.com/bartytime4life/MEGALODON/issues/976) |
| Installation, recovery and compatibility | Per-user Linux installation, opt-in startup, SQLite restoration to a new destination, and read-only host backup evidence. Hosted Windows and macOS jobs cover narrow synthetic lanes. [Setup](local-pc-setup.md) · [recovery](sqlite-recovery-contract.md) · [platforms](platform-baseline.md) | Installed-PC service and recovery behavior, real backups and restore drills, and wider native platform parity need targeted receipts. |
| Delivery and publication | CI, staged package verification, GitHub Wiki projection and the separate Site viewer have distinct workflows. [Wiki publication for #919](https://github.com/bartytime4life/MEGALODON/actions/runs/45888852941) succeeded. The GitHub releases list was empty at readback. [Release evidence](ubuntu-release-evidence.md) · [Site scope](../site/README.md) | Current Site/live Wiki parity, release acceptance and deployment require their own readbacks. Passing CI is evidence of the selected checks. |

### Checks and changes in status

All workflow results in this section are **OBSERVED** from GitHub for the
named revision. At `857bb610d0e470c39dad8a13e1634be90e93b32b`, the push runs
for [CI](https://github.com/bartytime4life/MEGALODON/actions/runs/46767998436),
[Linux browser](https://github.com/bartytime4life/MEGALODON/actions/runs/46767998651),
[CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/46767998438),
[host protection](https://github.com/bartytime4life/MEGALODON/actions/runs/46767998607),
[Qwen zero-effect](https://github.com/bartytime4life/MEGALODON/actions/runs/46767998410)
and [Stage 0 parity](https://github.com/bartytime4life/MEGALODON/actions/runs/46767998409)
succeeded. The source and packaged suites each logged **10,408 passed, 88
skipped and 747 subtests passed**. The CI identity-artifact jobs were skipped on that push.

PR #998 candidate `4c9679e6d55d5e35d420822b48f863692dc5b548` has the same tree.
The candidate-only [Windows synthetic core](https://github.com/bartytime4life/MEGALODON/actions/runs/46754894341),
[macOS synthetic sample](https://github.com/bartytime4life/MEGALODON/actions/runs/46754894273),
[Linux installer](https://github.com/bartytime4life/MEGALODON/actions/runs/46754894114),
[Ubuntu recovery rehearsal](https://github.com/bartytime4life/MEGALODON/actions/runs/46754894172),
[installed-wheel recovery](https://github.com/bartytime4life/MEGALODON/actions/runs/46754894237)
and [release-subject](https://github.com/bartytime4life/MEGALODON/actions/runs/46754894189)
lanes succeeded. Their scope remains candidate fixtures and packaging.

The [preceding packaged run](https://github.com/bartytime4life/MEGALODON/actions/runs/46754855384/job/143027535465)
failed an IPv4 assertion in the IPv6 rootkit test. That test was unchanged
between the failed and passing trees. The cause remains unverified, so repeatable
isolated test coverage remains work.

**VERIFIED for this review:** the pinned service-health classifier omitted an
external alert-transport label for a synthetic scheduled ransomware watch.
The explicit-alert control produced the label. The verification used the
classifier in memory with no live service or alert delivery. See the
[scheduling limitation](scheduling.md#read-only-workstation-diagnostic).

The local documentation, platform, Wiki, diagnostic and synthetic lab
selection passed 137 tests. Catalog equality, local links, generated Wiki
projection, repository static audit, Python compilation and CLI help passed.
The M06 fixture checker verified the retained bytes. The 25-case layered replay
checked 841 evidence references with zero provenance errors or permutation
differences. These runs establish the named checks on this tree.

### December 1 follow-up on main

**OBSERVED** at
[`a9307feb9229449a330d7e3dea83878a9e017043`](https://github.com/bartytime4life/MEGALODON/commit/a9307feb9229449a330d7e3dea83878a9e017043),
tree `c5a34b6bf24a350257d3c4d99ac5e1260ce05b88`.
[PR #1001](https://github.com/bartytime4life/MEGALODON/pull/1001) adds
implicit ransomware alert-transport classification to the diagnostic and
distinguishes missing optional settings from settings it cannot read or parse.
The classification comes from diagnostic inputs. Actual delivery and installed
service-account readability still need workstation evidence.
[PR #1002](https://github.com/bartytime4life/MEGALODON/pull/1002) replaced
port-availability-dependent IPv4 exclusion in the rootkit regression with
deterministic address-family assertions and kept a separate positive IPv6
listener check.

The merged tree matches PR #1001 head
`1c03ae94042fe9bd18543be9ac32231e1875dc3a`. Its hosted [source
suite](https://github.com/bartytime4life/MEGALODON/actions/runs/46786465737/job/143137593201)
and [packaged suite](https://github.com/bartytime4life/MEGALODON/actions/runs/46786465737/job/143137593323)
each logged 10,413 passed, 88 skipped and 747 subtests passed. The
[Stage 0 evidence readback](offline-analysis.md#stage-0-evidence-readback)
records the distinct scoped denial and package projection results on the merge
commit.

## November 28 cancellation simulation

**VERIFIED, scoped workspace result** at
[`6eb9efb4d56cb478fa2436158fceda5b6b2aec07`](https://github.com/bartytime4life/MEGALODON/commit/6eb9efb4d56cb478fa2436158fceda5b6b2aec07):
the existing browserless AI cancellation harness passed as a standalone Node
invocation. The [run record and reproduction command](ai-control-plane.md#november-28-browserless-cancellation-simulation)
pin the source/harness bytes and distinguish fake timers, simulated replies,
and client-side assertions from live acceptance. This run is separate from
the historical suite counts below. No model or service ran; actual provider
termination and CPU/GPU resource release remain untested by this check.

## November 26 source and acceptance map

**Source basis (America/Chicago)** — [`main@e2bafb3f52d5d7f827557d83b43c81017f645a4b`](https://github.com/bartytime4life/MEGALODON/commit/e2bafb3f52d5d7f827557d83b43c81017f645a4b),
tree `ccf2d076c7c0f2b9fd56b5727770498176cdcffe`, merged through [PR #918](https://github.com/bartytime4life/MEGALODON/pull/918).
All 1,393 tracked blobs were matched and the reconstructed Git tree reproduced
the same tree ID. The [catalog](documentation-map.md) accounts for all 234
tracked Markdown paths. The specification and security review define the
contracts. Historical records below retain the scope and source of their runs.

**How to read this page.** **OBSERVED** means source, GitHub state or a hosted
result was directly read. **VERIFIED** means a named check was rerun in this
audit. A successful scoped test supports only the property and environment
it exercised. Source availability, a configured installation, native execution,
independent review, owner approval, and release or publication each require
their own evidence.

### What the source implements

| Area | OBSERVED at the pinned tree | Evidence still needed |
| --- | --- | --- |
| Network core and storage | Bounded packet metadata admission, fixed SYN/port/DNS heuristics, private SQLite, linked event/detection/run records, retention and bounded reads. Extra [threat signals](threat-detection.md) use separate inputs and settings. [Core specification](../SPECIFICATION.md) · [storage](storage-layout.md) | Representative traffic and independent labels, source-loss accounting, long-running load, and production alert workload. No packet payloads or payload-derived hashes in the packet evidence ledger. |
| HUD and evidence | Linux loopback UI, Findings and provenance inspector, Sensors, connection views, retained history, reports, Help, and protected Setup/actions. Evidence readers and separately authorized action routes have distinct contracts. [HTTP contract](dashboard-http-contract.md) · [operator guide](wiki/operator-guide.md) | Current owner-PC installation and accessible real-data walkthrough, including degraded source states and assistive technology. Hosted browser cases use controlled fixtures. |
| Offline and optional sources | Bounded JSONL and offline TShark/Zeek inputs, pinned Suricata closed-profile producer/reader/consumer contracts, scoped optional ClamAV/Lynis/AIDE/Nmap workflows and configured background collection. [Offline analysis](offline-analysis.md) · [companions](background-tools.md) · [integrations](integration-hub.md) | Distinguish tool presence, running status, admitted data and producer qualification. [Zeek #445](https://github.com/bartytime4life/MEGALODON/issues/445) remains open. Fixture coverage does not qualify native Zeek or a deployed Suricata, live capture or IPS. |
| Layered detection | Retained pattern reviews combine bounded evidence and disclose uncertainty. The documented rolling comparison produced reviews in **8 of 10 investigation-useful** and **4 of 10 ordinary** synthetic cases. Five indeterminate cases are outside those denominators. [Evaluation and oracle limits](layered-evaluation.md#current-rolling-window-comparison) | Representative independent labels, deployment exposure/time denominators, false-alarm workload, source overlap and loss, and acceptance thresholds. Synthetic results are workload examples. |
| Host posture and live watches | Baseline/drift checks, observations for process ancestry, credentials, egress, containers, persistence, boot, binaries, logs and other host surfaces. Scoped Linux exec/connect tracing adds short-lived observations and exposes gaps. [Scheduling and coverage](scheduling.md) · [host security](host-security.md) | Distribution/kernel/privilege coverage, buffer loss under sustained load, native journald rotation/vacuum, and clean install or upgrade acceptance. A baseline describes the files and state read during a window. |
| Host reports and local review | `megalodon report` reads saved checks, watch history, incidents and setup. `megalodon review` can run a fixed command after confirmation. Listener and web-root watch history uses separate bounded logs. [Report and review](security-report.md) · [results source](../megalodon/results.py) | Account coverage, migration under live operating conditions, operator workflow and alert delivery. A missing input is visible where the report can identify it. |
| Response and containment | The metadata planner records plans. The Linux HUD has separate scoped, expiring containment and host-input policy. The host response engine records decisions in shadow mode. Separate policy-pinned, default-off enforcement can act only through configured guards and records recovery outcomes. [Host protection](host-protection.md) · [response](response-engine.md) · [enforcement](enforcement.md) | Native installed-policy verification and rollback evidence. Timed process recovery depends on later invocations, access to the same journal and usable target identity. [Recovery acceptance](enforcement-recovery-acceptance.md) |
| Artifacts and external delivery | Explicit confined structural/file identification and optional YARA inspection, evidence collection and verification, opt-in alerts/heartbeat/shipping/fleet workflows. [File inspection](file-inspection.md) · [collection](evidence-collection.md) · [shipping](evidence-shipping.md) · [fleet](fleet.md) | Per-tool confinement and coverage on the target, review of enabled destinations and data, delivery failure and recovery drills. Host bundles and reports can contain sensitive local artifacts and are distinct from packet metadata. |
| Model preparation and AI | Explicit installed-model discovery/selection, saved preferences, offline component verification/staging, and a fixed no-telemetry diagnostic have separate scopes. Canonical record is `UNBOUND`, operator decision `NOT_RECORDED`, and operational generation is refused before provider access. [Binding record](../config/model-bindings/qwen.unbound.json) · [runtime fence](qwen-runtime-unbound.md) | [#446](https://github.com/bartytime4life/MEGALODON/issues/446) was closed by the owner on November 2 Central time. Authenticated provenance, loaded-byte attestation, signed corpus/model evaluation, provider confinement, independent review and acceptance remain unproved by that closure. [#732](https://github.com/bartytime4life/MEGALODON/issues/732) remains open for model staging/library follow-up. |
| Stage 0 | At this November pin, the fresh-process application latch refused named entry points, with source/wheel parity and scoped effect tripwires. Fixed companion schedules and host watch schedules belong to other modes. The December map above records the later Linux x86-64 kernel confinement. [Application fence](offline-analysis.md#stage-0-application-entry-fence--issue-750) | [#750](https://github.com/bartytime4life/MEGALODON/issues/750) remains open for isolation beyond this one process, complete entry coverage, other architectures and acceptance. A process-local fence cannot undo work that already started. |
| Installation and recovery | Per-user Linux installation, loopback service and opt-in login startup. Explicit SQLite backup/restore targets new databases. Host backup/test receipt validation is read-only and leaves `restore_eligible` false. [Setup](local-pc-setup.md) · [SQLite recovery](sqlite-recovery-contract.md) · [host receipt scope](host-backup-evidence.md) | An installed workstation, real backups and restore drill, native storage fault evidence and an operator-approved recovery path. Synthetic recovery and source/wheel smoke cover bounded scenarios. |
| Platform, delivery and publication | Linux is the reference. Windows and macOS have narrow synthetic CI jobs. Packaging, Wiki projection and release-evidence workflows have separate entry points. The Site is a separately published address-free snapshot viewer. [Platform gates](platform-baseline.md) · [release evidence](ubuntu-release-evidence.md) · [Site scope](../site/README.md) | Native platform parity, an accepted release packet and current Wiki/Site parity. GitHub's releases endpoint returned no published releases when inspected. |

### Recent merged changes and pending work

| Change | What the evidence covers | Remaining limit |
| --- | --- | --- |
| [#902–#908](https://github.com/bartytime4life/MEGALODON/pull/908) | Bounded kernel-record use for short-lived process/connection observations and scheduler wiring, with unit and synthetic controls for attribution and dropped records. | Kernel/privilege variants, read failures, actual ring-buffer loss, and live workload under the installed service profile. |
| [#909](https://github.com/bartytime4life/MEGALODON/pull/909), [#910](https://github.com/bartytime4life/MEGALODON/pull/910), [#912](https://github.com/bartytime4life/MEGALODON/pull/912) | Checks separate findings from execution or delivery errors. Enforcement orders containment before collection when both are authorized. Log/journal checks preserve the reviewed verification floor. An unreadable required archive digest remains a gap and is retried. | Native journald rotation and vacuum acceptance remain open. Scope includes reviewed logs that could be read and compared. [Log guide](log-integrity.md) |
| [#911](https://github.com/bartytime4life/MEGALODON/pull/911), [#913](https://github.com/bartytime4life/MEGALODON/pull/913)–[#917](https://github.com/bartytime4life/MEGALODON/pull/917) | Guided review and coverage-aware reports. Listener/web-root history is retained per watch. Fixture regressions cover one-time migration, retries, order, file admission and lock refusal. | The migration lock is advisory. A report reflects saved results, accessible configuration and recorded gaps. [Merged #918](https://github.com/bartytime4life/MEGALODON/pull/918) restores tamper finding summaries, subjects, timestamps and gaps after the limited #916 output. [Tamper guide](tamper-detection.md) |


### Merged after this audit basis

These are not part of the pinned audit above. Each PR's own description lists its tests, mutation controls
and hosted checks; the hosted checks passed on each merged head, and its merged tree was compared with the
tree tested before it.

| Change | What the evidence covers | Remaining limit |
| --- | --- | --- |
| [#920](https://github.com/bartytime4life/MEGALODON/pull/920) ([`208923a`](https://github.com/bartytime4life/MEGALODON/commit/208923acef2c27629d377834f065e89664a6ca01)) | OBSERVED: `AUTOMATED_CAMPAIGN` in the response engine, for one address making many different attempts of several kinds within minutes, CRITICAL across two sensors. The network sensor keeps running when one packet crosses four rules. Unit, property and end-to-end tests with mutation controls. [Guide](automated-campaigns.md) | Measures pace and breadth, not who is typing. One address at a time: a campaign spread over many addresses is not joined. No live attack traffic. |
| [#921](https://github.com/bartytime4life/MEGALODON/pull/921) ([`87cb4e4`](https://github.com/bartytime4life/MEGALODON/commit/87cb4e44ceff2d9a92c4cd99fd3479fcba608e4f)) | OBSERVED: a finding counts against the address it says acted (its source, or its one address), so an address under attack is never taken for the attacker. | A finding naming several addresses and no source is not counted. |
| [#922](https://github.com/bartytime4life/MEGALODON/pull/922) ([`f84f4c8`](https://github.com/bartytime4life/MEGALODON/commit/f84f4c8b32efadc09991cade0e206556150ebcd8)) | OBSERVED: the auth log as a response source (`auth_log`). Failed-login bursts, spraying and logins after failures are decided once across passes, and count toward campaigns. `ignore_addresses` keeps the owner's scanners out. Tests use findings built from placeholders. [Response engine](response-engine.md) | No live auth log in the test environment; reading logs is covered by auth-review's own tests. Suricata alerts stay out of responses. |
| [#923](https://github.com/bartytime4life/MEGALODON/pull/923) ([`237c606`](https://github.com/bartytime4life/MEGALODON/commit/237c6069265e73eb3aed02f34203eb76ca060c86)) | OBSERVED: agent lures (`canary plant --lure`). A note to AI agents names an account no one has; a login tried as it is `LURE_FOLLOWED` (CRITICAL), with how soon after the note was read. A campaign that followed a lure is reported as AI-driven. [Host tripwires](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work) | Evidence, not certainty: a careful person can follow a lure, and so would the owner's own assistants if one were planted where they work. `noatime` filesystems give no timing. |
| [#924](https://github.com/bartytime4life/MEGALODON/pull/924) ([`4296200`](https://github.com/bartytime4life/MEGALODON/commit/429620032fc83cfa1c2468339875dba14dbf9ebd)) | OBSERVED: the systemd journal as the auth log (`auth_log = "journal"`, `auth-review --journal`), read only with `journalctl`. A repeat within auth-review's cooldown is held back across passes, however a read starts. The real `journalctl` (systemd 255) was run against an empty journal. | No journal with entries was available, so reading real entries is not shown; the format is the documented `short-iso-precise`, and a line of it parses. |
| [#925](https://github.com/bartytime4life/MEGALODON/pull/925) ([`3481efc`](https://github.com/bartytime4life/MEGALODON/commit/3481efc0b08dc92b4bb6ccdb94819886d7d43b00)) | OBSERVED: web lures. The lure also names a page no page links to; a request for it in an nginx or Apache access log is `LURE_FOLLOWED` (`web-review`, `web_log`). `--web-readable` lets a web server running as another user serve the note. | No real web server was available; the formats are shown read with placeholder lines. Only lure pages are looked for. Behind a reverse proxy on another machine, the address logged is the proxy's. |
| [#927](https://github.com/bartytime4life/MEGALODON/pull/927) ([`c9e0e31`](https://github.com/bartytime4life/MEGALODON/commit/c9e0e31b25ee4cc6bfc0bc02e6dba1a1348c02ee)) | OBSERVED: campaigns are also judged by network (a /24, or an IPv6 /64, settable). Different attempts from at least `min_addresses` (3) of its addresses within minutes are one `AUTOMATED_CAMPAIGN`, which names and would block those addresses, never the network. This lifts #920's one-address limit. [Guide](automated-campaigns.md#spread-over-one-network) | One network at a time: a campaign spread over unrelated networks (a botnet, residential proxies) is not joined. Unrelated attackers in one busy shared range would be. No live attack traffic. |
| [#928](https://github.com/bartytime4life/MEGALODON/pull/928) ([`26947a1`](https://github.com/bartytime4life/MEGALODON/commit/26947a15947f3b5becc8400384621e4a8331ebc8)) | OBSERVED: follow-up to #927, which merged before these were pushed. One attack repeated from many addresses no longer crowds out different ones in what a network keeps between passes. An address ignored or protected since its attempts no longer counts toward its network, and is not named. | As for #927. |
| [#929](https://github.com/bartytime4life/MEGALODON/pull/929) ([`500120b`](https://github.com/bartytime4life/MEGALODON/commit/500120b2a4afcddefa7a8d56f6b1e58690e30b1a)) | OBSERVED: opt-in live check (`MEGALODON_TEST_LIVE_JOURNAL=1`). Placeholder messages written to a real systemd 255 journal are read back: auth and authpriv but not daemon, times in UTC to the microsecond, and the engine reads it without a gap. This lifts #924's empty-journal limit. [Host tripwires](host-tripwires.md) | Run here against a journald started by hand, not by systemd. |
| [#930](https://github.com/bartytime4life/MEGALODON/pull/930) ([`01af530`](https://github.com/bartytime4life/MEGALODON/commit/01af5307ffa6c482e0067f3b8392f043e7fa66cd)) | OBSERVED: opt-in live check (`MEGALODON_TEST_LIVE_NGINX=1`) against a real nginx 1.24, its workers as `nobody`. Only a `--web-readable` note is served. nginx's own access log is read, and a request for the lure's page is `LURE_FOLLOWED`, decided by the engine. This lifts #925's no-real-server limit for nginx. | Apache not tried. Loopback only. |
| [#931](https://github.com/bartytime4life/MEGALODON/pull/931) ([`5531622`](https://github.com/bartytime4life/MEGALODON/commit/5531622f0de89243f351142f07aca781b205dd5d)) | OBSERVED: opt-in live check (`MEGALODON_TEST_LIVE_SSHD=1`) against a real OpenSSH 9.6 sshd and journal. One password login as the lure's account, from a client reading none of the machine's SSH settings. sshd's own lines are `LURE_FOLLOWED`, each of its two messages alone too, and the engine decides it. | The journal, not rsyslog's `/var/log/auth.log`: installing rsyslog was not allowed here. Loopback only. |
| [#932](https://github.com/bartytime4life/MEGALODON/pull/932) ([`df0b4b6`](https://github.com/bartytime4life/MEGALODON/commit/df0b4b6f6d38ddd4f1fd96dd072afc7bb8bf74da)) | OBSERVED: the live sshd check also tries five wrong passwords then a key login as `nobody`, from a loopback address of the run's own. The result is `AUTH_SUCCESS_AFTER_FAILURES`, CRITICAL, decided by `guessed-login` with the account linked, and the same lines with one refusal fewer are not reported. Each run decides only its own logins. | A key login after password failures; `Accepted password` is covered by auth-review's own tests. Loopback only. |
| [#937](https://github.com/bartytime4life/MEGALODON/pull/937) ([`6bbc6ea`](https://github.com/bartytime4life/MEGALODON/commit/6bbc6ea3b5b41ef1fff69d8b0b215ed6353731fd)) | OBSERVED: the live nginx check behind a real nginx reverse proxy. Without `real_ip`, the server logs the proxy's address. Trusting that proxy alone, it logs each client, and the engine names and links the client. A forged `X-Forwarded-For` is ignored, through the proxy or not. The docs give that configuration, lifting #925's proxy limit. [Host tripwires](host-tripwires.md) | Apache's `mod_remoteip` not tried. No chain of proxies or CDN ranges. Loopback, plain HTTP. |
| [#939](https://github.com/bartytime4life/MEGALODON/pull/939) ([`6f423fc`](https://github.com/bartytime4life/MEGALODON/commit/6f423fc7fe1366aaca430838a2198a4bf8e64559)) | OBSERVED: the suite gives the same answer on an ordinary Linux desktop with a newer Python and pyenv as on CI. Four tests no longer depend on CI's machine (the auth log files, a pyenv shim, the catalog's Python tag). The capability-free gate discards a desktop session's inheritable capabilities first, then checks all four sets, so offline triage runs for an ordinary desktop user. [Offline analysis](offline-analysis.md) | Python 3.14 not run here; its case is covered through 3.13. Only `CAP_WAKE_ALARM` was seen as a desktop session's inheritable capability. |
| [#940](https://github.com/bartytime4life/MEGALODON/pull/940) ([`2ea8cac`](https://github.com/bartytime4life/MEGALODON/commit/2ea8cac7fec1cdb6a0875011786b96668ae914df)) | OBSERVED: the live checks and the full suite on the owner's machine (the section below). auth-review reads program names ending in a stray `]`, as GDM logs them. | The response engine deciding from `/var/log/auth.log` on that machine: lifted on 2026-11-29 (the section below). |
| [#941](https://github.com/bartytime4life/MEGALODON/pull/941) ([`3e0a004`](https://github.com/bartytime4life/MEGALODON/commit/3e0a004f5f5f1a5cd534d1e60586be7d5de63656)) | OBSERVED: `LOCAL_LOGIN_FAILURES`, MEDIUM: 3 or more wrong passwords for one account within 10 minutes at the machine's own login screen or console (`gdm-password`, `login`, `lightdm`, `sddm`, no remote host). A login program's retries on one PAM handle count from libpam's `PAM N more authentication failures`, per account, after the process's last refusal for it through a local login service. The `login-screen-guessing` playbook only notifies. An opt-in live check (`MEGALODON_TEST_LIVE_PAM=1`) drives the real libpam. [Host tripwires](host-tripwires.md) | The live check uses the `login` service: GDM, LightDM and SDDM are listed, not exercised. Handles of one process that interleave for one account. |
| [#942](https://github.com/bartytime4life/MEGALODON/pull/942) ([`6eb9efb`](https://github.com/bartytime4life/MEGALODON/commit/6eb9efb4d56cb478fa2436158fceda5b6b2aec07)) | OBSERVED: follow-up to #941, which merged before it was pushed. A handle's retry count is a burst only when the span from its first refusal to its end fits the window; tries spread over longer are counted, not reported. | Slow retries on one handle that span more than the window are never reported. |
| [#944](https://github.com/bartytime4life/MEGALODON/pull/944) ([`4548fe1`](https://github.com/bartytime4life/MEGALODON/commit/4548fe1689768acfe911a024f1a9a1e46869af81)) | OBSERVED on the owner's machine: rsyslog writes pam_unix's lines with no process id where the program gave none, and every `PAM N more` line was dropped from `/var/log/auth.log`. Such lines now join by program and account; auth.log then gives the journal's count (the section below). | Two processes of one program refusing one account at once, with no pid in the log, cannot be told apart. |
| [#946](https://github.com/bartytime4life/MEGALODON/pull/946) ([`8413364`](https://github.com/bartytime4life/MEGALODON/commit/8413364c0584b57766e20c81112151e33adb60e7)) | OBSERVED: wrong sudo passwords counted from PAM's `pam_unix(sudo:auth)` refusals, the only line sudo-rs (Ubuntu 25.10 and later) leaves for one. Classic sudo's own `N incorrect password attempts` adds only what the same try's refusal did not. The live PAM check runs the system's own sudo as `nobody`. [Host tripwires](host-tripwires.md) | sudo-rs logs one refusal per try and silences libpam's count, so a failed try counts once however many passwords it took. |
| [#947](https://github.com/bartytime4life/MEGALODON/pull/947) ([`0560c78`](https://github.com/bartytime4life/MEGALODON/commit/0560c783913dffe913c6815a6a8395b397245d70)), [#948](https://github.com/bartytime4life/MEGALODON/pull/948) ([`fbc4c79`](https://github.com/bartytime4life/MEGALODON/commit/fbc4c79ba497d7e7284fcbca59d7982f5a560e13)) | OBSERVED: follow-ups to #946, each merged before its fix was pushed. A sudo try is its process where the log gives a pid, so a `rootpw` or `targetpw` try counts once; where it gives none, as in rsyslog's `auth.log`, it is the program and user, keeping different users' tries apart. | `rootpw` or `targetpw` in a log with no pid may count twice. |
| [#949](https://github.com/bartytime4life/MEGALODON/pull/949) ([`dd7a4d8`](https://github.com/bartytime4life/MEGALODON/commit/dd7a4d8591d178aec307a470a431652a2169db8c)), [#950](https://github.com/bartytime4life/MEGALODON/pull/950) ([`260d9e5`](https://github.com/bartytime4life/MEGALODON/commit/260d9e5e52c6cd132676b2bcfada6017ee48af65)) | OBSERVED: a `rootpw` or `targetpw` try's refusals move from the account PAM named to the invoking user's window when sudo's summary names that user, exactly that try's and at their own times, so they can complete a burst but never make one up. `sudo -i`'s own PAM service, `sudo-i`, counts as sudo. A user's refusals are kept for the window plus the 15 minutes a summary may follow, up to the threshold and 1,000 more, and large moves are merged in one pass. Codex found six cases on #950's heads; each was reproduced and fixed before its two clean reviews. | A finding already made for the named account before the move stays made. Under thresholds in the tens of thousands, a moved refusal's search costs milliseconds. |
| [#952](https://github.com/bartytime4life/MEGALODON/pull/952) ([`6b1d886`](https://github.com/bartytime4life/MEGALODON/commit/6b1d886ba75dbfedd673d5e526abaa4b02e9ecfc)) | OBSERVED: a wrong sudo password counts for the user who ran sudo, PAM's requesting user (`ruser=`), which classic sudo and sudo-rs both set, rather than for the account whose password was checked (`user=`, `root` under `rootpw`). Seen live with classic sudo 1.9.15p5 under a `rootpw` rule, and in sudo-rs 0.2.8 and 0.2.15's source. This lifts #947 and #948's limit, a `rootpw` or `targetpw` try in a log with no pid counted twice, and sudo-rs counting such a try for the target account. A live check asks for `daemon`'s password through real PAM with `nobody` as the requesting user. | A real `rootpw` try through sudo-rs not run. A line with no `ruser=` counts for `user=`, as before. |
| [#953](https://github.com/bartytime4life/MEGALODON/pull/953) ([`4e334b4`](https://github.com/bartytime4life/MEGALODON/commit/4e334b4fed6830c21defd583dea79c5df71dd60b)) | OBSERVED: two notify-only playbooks for auth findings that matched none: `sudo-misuse` (`SUDO_FAILURES`, `SUDO_DENIED`) and `privilege-granted` (`PRIVILEGE_GRANT`). A new account alone is left undecided, as installing a package creates system accounts. [Response engine](response-engine.md) | A policy written before keeps its playbooks (lifted by #954's `respond missing`). |
| [#954](https://github.com/bartytime4life/MEGALODON/pull/954) ([`6d99b87`](https://github.com/bartytime4life/MEGALODON/commit/6d99b8761e067566964e6168c0b6a29c21aeea56)) | OBSERVED: `respond missing` lists the default playbooks a policy has none of by name; `--toml` prints them to append only if the policy, with them appended, would still load. Codex found two cases on its heads, the playbook count and the size limit; both now go through the loader itself. | Compared by name: a renamed default shows as missing, an edited one does not. |

#933 to #936, and #943, came from a separate line of work and were merged in between. Their rows give what their own
descriptions say; their merged trees were not compared here with a tree tested before them.

| Change | What its description covers |
| --- | --- |
| [#933](https://github.com/bartytime4life/MEGALODON/pull/933) ([`5355979`](https://github.com/bartytime4life/MEGALODON/commit/53559792641a7e98700c05e58dda123daff7ee21)) | Per its description: a protected shared address (this PC, its gateway or DNS server) no longer lets one destination's finding corroborate another's. It stays in evidence. [Response engine](response-engine.md) |
| [#934](https://github.com/bartytime4life/MEGALODON/pull/934) ([`e037356`](https://github.com/bartytime4life/MEGALODON/commit/e03735689cf07c844345495e1d26523405d378ea)) | Per its description: malformed Zeek decoder output is rejected before any of that sample is forwarded or kept, and the sampler no longer stays stuck collecting. [Background tools](background-tools.md) |
| [#935](https://github.com/bartytime4life/MEGALODON/pull/935) ([`a0db475`](https://github.com/bartytime4life/MEGALODON/commit/a0db475f06d59f0931a366bb286e837538df6e7b)) | Per its description: a HUD AI cancellation is bound to the request it was made for, so a late one cannot abort a newer request. [AI control plane](ai-control-plane.md) |
| [#936](https://github.com/bartytime4life/MEGALODON/pull/936) ([`2040ecb`](https://github.com/bartytime4life/MEGALODON/commit/2040ecb1d530bdc4dc2f2b0f67731420b4115e38)) | Per its description: two native test fixtures keep the copied `sleep` program's name, so multicall implementations run them. |
| [#943](https://github.com/bartytime4life/MEGALODON/pull/943) ([`7588ed7`](https://github.com/bartytime4life/MEGALODON/commit/7588ed7e5179d86fd8236ad4d749001cd7c800f5)) | Per its description: a scoped, browserless run of the AI cancellation harness, recorded under [November 28 cancellation simulation](#november-28-cancellation-simulation). |

### Live checks run on the owner's machine

OBSERVED by the owner on 2026-11-28, at
[`bb343e4`](https://github.com/bartytime4life/MEGALODON/commit/bb343e4a34fbf7e44b3114353fdc7e95db0bd603), on Ubuntu
26.04.1 LTS with systemd 259, nginx 1.28.3 and OpenSSH 10.2p1: the three opt-in live checks passed as root. They are
the journal (3 tests, [#929](https://github.com/bartytime4life/MEGALODON/pull/929)), nginx with the reverse proxy (8,
[#930](https://github.com/bartytime4life/MEGALODON/pull/930),
[#937](https://github.com/bartytime4life/MEGALODON/pull/937)) and sshd with the lure and the guessed login (9,
[#931](https://github.com/bartytime4life/MEGALODON/pull/931),
[#932](https://github.com/bartytime4life/MEGALODON/pull/932)). This lifts the limit #929 and #931 name, a journald
started by hand, and shows the checks on newer versions than those tried before (nginx 1.24, OpenSSH 9.6).

The same day, `auth-review --input /var/log/auth.log` read the machine's own rsyslog log: 1,460 lines over six days,
with no invalid or out-of-order timestamps, in the high-precision format (`2026-11-28T10:59:56.382922-06:00`),
including the newer `sshd-session` program name. Its one CRITICAL finding, `AUTH_SUCCESS_AFTER_FAILURES`, was the sshd
check's own guessed login, from its loopback address. The other failures were the lure check's refused login and this
machine's own address. 28 lines were skipped as another format; checked later, every skipped line (37 by then) was
GDM's, the login screen, which logs under a name ending in a stray `]` (`gdm-password]`). auth-review now reads them.
Among them was a wrong password typed at the login screen, which no auth-review rule reports yet. This shows rsyslog's
log read by auth-review, not decided by the response engine with `auth_log` set to the file.

The full suite then ran there as an ordinary desktop user, with Python 3.14.4, pip 26.3 and pyenv's Python 3.10 first
on `PATH`. At `bb343e4` it had 12 failures and 1 error that CI never shows: 7 from `/tmp` filling up during the run,
and 5 from tests that only held on CI's machine and a capability gate that refused an ordinary desktop session.
[#939](https://github.com/bartytime4life/MEGALODON/pull/939) fixed the 5. At
[`6f423fc`](https://github.com/bartytime4life/MEGALODON/commit/6f423fc7fe1366aaca430838a2198a4bf8e64559), 9,848
passed, 68 were skipped and none failed.

OBSERVED by the owner on 2026-11-29, at
[`4548fe1`](https://github.com/bartytime4life/MEGALODON/commit/4548fe1689768acfe911a024f1a9a1e46869af81): the four
live checks passed as root against the machine's own journald and PAM. They are the journal (3), nginx (8), sshd (9)
and the new PAM check (10, [#941](https://github.com/bartytime4life/MEGALODON/pull/941),
[#942](https://github.com/bartytime4life/MEGALODON/pull/942),
[#944](https://github.com/bartytime4life/MEGALODON/pull/944)), so the login-screen rule holds on Ubuntu 26.04's
libpam, not only in this sandbox. `auth-review --input /var/log/auth.log` then read 1,745 lines with none
unrecognized: GDM's lines are read (#940). Before #944 it counted 9 wrong passwords at the login screen where the PAM
check's run had logged 17. rsyslog writes pam_unix's lines with no process id (`devil python: pam_unix(login:auth):
…`) where the journal keeps the pid apart (`_PID`), and every `PAM N more` line was dropped. rsyslog's
`$RepeatedMsgReduction on` was set there but merged nothing. At `4548fe1` it counts 18: the check's 17 and one wrong
password typed at the login screen earlier in the week, which, alone, no rule reports. Its two `LOCAL_LOGIN_FAILURES`
findings, for `nobody` and `daemon`, and its three CRITICAL `AUTH_SUCCESS_AFTER_FAILURES` findings, from random
loopback addresses, are the checks' own.

The response engine then decided from that file once, in shadow mode, with a throwaway policy that read only `auth_log
= "/var/log/auth.log"` and kept its ledger and state in a temporary folder: 5 signals, 5 decisions, no gaps and
nothing carried out. The sshd check's three guessed logins were `guessed-login`: collecting evidence and a notice
would apply, and the block was refused, since loopback is "not a public address". The two `LOCAL_LOGIN_FAILURES` were
`login-screen-guessing`, which only notifies. This lifts #922's and #940's limit, the engine deciding from rsyslog's
auth log rather than auth-review reading it.

OBSERVED by the owner on 2026-11-29, at
[`260d9e5`](https://github.com/bartytime4life/MEGALODON/commit/260d9e5e52c6cd132676b2bcfada6017ee48af65): the four
live checks passed again, with the PAM check at 12 tests. They include the machine's own sudo, which there is sudo-rs,
run as `nobody`: as its source says, sudo-rs checks the policy before it authenticates, so a non-sudoer leaves no line.
Wrong passwords typed to the real sudo-rs, three in one try and two in the next, left two `pam_unix(sudo:auth)` lines in
`/var/log/auth.log`, 35 seconds apart and with no pid (`devil sudo: …`). `auth-review` read the file's 206 lines with
none unrecognized and counted the owner's two tries as two wrong sudo passwords, below the threshold of 3, so no
`SUDO_FAILURES` was made for the owner. That is sudo-rs's limit, named under
[#946](https://github.com/bartytime4life/MEGALODON/pull/946): it writes the other wrong passwords to the terminal
only. The `SUDO_FAILURES` and two `LOCAL_LOGIN_FAILURES` findings it made, for `nobody` and `daemon`, and its CRITICAL
`AUTH_SUCCESS_AFTER_FAILURES` from a loopback address, are the checks' own.

OBSERVED by the owner on 2026-11-29, at
[`6b1d886`](https://github.com/bartytime4life/MEGALODON/commit/6b1d886ba75dbfedd673d5e526abaa4b02e9ecfc): the four
live checks passed again, with the PAM check at 13 tests, including `daemon`'s password asked through the real libpam
with `nobody` as PAM's requesting user: all six counted for `nobody` and none for `daemon`. `auth-review` then read the
file's 327 lines with none unrecognized. The owner's four real sudo-rs refusals that day, in two pairs 42 minutes apart
and each with `ruser=` and `user=` naming the owner, made no `SUDO_FAILURES`, as no ten minutes held three. The second
run's own `LOCAL_LOGIN_FAILURES` and `SUDO_FAILURES` findings were held back by the hour's cooldown after the first's;
its new loopback address made a second CRITICAL `AUTH_SUCCESS_AFTER_FAILURES`, the sshd check's own.

OBSERVED by the owner on 2026-11-29, at
[`6d99b87`](https://github.com/bartytime4life/MEGALODON/commit/6d99b8761e067566964e6168c0b6a29c21aeea56): `respond init`
wrote the owner's response policy, 37 playbooks with `auth_log = "/var/log/auth.log"`, and `respond missing` found none
lacking. One `respond run` as the desktop user, in shadow mode, then decided from the machine's own auth log: 6 signals,
5 decisions, nothing carried out. The checks' own findings went where the playbooks say: the PAM check's wrong sudo
passwords for `nobody` to `sudo-misuse` (#953) and its login-screen ones for `nobody` and `daemon` to
`login-screen-guessing`, each notify only; the sshd check's two guessed logins to `guessed-login`, their blocks refused
as loopback is "not a public address". The sixth, `EXECUTABLE_IN_TEMPORARY` (MEDIUM) from process review, matches no
playbook by design: the owner's own 3D-printer slicer, an AppImage, runs from the `/tmp/.mount_…` folder it mounts,
connected to an address on the home network. Its gaps were the root-only views and the baselines not yet taken.

Not run there: Apache, requests from another machine, TLS, and GDM's lock screen.

### Local audit evidence

- **VERIFIED** the repository static audit and Python compilation, CLI and
  report help, Wiki projection, catalog coverage and local Markdown links.
  Static results cover source structure and navigation targets. Browser
  interaction evidence is in the hosted lane below.
- **VERIFIED** the 25-case layered replay at this source. It produced 39
  individual candidates and 13 layered reviews, checked 841 evidence
  references and found zero provenance errors or permutation differences.
  The operational accuracy fields remain unset.
- **Local test boundary.** The selected regression suite, including the #918 output regression,
  reported 1,299 passes, eight native skips and one `STORAGE_PATH:UNSAFE_ANCESTOR` failure
  also reproduced at the untouched source. The full suite on the preceding #917 tree
  was non-green in this sandbox. Path-ancestry and permission restrictions
  dominated its failures and setup errors. The hosted checks below provide
  the separate CI results for the exact source.

### Checks tied to the source and preceding tree

**OBSERVED** at the #918 tree. The final candidate
`b00451b9682066c3edef9d8c55d6180b4d350ca2` matches the
merged tree above. Its hosted runs passed [CI](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508274),
[Linux browser](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508202),
[CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508332),
[Stage 0 parity](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508233),
[Qwen scoped acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508427),
[host protection](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508512),
[Windows synthetic core](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508280),
[macOS synthetic sample](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508457),
[Ubuntu rehearsal](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508196),
[Linux installer](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508281),
[installed-wheel recovery](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508226),
and [release subjects](https://github.com/bartytime4life/MEGALODON/actions/runs/45881508542).
These are hosted candidate checks with the same scope boundaries described
below. The separate [merged-source host protection run](https://github.com/bartytime4life/MEGALODON/actions/runs/45882904676)
also passed. See the [merged commit's checks](https://github.com/bartytime4life/MEGALODON/commit/e2bafb3f52d5d7f827557d83b43c81017f645a4b/checks)
for subsequent push results.

**OBSERVED** at the preceding #917 tree. The earlier November 26 push runs
point to `4b39b0820bfc527de88813f999ddefcea643d93c`. PR #917's final head,
`ed04179b157bc904abc479d77a81a53bcdbf75de`, has the identical Git tree. Its
PR-only runs remain candidate runs, even though the source bytes match.

| Check | Result and scope |
| --- | --- |
| [Push CI 45879634003](https://github.com/bartytime4life/MEGALODON/actions/runs/45879634003) | Passed source tests, wheel smoke, CLI, native loopback sender/socket-holder and measured cadence fixtures, offline layered replay, and isolated SQLite lock acceptance. The two identity-artifact jobs were skipped on this push. |
| [Linux browser 45879634094](https://github.com/bartytime4life/MEGALODON/actions/runs/45879634094) | Passed the pinned hosted browser matrix. Covers controlled HUD interaction and recorded browser cases. |
| [CodeQL 45879634015](https://github.com/bartytime4life/MEGALODON/actions/runs/45879634015) | Passed the Python analysis job. The underlying security alert disposition and independent review are separate evidence. |
| [Host protection 45879634039](https://github.com/bartytime4life/MEGALODON/actions/runs/45879634039) | Passed packet checks in fresh user/network namespaces. Owner-PC policy and coexistence remain separate. |
| [Qwen 45879634032](https://github.com/bartytime4life/MEGALODON/actions/runs/45879634032) · [Stage 0 parity 45879634009](https://github.com/bartytime4life/MEGALODON/actions/runs/45879634009) | Passed scoped disabled/UNBOUND checks and named source/wheel projection parity. No real-provider or general OS containment result follows from either lane. |
| [Windows 45876858011](https://github.com/bartytime4life/MEGALODON/actions/runs/45876858011) · [macOS 45876857515](https://github.com/bartytime4life/MEGALODON/actions/runs/45876857515) | Passed synthetic core/sample fixtures at the final candidate. Full Windows/macOS support remains outside that evidence. |
| [Linux installer 45876858013](https://github.com/bartytime4life/MEGALODON/actions/runs/45876858013) · [recovery rehearsal 45876857532](https://github.com/bartytime4life/MEGALODON/actions/runs/45876857532) · [installed-wheel recovery 45876857605](https://github.com/bartytime4life/MEGALODON/actions/runs/45876857605) · [release subjects 45876857565](https://github.com/bartytime4life/MEGALODON/actions/runs/45876857565) | Passed the named hosted fixture/packaging lanes at the final candidate. No owner workstation deployment, real host-file restore, or accepted release was inferred. |

**Lifecycle readback.** The active [main ruleset](https://github.com/bartytime4life/MEGALODON/rules/22394782)
requires strict `test` status and records zero required approving reviews. The
[separate review ruleset](https://github.com/bartytime4life/MEGALODON/rules/24377756)
requests Copilot review for drafts. Branch-protection details returned 403 to
this audit, so those rulesets are the verified read boundary. The project
[owner lifecycle procedure](exact-head-owner-lifecycle.md) remains separate.
The #917 merge head also had two failed and one cancelled lifecycle runs
triggered by issue comments. Those runs and the successful push checks establish
different facts. No independent approval or release is inferred from them.

## Historical November 17 source and candidate

Merged source: [`main@dee4027a8541335f43460d6bef37024606f4bfdf`](https://github.com/bartytime4life/MEGALODON/commit/dee4027a8541335f43460d6bef37024606f4bfdf).
PR #780 delivered finite host-input protection; #779 delivered the qualified
Playwright 1.65.2 profile and fifteen-wheel browser closure. Their source and
hosted validation do not establish installation or live-PC protection.

The [November 17 review candidate](repo-app-review-2026-11-17.md), later merged in
[PR #781](https://github.com/bartytime4life/MEGALODON/pull/781), added an
[offline security-science lab](security-science-lab.md), direct Help routes to
PC protection, truthful library failure/recovery, single-flight library status
and protection-refresh admission/visibility fixes. It also excludes contradictory
comparison-hour copies and explains the actual cadence tolerance in Findings. The documentation
catalog and Wiki source were also refreshed. Candidate verification is reported
at its own PR head.

## November 17 merged host-protection source

Merged in PR #780 after network setup PR #778, the source adds an explicit
stateful Linux host-input policy with client-scoped service exceptions, kernel
lease expiry, receipt-backed apply/check/remove and browser controls. The
operator authorizes a finite policy; packet drops then occur in the kernel
without an AI decision. The core detection planner remains non-mutating.
[Workflow, recovery, tests and coverage limits](host-protection.md).

Source delivery does not establish installation, native OS authorization,
independent review or protection of the user's live PC. The dated sections below
retain their original source and validation scope.

## November 11 source orientation

**Source basis:** [`main@418fa54474f3f77d0758e94aab5735a516d8c43b`](https://github.com/bartytime4life/MEGALODON/commit/418fa54474f3f77d0758e94aab5735a516d8c43b),
tree `f0e47918ed0f6715197e944e6cb18e221ea498d5`. PR [#774](https://github.com/bartytime4life/MEGALODON/pull/774)
merged at `2026-11-12T00:03:54Z` (November 11 in America/Chicago). This is the November 11 reading. The November 26 map above supplies the
current orientation. Earlier sections remain historical at their own pins.

| Task | Implemented behavior | Meaning / guide |
| --- | --- | --- |
| Choose the next evidence task | Guided HUD recommendation, direct Findings/connections/Reports routes, closed optional-app inventory | Uses a validated current snapshot; unavailable, stale, paused, stopped capture and empty sensor windows remain distinct. Navigation and refresh do not start tools. [HUD guide](dashboard-operations.md#read-the-interface-in-evidence-order) |
| Inspect sensor context | Connection-summary guidance works independently of packet-capture state; alert context routes to the connection lens | Sensor observations are separate from the saved Findings queue and from unique incidents. [Source and coverage](background-tools.md) |
| Search and change selection | Query and selection revisions reject obsolete successes and failures; reports retain only the current selection's document and findings | A→B→A and browser-history restoration are covered. [Knowledge](security-knowledge.md), [Reports](efficient-recording-reports.md), [Setup](setup-console.md) |
| Read local learning and setup status | Paused learning is labeled explicitly; failed configuration reads mark Traffic and Local AI unavailable without erasing the saved model | Saved baseline, explanation activity, app heartbeat and model readiness remain separate observations. [Setup](setup-console.md), [learning](security-knowledge.md) |
| Compare historical patterns | Indexed eligible history and exact count-based protocol-share comparisons | No rounded threshold decision, new risk score or field-accuracy claim. [Comparison arithmetic](security-knowledge.md#exact-comparison-arithmetic-and-indexed-history) |
| Read resource percentages and reports | CPU tick deltas aggregate before conversion; intermediate resource means retain precision until final output | Counts, denominators and missing values keep their own meaning. [Recording and reports](efficient-recording-reports.md) |

These changes follow [#769](https://github.com/bartytime4life/MEGALODON/pull/769),
[#771](https://github.com/bartytime4life/MEGALODON/pull/771),
[#772](https://github.com/bartytime4life/MEGALODON/pull/772),
[#773](https://github.com/bartytime4life/MEGALODON/pull/773) and
[#774](https://github.com/bartytime4life/MEGALODON/pull/774). The code paths and
regression selections are indexed in the [refresh record](documentation-refresh-2026-11-11.md).

### Verification and remaining gates

The merged tree is byte-identical to PR #774's tested candidate
`316ece33fe5067eeabf49a9ef5e7fd80ba563e34`. Its recorded local full suite passed
**7,843 tests and 743 subtests**, with **27 explicit native/platform skips**.
The candidate also passed **18 hosted technical checks**, including
[CI](https://github.com/bartytime4life/MEGALODON/actions/runs/43120825489),
[browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/43120825538)
and [CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/43120825649).
These remain candidate receipts, not newly executed post-merge or documentation
checks. Synthetic desktop, tablet and phone checks and package verification
have their own [recorded limits](documentation-refresh-2026-11-11.md#application-evidence-carried-forward).

Fresh issue readback found [#750](https://github.com/bartytime4life/MEGALODON/issues/750)
(partial Stage 0 no-effect boundary), [#732](https://github.com/bartytime4life/MEGALODON/issues/732)
(model staging/library follow-up) and [#445](https://github.com/bartytime4life/MEGALODON/issues/445)
(exact Zeek producer qualification) open. This is a dated issue observation,
not permission to operate or a claim that these are the only remaining gates.
Operational model generation remains [UNBOUND](qwen-runtime-unbound.md);
source delivery, owner merge authorization, installation, real sensor/model
acceptance, release and deployment remain separate. The documentation refresh
does not change an installed PC or publish a Site.

## November 9 source orientation

**Source basis:** [`main@d03bc43d13a9f030cfcff7eb8beaea5fc318abae`](https://github.com/bartytime4life/MEGALODON/commit/d03bc43d13a9f030cfcff7eb8beaea5fc318abae).
This section describes the inspected source. It supplies no new hosted CI,
rendered-browser, installed-PC, native-parser or real-model acceptance result.
The October records below retain their original pins and check receipts.

| Task | Implemented source behavior | Boundary / guide |
| --- | --- | --- |
| Inspect a downloaded program | Signed-in Linux HUD submission; bounded structural and identification adapters; completed metadata survives a later adapter's isolation-setup refusal | Optional runtime and host isolation prerequisites; partial coverage stays visible; the submitted program is never launched and receives no safety verdict. [Inspection guide](file-inspection.md) |
| Prepare and review local model files | Explicit installed-model discovery/selection, offline file verification, pinned GGUF staging and source/license review controls | Maintenance and the separate fixed response diagnostic do not activate operational inference. The release fence remains **UNBOUND**, including for other model families. [Model library](model-library.md), [runtime hold](qwen-runtime-unbound.md) |
| Select the Stage 0 application boundary | A one-way, process-local latch exposes the in-memory status command and refuses ordinary CLI dispatch plus named HUD, provider, companion, installer, startup/reopen and native TShark entries | Partial [#750](https://github.com/bartytime4life/MEGALODON/issues/750) implementation; the command's own process is held by a kernel seccomp filter on Linux x86-64, but the entry fences are not universal helper coverage. [Exact scope](offline-analysis.md#stage-0-application-entry-fence--issue-750) |

Use a fresh process for Stage 0. Selection cannot stop existing workers or undo
earlier activity; ordinary fresh-process installed operation retains its separate
authority. Synthetic regression coverage and boundary status do not supply
producer qualification, model provenance, loaded-byte verification, independent
review or owner acceptance. Historical issue closure does not lift the model
hold. The maintained guides above describe the current operator steps; the
[November 9 improvement record](project-improvements-20261109.md#follow-up-retained-history-and-setup-focus) preserves its
separate local validation scope.

## October 27 reading

**Source basis:** [`main@7c912322b12fe40fbe92de79b32fdc678054a3da`](https://github.com/bartytime4life/MEGALODON/commit/7c912322b12fe40fbe92de79b32fdc678054a3da);
tree `f56752b3cd5d4aa9e70d058f6474ae6c5a37f862`. Source files were reconstructed
in an isolated snapshot and all **1,033 Git blob identities** matched this tree
before editing. The primary checkout's unfinished application work was preserved.

| Read now | Observed source behavior | Limit |
| --- | --- | --- |
| [Findings](findings-review.md) | Refine a bounded returned page, inspect a finding, request optional local advice and save an assessment | Empty results, severity and model text do not establish safety or malicious intent |
| [Setup](setup-console.md) | Source/tool configuration and selected-model readiness controls | Presence, operation, admitted data and model qualification stay separate |
| [Atlas](live-connection-globe.md) | Recorded send/receive directions at approximate IP locations | Arcs are endpoint illustrations, not physical packet routes |
| [Recovery evidence](host-backup-evidence.md) | Two receipt hashes pinned by a separate operator-controlled trust record | Trust is not independently hash-pinned; rewriting all three files can forge evidence; no host-file restore |
| [Qwen record](https://github.com/bartytime4life/MEGALODON/blob/7c912322b12fe40fbe92de79b32fdc678054a3da/config/model-bindings/qwen.unbound.json) | Canonical owner binding remains UNBOUND / NOT_RECORDED | A working runtime model or zero-effect test does not complete canonical acceptance |

The [three investigation journeys](wiki/investigation-journeys.md) connect these
surfaces. [This documentation pass](documentation-refresh-2026-10-27.md) records
its tests, visual provenance and omissions. The October 22 implementation
inventory below remains historical at its own pin; it is not a fresh hosting,
queue, platform or installed-PC observation.

### October 27 source-head checks

These are observed GitHub results for the exact source SHA, separate from this
documentation candidate's checks:

| Workflow | Result | Meaning |
| --- | --- | --- |
| [CI 40552674917](https://github.com/bartytime4life/MEGALODON/actions/runs/40552674917) | success | Hosted repository checks; not installed-host acceptance |
| [CodeQL 40552674698](https://github.com/bartytime4life/MEGALODON/actions/runs/40552674698) | success | Static-analysis result; not independent security clearance |
| [Qwen zero-effect 40552674943](https://github.com/bartytime4life/MEGALODON/actions/runs/40552674943) | success | Named zero-effect workflow; not real-provider containment or canonical model acceptance |
| [Linux browser 40552674797](https://github.com/bartytime4life/MEGALODON/actions/runs/40552674797) | cancelled | No successful exact-source-head browser result claimed |

## Historical October 22 source orientation

**Documentation basis — October 22, 2026 (America/Chicago).**
Source: [`main@2cb706039724d9ea0bda09cbd3c17698b15ba55c`](https://github.com/bartytime4life/MEGALODON/commit/2cb706039724d9ea0bda09cbd3c17698b15ba55c);
tree `3c4773603fa90e13d627d0fb107b45f8e986b079`.

**OBSERVED** below means source or authoritative external state was read in this
pass. **VERIFIED** requires a named local check and its result. Code presence,
passing CI, approval, merge, publication and installed-host acceptance are
different facts. This page is descriptive; the specification and security
review retain their normative authority.

## What exists at this pin

| Area | OBSERVED implementation | Limit / primary source |
| --- | --- | --- |
| Metadata core | Typed `PacketEvent`, three fixed heuristics, private SQLite audit | No packet payloads or payload-derived hashes. [Models](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/megalodon/models.py), [detector](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/megalodon/detector.py), [specification](../SPECIFICATION.md) |
| Linux workspace | HUD, Findings, Sensors, Setup, Reports, Evidence and Help | Core reader and protected action routes have different authority. [HTTP contract](dashboard-http-contract.md) |
| Finding inspector | Finding → linked event → ingestion run; distinct clocks | Bounded returned-page evidence, not sensor liveness. [Control room](control-room-contract.md#qualified-finding-evidence-inspector) |
| History and reporting | Segments, compact summaries, local visual reports and fixed schedules | Defaults: 14 days / 20 GiB; reports 9 AM local time. Gaps and source units remain explicit. [Managed history](managed-evidence.md), [reports](efficient-recording-reports.md) |
| Sources and companions | Twelve catalog entries; bounded TShark, Zeek, Suricata and separate HUD collector paths | Installed/running/configured/admitted are distinct. Static plans execute nothing. [Offline analysis](offline-analysis.md), [background tools](background-tools.md) |
| Host review | Lynis, AIDE, hardening posture, persistence, passive gateway and own-account process/network context | Source-specific coverage and bounds; no compromise verdict. [Host security](host-security.md) |
| Recovery readiness | Validated AIDE projection; missing backups/causality/conflict evidence stays visible | Always `restore_eligible=False`, `backup_state=not_integrated`. [Projection](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/megalodon/recovery_readiness.py), [PR #664](https://github.com/bartytime4life/MEGALODON/pull/664) |
| External backup evidence | Read-only trust/backup/isolated-test receipt admission; raw-byte pins, identities, chronology and expiry | Opens no backup, runs no test and grants no host restore. [Contract](host-backup-evidence.md), [validator](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/megalodon/backup_evidence.py), [PR #665](https://github.com/bartytime4life/MEGALODON/pull/665) |
| Local models | Optional installed-model selection, bounded explanations, closed proposals; listener admission precedes inventory | Runtime selection is distinct from canonical Airlock acceptance. [Provider](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/megalodon/ai_provider.py), [PR #663](https://github.com/bartytime4life/MEGALODON/pull/663), [model selection](local-model-selection.md) |
| Firewall interfaces | Legacy CLI apply refuses; separate protected Linux HUD temporary containment exists | Documentation grants no permission to operate it. [Defense contract](visual-operations-defense.md) |
| Desktop lifecycle | Private per-user install/update/rollback; managed user HUD; optional login startup | Saved monitoring choices retain separate scope. [Setup](local-pc-setup.md) |
| Browser qualification | Playwright 1.64.0, exact native-focus driver profile and lock from merged #660 | No operational/platform acceptance follows from a dependency repair. [Dependency policy](dependency-policy.md), [browser acceptance](dashboard-browser-acceptance.md) |
| License | Apache-2.0 | Artifact notices, provenance and release gates remain separate. [LICENSE](../LICENSE), [NOTICE](../NOTICE) |

## Hosting observation

The Sites service was re-read in this pass: existing **PC Snapshot Console v67**,
owner-private access configuration, same Site identity and current URL. This is
an **OBSERVED metadata result**, not a rendered browser test or a new deployment.
No Site source, audience or deployment was changed. Current deployment-source
parity and installed-PC revision remain UNKNOWN. The
[documented viewer](../site/README.md) imports address-free summaries into tab
memory and has no live PC connection. Older empty-410 retirement records remain
historical; v67 metadata does not recreate their source proofs.

## Corrections to older orientation material

| Older claim | Present interpretation |
| --- | --- |
| “The whole application is read-only/plan-only” | True for named core reader / legacy CLI interfaces; protected Linux HUD workflows are separate |
| “No scheduler, feed or watcher exists” | General automation remains inert; fixed local schedules, configured collectors and explicit public reference refreshes exist |
| “File changes prove malware or recoverability” | AIDE differences lack malicious causality and host restoration authority |
| “Valid backup receipts mean backups are integrated” | They are external evidence admission only; no executable host-recovery integration |
| “A working local model completes Qwen acceptance” | Runtime selection is separate; canonical record remains UNBOUND / NOT_RECORDED |
| “Playwright 1.64.0 is an open proposal” | Superseded by merged #660; earlier 1.63.0 timeout and macOS fixture failures keep their original run identities |
| “No license” or old issue counts | Historical research; Apache-2.0 exists and live tracking must be re-read |

## Remaining public gates

At this readback there were two open issues and no open PRs before this
documentation branch. These queue facts are dated observations, not acceptance.

| Issue | Gate |
| --- | --- |
| [#445](https://github.com/bartytime4life/MEGALODON/issues/445) | One exact Zeek offline producer qualification; owner selection is not producer acceptance |
| [#446](https://github.com/bartytime4life/MEGALODON/issues/446) | Canonical Qwen binding, zero-effect, containment and evaluation acceptance; [record](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/config/model-bindings/qwen.unbound.json) remains UNBOUND / NOT_RECORDED |

Merged #662 changes the macOS fixture/workflow qualification, not production
ancestry policy. Native JSONL/browser, Intel, second-major-version and retained
operator evidence remain separate in the [macOS M-track](macos-core-acceptance.md).
Neither source presence nor synthetic Windows/macOS jobs establish Linux parity.

## Exact source-head checks observed

GitHub returned these completed results for the exact source SHA above:

| Workflow / run | OBSERVED result / scope |
| --- | --- |
| [CI 39878396530](https://github.com/bartytime4life/MEGALODON/actions/runs/39878396530) | success; repository workflow result, not installed-host acceptance |
| [Linux browser acceptance 39878396547](https://github.com/bartytime4life/MEGALODON/actions/runs/39878396547) | success; hosted browser suite, not a fresh documentation-candidate run |
| [CodeQL 39878396556](https://github.com/bartytime4life/MEGALODON/actions/runs/39878396556) | success; static-analysis workflow result, not whole-product security clearance |

The earlier `0acdf72` browser timeout and #660/#661 macOS `/var` failures
remain in their historical run/PR records. They are not current-head failures.
No native macOS/Windows, release, recovery, producer or real-model acceptance at
this pin is claimed from these three runs. The [owner lifecycle contract](exact-head-owner-lifecycle.md)
retains its workflow-trust and enforcement limits; no protection setting changed.

## What the visuals prove

Original Findings captures come from PR #654, candidate
`424d957472ad121becec635171bc281bec2de995`,
[run 39180659477](https://github.com/bartytime4life/MEGALODON/actions/runs/39180659477).
The animated walkthrough adds emphasis to a still image; it is not a recording
of a running session. Other new animations are technical diagrams built from
public constants. [Asset provenance](../assets/docs/README.md) records bytes,
scope and still alternatives. No private workstation or Drive data is published.

The October 1 98.1% write-reduction benchmark is a finite historical synthetic
measurement with increased query p95. It is not a current performance guarantee.
[Tradeoff and source](wiki/engineering-case-studies.md#1-recording-efficiency-with-a-visible-tradeoff).

## Keep the documentation current

Read code/tests at a named revision; update maintained guides when behavior
changes; preserve original dates, pins and results in historical records.
Validate the complete catalog, local links and generated Wiki. The Wiki's
post-merge publisher owns native publication; a draft does not update it live.
[Current polish scope](documentation-polish-2026-10-22.md) and
[earlier October 22 reconciliation](documentation-refresh-2026-10-22.md)
record separate passes, not interchangeable test receipts.


## Open-issue resolution sequence — December 2, 2026

Review baseline: `062d29e57b9943ca7fb464cf05646cf6bda640f0`. The seven open
issues were read with their current bodies and comments. Implementation, fixture
checks, native evidence and owner decisions remain separate. No issue is closed
by this map or by a passing test suite.

| Issue | Work already present | Next evidence needed to resolve it |
| --- | --- | --- |
| [#750](https://github.com/bartytime4life/MEGALODON/issues/750) | One-way admission fence, Linux x86-64 seccomp confinement, measured reader/route probes and scoped source/wheel projections. The receipt checker now requires each regression's full JUnit identity and refuses duplicate results. | Complete entry/descendant and inherited-descriptor coverage, full source/package evidence equivalence, independent review and owner disposition. The November 30 issue comment predates #997 and the later receipt work. |
| [#973](https://github.com/bartytime4life/MEGALODON/issues/973) | Finite synthetic intent/expiry/withdrawal/restart/ownership scenarios, with false authority flags. | Retain source and extracted-package results for the exact candidate, independent review and the separate owner disposition. Mock timing is not native timing. |
| [#445](https://github.com/bartytime4life/MEGALODON/issues/445) | Declared Zeek 8.0.10 profile, synthetic JSON/TSV parity and whole-file refusal tests. | Resolve the retained legacy-signature policy hold and archive-to-binary provenance; obtain authenticated same-build native JSON/TSV plus independent/owner dispositions. Do not substitute synthetic output or change the selected version silently. |
| [#732](https://github.com/bartytime4life/MEGALODON/issues/732) | Protected explicit staging, private SQLite library, interruption handling and synthetic browser coverage. | One reviewed pinned model and a separately approved finite real download/cancel/restart/low-disk acceptance run. Staging stays separate from Ollama import, model loading and activation. Never fill the owner's disk to test low-space refusal. |
| [#974](https://github.com/bartytime4life/MEGALODON/issues/974) | Proposed isolated-VM topology, fixed synthetic corpus, retained image bytes and publisher inventory. | Predecessor dispositions, complete sensor/firmware provenance, enforceable budgets and isolation/cleanup plan, then a new exact-plan owner decision. Existing image staging is not permission to boot guests. |
| [#975](https://github.com/bartytime4life/MEGALODON/issues/975) | Fixed source packet ledgers and deliberate loss/truncation views. | After #974, finite authorized passive and alert-only native runs with independent traffic/loss/availability accounting, isolation and cleanup receipts. Fixture pass counts are not efficacy. |
| [#976](https://github.com/bartytime4life/MEGALODON/issues/976) | Reviewed mock invariants are preparation only. | After the predecessor gates, a separate exact-target/action/duration owner decision and native authenticated-intent, expiry, rollback and foreign-state preservation evidence. No host firewall operation follows from this development work. |

The actionable development sequence is to repair evidence validation, retain
scoped source/package regression results, and then review the concrete native
plans. An absent or skipped native result remains unavailable. The installed
application, owner settings, evidence catalog, model store and service are
outside these fixture checks.
