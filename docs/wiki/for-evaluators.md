# Evaluation brief

[Project home](https://github.com/bartytime4life/MEGALODON/blob/main/README.md) · [How it works](how-it-works.md) · [App suite](app-suite.md) · [Install](install.md) · [Help center](help-center.md)

This page is for someone deciding whether MEGALODON is worth their team's time. It says what you get, what has been shown to work, and what is still open.

## The short version

MEGALODON shows what a computer and its network are doing, explains what stood out, and keeps the record behind it. It runs on your own machine. It changes nothing until a person allows it.

| If you need… | You get |
| --- | --- |
| **Answers people can read** | Each finding says what matched, one thing to check first and what it cannot tell you |
| **Your data to stay put** | A local database and a local screen. No account and no hosted service |
| **Something you can check** | Open source, fixed rules, and a receipt for what was read and what was missed |
| **Control over changes** | Nothing is blocked until you say so. Address blocks expire, and most actions can be undone |
| **To keep your tools** | Zeek, Suricata, Wireshark, ClamAV and others plug in. [See the suite](app-suite.md) |

## Is it a fit today?

| Good fit | Not yet |
| --- | --- |
| A security lab, a class or a home network | A production monitoring service with a support contract |
| One Linux workstation or server you look after | A large mixed fleet managed from one console |
| A team that wants to see and test the rules | A team that needs a measured detection rate today |
| A trial on Windows 11 with sample data | A signed, supported Windows or Mac installer |

## Try it in 30 minutes

You need a Linux desktop with Python 3.11 or newer. Use a test machine. Nothing here needs a live capture.

| Minutes | Do | You should see |
| ---: | --- | --- |
| 0–5 | [Install the desktop app](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#linux-bash) | A **MEGALODON** entry in the menu |
| 5–8 | Run `"$HOME/.local/bin/megalodon-manage" status` | **ready** |
| 8–12 | Run `megalodon drill --fixtures-only` | 0 failed. Skipped parts name what they need |
| 12–20 | Open the HUD and walk through **HUD → Findings → Setup → Help** | Clear labels where no data has arrived yet |
| 20–25 | Read [one finding from start to finish](investigation-journeys.md) | How a finding leads back to its record |
| 25–30 | [Uninstall](uninstall.md#linux-desktop--standard-removal), and check what stayed | Your settings and data folder, and nothing else in use |

On Windows, [open the Demo window](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#desktop-only-setup) instead. It shows made-up data and changes no protection settings.

**Score it.** Could a new person explain a finding in their own words? Did every empty screen say why? Did removal leave only what it promised?

## What it handles

| Question | Answer |
| --- | --- |
| What is stored? | Times, addresses, ports, names, sizes, findings and receipts |
| Are packet contents stored? | Not in the audit record. Captures and evidence bundles that you start yourself can hold them |
| Where? | In your home folder, in files only your account can read. [Exact paths](https://github.com/bartytime4life/MEGALODON/blob/main/docs/storage-layout.md) |
| For how long? | 14 days or 20 GiB by default. You can change both. [Profiles](https://github.com/bartytime4life/MEGALODON/blob/main/docs/managed-evidence.md) |
| Who can open the screen? | By default, only someone signed in to that computer |
| What leaves? | Nothing until you set a destination. [What an alert contains](https://github.com/bartytime4life/MEGALODON/blob/main/docs/off-machine-alerts.md#what-leaves-the-machine) |
| What does it cost? | The software is free under Apache-2.0. Two companion tools need paid licenses for some business use. [License notes](app-suite.md#using-the-suite-at-work) |
| What does the core depend on? | Python's standard library. The desktop install may add one small package that reads map locations |

## What has been shown to work

Each row names where the result came from. A hosted or made-up test is not a result from a customer's network.

| Area | Result | Kind of evidence |
| --- | --- | --- |
| Linux install and removal | Install, update, repair, a failed update, uninstall and reinstall kept saved data | [Run in a Linux container, January 2](#install-and-removal-run) |
| Version the README installs | CI, Linux installer, browser, Windows and Mac checks passed on the files of `1893b45e` | [Hosted runs, January 2](https://github.com/bartytime4life/MEGALODON/blob/main/docs/release-notes-v0.2.0.md#evidence-behind-the-january-2-setup-pin) |
| Network rules | 32 of 32 fired on their own example | [Synthetic run, December 27](https://github.com/bartytime4life/MEGALODON/blob/main/docs/detector-acceptance.md) |
| Hard cases | 21 caught, 21 missed, 3 false alarms and 62 rightly quiet | [Synthetic run, December 23](how-it-works.md#where-the-rules-miss) |
| Security outcomes | 16 of 36 implemented, 16 partial or held, 4 proposed | [Coverage ledger, two rows updated December 29](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md) |
| Newer features | [File restore](https://github.com/bartytime4life/MEGALODON/blob/main/docs/file-restore.md), [exposure rank](https://github.com/bartytime4life/MEGALODON/blob/main/docs/exposure-rank.md), the [extension check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/extensions-check.md), the [mail check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/mail-check.md), the [trap trail](https://github.com/bartytime4life/MEGALODON/blob/main/docs/trap-trail.md) and [SIEM export](https://github.com/bartytime4life/MEGALODON/blob/main/docs/siem-export.md) pass their own tests. None has been tried on a customer's computer | [Synthetic tests, December 27 to 29](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-29-source) |
| Efficient recording | 98.1% fewer bytes written by the system for 10,000 made-up records. History queries got slower: 27.06 ms against 4.21 ms at the 95th percentile | [October 1 benchmark](https://github.com/bartytime4life/MEGALODON/blob/main/docs/efficient-recording-reports.md) |

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/hard-cases-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/hard-cases.svg" alt="Synthetic edge cases for 13 rules: 21 caught, 21 missed, 3 false alarms and 62 rightly quiet." width="1200">
</picture>

### Install and removal run

Run on January 2, 2027 with the README's Linux block, as an ordinary user in clean Ubuntu 24.04 containers with Python 3.12. The history was made up: 149 events and 6 findings.

| Step | Expected | Seen |
| --- | --- | --- |
| Install `1893b45e` | A ready app without root | Ready, with the menu entry and three commands |
| Remove two launchers, then `repair` | Both come back | Status said `needs_repair`, then `ready` |
| Update to a copy made to fail at start, with the HUD running | The old copy keeps working | The installer stopped with an error, put the old copy back and its HUD answered again |
| Install the December 31 version over it | Data kept | Installed, with settings and history unchanged |
| Press Enter at the uninstall prompt | Nothing changes | Nothing changed |
| Confirm the uninstall, then install again | App gone, then back with old data | App, menu entry and commands gone. Settings and history kept |
| Install December 31, then update with the README block | Data kept | Ready, with settings and history unchanged and the `checkup` command added |
| Install December 31, then `maintenance update` with the commit pasted | Data kept | Ready, data unchanged |

The settings file and the event and finding counts were the same after every step. Choice **1** in the update prompt, which checks GitHub, could not be tried there because that container reaches the internet only through a proxy. If the HUD is not running during an update, the installer checks only that the new copy loads, not that its HUD starts. The container cannot show the menu icon, a real desktop session, start at sign-in or anything about your own computer.

**Earlier run**, December 31, 2026, with the README's Linux block, as an ordinary user in a clean Ubuntu 24.04 container with Python 3.12. The history was made up: 149 events and 6 findings.

| Step | Expected | Seen |
| --- | --- | --- |
| Install `8db225b0` | A ready app without root | Ready, with the menu entry and three commands |
| Remove two launchers, then `repair` | Both come back | Status said `needs_repair`, then `ready` |
| Update to a copy made to fail at start | The old copy keeps working | The installer stopped with an error, put the old copy back and its HUD answered again |
| Install the December 22 version over it | A refusal, nothing changed | Refused, nothing changed. To go back, uninstall first |
| Press Enter at the uninstall prompt | Nothing changes | Nothing changed |
| Confirm the uninstall, then install again | App gone, then back with old data | App, menu entry and commands gone. Settings and history kept |
| Install December 22, then update with the README block | Data kept | Ready, with settings and history unchanged |
| Install December 22, then `maintenance update` with the commit pasted | Data kept | Ready, data unchanged. The `megalodon` command is [added by the next update](install.md#run-megalodon-commands-in-a-terminal) |

The settings and history were the same after every step, with the same limits as above.

**Earlier run**, December 23, 2026, from source [`59b5952`](https://github.com/bartytime4life/MEGALODON/commit/59b5952) with Python 3.13.18, as an ordinary user in a disposable Linux container.

| Step | Expected | Seen |
| --- | --- | --- |
| Check before install | Every check passes | 12 of 12 passed |
| Install | A ready app without root | Ready in 7.3 seconds, 41 MB |
| Self-test | No failures | 4 passed, 4 skipped, 0 failed |
| Press Enter at the uninstall prompt | Nothing changes | Nothing changed |
| Confirm the uninstall | App gone, data kept | App, menu entry, icon and commands gone. Settings and data kept |
| Install again | Old data still there | The database and a test file were still there |

A first attempt stopped because pip could not read that container's certificate file. It left no commands or menu entry behind. The run did not cover a real desktop session, an upgrade from an older version, or login startup.

## Still open

- **Accuracy on real networks.** Nobody has measured it. It needs labelled traffic from real use.
- **Windows.** A clean Windows 11 installation has no recorded result, and removal is by hand. [Windows removal](uninstall.md#windows-desktop-and-protection)
- **Mac.** Evaluation with sample data only.
- **AI.** General AI analysis is **UNBOUND** until a model passes its own review.
- **File restore.** It copies files into a new folder. Nobody has yet used it on a real backup, and it never puts files back in place for you.
- **Release.** On **HOLD**. There is no signed installer and no support agreement.
- **Independent review.** The project tests itself. An outside security review has not been recorded.

[What changed since December 22](https://github.com/bartytime4life/MEGALODON/blob/main/CHANGELOG.md) · [Current evidence](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md) · [Roadmap](roadmap-and-limits.md) · [Security review](https://github.com/bartytime4life/MEGALODON/blob/main/SECURITY_REVIEW.md)

## Questions to bring to a call

1. Which computers matter most, and which system do they run?
2. Which tools do you already have that record network activity?
3. How long must you keep records, and who may read them?
4. Who approves a block, and how fast?
5. What would make a 30-day trial a success?

---

*This page is made from [`docs/client-brief.md`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/client-brief.md). Change it there.*
