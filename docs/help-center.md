# Help center

[Project home](../README.md) · [Install](../INSTALL.md) · [Update](updating.md) · [Uninstall](../UNINSTALL.md) · [How it works](how-it-works.md) · [App suite](app-suite.md) · [Commands](command-reference.md)

Find your question, then follow the one link beside it.

## Start here

| I am… | Do this first |
| --- | --- |
| New, on Linux | [Install](../README.md#linux-bash), then [the first five minutes](gui-quick-start.md) |
| New, on Windows | [Open the Demo window](windows-field-guide.md#desktop-only-setup) |
| New, on a Mac | [Build the Finder app](source-evaluation-setup.md#set-up-the-local-mac-app) |
| Worried that someone broke in | [If you think someone broke in](after-a-break-in.md) |
| Looking at an alert | [Read a finding in five steps](#read-a-finding) |
| Reading an ARTEX report | [Why two urgent findings have different evidence](artex-findings-triage.md#review-evidence-side-by-side) |
| Choosing this for a team | [Evaluation brief](client-brief.md) |
| Leaving | [Uninstall](../UNINSTALL.md) |

You can also press **F1** or open **Help** in the Windows window, or open **Help** in the Linux HUD. Both work without internet.

## Read a finding

1. **Read the plain-words line.** It says what matched, not who did it.
2. **Look at the time and the two addresses.** Do you know the device or the app?
3. **Check for gaps.** Findings and Sensors show missing or late records. A gap weakens any conclusion.
4. **Think of a harmless reason.** Backups, updates, cloud sync and scanners match many rules.
5. **Choose.** Keep it, dismiss it, or prepare one action. Nothing is blocked until you approve it.

[A worked example](wiki/investigation-journeys.md) · [What each rule means](how-it-works.md#network-patterns)

## Fix a problem

### It will not install or open

| What you see | What to do |
| --- | --- |
| `install: missing file operand` | You typed `install` alone. Run the whole line: `./scripts/install-local.sh install` |
| `./scripts/install-local.sh: No such file or directory` | You are in the wrong folder. Go to the folder that holds `pyproject.toml` |
| `ensurepip` or `venv` is missing | On Ubuntu or Debian, run `sudo apt install python3-venv`, then try again |
| pip reports a certificate or connection error | Setup needs to reach pypi.org once. On a work network, ask for the network's certificate settings. A failed first setup leaves no menu entry behind |
| `megalodon: command not found` | [Add the terminal command](../INSTALL.md#run-megalodon-commands-in-a-terminal), or sign out and back in |
| `sudo: megalodon: command not found` | [Make the root-owned copy](../INSTALL.md#commands-that-start-with-sudo). Do not run the desktop copy with `sudo` |
| The menu entry has gone | Run `~/.local/bin/megalodon-manage repair` |
| Windows says a script is blocked or unsigned | Stop and check where the file came from. [Windows messages](windows-field-guide.md#start-from-the-right-folder) |
| Windows still shows the old window after an update | Reopen it from Start, then open **Help** (F1) and read **App build**. [Compare the installed copy](../windows/InstalledDesktopCheck.md) |
| `sh` is not recognized | That command is for Mac or Linux. Use the [Windows steps](windows-field-guide.md) |

### It opens, but something is missing

| What you see | What to do |
| --- | --- |
| The map or lists are empty | No source is sending records yet. Open **Sensors** to see which one is quiet |
| Findings is empty | [Why the list can be empty](findings-review.md#why-is-the-observation-list-empty). Empty does not mean safe |
| An app shows as missing after you installed it | Choose **Check presence**, then restart the HUD. [Readiness steps](companion-setup.md#readiness-ladder) |
| `DASHBOARD_STORE:NO_DIRECTORY` | Add `--config ~/.config/megalodon/settings.toml` to the command |
| An update finished but looks the same | Close the window and open it again. Then [check which copy you have](updating.md) |
| There are alerts but no blocks | That is normal. Seeing and blocking are separate. [Why](operator-guide.md#why-can-there-be-alerts-and-zero-blocks) |
| A button is gray | Read the reason beside it. Some buttons are Linux-only, and some need an approved session |
| The AI assistant will not answer | General AI is switched off in this release. [What the assistant can do](local-ai-integrations.md) |
| A command from a guide is missing | Your copy is older than the guide. [Find out which copy you have](updating.md), then check the [changelog](../CHANGELOG.md) |
| A log check found nothing | Look for a warning that the log could not be read. [Which formats work](supported-systems.md) |
| The disk is filling up | Open **Setup → Storage**. The defaults are 14 days and 20 GiB. [Storage profiles](managed-evidence.md) |

### Do one specific thing

These commands came after December 22. If you installed before December 31, [update](updating.md) first.

| I want to… | Guide |
| --- | --- |
| Get a file back from a backup | [File restore](file-restore.md) |
| Know which open service to close first | [Exposure rank](exposure-rank.md) |
| Check the computer once and get a page to send (newer than the setup version) | [Checkup](checkup.md) |
| See who can become root on this computer (newer than the setup version) | [Root access](root-access.md) |
| See which SSH keys can sign in, and when each was last used (newer than the setup version) | [Keys that open this computer](login-keys.md) |
| See in one picture how somebody on my network could become root (newer than the setup version) | [From your network to root](ways-in.md) |
| Check whether a firewall is in front of an open port (newer than the setup version) | [Firewall in front](firewall-view.md) |
| Know when a program reads my saved passwords and then sends data (newer than the setup version) | [Read, then sent](credential-watch.md#read-then-sent) |
| See only what is new since I last read the report (newer than the setup version) | [Since you last looked](security-report.md#since-you-last-looked) |
| Find out whether my Mac has the fixes for two known Safari flaws (newer than the setup version) | [Safari check](macos-install-readiness.md#check-for-known-safari-flaws) |
| Check my browser and editor extensions | [Extensions check](extensions-check.md) |
| Check a suspicious email I saved | [Mail check](mail-check.md) |
| Catch somebody poking around my web site | [Trap trail](trap-trail.md) |
| Send my findings to Elastic or another log tool | [SIEM export](siem-export.md) |
| Look up an address, program or CVE | [Lookup](lookup.md) |

### Check this copy

These two commands change nothing on your computer. Run them before you ask for help.

```bash
"$HOME/.local/bin/megalodon-manage" status
```

```bash
megalodon drill --fixtures-only
```

The first should say **ready**. The second tests several detectors on made-up data in temporary folders. On December 23, 2026 it gave 4 passed, 4 skipped and 0 failed in a small Linux container. Skipped parts need tools or access that computer lacks.

## Common questions

**Does it send my data anywhere?**
Not by default. Alerts and reports leave only after you set up a destination. [What stays, comes in and goes out](how-it-works.md#what-stays-comes-in-and-goes-out)

**Does it read my messages or web pages?**
No. It keeps addresses, ports, names, sizes and times. Its audit record has no field for packet contents. A Wireshark capture that you make yourself does hold contents.

**Does it need the internet?**
To install, to update and to fetch news or lists. It reviews what it already has while offline.

**Does it need AI or a graphics card?**
No. Fixed rules make every finding.

**Will it block something by mistake?**
It blocks nothing until you turn that on or approve one action. Address blocks end by themselves, and [undo](enforcement.md) reverses most actions.

**Does it replace my antivirus?**
No. Keep it. MEGALODON can use ClamAV on Linux and shows Microsoft Defender's state on Windows.

**No findings. Am I safe?**
It means no rule matched the records it saw. It cannot speak for what it did not see.

**Can I use it at work?**
MEGALODON is Apache-2.0. Three companion sources have limits for business use. [Using the suite at work](app-suite.md#using-the-suite-at-work)

**Can several people share one computer?**
Each person's desktop copy, settings and records are separate.

**Can it watch several computers?**
Yes, with your own collector on your own network. [Fleet guide](fleet.md)

**Is it finished?**
No. It is source to evaluate, and release is on **HOLD**. [What has been shown to work](client-brief.md#what-has-been-shown-to-work)

## Words used here

| Word | Meaning |
| --- | --- |
| **Alert** | A message sent somewhere else, such as Slack, about a finding |
| **Baseline** | A saved picture of what is normal, used to spot changes |
| **Beacon** | A program that checks in with another computer on a timer |
| **Evidence** | The saved records behind a finding |
| **Finding** | Something a rule or check says is worth a look |
| **Gap** | A time or place it could not see |
| **Guardian** | The step where you approve or refuse an assistant's request |
| **HOLD** | The project has not approved a release |
| **HUD** | The main screen, short for heads-up display |
| **Loopback** | An address only this computer can reach, such as `127.0.0.1` |
| **Metadata** | Facts about a connection (who, when, how much), not what was said |
| **Port** | A numbered door on a device. Each service listens at one |
| **Receipt** | A note of what was read, refused or skipped |
| **SIEM** | A tool that collects security records from many places, such as Elastic |
| **Sensor** | A program that reports network records, such as Zeek |
| **Stage 0** | The offline core. It cannot touch the network or change the computer |
| **UNBOUND** | No AI model is approved to analyze live data |

## Get more help

- **Search the guides:** [every document](documentation-map.md) or the [Wiki](https://github.com/bartytime4life/MEGALODON/wiki).
- **Report a bug:** [open an issue](https://github.com/bartytime4life/MEGALODON/issues). Say what you did, what you expected and what happened. Remove names, addresses, paths and passwords first.
- **Report a security problem:** follow the [security policy](../SECURITY.md). Do not post it in public.
