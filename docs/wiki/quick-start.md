# Quick Start

![Installation](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/setup.svg)

[New installation](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md) · [Existing installation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) · [Practice with a sample](learning-path.md)

- **Windows PowerShell** — Use the Windows launcher from the reviewed checkout. If Start already lists Inspect packets, [compare shortcuts](windows.md) before setup. Mac launchers require Finder.
- **Ubuntu** — The full manager command opens the update prompt. A bare `install` invokes the system utility. [Choose by prompt](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#choose-by-what-opens).
- **Mac** — Open the prepared local Finder app. Keep the original checkout in place until the replacement passes its sample check.

## When setup looks different

| Symptom | Check first |
| --- | --- |
| Python looks for `System32\tools` | [Open the source folder](windows.md#first-run) in Explorer and type `cmd` in its address bar. |
| Windows shows “Already current” | [Read the target name](windows.md#what-changed-after-update-now). ET Open refers to detection rules. |
| Mac asks for a folder | Use the top-level [MEGALODON.command in the prepared checkout](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#which-mac-icon-should-i-open). A detached copy can prompt. Mode selection and sign-in still apply. |
| Ubuntu update button appears idle | Look for the [maintenance terminal](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#ubuntu-update-center) before trying again. Enter any OS password only in the native prompt. Verify the active release after restart. |
| Zeek appears missing after a build | Check the [installed tool directory](https://github.com/bartytime4life/MEGALODON/blob/main/docs/background-tools.md#tools-installed-in-another-directory) and the latest sample time in Sensors. A build dependency check cannot establish capture. |
| Local AI says connected but analysis is paused | Save the selected model and use [Test selected model](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ollama-response-test.md) for the fixed diagnostic. General analysis remains on hold. |
| A Mac or Windows receipt will not download | Before reloading, use [Preview or copy JSON](https://github.com/bartytime4life/MEGALODON/blob/main/docs/gui-quick-start.md) and save privately. A partial Windows checklist records self-reported answers. |

| I have… | My next step | What should open |
| --- | --- | --- |
| A Linux desktop | [Install](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md) or [identify an existing copy](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) | The managed local HUD |
| A Mac with setup complete | [Choose Finder or the shortcut](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#macos-details) | A synthetic evaluation |
| A Windows checkout | [Follow guided setup](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md) | A core evaluation |
| Windows 11 x64, to try live monitoring | [Read the candidate guide](https://github.com/bartytime4life/MEGALODON/blob/main/windows/WINDOWS-MONITOR.md) and [what is untested](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-22-source) | A native desktop monitor. Not a release. |

**Missing a button?** [Check the build](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#which-build-am-i-reading). A copy that reports 0.1.0 predates the Mac shortcut, Finder updates and guardian requests.

**Check the version first.** The README examples install `8db225b0` (**0.2.0**) from December 31. That source offers the [local Finder app on Mac](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#set-up-the-local-mac-app), [Mac setup script downloads](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md) for eligible tools and [publisher links on Windows](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-core-acceptance.md). Linux remains the reference desktop.

**Using a newer Mac checkout?** If your reviewed folder contains `Setup-MEGALODON-Mac.command`, [build the local Finder app](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#set-up-the-local-mac-app). Start a synthetic sample, then minimize the app to keep the dashboard open. [Check supporting apps](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md#check-supporting-apps-in-the-finder-app) runs short version checks. See the [December 17 evaluation limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-17-source-and-mac-evaluation) and [changes through December 22](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-22-part-2.md).

**Typing a command from a guide?** Linux desktop installs from December 31 add a `megalodon` command in `~/.local/bin`. If your terminal can't find it, [see the terminal notes or add an alias](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md#run-megalodon-commands-in-a-terminal), and [prepare a separate copy](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md#commands-that-start-with-sudo) for commands that start with `sudo`.

**Start small.** Open the HUD before adding tools. In Linux **Setup → Apps**, try `baseline` for AIDE or `packets` for TShark. Compare [what each setup route changes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route).

To inspect recorded packets from the current source HUD, use **Live network
→ Inspect packets**. See [the HUD guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md) for
the returned-page filter and saved-capture path.

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

> [See the interface first](visual-tour.md) · [Current scope and open gates](roadmap-and-limits.md). Run as your ordinary user. Commands starting with `./` need the root of a reviewed checkout. Installed manager commands work from any directory.

The supported application is a local Linux HUD. Use an ordinary user and owner-private storage. Synthetic core evaluation does not require a cloud account, model, GPU, capture tool or firewall privilege.

**On a Mac or Windows PC?** Use the [guided core evaluation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md). On macOS 15 or 26, [prepare and check your Mac](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md) first. See [which Mac apps you need](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md#which-apps-do-i-need) before adding optional software. Linux-only watches stop with `PLATFORM:LINUX_REQUIRED` on a Mac.

## Install or open the Linux app

**Starting from your home folder?** Fetch the source and start setup directly from GitHub with [Linux Bash](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#linux-bash), [macOS Terminal](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#macos-terminal) or [Windows PowerShell](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#windows-powershell). No ZIP extraction required.

**Install** from the root of a reviewed Linux checkout as your ordinary user.

```bash
./scripts/install-local.sh install
```

Open **MEGALODON** from the application menu. To install and open in one step instead, run `./Start-MEGALODON.sh` from that checkout. Later launches reuse the installed workspace. [Linux prerequisites and first launch](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md#linux-reference-desktop).

**Older installed manager?** Check `"$HOME/.local/bin/megalodon-manage" --help`
first. If `maintenance` is not listed, use the
[one-time reviewed-source bootstrap](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#older-manager-one-time-reviewed-source-bootstrap)
to update the installed desktop release without overwriting your existing checkout.
A ready status or matching package version alone does not establish that the
new maintenance commands are installed.

**Update the installed Ubuntu app** under **Setup → Overview → Update center → Update MEGALODON**. If the button is missing or disabled, right-click the installed Linux app for **Update** or run the command below. Choose **1** to check GitHub, review the revision, then type **Y** to install. Older prompts need a separately reviewed full commit SHA.

```bash
"$HOME/.local/bin/megalodon-manage" maintenance update
```

**Uninstall** from the same menu or start the prompt below. Close active work and verify backups first. The manager asks for confirmation. It preserves settings and saved evidence.

```bash
"$HOME/.local/bin/megalodon-manage" maintenance uninstall
```

## Open a checkout

Skip this step if you opened the installed desktop above. This launches a
separate source HUD with potentially different settings and storage. Stop
any other HUD first and continue only if the source preflight succeeds.

```bash
./scripts/start-local.sh --check && ./scripts/start-local.sh
```

Use the printed localhost address on the same PC. Follow the launch output for the service/foreground mode and stop instructions. Do not expose the HUD through a tunnel or remote listener.

The HUD opens on **Defense overview**; its cards lead to PC protection, Live
network, Findings and Local AI. Under **Live network**, start with **Your next
step**. **Refresh observations** reads the current
local snapshot; it does not start capture. The fixed **Review findings**,
**Explore connections** and **Open reports** links keep saved evidence within
reach. **Review sensor observations** opens returned connection context, separate
from the saved Findings queue. No returned labels and empty windows do not
establish safety or complete coverage. AI is optional.

**Setup** groups controls into **Overview**, **Traffic**, **Local AI**, **Apps**,
**Storage** and **Advanced**. Use **Overview → This computer → Check now** for
the environment/data check, **Traffic** to choose new collection scope, and
**Apps → Installed apps** for installation/configuration controls. Manual IANA
lookups live in **Evidence → Reference Library**.

The HUD's optional app tiles are in **Supporting apps · optional tools and
status details**. **Start background tools** remains visible outside that
disclosure and is an explicit collection/service workflow. It can start
configured tools or ask for OS authorization; opening the HUD or viewing an
installed-tool badge does not prove capture is running.

## Learn with synthetic data

For Suricata, use [Installing Suricata: offline configuration](https://github.com/bartytime4life/MEGALODON/blob/main/docs/installing-suricata.md)
and the linked script. It prepares private files only; it does not install or
run the sensor, and its default empty rules provide no detection coverage.

Use the repository’s [synthetic installation recipes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#installation-and-first-run) in a fresh private environment. Sample metadata illustrates the fixed rules and is excluded from qualified network conclusions. Do not reuse real captures as a demo or replace an existing environment just to open the app.

Native Windows remains a separate evaluation target. [Platform baseline](../platform-baseline.md) and [software downloads](../software-downloads.md) describe prerequisites and optional tools.

Continue with the [operator guide](operator-guide.md) and [security boundaries](security-boundaries.md).

[Visual assets and provenance](visual-assets.md).
