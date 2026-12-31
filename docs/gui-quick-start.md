# Start with the visual workspace

**First five minutes** · Identify the selected source in Setup. Open a sample finding and its supporting record. Write down one conclusion it supports and one unanswered question. In **Help**, expand **How do I read an alert count?** for the counter example. Older builds can use the [same example in the handbook](operator-guide.md#why-can-there-be-alerts-and-zero-blocks).

**Windows native window?** Press **F1** on builds with the new Help action, or read the [Windows field guide](windows-field-guide.md). The web HUD and native window have different menus.

**First finding** · If an observation is available, open [Intrusion Detection](findings-review.md#intrusion-detection). If the page is empty, check the selected store and time range. The [synthetic simulator](current-state.md#what-the-simulator-counts) is a separate exercise.

**Read the overview first.** Choose **Globe** or **Links** to view the same mapped groups. Open **Monitoring** to see the connection table, including unmapped records. A break in the Traffic chart means the interval is missing. See the [Horizon guide](horizon.md) for keyboard controls and coverage limits.

**First session on Linux** · Open **Setup → Overview → This computer → Check now**.
Read the Python and SQLite versions, then check which store is selected.
Already have a saved finding? Open **Findings**. You can review it without
adding a companion. For a new task, [choose one app](software-downloads.md#choose-a-setup-route)
and [check what the button does](hud-workflow.md#read-the-controls).

**New to MEGALODON?** [Install the Linux desktop app](../INSTALL.md#linux-reference-desktop), then open **MEGALODON** from the application menu. To try the core on Windows or macOS, use [guided source evaluation](source-evaluation-setup.md).

**Already installed?** Use [Update MEGALODON](#update-or-uninstall-megalodon-itself) on Ubuntu. Alternatively, right-click the Linux application icon for **Update** or **Uninstall**. In the HUD, **Setup → Overview → Desktop updates → Software maintenance** opens the platform instructions. [Check your installation](updating.md#first-identify-your-linux-installation-no-changes).

**Have a recording?** Choose **Live network → Inspect packets**, select a row, and read **Evidence quality** alongside the recording counters. With a qualified match, open the exact finding and use **Return to saved packet** to come back. [HUD workflow](hud-workflow.md) · [Source and test evidence](current-state.md#december-6-status-and-evidence).

## Start at Defense overview

The HUD opens on **Defense overview**. **Protect this PC** opens the inbound
protection controls and shows the last verified policy state. **Monitor
network** opens **Live network**. **Review findings** opens saved observations.
**Local AI** opens the analysis panel, which says **General AI analysis is
paused** while the release has no approved model binding. A card opens a view;
it starts no capture, tool or model.

## Read your next step in the HUD

Under **Live network**, the **Your next step** panel uses the current local snapshot to suggest what to
inspect. **Refresh observations** reads status; **Resume view** resumes a paused
display. Neither starts capture. To collect new packet observations, use
**Review capture settings** and make that separate choice in Setup.

**Review sensor observations** opens connection context, where returned sensor
alert labels can be inspected. They are separate from the saved **Findings**
queue. **Explore sensor summaries** can be useful even when packet capture is
stopped. **Waiting for observations**, stale status and no returned alert labels
do not establish safety or complete coverage.

The fixed **Review findings**, **Explore connections** and **Open reports** links
remain available. AI is optional: recorded facts and coverage can be inspected
without a model. The supporting-app inventory is closed under **Supporting apps ·
optional tools and status details**; expand it when needed. **Start background
tools** remains a separate explicit action.

## App installation and configuration

Open **Setup → Apps → Installed apps**. Each app has its current presence status,
its publisher link, an installation option where supported, and **Configure**
for tools with a built-in configuration workflow. This shortcut opens
the real settings controls without starting an action.

Supported Install buttons remain visible when locked. **Installation session
and terminal options** prepares the explicit enabled relaunch. The enabled local
page obtains its per-launch action token through the guarded channel; manual
token entry is an advanced fallback. Confirm each fixed action separately.
Zeek and osquery use publisher-guided installation. Ollama must be installed before downloading
the Qwen model. Installed packages are not reinstalled by opening this page.
The advanced copied commands use the serving MEGALODON environment and can run
from any terminal folder. Removal still requires explicit terminal confirmation.

## 1. Install and open the workspace

Double-click **Start-MEGALODON.sh** in your reviewed Linux checkout and choose
**Run in Terminal** if prompted. It installs once, starts the local background
HUD, and opens your browser. Later you can use the same script or **MEGALODON**
in the application menu. The launch terminal closes once the workspace opens. Login startup remains
a separate opt-in; see [service and login startup](local-pc-setup.md#optional-start-the-installed-hud-at-login).
Saved monitoring settings can resume collection when the service starts.
If background services are unavailable, keep the foreground fallback terminal
open; **Ctrl+C** there stops the HUD.

For an existing desktop installation, check the installed manager's `status`
and `--help` before updating. **Setup → Overview → Desktop updates → Software maintenance** opens
the [update guide](updating.md#linux-application-only) and [removal guide](../UNINSTALL.md#linux-desktop--standard-removal);
the confirmed desktop menu actions are separate from the browser HUD. If
`maintenance` is absent, use the [one-time reviewed-source bootstrap](updating.md#older-manager-one-time-reviewed-source-bootstrap).

Normal launches reuse the existing background session. Explicit launcher options
start a new foreground session; they do not update the background HUD. Prepare
the command in **Setup → Advanced → Change data for the next launch**, stop the
current HUD, then run the command and open its printed address. A different
port does not release the shared managed evidence store. See
[relaunch steps](local-pc-setup.md#open-a-separate-session-with-explicit-options)
or the [protected-launch handoff](local-pc-setup.md#optional-require-a-password-for-a-launch)
for file inspection.

For source evaluation only, stop any other HUD first. From the reviewed
checkout, run `./scripts/start-local.sh --check && ./scripts/start-local.sh` and
open the printed local address (normally <http://127.0.0.1:8797/>).

If Python is missing or startup fails, use [software downloads](software-downloads.md)
and [startup troubleshooting](local-pc-setup.md#troubleshooting). The browser
interface becomes available after the local server starts.

### Update or uninstall MEGALODON itself

On an installed Ubuntu desktop, choose [**Setup → Overview → Update center → Update MEGALODON**](updating.md#ubuntu-update-center).
Type **1** in GNOME Terminal, review the proposed revision and test results, then type **Y** to install. Press Enter alone to cancel. If the button is unavailable, use the [terminal command](updating.md#linux-application-only). If an older build offers **A/Y**, choose **A** for the app alone.

For system packages, expand **Optional Ubuntu packages and tool checks** and choose **Open Ubuntu assistant**. Enter your password only at a terminal sudo prompt.

For instructions on any platform, open **Setup → Overview → Desktop updates → Software maintenance**. Choose
**Update MEGALODON guide** to open the [update guide](updating.md), or
**Uninstall MEGALODON** to open the [removal guide](../UNINSTALL.md).
Both links open the instructions matching the server's operating system in a
new tab. They start a documented review, not an automatic install or removal.
Identify the intended installation and close active work before following the
guide. Ordinary Linux desktop removal retains settings and saved evidence;
separate installations and complete removal require their own review.

## 2. Check this computer

On Linux, open **Setup → Overview → System Health Center** and select **Check now**.
Expand any of the four cards for the evidence behind the result. The UTC time
identifies the local check. Results can be reused for five seconds.

| Check | What the result means |
| --- | --- |
| Local service | Ready means the HUD answered the request. |
| Active runtime | Ready identifies the Python and SQLite versions in use. |
| Selected data store | Ready means a bounded read succeeded. Attention means no file was configured. Failed means the check could not establish readability. |
| Optional tools | Checked refers to executable discovery only. Attention indicates missing optional software. Unknown means discovery was incomplete or unavailable. |

Expand **Optional tools** to see the Linux check grouped by name. **Not found**
covers only the locations checked. **Not checked** means the check could not
establish availability. Scapy appears separately because it is a Python package.
If a missing executable supports a custom directory, **Review installed tool
directories** opens the existing controls in Advanced. The link makes no changes.
Select the appropriate tool there before reviewing its directory. Return to
Overview and select **Check now** after any changes. Process observations
remain under **Observation details**.

During a refresh, previous cards are hidden. If the request fails, prior results
are marked stale and **Save check report** is disabled until a successful retry.
A readable store or an executable on disk cannot establish sensor coverage.

On macOS use **Setup → Apps → Check Mac software**. A successful check
makes **Save local receipt** available below the results. It records runtime
versions, process architecture and fixed-location observations. A new check
clears the previous receipt, including when the new check fails.

On Windows use **Setup → Apps** to compare the list with **Settings → Apps →
Installed apps**. Select an answer beside each tool you review. The receipt
appears below the list after the first answer. You can save a partial review.
Answers are self-reported and installation status stays unknown.

**Check a saved receipt before leaving Setup.**

1. Choose **Save local receipt** once. The page can confirm the request only.
   Look in your browser's Downloads for a completed transfer and a new file.
   Duplicate names may have a number added. Keep the earlier files.
2. Open the new file locally and compare all of it with **Preview or copy JSON**.
   On Windows check each answer, including unreviewed tools. On Mac check the
   versions, architecture and tool list. Checks within five seconds can reuse
   the same Mac result.
3. If the download failed or was cancelled, record that separately. Expand
   **Preview or copy JSON** and choose **Select receipt JSON**. If selection
   fails, focus the text box and use Ctrl+A on Windows or Command+A on Mac.
   Copy the complete text, paste into a new private plain-text file with a
   `.json` extension, save it and reopen it. Selecting text alone leaves the
   clipboard and disk unchanged.

Neither receipt includes a run ID or timestamp. A content match cannot establish
which of two identical runs produced the file. Keep your own private note of the
build and time. After reopening the app, compare the file with the original
preview you kept. Neither receipt verifies sensor operation or native acceptance.

On Linux, expand **Observation details** for the selected source and tool observations. The
**Apps** rail and **Setup → Apps** also show tool heartbeat status:

| Displayed state | Meaning | Next step |
| --- | --- | --- |
| Installed / running | Presence or process observations, as described in the detail text | Check configuration and data freshness; this is not proof of health or connected telemetry |
| Installed / idle | An executable is present but the named service or workflow is idle | Review its scope before a separate Start action |
| Not found | The bounded check did not find the expected executable | Use the official setup guide; private/container installs may be outside the check |
| Unknown / stale | The check cannot establish a fresh observation | Refresh the check and inspect the explanation; do not infer success |

This table and the one below cover the most common statuses. For every status
word MEGALODON shows, anywhere in the HUD, open **Help → Full status
glossary**.

See [tool heartbeat and one-click install](tool-heartbeat.md) for what each
button runs. The explicit **Check now** result covers the environment and data file:

| Result | What it tells you | Next step |
| --- | --- | --- |
| Python and SQLite versions | Which runtime is serving this workspace | Use these versions when troubleshooting an environment mismatch |
| Data available | The selected audit file passed a bounded read | Open the HUD or Findings to see whether it contains qualified observations |
| Data not configured | There was no data file when this HUD started | Use an existing configuration or authorized import, then restart the HUD |
| Data unavailable | The selected file could not pass the check | Preserve the file and follow the storage troubleshooting guide |
| Executable found | A known tool name was found on the server's PATH | Review that tool's workflow; presence alone does not connect its data |
| Not found / not checked | The check cannot establish availability | Open the official installation guide; a private or container install may be outside the check |
| Process observed | A known process name was seen | Treat this as an observation, not a health or configuration test |

The check runs when you click. It never launches the listed programs. Checks
within five seconds share a result; the displayed timestamp shows when the
observation was made. A failed check is shown as unavailable or stale. Download
the check report from the same panel when you need a local troubleshooting
record. The report includes runtime versions and tool states, not private paths
or traffic. It differs from the standalone readiness-only JSON import format.

## 3. Get only the software you need

Use **Setup → Apps → Installed apps** to search by name or purpose and inspect
each tool's controls. **Setup → Advanced → Software reference and publisher
guides** keeps the longer workflow catalog. **Install** installs the
fixed Ubuntu package, or the Python package for this HUD, after your computer's
password prompt; MEGALODON never sees the password. Zeek and osquery need a private build or vendor repository, so
they link to their official guides instead. Download links open the publisher's
page in a new tab.

Python is required. Git helps obtain and maintain a checkout. SQLite is included
with the standard Python runtime. Wireshark, Zeek, Suricata and the remaining
tools are optional. [The download directory](software-downloads.md) explains
which workflows are connected to MEGALODON and which are separate companions.

## 4. Choose your next task

| I want to… | Go here |
| --- | --- |
| Understand the current data source | **Setup → Overview → This computer → Observation details** |
| Inspect saved traffic and change the time range | **HUD → Stored evidence, history and computer observations**; use **Stored evidence time range** above the workspace tabs |
| Review linked detections | **Findings** |
| Inspect a downloaded program without running it | **HUD → Inspect a file**; [sign-in, setup and coverage](file-inspection.md) |
| Find downloads or inspect an integration | **Setup → Apps → Installed apps**; publisher and maintenance options are inside each app |
| See what each background tool is doing | **Sensors** |
| Open a companion's saved web console | **Setup → Apps → Installed apps**; configure its explicit console link |
| Preview and download a local report | **Reports** |
| Inspect sample/unlinked audit history or offline evidence | **Evidence** |
| Look up an IANA protocol, port or service | **Evidence → Reference Library** |
| Understand a status or recover from a problem | **Help** |

**No qualified data** is a useful result: the current selection has no admitted
observations. A sample-only audit file can still be readable. Installing a tool
does not start collection or fill the HUD's traffic views and Findings automatically.

## What you can do here, and what still needs a terminal

Use buttons to check the environment and tools, install supported companion
packages, start their services, refresh saved metadata, inspect time ranges,
look up reference data, preview/download reports and open official download
pages. These actions do not require copying diagnostic commands.

The one-time MEGALODON install, guided companion installs (Zeek, osquery), importing data,
starting an authorized capture, and changing the server's source remain explicit
local operations. After installation, the application-menu entry handles normal
startup and browser opening. **Setup → Advanced → Change data for the next launch** prepares and copies a
quoted command. Stop the current HUD before running it in a terminal to start
the new session. An unused port avoids a listener conflict but does not release
the managed evidence store. Typing a path into the form does not open that
file. Prepared launch options do not change saved background collection or
sign-in settings.

The local HUD is the MEGALODON host application. The former hosted reference
console is retired; the separately documented [snapshot viewer](../site/README.md)
imports an address-free summary and cannot operate this PC. Its dated publication
record does not establish current availability. Linux is the reference platform; see the
[platform baseline](platform-baseline.md) for Windows evaluation and other limits.
