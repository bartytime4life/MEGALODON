# Visual HUD and companion setup

**Where am I?** The browser HUD groups controls by task. Start with [the first finding](gui-quick-start.md), check [one companion at a time](companion-setup.md#readiness-ladder) and use Help to interpret counts before changing settings. For a window with Live and Demo tabs, follow the [Windows monitor workflow](windows-field-guide.md).

**Choose a route** · Start with [a finding](findings-review.md#intrusion-detection) to see its source and evidence gaps. Start with a packet to check whether it has an exact finding link.

![A qualified saved packet can open its exact finding. Returning rechecks the recording and packet row.](../assets/docs/packet-review-workflow.png)

The [December 6 browser run](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364) exercised the packet inspector, source-bound conversation and investigation timeline on synthetic records. The [visual tour](wiki/visual-tour.md#the-recorded-investigation-timeline) shows the timeline at desktop and mobile widths.

**One live view** · [Horizon](horizon.md) shows the mapped groups. **Monitoring** shows the matching connection details. The stored activity view has its own rolling hour. Selecting a five-second interval in Traffic changes only what you inspect.

The local **HUD** combines interface speeds, resources, storage coverage, the
traffic globe, local topology and endpoint details. **Findings** and retained
history provide evidence tables. **Setup** contains installation, permissions
and configuration. Open **Sensors → Collection controls** to start background
tools or check their last result. **Coverage by source** and the placement
guide explain what each sensor can see.

Each tab opens with a question, shortcuts and a **What this can’t tell you**
disclosure. Select **Saved coverage** for retained history. **Evidence**
also holds saved packet details, rule evidence and the synthetic practice lab.
**Help** links to those references. Opening a direct link reveals its folded
section. A dash means that a reading is unavailable.

Start at **Defense overview**. **Protect this PC** opens the existing inbound
protection controls and shows the last verified policy state when available.
**Monitor network** opens activity observed from this computer and its configured
sensors. **Review findings** opens saved observations. **Local AI** opens the
analysis panel. While the release has no approved model binding, the panel
shows **General AI analysis is paused** and links to model setup. Choosing and
testing an installed model stay in Setup. Each card opens a view and starts
nothing.

Under **Live network**, **Your next step** reads the current snapshot.
Use **Review findings**, **Explore connections**, **Inspect packets** or
**Open reports** to open a view. **Refresh observations** reads status and
**Resume view** resumes display polling. Neither starts collection. The optional
app tiles are inside **Supporting apps · optional tools and status details**,
while Start and its result stay visible outside it.

**Review sensor observations** opens returned sensor context in the connection
lens, separate from the saved Findings queue. Sensor connection summaries can
remain useful while packet capture is stopped. Empty windows and the absence of
returned alert labels do not establish safety. AI is optional for reading facts
and coverage.

Live packet views are bounded recent observations. Historical dates use
`/api/traffic-history-v2` across retained segments and verified compact summaries,
with segment-qualified paging and explicit gaps. The original read interfaces
remain compatible. The globe uses its own recent observed connections; unknown
locations remain unmapped. Opening a view does not itself start a sensor.

Choose **Inspect packets** under **Live network** to open the packet inspector
in **Evidence**.
Search by address, port, or record ID, then choose a protocol or a TCP shortcut.
Select **Inspect** beside a row to see its endpoints, flags, reported bytes and
ingestion status. Search and filters apply to the returned page in the selected
time range. If a retained history page shows evidence references, use **Return
to latest** for packet inspection. For protocol dissection or packet bytes, open
the capture in the [Wireshark desktop workflow](support-configuration.md#review-a-capture-in-wireshark).

Both Traffic and the linked packet in Findings show the same **Evidence quality**
status at the top of the selected packet fields. The text distinguishes stale
evidence, an unmatched managed receipt, a running recording, unknown receipt
counters, reported packet drops, skipped metadata, incomplete/failed ingestion,
and no reported drops or skips. The raw session counters and ingestion outcome
remain separately visible. Zero reported losses do not establish complete
capture coverage; counts span recording segments and are not conversation
counts. The view presents saved packet metadata, not verified native protocol
dissection. This is a categorical status, not a risk or confidence score.
Choose **Understand packet evidence terms** in either packet inspector to open
the built-in Help glossary at the matching definitions. The guidance is static
project terminology, independent of public-reference updates and model execution;
it never supplies new observations or proves a finding. Use the browser Back
control to return to the previous workspace.

**Findings** opens an observation feed and the selected source-bound evidence.
Use [Inspect linked packet and Show conversation](findings-review.md) when a
qualified record is available.
Use **Refine view** for time, source and recorded severity; search narrows the
returned page. **Previous** and **Next** reach other pages. Severity badges carry
text as well as color, and coverage remains visible when results are empty or
unavailable. The optional local-AI explanation, your assessment and a separate
response preview remain distinct from the recorded facts.

## System readiness

On Linux, open **Setup → Overview → This computer → Check now**. The HUD
shows the running Python and SQLite versions and one next step for your data.

| Data store | Next step | What to look for |
| --- | --- | --- |
| Readable | **Review evidence** | Check the time range and coverage. A readable store can be empty. |
| No data file yet | **Open import help** | Find the import instructions. You can finish setup without data. |
| Needs attention | **Review launch settings** | Check the selected path before relaunching. |

Expand **Review all four checks** for the local service, runtime, data store
and optional tools. **Observation details** shows when the check ran. If a
refresh fails, previous results are marked stale. The next step and report
download become available again after a successful check.

The **Traffic**, **Local AI** and **Optional apps** cards open their own
settings. The Overview uses the [tool heartbeat](tool-heartbeat.md) to count optional apps
separately from the required runtime. An unknown result means the HUD could
not confirm presence. For example, Scapy is optional for the HUD. The HUD
capture path uses dumpcap and TShark. A local model can pass a response test
while **Analysis paused** still applies.

On macOS, choose **Mac setup and readiness** for the evaluation checks.
Manual IANA context lookup is under **Evidence → Reference Library**.

## Visual reports and advanced exports

Open Reports for the latest saved visual report. **Make report now**, **Save
report**, and **Print / save PDF** are the primary actions. The default interval
is the preceding 24 hours; daily generation runs at 9 AM in this PC's time zone
while the local service is running. Selected dates aggregate retained segments
and verified compact summaries with explicit coverage limits. Reports remain
local and downloads reuse completed results. See
[efficient recording and reports](efficient-recording-reports.md).

For sharing, choose a saved report and check **Summary for sharing** before
selecting **Save report summary · JSON**. The browser includes UTC dates,
counts and coverage information. Review these for sensitivity. Keep full
HTML, printouts and the JSON and CSV under **Advanced exports** private.
They can include addresses or details about your local AI setup.

## Read the controls

In the Linux HUD, open **Setup → Apps**. Try `packets`. The Wireshark / TShark
card shows how to get TShark even if this session cannot install it.
Read the task description and current observation separately.

To see which apps changed since launch, open
[Recent app changes](tool-heartbeat.md#recent-app-changes). Select a row
to jump straight to that card, even if your search hid it.

| Control | Effect | Where to look next |
| --- | --- | --- |
| **Check presence** | Requests a fresh heartbeat view. A short server cache can apply. | Read the latest observation and its age. |
| **Review results** | Opens the collector’s summary for ClamAV, osquery or Nmap. | Check the date and scope of the last completed result. |
| **Configure** | Moves to a settings section. | Review the settings before saving. |
| **Publisher ↗** or a guide link | Opens a page in a new tab. | Check the publisher, platform and architecture. |
| **Copy** | Copies text. Even **Copy install** only copies a command. | Review it in the intended environment. |
| **Install** · mint | For Ubuntu packages, the click requests the displayed package. Approve the system prompt if asked. | Read the outcome, then check again. |
| **Download Qwen model** · violet | Requests the example model through Ollama after confirmation. | Check the model list and your saved choice separately. |
| **Start service** · amber | Requests a service start after confirmation. | Check the observed process and then the actual data source. |

Disabled controls show the reason in text. A stale check, a busy job or an
observation-only session requires a different response from a missing tool.
[Installation session](tool-heartbeat.md#authorize-tool-management-for-one-launch) ·
[All setup routes](software-downloads.md#choose-a-setup-route)

```mermaid
flowchart TD
    Check["Check the app"] --> State{"Latest observation"}
    State -->|Unknown or stale| Retry["Refresh and read the reason"]
    State -->|Not found| Source["Check location and package source"]
    State -->|Present| Evidence["Check source and observation time"]
    Source --> Need{"Needed for this task?"}
    Need -->|Yes| Review["Review the package or guide"]
    Need -->|No| Skip["Keep the current setup"]
    Review -->|After setup| Check
```

## One setup entry point for every companion

From a reviewed checkout, use the small wrapper below. It selects that
checkout's Python environment. Replace `tshark` with a tool ID below:

```sh
./scripts/manage-companion.sh tshark plan
./scripts/manage-companion.sh tshark install
./scripts/manage-companion.sh tshark install --apply
./scripts/manage-companion.sh tshark configure
./scripts/manage-companion.sh tshark verify
./scripts/manage-companion.sh tshark uninstall
```

Installed-package users can run the equivalent `python -m megalodon.tool_setup`
in the MEGALODON Python environment. Default/plan, install and uninstall without
`--apply`, and configure only print instructions.
Configure provides tool-specific paths, settings and validation steps; it does
not write vendor configuration or guess network scope, role or credentials.
Verify returns the existing read-only executable-presence probe **and** the
local HUD's metadata/process heartbeat in separate JSON fields. The latter
can observe the Scapy Python module, an expected process, and the example
Qwen model manifest without executing a companion. Neither result establishes
service health, a valid configuration, version or integration. Python/SQLite
and Scapy remain `not_checked` in the executable-only `presence` field; read
the separate `heartbeat` field with its `observed_at` timestamp. All 12 cards
offer the same copyable commands.

The local HUD can prepare the exact command needed to reopen that HUD with its
existing fixed Install/Start/Open controls enabled. Expand **Setup → Apps →
Installation session and terminal options** and copy the displayed command.
Copying does not stop or restart the HUD, and it does not install, start or open
a companion. After running the command
in a terminal, the enabled local page obtains its per-launch action token through
the existing guarded same-origin channel. The manual token field is an advanced
fallback; it is not a required paste step for the normal enabled HUD. Each fixed
action retains its separate confirmation and system authorization where required.

| IDs | Installation path |
| --- | --- |
| tshark, suricata, nftables, clamav, nmap | Existing fixed Ubuntu apt recipes; OS privilege prompt through pkexec when needed |
| lynis, aide | Fixed Ubuntu apt recipes; Lynis includes a separate native daily audit timer, while AIDE baseline creation remains explicit |
| scapy | Existing bounded-version pip recipe in the active Python environment |
| qwen | Existing example qwen2.5:7b download through an installed Ollama provider |
| core | Existing reviewed `scripts/install-local.sh` user installer |
| zeek | [Verified private source build and sampler setup](zeek-hud.md) |
| osquery | Publisher/project guides; explicit build, repository or container decisions |

`install --apply` executes the same closed recipe registry as the local
installer, with a 30-minute deadline and the package manager's terminal
output. No supplied command, package or shell fragment is accepted.
Unsupported platform/guided recipes return a nonzero result. Package service
side effects and large model downloads are disclosed before execution. This
workflow never automatically starts a scan, capture or firewall rule change.

`uninstall --apply` is available for the fixed Ubuntu packages except nftables,
the active Python environment's Scapy package, and the example Qwen model.
It refuses noninteractive input and root, requires the exact tool ID typed in
the terminal, and first runs unprivileged `apt-get -s remove` for Ubuntu
packages. It displays the current dependency removal plan and stops if the
simulation fails or its output is too large to review. After confirmation,
the package manager may show a new plan; review it again before accepting.
Removal uses no purge or autoremove.
Generic removal is unavailable for private-prefix, vendor-repository,
container, or ambiguous multi-role installations. For the user-installed core,
prefer `~/.local/bin/megalodon-manage maintenance uninstall` after reviewing
the [desktop removal guide](../UNINSTALL.md#linux-desktop--standard-removal).
Older managers and interrupted removal have a separate recovery path. Data
and settings are preserved by standard desktop removal. A stopped service or removed executable does
not prove the rest of a dependency tree was removed.

## Connection coverage and failure isolation

The local HUD uses `megalodon/telemetry_catalog.py` for its capability reference.
That reference describes supported sources, not runtime health. Sensors shows
current workflow observations; Setup checks executable presence, process
observations and configuration separately. A saved result is timestamped and
does not prove a collector is running now.

`GET /api/hud-snapshot` remains a read-only, parameter-free compatibility export
limited to 16 KiB. It describes the latest bounded window for the separate
[PC Snapshot Console](../site/README.md). Reports does not request that
snapshot. The saved report summary has a different format.

Heartbeat and installer-status responses fail independently. A failed installer
request disables management and shows its own unavailable state; a valid
heartbeat can still show observed tool presence. A failed heartbeat marks that
observation stale even when installer status succeeds.

## Automatic endpoint observations

The configured local collectors run ClamAV over the chosen folder, Nmap over
the explicitly selected inventory target, and a fixed osquery package-count
query. They also watch their completed-report locations. Their accepted,
timestamped aggregates appear automatically; manual JSON upload is not needed.
Scan counts do not change packet rates or detector severity. Separate host
discovery supplies topology for authorized scopes selected in Setup.

The standalone [ClamAV converter](clamav-summary-v1.md) and
[Nmap converter](nmap-inventory-v1.md) remain useful CLI compatibility tools.
They convert completed reports without starting a scanner. Their outputs are
not evidence of present sensor health or full network visibility.

## Local response and configuration

The IP inspector can preview a fixed, time-limited local block. Applying it
requires the existing reviewed workflow and OS authorization, with a retained
outcome receipt. Qwen advice cannot invent or execute arbitrary commands.
Setup owns supported install, configure, verify and uninstall controls.
Unsupported installation methods provide explicit publisher guidance. Download
links open publisher pages; they do not install software by themselves.

## Validate core setup before startup

Run `python -m megalodon.config_check < config/settings.toml` in the installed
MEGALODON environment, substituting your settings file. It checks syntax, known
fields, typed limits and the supported dashboard binding without opening the
database or starting a program. Exit 0 means configuration only; runtime remains
unverified. See [the preflight guide](config-preflight.md). The existing
`python -m megalodon.tool_setup core configure` command also prints this step.
