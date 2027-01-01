# Tool heartbeat and one-click install

Start the local HUD with `python -m megalodon hud`. Every companion tool shows
a **status light** in the top app rail, **Setup → Apps → Installed apps**, and
the HUD's collapsed **Supporting apps · optional tools and status details**:

| Light | Meaning |
|-------|---------|
| Green | Presence observed. For service tools the expected process name was also observed; this is not a service health or integration check. |
| Amber | Setup incomplete: an expected process was not observed, or a readable Ollama store lacks the example `qwen2.5:7b` manifest. |
| Red   | Not found in the bounded observation locations. This does not prove that no installation exists elsewhere. |
| Grey  | Unknown or stale: for example, an incomplete process observation, unreadable model metadata, unsupported platform, or failed/expired check. |

The detail line shows observed process uptime (for example `up 3h 12m`) and
file metadata change time. Metadata change time is not an installation date.
The Qwen row explicitly describes the example `qwen2.5:7b` manifest; it does
not assess the selected AI model, its digest, provider health or admission.
Use the separate opt-in AI readiness workflow for that evidence.

With shared model telemetry, the Ollama row now keeps its process/connection
observation distinct from `UNBOUND` analysis acceptance. After a successful
explicit model-list refresh, a currently observed installed/running Ollama
process can show **Ollama connected · AI analysis paused**. This is a presence
indicator and a dated list observation, not a verified model response or an
accepted analysis runtime. Unknown/stopped process observation does not turn
green. See the separate explicit [fixed response test](ollama-response-test.md).

## Read an expanded app card

In **Setup → Apps → Installed apps**, expand a tool before deciding to reinstall it.
**Check presence** refreshes the heartbeat. Setup reads saved preferences separately.

| Field | What the HUD checked |
| --- | --- |
| Presence | Whether the heartbeat found the tool or a matching process within its observation limits. |
| Process | **Observed** means a matching process was seen. **Not observed** can be normal between runs. **Not tracked** means the heartbeat has no process check for that tool. |
| Collector settings | Whether the HUD has saved settings for ClamAV, osquery or Nmap. |
| HUD capture | The HUD session state, separate from any TShark process running elsewhere. |
| Model choice | The selection in Local AI. A saved choice can coexist with paused analysis. |

For example, ClamAV can show **Found**, **Not observed** and **Saved** together.
Choose **Review results** to see whether a completed summary exists and check
its date and scope. Opening this view starts no collector. A saved configuration
alone gives no evidence of a completed run.

If the heartbeat fails, presence and process become **Unavailable**. If Setup
fails, the settings or capture field becomes **Unavailable**. Either source
can recover independently. An **Unknown** field means the available observation
did not settle that question.

## History since the HUD started

The detail line also shows how the tool has behaved since you opened the HUD:

* `green in 98.5% of recorded observation time`: the time-weighted share of
  short observation intervals whose initial light was green. Gaps longer
  than 90 seconds and reversed clock intervals are excluded. This is not
  measured service availability. The v1 receipt retains the compatibility
  field name `healthy_percent` with this observation-only meaning.
* `amber → green at 14:32`: the most recent light change.

### Recent app changes

In the Linux HUD, open **Setup → Apps → Recent app changes**. The list shows
the latest change for each app, newest first, even when you have filtered the
cards below. Select a row to clear the filters and open that app's card.

For example, **TShark · Not found → Presence observed** means a later check
found TShark. The local time marks the observation. It cannot tell you when
installation finished or whether capture works.

- **No changes recorded** means the HUD has a baseline for every app and
  has seen no light transitions. A first observation alone is a baseline.
- **History unavailable** means the check failed, expired, or lacks a
  consistent history for every app. Previous rows disappear until a usable
  check arrives. The current lights have their own observation checks.

The HUD retains up to six light records per tool in memory, including the
first observation until it rolls off. The list uses the last two distinct
records from the existing `/api/heartbeat` history. It makes no additional
requests. Restarting the HUD clears this history.

## When checks run

The HUD checks tool presence when it opens and normally every 60 seconds
while the tab is visible. During an installation it checks every 2 seconds
to follow the job.

A failed check immediately makes previous lights grey and visibly stale.
Unless an installation is running, the HUD retries after 5, 10, 20 and 40
seconds, then every 60 seconds. A successful response restores normal polling.
Only one poll runs per page at a time.

Hiding the tab cancels its timer. On return, the HUD checks once if overdue
or waits out the remaining delay, even after a failure. To request an earlier
check, choose **Check tool presence now**.
The retry clock never changes the observation time. Observations older than
90 seconds are stale, and a busy server cannot return an expired cache as
current success.

The server can reuse an observation for 5 seconds. Each visible tab still
makes its own requests. A heartbeat reads file metadata and `/proc` process names and start
times. It never runs a tool, opens a network connection, or returns paths,
PIDs or command lines.

Detection covers the usual install locations that the earlier PATH-only check
missed, such as private Zeek builds in `~/.local/zeek-*`.
A matching running process also counts as installed.

For Qwen, the heartbeat also checks whether the `qwen2.5:7b` model is
downloaded, by looking for Ollama's manifest file in `$OLLAMA_MODELS`,
`~/.ollama/models`, or the system service's model directory. It reads only file
metadata and never contacts the Ollama server. It reports the model as missing
only when it can read an Ollama model store that lacks the tag. When no store is
visible, or the service's directory is not readable by your user (for example, a
custom `OLLAMA_MODELS` set only in the service's systemd unit), the status is
unknown and the light is grey unless an independently known missing/stopped
condition already makes it amber. Model-file presence does not prove the
configured model is loaded, safe, or authorized for inference.

## Authorize tool management for one launch

Source HUD launches observe tools and offer official guides and terminal commands
unless management is enabled. Installer-generated desktop settings enable the
fixed management session; an existing launch still reports its own enabled state.
To enable fixed Install, Download, Start and desktop-app open actions in a source launch,
deliberately launch it from your existing MEGALODON environment as your
ordinary Linux user:

```bash
python -m megalodon hud --enable-tool-management
```

The installed launcher accepts the same option:
`~/.local/bin/megalodon-hud --enable-tool-management`.
The ordinary `dashboard` command, root real/effective IDs, and other platforms
refuse this opt-in. Do not use `sudo` to run the HUD.

The enabled HUD obtains its launch's action nonce through guarded
`GET /api/install/token`; normal use needs no terminal token paste. The nonce is
separate from the AI token and OS password. It stays in page memory and is sent
only in the local action header, never a URL or browser storage. Reload obtains
the same server launch's session again; restarting the HUD generates a new nonce.
**Setup → Apps → Installation session and terminal options** retains restart
guidance and a manual-token fallback. **Forget token** clears and dismisses the
page's session until it is deliberately supplied again or the page reloads.
For Ubuntu packages, the labeled Install click confirms the displayed recipe.
Other installs, service starts and desktop launches retain a confirmation dialog.
Stale tool observations disable the related actions. A known 403 rejection may
refresh the session and retry the already-confirmed install/start once.
Ambiguous transport failures are not automatically replayed.

## Install button

[Compare the 12 app cards](software-downloads.md#choose-a-setup-route) ·
[Check, copy, configure or install](hud-workflow.md#read-the-controls)

**Install TShark** targets the CLI package. For the viewer, follow
**Setup → Apps → Install or open Wireshark and ClamTk**. When the desktop
reports a missing viewer, select **Install Wireshark** or **Install ClamTk**.
The button changes to **Open** once the executable is observed. Opening it
is a separate action. Wireshark setup declines new capture permissions. **Download Qwen model** targets the example
tag. It does not install Ollama or authorize general AI analysis.

After the enabled installation session is ready, tools with a fixed
recipe offer an **Install** button:

| Tool | What the button runs |
|------|----------------------|
| Wireshark / TShark | Ubuntu `tshark` (capture permission preseeded to **No**) |
| Zeek | Verified 8.0.12 source build under `~/.local/zeek-8.0.12` |
| Suricata, nftables, ClamAV, Nmap | Ubuntu packages of the same name |
| Lynis | Ubuntu `lynis` with its daily timer. An audit may start. |
| AIDE | Ubuntu `aide` without recommended services. Creating a baseline requires a separate decision. |
| Scapy | `pip install 'scapy>=2.5,<3'` into the HUD's own Python environment |
| Qwen | `ollama pull qwen2.5:7b` (after Ollama itself is installed) |

Click **Install** once after reading the package notice. Ubuntu handles authorization
through `pkexec`. Its policy determines whether a password is required.
The installer refreshes package lists and installs required dependencies automatically.
APT refuses plans that remove packages. Package availability depends on configured sources.
The HUD never sees or stores the password. Some packages, such as Suricata and
ClamAV, can start a service after installation. [Zeek](zeek-hud.md) builds in a
private directory without starting a service. Use the vendor guide for osquery.

If the HUD cannot find the required system tools, it shows a terminal alternative.
A missing desktop authorization agent can still cause the request to fail.

## Start service button

When a light is amber because an installed tool's service is stopped, the HUD
shows **Start service**. It runs `systemctl start` on one fixed unit per tool,
through the same `pkexec` password prompt:

Under **Setup → Advanced**, expand **Advanced actions, desktop apps and
capability reference**. **Start installed services** keeps these actions visible without
opening each app card. It lists only tools whose installation was observed by
the local heartbeat, shows when the expected process is already present, and
links back to the per-launch authorization control. Start remains unavailable
when the observation is stale or the tool's service state is unknown.

| Tool | Units tried, first existing unit file wins |
|------|--------------------------------------------|
| Suricata | `suricata` |
| Qwen (Ollama) | `ollama` |

The button only starts the service; it does not enable it at boot, stop it, or
change its configuration. When no unit file is found (for example, a source
install), the HUD shows no button. When a unit exists but there is no password
prompt, it shows the `sudo systemctl start` command instead. For Qwen, Start
comes before Download, because `ollama pull` needs the server running.

## Open desktop support apps

The same Advanced disclosure's **Optional desktop apps** offers Wireshark,
Zenmap and ClamTk when
their fixed executable is available in an active Linux desktop session. Each
Open button asks for confirmation and starts only the selected GUI as the current
user. It does not start a scan, packet capture, sensor or service. A launch
request does not verify that a window appeared or connect app data to MEGALODON.
The buttons remain disabled by default and require the same non-root HUD launch
opt-in and per-launch token described above.

## HTTP contract

| Route | Requirement | Purpose |
|-------|-------------|---------|
| `GET /api/heartbeat` | `X-Megalodon-Check: 1`, HUD mode | `megalodon-tool-heartbeat-v1` receipt |
| `GET /api/install` | `X-Megalodon-Check: 1`, HUD mode | recipe catalog, current job status and `management: {enabled, authorization}`; authorization is `disabled` or `per_launch_token`; never the token |
| `GET /api/install/token` | exactly one `X-Megalodon-Check: 1`, no query, Origin absent or exact host origin, non-root local HUD with Setup; normal Host/session checks | `megalodon-tool-session-v1`; enabled launch's action nonce or `token: null` while management is disabled; never starts a job |
| `POST /api/install` | explicitly enabled non-root Linux HUD, exact same-site `Origin`, `Content-Type: application/json`, `X-Megalodon-Install: 1`, exactly one matching `X-Megalodon-Install-Token`, body `{"tool": "<id>", "action": "install" or "start"}` (action optional, defaults to install) of 1–96 bytes | starts one fixed recipe or service unit; `202` accepted, `409` while another job runs, `422` unavailable |

The body selects only a string tool id and optional string action; repeated
keys, unknown fields and untyped values return 400. Transfer/content encodings,
duplicate credentials and unauthorized requests are refused with 403; malformed
or repeated Content-Length returns 400. Package names and commands come from
the closed registry in `megalodon/tool_installer.py`. Custom headers and exact
Origin/Host block cross-site browser requests because no CORS preflight is
granted. They are public values, so the separate launch token is also required
to authenticate a local operator. The token never grants an arbitrary command,
firewall operation, model inference, or telemetry mutation.
