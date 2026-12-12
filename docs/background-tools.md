# Background tools inside MEGALODON

Use **Start background tools** in the local HUD, or:

```bash
./scripts/start-support-apps.sh
```

The script can start the installed HUD user service, then invokes the same
fixed background workflow as the button. `--check` reads the latest startup
result. Normal startup never opens Wireshark, Zenmap or ClamTk windows. Those
remain explicit optional controls under **Setup → Advanced**. The HUD's **Your
next step** links only open evidence/settings views; **Refresh observations**
reads status without starting tools. Sensors shows current
workflow status; a saved inventory result is distinct from an active feed.

Sensors opens with an activity overview: **All tools**, **Needs review**,
**Collecting**, and **Saved results**. Select a count to filter the same tool
list; search text is preserved and these controls never start a tool. Counts
cover the returned tools, not threats or a safety score. If the status refresh
fails or expires, current activity counts become unavailable rather than zero.

Suricata's source activity and managed alert intake are separate observations.
An unchecked, partial, stale or unavailable intake adds **review required**
without replacing **Collecting**, **Configured · stopped**, a setup gap or an
error. A collecting source with an intake warning appears in both **Collecting**
and **Needs review**. **Data connected** describes the bounded source summary;
it does not prove that its alerts were admitted or that coverage is complete.

Each tool shows its contribution, source timestamp and age, and the latest
bounded status message before expansion. A saved result can be old even when
the status view was just refreshed. Expand a tool to navigate to its existing
result, evidence or setup view. These links do not run checks, open companion
GUI windows, invoke AI or apply containment.

| Tool | Background role |
| --- | --- |
| Python / SQLite | HUD, resource sampling, validated metadata and storage |
| dumpcap / TShark | Continuous finite capture sessions, accepted packet metadata, charts and live atlas |
| Zeek | Once-per-minute bounded connection samples, at most 10 seconds / 2,000 frames with a 256-byte snapshot |
| Suricata | Passive system sensor with installed rules; HUD reads recent EVE record counts |
| Nmap | Scheduled inventory of the configured private target; default loopback |
| ClamAV | Scheduled scan of the configured folder; separate FreshClam updater |
| osquery | Scheduled fixed installed-package query |
| Qwen / Ollama | Bounded explanations of completed aggregate collector results and selected observed IPs; operator-reviewed proposals only |
| Scapy | Alternative capture engine; not started alongside the TShark feed |
| nftables | Operator-reviewed local containment from the IP inspector; startup does not change firewall rules |
| Lynis | Explicit unprivileged host audit; saved summary and its source time |
| AIDE | Explicit initial baseline and file-change comparison; no automatic baseline replacement |

## Background startup and collector scope

The installed launcher can keep the HUD running after its terminal closes.
Starting its managed service and enabling startup at login are separate from
enabling monitoring. [The startup guide](local-pc-setup.md#optional-start-the-installed-hud-at-login)
provides start, enable and disable commands. Saved monitoring settings can
resume collection; scheduled companion jobs retain their configured scopes.
Lynis/AIDE HUD checks remain explicit. A distribution package can independently
install a service or timer, as described in [host security](host-security.md).

## Status dots

A slim **Apps** rail under the HUD title bar and the tiles inside the closed
**Supporting apps · optional tools and status details** disclosure show one dot
per tool above. Expand the disclosure when needed; **Start background tools**
and its result remain visible outside it. The dots repaint from
the same local tool heartbeat as Setup (once a minute while the page is visible,
or immediately with the ↻ button) and never start, stop or query a tool
themselves.

| Dot | Meaning |
| --- | --- |
| Green, pulsing | Running — the expected process was observed |
| Soft green | Installed — a standalone tool (Scapy, nftables, Nmap) that runs on demand |
| Amber | Stopped — installed, but its expected process was not observed, or the Ollama example model is missing |
| Red | Not found in the checked locations. Check private prefixes before reinstalling. |
| Grey | Unknown, or the last observation is stale |

A dot reports presence, not health or accepted data. Zeek's process can be
absent between its short samples even while the background sampler is scheduled;
use Sensors for the latest sample state and time. Select a dot or tile to open
that tool's card
in **Setup → Apps → Installed apps**, where the same dots appear beside each name
and filter buttons narrow the list to running, stopped, or missing tools.

## Tools installed in another directory

In **Setup → Advanced → Installed tool directories**, choose a fixed tool
and enter the absolute directory containing its executable. The saved directory
is checked instead of automatic locations for that tool. Clearing the field
restores automatic search. This setting verifies presence only; it does not
install, launch or trust a binary. Zeek's bounded sampler uses the selected
location at its next start. When monitoring is already enabled, select **Start
background tools** to retry a stopped Zeek sampler. Other privileged service
and fixed adapter paths retain their separate setup requirements.

## First-time service configuration

Use **Setup → Local AI** for the saved model and Ollama configuration. **Setup →
Traffic** holds capture permissions, interface selection and **Background sensors ·
Zeek and Suricata**. Equivalent fixed commands:

```bash
./scripts/configure-support-apps.sh qwen_configure
./scripts/configure-support-apps.sh suricata_configure --interface enp11s0
./scripts/configure-support-apps.sh zeek_check
```

Use your selected interface. System authorization may appear once during setup.
Ollama setup restricts the shared installed service to `127.0.0.1:11434`; other
devices then cannot use it directly. It preserves existing model files and
selects an installed model matching MEGALODON's supported digest. Its owner-private
`~/.config/megalodon/qwen-profile.json` enables companion advice on later HUD
starts. Every inference still checks loopback binding and model identity. A
listener or installed model alone does not establish a completed response.

Suricata setup adds an interface-specific passive, single-worker systemd
override, creates its runtime directory, and grants this user read access to
the sensor's EVE log. Existing rules and the packaged configuration remain in
place. It does not install new rules or enable IPS/firewall actions. Overrides
are named `zz-megalodon-local.conf` (Ollama) and `zz-megalodon-passive.conf`
(Suricata) under the respective `/etc/systemd/system/*.service.d` directories.
A replaced override is preserved once as `.previous`. Removing only the named
override and reloading/restarting that service restores its other definitions;
review the earlier listener/interface configuration before doing so.

## Data and resource bounds

Zeek runs unprivileged through CLI with a private temporary HOME, using bounded
raw frames in memory and anonymous pipes. Only its connection log is enabled;
that temporary log is projected to counts and removed. Sampling gaps and short
snapshots mean incomplete flow/application coverage. Its counts never become
packet totals or admitted detector findings. A failed sample stops retries until
the operator retries background tools. Monitoring stop cancels the sampler.
Samples are limited to 2 MiB and 4,000 lines before JSON parsing. Invalid JSON,
excessive nesting, non-string protocol labels and timestamps outside the finite
nonnegative UTC range fail the entire summary before it is forwarded or retained.
Unknown string protocol labels and missing optional packet counters remain valid.
A failed sample clears its old counts and timestamp and reports an error, so
**Start background tools** can explicitly retry it after the cause is resolved.

Suricata summaries read at most the last 256 KiB / 1,000 complete records and
include timestamps no older than two minutes. Partial rows, stale/future records
and symlink logs are excluded. Consecutive windows overlap: do not sum them.
Zero alert records in this window does not establish no threats. This live
context is separate from the strict completed-file alert admission workflow.
The HUD labels these returned records **Sensor observations** and routes their
review to connection context. The separate **Review findings** link opens the
saved Findings queue; the two views need not contain the same records. Current
sensor connection summaries can be inspected while packet capture is stopped.
Stopping HUD monitoring stops its summary reader, not the system Suricata service.
A stop always disables and persists the background opt-in, even when the
current capture session reports that its shutdown has not yet completed; that
error is still shown so the operator can check status again.

Background capture and sensor sampling resume with the HUD's saved monitoring
preference. Nmap/osquery keep their hourly schedules; ClamAV keeps its daily
schedule. Repeated starts reuse active collectors and do not duplicate GUI or
capture processes. The resource gauge includes recognized sensor/model processes;
its coverage limits remain visible.

`GET /api/support-workflows` requires the local Host/sign-in boundary and one
`X-Megalodon-Check: 1` header. It returns twelve fixed tool rows with state, source
time and at most six metrics each, and performs no actions or model requests.
User-triggered fixed POST actions retain their existing Origin and nonce checks.
No new signup, remote telemetry upload, or automatic geography opt-in is added.
