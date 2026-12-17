# Configure support apps from the local HUD

For metadata MEGALODON already retained, open **Live network → Inspect packets**.
Use Wireshark desktop for the saved capture file and full protocol dissection.
[HUD workflow](hud-workflow.md) · [Offline TShark evidence](offline-analysis.md#tshark-464-on-ubuntu-26041).

Choose the **Setup** tab or **Setup** beside **Start background tools**
in the HUD. **Traffic** contains packet capture and background sensors; **Apps**
contains collector scopes, tool controls and host security; **Local AI** contains
the saved model and public-reference preferences. Installed-tool directories and
launch commands are under **Advanced**. These are actual configuration and control actions, available
in a normal non-root Linux HUD, with the same optional sign-in as the dashboard.
The hosted Site cannot operate these controls.

The [live connection atlas](live-connection-globe.md) adds background monitoring,
directional geographic animation and a separate opt-in for automatic IP location
data. Monitoring resumes across local HUD restarts once enabled. **Disable automatic
location updates** revokes the separate online lookup opt-in without stopping
traffic capture.

## Network capture

Open **Setup → Traffic → Traffic and Wireshark**. Choose the task you need.

### Monitor traffic in MEGALODON

Select the interface to observe. The current default-route interface is
suggested when available. Virtual adapters, VPNs and loopback remain selectable.

If the HUD reports a permission error, expand **Capture permissions** and
choose **Configure capture access**. The operating system may ask for your
password. Only the packaged, root-owned `/usr/bin/dumpcap` receives
`cap_net_raw,cap_net_admin=ep`, with an execute/read ACL for the requesting
user. Other-user access is removed. Wireshark, TShark, Python and the HUD
remain ordinary user processes. Package upgrades may require repeating this
setup. Stopping capture does not remove these permissions.

Choose **Start HUD traffic** to feed packet metadata to the existing traffic
and detection charts. Each session ends after 15 minutes or 50,000 frames.
**Stop HUD capture** stops background monitoring and managed sensors and clears
automatic resumption. Accepted metadata remains available. **View traffic
charts** opens the HUD's traffic view.

### Capture with Zeek

Open **Sensors → Zeek session**, confirm the interface and limits, then select
**Capture with Zeek**. The HUD shortcut opens the same controls. Each start is
explicit and covers one interface for 1, 5 or 15 minutes, up to 50,000 packets.
The default is one minute and 2,000 packets. **Stop Zeek** targets this session
alone. Closing the browser does not stop it. The HUD process requests cleanup
at shutdown. Sessions never resume. The ten-second background sampler and
**Stop HUD capture** have separate controls.

This path requires a non-root Linux HUD, the capture access above, a trusted
Zeek 8.0.10 installation, bubblewrap with user namespace isolation and
`prlimit`. Check **Setup → Advanced** for installed tool directories.
A missing prerequisite or unsupported sandbox prevents completion.
Starting a session never installs software or requests privileges.
Before opening an interface, the isolated decoder must process an empty
stream and report the pinned version within five seconds. **Stop Zeek**
also cancels this check. Its time counts toward the session limit.

Full frames go directly through a pipe. No packet file is kept. The fixed
policy suppresses normal log writes and emits selected fields only. It omits
DNS names, user agents, URIs, credentials, payloads and fingerprints. Only
validated metadata can enter the managed `sensor_logs` collection under
its existing retention and quota. If storage is off, only the session summary
remains in memory. Stop discards pending records. Already saved batches remain.

**Zeek 8.0.10, unqualified producer (#445).** Progress counts may lag.
Packets count headers processed by Zeek, and drop counts may be unknown.
Distinct addresses and top originators refer only to this session. Missing
logs can reflect encryption, short windows, incomplete connections, policy
or decoder limitations. Concurrent sources can overlap. These records do
not feed detectors or increase primary traffic totals. Inert fixtures do
not validate the native policy, Linux sandbox or capture accuracy.

### Review a capture in Wireshark

Choose **Open Wireshark for saved captures**, then **File → Open** in the
desktop window. This action needs the Ubuntu **wireshark** desktop package.
It opens a dedicated MEGALODON profile without starting capture or asking
for a capture interface, capture permission, or a file path. The file is
selected in Wireshark on your PC. Use the [offline TShark command](offline-analysis.md#run-commands)
when you need a private metadata report from a saved capture.

The profile provides coloring rules, saved filters, filter buttons, and
columns for inspecting connection attempts, resets, DNS, TLS, and local
network protocols. An exact original palette with reversed colors is
updated on managed launch. Customized coloring rules, saved filters and
filter buttons are preserved. Edited pinned preferences stop managed launch
until reviewed.

Expand **Capture live in Wireshark** for a separate live inspection window
on the same selected interface. That capture uses a 256-byte snapshot,
disables promiscuous mode and name resolution, and ends after 15 minutes or
50,000 packets. Save any packet files you want to keep in Wireshark before
closing. **Close managed Wireshark** closes the managed window in either mode.
The HUD reports the launch request. The desktop window itself may still fail
to open if the local session is unavailable.

The HUD path streams dumpcap output through an anonymous pipe to TShark and
uses a fixed set of metadata fields. Raw capture files are not retained by the
HUD. Accepted rows pass through the existing strict TShark field parser, JSONL
validator, ingestion receipts and detection/storage service. The internal
ingestion type remains JSONL. For recordings made with managed packet storage,
the Traffic and Findings packet inspectors show TShark and the recorded
interface. Non-IP, ambiguous and malformed rows are
skipped and counted. Running with zero accepted
rows means waiting for usable metadata, not a successful data connection.

Drop counts come from dumpcap's own closing summary, so they are known only
when a session ends. When the tool reports a count, the HUD displays it as
**Reported drops**. The capture state also carries `interface_received`. The
count is whatever libpcap, dumpcap and the driver reported. The packet
inspectors retain the session totals across managed segment rotation.
When a capture finishes, the same qualified packet and its conversation stay
open as the final counts arrive. The packet details show the recorded ingestion
outcome separately from capture coverage. When a segment or packet changes, a
selection notice explains why the old packet details were cleared. A stale
Traffic snapshot labels retained packet details as unverified current state.
A missing summary leaves the counts unknown. Reported drops and rows skipped
by MEGALODON are different session measurements. Even zero reported drops
leaves full capture coverage unverified. Older captures and unmanaged JSONL
keep their declared source label.
The selected Traffic packet also shows linked findings from the same bounded
returned view. When a fresh matching managed recording receipt identifies the
segment, the inspector includes the qualified finding reference for exact
page search in Findings. Unmanaged, mismatched or stale evidence does not
produce a qualified reference. Use **Open exact finding** on a fresh matching receipt to request that exact
case in the existing Findings scope. The returned packet and segment must
match; if the record expired, moved outside scope or changed, no other case
is selected. Opening the separate Findings workspace link does not select a
case; no returned linked finding is not an all-clear.

Before each session TShark is asked to decode one built-in synthetic capture
twice: once normally and once limited (`--only-protocols`, Wireshark 4.2 or
later) to the protocols MEGALODON's fields come from. When both decodes print
identical rows, the session runs limited, so live traffic reaches about twenty
dissectors instead of every one TShark ships; the capture state then shows
`dissection: restricted`. Any difference, an older TShark or a missing
protocol leaves dissection as before (`dissection: full`). Link layers outside
the list (anything other than Ethernet, Linux cooked, null/loopback, raw IP,
VLAN, LLC and PPPoE) are not dissected in a limited session.
No capture starts on page load or merely by opening the configuration panel.

If the HUD began without a database, its read-only reader can now open the
newly created validated store without restarting the page or changing sources.
Managed capture does not enable firewall actions. A SIGTERM service shutdown
requests bounded capture cleanup and finalizes its ingestion receipt.

## Other setup actions

| Tool | Action and scope |
| --- | --- |
| Nmap / Zenmap | Save a private IPv4 target/range of at most 256 addresses and queue the existing inventory worker. Default is loopback. Zenmap remains an optional Advanced desktop action. |
| ClamAV / ClamTk | Select this user's Downloads or Documents folder, save the scanner scope and queue collection. A separate button starts the installed FreshClam signature updater through system authorization. |
| osquery | Enable and queue the existing fixed DEB package count. No arbitrary SQL or enrollment. |
| Local AI / Ollama | Refresh the fixed local model list and save an exact installed-model preference. Ordinary operational analysis and keep-ready loading remain `UNBOUND`. The separately clicked [Test selected model](ollama-response-test.md) can load the saved model only for the fixed READY diagnostic; a pass does not admit live analysis. Inventory or staged-file success is not a verified reply. Fixed PC-only listener setup is a separate OS-authorized host change, described below. See [model selection](local-model-selection.md). |
| Zeek | Verify the CLI and prepare automatic 10-second / 2,000-frame samples while background monitoring is enabled. Completed qualified conn.log intake remains separate. |
| Suricata | Configure the passive system service for the selected interface, one worker, its runtime directory, and EVE read access. Existing rules are retained. Recent log summaries are separate from admitted alert evidence. |

The **Network detection and alerts** section adds optional local desktop hints
for newly committed, unsuppressed core findings and priority 1/2 Suricata alerts.
Both event and finding timestamps must be recent; old imports do not replay
desktop hints. Hints contain no addresses, signatures or other evidence text,
aggregate at most once per minute, and grant no response authority. The saved
preference defaults off. They require a running HUD and desktop session;
successful helper submission does not verify desktop delivery. Findings remain
available in the HUD if a hint fails.

Its separate Suricata rules workflow stages ET Open, validates the candidate,
and activates only the exact reviewed generation. Staging requires the selected
interface and an explicit protected-network CIDR. Activation, recheck and rollback
use fixed OS-authorized actions. The passive profile preserves supported existing
custom rules and refuses ambiguous configuration. A dated native configuration
test and service check do not prove event delivery or coverage. See the
[Google Wifi defense guide](artex-home-network-defense.md) before choosing a
capture position or interpreting `HOME_NET` on a WAN link.

The privileged rules helper requires root-owned, non-writable executable and
configuration ancestry. Some distribution packages deliberately give the
Suricata account ownership of its updater or configuration directory; those
layouts are unsupported by this stricter lifecycle workflow, not evidence of
compromise. Review a migration to trusted configuration before activation.
Reinstalling the same package may recreate its ownership policy; do not apply
recursive ownership changes or weaken the helper's checks to make it pass.

Failed staging normally removes its own incomplete generation. Before a new
stage would exceed the 16-generation limit, the helper reclaims the oldest
unused generations to leave a slot. Active and rollback generations remain
protected; a pending recovery marker prevents reclamation. Older staged
candidates may expire under this limit and need a fresh stage before activation.
Interrupted attempts are reclaimed by the same bounded process. Ambiguous
state, unsafe ownership, links, special files or mount boundaries stop cleanup
and preserve the affected paths for review. This cleanup operates only inside
the helper's fixed generation directory, during an explicitly requested stage;
it does not clean evidence history or run from status reads.

The protected action bodies are closed: `desktop_notifications` requires a
boolean `enabled`; `suricata_rules_stage` requires `interface` and `home_net`;
`suricata_rules_activate` requires the reviewed 32-character hexadecimal
`generation`; `suricata_rules_check` and `suricata_rules_rollback` accept no
additional fields. Reading their cached status performs no rule update, service
probe or notification. Failed status reads disable their controls. A changed
session token requires another explicit click; these actions never replay
automatically after a failed permission check.

Collector scopes persist in `~/.config/megalodon/support-config.json`; report
watching remains active. A scope change is refused while a collector is running.
Only the chosen collector is queued by its configuration action. Previously
configured scopes are restored when the local HUD starts again. Symlinks and
untrusted paths are refused. Existing edited Wireshark profile contents are
preserved and cause a clear setup error instead of being overwritten.

Each setup result shows its own time. A completed check or requested GUI launch
is not continuous proof that the program is running or delivering data.
The fixed `qwen_configure` setup action can apply its OS-authorized local-listener
configuration before later saved-model checks fail. An `UNBOUND` model result
does not prove that this separately invoked host setup made no change. The HUD
disables that action while its model binding is held; direct setup entry points
retain their own action scope. In [Stage 0](offline-analysis.md#stage-0-application-entry-fence--issue-750),
the HUD server is unavailable. A direct invocation of the support-config POST
dispatcher refuses with `STAGE0_OFFLINE_EFFECT_DENIED` before host validation,
authentication, or request-body reads.
A failed configuration read marks the Overview's Traffic and Local AI summaries
**Unavailable**, disables controls that require the current configuration nonce,
and retains the saved model label. The independent app heartbeat is not erased.
Pending refresh, failed refresh and successful recovery remain separate states.

## Terminal scripts

The same actions are available from the reviewed checkout:

```bash
./scripts/configure-support-apps.sh --help
./scripts/configure-support-apps.sh status
./scripts/configure-support-apps.sh capture_permissions --interface enp11s0
./scripts/configure-support-apps.sh capture_start --interface enp11s0
./scripts/configure-support-apps.sh capture_stop
./scripts/configure-support-apps.sh wireshark_inspect
./scripts/configure-support-apps.sh wireshark_open --interface enp11s0
./scripts/configure-support-apps.sh wireshark_stop
./scripts/configure-support-apps.sh nmap_configure --nmap-target 127.0.0.1/32
./scripts/configure-support-apps.sh clamav_configure --scan-folder Downloads
./scripts/configure-support-apps.sh signature_update
./scripts/configure-support-apps.sh osquery_configure
./scripts/configure-support-apps.sh qwen_configure
./scripts/configure-support-apps.sh qwen_check
./scripts/configure-support-apps.sh model_refresh
./scripts/configure-support-apps.sh zeek_check
./scripts/configure-support-apps.sh suricata_configure --interface enp11s0
./scripts/configure-support-apps.sh suricata_check
./scripts/configure-support-apps.sh desktop_notifications --enabled
./scripts/configure-support-apps.sh suricata_rules_check
```

Replace the example interface with the one selected in your HUD. These scripts
use the running local HUD; if optional sign-in is enabled, use its browser
buttons after signing in. Passwords are entered only in the OS/sign-in UI.

## Request boundary

`GET /api/support-config` requires `X-Megalodon-Check: 1` and returns bounded
settings, interfaces, action/capture results and a separate in-memory nonce.
GET never launches a tool. `POST` requires the exact same Origin, its nonce in
`X-Megalodon-Config-Token`, JSON content type and a 2–2048 byte closed body.
Each action accepts only its documented interface, private target, folder
choice or exact installed model identity and compute mode. Duplicate keys/headers, encodings, query aliases, paths, commands,
services, arbitrary URLs and extra fields are rejected. Responses stay below
64 KiB. No CORS access is granted. Host and optional HTTP sign-in apply first.

## Host security and threat context

The [host security panel](host-security.md) adds explicit Lynis audits, initial
AIDE baseline creation, AIDE comparisons and dated public-reference refreshes.
These use the existing authenticated configuration action lane. File-change
checks preserve the initial baseline; threat matches never execute responses.
The same panel shows the read-only hardening posture and the
[persistence location review](host-security.md#persistence-location-review),
whose one action records an initial persistence baseline and is refused once
a baseline exists, the passive [local gateway review](host-security.md#local-gateway-review),
which has no action, and the read-only map of
[programs on the network](host-security.md#programs-on-the-network).

Recovery readiness also displays [pinned external backup evidence](host-backup-evidence.md)
from three fixed private files. The separate `backup_evidence` summary admits
only matching, dated backup and independent isolated restore-test receipts against
operator-established digest pins. GET performs bounded read-only validation; it
does not open a backup, execute a test or change restoration eligibility. There
is no backup import, trust approval or recovery action in the POST contract.
