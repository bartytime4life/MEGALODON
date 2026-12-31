# Local command center: operator and acceptance runbook

**Review a saved case** · [Intrusion Detection](findings-review.md#intrusion-detection) uses the returned Findings page. Counts change with the page. The [protection simulator](current-state.md#what-the-simulator-counts) uses fixed examples throughout.

Status: ● read-only dashboard behavior and a same-origin **static Integration
Map**. This guide does not authorize a deployment, remote listener, service,
capture, analyzer installation, or response action. See the
[HTTP contract](dashboard-http-contract.md) for exact request semantics and the
[integration hub contract](integration-hub.md) for workflow ownership. The
[2026-09-21 telemetry check](document-alignment-2026-09-21.md#telemetry-verification-and-meaning)
records synthetic test results and their environment limit; it is not an
installed-sensor or live-network receipt.

Follow the [Ubuntu guided review](security-knowledge.md#guided-ubuntu-maintenance) or [Windows maintenance and independent local checks](security-knowledge.md#windows-maintenance-and-independent-local-checks). INTEL keeps manual observations in page memory only. The terminal checks are separate and operator initiated.

## Open the HUD

For the user-scoped desktop installation, open **MEGALODON** from the application
menu or run `~/.local/bin/megalodon-hud`. The browser opens only after the
loopback server binds. From a reviewed source checkout, use
`./scripts/start-local.sh`. An ordinary installed environment can still run
`python -m megalodon hud` and open `http://127.0.0.1:8797` on that computer.
There is no local cloud login or subscription. The HUD opens directly by
default. For an optional password-only sign-in page, launch with
`--require-sign-in` and enter the password shown in the terminal, or the
reusable password configured for the installed HUD.

Installer-generated desktop settings enable the fixed tool-management session;
source launches retain observation mode unless explicitly enabled with
`hud --enable-tool-management`. The non-root Linux HUD obtains that launch's
separate action nonce through its guarded same-origin check; ordinary use needs
no terminal token paste. **Setup → Apps → Installation session and terminal
options** keeps restart guidance and a manual-token fallback. Each fixed
Install/Start/Open action still requires confirmation and any applicable OS
authorization. See [tool-management authorization](tool-heartbeat.md#authorize-tool-management-for-one-launch).
This host-maintenance capability does not grant arbitrary commands, model
inference or firewall authority.

The desktop installer selects its owner-private XDG settings and data path.
Other launches use `data/megalodon.db` relative to the launch directory unless
an explicit configuration says otherwise. Companion installations are optional.
An absent store opens an unconfigured workspace instead of creating a database
or sample data. The source notice explains the missing input; measurements
remain unavailable. Unsafe or invalid existing data is still refused.

Tool presence is checked once at launch, with no executable run, version probe
or service connection. Use **Setup → Overview → Check now** for
an explicit fresh metadata check, including the running Python/SQLite versions
and selected-store readability. Checks within five seconds share a result.
Readiness describes the dashboard
process's PATH, not every installed package or other user's environment. The
original `dashboard` command still requires a store and omits tool checks.

The HUD also takes one bounded process-name snapshot at startup. **Executable
found** and **Process observed** are shown as separate facts. Process observation
does not establish service health, configuration, traffic coverage, or a working
integration; standalone tools show **Runtime not applicable**. The receipt omits
process IDs, command lines, paths, users, and host identity. Restart the HUD to
refresh this snapshot.

Use **Setup → Apps → Installed apps** to find a tool's installation and
configuration controls. **Setup → Advanced → Software reference and publisher
guides** contains the separate searchable publisher directory. App disclosures
also expose copy-only verification/maintenance commands, or let you save an existing web-console
address for this page. Saved console links open the companion app in another tab, where
that app retains its own authentication and controls. Desktop-only tools still
use their normal application launcher or the displayed terminal commands.
Viewing or saving a console does not install or start tools. The separate
authorized tool controls retain their fixed actions. The local **View in HUD** control
can open an explicitly selected console in a sandboxed frame; use the external
fallback when the companion refuses embedding.
The local HUD keeps addresses in memory until you reload or close the page.
Remove a link sooner in its editor. Earlier browser bookmarks are neither read
nor erased by the HUD. The hosted Site is separate. Never enter credentials
in a console address. No background connection test is performed.

When the HUD is in observation mode, expand **Installation session and terminal
options** under **Setup → Apps** to copy the exact current launch command with
`--enable-tool-management`. Stop the current HUD yourself, review the visible
command, and run it in the terminal. The page does not execute the copied
command. The restarted HUD obtains its per-launch nonce through the guarded
local session check and still requires explicit confirmation before a fixed
Install, Start or Open action. A known 403 rejection may refresh that session and
retry the same confirmed install/start once; ambiguous transport failures are
not automatically replayed.

On the local Linux dashboard, the Python/SQLite and Scapy maintenance cards
use the absolute Python executable running that dashboard. Copied commands work
from a new terminal without activating a virtual environment. When the package
is loaded from an identified MEGALODON source checkout, its reinstall command
names that checkout explicitly and retains an editable install; review that
checkout before running it. Without an identified checkout, use the original
reviewed package source to reinstall. These command paths are captured at startup
and displayed only in the local command cards. The hosted Site keeps generic
examples, which require activating the intended environment in each terminal.

The **Setup → Advanced → Change data for the next launch** form starts with the exact launcher
or Python interpreter serving this HUD. It prepares a command
for optional settings, completed offline evidence and a Suricata store. Fields
remain in page memory; editing invalidates the previous copy action until the
command is prepared again. Absolute Linux paths are shell-quoted. Stop with
Ctrl+C and run the prepared command; the form itself opens no path. Data ingestion
and sensor operation remain explicit separate workflows.

## Read the interface in evidence order

### Read live connections through the connection lens

The HUD opens on **Defense overview**. Its cards link to PC protection, **Live
network**, Findings and Local AI, and show the last verified protection state
and the current capture or sensor view. A link to a section selects its
workspace, opens the section that holds it and moves focus there.

The **Live network** view starts with **Your next step**. Its recommendation
uses the current validated snapshot: refresh an unavailable or older view,
review capture settings when packet capture is stopped, wait for observations
when a running collector has returned no metadata, or inspect returned sensor
context and connections. Connection-summary mode can show current sensor data
independently of packet capture; an empty summary window points to Sensors.
Sensor observations count returned alert context, separately from the saved
Findings queue. **Refresh observations** reads the existing local snapshot;
**Resume view** resumes dashboard refresh. Capture has separate controls.
The Refresh button keeps its native focus and label during routine polling;
while a request is pending, it reports its disabled state to assistive technology
and refuses duplicate requests without removing the button from keyboard focus.

**Review findings**, **Explore connections** and **Open reports** open existing
views. Saved findings and reports remain accessible when capture is stopped.
AI is optional for inspecting facts and coverage. Expand **Supporting apps ·
optional tools and status details** to inspect the tool inventory; startup
controls and their feedback remain outside that disclosure.

The passive connection lens keeps the roster and endpoint inspector beside it.
The lens draws retained endpoint
relationships around **This device**; it is a visualization of accepted
metadata, not a network scan or proof of complete traffic coverage. Its
**Observed**, **Unknown**, **Needs review**, and **Unavailable** states describe
evidence quality. In particular, unknown does not mean malicious.

Use the evidence-state controls or search by address, observed DNS/TLS name,
transport, port, or service hint. **Pause view** freezes dashboard refresh only;
it does not stop capture or another sensor. Selecting a node or roster row opens
the same inspector. The inspector reports the best available identity and its
provenance, timing, byte and packet direction, ports, protocols, findings,
measurement sources, and metadata coverage. These fields remain separately
qualified so a port hint, approximate location, or observed name cannot silently
become a verified application or owner identity.

This view performs no live DNS or WHOIS lookup, reputation request, service
probe, payload inspection, or credential collection. Enrichment comes only from
bounded passive metadata already accepted by the local HUD. Installed-machine
acceptance must still verify layout, interactions, and real sensor coverage on
the target computer.

Seven persistent tabs organize the interface without reloading the page:
**HUD** shows live network status, background tools and qualified traffic
visuals; **Findings** shows retained detector, sensor and pattern observations; **Sensors** shows what each
background tool is doing; **Setup** holds local checks, downloads, integrations
and saved console links; **Reports** builds local reports; **Evidence** holds
the reference library, offline snapshot, optional Suricata view, ingestion
receipts, audit history, and display-only Qwen receipt; **Help** explains states
and recovery. Narrow and short viewports use natural document scrolling.
Switching tabs preserves local filters and never starts an analysis or fetches
external evidence.

Existing fragment links continue to select the workspace that owns their target.
This includes the connection lens, live-review/detection, deep-analysis/reference/offline,
and integration-map fragments; browser back/forward fragment changes use the same
closed mapping and never choose an arbitrary selector or route.

The Evidence workspace shows one **Qwen advisory receipt** card. An embedding
caller may supply one already-produced frozen result when starting the server;
the dashboard validates and copies it before listening, then the browser reads
it once. If none is supplied, or the response is invalid, the card says
unavailable and shows no partial model output. This is a display boundary, not
a button, file loader, provider-health claim, or model invocation path. The
separate library-only adapter can still make only one explicitly enabled,
Airlock-admitted request to literal IPv4 loopback. That display-only receipt
cannot start the call, poll Qwen, inspect raw traffic, run background analysis or
apply a response. Separate protected local-model workflows retain their own
contracts and the current `UNBOUND` execution hold.

There are eight distinct surfaces. Do not combine their meanings:

| Surface | What it represents | What it does not prove |
| --- | --- | --- |
| Stored telemetry and triage | The current successful read of bounded stored metadata/detections | Current capture, ingestion, endpoint health, or incident uniqueness |
| Stored traffic pulse | Up to 500 event candidates qualified by ingestion receipts; unavailable when none qualify | Wire speed, complete network visibility, payload content, or sensor continuity |
| Tool startup status | Separate executable-presence and process-name observations taken when `hud` starts | Package compatibility, configured service health, accepted data, or complete host inventory |
| Offline snapshot | One explicitly selected, validated report projection loaded at startup | A live analyzer connection or automatically refreshed run |
| Reference Library | Manual registration context from the installed verified IANA bundle | Observed protocol identity, endpoint safety, or maliciousness |
| Application interfaces | Fourteen repository-defined capability slots, workflow contracts, and next gates for one profile | Embedded vendor consoles, installed programs, live connections, active sensors, or platform acceptance |
| Qwen advisory receipt | One startup-supplied, validated, display-only bounded result | An installed/reachable model, an invocation control, live traffic analysis, an evidence source, or a response authority |
| Suricata evidence | A bounded startup snapshot from one explicitly selected separate durable store | A live sensor, continuous EVE feed, MEGALODON detection, independent source attestation, or applied response |

Each surface's individual status words (`not_checked`, `not_applicable`,
`unavailable`, the heartbeat light colors, and so on) are collected once, by
what they check, in the in-app **status glossary** (Help → Full status
glossary). It is generated from the same source constants each surface
already reads, in `megalodon/status_glossary.py`, so it cannot silently drift
from what a page actually renders; adding or renaming a status without
updating its glossary entry fails the module import. Apps, Ingestion run
receipts, and Local AI control link to it directly.

The stored traffic projection selects its newest 500 event candidates first,
then at most 200 finding candidates linked to that window. Newer findings for
older events cannot displace findings for the displayed window. A sentinel row
reports truncation; receipt qualification still excludes sample, unlinked, and
reconciliation-required events. History uses the same linked-window limit and
also filters finding timestamps to the requested UTC range. These are bounded
views, not complete detection totals; query-budget exhaustion remains unavailable.

### Return to Host checks in Findings

If the report still says **Reading**, you can leave Findings and come back.
The panel waits three seconds for a pending report, 30 seconds after a failed
request and one minute after an ordinary reply. While the tab or Findings
is hidden, the panel starts no new reads. On return it makes one overdue
read or waits out the remaining time. Repeated visits cannot speed up retries.

**Local HUD only** stops these requests. **Unavailable** and **Gaps** mean
that evidence is missing. A fresh read can still show a cached report.
Check the individual run times before drawing a conclusion. Changing views
does not start a host check or change its schedule.

## Read sensor coverage

Open **Live network → Sensor coverage** to see the last successful local
import of Suricata flows, Suricata alerts, Zeek connection logs and bounded
Zeek samples. Each time advances only when the store confirms the entire
batch. A successful file check, a change of source or an empty poll leaves
the times alone. The panel uses the existing operations read.

Read the badge beside each source as the age of its last saved batch.
Teal means within two minutes and amber means older. An outlined circle
means no import this session or unknown evidence, as labeled. The explanation
under **Review gaps** identifies the selected input, check or session counter
that needs attention. A recent secondary import cannot clear a warning about
the selected input. Session counters span sources.

| What you see | How to interpret it |
| --- | --- |
| UTC time | This collector saved records then. The underlying events may be older. Times over two minutes old are labeled. |
| No import this session | This collector has no confirmed write for that source since it started. It may have been inactive or another source may have been selected. |
| Unknown | The snapshot or timestamp is unavailable, invalid, paused or stale. Refresh the view before relying on it. |
| Review gaps | Inspect the selected input, alert check, rejected records, input and sampling gaps, and largest current backlog. Counters cover the session across inputs. |

For example, a new Zeek sample and an unavailable Suricata alert check can
appear together. A recent import cannot establish sensor health, continuous
coverage or the absence of threats. The times reset when the collector
restarts. The panel does not start collection or change retention.

## Inspect separately stored Suricata evidence

When an existing compatible private Suricata store has already been populated
through the explicit operator workflow, start the dashboard with its absolute
path. The dashboard still uses the core telemetry store selected by the ordinary
configuration; the two stores are separate:

```bash
megalodon dashboard --suricata-db /absolute/private/suricata.db
```

Open **Analysis → Suricata evidence**. **Not configured** means no Suricata
path was supplied; **Unavailable** means the chosen snapshot was refused or
could not be validated. Neither state means that the core telemetry store is
empty. An **available** empty store is shown separately and does not mean that
the network is free of threats.

The panel validates the newest five publications and displays at most fifty
signature alerts, newest publication first. Source provenance links lead to the
corresponding publication facts: sensor, run, declared ruleset/version, consumer
attempt, and committed alert count. The producer's `blocked` observation remains
separate from MEGALODON's `not_attempted` action state. These alerts are excluded
from the Overview alert and recorded-decision counters.

This is a startup snapshot. Periodic refresh, browser reload, and workspace
switches do not read the Suricata store again. Restart the dashboard to take a
new snapshot after reviewed operator ingestion. A busy store, unsafe path,
active sidecar, invalid evidence, or exhausted read budget fails the optional
snapshot closed without creating, repairing, or writing a database. See the
[projection contract](suricata-evidence-projection.md) for precise bounds.

The high/critical counter compares sequential stored counts. An increase is not a
unique new incident; a decrease is not proof that a threat was remediated. The
bounded detection list can omit older rows. Search, severity, rule, and timeline
filters apply only to the returned view, not the entire history.

## Review a release inventory

In **Reports → Release inventory**, open the [offline comparison JSON](open-source-review.md#review-in-the-hud). The browser reads one selected file in memory. This works independently of saved network reports and the recording service. Use **Clear preview** when finished.

## Create a bounded report

Open **Reports** and choose a **Time period**, then select **Make report now**.
The default is the last 24 hours; custom dates use this PC's local time and
must fall within the last 30 days. The local service reads retained source
segments and saves a fixed report. **Cancel** stops preparation; existing
saved reports remain available. Creating a report and saving its automatic
schedule are protected local actions, separate from opening a saved report.

Choose a report under **Saved reports**. Review the preview under **Summary
for sharing**. **Save report summary · JSON** downloads UTC dates, packet
and finding counts, and coverage information without addresses, report IDs,
model details or free text. These totals can still disclose activity.

Keep full copies private. **Save report** requests a
self-contained HTML download; **Print / save PDF** opens the browser's print
dialog after the selected document loads. **Advanced exports** offers report
data as JSON and finding details as CSV. Full reports can include addresses
and model identifiers. A download request does not establish
that the browser saved a file. Downloaded copies are outside managed cleanup.

**Finding details & evidence references** belongs to the selected report.
Changing reports, automatic selection of a completed report, or report expiry
clears the previous details and pagination. Delayed responses from another
selection cannot replace the current view. If a page fails, previously loaded
details from the same report remain labelled, and **Next** retries that page.
Reopen the details section to retry its current page.

An open report remains fixed across status refreshes. A failed status refresh
preserves its cached document for saving or printing; it does not establish
freshness or sensor completeness. Reports disclose missing intervals, source
units and aggregation limits. See [recording and reports](efficient-recording-reports.md)
for storage, scheduling, retention and evidence boundaries.

The separate **Evidence → Audit history → Create a report** builder also offers
CSV for spreadsheet review. Its export includes the source scope, last dashboard
refresh, row bounds and interpretation limits. CSV cells beginning with a control
character or a formula marker (`=`, `+`, `-`, `@`, including after whitespace or
controls) receive a leading apostrophe. This affects only the exported CSV;
stored evidence and JSON retain the original text. Spreadsheet import settings
can affect interpretation; import columns as text and use JSON when exact
original values are needed. The audit builder may include sample or unlinked
rows and is distinct from the qualified Reports workspace.

The ingestion preset uses the last successful all-source ingestion-receipt read
even when the separate summary or traffic projection is unavailable. Its
`last_dashboard_refresh` is that receipt read time. A panel source filter does
not change the all-source export. Run counts describe stored events, findings,
and plan-only action records as separate units; adapter identity and
accepted/rejected counts remain unrecorded. An empty receipt set does not
establish zero traffic, and a running or completed receipt does not establish
current process or sensor health.

## Operate the Integration Map

Opening **Tools** loads the selected **Linux** profile once through a
same-origin GET for static repository constants. Choose **Windows evaluation**
or **Other platforms**, then select **Load integration map** to request that
profile. A failed first load requires an explicit retry. None of these steps
discovers executables, inspects devices, resolves hosts, probes versions,
installs software, launches an adapter, embeds a vendor console, or writes to
SQLite.

The profile selector is an explicit documentation choice, not operating-system
detection. Each successful map contains the 14 closed hub workflows. Cards show software, documented support, a separately labeled startup presence
result when available, evidence shortcuts and companion controls. Data connection
details contain input, output and the next acceptance gate. Expand a card to inspect its workflow ID, source kind, implementation
owner, launch policy, data boundary, action boundary, and inert command template.
A command displayed as text is not an executable control or a complete install
instruction for the selected profile.

Search filters at most 10 cards in memory. The availability filter narrows
that same map. **Clear map filters** restores the full loaded map without another
request. A zero-result filter is explicitly different from a failed map load.
No filters are written to disk, local storage, the URL, or an external service.

Changing the selected profile does not relabel previously loaded cards. Until a
new load succeeds, the header identifies the last loaded profile and the status
message identifies the unfulfilled selection. A malformed or wrong-profile
response is not partly applied. After a failure, a prior map remains visible as
**stale**; without a prior map, the panel says unavailable. A failed map request
does not stop telemetry polling or destroy an offline snapshot.

### Filtering during a load or after failure

Search, availability filtering, and **Clear map filters** remain local operations
while a map request is pending. They must retain the loading message and the
profile captured when that request was dispatched. The loaded-profile label and
cards continue to describe the previous accepted map, not the pending profile.
The load button and profile selector remain disabled until that request settles;
filtering does not start another request.

A first-load failure remains **unavailable** after search, filter, clear, or
profile-selection changes. Those controls cannot turn failure into an ordinary
empty result. With a previous map, failure remains **stale**. A retry can display
both its pending request and the previous failure; only a validated successful
response clears the failure. When the request settles, the busy flag, disabled
controls, and status message are updated together so no completed load retains a
loading announcement.

The regression suite in
[`tests/test_integration_map_states.py`](../tests/test_integration_map_states.py)
executes the complete Integration Map JavaScript with synthetic DOM and request
promises. For rendered acceptance, repeat the filter/search/clear sequence during
a delayed first load and a delayed profile change, then after a failed first load.
Confirm both the visible message and the `aria-live` status remain truthful. A
component-only browser harness does not establish full-dashboard, real HTTP/CSP,
SQLite, assistive-technology, or native-platform acceptance.

Availability words are deliberately narrow:

- **Implemented/optional** describe a repository path, not an installed or running
  component. The Suricata status covers a completed contract-envelope reader and
  separate operator-invoked durable transaction and read-only reconciliation;
  an explicitly selected store can now supply the bounded startup evidence
  panel. Optional nftables support remains inert planning.
- **Evaluation only/guest only** preserve unproved or non-native platform status.
  They must not be promoted by a successful Linux test or by installing a tool.
- **Contract only/manual only/proposed/unsupported** remain non-runtime or limited
  relationships. Suricata has no live sensor integration; Qwen/Ollama is
  limited to one explicitly enabled library call with no dashboard invocation or CLI entry point;
  its receipt can only be supplied programmatically at dashboard startup;
  ClamAV is a manual companion; osquery and Nmap
  retain their separate limited or proposed paths.

## When companion status refreshes

Open **Evidence → Stored evidence, history and computer observations** to
review the saved companion results. The local HUD reads the companion status
on entry and waits 15 seconds after each read finishes. If the response or
its body stalls for 12 seconds, the HUD warns that the status read timed out.
It keeps the last saved result visible and retries after 15 seconds while
the review stays open. A saved result alone cannot tell you whether a
collector is running now.

Closing the section, switching workspaces or hiding the page cancels the
browser read and clears its timer. On return, the HUD waits for that read
to settle only until its original 12-second deadline. If it has already
expired, the HUD requests fresh status on return. A late reply cannot
replace the new view. If a missing result returns with the same saved
count, its saved-result label returns too. These controls only affect the
display. Collectors keep their schedules and saved results.

The [offline regression](../tests/test_dashboard_companion_ui.py) advances a
simulated clock five minutes with the review hidden. Before the change, 20
timer callbacks woke up and skipped the read. Now none run. Opening the review
100 ms before the old deadline produced two reads in that interval. Now it
produces one. These are counts in a controlled replay. They do not measure
workstation CPU or battery savings.

## Recognize unavailable, paused, and stale data

A successful API fetch updates the last-success time. That time is not the age
of every record and not a sensor heartbeat. Pausing automatic refresh preserves
data and marks it paused. Resuming changes the surface to checking until a
complete refresh succeeds. A failed refresh preserves the last successful view
as stale rather than replacing it with zeros or presenting old rows as current.

The reference snapshot has its own ready, no-match, unavailable, integrity-failure,
and stale-result states. An integrity failure must not fall back to partially
loaded registrations. A no-match lookup is context absence, not a security
verdict. The offline panel is independently not selected or unavailable; neither
state means that SQLite telemetry is empty.

Keep screenshots and operational notes explicit about which surface failed and
which last-success time applies. Avoid a single green "all systems healthy"
badge when only the dashboard HTTP endpoint has responded.

## Safe local acceptance procedure

Use a private, disposable synthetic dataset and the existing CLI documented in
[README](../README.md). Bind to numeric IPv4 loopback or `localhost` only. Do not
use a public tunnel, reverse proxy, remote address, or the refused legacy remote
flag to make an acceptance test convenient. Do not reuse a production database.

Record the application commit, Python/Node/browser versions, OS, viewport,
synthetic fixture identity, and relevant configuration. Verify the displayed
scope matches the configured event limit. Confirm the table still exposes only
the five public detection fields; do not attach raw evidence or private paths.

Exercise the following sequence without starting a real tool:

1. Load the dashboard, navigate by keyboard, apply and clear triage filters, pause
   and resume refresh, and inspect the last-success and returned-row messages.
2. Load all three integration profiles; search for a tool, select contract-only,
   create zero results, clear filters, and expand card boundaries. Confirm a
   pending profile choice never silently changes the loaded profile label.
3. Simulate an unavailable or malformed API response in a controlled harness.
   Confirm stale preservation, first-load unavailability, finite retry behavior,
   one in-flight map load, and recovery. Check reference and telemetry failures
   independently rather than treating one successful route as whole-app health.
4. At desktop and narrow mobile widths, verify no document-wide horizontal
   overflow, readable wrapped contract text, operable controls, and visible
   keyboard focus. Test reduced motion, zoom, forced colors, and a screen reader
   separately; automated layout checks are not a conformance certificate.

Capture only synthetic, public-safe screenshots. For the real storage acceptance
work, record read-only database access and concurrent-writer behavior separately.
Do not infer them from a fake reader, a Node DOM harness, or static asset tests.
Native Windows, installed TShark, independent review, resource exhaustion, and
release acceptance remain separate evidence gates.

## Troubleshooting without weakening the boundary

| Symptom | Interpretation | Safe next action |
| --- | --- | --- |
| Integration Map unavailable, telemetry works | The static-map request or contract failed independently | Retry once; inspect the local status and exact build/test evidence; do not enable a tool |
| Previous profile still shown | New selection is not successfully loaded | Read the loaded-profile label and load the selected profile |
| No cards match | In-memory filters excluded all documented workflows | Clear map filters |
| API request returns 400 | Invalid Host, request target, or query | Use the direct loopback URL and documented canonical arguments; do not remove validation |
| Reference integrity failure | The installed reference bundle failed its verification boundary | Diagnose or reinstall a verified package through the existing operator process; never bypass the manifest |
| Telemetry unavailable or stale | A successful current read is missing | Preserve the last-success evidence; inspect private local configuration/storage separately |
| Suricata evidence unavailable | The optional startup snapshot was refused | Inspect the existing private store separately, then restart after resolving the local condition; do not initialize or repair it through HTTP |

## What this interface deliberately does not do

There are no launch/install/connect buttons, credential fields, generic plugin
loader, arbitrary endpoint, external dashboard iframe, notification delivery,
alert acknowledgement, remote control, or live remediation. The durable alert
lifecycle/outbox design remains separate from the stored priority counter. A
future real connector must first supply its own versioned input contract, bounded
reader, privacy and completeness semantics, ownership, tests, and review. Adding
a card is not source admission or permission to execute its entry point.

## Expensive stored-telemetry reads

A large ledger can exceed the dashboard's finite SQL work budget even when the
returned count has only four fields. The API reports telemetry unavailable;
existing browser values become stale rather than zero. An indexed recent list
may remain available while the summary cannot complete within its budget.
See [query budget limits and recovery](dashboard-query-budget.md). No data is
purged or modified to recover a read, and the deadline is cooperative rather
than a guarantee against filesystem or native stalls.

## Contradictory offline candidate reports

A complete offline report set can still contain contradictory candidate evidence.
Startup projection now checks candidates against the full baseline and refuses
absent-port claims, unsupported counts, duplicate identities and impossible
host ranks. See [candidate support and remaining proof limits](offline-candidate-consistency.md).
Regenerate a rejected report from source evidence; no automatic repair or partial
successful snapshot is performed.


### Recorded finding measurements

The finding inspector shows the stored measured value, threshold and evaluation
window when present. New SYN and port-scan findings persist their configured
threshold alongside their existing counts and window durations. DNS findings
already record query length and threshold and use a single event, not a sliding
window. Counts describe the detector's retained metadata, not verified attacks.

Older findings may have counts and windows without a threshold. Missing or
invalid measurements display **Not recorded**; current settings never fill a
historical gap. The read-only traffic projection reads at most 2,048 bytes of
stored evidence per candidate and emits only validated numeric fields and fixed
unit labels. Raw evidence, messages and additional private fields are not sent
to the browser. This extends the internal reader's column permission to
`evidence_json`; it does not expose a raw-evidence endpoint or migrate the store.

A measurement change clears the active inspection and requires reselection.
Malformed measurement data does not erase the linked finding. This view does
not reconstruct the full evaluated event set, establish sensor completeness,
change detector thresholds, or authorize any response.

## Explore security science in Help

Choose **Help → Explore security science** for the offline worked examples and
defensive evidence lessons. Keyboard-activated presets compare rare/common
conditions, editable TP/FP/FN/TN counts update the metric explanations, and invalid
inputs hide stale results. The explicit denominators and sampling assumptions
remain visible. [Lab guide](security-science-lab.md). **Protect incoming access to
this PC** opens the existing finite policy workflow; each action retains its
preview, audit and OS authorization requirements.
