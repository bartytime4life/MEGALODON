# Dashboard HTTP and presentation contract

## Security knowledge and pattern review

`GET /api/knowledge`, `GET /api/knowledge/search?q=<1–160 characters>` and
`GET /api/intelligence[?device=<IP>]` require the existing expected Host,
operator read authentication when enabled, a non-root local management user,
and exactly one `X-Megalodon-Check: 1`. Search returns at most six references;
pattern status returns at most 64 reviews and explicitly states truncation.

`GET /api/knowledge?view=kev` requires the same read controls and accepts
only that exact query. The response contains `generation`, `edition`,
`coverage`, `retrieved_at` and up to 40,000 sorted, unique `identifiers`
from one local KEV edition. It includes no management token or document
text. **Compare with local KEV** requests this view on demand. The browser
compares CVE IDs from the selected Ubuntu notices and discards results on
file replacement, clearing, failed status refresh or an observed change
to the library generation, state or KEV metadata.

`GET /api/knowledge?view=epss&ids=CVE-…,CVE-…` requires the same read
controls and accepts only `view` and `ids`, once each. `ids` must list 1 to
50 distinct, upper-case CVE IDs separated by commas. The response holds the
kept EPSS edition's `model_version`, `score_date`, `rows`, `attribution` and
`sha256` (its content identity),
plus one `{cve, epss, percentile}` row per ID (`null` when not scored), the
staleness and coverage `gaps`, and a fixed note. It never includes the kept
file's path or origin. With no verified edition it answers 422 with a fixed
message. **Rank by local EPSS** asks in batches of 50 (500 distinct IDs at
most) and refuses the ranking when the batches name different editions
(by `sha256`) or an answer misses a row. A failed or repeated ranking first
clears the earlier scores and order, and a replaced or cleared file discards
a pending answer. The edition is checked
against its recorded SHA-256 on every read; only the parse is cached.

`GET /api/knowledge?view=news` accepts only that literal query under the same
read controls. The local snapshot includes the knowledge action token, source
edition, check state and up to 100 saved headlines with review status.
It starts no external work. The protected `POST /api/knowledge` also accepts
`news-check` alone, `news-schedule` with integer `hours` of 0, 6 or 24,
and `news-seen` or `news-match` with the current nonempty `generation`.
Only the check and its opt-in schedule use the fixed public worker.
[News source decisions and data limits](news-tracking.md) cover all four actions.

In the HUD, open **Setup → Local AI → Knowledge and automatic review** for this
public-reference search. Each response and failure is bound to the submitted
query and a monotonic search revision; editing the field invalidates the old
display request, including repeated A-to-B-to-A queries. Device pattern-review
responses likewise require the current address and selection revision, and
deselection clears their view. These are client freshness controls, not new API
permissions. Disabled learning is labeled **Local learning paused**; saved
baseline hours, saved reviews and an already-running explanation retain their
separate meanings. The bundled IANA registration lookup remains under
**Evidence → Reference Library** with its own three `/api/reference/*` routes.

`GET /api/intelligence?view=stories` accepts exactly this query under the
same read controls. It shares the one-at-a-time retained read lock (409
when busy). The local snapshot has a 384 KiB ceiling. Its 168 UTC hour
slots end at the current partial hour. Up to 32 recent flow segments and
eight packet segments contribute up to 512 flow and 128 flagged DNS candidates before
filtering. Only original, receipt-qualified packet findings supply names.
Compaction, retention, skipped rows or sensor downtime can leave gaps.
Up to 128 explicit Zeek session candidates from eight sensor log segments
supply a separate TCP/UDP connection card. Only the pinned unqualified
producer projection is accepted. Session rows never contribute to primary
flow totals, cadence, learning, inventory joins or weekly report counts.

**INTEL → Stories** replays that snapshot locally by observation time.
Each connection contributes its latest returned update. Timing uses
distinct first-seen times from those rows. Replay cannot reconstruct an
earlier version of a connection or an earlier reference edition. Missing
hours stay unknown. The heatmap follows one source group, selected by
eligible hours across the full snapshot. Saved port and share comparisons
require at least 24 eligible hours. Inventory additions use a previous
snapshot. For the chosen group, a destination or current offline country
label can also appear as a lead after 24 eligible hours whose saved counts
match retained flow counts. These descriptive leads are never saved as
reviews. ASN, TLS fingerprint and DNS novelty remain unavailable.
A full-window view emits counts of TCP/UDP flows, name rows, saved changes
and gap messages with its time bounds for five minutes at most. These
counts contain no evidence identifiers. Replay or a failed read clears them.

Source names pasted in the comparison stay in tab memory. Service labels
and names are exact matches against structured notice rows. The view
excludes partial publication days and follows atlas selections. News
metadata is optional. No articles, reference updates, inference, capture,
finding writes or actions are requested by this read.

`GET /api/intelligence/context?device=<IP>` uses the same read controls and
accepts exactly one unscoped IPv4/IPv6 address, with no other query fields.
It returns the existing qualified endpoint packet (at most 3,072 bytes), not
an intelligence token or a model answer. One projection runs at a time;
overlapping reads return 409. It invokes no provider, action handler or review
write and remains available while a response or maintenance job is busy.

The endpoint inspector's **Read retained facts** button explicitly starts this
read and refreshes it every five seconds while the facts view remains visible.
It shows the selected hour, packet/flow record basis, observation age, qualified
findings, missing coverage, truncation, local reference identities and the
reason comparison is unavailable. Selection generations and a local read serial
discard late A-to-B-to-A responses. A failed refresh, source expiry, inactive
view or ten-second check-age limit hides the packet and requires a fresh read.
Each successful refresh revalidates current source units and library membership;
compaction and shortened retention are observed on the next successful check.
The browser checks declared expiry each second, but this polling is not an
atomic subscription to storage changes. Host-sensitive IP/evidence identifiers
stay in memory and no export, browser persistence or inference path is added.

`POST /api/knowledge` accepts `action: update`, `action: rollback`, or
`action: configure` with boolean `enabled`. `POST /api/intelligence` accepts
`action: configure` with boolean `enabled` and `automatic`; `action: analyze`
with a server-issued `candidate_id`; `action: cancel`; or `action: feedback`
with `candidate_id` and `choice` (Expected activity, Investigate, Incorrect match).
These are closed object shapes. All mutations require exact same-origin Origin,
JSON content type, and one `X-Megalodon-Intelligence-Token` matching that
provider's per-launch token from its protected status response. Bodies are
limited to 2,048 bytes; duplicate keys/headers and encoded bodies are refused.
No request accepts an executable, path, source URL, threshold or permission.

Status/search do not start inference. The service's separately configured daily
update and background review workers continue when the browser is closed.
The current evaluation release's operational local-model runtime remains `UNBOUND`;
status, inventory, staging or this UI cannot admit ordinary analysis through that
hold. The separate [fixed READY diagnostic](ollama-response-test.md) is explicitly
allowed and may load the saved model, without admitting operational analysis. The
separately selected Stage 0 application fence rejects named effectful entries;
it is not an OS containment claim for the complete installed HUD.
Storage status adds `reference_storage` with a separate 512-MiB budget. See
[knowledge and patterns](security-knowledge.md) for retention and work limits.

The implementation authority is [dashboard.py](../megalodon/dashboard.py).
[dashboard_assets.py](../megalodon/dashboard_assets.py) composes same-origin
presentation; [dashboard_integrations.py](../megalodon/dashboard_integrations.py)
owns the Integration Map markup, styles, and behavior. The public dashboard
module continues to export `INDEX_HTML`, `DASHBOARD_CSS`, and `DASHBOARD_JS` for
existing consumers and tests. No static CDN or additional server is introduced.

### Local metadata in Evidence

The **Read index** button uses `GET /api/intelligence?view=metadata`
under the same local read checks. Only an optional `cursor` from that
snapshot is accepted. The page includes at most 25 entities, their latest
hour in UTC, a source reference, the first accepted rule or reference fact,
the candidate window and gaps. Cursors expire on replacement. The HUD
cannot submit SQL, open another database, build an index, change reviews
or request a model. An unreadable or expired snapshot returns 422.

From an ordinary Linux account, build the separate snapshot explicitly.

```sh
megalodon intel index
megalodon intel query
megalodon intel export
```

Query and export print sensitive JSON pages to standard output. Export
allows 100 entities per page. Pass `--cursor` with the returned
`next_cursor` until it is null. Keep any saved copies private.
Index accepts an optional `--packages PATH` pointing to a 0600 JSON file
in a private directory, up to 1 MiB and 4,096 unique lowercase package
names, for example `[{"name":"example","version":"1.2"}]`. This is an
owner-supplied inventory. The index never assumes that a package count
identifies software. An optional `--locations PATH` uses the existing
private offline DB-IP City Lite reader for approximate country context.

The snapshot at `~/.local/share/megalodon/intel/metadata.db` uses a private
directory, mode 0600, SQLite schema version 1, WAL and a 16 MiB main-file
limit. Sidecars use additional space. The read window expires 24 hours
after indexing. The next successful rebuild replaces derived rows in one
transaction. Expiry does not erase files, backups or exports. The snapshot
has its own budget and may outlive a rotating source record.

* The candidate period spans the preceding seven days. At most 64 recent
  closed managed segments contribute, with limits of 256 rows each and
  2,048 total before filtering. Current, legacy and compacted segments
  do not contribute. A missing record or hour is unknown. The stored
  per-source counts describe observed hours only. They do not satisfy
  the separate 24-hour learning rule by themselves.
* A source reference identifies a segment and record, inventory position
  or headline identifier. Packet metadata uses the existing receipt filter.
  Domain and TLS values come only from selected retained detection fields.
  Raw DNS names, ClientHello data, arbitrary user agents and packet bytes
  are excluded. Some entity types are reserved with no eligible producer.
  Zeek remains unqualified (#445). Session connections and known services
  use separate source counts and relationship weights. They can overlap
  primary flows. Repeated connection IDs within one session count once.
* Local reference facts include PSL grouping, IANA registrations and the
  project's ATT&CK and D3FEND rule mappings. If a compatible local news
  snapshot exists, the index admits headline identifiers and checks the
  active KEV edition and kept EPSS scores without downloading. Only exact
  package-name matches become leads. Co-occurrence, a registration, a
  population score or a match cannot establish exposure.
* Model enrichment is waiting for owner binding. Model fields are reserved
  for proposed rows with provenance. No model submission or review path is
  active. Rebuild refuses to overwrite owner or model rows.

`megalodon intel backup DEST --manifest FILE --operation-id ID` uses a
distinct metadata manifest and receipt. To verify an inactive restore, use
`megalodon intel restore SOURCE DEST --manifest FILE --artifact-sha256 DIGEST
--operation-id ID` with the backup receipt digest. Use fresh private paths
outside the active index directory. The existing audit recovery profile
does not accept these artifacts.


## Authority and transport

The [Stage 0 fence](offline-analysis.md#stage-0-application-entry-fence--issue-750)
refuses HUD startup. Direct calls to the GET and POST entry methods and the
internal POST dispatcher return the fixed HTTP 403 Stage 0 denial before
inspecting request state. The same refusal applies when mode state is
unavailable. The following transport contract applies to installed mode.

The server binds to numeric IPv4 loopback. The public `serve()` boundary refuses
non-loopback addresses, IPv6 for this IPv4 server, and any attempt to enable the
legacy remote override. Expected-Host validation happens before routing or store
access and rejects missing, duplicate, or unexpected Host values. The supported
`serve()` path opens directly by default without a password or terminal requirement.
Loopback TCP carries no caller identity, and Origin, Host and custom-header
checks stop browsers, not local clients. On Linux the server therefore accepts a
connection only when the TCP tables of its network namespace show the client
end of that exact connection owned by the HUD's own effective UID. It first
checks `/proc/net/tcp`; if no row matches, it checks only the IPv4-mapped form
of both endpoints in `/proc/net/tcp6`. This supports IPv6 clients reaching the
existing IPv4 listener through `::ffff:127.0.0.1`; it does not add an IPv6
listener. Both scans share a 16 MiB read budget, with bounded individual reads.
An IPv4 match does not require the optional IPv6 table. Any other owner, a
missing row, or a read, parse or budget failure closes the connection before
any request byte is read. Other programs run by the same account still reach
the HUD while it runs.
Platforms without this owner proof (native Windows and macOS evaluation
targets) keep the same-host boundary: any local account can connect there. With `--require-sign-in`, it generates a per-launch
password, displays it only on an interactive launching terminal, and refuses
startup if terminal output is unavailable. The installed HUD can instead load
a private salted verifier for an operator-chosen password; it prints only a
no-secret notice. A malformed or unsafe verifier refuses opt-in startup.
When sign-in is enabled, `/sign-in` accepts one password through a bounded same-origin
request. Success issues an HttpOnly, SameSite=Strict, launch-scoped session
cookie. In that mode, the dashboard page, its assets, private reads, and action
routes require authentication. API clients may use HTTP Basic with username
`megalodon`; unauthorized responses do not trigger a browser password prompt.
No password is embedded in the served assets or URL. Only one password check
may run at a time across the sign-in page and HTTP Basic, and each request runs
at most one. The session cookie is found among other `Cookie` values, because
browsers send cookies from every local app on the same host regardless of port;
the whole header is bounded at 8 KiB. At the authentication
gate, competing attempts return 429 with `Retry-After: 30` without waiting for or
invoking the verifier, and do not count as failed guesses. When sign-in is
enabled, the form route does not take the POST maintenance lock, so a running
local operation never turns a sign-in into a 409.
Admission, verification and failure accounting
share one lock, released even if verification raises. The sign-in page rechecks
admission after reading its bounded body. Five consecutive failed
password checks, through the sign-in page or HTTP Basic, cause a 30-second pause
in which both routes return 429 with `Retry-After: 30` before any password check
runs. A request without credentials is not counted. Non-ASCII session-cookie or
token values are refused like any other mismatch. Without sign-in, GET `/sign-in` returns to `/`
and its assets and POST route are unavailable.
The Host check alone is a local exposure guard, not authentication. A private
launch terminal and ordinary same-host process isolation remain prerequisites;
this local HTTP password does not make the HUD suitable for remote exposure.

Requests must use an origin-form target. Parsed scheme, authority, path parameters,
or fragment components are refused rather than discarded as aliases. The server
retains its same-origin CSP, no-store responses, no-referrer policy, framing
prohibition, MIME sniffing protection, and restricted browser permissions. There
is no CORS permission or external script/font fetch.

`POST` is accepted for `/sign-in` only in opt-in mode, the separately token-gated `/api/ai/ask` and `/api/ai/cancel`,
explicitly enabled HUD `/api/install`, fixed local HUD `/api/support-apps` and
`/api/support-start`, fixed local `/api/support-config`, bounded read-only `/api/offline-locations`,
and inert `/api/automation-preview` routes. The latter two do not execute host
actions; their fixed request headers, schemas and size limits remain required.
Storage, network discovery, defense, report and guardian actions are also supported as listed below.
Other POST requests return 405 and `Allow: GET`. HEAD and other unsupported
methods remain unsupported; they, malformed request lines (including header-less
HTTP/0.9 requests, answered as HTTP/1.0) or oversized headers, receive the fixed JSON body `{"error":"request refused"}` (no body for
HEAD) with the same security headers as every other response. The `Server`
header names `MEGALODON` without a Python or BaseHTTP version. Unknown paths return 404. Fixed validation errors
do not echo request values, private paths, or stack traces. None of these HTTP
guards makes Python's threaded development-style HTTP server an Internet-facing
production service.

## Route inventory

The [private Mac sample launcher](source-evaluation-setup.md#read-the-mac-sample-dashboard)
selects a dedicated document and assets at the existing signed-in routes.
Only this launcher supplies the run start boundary. The sample page reads
one completed sample receipt and the summary on the server. A second run,
a stale receipt or mismatched counts leave the totals unavailable. The
page requests Mac readiness only on an explicit click. Authenticated POST
requests other than sign-in receive 403 in this mode. Direct `dashboard`
launches retain the standard view and route behavior.

| GET route | Query | Successful meaning |
| --- | --- | --- |
| `/` | No application query contract | Same-origin dashboard document |
| `/sign-in` | None | Opt-in password-only landing page; otherwise redirects to `/` |
| `/assets/sign-in.css`, `/assets/sign-in.js` | None | Opt-in same-origin sign-in presentation |
| `/assets/dashboard.css` | No application query contract | Composed local stylesheet |
| `/assets/dashboard.js` | No application query contract | Composed local script, one final bootstrap |
| `/assets/black-marble-2016.jpg` | None | Digest-checked local globe background on first draw |
| `/api/config` | None | Read-only flag, refresh interval, event limit, offline-selection availability |
| `/api/setup` | None | Startup source state plus optional executable-presence and process-name snapshots |
| `/api/local-checks` | None; requires `X-Megalodon-Check: 1` | Explicit HUD-only read of runtime versions, selected-store readability, executable presence and process names |
| `/api/defenders` | None, explicit `X-Megalodon-Check: 1` | One account's read-only comparison of up to two managed packet segments and the saved response state. Unavailable without the ordinary Linux HUD and its existing storage owner. |
| `/api/defenders/practice` | None, explicit `X-Megalodon-Check: 1` | In-memory fictional incident, restart, missed interval and fixed advice. Never opens the account's store. |
| `/api/summary` | None | Four stored counters; not a capture-health receipt |
| `/api/traffic` | None | Newest 500 event candidates and 200 finding candidates, qualified by ingestion receipts; bounded metadata including endpoints, ports and flags, never payloads |
| `/api/file-inspection` | None; `X-Megalodon-Check: 1`, non-root Linux HUD and existing operator authentication | Passive optional runtime file admission, job state, latest normalized report and configuration nonce; never starts a parser. [File inspection](file-inspection.md). |
| `/api/hud-snapshot` | None | Read-only compatibility summary from the same qualified traffic projection, at most 16 KiB; no hosted-summary control in the local HUD, no upload or write |
| `/api/traffic-history` | Required `start`, `end`; optional `before` | Same qualified projection in a UTC range of at most 31 days, with a descending event-ID cursor |
| `/api/events` | Optional `limit` | Five-field projection of bounded recent detections |
| `/api/ingestion-runs` | Optional `limit` | **Deprecated, kept for existing external callers only; the HUD does not use it.** v1 newest 1–25 stored ingestion receipts across core sources, not source liveness |
| `/api/ingestion-runs-v2` | Optional `limit` and `source` | **Current route used by the HUD.** Source-qualified core ingestion receipts with explicit bounds and unrecorded fields |
| `/api/offline-summary` | None | Not selected, or one startup-loaded offline projection |
| `/api/advisory-receipt` | None | Not supplied, or one startup-snapshotted display-only Qwen result |
| `/api/suricata` | None | Not configured, unavailable, or one startup snapshot of the separate Suricata store |
| `/api/reference/status` | None | Verified reference status or explicit unavailability |
| `/api/reference/port` | Exactly `transport` and `port` | One bounded registration-context lookup |
| `/api/reference/protocol` | Exactly `number` | One bounded IP-protocol registration lookup |
| `/api/integrations` | Optional `platform` | Existing static hub plan for one documentation profile |
| `/api/ai/status` | None; explicit check header and operator token | One optional local model status check |
| `/api/ai/token` | None; requires `X-Megalodon-Check: 1`, non-root Linux HUD with Setup | This launch's AI operator token for the HUD's own Local AI control panel; refused (403) without the Setup workspace |
| `/api/heartbeat` | None; requires `X-Megalodon-Check: 1`, HUD mode | Cached per-tool installed/running/uptime light; see [tool heartbeat](tool-heartbeat.md) |
| `/api/host-telemetry` | None; requires `X-Megalodon-Check: 1`, HUD mode | Automatic two-second CPU, RAM, per-interface rates and socket observations; see [live PC telemetry](live-pc-telemetry.md). Bounded in-memory history; no captures or writes. |
| `/api/host-checks` | None; requires `X-Megalodon-Check: 1`, HUD mode | `megalodon-host-checks-v1`: the latest kept result of each scheduled host check (beacon rhythms, web server crashes, persistence, logins, clock, TPM and the rest), projected from `megalodon report` with at most 3 findings per check. Findings and each check's last run carry `clock_quality` (`stepped`, `unsynchronized`, `unknown`, `synchronized`, or null without a clock log), and the top-level `clock_quality` counts kept findings by label. Up to 5 incidents carry `stage` (the furthest [attack stage](attack-stages.md) or null) and `stage_text`. Built by one background thread at most every 2 minutes. Read-only; commands are text. |
| `/api/ways-in` | None; requires `X-Megalodon-Check: 1`, HUD mode | `megalodon-ways-in-v1`: the [map from your network to root](ways-in.md), drawn from this account's kept `doors`, `access` and `keys` results: boxes, lines and the same facts as rows, with the age of each result. Read-only: nothing is opened or probed. `state` is `elsewhere` with root's report command where only root has fresh results. |
| `/api/lookup` | Exactly `q`; requires `X-Megalodon-Check: 1`, non-root local HUD | `megalodon-lookup-v1`: every kept local record of one address, program, package or CVE, by place, at most 12 each, with what could not be read; see [one lookup](lookup.md). 422 names what to type instead; 503 while another lookup runs. Reads only: no check, process or network request. |
| `/api/guardian` | None; requires `X-Megalodon-Check: 1`, non-root Linux HUD | `megalodon-guardian-board-v1`: at most 16 [guardian requests](guardian.md#approve-on-screen) waiting for the owner, each with its exact target, finding, time left and approval code, the last 8 answered or expired, and a separate same-origin action nonce. Reading changes nothing. |
| `/api/install` | None; requires `X-Megalodon-Check: 1`, HUD mode | Fixed install-recipe catalog and the current job status |
| `/api/install/token` | None; exactly one `X-Megalodon-Check: 1`, non-root local HUD with Setup; Origin absent or exact bound-host origin | `megalodon-tool-session-v1` with enabled state and this launch's action nonce, or `token: null` when management is disabled; no process starts |
| `/api/support-apps` | None; requires `X-Megalodon-Check: 1`, HUD mode | Availability of the fixed Linux desktop-app list and the `desktop_update` and `ubuntu_update` terminal actions |
| `/api/support-start` | None; requires `X-Megalodon-Check: 1`, non-root Linux HUD | Fixed support-start job, command and separate same-origin action nonce; GET never starts a process |
| `/api/support-config` | None; requires `X-Megalodon-Check: 1`, non-root Linux HUD | Fixed tool settings, interface choices, setup/capture state, the cached read-only hardening review, the cached bounded persistence summary, the passive local gateway review, this account's programs holding network sockets, read-only recovery readiness from the same saved host-security snapshot, separately pinned external backup-evidence summary, packaged Wireshark presence and separate configuration nonce; see [support configuration](support-configuration.md) for its explicit POST actions |
| `/api/support-workflows` | None; requires `X-Megalodon-Check: 1`, non-root Linux HUD | Passive, bounded status and aggregate metrics for twelve background tools; never starts services, scans or model inference. See [background tools](background-tools.md). |
| `/api/operations` | None; requires `X-Megalodon-Check: 1`, non-root Linux HUD | Bounded live traffic pulse, IP details, passive sensor context, review-only hostname naming and TLS handshake signals and storage counters; no network lookups or model call |
| `/api/address-investigation` | Required canonical numeric `ip`; requires `X-Megalodon-Check: 1`, non-root Linux HUD | Explicit read over an address in the retained endpoint window; at most 16 KiB. Records observations and non-authoritative relay port clues, never an original address or person identity. No external lookup. |
| `/api/address-map` | Same explicit-read and canonical retained-address checks | At most 8 KiB of local `megalodon-address-location-v1` context. Includes an approximate region, nullable accuracy radius and source dates, or explicit unmapped state. No external lookup or acquisition. |
| `/api/defense` | None; requires `X-Megalodon-Check: 1`, non-root Linux HUD | Fixed workflow state, private audit summary, active/uncertain containment and separate POST nonce; [defense contract](visual-operations-defense.md) |
| `/api/findings` | Optional single-valued `start,end,source,severity,limit,cursor,selected`; explicit local check and non-root operator required | Bounded retained detector/sensor/pattern page with source coverage, selected facts and evidence-bound review state; at most 256 KiB. [Findings review](findings-review.md) defines the separate fixed POST actions and nonce. |
| `/api/live-connections` | None; requires `X-Megalodon-Check: 1`, non-root Linux HUD | Up to 128 recent captured conversations, observed directions, approximate location context and background state; see [live connection globe](live-connection-globe.md). GET starts no action. |

`POST /api/file-inspection/run` requires existing operator authentication,
non-root Linux HUD, exact Host/Origin, exactly one configuration nonce header
(`X-Megalodon-Config-Token`), `X-Megalodon-Check: 1`, one `Content-Length`
between 1 and 67,108,864, and exactly `application/octet-stream`. It accepts
bytes only, with no query, filename/path, encoding or transfer encoding.
The one-job slot is reserved before receipt. Receipt has a ten-second total
deadline and 0.5-second inactivity limit; a complete accepted upload starts
the separate 30-second confined job and returns 202. Concurrent jobs return
409; invalid envelopes/lengths fail before reservation. `POST
/api/file-inspection/cancel` uses the same envelope with `application/json`
and exactly `{}`; it stays reachable during uploads and parsing. The slot is
released after receipt cleanup/worker teardown. Both return the status schema.
Bodies are never logged or retained on disk; only a validated report stays in
session memory. A client disconnect before full receipt aborts it; after
acceptance the bounded job may finish. No core-store or firewall authority is
granted. [Resource, schema and persistence details](file-inspection.md).

All three inspection routes require sign-in to be configured for this HUD,
even though other read-only HUD routes permit the default sign-in-disabled
mode. Without configured sign-in they return 403 with the fixed code
`file_inspection_sign_in_required`, before looking up a report/nonce or reading
the request body. A configured protected HUD still requires its existing
password or session cookie; missing/invalid authentication returns 401.

`POST /api/ai/ask` has a separate fixed-question body and per-launch token,
Origin, Host, content-type, and length checks. It writes to the separate
private AI receipt ledger; see the [AI control plane](ai-control-plane.md).
New HUD Verify/Ask requests include one fresh 32-character lowercase hexadecimal
`X-Megalodon-AI-Request` identity. `POST /api/ai/cancel` takes the same token and
envelope with exactly `{"request_id":"<that ID>"}` and a fully received body of
at most 96 bytes. Its reply echoes that ID and reports whether an active matching
operation was flagged; it does not establish provider termination. It writes no
durable history and stays reachable while a question holds the maintenance lock.
New browser code stops its original response wait immediately and bounds the
matching acknowledgement wait to three seconds. A later operation always has a
fresh identity, so a delayed cancel cannot target it. Missing headers and an exact
legacy `{}` broad cancellation body remain compatible for older clients; the new
HUD never falls back to broad cancellation. The bounded process-local identity
registry, 60-second pre-cancel/replay grace and refusal behavior are documented in
the [AI control plane](ai-control-plane.md).

`POST /api/install` requires a non-root Linux HUD with management explicitly
enabled by its settings or `--enable-tool-management`, exactly one matching per-launch
`X-Megalodon-Install-Token`, exact same-site `Origin`,
`Content-Type: application/json`, `X-Megalodon-Install: 1`, and a body of
1–96 bytes naming one string tool id and an optional string `action` (`install`
or `start`). Repeated keys, extra fields, ambiguous lengths and content/transfer
encodings are refused. The token is printed in the launch terminal and is also
available to the local HUD through guarded `/api/install/token`; it stays in page
memory. Heartbeat and recipe-catalog responses themselves contain no token.
The browser can refresh an explicitly rejected (403) session and retry the same
already-confirmed fixed action once. Ambiguous transport failures are not
automatically replayed. It starts one recipe or one fixed systemd unit from the closed
registries in `megalodon/tool_installer.py`; privileged steps go through the OS
`pkexec` password prompt. See [tool heartbeat and one-click install](tool-heartbeat.md).

`POST /api/support-apps` uses the same non-root HUD opt-in and per-launch token,
exact same-site `Origin`, `Content-Type: application/json`, and bounded strict
JSON checks, plus `X-Megalodon-Support-App: 1`. The body accepts one `app` ID.
The three GUI choices are `wireshark`, `zenmap` and `clamtk`. On a managed
Ubuntu desktop, `desktop_update` opens the installed manager’s `maintenance update`
prompt and `ubuntu_update` opens its separate `maintenance ubuntu` assistant.
Both use fixed GNOME Terminal arguments and share a launch cooldown. The browser
cannot supply a path, arguments, revision, password or confirmation.
The server starts the selected GUI as the current user in a detached session.
A launch request starts no scan, capture, sensor or service. The response
`launch_requested` with `window_verified: false` confirms only the request.

Data routes with no query contract reject nonempty queries. UI/static asset URLs
are not parameterized application APIs. A bare empty query is equivalent to no
parameters. Never encode an action or secret in a query string.

Where root keeps the requests and has
[opened its screen](guardian.md#answer-roots-requests-on-screen) to this account,
both guardian routes pass the question to root over a local socket, the board has
`"passphrase": true`, and approving also needs a `passphrase` field of 8 to 64
printable ASCII characters. It is never stored or logged by the HUD.

`POST /api/guardian` accepts exactly `{"action":"approve","request":ID,"code":CODE}`,
`{"action":"deny","request":ID}` or `{"action":"disable"}`, at most 512 bytes, with
exact same-origin headers and `X-Megalodon-Guardian-Token`. It runs the same
checks as the terminal commands and returns the board as it then is, with
`accepted` and a one-line `said`; a refused answer is 409. It does not take the
POST maintenance lock, so turning requests off never waits. Nothing here can
turn requests on, name a target or carry an action out.

`POST /api/support-start` accepts only `{"action":"start"}` with exact same-origin
`Origin`, a single `X-Megalodon-Support-Token` from its GET, JSON content type and
a 2–64 byte body. Duplicate keys/headers, query aliases, content/transfer
encodings and other execution parameters are refused. The per-HUD-launch nonce
stays in browser memory; it is not the general install/operator token and does
not grant installation authority. Existing Host and optional sign-in checks
apply. No CORS permission is granted. This route is intentionally available in
normal non-root Linux HUD mode after an explicit click; page load only GETs.

The action queues the existing configured collectors, opens fixed installed
Wireshark/Zenmap/ClamTk executables through transient user units, and starts
fixed installed Suricata/Ollama services through OS authorization. No input can
select an executable, arguments, service, scope or shell command. Repeated
requests during startup or within five seconds return 409. Responses contain
at most 16 fixed rows under 32 KiB; states describe launch/service outcomes,
not verified incoming data. The hosted Site has no such action.

## First-launch HUD and companion controls

`python -m megalodon hud` accepts the same configuration and read-view options
as `dashboard`. It additionally runs the existing readiness metadata check once
before listening. `/api/setup` returns immutable `dashboard-setup-v2` bytes:
`source_status` is `connected` or `not_configured`, and `readiness` is either a
closed `megalodon-tool-readiness-v2` report or null. `runtime` is either a closed
`megalodon-tool-runtime-v1` receipt or null. The runtime receipt reads only a
bounded set of Linux `/proc/*/comm` values once and returns closed tool/status
pairs; it omits process IDs, command lines, paths, users and host identity.
Standalone tools report `not_applicable`. Query arguments and POST are refused.
Repeated GETs and browser refresh never repeat either startup observation. The
client validates both receipts; no report import is needed locally.
The source status describes the startup selection, not present readability or
capture health. Setup directs the operator to **Overview → This computer → Check now** for current
access; traffic and capture retain their separate status checks.

**Setup → Overview → This computer → Check now** uses a separate `/api/local-checks` endpoint. It is
enabled only for `serve(..., inspect_tools=True)` (the `hud` command), accepts no
query options, and requires exactly one `X-Megalodon-Check: 1` header. The browser
calls it only on an explicit check click, using its five-second abort budget;
it is not part of startup or telemetry polling. No CORS permission is supplied.
The startup `/api/setup` snapshot remains unchanged.

The closed `dashboard-local-checks-v1` result contains `checked_at`, `environment`
(`python_version`, `sqlite_version`, `platform`), `source` (one `status`),
`readiness`, and `runtime`. Source status is `available`, `not_configured`, or
`unavailable`: a bounded summary read on the already selected reader establishes
readability only, not qualified traffic or collection health. A missing-at-start
source is not reopened. No request can choose a path, command, tool or target.

One collector per server serializes checks without waiting on its lock. An
in-flight check returns fixed HTTP 429 plus `Retry-After: 5`; successful bytes
are cached for five seconds. Missing header or non-HUD mode returns 403, invalid
query returns 400, and collection/serialization failure returns a fixed 503.
The response is at most 20 KiB. A failed refresh cannot return an expired cached
result as fresh. The browser validates the complete receipt and offers a local
JSON download; it reports failed/previous results as unavailable or stale.

Discovery uses fixed executable names and bounded PATH metadata operations.
Process observation reads at most 4,096 numeric `/proc` entries and at most 129
bytes from each `comm` file. These are operation/size bounds, not an OS or
filesystem latency deadline; browser abort does not cancel a kernel read. The
single collector prevents overlapping discovery if an underlying read stalls.
No executable is launched, imported or read for content; no network destination
is contacted by the collector and no configuration, database, service or
firewall is changed. Filesystem metadata can still resolve through host mounts.

Only `DASHBOARD_STORE:NO_DIRECTORY` and `DASHBOARD_STORE:NO_DATABASE` can produce
the unconfigured first-launch reader. It returns no telemetry; summary, events
and ingestion receipts remain unavailable. Existing unsafe/invalid stores refuse
startup, and ordinary `dashboard` retains its strict missing-store behavior.
No database, sample record, migration, sensor, model request or service is created.

`/api/traffic` is part of the periodic telemetry refresh. The current
`dashboard-traffic-v1` contract is defined in
[control-room-contract.md](control-room-contract.md). One read-only snapshot
selects at most 500 event candidates and 200 finding candidates, excludes
sample/unlinked/legacy/reconciliation-required events, and returns qualified
event IDs, UTC times, endpoints, ports, flags, reported byte counts, source/run
state, and linked fixed-rule findings. It excludes payloads, arbitrary metadata,
messages, interfaces, paths and model output. Responses are capped at 256 KiB;
byte counts are decimal strings to preserve SQLite integers in JavaScript.

A successful empty or sample-only projection returns HTTP 200 with
`status=unavailable`; a missing or failed store read returns a complete
unavailable envelope with HTTP 503. Neither becomes measured zero traffic.
The Evidence chart clears its measurements and report input on a validated
unavailable projection, while preserving reachable audit counters separately.
Transport or contract failure preserves the prior valid view as stale.

The Traffic overview draws timelines and ranked bars only from validated events
in the selected range. When no qualified values were returned, it shows an
explicitly blank chart frame with no series and labels the state unavailable.
The direction panel remains not computable until a reviewed local-subnet and
sensor-vantage contract exists. These visual states do not synthesize records,
infer direction from private addresses, or turn missing data into zero traffic.

`/api/traffic-history` accepts an inclusive ordered UTC range ending no later
than one minute into the future, at most 31 days long, and an optional canonical
positive safe-integer `before` cursor. Its `dashboard-traffic-history-v1`
envelope discloses candidate count and the next cursor, even for excluded-only
pages. Invalid queries return 400; unavailable reads return 503. Browser requests
cannot choose a store, start ingestion or mutate evidence. Saved metadata is not
wire speed, capture continuity, service health or whole-network coverage.

Reports are generated by a bounded background job in the local service and saved
as managed evidence. Selected-date aggregation spans retained segments. Downloads
and print reuse completed results; page refresh does not create another report.
See the report routes below and [report behavior](efficient-recording-reports.md).

The v2 ingestion-run route accepts `source=all|sample|jsonl|scapy` and a
canonical `limit` from 1 to 25; the default is `all` and eight runs. It returns
`dashboard-ingestion-runs-v2` with the requested source, maximum row and byte
bounds (25 and 32 KiB), and a fixed `not_recorded` list for adapter identity
and accepted/rejected counts. The server filters before the read limit and
refuses an oversized response; unknown or repeated source input returns 400.
The v1 route retains its original cross-source response for existing clients.
Both routes read only recorded core ingestion receipts. A matching source label
does not establish adapter version, sensor liveness, completeness, or
connectivity. An unavailable store returns 503, not an empty healthy result.

The local HUD uses canonical controls, lifecycle text and parsers in
`megalodon/dashboard_tool_assets.py`. The former hosted control application and
asset mirror are retired; the separate [snapshot viewer](../site/README.md) has
no local action routes. Console bookmarks persist
only explicit validated HTTP(S) addresses for twelve fixed tools in browser
localStorage; storage failure uses page memory and says so. Credentials, queries,
fragments, executable protocols and malformed saved values are rejected. No
telemetry, readiness report, command-builder path or filter is persisted there.
Links open a separate tab with no opener/referrer; they do not prove connectivity.
The optional startup form builds quoted Linux commands without path access or
execution. Clipboard operations require a user click and expose a manual-copy
fallback message.

Setup's software list separates runtime essentials from optional workflows. Its
download buttons and Apps acquisition buttons open fixed publisher pages with
no opener/referrer. They do not fetch or execute installers. The separate hosted snapshot viewer has no acquisition or local action surface.

## Optional Suricata evidence snapshot

`megalodon dashboard --suricata-db /absolute/private/suricata.db` selects an
existing dedicated Suricata store at process startup. The programmatic boundary
is `serve(..., suricata_db=...)`. No browser query, form, refresh control, or
endpoint can select another path, initialize a store, migrate it, ingest data,
or request a new database snapshot. Unsafe dashboard binds are refused before
this optional read.

The bounded reader fully validates at most the five newest committed
publications and their receipts, then projects at most 50 alerts in descending
publication/record order into a response of at most 65,536 bytes. It uses a
five-second cooperative deadline and fails closed when the safe read-only
snapshot cannot be obtained. See [Suricata evidence projection](suricata-evidence-projection.md)
for store, query, and evidence validation limits. Counts of older stored rows
do not constitute full validation of those older publications.

Before binding HTTP, the dashboard owns the result as immutable JSON bytes.
`GET /api/suricata` serves those bytes without opening SQLite or holding a
database lock. This route returns HTTP 200 for all three valid envelope
statuses: `not_configured`, `unavailable`, and `available`; the status describes
the optional evidence surface, not overall dashboard health. Missing or invalid
optional evidence does not disable core telemetry. Nonempty query strings are
rejected before route handling, including path, limit, and refresh parameters.
Host, origin-form request, GET-only, no-store, and CSP controls remain in force.

The browser requests the snapshot once during bootstrap through the existing
bounded UTF-8 response reader. It revalidates the closed response, finite row
counts, provenance references, numeric types and limits, timestamps, and action
boundaries before rendering text nodes. Failure clears the optional panel;
partial data is never displayed. This request does not join periodic telemetry
refresh. A browser reload reads the same startup bytes; restart the dashboard
under ordinary operator authority to obtain a new snapshot.

The Analysis panel identifies these as external Suricata signature alerts.
Every displayed row refers to its sensor, publication run, source record, and
declared ruleset/version provenance. Suricata's producer-reported `blocked`
value does not indicate a MEGALODON action; `action_status` remains
`not_attempted`. These alerts never contribute to core detection/action
counters, prove maliciousness, or attest that a sensor is installed or running.

## Qwen advisory receipt projection

The optional advisory value is supplied only through the programmatic
`serve(..., advisory_receipt=...)` boundary as an exact frozen
`QwenAdvisoryResult`. Before binding the server, the dashboard validates the
closed outcome/code relationship, 1,200-character plain-text fields, finite
unique limitations, literal local provider class, Qwen model ID, policy
version, and lowercase artifact SHA-256. It then takes an owned JSON copy and
bounds the complete response to 8 KiB. Later mutation of the source object
cannot change the served receipt.

The browser requests this route once during bootstrap. It checks a canonical
content length when present, reads the response stream through an 8 KiB
cumulative byte budget, and performs strict UTF-8 decoding before JSON parsing.
Its text-length checks count Unicode code points to match Python's contract.
It does not include the
receipt in periodic telemetry refresh, retain a stale prior value, offer a
retry or invocation control, or fetch it from another origin. The browser
revalidates the complete envelope, freezes its owned projection, and renders
every value through `textContent`/created text nodes. Missing or invalid data
has an explicit unavailable state and no partial model output is displayed.

The route does not call `invoke_qwen_advisory`, inspect provider health, start
or pull a model, read a file, query SQLite, execute a subprocess, change a
firewall, or grant tool/action authority. A displayed ANSWER remains untrusted
advice, not evidence, a detection, provider/artifact attestation, or a response
decision. Supplying the result and coordinating its lifetime remain the
embedding application's responsibility and require a separately reviewed
phase.

## Finite query parsing and numeric compatibility

Queries that accept parameters are limited to 256 raw query characters **before**
URL decoding, field allocation, or decimal conversion. Parsing uses a finite
field budget, strict field framing, strict UTF-8 decoding, and preserved blank
values so omitted and blank arguments cannot collapse into the same behavior.
Allowed names and multiplicity are checked explicitly; unknown or repeated fields
are rejected. These are per-request bounds, not a global concurrency budget.

Event limits use canonical ASCII decimal strings from 1 through 200. The default
remains the configured limit, normally 50. `1`, `50`, and `200` are valid; `0001`,
`1.0`, `+1`, whitespace, Unicode numerals, Boolean words, negative values, zero,
and oversized digit strings are not. Standard percent encoding of a valid
canonical value remains accepted after decoding.

**Compatibility change:** leading-zero event limits previously passed numeric
conversion. They now return 400. Canonical callers and the shipped dashboard are
unchanged. Do not disable Python's integer-string conversion protection to accept
an oversized request. The browser configuration reader likewise requires actual
JSON integers instead of coercing strings, booleans, arrays, or null through
`Number(...)`. Invalid configuration leaves the existing safe defaults in force.

Reference values retain canonical port 0–65535 and protocol 0–255 semantics with
normalized `tcp`, `udp`, `sctp`, or `dccp`. The direct Python transport method also
rejects wrong types, including unhashable lists/dictionaries, with the fixed
lookup error rather than leaking a TypeError. Lookup output-bound failures return
a fixed 503 response instead of escaping the request handler.

## Reference load failure disposition

A reference library is either fully loaded or unavailable for lookup. The
failure classification must explain why it was refused without returning
partial registry rows or internal diagnostics. `ReferenceLibrary.load()` uses
an exact exception-code decision, not a substring guess:

| Loader result | Public status | Fixed public error | HTTP result for a valid status or lookup request |
| --- | --- | --- | --- |
| Exact `REFERENCE_DATA:RESOURCE_IO` | `unavailable` | `reference bundle unavailable` | 503, no matches |
| Any other `ReferenceDataError` | `integrity_failure` | `reference bundle integrity failure` | 503, no matches |
| Valid complete bundle | Existing successful contract | None | Existing 200 response |

Integrity failure includes oversized resources, invalid resource names/sets,
malformed JSON/numbers, encoding/framing errors, duplicate keys, invalid records,
manifest/digest errors, and count/order failures. Unknown future validation
codes also fail closed as integrity failures. A code containing `RESOURCE_IO`
as only a prefix or substring is not ordinary resource-access unavailability.
Only the loader's declared `ReferenceDataError` is classified here; unrelated
programming exceptions are not silently hidden as a bundle-status result.

Both failure categories have the same closed seven-field status envelope:
`schema`, `available`, `status`, `error`, `network_access_performed`,
`persistence_status`, and `action_status`. Availability is false, outbound
network access is false, and persistence/action remain `not_attempted`.
Failure responses do not carry a bundle identity, provenance, match rows, a
filesystem path, or a raw loader exception. The lookup cache remains empty.
The existing Host, no-store and CSP controls still apply to the 503 response.

This corrects diagnostic truthfulness, not a previously permitted partial load:
both categories already refused lookup. An integrity failure is not proof of
malicious tampering; a damaged package or invalid resource can produce it too.
Likewise, a resource-access failure does not prove that the data would pass
validation once readable.

The default library caches its startup disposition within the process. Reading
status or attempting another lookup does not reload resources, redownload a
bundle, or repair an installation. Diagnose the local package/access problem,
restore reviewed resources through the existing maintenance process, and restart
the service only under ordinary operator authority. Do not edit expected digests,
accept partial shards, increase size limits, or bypass privacy checks to make
the status green. A healthy Integration Map or SQLite response does not repair
a failed reference bundle; these are separate read paths.

`tests/test_reference_failure_disposition.py` supplies positive resource-access
and negative validation-code cases, fixed-response/no-cache checks, real
loopback HTTP tests with an injected failing loader and a reader that refuses
any telemetry access, default-cache behavior, and preservation of unrelated
programming exceptions. These tests do not substitute for the existing real
reference-bundle tamper, distribution, browser, or platform acceptance suites.
No UI control, retry loop, dataset, cache-reset API or source integration is
added by this disposition correction.

## Integration projection contract

The route calls [hub.integration_plan](../megalodon/hub.py); it does not create a
second capability registry. `platform` is one of `linux`, `windows`, or `other`.
When omitted, the existing hub selects the coarse runtime-platform profile;
that selection uses an interpreter platform identifier, not host/tool discovery.
The browser always requests an explicit profile.

The existing `megalodon-integration-hub-v1` envelope and
`megalodon-capability-catalog-v1` reference are preserved. Each workflow carries
ID, component, software, selected status, source kind, owner, input/output,
nullable entry point, launch policy, data/action boundaries, and next gate.
The HTTP surface permits exactly 12 workflows, string fields up to 512 characters,
and encoded responses up to 32 KiB. A budget failure returns a fixed 503 with no
partial map. Adding workflows requires a coordinated reviewed bound/contract/UI
change, not silently dropping rows or broadening a generic plugin loader.

The browser requires the complete 12-ID set, unique IDs, the exact envelope
and workflow keys, bounded field types, a known status, and a response matching
the profile captured when the request began. It requires
`hub_mode=static_plan_only`, `default_posture=observe_only`,
`action_status=not_attempted`, and false execution, outbound-network, and
host-change flags. These flags describe **plan construction**, not an assertion
that serving the loopback HTTP response involved no transport.

No integration route reads telemetry, opens a database, loads the IANA bundle,
probes executables, starts a subprocess, or performs an outbound connector call.
The same plan can be inspected through the existing `hub-plan` CLI. A successful
HTTP response is descriptive metadata, not an installation, compatibility,
source-admission, connection, or health receipt.

## UI state and safe rendering

The Integration Map is loaded on first entry to the **Tools & consoles** workspace or
by the explicit load button; it is not added to telemetry polling or the startup
critical path. It has one in-flight request, the
existing five-second browser abort budget, bounded in-memory filters, explicit
first-load unavailability, and preservation of a previous map as stale after a
failure. A selected profile and a successfully loaded profile are separate
values. Loading another profile never relabels old data as the new profile.

Text is rendered through created elements and `textContent`, not HTML parsing,
evaluation, generated handlers, or executable links. Inert command templates
remain text. Status messages are polite and atomic; keyboard navigation uses
native controls and focusable section targets. Responsive card columns and
wrapped text support narrow layouts without changing the read model. Actual
rendering, contrast, screen readers, zoom, and platform behavior still require
separate acceptance evidence.

The workspace router recognizes only the fixed fragment targets already owned
by the dashboard. Startup and `hashchange` restore the owning workspace before
scrolling to that local element; unknown, oversized, and non-fragment values do
not change workspace state or become selectors.

## Validation and residual risk

The optional, disabled-by-default AI routes are specified separately in
[AI control plane](ai-control-plane.md): `GET /api/ai/status` requires an
explicit check header and `POST /api/ai/ask` requires a per-launch operator
token, exact same-origin request, and one fixed question ID. They are not part
of the original read-only telemetry routes described above. The POST writes
only the separate private AI receipt ledger and bounded report snapshots;
it has no host-security or firewall apply capability.

`tests/test_dashboard_boundaries.py` covers oversized, duplicate, type-confused,
malformed, and aliased inputs; refusal before store access; post-error liveness;
existing projection fields; exact hub-plan parity; response budgets; static-plan
side-effect denial; strict configuration types; bounded text rendering; filter
empty states; wrong-profile rejection; overlap prevention; timeout; and stale
recovery. Existing dashboard tests remain authoritative for the inherited
reference, offline, triage, and privacy behavior. Full wheel/sdist checks must
prove that the newly separated Python asset modules ship and import correctly.

This change does not bound total request threads, close slow clients, solve disk
exhaustion, optimize detector state, establish native Windows behavior, prove
installed TShark containment, or complete independent review. Those are separate
evidence classes. Historical tracking included [#68](https://github.com/bartytime4life/MEGALODON/issues/68),
[#7](https://github.com/bartytime4life/MEGALODON/issues/7),
[#27](https://github.com/bartytime4life/MEGALODON/issues/27), and
[#3](https://github.com/bartytime4life/MEGALODON/issues/3).
Those issues are now closed with bounded dispositions; use the current
`SECURITY_REVIEW.md` control register for delivered controls and remaining
operational obligations rather than treating this original slice as current backlog.

## Primary design references, checked 2026-09-10

- [Python 3.11 URL parsing](https://docs.python.org/3.11/library/urllib.parse.html):
  parsing is not validation; strict framing and `max_num_fields` must be chosen.
- [Python integer-string conversion limitation](https://docs.python.org/3.11/library/stdtypes.html#integer-string-conversion-length-limitation):
  conversion can raise ValueError; application bounds should precede conversion.
- [OWASP DOM-based XSS prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html):
  choose text sinks rather than parsing untrusted values as HTML.
- [W3C status messages](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html)
  and [WCAG 2.2](https://www.w3.org/TR/WCAG22/): expose status programmatically and
  keep keyboard focus visible. These inform design, not a conformance claim.

## Current local history, storage, topology and reporting interfaces

All routes retain the Host and optional sign-in protections above. The sole
pre-authentication status exception is `GET /healthz`, which returns only
`status=ready` and the SHA-256 package content identity frozen at process import.
It contains no telemetry or action token and is used by installer readiness checks.

| Interface | Input / result | Protection and bounds |
| --- | --- | --- |
| `GET /api/traffic-history-v2` | Required UTC `start,end`, optional `cursor`; `megalodon-traffic-history-v2` | Read-only; up to 31 days, 128 records, 32 segments visited/page, 256 KiB response. Cursor is `segment-id:row-id`, never a path. |
| `GET /api/storage` | Policy, category bytes, coverage, disk activity, compaction and action token | `X-Megalodon-Check: 1`; non-root local HUD. |
| `GET /api/storage/history` | `category,limit,offset,cursor,order`; bounded retained evidence references and gaps | Same explicit check; 1–100 rows, cursor preferred over offset. |
| `POST /api/storage` | `preview` + policy, `apply` + preview ID, or `save_case` + references | Same origin, `X-Megalodon-Storage-Token`, JSON, body ≤8 KiB. Apply validates the current preview and coordinates capture/readers. |
| `GET /api/network` | `offset,limit,query,group`; interfaces, routes, discovered/observed peers and coverage | Explicit check; paginated filtered topology. Discovery is not visibility into peer-to-peer traffic. |
| `POST /api/network` | Fixed `configure`, authorized private on-link scopes and enabled flag | Same origin, `X-Megalodon-Network-Token`, JSON ≤8 KiB; ≤4,096 addresses, IPv6 known /128 peers only. |
| `GET /api/reports` | Saved report list, current job and local schedule | Explicit check; no generation from reads. |
| `GET /api/reports/{id}/{html,json,csv}` | Cached report document | Explicit check; server-owned 32-hex ID, no paths or download queries; fixed attachment filename. |
| `GET /api/reports/{id}/findings` | Optional `offset,limit`; retained finding details | Explicit check; bounded page with total/detail truncation disclosed. |
| `POST /api/reports/create` | UTC `start,end` | Same origin, `X-Megalodon-Reports-Token`, JSON ≤8 KiB; one bounded aggregation job, duplicate requests coalesced. |
| `POST /api/reports/cancel` | Empty object | Same report protection; requests cancellation without deleting prior completed reports. |
| `POST /api/reports/schedule` | `enabled,time,frequency`, optional `weekday` | Same protection; daily/weekly, PC local time, persisted completion identity. |

For both managed storage and network POST actions, invalid host, sign-in,
authorization, content type, encoding, or length is rejected before the
maintenance lock is checked. A valid request receives 409 while that lock is busy.

Repeated or unknown parameters and malformed tokens/bodies are refused. GET
configuration/history errors normally return 422; missing explicit local checks
return 403. The retained chart route returns 503 when managed storage is absent
and 422 for unavailable/invalid bounded history; its v1 compatibility fallback
retains the legacy newest-store behavior. Unexpected application failures are
not evidence of an empty successful result.

History v2 excludes sample/unlinked/unqualified core rows. Original packet rows
and verified compact conversations are mutually exclusive per source segment.
Segments are paged in creation order, and a compact summary keeps its source
segment's position, so a cursor taken before compaction finished does not
revisit that source's packets through its later summary.
Its half-open UTC interval is `[start,end)`. A conversation crossing a requested
boundary is marked `partial_interval`, not counted as fully observed within it.
The envelope carries `range`, `source_segments`, `candidate_count`, `next_cursor`,
`truncated` and `gaps`; an expired cursor explicitly asks the client to restart
the interval. Top-ranked charts describe their page, while Reports aggregates
the full selected interval within its disclosed work budget. Flow updates stay
separate from packet counts.

Setup discovery uses readiness v3 (`known_install_presence`), sharing heartbeat
PATH, bounded known-prefix, and owner-selected directory checks. CLI PATH-only v2 remains compatible. A
found executable does not prove configured, running or providing accepted data.

The retained-history v2 read additionally requires `X-Megalodon-Check: 1`.
Its chart page opens at most 32 visited source segments; background report jobs
retain their separate 2,048-segment bound.


### Installed local model selection

The protected support-configuration API now exposes shared cached `model`
telemetry and the closed `model_refresh` / `model_select` actions. See
[the model-selection contract](local-model-selection.md#persistence-and-interfaces)
for fields, bounds, persistence and legacy compatibility. Model selection never
accepts a provider destination or generates a host command. Availability reads
do not infer. While UNBOUND, explicit `model_refresh` reads only the fixed local
tag list and `model_select` rechecks the selected name/digest before saving private
preferences. They cannot call show, loaded allocation, generation or loading.
Telemetry declares `selection_available: true` and `binding_status: UNBOUND`;
cached choices cannot imply inference readiness. `qwen_check` and operational model
execution remain held. The separate closed `model_test` / `model_test_cancel`
actions implement only the [fixed READY diagnostic](ollama-response-test.md).
`model.response_test` is its process-local, selection-qualified result;
`model.connection_state` describes the explicit installed-list read and does
not imply operational model readiness. The dormant admitted selection path retains its bounded
response check after future acceptance.

### Device observation history and AI response budgets

`GET /api/network` additionally accepts `view=devices|all` (default `devices`).
Devices are addresses on known local scopes, interfaces, gateways and neighbor
observations; this is not a physical-device count. `all` includes external peers.
Nodes add `on_link`, `protocols`, and source/time-qualified `services`; optional
`last_discovered_at` distinguishes actual discovery replies from refreshed local
cache observations. Per-direction edge activity expires independently.
Observed flows to the limited broadcast address, or to the network or broadcast
address on the capture interface's IPv4 subnet of /30 or wider (public subnets
included), are not devices; such a flow adds no node, edge or counter to either
endpoint. Without a known capture interface, all local subnets are excluded
conservatively. Broadcast refusal also applies to passive routes, neighbor rows
and displayed discovery results, using each observation's interface. An address
on another interface's /24 boundary can remain an ordinary host on a /20.
`persistence` reports history-write state independently of live inventory health.

`GET /api/network/history?ip=<IP>&interface=<interface>&limit=20&cursor=<cursor>`
returns `megalodon-device-history-v1`. It uses the same local read protections as
network inventory. Limit is 1–50; interface and cursor are optional. Each request
examines at most 500 network records across retained segments, read in fixed
pages of 100. `next_cursor` resumes immediately after the last examined record, so
consecutive pages neither skip nor repeat matches; `next_cursor`,
`truncated`, and `gaps` describe incomplete coverage. Each returned match has its
segment-qualified evidence ID, timestamp, source, and saved node. Legacy topology
records are readable. Saved byte counts describe overlapping recent windows,
not additive time intervals. Retention can expire a cursor.

`model_select` accepts optional integer `timeout_seconds` (1–1,800); omitted values
preserve the current setting. New installs default to 300 seconds. `model_cancel`
is a field-free protected support action that interrupts this process’s active
inference, including while another support job is running. Provider metadata stays
bounded to three seconds per request. Model telemetry adds the configured budget,
`running`, and `started_at`. Cancellation does not grant host-action authority.

## Address investigation and capture diagnostics

The separate [local map view](address-location-map.md) leaves the v1 traffic note
unchanged. `/address-map` serves its fixed document; `/assets/address-map/` serves
only pinned/packaged map assets from a name allowlist. Both retain Host/session
checks. Only the map document permits same-origin workers and embedding; the main
HUD keeps its existing CSP and frame refusal. Source coordinates and optional
radius never establish an original source, person or physical street address.

The endpoint inspector's **Investigate selected address** control performs an
explicit local GET. Selection alone sends no request. Unknown endpoints return
404; host/session and explicit-read checks still apply. Missing, repeated,
unknown, scoped, hostname and noncanonical address queries are refused. The
projection admits only the bounded retained endpoint set; it does not scan,
resolve DNS, query a registry or contact a model.

An unknown origin or missing geolocation does not suppress retained traffic.
The note includes connection/active counts, packets, bytes, endpoint-relative
sent/received bytes, protocols, TCP flags, ports/names and observation times.
Unavailable counters stay null rather than becoming zero. Measurement sources
and byte bases distinguish reported packet metadata from sensor IP/payload byte
summaries; no wire-speed or packet-arrival claim is inferred. The recording mode,
bounded window, projection truncation and coverage notes accompany the evidence;
capture gaps/drops remain unknown. A stopped or failed capture can still expose
retained observations; its state and snapshot time stay visible. The note is a
bounded snapshot, not an archive of every historical packet.

Traffic observations remain separate from relay clues. Known port associations can guide review but do not
establish VPN/proxy use. Original source, person identity and network holder
remain explicitly unestablished or unrecorded. Saved JSON notes are personal
exports outside managed cleanup. Selection changes discard previous notes and
ignore late responses. Display uses text nodes; no observation becomes HTML.

For a public address, the manual registry-search link opens the fixed ARIN search
page without an address parameter or referrer. MEGALODON sends no selected IP to
that service. Private, shared and reserved addresses get no public lookup link.
A network registration describes an allocation, not a person's identity. The
[RDAP query standard](https://www.rfc-editor.org/rfc/rfc9082.html) defines registry
queries. [Forwarded-header security considerations](https://www.rfc-editor.org/rfc/rfc7239.html#section-8.1)
explain why a claimed upstream address is not itself reliable origin evidence.

Capture snapshots may include `failure_reason: "permission_required"` only for a
failed capture with a recognized helper denial or refused helper execution.
The HUD then shows **Capture permission required** and links to the existing
capture-access setup. Fresh-start snapshots clear the reason. Unknown failures,
no observed packets, storage failures and decoder failures do not imply a
permission diagnosis. An unavailable/stale operations response hides the current
permission notice. Existing ingestion receipts retain `CAPTURE_ERROR`; this adds
no database status, permission grant or automatic capture action.

Helper stderr is drained while decoding to prevent pipe blockage; only its
first 8 KiB can be retained for fixed-message classification. It is never shown
in the browser or included in the snapshot. Decoder EOF ends intake even if the
helper's diagnostic descriptor is still open. Process cleanup and finite packet,
time, metadata and storage bounds remain in force.

### Explicit Zeek session

The existing protected `/api/support-config` GET adds `zeek_session`.
Readiness reports prerequisites only. GET never launches a helper. POST with
the existing origin, token and non-root requirements accepts two closed actions.

* `zeek_start` takes an existing local `interface`, integer `seconds` (60, 300
  or 900) and integer `packets` (1 through 50,000).
* `zeek_stop` takes the exact current 32-character lowercase hex `session`
  and can signal cancellation while another maintenance action holds the lock.

Both return 202 with the schema and session projection on acceptance.
Poll until terminal state. The [closed line schema](../contracts/zeek-session/v1/metadata.schema.json)
covers the fixed decoder projection. Unknown fields, invalid data, broken
framing and output beyond 2,048 bytes per line, 50,000 rows or 16 MiB per
session invalidate the stream before storage. This is separate from native
producer qualification. See [Zeek controls](support-configuration.md#capture-with-zeek).

### Startup settings

The protected support-configuration route accepts the closed, fieldless
`startup_check`, `startup_enable`, `startup_disable` and `startup_services`
actions. Its cached `startup` projection reports login and fixed-service
boot settings; `model.selection_state` distinguishes saved/restored, configured,
absent and invalid preferences. GET does not run these checks or change startup.
See [startup and model preferences](startup-and-model-preferences.md).

## Defender check boundaries

Both explicit GETs use the existing Host and sign-in checks. Neither admits a
query, file path, model, action or destination. Each uses a separate nonblocking
lock with no queue. The browser limits each reply to 64 KiB and five seconds.
Retry requires a new click. Practice reports a synthetic pass, failure or busy
result. It creates no worker, starts no collector and persists no sample.

The managed check reads at most 1 MiB of owner-validated response state, then
uses the existing owner's lock. It never acquires a second lease. An open
segment is read by the owner only. Sealed segments use the immutable reader.
A separate SQLite authorizer permits only detection ID, time, fixed rule,
severity and the suppression column for a null test. The query takes one
lookahead row per segment. No suppression reason, raw message, address, log,
token or response target is returned. Unrecognized rules get a fixed generic
label. The ordinary five-field events projection is unchanged.

A completed cursor is necessary but insufficient for linking a retained
incident. The signal key uses the 12-character prefix and detection row.
The reader requires a unique prefix in the retained catalog, the full segment
ID in the completed cursor and exactly one retained incident ID. It makes no
global completeness claim. The pass time never serves as a review watermark.
Pass history includes the count of distinct deferred sources on new full
passes. Older states have an unknown count.
