# Live connection atlas

The [HUD overview](horizon.md) shows the live map. **Monitoring & coverage**
uses the same connection reader for session status, location details and
the connection table. Open it to inspect unmapped records. The stored
activity globe and time sweep remain in **Stored evidence, history and
computer observations** and use a separate rolling hour.

The **Choose interface** and **Enable background monitoring** controls
are separate from viewing the map. **Stop monitoring** is in Monitoring.
Changing the projection, camera or selected interval never starts capture.

The HUD's **Your next step** links only navigate or refresh observations; they
do not start collection. **Explore connections** opens the connection lens and
roster. Its returned sensor context is separate from both the packet atlas and
the saved Findings queue; sensor summaries can remain useful while packet
capture is stopped.

## What supplies the view

- The installed dumpcap helper captures the selected interface without promiscuous
  mode. Unprivileged TShark extracts the fixed metadata fields through a pipe.
- Strict validation, existing detectors and storage run before a packet enters
  the live conversation cache. The historical traffic and finding charts continue
  to use the stored evidence. Opening a desktop app is unnecessary for this feed.
- Existing configured Nmap, ClamAV and osquery collectors are queued when monitoring
  is enabled and retain their normal schedules. Report watching continues.
- Qwen advice retains its separate loopback-listener and model-digest checks.
  An installed/running model or sensor does not establish a qualified data feed.

Each capture session stops after 15 minutes or 50,000 frames. Background mode
starts a new session after a brief gap. Each session has its own ingestion receipt.
A capture error stops automatic retries; after addressing permissions, the
interface or storage, retry **Start background tools**. The existing
database size limit remains enforced. Stored observations are not silently deleted.

## Geographic context

Use the atlas's **Location setup** link, or **Setup → Traffic → IP location
data**, for the separate saved location opt-in. Its setup/update action downloads the account-free
[DB-IP City Lite MMDB database](https://db-ip.com/db/download/ip-to-city-lite) from
`download.db-ip.com` and discovers this computer's public internet address through
`api64.ipify.org`. Both services see the connection's public address. Peer addresses,
packets and scan results are not uploaded. Peer locations are looked up locally.

The database is licensed under CC BY 4.0; the atlas displays DB-IP attribution.
Linux desktop installation includes the small `maxminddb` reader through the
existing `geo` package extra. Data is kept in the owner's private
`~/.local/share/megalodon/geography` directory, with a release timestamp, SHA-256
receipt and an atomic validated database replacement. Downloads are capped at
128 MiB compressed and uncompressed and use fixed HTTPS destinations.

While monitoring is enabled, the public internet location is refreshed every
10 minutes; the database is downloaded again only for a new monthly release.
**Disable automatic location updates** revokes the saved opt-in while leaving
background packet capture and the local database available. An already started
location request may finish; later monitoring restarts do not resume online
location refreshes unless you explicitly enable them again.
GET requests never perform either network action. A failed lookup clears the
internet-exit anchor rather than keeping an old marker as current.
A saved database whose build date is out of range or malformed is closed and
treated as not set up, so the HUD still starts. A database whose data section
is damaged returns no location for the affected peers instead of failing the
live or operations views.

The live atlas preserves provider coordinates instead of rounding them to 5°.
They remain approximate IP locations: an ISP gateway, VPN, proxy, anycast or cloud
network can appear far from a physical device. Missing accuracy radii are labelled
unknown. Only addresses actually assigned to the selected local interface use the
internet-exit anchor. Other private and unresolved peers remain unmapped. Existing
stored-history and CSV location contracts remain unchanged.

## Motion and freshness

Connections group the two directions of a transport tuple. Moving light indicates
observed packets in that direction; a return path is animated only after return
traffic is observed. It is not a one-dot-per-packet animation, route tracer or
latency measurement. TCP/UDP labels describe transport, not inferred applications.

Recent activity expires after 15 seconds, and rows leave the cache after 60 seconds
without another packet. TCP resets stop activity; FIN marks closing. A SYN on
a reset tuple, or a SYN without ACK on a closing tuple, starts a new row rather
than adding to the old connection's counters. This is
captured activity, not a claim that an operating-system socket is established.
At most 512 tuples are retained and 128 are returned. Truncation/eviction is
reported. Counters describe the current in-memory flow; session renewal resets them.
Sensor flow-summary baselines are also bounded at 512; the least recently
updated baseline is dropped first, so a long-lived flow that keeps reporting
retains its baseline and its later deltas still reach the timeline.

## Service hints in the connection table

The optional `service_hint` field in a live connection row is a fixed display
label. The [HUD breakdown](horizon.md#read-a-service-hint) uses the same rows.
Only an outbound TLS server name on a connection with exactly one local end
can supply a hint. The existing `[threat_detection]` setting `tls_fingerprints`
defaults to false. Review the [capture and privacy implications](threat-detection.md#tls-client-fingerprints-opt-in)
before opting in. Neither opening the HUD nor switching views changes capture.

Matching uses whole domains and their subdomains. For example, `api.github.com`
can yield **GitHub**. A shared hosting suffix such as `github.io`, an address,
a port or a DNS query cannot supply the label. ChatGPT and Claude have separate
labels from the OpenAI and Anthropic API domains. Unknown or conflicting names
suppress the hint for that tuple. An observed TCP SYN without ACK clears the previous hint.
Sensor flow summaries have no such field.

The live cache keeps the label without the raw server name. No extra lookup,
database write or model request is involved. A label is a hint about a requested
name and says nothing about who operated the endpoint or whether it is safe.

## Camera and workspace

Choose **Globe** for approximate locations or **Links** for the same groups
arranged around a circle. The percentage uses mapped records only. Addresses
without a mapped pair still count toward the total. Read the connection
table before interpreting an empty map.

Open **Camera** to choose **Follow activity**, **World rotation** or
**Manual view**. Drag or use arrow keys to turn the globe. Home resets the
view. Scale controls magnification. **Traffic** spans twelve five-second
intervals. A missing interval breaks the line. The newest interval may be
partial. Escape or **Follow peak** releases a selected interval.

## API and terminal

`GET /api/live-connections` requires the existing local Host/sign-in boundary and
one `X-Megalodon-Check: 1` header. It rejects query parameters, starts no process,
and returns `megalodon-live-connections-v1`, capped by 128 rows and 256 KiB.
Every returned endpoint has a `location_role`. A local interface uses
`local_exit_anchor`; its coordinates are a shared routing reference for globe
paths, not a location claim about that address. An independently looked-up peer
uses `observed_network_endpoint`. The operations API carries the same role, and
both HUD consumers reject missing or contradictory role/local combinations.
It has no cross-origin permission. Existing nonce/Origin/JSON restrictions protect
the new fixed actions on `POST /api/support-config`:

```bash
./scripts/configure-support-apps.sh geography_refresh
./scripts/configure-support-apps.sh geography_disable
./scripts/configure-support-apps.sh background_start --interface enp11s0
./scripts/configure-support-apps.sh background_stop
```

Use the actual interface selected in the HUD. Geography refresh enables the saved
online opt-in; geography disable revokes it. Background monitoring by itself does
not enable location lookups.


## Incoming-origin rings

The former Monitoring renderer drew red rings. In the current
[overview](horizon.md), consult the received and sent totals for a location
group. A location can represent multiple connections. Direction alone cannot
establish intent. Unmapped records remain available in the connection table.

## Investigating an observed address

The inspector also offers **Show recorded region**, a [local MapLibre view](address-location-map.md)
with source dates, an optional reported accuracy-radius boundary and a separate
JSON location-context export. Unknown locations retain their traffic evidence.
The map uses bundled outlines and makes no external tile or peer-IP lookup.

Select a peer in the connection roster, then choose **Investigate selected
address**. Even when the origin and location are unknown, the local note collects
retained times, connection/packet/byte counts, sent/received direction relative
to that address, protocols, TCP flags, names and ports. Missing measurements show
as unavailable. Recording sources, byte units and capture coverage accompany the
counts; a failed or stopped capture is shown explicitly. Save the note to preserve
this snapshot beyond the bounded live window.

The note also includes possible relay port associations. A WireGuard/OpenVPN/proxy-associated port is
a clue to review, not proof of installed software, a relay or a malicious actor.
The original address and person behind the connection remain unestablished.

**Save investigation note** downloads a JSON copy. For a public IP, the optional
registry link opens ARIN's search page; you enter the public IP there yourself.
The app sends no selected address to a lookup provider. Private/reserved IPs
have no public registry link. Registry allocation and approximate IP location
cannot establish a person's identity or a physical street address.

The note can help correlate separately obtained, trustworthy proxy/provider
records, but MEGALODON does not obtain those records or reconstruct hidden hops.
See the [HTTP and evidence boundaries](dashboard-http-contract.md#address-investigation-and-capture-diagnostics).
