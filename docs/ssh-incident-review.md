# Repeated SSH alerts on one workstation

**Decision** — Keep the detection active. Check the application that initiated the connection before attributing intent. Verify recovery separately. This review adds no enforcement, probes, new capture, model calls or evidence store.

## A sanitized investigation

A receiving PC recorded repeated Suricata SID 2001219 alerts on TCP port 22. The source was another household computer. A quiet firewall counter meant that no corresponding action was established. This rule alone does not meet the Windows monitor's separate outbound destination policy.

| Evidence | Supported reading | Limit |
| --- | --- | --- |
| The installed rule counted repeated SYN matches by source within a time window | Retransmissions can contribute to a warning | Five matches in 120 seconds in that revision need not mean five different connections |
| Source-side socket samples showed SYN-SENT and changing client processes | An SSH client was waiting for a TCP handshake | No authenticated session or password attempt is established |
| The operator matched an endpoint pair and source port, then observed a desktop application parenting an SSH client | The application initiated at least one observed connection | Port reuse, changing leases and separate samples prevent attributing every alert |
| A saved automatic connection produced repeated 60-second remote-tool timeouts | An application retry loop is plausible | The diagnostic omitted the target. Neither the package label nor matching local hashes authenticate its publisher |
| Some alerts were about 160 seconds apart | Compare the retained intervals | Thresholding, clock errors and missing packets preclude inferring a scheduler interval |
| Boot summaries and desktop inspection both advanced | Overlapping coverage is possible | The boot summary lacks endpoints and uses processing time. Adding or subtracting the counts is unjustified |
| Operator reported remediation. Further records appeared during observation | Recheck source and service outcomes using a trusted timeline | A receiver made more secure can still receive connection attempts. The historical total cannot be reconstructed from a short tail |

An initial fixed-offset explanation failed when the wall clock moved backwards while packet counters increased. Adjacent statistics and alerts also disagreed. Keep the original timestamps and record sequence. Never repair evidence with a guessed offset.

## Follow the evidence

```mermaid
flowchart TD
    A["Desktop alerts"] --> B["Validate metadata and preserve arrival order"]
    B --> C{"Clock consistent?"}
    C -->|Yes| D["Compare gaps within an address pair"]
    C -->|No| E["Show records with uncertain timing"]
    F["Boot receipts"] --> G["Separate rule count"]
    D --> H["Review source logs and login outcome"]
    E --> H
    G --> H
    H --> I["Verify a later observation window"]
```

1. In the Windows web window, open **Findings**, search for **2001219** and select **SSH activity**. Expand **Sensor records** to see each kept warning. Check the **Sensors** coverage card. An existing inspection is sufficient.
2. On Linux, the optional **Suricata** dashboard panel reviews a startup snapshot of an explicitly selected store. Expand **SSH review** and match the publication and record indices against the table. A startup snapshot cannot verify live recovery.
3. Compare the source address with an authorized device record valid at that time. Verify the initiating socket and its process ancestry on that computer. Record known versus inferred identity separately. A name, address, listening service or installed package cannot establish consent or authentication.
4. Check whether the operator expected a remote project, backup or scheduled connection. Confirm the saved destination locally. Compare with destination service logs from the same reliable interval. A listener check only describes the moment it was taken.
5. After an operator-approved correction, observe a fresh interval with advancing statistics, consistent clocks, unchanged scope and known drops. Recheck the source process independently. Record any new matches, gaps or unknowns. Do not use a quiet window to close the case automatically.

For a Google Wifi household, the standard workstation link may see traffic to the workstation and some group traffic. Unrelated wireless flows may never cross that link. A router inventory is a separate observation. Check the access point path and both traffic directions before claiming mirror coverage. No router API or inventory is enabled here.

## Implementation and limits

- Desktop review uses the existing 250-row window for one inspection session. Eligible records require GID 1, SID 2001219, a valid revision and severity, TCP and destination port 22. Group by revision and ordered address pair. A change of source port does not split the review. Unmatched rows remain visible. A new inspection starts empty. A pair is never a durable device identity.
- The 12 bars divide the retained event span into equal intervals. The median uses adjacent alert times in record order. At least three positive gaps, each within 10% of their median, qualify as regular. These are display heuristics. Missing zones, backwards events, a receipt discrepancy over 60 seconds or wall and monotonic deltas differing by over five seconds withhold timing. This can also flag delayed batches. It does not diagnose the clock.
- A quiet window requires regular spacing, a fresh active sensor, no unclassified SSH matches, zero reported drops, and both sensor silence for that group and advancing packet counts over at least three typical gaps or 60 seconds, whichever is longer. A heartbeat gap over 25 seconds breaks continuity. This describes the available sample only.
- Boot retains at most 20 receipts across rules. The window checks their newest-first order before presenting timing. Invalid or future evidence is unavailable. An unrelated alert can evict an older one. Sensors and the local report's background summary include valid capture-drop and temporary-rule counters when available. The report retains individual desktop rows. No change to boot policy, rule loading or the separate response engine.
- Linux uses up to 50 validated alerts across up to five publications. Reviews require two matching records in the same publication and revision. UTC spacing uses millisecond precision. Tied or reversed times prompt review. Producer block labels are separate from local action.
- Guardian uses the same fixed SSH explanation for rules and the optional local question. No endpoint, process, model permission, new prompt field or automatic classification was added. Stage 0 stays offline, general AI UNBOUND and release HOLD.

## Offline reproduction

Run from the checkout with the test dependencies installed. The browser check also needs Playwright and Chrome. Edge has its own opt-in switch.

```text
python -m pytest windows/tests tests/test_advisor.py tests/test_dashboard_suricata.py::test_browser_replays_synthetic_projection_without_linux_store
python -m pytest tests/test_dashboard.py::test_dashboard_ui_has_accessible_read_only_states
python windows/tests/test_window.py --offline-chrome SharedLookTests
python -B windows/tests/bench_endpoint_rows.py
```

The window runner needs the core package installed or the checkout root on PYTHONPATH. The benchmark uses a synthetic endpoint snapshot and no sockets. To compare, run the same benchmark file in both trees. The baseline is `9174734212e5223c19c9b26b5ce5e64475284055`. Windows with Python 3.14.11, 4,000 IPv6 endpoints, 15 timed renders per workload.

| Distinct peers | Parses before / after | Median ms before / after | Mean CPU ms before / after | Peak Python bytes before / after |
| --- | ---: | ---: | ---: | ---: |
| 32 | 8,000 / 32 | 33.406 / 3.610 | 34.375 / 4.167 | 2,256,466 / 2,048,130 |
| 4,000 | 8,000 / 4,000 | 40.885 / 30.120 | 40.625 / 31.250 | 2,264,068 / 2,264,068 |

Output digests matched per workload. The cache holds at most 256 host and scope pairs for one render. Owner, location and state are read separately. In an offline browser fixture, 250 matching desktop rows and one boot summary produced 251 feed entries before and two after. All 250 desktop records remained available. Rendering additional evidence has a cost. In a separate 500-iteration synthetic state and JSON loop with 250 matching alerts, median time rose from 0.163 to 0.264 ms and JSON grew by about 6 KB. No claim about whole-host CPU, native packet throughput, idle memory, disk usage or operational accuracy follows.

## Can the desktop safely reuse boot observations?

Keep both sensors independent. Run the comparison from the repository root with the test dependencies installed.

```sh
python -m pytest -q windows/tests/test_inspection.py::SharedFeedReplayTests
```

The offline test feeds synthetic records directly into the desktop Events reader and replays the same metadata through an immutable sequence. It models the boot writer's newest 20 receipts and uses the actual boot grouping function. It never starts a sensor.

| Fixture | Result |
| --- | --- |
| 24 alerts 160 seconds apart, one sender | Desktop retains one group with a 160-second median gap. |
| Same times and severity, two alternating senders | Desktop retains two groups of 12 with 320-second median gaps. Boot shows the same 20 receipts and total as above. |
| 252 alerts, changed severity on the first | The final desktop view and total agree. Comparing the sequence before eviction catches the change. |

A fixture match requires an explicit healthy heartbeat and zero drops. The comparison also checks sequence, source session, adapter, rules, configuration, timing and alert fields. The test supplies these labels. It establishes neither the identity of a live producer nor the equivalence of installed rules. No new channel, permissions, retention or automatic fallback are enabled.

Before any live trial, define a bounded read-only transport with verified origin and explicit consent. Exercise loss, restart, expiry and a slow or absent desktop without interrupting boot monitoring. Compare full detection results and measure CPU, memory, I/O and packet loss on the same workload. Missing evidence leaves coverage unknown. No fixture result authorizes switching off a sensor.

**Next gates** — Compare rule manifests, adapters, gaps, clocks and independent failure modes before considering shared inspection. Test Linux store reads and native Windows and macOS lifecycles independently. Cross-device attribution needs approved, time-bound evidence with a verified origin. Sharing a rule number alone cannot authorize suppression.
