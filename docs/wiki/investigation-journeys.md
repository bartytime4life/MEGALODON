# Three investigation journeys

**Try the short case first.** [Twenty retained alerts](field-exercises.md) illustrate the gap between a rule match, a firewall action and an authentication outcome. Then use the walkthroughs below to identify a source and its limits.

**Using the [Windows monitor](windows.md)?** A grouped alert is a starting point. Record the signature, newest retained time and group size. Check the timeline for gaps before comparing it with a current socket. A listener observed now cannot establish what was open earlier.

## Pick a question before opening the dashboard

| If the question is… | First comparison | Practice offline |
| --- | --- | --- |
| Did a repeated alert trigger a block? | Compare the finding with its own action outcome. | [Alert counts](decision-lab.md#2-alerts) |
| Do two records describe one connection? | Compare the source clocks and the fields both records retain. | [SSH retries](decision-lab.md#3-retries) |
| Did the observation cover the whole incident? | Mark the first recorded read and any later gaps. | [Coverage timeline](decision-lab.md#4-coverage) |
| Did an update resolve the issue? | Compare the operation result with a fresh inventory. | [Maintenance review](decision-lab.md#5-maintenance) |

## Read the evidence before closing a case

| What you see | What to check next |
| --- | --- |
| **GitHub 3/7** on the map | Three connections requested a recognized GitHub name. Check the [service hints](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md#read-a-service-hint) for coverage. The label cannot identify a person or local application. |
| A familiar address disappears from a feed | Check freshness, decay and the [warninglist settings](https://github.com/bartytime4life/MEGALODON/blob/main/docs/threat-feeds.md). With a configured list, `drop` removes a matching feed entry and `label` retains it with context. The operator’s base list is separate. |
| A prior finding disappears from the latest results | Check for an incomplete read. Earlier findings remain open across gaps. The [security report](https://github.com/bartytime4life/MEGALODON/blob/main/docs/security-report.md) counts only the minimum proven disappearances when identities were omitted. |

A service hint, a feed match and a local finding answer different questions. Record which source changed and when.

**[Check the cost of interrupting a case](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#what-the-simulator-counts)** · Four cases that should continue raised alerts in this synthetic exercise.

![Four cases that should continue raised alerts in this synthetic exercise.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/2026-12-16/simulator.svg)

**When the evidence changes** · Reopen the linked record. A previous judgment supplies context only. On a changed source digest, the next successful read clears the prior assessment, summary and citations from the current view. See [Findings review](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md).

**No new observations?** Check the source and time range before adding software. A [green tool light](https://github.com/bartytime4life/MEGALODON/blob/main/docs/tool-heartbeat.md) alone cannot establish that a source produced an event.

For a saved packet, open **Live network → Inspect packets** or start from a
qualified **Findings → Inspect linked packet** record. Read the [current
workflow and evidence limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md).

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

Start with a question, then follow the recorded evidence. These journeys use
implemented interfaces, with navigation reviewed at [source `418fa54`](https://github.com/bartytime4life/MEGALODON/commit/418fa54474f3f77d0758e94aab5735a516d8c43b),
November 11, 2026 (America/Chicago). Historical contract links retain their own
revisions. These are operator reading paths, not demonstrations that a
particular installed PC has collected data or detected a real incident.

## 1. What does this finding actually show?

Open **Findings**, use **Refine view** to choose a source and time range, and
select an observation. The search applies to the returned page; **Previous**
and **Next** reach additional pages. Read coverage before interpreting an
empty result. The activity ribbon describes the returned observations, not
every event on the network.

From **Live network → Inspect packets**, select a saved row. Its **Evidence quality** explains reported gaps, skipped metadata or unknown coverage. Use **Open exact finding** when a qualified match is available. **Return to saved packet** restores the selection only while the recording and row still match. [Packet inspector and glossary](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md).

| Read | Ask | Keep the limit visible |
| --- | --- | --- |
| Recorded source and measurements | Which observed fact triggered this review? | Rule severity is not an AI risk score |
| Finding → linked event → ingestion receipt | Can I follow this result to its input and run? | A completed import is not proof of a live sensor |
| Observation, detection and projection times | Is this a current event or a refreshed view of old evidence? | Refreshing the screen does not refresh an observation |
| Evidence disclosures | Which fields and references are available? | Missing measurements are not reconstructed from current settings |

**Ask local AI** is optional. Read the interpretation, alternative explanation
and missing information separately. A bound response can still be wrong.
**Expected activity**, **Investigate** and **Incorrect match** save an assessment;
they do not disable a rule or authorize a restriction.

[Current Findings behavior](https://github.com/bartytime4life/MEGALODON/blob/7c912322b12fe40fbe92de79b32fdc678054a3da/docs/findings-review.md)
· [Inspector contract](https://github.com/bartytime4life/MEGALODON/blob/7c912322b12fe40fbe92de79b32fdc678054a3da/docs/control-room-contract.md#qualified-finding-evidence-inspector)

## 2. Where does the connection picture come from?

Start in **HUD → Your next step**, read source status and choose **Explore
connections**. **Refresh observations** updates the current status read;
**Resume view** resumes display polling. If packet capture is stopped, saved
metadata remains readable and sensor summaries may still be available. Stale or
unavailable status leaves current coverage unknown. Enabling new collection is
a separate operator choice in **Setup → Traffic**, with its own permissions and scope.

When the next step says **Review sensor observations**, inspect that returned
context in the connection lens. Suricata context labels do not guarantee a
matching record in the separate saved Findings queue. Use **Review findings**
for that queue. An empty live window or absence of returned labels does not
establish safety.

The atlas places observed endpoints at approximate IP locations. Directional
motion represents recorded send/receive activity. It does not measure a
physical packet route, locate a person or prove hostile intent. Unmapped
endpoints remain in the details. Use **Pause motion** to inspect a stable view.

```mermaid
flowchart TD
    Status["Read source status and time scope"] --> Present{"Usable evidence?"}
    Present -->|No| Gap["Inspect missing coverage and configuration"]
    Present -->|Yes| Peer["Select an observed endpoint"]
    Peer --> Facts["Read recorded metadata and location limits"]
    Facts -->|Fresh match| Finding["Open exact finding"]
    Finding -->|Recording and row still match| Facts
    Finding --> Report["Build a source-scoped local report"]
    Gap --> Scope["Choose a separately authorized next step"]
```

Packet records, sensor flow observations and interface rates answer different
questions. Do not add them into a single traffic total. A geolocation opt-in
has its own public download and internet-exit lookup scope.

For manual protocol, port or service context, open **Evidence → Reference
Library**. This installed IANA snapshot supplies context without classifying
traffic. Optional AI is unnecessary for reading the recorded facts.

[Atlas sources, limits and controls](https://github.com/bartytime4life/MEGALODON/blob/7c912322b12fe40fbe92de79b32fdc678054a3da/docs/live-connection-globe.md)
· [Recording and reports](https://github.com/bartytime4life/MEGALODON/blob/7c912322b12fe40fbe92de79b32fdc678054a3da/docs/efficient-recording-reports.md)

## 3. Did a host change make recovery necessary or possible?

Review AIDE baseline identity, comparison time and change categories before
interpreting a difference. Legitimate updates and operator edits also change
files. AIDE does not establish malware causality.

Recovery readiness keeps missing evidence visible. The external reader admits
two backup/test receipts against hashes in a separate operator-controlled
trust record. The trust record is not independently hash-pinned. An owner who
can rewrite all three files can forge the evidence. Different producer and
verifier IDs do not establish organizational independence.

Even admitted external evidence opens no backup, runs no restore test and grants
no host-file restoration. `restore_eligible` remains false. Audit-database
recovery and reference-library rollback are separately scoped capabilities.

[Host-security interpretation](https://github.com/bartytime4life/MEGALODON/blob/7c912322b12fe40fbe92de79b32fdc678054a3da/docs/host-security.md)
· [External backup-evidence contract](https://github.com/bartytime4life/MEGALODON/blob/7c912322b12fe40fbe92de79b32fdc678054a3da/docs/host-backup-evidence.md)

## Carry a defensible conclusion forward

[Try a five-line handoff](decision-lab.md#handoff) before sharing any summary. A useful handoff names its source, observation window, recorded facts, gaps
and interpretation. Review local exports for private data before sharing.
An explanation, report or temporary containment preview is not evidence that
an action succeeded; read the separate workflow result and readback.

[Visual tour](visual-tour.md) · [Operator guide](operator-guide.md) ·
[Security boundaries](security-boundaries.md) · [Evidence index](evidence-index.md)

[Visual assets and provenance](visual-assets.md).
