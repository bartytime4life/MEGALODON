# Visual Tour

[Browse all eight tabs](screen-index.md) · [Review a case](case-library.md)

**Read the diagram first** · [Two update results](windows.md) · [Twenty retained observations](field-exercises.md) · [How these illustrations were made](visual-assets.md)

The new diagrams explain decisions. The dated screenshots below show earlier synthetic sessions. [Try the offline worksheet](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-guide.md#offline-practice) to record your own comparison.

[Windows update map](windows.md) · [Open issues by milestone](roadmap-and-limits.md#december-22-open-work). The browser images below illustrate the HUD. Use the Windows map for the native monitor.

| **Follow a case** | **Read a chart** | **Understand the design** |
| --- | --- | --- |
| [Saved packet](#follow-a-saved-packet) → [Timeline](#the-recorded-investigation-timeline) | [Coverage](#coverage-by-function) → [Storage tradeoff](engineering-case-studies.md) | [Architecture](technical-deep-dive.md#the-evidence-path) → [Authority](security-boundaries.md) |

## The map to root, January 2

This panel needs a copy from January 2 or later. It is the real page at [`b381abe6`](https://github.com/bartytime4life/MEGALODON/commit/b381abe655ea167732de3350bd4777015833586c) with made-up results, and the yellow strip says so.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/37027b0cd37eb3e47b33e546ccb35c8162a95eaa/assets/docs/features/hud-ways-in-narrow.jpg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/37027b0cd37eb3e47b33e546ccb35c8162a95eaa/assets/docs/features/hud-ways-in.jpg" alt="A made-up map from network to root. An open notebook on port 8888 leads to root at once and is marked to close first. A key for sam also leads to root. Bob needs a password, and the firewall blocks Redis." width="1200">
</picture>

*Close the thick line first. No open way seen is not proof of safety. [From your network to root](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ways-in.md).*

**New diagrams** · [Password theft](https://github.com/bartytime4life/MEGALODON/blob/main/docs/credential-watch.md#read-then-sent) · [Firewall answers](https://github.com/bartytime4life/MEGALODON/blob/main/docs/firewall-view.md)

## New screens, December 29

These three panels are the real pages at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc) with made-up data. A yellow strip was added to each picture to say so. [How they were made](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md#new-feature-pictures).

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/features/hud-guardian-approval-narrow.jpg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/features/hud-guardian-approval.jpg" alt="A made-up request in the HUD to block one address for 60 minutes. It shows the finding behind it, the time left, and the buttons Approve and Deny." width="1200">
</picture>

*You approve or deny one exact request. [Guardian requests](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian.md#approve-on-screen).*

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/features/hud-lookup-narrow.jpg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/features/hud-lookup.jpg" alt="The HUD looks up a made-up address. One of six places has four records of recorded traffic. The other five say that nothing is kept there." width="1200">
</picture>

*One lookup across everything this computer keeps. An empty answer does not mean safe. [Look up](https://github.com/bartytime4life/MEGALODON/blob/main/docs/lookup.md).*

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/features/hud-exposure-rank-narrow.jpg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/features/hud-exposure-rank.jpg" alt="Host checks in the HUD with three made-up services to close first: Jupyter, then nginx, which was attacked recently, then Redis." width="1200">
</picture>

*Which open service to close first. [Exposure rank](https://github.com/bartytime4life/MEGALODON/blob/main/docs/exposure-rank.md).*

**New diagrams** · [What changed since December 22](https://github.com/bartytime4life/MEGALODON/blob/main/CHANGELOG.md) · [What can be read](https://github.com/bartytime4life/MEGALODON/blob/main/docs/supported-systems.md) · [Attack stages](https://github.com/bartytime4life/MEGALODON/blob/main/docs/attack-stages.md) · [Trap trail](https://github.com/bartytime4life/MEGALODON/blob/main/docs/trap-trail.md) · [File restore](https://github.com/bartytime4life/MEGALODON/blob/main/docs/file-restore.md) · [SIEM export](https://github.com/bartytime4life/MEGALODON/blob/main/docs/siem-export.md) · [One attacker, many addresses](how-it-works.md#one-attacker-many-addresses)

## Read one session five ways

These are real Linux browser views from [December 27 source](https://github.com/bartytime4life/MEGALODON/commit/69ce93a878e112974e4909e5ad736518ce90bc6d) with invented records and locations. The map and status use simulated replies. The header can show a running capture in this exercise even though the browser is reading a fixture.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/workspace-hud-mobile.jpg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/workspace-hud-desktop.jpg" alt="The simulated HUD counts six connections and cautions that coverage may be incomplete." width="1200">
</picture>

**1 · HUD.** The six map lines describe connections in the demonstration snapshot. A location is a display aid. It cannot identify a person. **2 · [Phone view](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/workspace-hud-mobile.jpg).** Start with the coverage warning above the map. Scrolling past it can hide the reason an otherwise quiet map deserves a second look.

### Why one selected finding and three findings can coexist

![Findings shows a selected Port Scan and its supporting timeline.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/workspace-findings.jpg)

**3 · Findings.** Read the selected rule, time window and evidence before interpreting the label. The selected item is only one item. To check for a response, look for a recorded action and its outcome in the [incident timeline](https://github.com/bartytime4life/MEGALODON/blob/main/docs/incident-timeline.md).

![Network activity reports 1,594 packet records, three findings and 140 resource samples.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/workspace-reports.jpg)

**4 · Reports.** Check the report dates before comparing counts. A packet record, a finding and a resource sample are different units. The resource series here was generated for illustration. It cannot measure the cost of the software.

![The INTEL replay has 180 flows and three eligible hours.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/workspace-intel.jpg)

**5 · INTEL.** Use the replay window to ask when evidence was available. Only three hours qualify in this example. A seven-day display does not imply seven days of observation. The fixture creates flow summaries and map connections separately. Dividing them cannot establish packets per connection.

[Try the decision lab](decision-lab.md) · [Capture method and image inventory](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md#field-guide-edition) · [Review the measurements](https://github.com/bartytime4life/MEGALODON/blob/main/docs/performance-lab.md)

## The workspace today

**December 22 comparison.** The following screens preserve the earlier edition and its original revision.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-hud-mobile.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-hud-desktop.png" alt="The HUD with synthetic records. A globe shows six connections beside a local briefing that warns the network view may be incomplete." width="1200">
</picture>

| [Findings](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md) | [Reports](https://github.com/bartytime4life/MEGALODON/blob/main/docs/efficient-recording-reports.md) | [INTEL](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cve-records.md) |
| :--- | :--- | :--- |
| <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-findings.png" alt="Findings with a synthetic port scan selected, its investigation timeline and the rules-based Evidence assistant. Model analysis is paused." width="380"> | <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-reports.png" alt="A 24-hour local report with 1,630 synthetic packet records, three findings and activity bars." width="380"> | <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-intel.png" alt="INTEL Stories replaying a week of synthetic flow rows, with empty days marked by dashes." width="380"> |
| What was seen, when, and what is still missing. | A day of records, with coverage marked as limited. | A week of local evidence. A dash means no rows came back. |

Captured December 22 from source [`82c7c357`](https://github.com/bartytime4life/MEGALODON/commit/82c7c3579faecbb430df25a0cf163880384da08a). Every record is synthetic and the map locations are invented. A second run at `0a23b800`, the setup version until December 31, matched apart from times and synthetic counts. [How these were made](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md#december-22-workspace-captures) · [Desktop](https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-hud-desktop.png) · [Phone](https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-hud-mobile.png)

## Where did the sensor records stop?

In **Reports → Executive briefing → Sensor coverage gaps**, scan the bars from left to right. A column with three channels could contain one row from each or thousands. Expand the channel rows to see which ones contributed and how much they recorded.

**Start with the longest gap.** Compare its boundaries with collection and retention records. If a Zeek sampler appears quiet while Suricata flows continue, inspect its sample schedule before treating the difference as a fault. [How the 48 intervals work](https://github.com/bartytime4life/MEGALODON/blob/main/docs/efficient-recording-reports.md#compare-sensor-histories) · [Check background tools](https://github.com/bartytime4life/MEGALODON/blob/main/docs/background-tools.md)

**Reading the pictures** · Interface captures show the controls available on the recorded build. Synthetic data illustrates a workflow. A diagram explains relationships. For the source and date behind an image, use the [visual inventory](visual-assets.md).

**[Inside Intrusion Detection](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection)** · The illustration uses the station artwork from the application. Lines connect views. They do not trace a network path.

![The illustration uses the station artwork from the application. Lines connect views. They do not trace a network path.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/2026-12-16/stations.svg)

**Find the current map** · [The connection overview](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md) contains **Globe** and **Links**. Choose **Monitoring** for session details and unmapped records. Stored history has a separate rolling hour. The dated illustrations below may show earlier navigation.

**Explore Setup** · Open **Apps**, search for `Ubuntu package`, then expand a card to read its purpose and latest observation. [Follow the decision diagram](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md#read-the-controls) or [compare all setup routes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route).

## December 22 visual edition

The [visual inventory](visual-assets.md) covers 34 images. Part 2 of the December 22 edition adds the guardian diagram and extends the project timeline through December 22. The five workspace captures come from earlier the same day. The other diagrams keep their December 21 drawing. Eight historical captures and walkthrough files retain their original bytes. The coverage assessment still dates from December 17. The October 1 benchmark retains its original scope.

### From GitHub to the desktop

**GitHub setup commands** · [Linux desktop](https://github.com/bartytime4life/MEGALODON/blob/1960575b1f9c63058963f4c1d04b04b551baf8a7/README.md#linux-bash) · [Mac evaluation](https://github.com/bartytime4life/MEGALODON/blob/1960575b1f9c63058963f4c1d04b04b551baf8a7/README.md#macos-terminal) · [Windows evaluation](https://github.com/bartytime4life/MEGALODON/blob/1960575b1f9c63058963f4c1d04b04b551baf8a7/README.md#windows-powershell)

Each link opens a fixed revision of the guide. Review the source pin and prerequisites before running a command.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle-mobile.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle.gif" alt="Choose a shell, verify the revision, install or update the Linux desktop, and back up before removal." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle.png) and [narrow still](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle-mobile.png). One 4.8-second play, then a still. This is a source diagram, not a product capture or an executed update.

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

## Who decides a guardian request

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/ed23ce10227fe28475c73abdee9584e2c75d9efa/assets/docs/guardian-request-mobile.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/ed23ce10227fe28475c73abdee9584e2c75d9efa/assets/docs/guardian-request.png" alt="Four steps. An assistant asks for one listed action on a numbered target. MEGALODON checks it. You approve or deny it. Enforcement checks again, acts and keeps a way to undo." width="1200">
</picture>

An assistant may ask for one listed action. You approve or deny it. This diagram shows the rules, not a live request, and no agent or model has been accepted. [Guardian requests](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian.md) · [Authority limits](security-boundaries.md#who-decides-a-guardian-request)

## Compare the right totals

| View | What fills the bar | How to interpret it |
| --- | --- | --- |
| Traffic | Protocol share of records and bytes in the newest stored sample | A protocol can dominate volume even with few records. With zero total bytes, byte share is unavailable. |
| Intrusion Detection | Recorded severity in the filtered Findings page | Check the unreviewed and investigation counts alongside severity. A high label alone cannot establish an intrusion. |
| Programs on the network | Each program’s share of the socket counts shown | A large share measures socket counts. It says nothing about bandwidth or risk. |
| INTEL directory | Topic count divided by sources matching search and pin filters | Selecting a topic narrows the cards while retaining the comparison across topics. No matches leaves the percentage undefined. |
| Retained history | Each group’s share of its own page total, including groups outside the displayed list | Endpoint appearances, flow updates and represented packets use separate totals. Check the partial-page label before comparing periods. |

**Example** · In a synthetic page with 13 packets and two recorded endpoints per packet, one endpoint appears 13 times. Its share is 13 of 26 appearances (50%), even if only the 12 most frequent endpoints fit on screen.

## Follow a saved packet

![Traffic and Findings share a qualified saved packet. Return rechecks its identity, and Wireshark desktop opens the capture file.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/packet-review-workflow.png)

Choose **Open exact finding** in Traffic when a qualified match is available. In Findings, choose **Return to saved packet** to resume the same review. [Packet review guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md).

## The recorded investigation timeline

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/2262e1878853fbdce4cf05cd46f4873cc5ab3d3f/assets/docs/investigation-timeline-390.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/2262e1878853fbdce4cf05cd46f4873cc5ab3d3f/assets/docs/investigation-timeline-1440.png" alt="Findings timeline with a recorded finding, its linked packet and the latest returned packet. The recording reports drops and one skipped metadata row." width="573">
</picture>

In this December 6 synthetic capture, the selected finding, linked packet and latest returned packet each have a recorded time. Read the receipt below them for dropped packets and skipped metadata. The browser used synthetic records. The captured element is 573 × 432 pixels in the desktop viewport and 311 × 600 pixels in the narrow viewport. [Desktop capture](https://raw.githubusercontent.com/bartytime4life/MEGALODON/2262e1878853fbdce4cf05cd46f4873cc5ab3d3f/assets/docs/investigation-timeline-1440.png) · [Mobile capture](https://raw.githubusercontent.com/bartytime4life/MEGALODON/2262e1878853fbdce4cf05cd46f4873cc5ab3d3f/assets/docs/investigation-timeline-390.png) · [Original capture manifest and images](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/artifacts/16021015312).

## Coverage by function

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/5457ad6e303ec4c78a22bc2e44dc52219beb9636/assets/docs/cybersecurity-coverage-mobile.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/5457ad6e303ec4c78a22bc2e44dc52219beb9636/assets/docs/cybersecurity-coverage.png" alt="Coverage by cybersecurity function. Of 36 equally weighted outcomes, 16 are implemented, 16 partial or held, and 4 proposed." width="1200">
</picture>

ID-06 and RC-04 were updated on December 29. The other 34 outcomes keep their December 17 basis. Look up a cell by ID in the [evidence ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md), or read the [text table](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md#outcome-counts) for totals by function.

## From the first commit to today

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/ed23ce10227fe28475c73abdee9584e2c75d9efa/assets/docs/project-evolution-mobile.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/ed23ce10227fe28475c73abdee9584e2c75d9efa/assets/docs/project-evolution.png" alt="Commits per week on main from 6 September to 29 December 2026, 1,402 in total, with sixteen dated markers for when the corresponding guides first reached main." width="1200">
</picture>

Each bar is one week of commits on `main`. The numbered markers show when a guide for each area first arrived. The first and last bars are partial weeks. [December 8 snapshot](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-08.md#the-project-so-far) · [Weekly counts](https://github.com/bartytime4life/MEGALODON/blob/main/docs/project-evolution.tsv).

## Historical desktop and mobile walkthrough

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/b66b1d1458a1e1a564b4452f3ca46d4acc77374c/assets/docs/workspace-reel.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/b66b1d1458a1e1a564b4452f3ca46d4acc77374c/assets/docs/workspace-reel.gif" alt="Original historical synthetic desktop and mobile Findings views, with a finite editorial trace under finding, linked event, ingestion receipt and distinct-clock labels." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/b66b1d1458a1e1a564b4452f3ca46d4acc77374c/assets/docs/workspace-reel.png). One 4.8-second play, then a static view.
The screenshots are original PR #654 synthetic captures. Motion is editorial;
it does not depict a running current-head application or a new interaction.

**Choose a question:** [trace a finding](investigation-journeys.md#1-what-does-this-finding-actually-show),
[understand a connection](investigation-journeys.md#2-where-does-the-connection-picture-come-from),
or [review host changes](investigation-journeys.md#3-did-a-host-change-make-recovery-necessary-or-possible).
The [current source reading](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md)
separates this pass from the historical evidence below.

### Navigation added after those captures

At source [`418fa54`](https://github.com/bartytime4life/MEGALODON/commit/418fa54474f3f77d0758e94aab5735a516d8c43b),
the HUD's **Your next step** panel precedes tool inventory, metrics and the
atlas. It suggests a read-only destination from current observations while
keeping **Review findings**, **Explore connections** and **Open reports**
available. Sensor alert context opens in the connection lens; it is separate
from the saved Findings queue. **Refresh observations** reads status and
**Resume view** resumes display polling. Neither starts capture. At source
[`3c218ec`](https://github.com/bartytime4life/MEGALODON/commit/3c218ec1d2f9f33e4a47a5d6d5a130f0efc73368), **Defense overview** sits above that
panel: four cards that open PC protection, Live network, Findings and Local AI.
No capture on this page shows it.

Supporting-app tiles are closed under **Supporting apps · optional tools and
status details**; Start and its feedback remain visible. Setup groups controls
into **Overview**, **Traffic**, **Local AI**, **Apps**, **Storage** and **Advanced**.
IANA lookups remain under **Evidence → Reference Library**. AI is optional,
and **Local learning paused** stays distinct from saved reviews or a current
model response. [Operator navigation](operator-guide.md).

## Understand the signal. Inspect the evidence.

Deep blue surfaces, cyan highlights and restrained amber accents connect the
workspace to MEGALODON’s identity. Text labels carry meaning alongside color.
Progressive disclosure keeps source, timestamps, scope and uncertainty close
to the finding being reviewed.

## Actual interface, synthetic evidence

![Desktop synthetic Findings inspector: selected PORT_SCAN finding, linked event, ingestion-run receipt, three timestamps and metadata disclosure.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/395f5f311799743bdf443a69bbb0f0b16e573654/assets/docs/finding-inspector-desktop.png)

This is an **actual browser capture**, not a concept mockup. It shows synthetic
documentation addresses in the candidate tested for [PR #654](https://github.com/bartytime4life/MEGALODON/pull/654).
Candidate `424d957472ad121becec635171bc281bec2de995`; workflow run
[39180659477](https://github.com/bartytime4life/MEGALODON/actions/runs/39180659477).
The capture is historical evidence from that run, not a fresh run of this
documentation head or evidence that the installed host works.

| In the picture | Why it matters |
| --- | --- |
| Finding → metadata event → ingestion run | The reader can inspect the recorded chain instead of accepting a severity label alone |
| Event, detection and projection timestamps | A refreshed screen cannot make an old observation new |
| “Historical metadata” and “sensor activity unknown” | Stored evidence is distinct from a working live source |
| Metadata and provenance disclosure | The bounded record and its acquisition limits are inspectable |
| Return to finding | Investigation retains a way back to the selected result |

### The narrow view keeps the same questions

<img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/395f5f311799743bdf443a69bbb0f0b16e573654/assets/docs/finding-inspector-mobile.png" alt="Actual 390-pixel synthetic inspector capture, reflowed to show the finding and recorded evidence without a desktop table." width="390">

The same run captured a 390 × 1000 viewport. This demonstrates that candidate’s
rendered reflow, not native browser zoom or screen-reader acceptance.
Captures use documentation addresses and contain no live host records.
Exact hashes and capture details are in [the asset record](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md).

## Architecture, with authority kept separate

![Architecture illustration: bounded inputs feed a deterministic evidence core and local visual HUD; local advice and operator authority remain separate.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/wiki/evidence-architecture.png)

This image is an **architecture illustration**, not a screenshot. Bounded inputs
pass validation and fixed rules before private storage. Views read qualified
evidence. Optional local models explain bounded context; they do not authorize
host actions. Fixed operator workflows have separate checks and outcomes.

## Explore the network without inventing certainty

The local connection atlas presents recent accepted metadata at approximate IP
locations. Direction follows observed send/receive activity. Unmapped endpoints
remain in the text roster; arcs do not measure physical packet routes. Pause,
reduced motion, hidden views and stale data constrain animation.

Inspect [the atlas contract](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/live-connection-globe.md),
[implementation](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/megalodon/dashboard_globe.py) and
[UI tests](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/tests/test_dashboard_live_globe.py). These links identify
source and test assertions; their existence is not an exact-head test result.

## Give each kind of evidence its own place

| Surface | What the operator reads | What remains separate |
| --- | --- | --- |
| HUD | Guided next step, connection context, atlas, resources and retained history | Sensor alert context, admitted Findings, geography and collection completeness |
| Findings | Source-labelled saved findings and their evidence | Advice, raw sensor context, contextual reference hits and host observations |
| Setup / Sensors | Installed tools, configured scope and workflow status | Presence, health and admitted data |
| Host security | Lynis audit, AIDE changes and dated reference matches | Confirmed vulnerability, malware verdict or permission to act |
| Reports / Evidence | Local reports and bounded retained records | Missing intervals and incompatible packet/flow units |

See [host security](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/host-security.md),
[workspace behavior](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/visual-operations-defense.md), and
[the HTTP contract](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/dashboard-http-contract.md).

## Show the engineering cost alongside the win

![Historical synthetic benchmark: 98.1 percent fewer OS-written bytes with 10,000 records retained in both runs; history-query p95 increased from 4.21 to 27.06 milliseconds.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/wiki/recording-result.png)

This is a **historical benchmark illustration**, not a current health display.
Read the [measurement and tradeoff](engineering-case-studies.md#1-recording-efficiency-with-a-visible-tradeoff).
No production accuracy, SSD lifetime, live PC state, or independent certification
is claimed by these visuals.

[Quick start](quick-start.md) · [Case studies](engineering-case-studies.md) · [Evidence index](evidence-index.md)

## Animated technical explainers

These finite diagrams explain source behavior; none is a live health display.
Every label stays visible, motion stops after two brief plays, and each image
has a no-motion alternative. [Asset record](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md).

### Follow a recorded finding

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/b24c1d38e1d30b108a021a9ef1d78ef5afdd120c/assets/docs/finding-walkthrough.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/b24c1d38e1d30b108a021a9ef1d78ef5afdd120c/assets/docs/finding-walkthrough.gif" alt="Annotated historical synthetic still: finding, event, ingestion receipt and separate clocks. No live interaction." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/b24c1d38e1d30b108a021a9ef1d78ef5afdd120c/assets/docs/finding-walkthrough.png). Brief motion repeats twice and stops; all labels remain visible.

### Separate advice from authority

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/model-authority.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/model-authority.gif" alt="Rules-based Evidence assistant, general model analysis held at UNBOUND/HOLD, and separate operator authorization." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/model-authority.png). Brief motion repeats twice and stops; all labels remain visible.

### Separate changes from recoverability

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/recovery-evidence.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/recovery-evidence.gif" alt="Explanatory recovery view separates integrity observations and external evidence from unavailable host restoration." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/recovery-evidence.png). Brief motion repeats twice and stops; all labels remain visible.

[Technical contracts](technical-deep-dive.md) · [Practical applications](practical-applications.md)

## The signal path in motion

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/4e2912834eb0ff739e469d684182bd05e8530317/assets/docs/signal-path.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/4e2912834eb0ff739e469d684182bd05e8530317/assets/docs/signal-path.gif" alt="Explanatory direction of metadata through admission, fixed heuristics, private evidence and review; invalid input is refused and source authenticity remains separate." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/4e2912834eb0ff739e469d684182bd05e8530317/assets/docs/signal-path.png). Motion plays once for 4.8 seconds.
This is a technical schematic, not a traffic replay or throughput measurement.
Typed metadata enters bounded analysis, then retained evidence supports local
inspection. The default triggers shown are 100 SYN events in 10 seconds,
20 distinct candidate-probe ports in 5 seconds and DNS/UDP query-length metadata
at least 50. They are review heuristics, not calibrated attack probabilities.

The [asset record](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md)
provides source hashes, reproduction commands and original screenshot provenance.
The [October 27 validation record](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-10-27.md)
keeps local tests, hosted results and visual review separate.

[Visual assets and provenance](visual-assets.md).
