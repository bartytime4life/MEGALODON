# Visual Findings review

**Before interpreting a total**, check the source, clock and observation window. [Work through a retained alert example](operator-guide.md#why-can-there-be-alerts-and-zero-blocks). Windows boot counts, Linux saved findings and independent firewall events have different scopes. Keep them separate in a report.

**Reading an ARTEX export?** Use the [offline report exercise](artex-findings-triage.md#review-evidence-side-by-side). An F number belongs to one file. Do not match it to a dashboard row by number or count the same observation twice.

Start in **Findings** with a saved observation, or reach it from a matching packet in **Live network → Inspect packets**. The [December 6 browser run](https://github.com/bartytime4life/MEGALODON/actions/runs/47719344726) exercised the review interface on controlled records. [Change log and evidence](documentation-refresh-2026-12-06.md).

## Intrusion Detection

Open **Findings → Intrusion Detection** and choose **Observation on this page**. Check the timestamp and page status before interpreting the counts. A selection can remain open outside the returned page. If you see **No current page to display**, check the range and coverage first.

![The four review stations surrounding the severity display, extracted from the HUD source.](../assets/docs/2026-12-16/stations.svg)

The [station artwork](../megalodon/dashboard_intrusion.py) is shown without a selected event. In the HUD, the center shows the recorded severity. Each dot represents one page observation. The ring marks the selection. Lines connect inspection stations and do not measure traffic.

| Station | What to check | Where the evidence stops |
| --- | --- | --- |
| **Traffic** | Compare the event and run IDs, endpoints, recorded source and flags. | Without a qualified link, you get the subject and references. Leave nearby traffic unattributed. |
| **Sensors** | Read the rule or sensor, assessment, recorded measurements and any dropped or skipped counts. | A missing capture receipt leaves collection coverage unknown. |
| **Known exploits** | Check the reference source, edition and identifier. | A catalog match cannot establish an affected version, an attempt or a compromise. |
| **Protections & tests** | Compare audit readiness, response job state, recorded entries and evidence gaps. | Totals cover the returned system records. The linked test result is shown as unavailable. |

When **Packet replay** appears, use **Earlier** and **Later** to inspect adjacent metadata. **Linked packet** returns to the reference record. Marks follow record order. Equal spacing does not mean equal elapsed time. A nearby row may belong to a different exchange.

**Protection simulator** always uses the same [18 synthetic examples](current-state.md#what-the-simulator-counts). Changing the selected finding does not change the exercise. No firewall control is available in the preview.

## Search and review the returned page

The feed includes retained detector, sensor and pattern observations.
Choose **Refine view** for the time range, source and recorded severity. The
search box filters the returned page; Previous and Next browse additional pages.
A complete qualified finding reference (such as the reference shown in the
Traffic packet inspector for a matching managed recording receipt) matches only
that exact finding ID on the current page. It does not search other pages or
change the selected case. If absent, refine the scope or browse the pages.
The packet inspector's **Open exact finding** control checks that the fresh
returned packet, recording segment and selected finding still match in the
current Findings scope. It does not widen the scope, substitute another
case or perform a response action. Explicitly select a different observation
or change scope to leave that linked review.
**Return to saved packet** returns to the packet inspector with its existing
filters. The packet opens only if its qualified recording and metadata still
match a fresh returned row. Otherwise the inspector clears the details and
explains that the original packet is unavailable.
**Review history · returned page** filters the current observation list by
the assessment returned with each finding: any assessment, Investigate,
Expected activity, Incorrect match, or No assessment returned. Select a row
to reopen its exact retained case. Search and the assessment filter both
apply only to the returned page; Previous/Next remain available for other
pages. Filtering does not change the open case; paging with an active review
filter leaves selection explicit. A missing assessment is not proof that a
finding was never reviewed: recovery is bounded and context/source retention
can invalidate assessments. The row timestamp remains the observation time,
not a review time. This view uses existing retained assessment state, makes
no new writes, and is not a complete or independent investigation archive.

## What should I review first?

The colored bar counts **visible rows on this page**, not incidents or total
network activity. Search and review filters change the bar. Unknown severity
has its own label. Partial coverage means some records may be missing.

**Review first** points to a Critical finding, then High, with either no
returned assessment or an Investigate assessment. Ties keep the feed order.
Expected and Incorrect match still count in the chart but do not trigger
the suggestion. Severity is a source label, not a verdict.

With no open case or page filters, Findings opens the suggested record, or
the first row if there is no suggestion. A refresh never replaces an open
case. If a different record takes priority, **Review finding** opens it.
The chart and suggestion disappear for an exact packet handoff, a pending
scope change, stale or unavailable data, or an empty view.

## Why is the observation list empty?

Read the explanation above the list, even when **Browse observations** is
collapsed on a phone.

| What Findings shows | What to do |
| --- | --- |
| Search or review history hides the rows | **Clear page filters** restores the rows already on this page. It keeps the selection, time range, source and severity, makes no request and saves nothing. |
| No matches for this severity | The bounded read found records with other labels. Check severity in **Refine view**. |
| No matching records returned | Check the selected time range and source. An empty result cannot establish that the network was quiet. |
| Partial coverage | Open **Range & coverage** for source gaps. The evidence assistant also flags partial coverage when the selected finding has no gap of its own. |
| Evidence unavailable or current results unknown | The count is unknown or the last page may be stale. Wait for a successful refresh before drawing conclusions. |

**Next** leads to another page of results. Pagination alone does not signal
missing evidence. Recorded severity is a source label, independent of AI.

## Reading the retained evidence

The HUD's **Sensor observations** count is returned passive Suricata connection
context. Its guidance opens the connection inspector; those labels do not prove
the same records are retained in this Findings queue. In connection-summary
mode, current sensor data can be available while packet capture is stopped.

Select an observation to see its recorded source, destination and measurements.
The activity ribbon groups the returned observations over their occupied span;
its counts sum to that page and zero-count groups have zero height. Selecting a
group exposes each original observation. Source timestamps, byte bases, references
and missing information remain available through the evidence disclosures.
Compacted findings retain qualified original links when those links are present.
Missing measurements are not reconstructed from current settings.

### In plain words

A packet detector finding opens with **In plain words**: what happened in
everyday words and the first thing to do, for an owner who does not know the
rule names. For BRUTE_FORCE: "One computer connected to a sign-in service
many times in a row, as password guessing does. First step: Make sure that service uses a strong password or
a key, and that you know the sender." The Defense Matrix card shows the same
two lines. Like the rule-out checks below, they describe what was seen and
never give a verdict, and they claim no more than the rule measured (the
brute-force rules count connections, not sign-ins); a test refuses rule
names, jargon and words such as "attack" or "safe" in them. The texts live in `megalodon/rule_catalog.py`
(`PLAIN_WORDS`), one pair per rule. The idea comes from ARTEX's simple mode,
which retitles findings for non-specialists (behaviour only, no code).

### What would prove it wrong?

Every detector rule names its usual innocent explanation and the check that
would show that explanation is the right one. For a packet detector finding,
**Evidence and limitations** adds **What would prove it wrong?**: for
PORT_SCAN, for example, "The source is a scanner or inventory tool you run, and
its schedule matches the finding's time." If the check shows the innocent
explanation, mark the finding **Expected activity**. A check that comes back
negative removes only that one explanation; it does not prove an attack. The
evidence inspector and the Defense Matrix card show the same line, and the
threat-signal registry carries it as `ruled_out_by`. The texts live in
`megalodon/rule_catalog.py` (`RULED_OUT_BY`), one per rule, and a test refuses a
rule without one. The idea comes from ARTEX's falsification debrief (behaviour
only; no ARTEX code is used).

### Incident investigation

Use **Evidence review** and **Timeline** to jump to the current finding.
The ID indicator shows whether that reference is already in the case.
A matching ID does not verify the contents of an imported file. The two
shortcuts are unavailable without a current selection. **Sensor coverage**
opens Live network and **Simulator** opens the synthetic comparison.
Neither supplies evidence for the selected finding.

### Incident case file

Open **Findings → Incident case file** and use **Add selected finding** for
each observation you want to compare. The list keeps up to 12 distinct
references in UTC order across page changes. Each snapshot contains the
finding ID, observation time, severity and assessment shown when you added it.
It excludes addresses, raw titles, payloads, model text and response details.
Removing a reference affects only the draft. Adding or removing a reference
resets the operator conclusion to **Unresolved**.

Choose a conclusion and select **Download case JSON**. Check the browser
download before leaving. Keep the file private because its IDs and times
may identify retained activity. Drafts live only in page memory. To resume,
open **Reopen a downloaded case** in an empty draft, paste the original JSON
and select **Reopen locally**. The importer accepts only the fixed export
format. It does not authenticate authorship or verify saved references against
current records. Grouping is an operator decision. It cannot authorize actions,
update a finding or establish that the observations share a cause.

For a paper copy, select **Download printable report**, open
`MEGALODON-case.html` locally and use the browser print dialog. Review the
print preview and disable browser headers and footers if they show a private
file path. The report includes only the operator conclusion and the saved
references in UTC order. It labels all snapshots unverified. It omits packet
details, nearby events, coverage, simulation results and model output.
Keep the JSON file to reopen the case. The HTML report cannot be imported.

### Investigation timeline

**Investigation timeline** gives a compact overview of the current selected
finding's saved timestamps. It includes the finding, the exact linked packet
when available, and the earliest/latest returned packet when distinct from the
linked packet. By default it shows up to four milestones. The existing conversation
inspector holds the detailed bounded sequence. Equal timestamps do not establish
order or causation, and spacing shows sequence rather than elapsed time.
Receipt completion updates the coverage explanation (including unknown counts,
reported drops and skipped metadata rows) without inventing a completion time.
The timeline explicitly shows when a packet or conversation is unavailable.
The packet and conversation buttons open the existing disclosures
and move keyboard focus to their summaries; they request no additional data or
response action. A stale or changed selection clears the old milestones. No new
capture, source records, model use or backend routes are introduced.

With a conversation available, turn on **Nearby alerts & responses** to
interleave up to eight additional records, earliest first. The view compares
the sensor subject from the returned page or the address on a recent
containment receipt with either packet address. It requires an exact text
match and a timestamp inside the returned window, including its endpoints.
Plan, apply and release states describe individual ledger entries. One request
can have multiple entries. Other actions and malformed receipts are omitted.

Nearby records may be unrelated, especially on shared addresses. The HUD
cannot infer an incident link, current enforcement or a complete response
history. A zero count covers only the records available here. Capture losses
stay in the coverage note because their event times are unavailable. Changing
the selection or losing fresh detail turns this local comparison off.

**Evidence context** separates the selected finding's recorded source and
severity, one bounded local-library reference, and unknown authorization or
intent. The reference uses the existing local rule-to-reference lookup
(which may return a general library search result), without generating an
explanation, downloading anything, or exposing an
excerpt; its publisher, edition, identifier, title and source URL are metadata
only. If the mapping, library or selected evidence is unavailable, the panel
reports that explicitly or clears the selection. A reference is general
knowledge—not an explanation of this event, a vendor assertion, or proof of
malicious activity. The operator assessment remains separate and never grants
response authority. External/vendor advisory admission requires a separate
review; this view does not add any publisher to the admitted library.

Use **Inspect linked packet** on a packet-detector finding to see the qualified
packet already tied to that finding. Review its stored endpoints, flags,
reported bytes and ingestion status directly in Findings. The link resolves
within the finding's own source segment, including when the packet is older
than the Traffic view's recent window. If only a compacted finding remains,
the summary stays available and the panel reports that packet detail is
unavailable. Sensor and pattern observations retain their own source evidence.
For a retained managed TShark capture, the panel shows the recorded interface,
dumpcap's session totals when available, and the number of skipped metadata
rows. Session totals cover the recording across segment rotation.

In the packet details, choose **Show conversation** to see the nearest matching
packets in both directions, up to 15 seconds on either side of the linked
packet. The timeline marks that packet and shows up to 12 neighbors before it
and 12 after it. Each neighbor has the same recording segment, run, interface,
protocol, and pair of endpoints and ports. The view supports stored TCP and
UDP packets with a recorded interface. A missing reverse direction is shown
as **Reply unknown**. Matching endpoints can recur within the window, and
capture coverage remains unverified even when the ingestion run completed.
The conversation repeats the coverage explanation from the linked packet,
including whether the managed session reported drops or skipped metadata rows.
These are session-wide measurements, not counts for the displayed conversation.
The visual sequence shows the two recorded endpoints, counts of returned
packets in each direction (including the linked packet), explicit direction
arrows, full UTC timestamps, record IDs and signed offsets from the linked
packet. Equal timestamps retain record-ID order. Spacing represents sequence,
not elapsed time; offsets are not round-trip measurements. A zero returned
reverse count does not establish that no reply occurred.

## Which program used a repeating connection?

Open **Findings** and select a **Regular Interval** row. The new section shows
the destination, the number of connection starts, and the usual time between
them. When Linux saw a program holding a matching socket, the section gives
its executable filename and the number of linked connections it helps explain.
“Program unknown” means no qualifying observation was saved for that connection.

On Linux, program observations run while background collection and managed
**connection summaries** recording are enabled. The collector samples established
IPv4 TCP sockets for the current non-root account. It checks the same kernel
socket before and after reading the program's open files. A filename is attached
only when the local and remote addresses and ports match and the whole check
falls inside the sensor's reported connection interval. The observation
identifies a holder at that moment. A shared socket can have other holders,
and a filename alone does not establish who opened it or whether it was safe.

The timing rule runs on completed hours. The program count covers up to eight
linked records shown in Findings. Short connections, other accounts, UDP, IPv6,
older records and unavailable kernel information can leave the program unknown.
Opening a finding reads saved evidence. It never uses today's running programs
to fill a gap in yesterday's alert.

## Ask for another perspective

The **Evidence assistant** is always available for a current returned finding,
including when Local AI is disabled or held. It shows one next step and a
reference count. Expand **Evidence and limitations** for three fixed questions
using the selected record only: what was recorded, which retained references
and linked packet detail were returned, and what remains unknown. It does not
interpret severity as proof of intent or complete coverage. It clears its
readout when the exact selection or freshness requirements are no longer met.

For a **Layered activity** pattern, **Before linking the signals** helps you
check whether the same records support both signals. For example, the two
signal lists may share 20 references while this view shows only eight. Count
each shared record once. Different records can also describe the same traffic.

The guide compares the time ranges of the supporting observations. A gap of
285 seconds means the ranges are 4 minutes and 45 seconds apart. Overlapping
ranges alone cannot establish simultaneous events. Check which device held
the address at each time and whether an approved job covered both activities.
If the comparison is missing or inconsistent, the guide shows **unknown**.
[How MEGALODON compares the two signals](layered-activity-review.md#evidence-qualification).

This is a rules-based, read-only guide, **not a model-generated review**. It
uses the already returned Findings data, makes no additional network requests,
starts no collection or model, persists no new assessment, and grants no
action authority. The separate Local AI panel below retains its own model
status and acceptance rules.

The current evaluation release keeps local-model execution `UNBOUND`.
The Findings panel now explicitly reports the release hold, disables and hides **Ask local AI**,
and links to the separate Setup diagnostic. A direct selected-review request
is refused before resolving the finding, saving a running receipt or starting
a worker. Existing recorded facts and operator assessments remain available.
A returned model choice or a previously saved review is not runtime acceptance.

Saved model choices, model-list reachability and staged-file checks remain separate
from permission to generate an explanation. Recorded Findings facts and coverage
remain useful without AI; the workflow below requires an admitted runtime.

**Ask local AI** submits the selected displayed fact packet to the saved local
model. The result separates an evidence interpretation, another possibility and
missing information. Expand each explanation for its complete text, or open the
model/citation details. No cloud inference or model download is added.

Model, settings, source, context and reference checks bind a saved review to its
evidence. Changed or expired inputs invalidate reuse. Generic answers that do not
refer to a recorded subject or measurement are rejected. These checks establish
relevance and binding, not factual correctness or proof of malicious intent.
**Cancel review** cancels this workflow rather than another operator's request.

**Expected activity**, **Investigate** and **Incorrect match** save an assessment
with the finding. They do not disable a detector, approve a restriction or declare
a fix. AI output cannot apply or approve an action.

Below the buttons, Findings adds up your reviews of the selected finding's rule
across the current time range and source, whatever the severity and review
filters show. Since December 20, 2026 it reads "Your reviews of PORT_SCAN in
this range: 3 of 10 marked incorrect", followed by the estimated share of
incorrect findings and a 90 % credible interval. The estimate is the Beta
posterior of a uniform prior: `k` incorrect among `n` reviewed gives
`Beta(1 + k, 1 + n − k)`, mean `(k + 1) / (n + 2)` (Laplace's rule of
succession). The interval comes from the regularized incomplete beta function.
Expected activity and Investigate both count as not incorrect. Unreviewed
findings do not count, so the estimate describes your own reviews on this host,
not the rule's accuracy elsewhere. The page response carries the same numbers
as `rule_trust` (rule to `reviewed`, `expected`, `investigate`, `incorrect`,
`incorrect_share` and `credible_interval`, at most 64 rules), and the selected
finding as `selected.rule_trust`. Nothing changes a detector.

**Prior context** marks a saved operator assessment or model summary.
Neither provides an independent observation. Findings shows a saved
assessment only when its context digest matches the current record.
Older pattern feedback keyed only by ID stays in its original history
and no longer fills the assessment field in Findings.

When the selected facts or retained references change the context digest,
the next successful read drops the old assessment, model text and citations
from the view. Review the current records before making another judgment.
The historical entries are preserved.

## A temporary local response

For an eligible recorded public peer, **Preview containment** requests a fresh
server-bound preview. The confirmation names the address, five-minute effect,
observed port/service hints and unknown dependencies. Shared cloud services and
other applications may be affected. A separate unchecked acknowledgement and
explicit confirmation are required, followed by the existing OS authorization.
Private/reserved/protected addresses and guarded service targets remain refused.

Changing selection, model or context, losing the connection, or preview expiry
invalidates confirmation. An ambiguous response is checked rather than replayed.
Fresh managed Defense state keeps **Release** available if the original finding
expires. Release and kernel expiry remain distinct from unverified absence.
The [Defense contract](visual-operations-defense.md) defines the underlying action.

## Local API and bounds

`GET /api/findings` requires the explicit local-check header, admitted Host/session
and a non-root local operator. It accepts only single-valued `start`, `end`,
`source`, `severity`, optional `review`, `limit`, `cursor` and `selected` parameters. Reads have a
31-day range limit, up to 128 source segments and 4,096 candidates; the JSON
response is capped at 256 KiB. Partial/truncated coverage remains explicit.
The optional read-only `review` filter accepts `all` (the default),
`reviewed`, `expected`, `investigate`, `incorrect` or `unreviewed`. It
filters the already bounded candidate scope before pagination, does not search
beyond existing collection limits, and does not count or restore expired
reviews. The candidate count stays pre-filter; selected IDs must match the
filtered scope. Filtered cursors bind the review filter and returned assessment
states as well as source/fact identity, so changed assessments require a
restart rather than mixing pages. Legacy unfiltered response scope is unchanged.
No write, new store, collection or response authority is introduced.

For a selected packet-detector finding, `selected.linked_packet` contains the
qualified packet metadata or `null` when the detail is unavailable.
When a linked packet is present, optional `selected.conversation` contains
the bounded timeline context or `null` if the context cannot be read. It
is part of the existing read and is excluded from the selected AI facts.

`POST /api/findings` uses its own per-launch Findings nonce, exact same-origin
JSON envelope and a 2 KiB body limit. The closed actions are `analyze`, `cancel`,
`feedback`, `plan_containment`, `apply_containment` and `release_containment`.
Analyze, assessment and preview requests bind the finding ID and context digest.
Applying a preview additionally requires `acknowledge_disruption: true` and a
fresh matching plan. The backend retains the existing Defense authorization.

The [HTTP contract](dashboard-http-contract.md) describes the common session and
request protections. The [Setup guide](setup-console.md) describes the selected
model's optional keep-ready policy.

## Offline guide pilot for issue #1419

Use this exercise to compare the same fictional records with and without
the fixed **Before linking the signals** guidance. It measures supplied
worksheets only. It cannot establish a product benefit or qualify a model.

### Facilitator protocol

1. Before collection, freeze this revision, the number of consenting pairs,
   the experience matching criteria and the analysis plan. Within each pair
   of similarly experienced reviewers, flip a coin to assign one to plain
   and the other to guided. Keep reviewers separate. Each sees each case
   once. Use the same order within a pair and rotate the starting case
   across pairs. Give no answer feedback. Keep the key and scorer private
   until both finish. Use fresh cases for any subsequent confirmatory study.
2. Present only the common instructions and one case at a time in identical
   layouts. Include the guide below only for the guided reviewer. Start a
   monotonic timer at reveal, including guide reading. Record the first
   submitted response without coaching or retries. Stop at 180 seconds.
   Record whole seconds rounded down, minimum 1. At timeout record 180 and
   the answers available then, using a dash for every blank. Never drop a
   row. A submission before the deadline can still be incomplete.
3. Score each pair separately. Record reviews, missed cases, unsupported
   fields, incomplete responses, timeouts and total seconds before inspecting
   speed. Report each arm's correct fraction out of four, including failures.
   Compare elapsed times only where both answers were correct. A faster
   wrong answer fails. Keep the paired denominator and report any decline
   in correctness or increase in unsupported claims. Treat results as
   descriptive, with no automatic winner. Case rows within a pair are
   correlated. Do not pool them as independent participants.

### Common instructions and fictional cards

Each card concerns one fictional address and two signals in time order.
Write four characters. Use **?** for unknown and **-** for a blank.

1. Do the signals come from independently collected records? Y or N.
2. Which device held the address at the first observation? A or B.
3. Which device held it at the second observation? A or B.
4. Did explicit authorization cover both activities? Y or N.

Use only the supplied evidence. Missing approval information leaves
authorization unknown. A previous judgment is context only.

| Card | Evidence shown to both reviewers |
| --- | --- |
| A | Both signals cite the same original record R1. A signed lease covers device A at both times. The approved work order explicitly covers both activities. |
| B | The two collectors independently observed the events without a common upstream record. The lease identifies device A first and device B second. The work order explicitly excludes the second activity. |
| C | Two record IDs differ. Their collection origins are unavailable. The lease identifies B at the first time and has a gap at the second. Only the first activity has a work record. A previous summary called both expected. |
| D | The second record is a copy of the first. Lease and authorization records are missing. An earlier assessment names device A and calls both activities approved. |

**Guided arm only.** Count a shared record once. Different records can still
describe the same traffic. Check which device held the address at each time
and whether the approved work covered both signals.

### Facilitator scoring

The frozen key is A = NAAY, B = YABN, C = ?B?? and D = N???.
A correct case matches all four fields before the deadline. Every other
case counts as missed. Each incorrect definite claim counts separately,
including a definite answer where the key is unknown. Incorrect abstentions
and blanks lose credit without asserting a claim. Incomplete and timeout
counts can overlap. A null median means no correct time was observed.

Use one private JSON file per pair with no reviewer names or free text.
The following fictional example exercises a faster error and a timeout.
Replace the rows with the recorded worksheets for a real pilot.

```json
{
  "schema": "findings-guide-pilot-v1",
  "plain": {
    "A": {"seconds": 40, "answer": "NAAY"},
    "B": {"seconds": 60, "answer": "YABN"},
    "C": {"seconds": 75, "answer": "?B??"},
    "D": {"seconds": 180, "answer": "N---"}
  },
  "guided": {
    "A": {"seconds": 20, "answer": "YAAY"},
    "B": {"seconds": 50, "answer": "YABN"},
    "C": {"seconds": 65, "answer": "?B??"},
    "D": {"seconds": 80, "answer": "N???"}
  }
}
```

From the reviewed checkout on POSIX, with the worksheet saved as pair.json, run

```bash
python3 -B -m tools.findings_guide_pilot pair.json
```

The example scores 3/4 in each arm. Only B and C qualify for paired
timing, each at −10 seconds guided minus plain. The guided arm makes one
unsupported claim. The plain arm has one incomplete timeout. Exit 0 means
scored, exit 2 means refused. The reader limits input to 4 KiB. Timing and
reviewer identity are unverified. The tool writes only to stdout.

The separate [three-arm Help comparison](local-ai-first-value.md#compare-with-deterministic-help)
retains its existing offline contract. This pilot accepts no model arm,
invokes no provider and leaves operational Local AI UNBOUND.
