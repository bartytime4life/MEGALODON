# Proactive local assistant

## What the HUD can do now

Open **Live network**. The assistant checks the existing local readings automatically while this view is visible and unpaused. There is nothing to start for each check. **Auto-updating** refers to the dashboard, not to recording or AI. The time beside it is the last accepted observation in UTC. If a refresh fails, the dashboard retries on its normal schedule. **Refresh observations** is a shortcut during recovery. A deliberate pause still requires **Resume view**.

Read the headline and follow the highlighted link. For a different concern, select its tile. The bars show up to 12 distinct readings, oldest to newest. They show categories, not event counts, risk scores or elapsed time. Short bars mean no flag for that check, taller bars mean review, and the tallest mark a budget at or over its limit. Stripes mean unknown. Empty slots are unused. A repeated timestamp does not add a bar. A conflicting reading clears that strip; a mode switch or a break in the visible session clears them all.

**Follow-ups** tracks areas you have not reviewed. **What changed** counts unseen updates, not issues. Open **Why this recommendation?** for the latest change, the evidence, questions, the session briefing and more review links. None of these sections needs to be open for the checks to update.

- **Sensor coverage:** a recent admitted import is not complete coverage. A reported gap, uncertain intake, missing or stale admission time is a reason to review the existing Sensor coverage panel.
- **Sensor labels:** counts the distinct returned `(source, signature, observed_at)` labels in the bounded live window, not attacks or the saved Findings count. Absence of labels does not establish safety.
- **Evidence budget:** displays a review cue when the accepted operations snapshot reports usage at least 90% of the configured evidence budget, at/over the budget, or when usage cannot be established. The 90% threshold is a display cue, not a retention threshold or evidence of disk exhaustion. It does not change storage or delete evidence.

The briefing clears current values on pause, hidden workspace, failed refresh or expired snapshot. The existing guidance links remain the next step. The display sends **no new requests**, adds no timers, does not interrogate a model, and never executes a tool. It is not a background notification service and does not monitor while the HUD is closed. It is available while general Local AI is held. Historical records can still be examined separately through their existing authorized views.

## Reading the traffic chart

On **Live network**, the twelve columns are five-second bucket starts ending
with the snapshot's bucket. The last one can still be filling. The default is
the latest largest total in this strip, not a risk rating. Switch between
**Bytes** (received, sent and unknown direction) and **Packets** (one count).
When the source is connection summaries these are update deltas, not arrival
times or interface rates. A striped gap means no usable reading; a measured
zero shows **0**. The comparison never jumps across a gap.

Select a column to hold this chart. Use Left/Right or Home/End to move,
and **Follow peak** or Escape to return to the latest available window.
This holds only the display, not collection. A recording-mode change clears
the selection. The original two-direction plot is under **Traffic pulse**.

Under **Investigate → AI command center**, the dated network view is the last
snapshot from Live network, not a background refresh. **Daily briefing**
opens Reports; after displaying a report, the shortcut shows its dates and
totals, even for a non-daily selection. These views are calculated locally.
The dashboard does not generate a report, call Qwen, grant model access or
start new collection when opening this panel.

## Executive briefing

Under **Why this recommendation?**, the executive briefing separates the last change from current conditions. A recommendation never triggers a response action.

- **Last change** shows the latest change in review status with its UTC time, not the time of the most recent refresh. A new view starts with a baseline. A quiet history does not mean the current view has no warnings.
- **Also review** lists other current concerns, in priority order, without repeating the lead. It disappears if nothing else needs review. Marking an earlier change seen does not remove a current concern.
- **Still unknown** states what the current observations cannot establish. The follow-up questions provide more detail.

For example, if two labels appear while the evidence budget fills, the lead points to the connections and **Also review** keeps the budget visible. If the labels leave the window, the link switches to storage history. The last change records their disappearance, not a resolution. The unseen count stays with **What changed**.

A missing or unusable budget reading is never counted as zero or described as a full disk. With observed activity and no higher-priority concern, the lead asks you to review storage history. While waiting for activity, the missing reading stays secondary. The briefing clears when current observations are no longer available. It adds no separate announcements, model requests, background polling or stored summaries.

## Read the change, not every refresh

The lead link prioritizes capture problems, then returned labels, then a budget at or above 90%, then a reported coverage gap or unverified active summary source. The three links below it let you inspect simultaneous issues without waiting for the lead to change. The budget tile rounds down to a whole percentage and distinguishes at limit, over budget and not measured. The circular gauge appears when a measured budget is the lead, caps at 100% and never shows missing data as zero.

**What changed** groups changes from a single snapshot together and keeps the last five in this visible session, newest first. For example, when a label appears while storage reaches its budget, both changes are shown. When the label leaves the window, the assistant reports that fact, not a resolution. Only category changes count: two labels becoming three updates the count without creating another interruption. This is not a record of individual events.

### When the assistant speaks up

The first snapshot is a silent baseline, even if a warning is already visible. After that, an explicit capture failure joins the three checks in **What changed** and the review count. A permission failure says “Recording needs permission. New activity may be missing.” An idle capture or an unrelated capture failure while viewing connection summaries does not trigger that warning. Returning to running does not fill an earlier gap.

A polite screen-reader update can occur at most once per 30 seconds in a continuous view. The visible lead and history update immediately. During the quiet period the HUD remembers only **which areas changed**, not a queue of old messages. On the next distinct, fresh snapshot at or after the deadline it combines only pending issues that still apply. A label that left the window is omitted. A budget falling from full to nearly full stays visible without a new interruption. Marking an update seen does not mute the live region.

For example, a budget crosses 90% at second 2 and reaches its limit at second 4. The limit appears immediately. If it still applies at second 32, the screen reader gets one update about the limit, not another history entry. If usage dropped below 90% first, there is no delayed warning.

No separate timer, model call, voice synthesis or OS notification is involved. Pause, hidden view, failed or stale data, a snapshot clock reversal or a gap over ten seconds resets both the comparison and pending notices. Only the next valid snapshot establishes the new baseline. History stays in page memory, with no raw sensor labels, addresses, or stored browsing data.

## Ask about the lead recommendation

Open **Why this recommendation?** and choose **Why this first?**, **What supports it?** or **What’s still unknown?**. These are fixed, rules-based questions, not free-form chat. The answer and review link follow the current lead on each valid refresh. Select the same question again to close it. A failed or expired observation clears the answer rather than reusing the last explanation.

For example, if reported usage is 92 MiB against a 100 MiB budget, **What supports it?** explains the 8 MiB remaining within that budget. If two sensor labels then appear, the same question explains the label count instead, and the link changes to connection context. The budget warning remains visible. No model or extra data request is involved.

Open **What changed** and choose **Mark seen** beside a particular update. **Seen · undo** reverses the reminder. Each update groups the changes from one snapshot, so the unseen count is a count of updates, not alerts or unresolved incidents. A later recurrence after recovery starts unseen. Marking a change seen does not silence announcements, clear a warning, mark a finding resolved, or write a receipt. Acknowledgements expire with their history entries and are never saved across sessions.

## Session briefing

Inside **Why this recommendation?**, **Session briefing** appears after a tracked change, or when a warning has appeared on every reading for at least 30 seconds. The paragraph describes one pattern, what the readings cannot prove and, when appropriate, one other current concern. Its link opens the evidence for the paragraph. Expand **Review changes by area** for the other patterns. A past return is not necessarily an active warning.

The summary prioritizes a current recording failure, visible labels, a high evidence budget, then coverage warnings. Without an active warning it can explain a missing reading or the latest category change. When a warning has eased, its historical review link can differ from the dashboard’s current recommendation. Neither link performs an action.

Suppose the evidence budget was reached, dropped below 90%, then rose to 94%. The briefing says the 90% warning returned once and usage is now below the limit. It does not claim that files were deleted, infer free disk space or declare a fix. The comparison uses fixed wording, normalized categories and the current view’s timestamps, not generated text or a model. If two readings at the same timestamp disagree about categories or mode, the narrative clears until a fresh reading. Only the conflicting categories restart their comparisons; changing recording mode resets all four.

For example, consider the share of the configured evidence budget used:

| Readings | What the briefing can say |
| --- | --- |
| 92% → 96% → 100% | The budget was reached. This is still one warning, not three. |
| 100% → 93% | Back under budget, but still above the 90% reminder threshold. |
| 93% → 70% → 94% | The warning returned once. This says nothing about why usage changed or how much disk space remains. |
| 94% → unavailable → 70% → 94% | The new value is known, but the gap breaks comparison. No return is added across it. |

A return needs a warning, an observed non-warning state, then another warning. For recording that means failed → running → failed. For labels it means present → absent → present, **not** the same event or actor returning. A recent import after a gap is not proof of continuous coverage. A warning already present at the baseline counts as the start of a run. Repeated snapshots with the same time do not advance it.

The summary keeps four small records in page memory, not an event list. Earlier confirmed returns survive the five-entry history limit and **Mark seen**. Counts stop at 100 and display as **100+**. Unknown data breaks the affected comparison without erasing earlier counts. Pausing, leaving the view, failed or expired snapshots, a backward timestamp, a gap over ten seconds or a switch between packet and summary modes starts a new session briefing. This summary adds no timers, live announcements, requests, model calls, persistent history or automatic actions.

### Follow-ups: what still needs a look?

Open **Follow-ups** to see which areas you have not reviewed in this continuous view. An observed recording failure, visible sensor labels, a budget warning or a reported coverage gap opens one row per area, even on the first reading. The time is when the view first saw the warning or last reopened the row, not when an incident began. The sentence beside it describes the latest reading. Links open the existing review panels, not a saved copy of the earlier reading.

For example, if usage reaches 92%, choose **Mark reviewed**. At 96% the row stays reviewed. At 100% it reopens because the budget has been reached. At 70% that follow-up stays on the list even if you have not looked yet. At 94% it says **Warning returned**. No amount of unchanged polling adds more rows. A higher label count by itself is not another follow-up; the list tracks categories, not individual findings.

- **Mark seen** applies to one history update. **Mark reviewed** applies to one follow-up and can be undone. Neither hides a warning, changes its priority, silences an announcement or certifies a fix.
- If a warning becomes unreadable, its row reopens to flag that uncertainty. A warning directly after an unknown reading opens for review without claiming a return. Unknown readings by themselves do not create follow-ups.
- The list survives eviction from the five-update history but shares the session briefing’s reset rules. A conflicting timestamp drops the affected comparison. There is no saved review record, background watcher, model request or new notification channel.

## Model roles — proposed, not accepted

Ollama's installed tags and profile aliases are inventory, not model acceptance. A smaller model may suffice for routine documentation help; a longer context profile can be useful for large approved documentation passages; a larger model is optional, and needs evidence of incremental value before adoption. Use independently pinned artifacts and actual provider measurements, not model marketing names or file sizes. The following are example owner-created profiles, not required downloads or default model selections:

| Example local model | Proposed role | Qualification focus |
| --- | --- | --- |
| `qwen-local-fast:16k` (Qwen3 8B) | Short plain-language product help, concise approved-document explanations | Exact source support, abstention, latency, format validity |
| `qwen-local-long:32k` (Qwen3 8B) | Larger approved-document sets | Actual allocated context, first/last passage recall, truncation, source fidelity |
| `qwen-local-deep:16k` (Qwen4) | Optional independent second reading of difficult documentation | Incremental correctness relative to the small model, response completeness, memory and latency limits |
| `qwen3-embedding:0.6b` | Proposed local retrieval of approved reference documentation only | Held-out retrieval accuracy, source IDs, version-specific index, bounded context; no generative authority |
| Other local models | Compare when a specific measured gap justifies them | Same role-specific criteria; no automatic fallback or substitution |

The two Qwen3 profiles may share underlying weights, but their configuration and manifest identities are separate. A tag can be replaced; a passing benchmark does not attest loaded-byte identity. Embedding results are similarity hints, not proof of relevance or truth; index changes require a separately reviewed migration. The deeper profile is not automatically more correct. No role uses raw security logs, private host data, tools or an autonomous action path under this proposal.

## Acceptance sequence — PREPARATION_ONLY / UNBOUND / HOLD

1. Use existing explicit Setup inventory and fixed READY diagnostic, separately from operational acceptance.
2. Collect and review actual artifact/component and provider identity plus source/license and native containment evidence in the existing [acceptance workbench](local-model-acceptance-workbench.md). Each model and profile needs its own role-specific review.
3. Compare candidate explanations on independent synthetic product-help cases and approved documentation using the [first assignment](local-ai-first-value.md). Track unsupported claims, correct abstention, source support, readability, response completion, and measured end-to-end latency. An embedding pilot would use an independent approved-document retrieval evaluation; similarity alone is insufficient.
4. Preserve the deterministic briefing as the fallback. Only after the required review, signed evaluation, owner acceptance and reviewed admission implementation may a separate proposal consider model-rendered plain-language explanations. A future candidate must receive only approved bounded material; it must never create, rank or suppress evidence, authorize actions, request tools, or substitute a model when the selected candidate is unavailable.

The current [runtime fence](qwen-runtime-unbound.md) and Stage 0 remain unchanged. This feature is not a binding mechanism, model router, scheduled inference, escalation pathway, or deployment permission. If a model fails or is held, the existing facts and rules-based briefing remain available. The current implementation adds no model calls and claims no accepted model quality.
