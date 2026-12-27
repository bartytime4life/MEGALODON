# Advanced practice · What can this record prove?

[Choose a route](learning-path.md) · [Six shorter cases](decision-lab.md) · [Technical guide](technical-deep-dive.md) · [Engineering studies](engineering-case-studies.md)

These five paper exercises use invented observations. Nothing needs to be installed, captured, restored or sent. Use the question at the start of each exercise as your report title. Write down **a conclusion, the evidence that supports it and a limit** before opening the answer. The implementation links refer to [the source used for these exercises](https://github.com/bartytime4life/MEGALODON/tree/a4fa661f33ae201f599558220e61e7e81708e8c5).

## 1. How long did detection take?

**Beginner · After lessons 1–4.** Learn to distinguish timestamps that look independent but came from the same clock.

| Field in the exercise | UTC |
| --- | --- |
| Event observation | 14:02:00 |
| Core finding, `detected_at` | 14:02:00 |
| Dashboard view generated | 14:05:00 |

A reviewer says the detector took zero seconds and the dashboard took three minutes. Which durations are measurable?

<details>
<summary>Compare the clocks</summary>

The displayed values differ by three minutes between observation and view generation. Neither processing duration is known. The [core detector](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/megalodon/detector.py) assigns the event's observation time to the finding. That assignment also happens during replay. A later view can show earlier evidence.

**Check your reasoning.** Would refreshing the page make the observation newer? No. To measure processing time, use separate start and finish readings around the same operation on a monotonic clock.

</details>

## 2. Can two monitors be reconciled?

**Operator · After lessons 5–8.** Determine whether two summaries contain enough fields to identify the same occurrence.

A boot summary has two entries for one signature at the same processing second and severity. Desktop inspection has two eligible rows for that signature and one ordered pair of addresses, with revisions 20 and 21. Sketch the groups you would expect in the desktop review. Can you mark either boot entry as a duplicate?

```mermaid
flowchart TD
    A[Boot summary] --> B[Processing second, signature, severity]
    C[Eligible desktop rows] --> D[Ordered addresses and revision]
    B --> E{Shared event identity?}
    D --> E
    E -->|Missing here| F[Keep the counts separate]
```

<details>
<summary>Compare the retained fields</summary>

Expect two desktop groups because the revisions differ. The [boot history](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/windows/Boot-Monitor.ps1) omits revision and endpoints. [Desktop inspection](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/windows/megalodon_windows/inspection.py) keeps revision alongside eligible rows in that session. Neither boot row can be matched uniquely.

**Check your reasoning.** What if both counts advance together? That supports possible overlap. The [paired-history test](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/windows/tests/test_inspection.py) shows how different peers can produce the same boot summary. Report each count with its own window.

</details>

## 3. What survives a failed write?

**Developer · After lessons 13–14.** Identify when the stored count can change. Start with 120 committed records. Three new observations are pending in one batch. The transaction fails and rolls back. No other writer exists. How many records should an independent reader find?

```mermaid
flowchart TD
    A[120 committed, 3 pending] --> B{Store transaction}
    B -->|Commit succeeds| C[123 stored]
    B -->|Rollback confirmed| D[120 stored]
    B -->|Outcome unavailable| E[Reconcile before counting]
```

<details>
<summary>Follow the transaction</summary>

The expected count is 120 after confirmed rollback. The [buffered recorder](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/megalodon/buffered_recording.py) uses provisional detector state while collecting a batch. Its [failure tests](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/tests/test_buffered_recording.py) check both the store and detector state.

**Check your reasoning.** If the process disappears before you get a result, can you assume rollback? No. Check the retained records and run evidence. A missed acknowledgement alone does not establish the outcome.

</details>

## 4. Which recovery claim is supported?

**Developer or operator · After lessons 10 and 15.** Separate a database test from recovery of a computer.

A synthetic receipt describes a successful SQLite restore to a new destination. The source and destination identities differ. Integrity checks passed. Another page shows an earlier host change report. Choose the claim you could sign.

1. The exercise recovered a database into a separate file.
2. The workstation is back in its former state.
3. The restored copy includes observations made after the backup.

<details>
<summary>Check the object that was recovered</summary>

Only claim 1 follows. The [SQLite workflow](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/megalodon/sqlite_recovery_workflow.py) validates a specific artifact. The [runtime checks](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/tests/test_sqlite_recovery_runtime.py) include successful recovery, refusal of in-place restoration and rejection of an altered artifact. The host report cannot extend that snapshot's coverage.

**Check your reasoning.** What would a newer observation require? A separate retained source covering that later period. Keep [host recovery evidence](technical-deep-dive.md#recovery-evidence-without-a-restore-engine) separate.

</details>

## 5. Why did one share change pass and another fail?

**Researcher · After lesson 14.** Compare samples using their denominators. A protocol previously accounted for 25% of observations. In two separate teaching cases it now accounts for 9 of 20 and 45 of 100. Calculate each percentage-point change. Is that enough to predict the outcome?

<details>
<summary>Work through the two denominators</summary>

Both new shares are 45%, up 20 percentage points. For the score comparison, let `p` be the learned share, `N` the new total and `k` the new protocol count. The implementation requires `(k − Np)² > 10.83 × Np × (1 − p)` in addition to the change threshold.

| Sample | Left side | Right side, rounded | Score comparison |
| --- | ---: | ---: | --- |
| 9 of 20 | 16 | 40.61 | Fails |
| 45 of 100 | 400 | 203.06 | Passes |

The [comparison tests](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/tests/test_pattern_comparison_math.py) include both cases. The [pattern engine](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/megalodon/security_patterns.py) also checks label count and applies a false discovery rate cutoff across the hour's share comparisons. These controls address different questions.

**Check your reasoning.** Does a passing comparison establish malicious activity? No. A planned workload change could also change the share. Check the time window and compatible history before suggesting a cause.

</details>

## Handoff

Give a second reviewer your conclusion without the answer key. Ask which missing observation would change it. A useful answer names an exact field, time range or test result. If the evidence cannot distinguish two explanations, keep both open.

[Return to the instructor notes](learning-path.md#instructor-notes) · [Next exercise](field-exercises.md)
