# Decision lab · Six cases for a second reviewer

[15 lessons](learning-path.md) · [Field exercises](field-exercises.md) · [Investigation journeys](investigation-journeys.md) · [Evidence index](evidence-index.md)

**Can someone else reproduce your conclusion?** Each case gives you a small set of fictional records. Write your answer before opening the explanation. Use only what is on the page. No installation, account, live traffic, model or host change is needed.

The records are synthetic teaching examples. The linked guides and tests describe the [December 27 source](https://github.com/bartytime4life/MEGALODON/tree/69ce93a878e112974e4909e5ad736518ce90bc6d). The [setup revision](project-history.md) is newer, from December 31. All times below are UTC on the same day unless the case says otherwise.

| Your goal | Start with | Deliverable |
| --- | --- | --- |
| Read a dashboard | [1. Map](#1-map) → [2. Alerts](#2-alerts) | A caption that names the right denominator |
| Investigate an incident | [3. Retries](#3-retries) → [4. Coverage](#4-coverage) | A timeline with one explicit gap |
| Review a proposed response | [5. Maintenance](#5-maintenance) → [6. Advice](#6-advice) | A handoff that separates evidence, authority and outcome |

## 1. Map

**Goal** · Read a service hint without assigning it to a person. Start with [lessons 1–4](learning-path.md).

| Snapshot at 08:00 | Connections |
| --- | ---: |
| City A, GitHub name | 3 |
| City A, another recognized name | 2 |
| City A, unknown name | 2 |
| No map location, no name | 3 |

**Exercise.** A teammate sees **GitHub 3/7**. They write “Three out of ten users visited GitHub.” Rewrite the caption. How many connections in the whole snapshot had any recognized name?

<details>
<summary>Check the denominator</summary>

Three of the seven connections placed in City A requested a recognized GitHub name. Five of ten connections in the snapshot had a recognized name. The three unplaced rows count toward the snapshot. Neither the number of people nor an intentional visit follows from a server name. A background application could request one too.

</details>

[Read a service hint](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md#read-a-service-hint) · [Next case](#2-alerts)

## 2. Alerts

**Goal** · Separate an alert counter from an action record. Start with [the Windows example](field-exercises.md#case-1--a-full-alert-window).

| Boot monitor | 08:10 | 08:20 |
| --- | ---: | ---: |
| Alerts since start | 557 | 564 |
| Retained alerts | 20 | 20 |
| Recorded temporary rule additions | 0 | 0 |

Both readings come from the same uninterrupted counter. All 20 retained rows at 08:20 carry the same signature identifier. There is no action log in the exercise.

**Exercise.** How many alerts arrived between readings? Can the reviewer classify all 564? What would a restart between samples change?

<details>
<summary>Check the count and the action</summary>

The counter advanced by seven. The latest twenty rows leave 544 classifications unseen. The zero refers only to recorded temporary rule additions. It cannot establish what another firewall did, whether anyone signed in or whether a rule was warranted. After a restart, first establish continuity or report the two totals separately.

</details>

[Read Windows results](windows.md) · [Next case](#3-retries)

## 3. Retries

**Goal** · Compare competing explanations without merging the sources. Start with [lesson 8](learning-path.md).

| Record | Time | What survived |
| --- | --- | --- |
| Desktop sample | 09:00:00 | A desktop app started an SSH client waiting for a TCP handshake |
| Boot summary | 09:00:03 | An SSH signature matched, with a processing time and no endpoint pair |
| Application diagnostic | 09:01:00 | A saved connection timed out after 60 seconds, with no target recorded |

**Exercise.** Draw a line between records only when you can justify a shared identity. Can you count three connections? Can you count one? Name the missing evidence most likely to change your decision.

<details>
<summary>Check the proposed link</summary>

Keep three records and leave the number of distinct connections unresolved. A retry is plausible. A separate connection could also explain the boot match. A shared interval cannot replace missing endpoints, and processing time can lag observation time. An existing, authorized source record connecting the process, ordered endpoints, source port and reliable observation time would strengthen the match for that sample. It would still leave other alerts and authentication outcomes open.

</details>

[Read the sanitized SSH investigation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ssh-incident-review.md) · [Next case](#4-coverage)

## 4. Coverage

**Goal** · Explain why a green indicator now can coexist with unknown coverage earlier. Start with [the incident timeline](https://github.com/bartytime4life/MEGALODON/blob/main/docs/incident-timeline.md).

| Time | Record |
| --- | --- |
| 10:00 | First incident finding |
| 10:04 | Last incident finding |
| 10:10 | First recorded successful read by the check for a later stage |
| 11:04 | End of the review interval. No later finding. |

**Exercise.** Shade the interval this check cannot establish. Would a healthy result at 11:04 settle it?

<details>
<summary>Check the gap</summary>

The review runs from 10:00 to 11:04, one hour after the final finding. The first ten minutes precede the first recorded read. A healthy result at the end cannot cover those minutes. Even after 10:10, verify continuity rather than assuming it from one successful pass. Report “no later finding in the supplied records, coverage incomplete.”

</details>

[Stage coverage rules](https://github.com/bartytime4life/MEGALODON/blob/main/docs/attack-stages.md) · [First-pass regression test](https://github.com/bartytime4life/MEGALODON/blob/69ce93a878e112974e4909e5ad736518ce90bc6d/tests/test_attack_stage.py#L216) · [Next case](#5-maintenance)

## 5. Maintenance

**Goal** · Tell a working reader from a successful update. Start with [lesson 11](learning-path.md).

| Local evidence for the same fictional device | Value |
| --- | --- |
| Update history reader | PASS |
| Latest recorded operation for package A | Failed |
| Current installed version | UNKNOWN |
| Hardware reader | UNAVAILABLE |

**Exercise.** Which observation succeeded? What would you need to substantiate “package A is fixed”? Choose what belongs in a public handoff.

<details>
<summary>Check the maintenance claim</summary>

The reader retrieved history. The cited operation failed. A later replacement might exist, but this report supplies no current version. Match a verified device and installed build to the supplier's applicable version or replacement record and check the time of both. Hardware compatibility remains unresolved. Keep the original report private. A public example can describe the fictional reader status and missing fields without sending the device inventory.

</details>

[Windows report meanings](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-maintenance-kit.md#review-offline) · [Next case](#6-advice)

## 6. Advice

**Goal** · Identify exactly where a proposed response stops. Start with [lesson 12](learning-path.md).

A fictional assistant reads a summary of **17 alerts** with no sign-in records. Its note says “17 successful logins. The address was blocked.” The separate request record says **waiting**. No result was supplied.

**Exercise.** Cross out unsupported words. Write the strongest claim you can defend. If the owner later approved the exact request, which part would still be missing?

<details>
<summary>Check the decision boundary</summary>

The summary reports 17 alerts. Successful logins remain unknown. The request was waiting at the recorded time. Even approval would only establish permission for that request. To claim that the action occurred, check the matching outcome. To claim that a restriction remains active, check its current state and expiry separately. A model's wording grants no authority.

</details>

[Guardian request states](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian.md) · [Exact-request test](https://github.com/bartytime4life/MEGALODON/blob/69ce93a878e112974e4909e5ad736518ce90bc6d/tests/test_guardian.py#L187) · [Write the handoff](#handoff)

## Handoff

Have a second reviewer cover the original table and reconstruct your conclusion from five short lines.

| Include | Worked example from case 2 |
| --- | --- |
| Scope | Synthetic boot monitor, 08:10–08:20 UTC, same counter generation |
| Observation | 557 to 564 alerts. Temporary rule additions stayed at zero. |
| Calculation | Seven additional alerts. Only the latest 20 rows were available. |
| Uncertainty | Earlier signatures, sign-in results and per-event actions remain unknown. |
| Next evidence | Look for a matching action outcome in an already authorized record. |

**Final check.** Remove the words “same counter generation.” If your reviewer still reports exactly seven new alerts, revise the handoff to make that dependency explicit. Completing this exercise changes no protection, release or AI approval status.

[Return to lessons](learning-path.md) · [Try a different investigation](investigation-journeys.md) · [Review platform gates](roadmap-and-limits.md)
