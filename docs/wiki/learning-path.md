# Learn MEGALODON in 15 steps

![Learning academy](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/lab.svg)

[Quick start](quick-start.md) · [Practice cases](field-exercises.md) · [Windows](windows.md) · [Operator Guide](operator-guide.md)

Use a reviewed sample, pencil and paper, or the [offline worksheet source](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-lab.html). Each lesson ends with a question you can answer without running a scan, changing a service or connecting a model. Record anything missing as unknown.

## Choose your route

| Role | Sequence | What to hand in |
| --- | --- | --- |
| Beginner | Lessons 1–4 → [read a connection map](decision-lab.md#1-map) → [compare clocks](advanced-practice.md#1-how-long-did-detection-take) | Annotate a finding with its source time and one unknown. |
| Operator | Lessons 5–12 → [compare two monitors](advanced-practice.md#2-can-two-monitors-be-reconciled) → [interpret a restore receipt](advanced-practice.md#4-which-recovery-claim-is-supported) | Write a short incident note with separate source counts and a recovery limit. |
| Developer | Lessons 13–15 → [predict a rollback](advanced-practice.md#3-what-survives-a-failed-write) → [check the recovered object](advanced-practice.md#4-which-recovery-claim-is-supported) | Specify a success case, a failure case and the stored result for each. |
| Researcher | Lessons 8, 11, 12 and 14 → [compare sample sizes](advanced-practice.md#5-why-did-one-share-change-pass-and-another-fail) → [evaluate an explanation](decision-lab.md#6-advice) | Show the arithmetic and give one competing explanation that fits the same evidence. |

The [advanced exercises](advanced-practice.md) include worked answers. If you are trying to solve a specific problem, use the shorter routes below.

### By immediate task

| Starting point | Practice | Check your work |
| --- | --- | --- |
| I am new to networks | Lessons 1–4. Sketch a connection and identify what was measured. | [Read a map label](decision-lab.md#1-map) |
| I have an alert | Lessons 5–8. Separate a match, a response and a session. | [Compare counts](decision-lab.md#2-alerts) · [Test a retry explanation](decision-lab.md#3-retries) |
| I need to brief someone | Lessons 9–12. Write one conclusion with its evidence limit. | [Find a coverage gap](decision-lab.md#4-coverage) · [Review a package](decision-lab.md#5-maintenance) · [Check advice](decision-lab.md#6-advice) |
| I maintain the software | Lessons 13–15. State what would disprove a successful result. | [Workstation checklist](field-exercises.md#record-a-workstation-visit) |

**Vocabulary for the first pass.** DNS helps resolve names to addresses. A port is a numbered endpoint for a transport such as TCP or UDP. A port number alone cannot identify a person or establish which application exchanged data. A sensor observes activity. A detector applies a rule to observations. A finding records why something deserves review.

## 1–4 · Read a connection

1. **Map the system.** Draw the path from an observation to a finding to an operator decision. Which component supplies the observation? Which component can enforce a decision? [Trace the evidence path](technical-deep-dive.md#the-evidence-path).
2. **Read host health.** Separate a service being present, a service running and a recent result. What does an enabled firewall profile leave unresolved about a historical event?
3. **Follow TCP.** A request, an acknowledged connection and an authenticated application session represent separate milestones. Which would an SSH-related alert alone establish? None of those outcomes can be reconstructed from a signature ID alone.
4. **Read packet metadata.** Distinguish counts, protocol and time from content. If a sensor reports zero capture drops, can you conclude that a firewall allowed every packet? No. They measure different things.

## 5–8 · Investigate a finding

5. **Firewall direction.** A reply to a connection your app started differs from an unsolicited inbound request. Check the direction and scope of a rule before associating it with an event.
6. **Detection and prevention.** Explain how a sensor can report a match while a separate containment policy takes no action. [Work through the alert example](field-exercises.md#case-1--a-full-alert-window).
7. **Suricata.** SID identifies a signature. A revision identifies its version. Severity helps prioritize review. The Windows boot monitor keeps processing time, SID and severity for up to 20 recent alerts. Which signature field is missing, and where else might it appear?
8. **Correlate evidence.** Write two explanations for recurring observations, such as an authorized retry or unwanted activity. Identify what could distinguish them. Matching timestamps alone are insufficient. [Follow a finding](investigation-journeys.md).

## 9–12 · Make a defensible decision

9. **Incident response.** Record scope, urgency and evidence. A changing count calls for review. Independent evidence of ongoing harm calls for an authorized response under the incident plan. Practice on paper.
10. **Forensics.** Keep originals separate from working copies. Compare file sizes and digests against an independent reference. Mark missing records. A matching digest establishes consistency with that reference. [Try the receipt exercise](field-exercises.md).
11. **Intelligence.** Match a supplier notice to a local product, version and observation date. CVE identifies a published issue. Known exploitation elsewhere cannot establish a local incident. Distinguish saved import, local export and external transmission. [Review integrations](integrations-and-qwen.md).
12. **Local AI.** On paper, compare two questions. How many alerts were retained? Who logged in? The second answer requires evidence absent from the summary. Record the source for each supported answer. A runtime responding does not lift the analysis hold.

## 13–15 · Test the product

13. **Software engineering.** Draw the candidate update stages. Mark where download, validation, activation and successful relaunch can each fail. Where is the previous copy kept? [Compare Windows results](windows.md).
14. **Controlled validation.** Separate the installed detector running a fixture from a live counter advancing. Record blocked checks and failed attempts. Estimating false positives needs independent labels and a defined denominator. [Use the test worksheet](field-exercises.md).
15. **Platform handoff.** Repeat the same sample on each supported evaluation route. Record the exact source, runtime, mode and outcome on each host. Keep the Mac and Windows core checks separate from native desktop acceptance. [Review the remaining gates](roadmap-and-limits.md).

## Instructor notes

<details>
<summary>Lessons 1–4 · What can one record establish?</summary>

1. Name the sensor, rule, reviewer and separately authorized response component. Keep the viewer outside the enforcement step.
2. A current profile cannot reconstruct which rule was active during a prior observation.
3. A signature alone gives no handshake or sign-in result. A waiting TCP client may never connect.
4. A capture drop counter concerns collection. Look for a separate firewall outcome before describing a block.

</details>

<details>
<summary>Lessons 5–8 · Can you explain the alert without overcounting?</summary>

5. Identify the initiating side and the direction to which the rule applies. Otherwise leave direction unresolved.
6. A detection can meet its rule criteria while a separate response policy has no eligible target.
7. The boot summary omits the signature revision. Eligible desktop SSH review rows can include it. A matching identifier across two dates leaves rule changes possible. [Compare the two records](advanced-practice.md#2-can-two-monitors-be-reconciled).
8. One program could retry, or unrelated connections could trigger the same signature. Compare process, ordered endpoints and trustworthy times within a known scope.

</details>

<details>
<summary>Lessons 9–12 · Which assertion would you remove?</summary>

9. Remove claims of harm supported only by a rising counter. Keep the time range, source, uncertainty and authorized escalation route.
10. A matching digest alone cannot establish who created a file or whether the file is safe.
11. A notice without applicable local inventory leaves the device's status unresolved.
12. A count supports a count. Without authentication evidence, abstain from naming a user.

</details>

<details>
<summary>Lessons 13–15 · What would invalidate a pass?</summary>

13. An old shortcut can launch a different copy after setup succeeds. Record each target and the actual running revision. Leave the previous location unknown until verified.
14. An unlabeled sample cannot establish false-positive rates. Keep blocked trials and failed trials separate.
15. A matching synthetic result on two platforms leaves each native launch, upgrade and recovery path to be verified independently.

</details>

## Completion check

Can you give a second reviewer one supported claim, the artifact that supports it, one competing explanation and one unanswered question? Training completion leaves independent review, platform acceptance and release HOLD unchanged.
