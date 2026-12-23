# Learn MEGALODON in 15 steps

[Quick start](quick-start.md) · [Practice cases](field-exercises.md) · [Windows](windows.md) · [Operator Guide](operator-guide.md)

Use a reviewed sample, pencil and paper, or the [offline worksheet source](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-lab.html). Each lesson ends with a question you can answer without running a scan, changing a service or connecting a model. Record anything missing as unknown.

## 1–4 · Read a connection

1. **Map the system.** Draw the path from an observation to a finding to an operator decision. Which component supplies the observation? Which component can enforce a decision? [Trace the evidence path](technical-deep-dive.md#the-evidence-path).
2. **Read host health.** Separate a service being present, a service running and a recent result. What does an enabled firewall profile leave unresolved about a historical event?
3. **Follow TCP.** A request, an acknowledged connection and an authenticated application session represent separate milestones. Which would an SSH-related alert alone establish? None of those outcomes can be reconstructed from a signature ID alone.
4. **Read packet metadata.** Distinguish counts, protocol and time from content. If a sensor reports zero capture drops, can you conclude that a firewall allowed every packet? No. They measure different things.

## 5–8 · Investigate a finding

5. **Firewall direction.** A reply to a connection your app started differs from an unsolicited inbound request. Check the direction and scope of a rule before associating it with an event.
6. **Detection and prevention.** Explain how a sensor can report a match while a separate containment policy takes no action. [Work through the alert example](field-exercises.md#case-1--a-full-alert-window).
7. **Suricata.** SID identifies a signature. A revision identifies its version. Severity helps prioritize review. In the Windows recent list, time, SID and severity survive. What version information is missing?
8. **Correlate evidence.** Write two explanations for recurring observations, such as an authorized retry or unwanted activity. Identify what could distinguish them. Matching timestamps alone are insufficient. [Follow a finding](investigation-journeys.md).

## 9–12 · Make a defensible decision

9. **Incident response.** Record scope, urgency and evidence. A changing count calls for review. Independent evidence of ongoing harm calls for an authorized response under the incident plan. Practice on paper.
10. **Forensics.** Keep originals separate from working copies. Compare file sizes and digests against an independent reference. Mark missing records. A matching digest establishes consistency with that reference. [Try the receipt exercise](field-exercises.md).
11. **Intelligence.** Match a supplier notice to a local product, version and observation date. CVE identifies a published issue. Known exploitation elsewhere cannot establish a local incident. Distinguish saved import, local export and external transmission. [Review integrations](integrations-and-qwen.md).
12. **Local AI.** Ask for the retained count, then ask who logged in. The second answer requires evidence absent from the summary. Record the source for each supported answer. A runtime responding does not lift the analysis hold.

## 13–15 · Test the product

13. **Software engineering.** Draw the candidate update stages. Mark where download, validation, activation and successful relaunch can each fail. Where is the previous copy kept? [Compare Windows results](windows.md).
14. **Controlled validation.** Separate the installed detector running a fixture from a live counter advancing. Record blocked checks and failed attempts. Estimating false positives needs independent labels and a defined denominator. [Use the test worksheet](field-exercises.md).
15. **Platform handoff.** Repeat the same sample on each supported evaluation route. Record the exact source, runtime, mode and outcome on each host. Keep the Mac and Windows core checks separate from native desktop acceptance. [Review the remaining gates](roadmap-and-limits.md).

## Completion check

Can you give a second reviewer one supported claim, the artifact that supports it, one competing explanation and one unanswered question? Training completion leaves independent review, platform acceptance and release HOLD unchanged.
