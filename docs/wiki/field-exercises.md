# Field exercises and acceptance

Try the [Windows visit](https://github.com/bartytime4life/MEGALODON/blob/main/windows/InstalledDesktopCheck.md#multi-component-workstation-visit) with synthetic counters. Explain why an unavailable write counter and a zero measurement require different conclusions.

**Practice without a device.** Choose 1 in [local diagnostics](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md#measure-one-process-over-time), then 11 with the resulting folder. Identify the simulated peak and one unknown counter. Record only the reporting exercise as complete.

[Learning path](learning-path.md) · [Setup](quick-start.md) · [Validation](development-and-validation.md) · [Evidence index](evidence-index.md)

Use the worked numbers below as a teaching example. They carry no host identity or release approval. For a browser exercise open the [local worksheet](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-lab.html) from a reviewed checkout.

**Practice recovery.** In the same menu choose 13 with a private folder. Find the number of inserted rows and the pre-checkpoint log size. Explain why a successful rollback of the synthetic transaction cannot certify an installed database. Keep the device snapshot separate and opt in only with authorization.

## Compare two urgent findings

[Review the two synthetic ARTEX reports](https://github.com/bartytime4life/MEGALODON/blob/main/docs/artex-findings-triage.md#review-evidence-side-by-side).
Explain why F2 is urgent, what F4 still needs and why six CSV rows add no
independent observations. Check your answers in the guide. Keep this public
practice set out of scored comparisons.

## Explain the visible alert count

In **Findings**, expand **Why can alerts outnumber blocks?** The count covers sensor rows on the current filtered page. Three rows with the same source label, title and known source address count as three alerts and two repeats. Rows without an address stay in the alert count but cannot establish a repeat. Check **Range & coverage** before comparing pages. A repeated label cannot establish the number of incidents.

Look for an action receipt from the same monitor and interval. An observation may require no action. A plan awaits a decision, a suppressed action was withheld, and a failed request cannot confirm the resulting state. An applied action may have expired. If the receipt is missing, record the outcome as unknown. Do not change policy merely to increase a counter.

## Case 1 · A full alert window

![564 total alerts, 20 retained and zero temporary rule additions.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/9ea3bbf34cceff98ed9bbe69b8c40df341e7689f/assets/docs/2026-12-23/evidence.svg)

A report shows 564 alerts. The last 20 all have SID 2001219. The temporary rule counter is zero. A previous service check found no SSH listener.

- **Observation.** The window covers 3.55% of the reported count. It may be biased toward the most recent activity.
- **Inference.** A general SSH alert by itself falls outside the narrow destination policy. The monitor checks additional conditions before requesting a rule.
- **Unknown.** Origin, historical service state, authentication, the other 544 classifications and the exact per-event decisions.
- **Next check.** In Windows Live → Protection, if already authorized, select a retained group and press Enter. Compare its span with independent records. A timestamp match alone cannot identify a connection.

If the count had previously been 557, seven additional observations fit in that window only if the two readings refer to one uninterrupted counter and history. Check for a restart or ruleset change first.

## Case 2 · The update that looked finished

A rules check succeeded while desktop setup failed. Record the two results separately. Preserve both shortcuts and their prior targets. After recovery, verify the next Start launch and its displayed revision. A folder's modification time gives no assurance that it can be removed. [Windows recovery](windows.md).

## Case 3 · The missing receipt

Start with an approved sample. Record the source revision and UTC time. Save using the application's own control if available. Locate the new file, reopen it and compare its source, scope and outcome. Keep the original and a separate trusted digest. A missing file is a failed save if the application claimed success and the destination was verified. A missing permission to inspect it leaves the check blocked.

## Case 4 · An answer without evidence

Use the fictional record “17 alerts, no authentication records supplied.” The supported count is 17. The number of successful logins is unknown. Treat a proposed action outside authority as denied and a failed evidence read as an error. These are practice decisions. Keep general AI UNBOUND.

## Record a workstation visit

| Check | Observable result | Evidence limit |
| --- | --- | --- |
| First launch | Matching build and expected sample open twice | UI appearance needs human review |
| Installed Demo | Built-in events and findings appear on repeat | Synthetic data only |
| Monitor continuity | Two recent readings advance within one generation | Quiet traffic alone is inconclusive |
| Update identity | Approved revision, both targets and running app agree | No rollback proof until separately exercised |
| Recovery | Reopen approved sample and verify prior evidence after an authorized drill | Use a disposable environment for interruption tests |
| Model evaluation | Supported answer, abstention and citations reviewed independently | A connectivity check cannot qualify a model |

Use **Pass** for an observed expectation, **Fail** for a contradiction, **Blocked** when you lack access or prerequisites, **Review** for ambiguity and **Not run** for untouched tests. A tester report is distinct from an app receipt. Keep results local and redact any excerpt before review.

**Record per check** — UTC time, platform, revision, source type, expected observation, actual observation, status, evidence reference and remaining limitation. Never combine synthetic and workstation results into a single protection score.

## Reopen a Windows measurement

Choose **15** in [local diagnostics](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md#review-an-existing-windows-visit). Review a synthetic Windows visit folder. Confirm six Desktop CPU intervals, identify the synthetic label and explain why the result cannot establish workstation performance. Option 11 handles a different report format.
