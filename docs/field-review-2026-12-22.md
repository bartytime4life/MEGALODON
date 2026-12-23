# December 22 field guide and open work

[Windows walkthrough](windows-field-guide.md) · [Issue data](field-review-2026-12-22.tsv) · [Live milestones](https://github.com/bartytime4life/MEGALODON/milestones) · [Previous change log](documentation-refresh-2026-12-22-part-2.md)

## Which revision am I using?

| Reference | What it tells you |
| --- | --- |
| [0a23b800](https://github.com/bartytime4life/MEGALODON/tree/0a23b800bffc484f646acb30cefed652ba1e1716) | README setup pin. The [CI run](https://github.com/bartytime4life/MEGALODON/actions/runs/51133874070) passed. Record the actual revision if you installed another checkout. |
| [d1ccd0d](https://github.com/bartytime4life/MEGALODON/tree/d1ccd0d65f235342df1ac86b6b17872edcd2e5ed) | Source reviewed here. [#1699](https://github.com/bartytime4life/MEGALODON/pull/1699) refreshed setup, images, documentation and command help. At this cutoff GitHub history contained 1,314 commits and Git tracked 315 Markdown files. The earlier [evolution series](project-evolution.tsv) ends one commit earlier. |
| 0.2.0 | A package version shared by multiple revisions. GitHub listed zero tags and zero releases at review time. [Release notes](release-notes-v0.2.0.md) explain the outstanding decisions. |
| Local Windows extension | A separate prototype added app staging to the rule button on one installation. A checkout at either revision above contains the rules-only button. [Delivery checklist](https://github.com/bartytime4life/MEGALODON/issues/1701). |

## What changed for operators

| Workflow | What to try or inspect | Where the evidence stops |
| --- | --- | --- |
| [Windows monitor](../windows/WINDOWS-MONITOR.md) | Compare the last successful check with the feed publication time. Open a repeated alert with Enter to inspect the retained times. | [#1691](https://github.com/bartytime4life/MEGALODON/pull/1691) covers manual refresh. [#1697](https://github.com/bartytime4life/MEGALODON/pull/1697) groups the latest 20 records. The count can omit earlier activity. |
| [Windows recovery](windows-field-guide.md#recovery-and-removal) | Keep the previous working target while checking a replacement. | [#1696](https://github.com/bartytime4life/MEGALODON/pull/1696) reopens a working Demo after incomplete staging. A native installer rollback still needs a recorded run. |
| [Mac and Windows setup](source-evaluation-setup.md) | Save the JSON for the exact review you performed. Redo the check after changing the software. | [#1692](https://github.com/bartytime4life/MEGALODON/pull/1692) exposes the receipt text and clears old previews. Manual answers leave actual installation status unknown. |
| [Guardian](guardian.md) and [intake](guardian-connection.md) | Follow one request through target selection, owner review, expiry and undo. | [#1695](https://github.com/bartytime4life/MEGALODON/pull/1695) and [#1698](https://github.com/bartytime4life/MEGALODON/pull/1698) cover rehearsal and a test client on one machine. A second machine, real agent and NOCA remain unverified. |
| [File checks](malware-check.md) | Record the folders selected, engine availability and second check of each match. | An incomplete scan leaves gaps. Review and policy-controlled response are separate decisions. |
| [Models](qwen-446-owner-decision-packet.md) | Read the missing evidence groups before interpreting a diagnostic. | Refused calls and replacement tests in [#1693](https://github.com/bartytime4life/MEGALODON/pull/1693) and [#1694](https://github.com/bartytime4life/MEGALODON/pull/1694) leave general AI **UNBOUND**. |

## Six milestones

![Open issues by milestone. M02 two, M03 one, M04 three, M05 two, M06 four and M07 one.](../assets/docs/2026-12-22/open-work.svg)

Snapshot after [#1701](https://github.com/bartytime4life/MEGALODON/issues/1701) opened on December 22. Counts use open **issues** assigned to each milestone, excluding pull requests. The [tab-separated file](field-review-2026-12-22.tsv) has one row per issue. Work size varies, so these counts cannot measure completion. The [coverage assessment](cybersecurity-coverage.md) retains its own dated evidence.

### [M02 · Detection quality](https://github.com/bartytime4life/MEGALODON/milestone/2)

- [#445](https://github.com/bartytime4life/MEGALODON/issues/445) Keep the Zeek producer on HOLD_LEGACY_SHA1 until the exact producer, provenance and fixtures have a recorded decision.
- [#1418](https://github.com/bartytime4life/MEGALODON/issues/1418) Compare held-out labels with detector results. Report misses, false alarms, denominators and measured loss separately.

### [M03 · Linux release](https://github.com/bartytime4life/MEGALODON/milestone/3)

- [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253) Select one Ubuntu revision. Pair its inventory and build receipts with a recovery drill and both review decisions.

### [M04 · Local AI](https://github.com/bartytime4life/MEGALODON/milestone/4)

- [#750](https://github.com/bartytime4life/MEGALODON/issues/750) Verify isolation independently before changing Stage 0. Record the owner decision.
- [#732](https://github.com/bartytime4life/MEGALODON/issues/732) Rehearse deliberate download, staging and library recovery on the intended PC.
- [#1419](https://github.com/bartytime4life/MEGALODON/issues/1419) Compare correctness and time with and without assistance. Count abstentions and incorrect answers.

### [M05 · Platform portability](https://github.com/bartytime4life/MEGALODON/milestone/5)

- [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) Collect Apple Silicon, Intel Mac and Windows 11 x64 core receipts for one revision. Record omissions and independent review.
- [#1701](https://github.com/bartytime4life/MEGALODON/issues/1701) Package the combined Windows updater, test both partial failures and verify restart, rollback and removal on clean and upgraded machines.

### [M06 · Isolated lab](https://github.com/bartytime4life/MEGALODON/milestone/6)

- [#973](https://github.com/bartytime4life/MEGALODON/issues/973) Review the finite mock lifecycle and record its disposition.
- [#974](https://github.com/bartytime4life/MEGALODON/issues/974) Document predecessor decisions and the exact isolated lab plan before any trial.
- [#975](https://github.com/bartytime4life/MEGALODON/issues/975) Keep passive observation and alert-only evidence separate from response. Await authorization.
- [#976](https://github.com/bartytime4life/MEGALODON/issues/976) Require separate authorization and a rollback demonstration for any bounded response trial.

### [M07 · Host assurance](https://github.com/bartytime4life/MEGALODON/milestone/7)

- [#1421](https://github.com/bartytime4life/MEGALODON/issues/1421) Carry timeline clock uncertainty into individual report findings. Cover stepped and unknown periods with fixtures.

## Reproduce the inventory

From a Git checkout with GitHub CLI access, compare today's list with the snapshot. Use a full history when counting commits. A shallow clone undercounts history.

```text
git ls-files "*.md"
gh issue list --repo bartytime4life/MEGALODON --state open --limit 500 --json number,milestone,title
gh api repos/bartytime4life/MEGALODON/milestones --paginate
```

Keep historical receipts pinned to their own revision. If an issue closes, link the decision and record its scope before changing a capability claim. Stage 0 remains offline and release acceptance remains **HOLD**.
