# Field guide review · December 27, 2026

[Read the source history](history/2026-12-27/README.md) · [Browse the catalog](documentation-map.md) · [Review individual pages](fieldbook-pages.tsv) · [See the pictures](../assets/docs/README.md#field-guide-edition)

## Atlas follow-up

The [December 27 register](https://github.com/bartytime4life/MEGALODON/blob/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c/docs/feature-evidence.tsv) covers 87 named examples. The [current one](feature-evidence.tsv) has 103. Linux selection produced 142 passing cases and seven passing subtests. The earlier 46-entry references below link to the previous edition. [Review progress and remaining checks](review-maintenance.md) · [Research index](research-library.md) · [Resource measurements](resource-accountability.tsv).

## What changed since the history edition?

[PR #1780](https://github.com/bartytime4life/MEGALODON/pull/1780) added a single documentation commit after [the ledger cutoff](https://github.com/bartytime4life/MEGALODON/commit/188ec75f759dcaa4953812032f5a2ad2946b9d1d). The [new baseline](https://github.com/bartytime4life/MEGALODON/tree/69ce93a878e112974e4909e5ad736518ce90bc6d) has 1,379 commits and 2,260 tracked paths. Its tree is identical to the reviewed PR tree. The Wiki reached revision `1fe0d5676eebe1161b98b3bf2de8e63857b40f48`, its 91st commit. That checkout has 27 content pages plus a generated sidebar and footer. It names the same main revision.

The [September–December chart](wiki/project-history.md) remains a dated snapshot of 1,378 commits. When this was written the setup commands installed December 22 source. They have [installed December 31 source](release-notes-v0.2.0.md) since. Do not use this documentation update to infer a newer installation.

**Publication check.** [PR #1781](https://github.com/bartytime4life/MEGALODON/pull/1781) subsequently added [one guide](plans/limit-service.md) and updated the response documentation at [533b8a29](https://github.com/bartytime4life/MEGALODON/commit/533b8a29dadea833624b48ac0406e5a0b4664cf8), main commit 1,380. The catalog and page ledger use this newer base. The 46-row register, screenshots and performance measurements retain their original revision. The additional control is off by default. Its presence in source cannot establish that an operator enabled it or that traffic was limited.

## Review by question

| Question | Read first | Check independently |
| --- | --- | --- |
| Does a map point establish a user's location? | [Five views of a fixture](wiki/visual-tour.md#read-one-session-five-ways) | The [capture tool](../tools/capture_workspace.py) supplies invented coordinates. |
| Can two monitors share one set of counts? | [Performance lab](performance-lab.md) | [SSH case](ssh-incident-review.md) and [synthetic feed test](../windows/tests/test_sensor_feed.py). Transport cost and evidence loss are separate questions. |
| What happens if storage fails? | [Engineering atlas](engineering-atlas.md) | Compare [service tests](../tests/test_service.py) with [buffered recording](../tests/test_buffered_recording.py). |
| Can another reviewer reach the same conclusion? | [Six practice cases](wiki/decision-lab.md) | Record the period, units, missing coverage, action outcome and unresolved questions. |

## How to read the review ledger

The [page ledger](fieldbook-pages.tsv) is a structural check of Markdown source in this edition. Each row carries the baseline blob identifier or `new`, edit status, heading and fenced-block counts, parsed links, incoming links from other Markdown files and an editorial follow-up. The baseline identifier lets a reviewer recover the earlier file. Generated editions should be changed at their source. The ledger does not hash itself.

A zero inbound count is a navigation lead. GitHub surfaces some files automatically. A structural pass cannot certify the technical truth of a document, an external URL or a command on a real workstation. For the 46 selected subsystems, [feature evidence](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/docs/feature-evidence.tsv) names actual source and test paths. A file creation date alone cannot establish when a particular feature shipped.

## Example checks

The field guide pass parsed 585 Bash blocks and 10 sh blocks with the corresponding shell's syntax-only mode, and 18 JSON blocks with a JSON parser. It did not run the embedded commands. Five examples previously treated placeholder brackets as shell redirections. The [evidence](evidence-collection.md), [receipt](security-scan-receipt.md), [Ubuntu index](ubuntu-candidate-coverage.md) and [local provider](qwen-provider-hardening.md) examples now require named inputs. The [Zeek qualification example](../contracts/zeek-conn-log/v1/qualification/README.md) now shows a complete JSON object around the selected field.

All 46 example test names in the [feature register](https://github.com/bartytime4life/MEGALODON/blob/a4fa661f33ae201f599558220e61e7e81708e8c5/docs/feature-evidence.tsv) were selected explicitly on Linux. Parameter expansion produced 61 passing cases and seven passing subtests. This checks the examples referenced by the register. Operating-system acceptance, field deployment and the full test suite remain separate.

## Next review gates

1. Recheck changed commands in their documented environments. Keep operating-system acceptance separate from Linux fixtures. No live firewall, real network capture or model access is needed for the lessons.
2. Continue the individual technical review using the follow-up column and the [baseline inventory](history/2026-12-27/inventory.tsv). Reconcile embedded help, comments, older assets and third-party notices separately. Preserve original benchmark and approval records.
3. For each new screenshot, record the revision, environment, data source and digest. Verify the mobile crop and the text equivalent. Compare [the prior gallery](wiki/visual-tour.md#the-workspace-today) before retiring an image.
4. Validate the generated Wiki locally with `bash .github/scripts/sync-wiki.sh --validate`. The publication workflow runs after changes reach main. Verify the published source revision separately.

Stage 0 remains offline. General AI remains UNBOUND. Release stays on HOLD.
