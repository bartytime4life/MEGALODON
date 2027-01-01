# How to review the next change

[Page review ledger](review-coverage.tsv) · [Structural checks](fieldbook-pages.tsv) · [Embedded material](embedded-inventory.tsv) · [Feature register](feature-evidence.tsv) · [Catalog](documentation-map.md)

## ARTEX review supplement · December 31, 2026

| Guide | Reproducible check | Limit |
| --- | --- | --- |
| [Saved report exercise](artex-findings-triage.md#review-evidence-side-by-side) | [Reader tests](../tests/test_artex_findings.py) compare the two formats and verify the static view with missing fields and empty input. | Six paired examples. No current producer compatibility or installed-device claim. |
| [Signal reference](artex-findings-triage.md#trace-a-suggested-signal) | Match each contract entry to its linked producer and fixture. The registration check alone verifies names. | Keep project fixtures, independent labels and human comprehension separate. |

This supplement uses [178a9226](https://github.com/bartytime4life/MEGALODON/tree/178a92260ef1a3be1a65b3bf979eec9d31212a3e).
The historical tables below retain their original cutoffs.

## Where each ledger stops

Refreshed December 29, 2026. "Today" means [main at e25f95d4](https://github.com/bartytime4life/MEGALODON/tree/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c), which has 369 Markdown files. One more change, [#1826](https://github.com/bartytime4life/MEGALODON/pull/1826), landed while this was written. The [changelog](../CHANGELOG.md) covers it and these tables do not.

| Ledger | Earlier cutoff | Now | What makes it | What reads it |
| --- | --- | --- | --- | --- |
| [Project timeline](project-evolution.tsv) | `0a23b800`, December 22 | Today | Counted from Git. `render_project_evolution.py --verify-git` recounts it | The timeline charts and their test |
| [Feature register](feature-evidence.tsv) | `533b8a29`, December 27 | Today | Chosen by hand. Dates and commits come from Git | Engineering atlas, field guide review |
| [Page review](review-coverage.tsv) | #1793, December 27 | 11 new pages added. The other 358 rows keep their December 27 basis | By hand, one limited check for each page | The replay commands on this page |
| [Page structure](fieldbook-pages.tsv) | #1782, December 27 | Today, every row measured again | A script that counts headings, code blocks and links | This page and the field guide review |
| [Embedded text](embedded-inventory.tsv) | `533b8a29`, December 27 | Today, every row measured again | A script that counts docstrings and help text | This page |
| [Resource matrix](resource-accountability.tsv) | #1793, December 27 | Three components added | By hand | Performance lab |
| [Tree checkpoints](history/atlas/checkpoints.tsv) | `533b8a29`, December 27 | Today | Counted from Git trees | Project history and the growth chart |
| [Coverage ledger](cybersecurity-coverage.tsv) | `4f368b5e`, December 17 | ID-06 and RC-04, at `3cf3ba68`. The owner approved both. The other 34 rows keep their basis | By hand | Coverage guide and charts |
| [December 27 history](history/2026-12-27/README.md) and [December 22 field review](field-review-2026-12-22.tsv) | Dated | Never extended | One dated edition each | Their own pages |

In the page structure table, `baseline_blob` is each page at `e25f95d4`, and `change` compares it with the December 27 edition at `9d60ca46`: 308 unchanged, 50 edited and 11 new. **38 pages in the page review changed after their check.** Compare each page with its earlier revision before relying on that check. The two pages without a named test are the [session label guide](web-session-label.md) and the [December 28 Stage 0 record](stage0-evidence-20261228.md); a test fixture's notes are the third.

## Phase VIII · What changed in the last 16 reviews

At the [Phase VII head](https://github.com/bartytime4life/MEGALODON/tree/8b1d78a9a4a4cc1903687d327ea10c0a1fe2c5fa), 16 pages still lacked a scoped check. Seven now have historical source evidence and six have an offline example. **Three remain pending.** Neither category approves a whole page. The editorial columns still describe the earlier atlas pass.

### When the historical record disagrees

The [review canary](review-gate-canary.md) called for its PR to remain unmerged. Yet the [canary change](https://github.com/bartytime4life/MEGALODON/commit/ef11f5a4f5997f8f9d146d8d629b71e256ad8b2b) is an ancestor of [the reviewed main](https://github.com/bartytime4life/MEGALODON/commit/f7b85ae889d6c0725bc27a8a610f01c4a62eb778). Its only change added the canary and the file bytes still match. Preserve this discrepancy. Git history alone cannot establish who approved the change, what the rules required or why it landed.

### Recheck the seven historical comparisons

Each `HISTORICAL_SOURCE` row gives a full commit in the receipt column. From a complete checkout inspect the changed paths, then read the stated source at that revision. For the retired gate inspect its parent for the removed files. Missing objects in shallow clones mean the comparison is unavailable.

| Record | Check in the pinned history |
| --- | --- |
| [September 20 alignment](document-alignment-2026-09-20.md) | #307 added the launcher and changed the Wiki sources. Hosted publication needs separate evidence. |
| [Local readiness](local-pc-readiness-review.md) | The same launcher changes directory to the checkout and checks Python compatibility. |
| [September 21 alignment](document-alignment-2026-09-21.md) | #323 added the Linux installer before the cited September 21 revision. |
| [Retired gate](exact-head-owner-lifecycle.md) | The #1392 diff removed the owner workflow and both tests. Live rules require fresh GitHub readback. |
| [November review](repo-app-review-2026-11-17.md) | The #779 tree matches the stated tree ID and pins Playwright 1.65.2 in the Linux constraint. |
| [Canary](review-gate-canary.md) | Check ancestry and the single added file as described above. |
| [Site receipt](site-source-alignment.md) | #589 changed two guides. This gives no evidence for the deployed artifact or its audience. |

```sh
git diff-tree --no-commit-id --name-status -r f3bf5d6a
git show f3bf5d6a:scripts/start-local.sh
git merge-base --is-ancestor 16742fed bdddd427
git show bdddd427:scripts/install-local.sh
git diff-tree --no-commit-id --name-status -r a8f8614d
git rev-parse 'dee4027a^{tree}'
git show dee4027a:constraints/browser-linux-cp311.txt
git merge-base --is-ancestor ef11f5a4 f7b85ae8
git diff-tree --no-commit-id --name-status -r ef11f5a4
git diff --exit-code ef11f5a4 f7b85ae8 -- docs/review-gate-canary.md
git diff-tree --no-commit-id --name-status -r e48e857a
```

### Replay the six offline examples

Run from a reviewed checkout on Linux with the test dependencies, Node.js and a private temporary directory. Six examples passed. The provider and connection checks use synthetic data. The export examples use temporary local files. The other two compare a schema fixture and a proposal label. No host, service or publication was accepted.

```sh
TMPDIR=/dev/shm PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -B -m pytest -ra -p no:cacheprovider \
  tests/test_operations.py::test_only_observed_local_counterparts_establish_device_relationships \
  tests/test_provider_containment.py::test_wildcard_listener_breaks_loopback_only \
  tests/test_historical_guide_alignment.py::test_expansion_prompt_preserves_proposal_status \
  tests/test_suricata_contract.py::test_no_action_upgrade_or_label_retention \
  tests/test_misp_export.py::test_the_file_is_new_private_json_and_an_existing_file_is_never_replaced \
  tests/test_hud_snapshot.py::test_export_projection_roundtrip_and_privacy
```

### Remaining evidence

- `docs/misp-security-fixes-review.md` needs independent evidence for the upstream history and scope of the original review.
- `docs/parser-fuzzing.md` and `docs/redteam.md` need separate specialist review. This pass records no assurance about their methods, results or operating boundaries.

## Phase VII · What the offline review established

Starting with [the Phase VI tree](https://github.com/bartytime4life/MEGALODON/tree/bee813811bc7368611798e422810a3fcc7cb56cc), 63 of the 79 pending pages gained a limited check. The ledger separates **52 focused replays** from **11 static contract comparisons**. Each scope note identifies the single claim checked. For dated reviews a replay checks today's corresponding behavior only. It does not reproduce the earlier build, the original environment or a hosted publication.

- **Windows.** The [monitor fixture](../windows/tests/test_monitor.py) distinguishes a current listener from a retained alert. The [desktop check](../windows/InstalledDesktopCheck.md) agrees with the PowerShell source about its 12-second wait and no-overwrite safeguard. Only the Python fixture ran. Both desktop checks still require an authorized Windows installation.
- **Everyday decisions.** Examples include separating retained alerts from outcomes, reviewing follow-ups, interpreting a failed audit write and identifying incomplete evidence. A passing example does not establish sensor health.
- **Governance.** [Static comparisons](../tests/test_guide_alignment.py) cover issue intake, the proposed badge vocabulary, ADR state, reviewer instructions and interim reporting routes. The maintainers still need to choose contacts. No report was sent.
- **Queue at Phase VII.** Sixteen records still needed original receipts, owner decisions, upstream evidence or a separate review at that point. Keep hosted parity, release acceptance and native behavior open.

### Replay Phase VII

From the updated checkout root on Linux with Python, pytest and Node.js installed, inspect the selected test identifiers before running them. The 48 distinct selections produced **147 passing cases** including parameter variants. Reused tests count once. Use a writable temporary directory with enough free space.

```sh
TMPDIR=/dev/shm PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -B - <<'PYTEST'
import csv
import subprocess
import sys

with open("docs/review-coverage.tsv", encoding="utf-8") as stream:
    rows = csv.DictReader(stream, delimiter="\t")
    tests = sorted({row["test_or_receipt"] for row in rows
                    if row["technical_check"] in {"FOCUSED_REPLAY", "CONTRACT_ALIGNMENT"}})
allowed = ("tests/test_", "windows/tests/test_monitor.py::",
           "examples/suricata-netmask/test_fixture.py::")
if len(tests) != 48 or not all(t.startswith(allowed) and "::" in t for t in tests):
    raise SystemExit("Check the reviewed fixture list before replay.")
raise SystemExit(subprocess.call([sys.executable, "-B", "-m", "pytest", "-ra",
                                  "-p", "no:cacheprovider", *tests]))
PYTEST
```

## Earlier review checkpoints

**Phase VI follow-up.** The [tested checkout](https://github.com/bartytime4life/MEGALODON/tree/cd024cb22001fb7e49840e935a95789f470d86c5) contains the same 358 Markdown paths. This pass matched 57 of the 136 pending guides to specific source or contract paths and individual pytest cases. The cases cover such questions as whether an invalid revision can start an upgrade, whether a preview can write files and whether the HUD distinguishes retained alerts from outcomes. A shared example can support more than one guide. Each scope note limits the finding to one claim. Native installations, live service behavior and unrelated claims remain outside those checks.

On Linux with a private temporary directory, the 55 distinct test selections yielded 158 passing cases including parameter variants. To replay from the root of a checkout containing this updated ledger and the Phase V tools, use the following command. It selects only the Phase VI fixture rows and passes each test identifier as a separate argument.

```sh
TMPDIR=/dev/shm PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -B - <<'PYTEST'
import csv
import subprocess
import sys

with open("docs/review-coverage.tsv", encoding="utf-8") as stream:
    rows = csv.DictReader(stream, delimiter="\t")
    tests = sorted({row["test_or_receipt"] for row in rows
                    if row["technical_check"] == "LIMITED_FIXTURE"
                    and "::" in row["test_or_receipt"]})
if not tests or not all(t.startswith("tests/test_") for t in tests):
    raise SystemExit("Check the reviewed fixture list before replay.")
raise SystemExit(subprocess.call([sys.executable, "-B", "-m", "pytest", "-ra",
                                  "-p", "no:cacheprovider", *tests]))
PYTEST
```

Use a writable temporary filesystem with more than 2 GiB free. At the end of Phase VI, 79 rows were marked `TECHNICAL_REVIEW_PENDING`. Prioritize the Windows monitor and installed desktop checks with a reviewed Windows build.

**Phase V follow-up.** The [base tree](https://github.com/bartytime4life/MEGALODON/tree/f7b85ae889d6c0725bc27a8a610f01c4a62eb778) still contains exactly the 358 Markdown paths in the ledger. Of the 152 previously pending pages, 16 now have a specific fixture check. Read the last scope note for each `LIMITED_FIXTURE` entry. It identifies the tested claim and remaining work. The earlier editorial and revision fields retain their original time basis. No whole-page approval is implied.

**December 27 atlas edition.** The [review starting point](https://github.com/bartytime4life/MEGALODON/tree/a4fa661f33ae201f599558220e61e7e81708e8c5) is the previous head of #1782. The structural ledger compares the proposal with [main through #1781](https://github.com/bartytime4life/MEGALODON/tree/533b8a29dadea833624b48ac0406e5a0b4664cf8). The two change columns answer different questions. A retained page may already have changed earlier in this PR.

## Which pages need attention?

Every Markdown path on `main` at `e25f95d4` has one row. Start with the technical check column. A row records the strongest applicable **limited check**, never whole-page approval. Use the last revision and date for the prior path in Git history. A dash means no prior revision was identified. Editorial scope covers only the changed sections. Other sections still need review.

| Primary check | Pages | What remains |
| --- | ---: | --- |
| Historical source | 7 | Compare dated claims against the pinned Git objects. |
| Offline example | 6 | Review operating conditions and other claims separately. |
| Technical review pending | 6 | Identify the original evidence or arrange a scoped review. |
| Focused replay | 52 | Verify untested branches and native behavior separately. |
| Contract alignment | 11 | Confirm owner decisions and runtime enforcement independently. |
| Limited fixture | 73 | Compare the untested branches on an installed build. |
| Example tested | 75 | The [103 registered examples](feature-evidence.tsv) include multiple examples per guide. Review the untested branches and platform assumptions. |
| Revision located | 54 | Read the cited change and compare its scope with the prose. An object can exist without supporting the claim. |
| Command names checked | 51 | Check flags, privileges, prerequisites and the result in a suitable fixture. |
| Schema parsed | 25 | Match required fields to the current consumer and refusal cases. |
| Generated source | 7 | Edit the named guide and check the generated edition. |
| Tree counts checked | 1 | Refresh [historical checkpoints](history/atlas/checkpoints.tsv) after main moves. |
| Fixture captured | 1 | Compare the [eight tabs](wiki/screen-index.md) with authorized native runs. |

**Method.** The structural pass resolves Markdown links, selected HTML image references and heading fragments against the proposed files. It maps repository blob links on main to the proposed tree. It excludes general web availability. The source pass found 408 distinct commit identifiers in GitHub commit, tree and blob links on 74 pages. Local Git resolved 394. GitHub resolved the other 14, including artwork revisions outside the fetched branches. These checks establish revision existence only.

The CLI pass compared 311 simple invocations on 86 pages with parser command names and immediate subcommands where present. It reads tagged shell, console and PowerShell examples with a literal MEGALODON entry point. It does not execute examples or infer options inside variables. Command names shown in the ledger are deduplicated by page. Schema validation covered 36 Draft 2020-12 schemas. Source checks can overlap, so the primary categories count a page once.

The [embedded inventory](embedded-inventory.tsv) indexes 4,604 docstrings and 828 literal help, description or epilog keyword arguments in 1,198 of 1,249 tracked Python files. It also identifies 167 additional text, script and workflow candidates by name or extension. Dynamic strings, inline comments, actual help rendering and non-Python interfaces require manual review. Keep proposed runtime edits in a separate engineering change.

## What changed after inspection?

| Observation | Correction | Next check |
| --- | --- | --- |
| The Sensors prompt and Ubuntu build show different Zeek releases | [Explain the distinction](zeek-hud.md) and show the [actual screen](wiki/screen-index.md#sensors) | Compare the detected binary and producer profile independently on Ubuntu. |
| A flow count, a packet count and a monitor total describe different populations | [Worked examples](engineering-atlas.md) and [20 cases](wiki/case-library.md) preserve units | Match time bounds and sensors before comparing native receipts. |
| A stored result does not establish the time a rule took to run | [Clock exercise](wiki/advanced-practice.md) separates timestamps and durations | Use a measured elapsed interval for performance claims. |
| The history chart predates the latest main changes | [New chart and older chart](wiki/project-history.md#how-the-tree-changed) keep distinct cutoffs | Retain the previous source and captions. |
| Earlier counts of 46 examples would drift as the register grows | [Pin the earlier register](fieldbook-review.md) | Keep example selection and suite results separate. |

## Definition of done for a documentation change

1. Pin the base and the reviewed build. Use the [catalog](documentation-map.md) to find the canonical guide. Record its purpose, inputs, expected result and a case where the result must remain unknown.
2. Trace the claim to a producer and a named test. Record a synthetic or native outcome, affected platforms, limitations, refusal behavior and rollback. Do not substitute one platform for another.
3. Update the guide, its incoming navigation, the relevant register rows and affected screenshots together. Keep archived material dated. Use full artwork revisions and check image digests in the [visual sources](../assets/docs/README.md).
4. For a measurement, record units, workload, sample count, hardware, storage and uncertainty. Compare with the [same workload](performance-lab.md). For an external reference, follow the [reuse checklist](research-library.md#reuse-and-update).
5. From the checkout root, use these read-only documentation checks with the project test environment available.

```bash
PYTHONPATH=. python tools/render_command_reference.py --check
python tools/render_client_wiki.py --check
bash .github/scripts/sync-wiki.sh --validate
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -ra \
  tests/test_documentation_currentness.py tests/test_documentation_visuals.py \
  tests/test_client_guide.py tests/test_wiki_sync.py
```

6. Inspect narrow and wide layouts, diagram text, image alternatives and the links in both repositories. Record skips and failures. The checks above do not rebuild these review ledgers. Verify the resulting Wiki revision after the existing main publication workflow runs.

## Owner review queue

- **First priority.** Collect comparable desktop and boot-monitor receipts before considering shared data. Keep existing monitoring intact. Use the [resource matrix](resource-accountability.tsv) to prioritize measurements.
- **Next.** Check the launcher, first-run, failure and recovery states on owned Windows, Linux and Mac installations. Capture a failed and a successful result separately.
- **Maintenance proposal.** A future validation tool could recompute the inventories, identify changed producers without updated examples and check immutable image revisions. Require offline fixtures for missing links, stale captures and duplicate paths before considering a CI change.
- **Repository presentation proposal.** Use “Linux-first network monitoring and evidence review with a local dashboard, offline exercises and Windows and macOS evaluations.” as the description. Suggested topics include network-monitoring, defensive-security, sqlite and local-first. Review the [social preview](../assets/docs/fieldbook/social.jpg) separately. No repository setting changes are required for this guide.
