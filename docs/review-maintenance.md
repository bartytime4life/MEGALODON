# How to review the next change

[Page review ledger](review-coverage.tsv) · [Structural checks](fieldbook-pages.tsv) · [Embedded material](embedded-inventory.tsv) · [Feature register](feature-evidence.tsv) · [Catalog](documentation-map.md)

## Phase VII · What the offline review established

Starting with [the Phase VI tree](https://github.com/bartytime4life/MEGALODON/tree/bee813811bc7368611798e422810a3fcc7cb56cc), 63 of the 79 pending pages gained a limited check. The ledger separates **52 focused replays** from **11 static contract comparisons**. Each scope note identifies the single claim checked. For dated reviews a replay checks today's corresponding behavior only. It does not reproduce the earlier build, the original environment or a hosted publication.

- **Windows.** The [monitor fixture](../windows/tests/test_monitor.py) distinguishes a current listener from a retained alert. The [desktop check](../windows/InstalledDesktopCheck.md) agrees with the PowerShell source about its 12-second wait and no-overwrite safeguard. Only the Python fixture ran. Both desktop checks still require an authorized Windows installation.
- **Everyday decisions.** Examples include separating retained alerts from outcomes, reviewing follow-ups, interpreting a failed audit write and identifying incomplete evidence. A passing example does not establish sensor health.
- **Governance.** [Static comparisons](../tests/test_guide_alignment.py) cover issue intake, the proposed badge vocabulary, ADR state, reviewer instructions and interim reporting routes. The maintainers still need to choose contacts. No report was sent.
- **Open queue.** Filter the ledger for `TECHNICAL_REVIEW_PENDING`. Review the 16 remaining records against original receipts, owner decisions, upstream evidence or a separately reviewed test plan. Keep hosted parity, release acceptance and native behavior open.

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

Every Markdown path has one row. Start with the technical check column. A row records the strongest applicable **limited check**, never whole-page approval. Use the last revision and date for the prior path in Git history. A dash means no prior revision was identified. Editorial scope covers only the changed sections. Other sections still need review.

| Primary check | Pages | What remains |
| --- | ---: | --- |
| Technical review pending | 16 | Identify the original evidence or arrange a scoped review. |
| Focused replay | 52 | Verify untested branches and native behavior separately. |
| Contract alignment | 11 | Confirm owner decisions and runtime enforcement independently. |
| Limited fixture | 73 | Compare the untested branches on an installed build. |
| Example tested | 67 | The [87 registered examples](feature-evidence.tsv) include multiple examples per guide. Review the untested branches and platform assumptions. |
| Revision located | 54 | Read the cited change and compare its scope with the prose. An object can exist without supporting the claim. |
| Command names checked | 51 | Check flags, privileges, prerequisites and the result in a suitable fixture. |
| Schema parsed | 25 | Match required fields to the current consumer and refusal cases. |
| Generated source | 7 | Edit the named guide and check the generated edition. |
| Tree counts checked | 1 | Refresh [historical checkpoints](history/atlas/checkpoints.tsv) after main moves. |
| Fixture captured | 1 | Compare the [eight tabs](wiki/screen-index.md) with authorized native runs. |

**Method.** The structural pass resolves Markdown links, selected HTML image references and heading fragments against the proposed files. It maps repository blob links on main to the proposed tree. It excludes general web availability. The source pass found 408 distinct commit identifiers in GitHub commit, tree and blob links on 74 pages. Local Git resolved 394. GitHub resolved the other 14, including artwork revisions outside the fetched branches. These checks establish revision existence only.

The CLI pass compared 311 simple invocations on 86 pages with parser command names and immediate subcommands where present. It reads tagged shell, console and PowerShell examples with a literal MEGALODON entry point. It does not execute examples or infer options inside variables. Command names shown in the ledger are deduplicated by page. Schema validation covered 36 Draft 2020-12 schemas. Source checks can overlap, so the primary categories count a page once.

The [embedded inventory](embedded-inventory.tsv) indexes 4,387 docstrings and 775 literal help, description or epilog keyword arguments in 1,150 of 1,201 tracked Python files. It also identifies 159 additional text, script and workflow candidates by name or extension. Dynamic strings, inline comments, actual help rendering and non-Python interfaces require manual review. Keep proposed runtime edits in a separate engineering change.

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
