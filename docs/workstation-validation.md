# Validate your installed MEGALODON

## Record each visit separately

Use the [acceptance worksheet](wiki/field-exercises.md#record-a-workstation-visit) or [browser practice page](operator-guide.md#offline-practice). Start with a reviewed sample. Record the platform, UTC offset, revision, selected source, expected result, actual result and remaining gap.

| Scenario | Evidence to collect | Leave open |
| --- | --- | --- |
| Existing Windows desktop | [Both shortcut identities](windows-field-guide.md#check-both-shortcuts), running revision after reopening, two results after Update Now | Fresh install, restore and interruption recovery |
| Ubuntu HUD | Manager status and the interpreter in Setup → Overview | Independent scheduled jobs |
| Mac evaluation | Intended checkout, sample reopened from the prepared launcher, receipt reopened | Native deployment acceptance |
| AI diagnostic | Fixed fictional question, exact model identity, answer and expected abstention | General AI authorization |
| Normal workload | Compare two fresh readings over a known interval, record idle periods, resets and missing data | Long-duration reliability and false-positive rates |

For Windows, a heartbeat aged 45 seconds or more is stale in the reviewed desktop reader. Capture drops, firewall rules and observed enforcement are separate fields. If the generation changes or counters decrease, begin a new interval. Never use a real interruption or firewall change to complete this worksheet.

## Locate the first failing check

On a recent Linux desktop, open [Setup → Overview → System Health Center](gui-quick-start.md#2-check-this-computer). Use **Check now** and record the UTC check time and the active release. Results can be reused for five seconds.

| Observation | Next decision |
| --- | --- |
| Local service responds but the store needs attention | Check which store is selected. A missing selection differs from a failed read. Preserve the existing database. |
| Optional tool missing from the search locations | [Review the installed directory](background-tools.md#tools-installed-in-another-directory) before reinstalling. Check actual observations separately. |
| Refresh fails | Treat earlier cards as stale. Retry successfully before saving a new check report. |
| Ollama is present but analysis is paused | [Check the saved selection](ollama-response-test.md). Record the catalog read and diagnostic result separately. |

Keep the release identity and audit checks below even when all four cards look healthy.

### When the package passes but the desktop does not

| Result | What to do next |
| --- | --- |
| Replay passed, desktop skipped | Run the desktop check with the managed HUD open. Synthetic replay says nothing about the running service. |
| Directory trust blocked | Retry as the installing user in a normal desktop terminal. Verify the installation path and parent ownership. Stop if uncertain. Avoid recursive permission changes. |
| Managed identity passed, HUD failed | Compare the running service with the selected release. A second checkout may be unrelated. |
| Audit read unavailable | Distinguish an empty store from an absent or unreadable database. Preserve the original before any recovery attempt. |

[Linux tester details](megalodon-tester.md#what-the-checks-mean) · [Restricted test hosts](installer-lifecycle-evidence.md#synthetic-installer-tests-on-restricted-test-hosts) · [Update the correct copy](updating.md)

**Which check fits?** Before installation, use the [Linux preflight](megalodon-tester.md#before-installation). After installation, start with the desktop check below. For storage recovery, use a private test directory and read the free-space requirements before starting. [What the results establish](workstation-assessment.md) explains why a completed synthetic run cannot certify the live database.

Start with the managed Linux HUD open. Extract the kit to a private folder on your chosen data volume. Open a terminal in the extracted folder or the repository root. Use a regular desktop account. No pytest, sudo, model download or package update is needed.

```bash
sh tools/validate-workstation.command desktop
sh tools/validate-workstation.command recovery --output "$PWD"
```

Without arguments the launcher offers a terminal menu. Keep the results folder on your preferred volume. Check free space and directory ownership first. If a mount is rejected, retain the blocked result and choose a trusted private directory. Do not relax the application checks. An absent managed Python stops the launcher before reporting. For a separately installed Linux wheel use its absolute Python path with `-IB tools/workstation.py check`.

## Pick the question

| Profile | What runs |
| --- | --- |
| check | Hardware and optional command inventory, local wheel records, synthetic replay and fixtures, UNBOUND policy, static HUD markup, five CLI help launches |
| desktop | Adds managed release, already running loopback HUD identity, bounded history and saved Ollama profile checks |
| ai | Adds an explicit local READY exchange to desktop. May load the saved model. This does not measure answer quality or authorize operational use. |
| recovery | Adds independent SQLite rollback and a short disposable application Store exercise to check |
| scale | Adds independent SQLite tests at 100, 1,000, 10,000, 100,000 and 1,000,000 rows to check |
| smoke, quick, standard, extended | Same database workload as recovery for 5 min, 15 min, 1 h or 4 h |
| workday, overnight, daily, weekend, weekly | Same database workload for 8, 12, 24, 72 or 168 hours |

Use one profile at a time. The long profiles exercise the runner and installed storage library. They do not monitor the background desktop service. Try recovery first and review its outcome before starting a long run. Only run the following on the selected test volume.

```bash
sh tools/validate-workstation.command workday --output "$PWD"
```

The private test Store uses a 32 MiB database limit and checks for 256 MiB free before each cycle. Independent SQLite requires 512 MiB free. Leave additional headroom for logs and temporary files. Each Store cycle inserts 100 synthetic rows, previews and purges the prior batch when present, reopens the database and checks ordered values, integrity and dashboard counts. A disposable SQLite child exits without committing on the first cycle and every 120 cycles. Samples are about 30 seconds apart. Sleep and interruptions can affect elapsed time. Ctrl-C requests cancellation. Completed stages and flushed samples survive a normal interrupt. Hard interruption can leave temporary files. Start a fresh run after inspecting incomplete evidence. Automatic resume is unavailable.

## Interpret the results

Each run creates a private MEGALODON-validation folder. Open index.html locally. Check receipt.json for the base revision, tester file hashes, package digest, stages and outcomes. The base identifies the repository used to develop this runner. It cannot identify the installed revision. Add `--expect-package` with an independently reviewed 64-character package digest to enforce comparison. A wheel archive digest is a different value.

Use `--previous` with a trusted prior receipt.json for state comparisons. Only unique check names on matching profile, platform, Python and schema are compared. Review hardware and package differences before drawing conclusions. COMPLETE can include skipped checks. REVIEW requires inspection. Static markup and presence on PATH cannot establish working interactions. The process counters exclude child CPU. Database sizes and WAL sizes are logical file sizes. No physical writes or memory leaks are inferred.

Windows PowerShell and macOS can collect limited inventory with Python 3.11+ using tools/validate-workstation.ps1 or the shell launcher. Installed checks remain blocked there. See the [assessment](workstation-assessment.md) and [matrix](workstation-matrix.csv) for manual gates.
