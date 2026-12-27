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

## Measure a running MEGALODON process

Use a **reviewed source checkout** and an existing Python 3.11 or later. Open a normal, non-administrator terminal at the repository root. Verify the running copy and select its process ID in System Monitor, Activity Monitor or Task Manager → Details. If you cannot distinguish two Python processes, stop and confirm which one owns the desktop. The sampler trusts your selection. It cannot authenticate the executable or infer the installed revision.

**Linux and macOS**

```sh
sh tools/measure-process.command
```

**Windows PowerShell** with `python.exe` available

```powershell
.\tools\measure-process.ps1
```

Enter the PID when prompted. The default run takes 30 seconds. For a longer comparison, append the PID and seconds to the command instead of waiting for the prompt. Durations must be multiples of five between 5 and 3,600 seconds. For example, with a verified PID of 12345, `sh tools/measure-process.command 12345 300` samples for five minutes. Ctrl+C cancels. Leave execution policies and permissions intact if access is denied.

The [counter reader](../tools/measure_process.py) runs in the foreground. It does not launch MEGALODON, inspect command lines, scan for processes, contact an endpoint or create a results file. It writes numeric observations and a summary to your terminal. Keep a local copy of the rows and record the build, workload and OS separately if you want a comparison. Use your chosen data volume for retained reports.

| Readout | Interpretation |
| --- | --- |
| CPU seconds | Process CPU time since the first sample. 100% means one fully occupied logical core. Multiple threads can exceed 100%. The summary uses actual elapsed time for the mean and five-second interval readings for median, nearest-rank p95 and peak. |
| Resident bytes | Current resident memory or Windows working set. The peak covers sample times only. Shared pages may count toward more than one process. Windows also reports private committed bytes when available. |
| Read and write bytes | Linux process I/O deltas since the first sample, when permitted. Missing or reset counters remain unknown. These are not physical device measurements. |
| COMPLETE | The selected process returned a continuous sample series. This says nothing about protection, sensor coverage or the identity of a future process with the same PID. |

Repeat after warm-up with matching five-minute quiet and active windows. Then compare 15, 30 and 60 minutes under the same workload. Record the sample count alongside p95. A six-interval run is too short to establish tail behavior. Measure the desktop and an authorized worker **separately**. The process total excludes child processes, other applications and the sampler. Compare sensor freshness and evidence counts independently. A quieter process with lost observations is a regression.

Discard partial runs after exit, start-time change, CPU reset, unavailable required counters or an interval over ten seconds. Start times have finite resolution, especially the one-second macOS display. Recheck the process if it restarts. Windows uses the [desktop counter reader](../windows/megalodon_windows/resources.py) through a limited query handle. Linux reads selected procfs counters. macOS uses a fixed local `/bin/ps` query. The separate validation and endurance profiles below exercise the **runner**, not the selected application process.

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
