# Validate your installed MEGALODON

For multiple Windows processes use the [Windows workstation visit](../windows/InstalledDesktopCheck.md#multi-component-workstation-visit). Begin with the example. Use the single-process route below for matched cross-platform sessions and recovery.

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

## Measure one process over time

If a recording stops while writing its report or checksums, keep the entire new folder. A remaining `partial.csv` means the capture is incomplete even if HTML or JSON exists. Use option **12** on that CSV and save the partial summary separately. A normal recording publishes `samples.csv` last. Check the complete folder with **11** before comparison.

**Start here if the desktop feels slow.** Use a reviewed checkout, Python 3.11 or newer and an ordinary account. Choose an existing private folder on the data volume. Keep the folder local and out of the repository. Recording requires an explicit destination. Recording and recovery reject paths inside the tool checkout, including paths resolved through symlinks. The foreground sampler reads one selected process every five seconds. No external packages, service launch or model request are needed.

1. Open `tools/resource-session.cmd` on Windows or `tools/resource-session.command` in Finder. On Ubuntu run `sh tools/resource-session.command` from the reviewed checkout. Keep OS policy intact. Use the full folder with both Python files alongside the launcher.
2. Press Enter for **1 · Quick synthetic check**. Enter an existing private local output folder as an absolute path without quotes. Five minutes of invented readings replay immediately. This checks file creation, charts, checksums and counter replay. It says nothing about the installed desktop or actual performance.
3. Open your own new `index.html`. Keep the folder with `report.json`, `samples.csv` and `SHA256SUMS.txt`. Choose **11** to verify a session folder. For interrupted captures with at least two valid rows in `partial.csv`, choose **12** to save a separate partial summary. Retain the original. Start fresh after a restart, gap or reset.
4. Only for authorized native work, identify the build and PID in Task Manager → Details, System Monitor or Activity Monitor. Stop if ambiguous. Choose a profile, type `MEASURE`, give the PID and destination, and keep the terminal open. The tool cannot verify the device or PID's role.

| Menu | Workload | Duration |
| --- | --- | --- |
| 2 | Idle | 5 min |
| 3 | Normal | 15 min |
| 4 | Active | 30 min |
| 5 | Endurance | 60 min |
| 6 | Overnight | 480 min |
| 7 | AI off → AI on | 5 min each |
| 8 | Visible → minimized | 5 min each |
| 9 | Desktop → boot | 5 min each |

**13 · Synthetic SQLite recovery.** Use a private output folder with at least 512 MiB free. The existing control writes 100 invented rows in a temporary database, interrupts an uncommitted child transaction and checks the retained rows, page, integrity and checkpoint. Review insert and read latency, database bytes and pre-checkpoint WAL bytes separately. This does not access your installation.

**14 · Hardware snapshot.** Type `MEASURE` only with local permission. Review logical CPU count, free space, Python SQLite and command availability. Linux may expose a short system CPU sample, RAM and GPU or VRAM counters. Windows and macOS skip Linux counters. Missing counters remain unknown. A PATH match for Ollama cannot establish a running runtime, Qwen identity or a completed inference. Confirm device details independently before attributing any readings.

**Linux dual boot.** Start a separate visit for each boot. Menu 14 can show the first recognized Ryzen or Intel Core model label from Linux and a GeForce RTX model when a DRM card matches the NVIDIA driver's PCI entry. A missing driver label leaves the existing graphics vendor and device code visible when available. The report omits PCI addresses, UUIDs and serial numbers. It does not execute a GPU tool or identify which GPU an application uses. Do not assign hardware from a different boot based on the processor count or available memory alone.

For an idle Linux baseline, leave the existing application running normally. In System Monitor verify the MEGALODON process you intend to measure. Choose **2** and confirm only that PID. A browser, the HUD and independent monitors can be separate processes. Keep their sessions distinct. Do not guess a PID when several interpreters look alike. The hardware snapshot and process session cannot verify the installed build. Record the Setup → Overview revision separately if available.

Both checks create a separate folder with `index.html`, `check.json` and `SHA256SUMS.txt`. These are point checks. Menu 11 and session comparisons require full process sessions. Keep the tool folder intact, including `workstation_soak.py`, `workstation_hardware.py` and the Windows reader where applicable.

### Review an existing Windows visit

In the same launcher choose **15** and paste the absolute path of a trusted local Windows visit folder or ZIP without quotes. Use a full checkout with `tools/windows_visit.py`. No process ID, additional sampling, extraction or report changes are needed. On Windows use the same ordinary account. Keep private evidence outside the checkout and away from network or synced folders.

The Windows checker writes `megalodon-visit-v1`. Option 15 checks the SHA-256 manifest and replays component sample counts, CPU coverage, mean CPU and peak resident memory. Use option 11 for a single-process resource session. These formats are separate.

- Check the mode first. A synthetic quick visit should show six invented Desktop samples, 1.2500% mean CPU and 46 MiB peak resident memory. A local observation label and UTC timestamp alone cannot confirm device identity.
- Check the denominator before comparing rates. The ranking uses available CPU intervals. Unseen workers and blank counters stay unknown. Shared pages and workers make a combined total unreliable. Repeat interrupted or partial runs before drawing performance conclusions.
- Use peak processes and the number of intervals with multiple workers to check for overlap. The denominator counts intervals with a row for that component, even if its CPU counter is blank. The reader calculates these values from older CSVs too. It checks any supplied worker and resident counts against the CSV. Multiple workers cannot establish duplicate capture or justify stopping a monitor.
- Installation labels count copies by matched Start and backup shortcuts. Missing backup counts stay unknown. The logical file subtotal excludes unmeasured copies and backup folders. Check the measured fraction before comparing visits. Keep all copies until recovery is independently established.
- Read and write byte totals cover only the displayed intervals for each direction. Windows process I/O includes non-disk transfers. A missing counter is unknown even when CPU coverage is complete. Resident memory also has its own sample count.
- SQLite size changes compare the recorded endpoints of the database and write-ahead log (WAL) separately. An unavailable endpoint stays unknown. A shrinking file does not establish how many bytes were written.
- Review reported shortcut, build and scheduler states separately. A single Demo launcher is expected when the main shortcut passes in Demo mode and inspection is explicitly optional. Otherwise check an unmatched second shortcut before updating. Access denied and not found in this account view are distinct visibility limits. A blocked result can reflect visibility limits. If targets differ or entry points remain unconfirmed, retain all copies and review the original receipt before repair. A heartbeat cannot certify continuous inspection.
- If review fails, keep the original files. The ZIP must contain exactly the three report files and `SHA256SUMS.txt` at its root. Maximum sizes are 9 MiB for the ZIP, 8 MiB for CSV, 256 KiB each for JSON and HTML, and 512 bytes for the manifest. Checksums detect changes relative to the supplied manifest. They cannot establish the author's identity or prove the supplied readings were genuine.

For 7–9 choose A or B on separate visits. Press Enter at the side prompt to compare saved A and B folders. Use **10** for two runs with the same label, earlier first. Match device, build, interval length and background conditions. Reject mixed roles except the explicit desktop/boot pairing. Charts show the second session. The table subtracts the first from the second. Keep both source folders with the separate comparison and its manifest. A difference cannot establish causality. Sequential desktop and boot measurements cannot prove total simultaneous cost.

The CLI also accepts 240 and 1440 minutes. The legacy CLI label `synthetic` still samples a real selected process handling synthetic work. Only the menu demo supplies invented counters. Only label an already authorized existing workload. Do not enable a service or load a model to fill a row. An inaccessible boot process remains unmeasured. Sleep may invalidate a run or extend its elapsed wall time. Keep an independent note of interruptions.

**Compare two runs.** From the source root, substitute your verified PID, local data directory and trusted previous report. On Windows use the installed Python 3.11+ interpreter in place of `python3`.

```sh
python3 -IB tools/resource_session.py --pid 12345 --minutes 15 --workload visible \
  --out /path/to/data --previous /path/to/earlier/report.json
```

The comparison table shows CPU mean and p95, peak resident memory and storage deltas side by side. A positive change means a higher measured value. An unavailable counter on either side leaves the delta unknown. If the earlier folder fails verification, the new report stays available and marks the comparison skipped. Comparison requires matching platform, schema, duration, workload, sample count and complete status. The comparison file is a user-supplied reference. It cannot establish device, version or process identity. Check them separately. Match the same workload on both revisions. Record sensor freshness, observed drops and detection counts beside the report. Reject a speedup if any evidence disappears.

**What the results mean.** CPU measures one process in units of one logical core. Windows private bytes and Linux storage deltas appear where readable. Missing counters stay blank in CSV and unknown in the summary. Storage counters do not establish physical disk wear. Graphs group peaks for long sessions. RSS may include shared pages. Child processes, network bytes, database growth, detection value and machine-wide activity need separate evidence. Reports omit PIDs, addresses and command lines. They still reveal local activity times and should remain private.

[Performance and resource efficiency](performance-lab.md#performance-and-resource-efficiency) · [Live PC](live-pc-telemetry.md) · [Component matrix](resource-accountability.tsv)

## Check or recover local measurements

Run these commands in a reviewed checkout or an extracted kit, using your own private local data directory. On Windows substitute your Python 3.11+ interpreter for `python3`. Both commands work offline and exit without sampling a process.

**Verify a finished session** before comparing it or opening a copied report.

```sh
python3 -IB tools/resource_session.py --verify /path/to/session/report.json
```

Keep `report.json`, `samples.csv`, `index.html` and `SHA256SUMS.txt` together. Intervals must be positive and no longer than ten seconds. A temporary scheduling delay can be recovered if the sample count is exact and the final duration is within five seconds of the requested duration. Verification compares the three file digests and recalculates the summary and counter coverage from the numeric CSV. Only fixed filenames are read. These checks can detect changes relative to the manifest. They cannot establish who produced the measurements, authenticate a machine or prevent a replacement of the entire folder. Use only your own trusted folders. Earlier sessions without a manifest remain readable as historical evidence. Run a new baseline for the verified comparison.

**Recover a stopped run** only after the sampler exits. Select its original `partial.csv` and an existing private local output directory.

```sh
python3 -IB tools/resource_session.py --recover /path/to/session/partial.csv --out /path/to/data
```

Recovery validates the numeric format, clock intervals and counter continuity, then creates a separate `MEGALODON-partial-` folder with `partial.json`, `index.html` and their checksums. It records the original CSV digest. The source stays untouched. At least two complete observations are required. A truncated line, malformed field, sampling gap or counter reset prevents recovery. The partial report omits the original process identity, platform and workload because those details cannot be recovered from the CSV. A partial report never qualifies as a completed baseline, even if it contains the expected number of rows. Restart with a fresh session to measure the whole duration.

## Read counter coverage

The session report counts available samples for each counter. Linux reports thread and file descriptor counts. Only the number of entries is retained. More than 4,096 descriptors or denied access yields a missing count. Windows attempts a handle count and private committed bytes using the same limited process handle. macOS provides CPU and resident memory through the existing reader. Unsupported counters stay unknown.

Read the sample fraction before interpreting a peak. The report shows a change only for uninterrupted coverage. A growing handle count can reflect normal activity, so repeat the same operation and include a quiet recovery interval before diagnosing a leak. An unknown value never counts as zero. Keep the desktop and boot monitor measurements separate. A matching timestamp cannot establish that either monitor can replace the other.

**Source review.** From the repository root, run `python -IB tools/resource_inventory.py` to list source locations for possible workers, delays, timers, subprocesses, schedules, storage operations, requests and logging. It reads tracked source text and does not enumerate host processes. Comments and inactive branches can match. Indirect calls can be missed. Pair the results with the [resource matrix](resource-accountability.tsv) and confirm activation on an authorized workstation.

**Hardware notes.** On the Ryzen 9 workstation compare the same process and workload with the same power profile. On the older development PC select an existing private DATA14TB directory and watch memory pressure before longer runs. On Apple Silicon record whether the interpreter runs natively. Keep Windows and macOS results in separate cohorts. These tools do not collect GPU utilization or attribute system traffic to a PID.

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
