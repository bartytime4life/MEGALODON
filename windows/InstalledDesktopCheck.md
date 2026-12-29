# Check the selected Windows desktop

Use an ordinary Windows PowerShell 5.1 window. This optional check reads local
metadata and writes two new files. It leaves shortcuts, protection and copies
alone. Run only with permission for this workstation.

1. In the reviewed bartytime4life/MEGALODON commit on GitHub, open
   windows/Test-InstalledDesktop.ps1 and download the raw file. Use Ctrl+J
   and Show in folder to find it. Confirm the repository and full commit.
2. In that folder, run `Get-FileHash -LiteralPath .\Test-InstalledDesktop.ps1`
   and compare SHA256 with a trusted copy of that same revision. Stop on
   mismatch or unknown origin. Inspect the script before running.
3. Run `.\Test-InstalledDesktop.ps1` from a writable local folder. If policy
   refuses it, stop and ask the administrator for an approved copy. Leave
   execution policy and file protections intact.
4. Wait for two output paths. The script reopens both reports. Keep them
   private. A write error can leave a partial pair. Use a fresh run only
   with permission. Never overwrite earlier evidence.

Open **Help** (F1) and find **App build** in the running desktop. In the
classic window, select **App build** directly. If it shows a full startup
revision, supply it with `-RunningRevision`. This is a comparison of
local receipts only. Never substitute the shortcut receipt. A single Demo
shortcut can be intentional. If its target and arguments are valid, an absent
inspection shortcut is marked Optional and the Demo receipt can be compared.
A missing Live companion, unreadable shortcut or conflicting target blocks
comparison. Inspection coverage stays unresolved.
Folder counts include possible older copies and backup directories. They
cannot establish that a rollback will work.

The check waits 12 seconds between readings because the normal publication
interval is 10 seconds. A repeated timestamp or changed rule generation
blocks comparisons. A decrease may indicate a reset. Kernel drops cover only that
counter. Retained entries are a limited window over alerts. Rule additions
count actions separately. No count establishes login success or a blocking
failure. UI actions, native recovery and installer acceptance remain separate.

## Multi-component workstation visit

Use the same reviewed script and policy checks above. In the folder containing the script, choose an existing private local directory on a fixed drive, outside synced folders and the checkout. The following example uses local application data. This extended mode creates a separate folder and leaves previous reports intact.

```powershell
.\Test-InstalledDesktop.ps1 -Synthetic -OutputFolder $env:LOCALAPPDATA
```

Open the printed index.html. The six invented intervals should show Desktop mean CPU 1.25% and peak 46 MiB. A missing write counter stays blank in samples.csv. Keep report.json and SHA256SUMS.txt alongside them. A digest identifies file bytes without authenticating their origin. Only use complete folders that passed readback. The separate single-process resource-session menu has its own format.

With permission for an ordinary Windows visit, leave the existing desktop and sensors as they are. In F1 copy the full App build. Leave the answer blank if unavailable. Inspect the workload, then type MEASURE to consent or press Enter to cancel.

```powershell
.\Test-InstalledDesktop.ps1 -Acceptance -Workload quick -RunningRevision (Read-Host 'Full F1 revision or blank') -OutputFolder $env:LOCALAPPDATA
```

Quick takes about 30 seconds after inventory. Other labels are idle (5 minutes), normal (15), active (30), endurance (60) and overnight (8 hours). Compare visible with minimized, ai-off with ai-on or desktop with boot in separate five-minute visits. Labels record operator context only. No model starts, windows close or sensors switch automatically. Only compare already authorized conditions on identical hardware and builds with matching coverage. Keep the console open. An interrupted visit can lack a final report.

### Check for interrupted setup

The Entry points column checks for nonempty files at `.venv\Scripts\python.exe`, `.venv\Scripts\pythonw.exe` and `.venv\Lib\site-packages\megalodon_windows\__main__.py` in each copy without launching anything. **Present** confirms only those files. A revision receipt can survive an incomplete install. If a required Start target is missing, the two links disagree, or the selected copy has missing or empty files, retain the reports and verify the intended build before a reviewed repair. **Unknown** includes denied access or a redirected path. Keep backups even if they have no visible references.

### Read the results

Start only, Backup only, Start and backup, and No matched link describe the shortcuts matched to each copy during this visit. A split pair can point to two copies. Check the selected build and F1 before drawing conclusions. No matched link never authorizes cleanup.

The Processes column shows the maximum workers observed together and how many observed intervals had more than one. For example, 2/3 with multiple means two intervals had several workers and one had a single worker. Missing intervals stay outside that denominator. For Suricata, compare the workload with desktop inspection activity before investigating overlap. Keep both sensors enabled. The resident reading count uses all requested intervals so a partial memory peak is visible.

1. Confirm Windows, CPU, RAM and adapters first. F1 is an operator observation. Compare the required Start links with the receipt. A mismatch can mean a still-running prior desktop. Record it before separately approved reopening. A repeated receipt shows shared revision text only. File sizes are logical bytes with a shared 100,000-entry and 30-second budget. Missing receipts, unknown sizes and unresolved backup links require review. Keep all copies, databases, rules and rollback materials.
2. Check task visibility, state, action match and scheduler result separately. A running task can report a nonzero in-progress code. Check the expected startup monitor, startup plus minute expiry maintenance and startup plus daily 03:00 update in Task Scheduler when visible. If denied or absent from this view, request authorized confirmation from the administrator. Avoid reinstallation based on visibility alone. Desktop updates do not establish the version or integrity of these tasks.
3. Review the first monitor pair, then the count of 15-second windows needing attention. Check feed dates separately. A heartbeat can advance while capture is incomplete. A generation change, drop, reset, counter gap or clock anomaly warrants review. Rule additions do not count packets prevented.
4. Compare the number of usable CPU intervals with the requested total. Process CPU is normalized by logical processors. A delay of at least one full interval skips overdue slots and resets the comparison. Look for skippedSlots in report.json and gaps in sample numbers. Repeat an interrupted workload before comparing performance. The CSV gives working set and private commit in bytes, threads, handles and process transfer deltas every five seconds. Transfers can include non-disk I/O. Shared pages can occur in several working sets. Do not sum them as unique physical RAM. Read database and WAL lengths independently.
5. Process names, module arguments and the dedicated browser profile are hints. Shared tools, hidden arguments, browser children, short jobs and multiple workers complicate attribution. Missing data cannot establish zero cost. Multiple workers do not prove duplicate service ownership. GPU memory counters are system snapshots. Capacity, engine history, dependency consistency, startup latency, actual AI inference and boot recovery still require separate evidence.

For rollback, stop using the candidate checker and keep its output private. Declining an app-only rebuild leaves the existing installation selected. Never switch a backup shortcut based on a matching revision alone.

## Review an existing visit offline

Open the reviewed checkout's `tools\resource-session.cmd` and choose **15**. Enter the absolute visit folder or ZIP path without quotes. See [review steps and limits](../docs/workstation-validation.md#review-an-existing-windows-visit). Menu 11 remains for single-process sessions. Keep reports local.
