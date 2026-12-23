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
shortcut can be intentional. Missing inspection coverage stays unresolved.
Folder counts include possible older copies and backup directories. They
cannot establish that a rollback will work.

The check waits 12 seconds between readings because the normal publication
interval is 10 seconds. A repeated timestamp or changed rule generation
blocks comparisons. A decrease may indicate a reset. Kernel drops cover only that
counter. Retained entries are a limited window over alerts. Rule additions
count actions separately. No count establishes login success or a blocking
failure. UI actions, native recovery and installer acceptance remain separate.
