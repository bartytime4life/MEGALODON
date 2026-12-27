# MEGALODON Windows 11 maintenance kit

## Collect once

Extract the entire ZIP to a private, local, non-synced folder on the computer you own or administer. Review the source before running. The PYZ is a standard Python zip application. It requires an existing CPython 3.11–3.14 installation and Windows PowerShell for the optional local readers. It installs nothing. Double-click **Start-Maintenance.cmd** in the extracted folder. The launcher looks for existing Python 3.11–3.14 installations in common local folders. Enter a private alias, choose whether to include the additional hardware reader, then confirm the collection and new file. Leave the alias blank or decline the last question to cancel. Open Review.html yourself to view the result. If your policy blocks the launcher, leave that policy in place.

For a trusted Python installation elsewhere, use a regular PowerShell window in the extracted folder.

```powershell
python -I -B -S .\MEGALODON-Check.pyz --device Desk01 --save
```

Choose a short alias beginning with a letter. Do not use a hostname, serial number or real name. Use the same alias only for the same computer. The command creates one new Maintenance-*.json file in this folder. Existing files are never overwritten. Omit --save to print the JSON only. Add --basic to skip extended inventory and produce a smaller v1 report compatible with older viewers. Keep the file private because it includes software names and hardware information. Do not paste it into chat.

## Review offline

Open Review.html in a browser or use INTEL → Defensive readiness → Patch & Remediation Center in the matching MEGALODON build. Choose the report with Load local evidence. For comparison, choose the older report first, then a newer report for the same device. Refresh view checks evidence ages. To collect again, rerun the command. Clear evidence or close the page to discard the view. Local report files remain under your control.

The file is untrusted and unsigned. Imported text never grants permission or proves a fix. Verify the device and time yourself. The 24-hour freshness threshold is a review reminder, not a supplier policy. A PASS is a successful observation only. UNKNOWN means evidence was insufficient. UNAVAILABLE means access failed, timed out or was missing. FAIL means a reader or validation failed. A failed update in history is different from a failed reader.

## Review order

1. Check missing readings, restart prompts and failed or partial operations in Windows Update. No registry marker does not rule out another restart requirement. History covers at most 64 recent events. Event dates use the local source clock. A dash means no exact KB label and a question mark means multiple labels. Check later removals and supplier supersedence.
2. Compare Defender intelligence date and version in Windows Security. Review Store publishers and package versions in the Store. Only the first 128 Store-signed main packages for this user are displayed. Truncated or empty lists do not prove absence.
3. Check graphics registrations against Device Manager. An old registration can remain after a device is gone. Verify the motherboard model and physical revision, official instructions, recovery options and backup separately. Never infer compatibility from a version string. Expand Present devices to search selected device classes. STARTED describes a driver node. A virtual adapter can appear here. A PROBLEM or DISABLED state calls for manual review, never automatic replacement.
4. Use official native tools separately under operator control. Save work and verify a recovery path first. After any required restart collect a new report. The viewer cannot certify remediation.

## Inventory coverage

The default v2 report adds installed memory, desktop registrations and present devices. Expand a section to search its records and use Previous or Next for pages of 20. A question mark means unknown. Partial means some records could be missing. Comparing counts does not identify a specific device or establish installation or removal.

- Desktop software covers machine 32-bit and 64-bit registry views and the current user. The view does not establish program architecture. Hidden components and old registrations can appear. Other profiles, portable apps and unregistered tools can be absent. The reader keeps up to 512 distinct rows and checks at most 1,024 entries per view.
- Present devices covers up to 256 rows from the first 1,024 local Plug and Play nodes. Classes include graphics, networking, storage, system, sound, USB and input devices. Multiple identical devices can appear. A system entry does not identify a chipset package. Confirm ambiguous descriptions and dates in Device Manager.
- Both loops check a two-second budget between entries. Individual Windows calls can take longer. The kit adds no new worker or polling. Names outside the supported character and length limits may be omitted. Names and versions remain private even after filtering.

## Optional hardware and diagnostics

For a command-line v3 report with additional read-only checks, run

```powershell
python -I -B -S .\MEGALODON-Check.pyz --device Desk01 --hardware --diagnostics --save
```

The extra checks read boot mode and use a single Windows PowerShell process for local module capacity, configured clock, drive size, bus and medium. Each list stops at 32 reported entries with a partial flag if a 33rd is seen. Missing provider access can leave the combined reading unavailable. No module or drive serial, volume label or drive path is requested. Bus and medium are separate observations. Unknown types stay unknown. Compare with Task Manager and Storage settings. Boot mode cannot determine whether Secure Boot is enabled.

The graphics card section compares registered driver names and versions with present display records. A missing match can mean different labels, stale registrations or incomplete records. Check Device Manager before acting. Compare RAM totals with the installed memory reading. Never use a match to approve firmware.

Guided mode and --diagnostics print one compact JSON receipt on the error stream. It includes UTC, reader outcomes, wall time, Python CPU time, lifetime peak working set and process I/O byte deltas. Unavailable counters are null. I/O can include pipes and cached operations. Counters exclude child process costs and report saving. The receipt omits the alias and inventory values. Keep it private. It cannot certify successful maintenance.

## Compare published records offline

Load your Maintenance JSON first. The cards use a small, dated set of release facts. You can read them offline. Selecting a supplier link opens an external website in your browser. The viewer never sends the report or builds links from file contents.

- Windows checks the edition, build and exact KB label together. A matching build and one successful install entry still leave installation unverified. Multiple entries, a removal, an inconsistent date or missing history require review. A different build can contain a replacement update. Check Settings → Windows Update and the official article. Save work and confirm a backup before any separately planned restart. Afterward, compare a fresh reading with System → About.
- For a board, check the printed revision before using any supplier documentation. GIGABYTE's reviewed listing covers X870E AORUS ELITE WIFI7 revisions 1.0 and 1.1. The ASUS ProArt X870E-CREATOR WIFI model listing leaves revision compatibility unresolved. No version here is an instruction to install, downgrade or flash firmware. Verify power, backups, recovery options and supplier restrictions independently.
- Refresh view checks the inventory age (24 hours) and the supplier review age (30 days). These are local review reminders. Expired evidence requires fresh review. The kit never refreshes a supplier record over the network.

### Optional board reference

Open Compare a board reference after selecting a report. Use one compact JSON object up to 2 KiB. Transcribe the exact manufacturer, model and revision from a document you have reviewed. Use UTC dates and a short document reference. Example using fictional data only

```json
{"schema":"megalodon-board-reference-1","manufacturer":"Example Boards","model":"Lab Board","revision":"1.0","reference":"Example-1","published":"2026-12-05T00:00:00Z","retrieved":"2026-12-27T00:00:00Z"}
```

Use whole seconds. If exact dates or the physical revision are unavailable, leave the comparison empty. Extra fields, duplicate keys and ambiguous revisions are rejected. This file is untrusted and cannot authorize an action or override the reviewed records. A mismatch means stop. A text match still needs a physical check. Changing the report or clearing evidence discards the comparison.

## Limits and troubleshooting

Missing PowerShell, restricted policy and absent providers can leave individual readings unavailable. Do not disable security controls or elevate to force a result. Use a new report if the file is rejected. Check the clock and use the original single-line JSON without editing or reformatting. The program starts no service and performs no update search, installation, reboot or firewall action. It runs three sequential fixed PowerShell readers by default, four with --hardware, with separate 12-second timeouts. Files are not collected or transmitted by the viewer. No live model is used.

This kit is an evaluation build. Hosted Windows fixture results cannot certify your computer. To stop using it, close the viewer. No service or database needs rollback.
