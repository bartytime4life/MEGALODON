# Local security knowledge and patterns

## Using it

Operational model generation remains blocked by the [UNBOUND release fence](qwen-runtime-unbound.md)
for every model family. Explicit catalog/selection and the separate fixed READY
diagnostic do not lift that hold. The explanation contracts below describe the
implemented review pipeline and retained results, not authority to activate
operational inference in this release; facts and coverage remain readable
without a model.

Open **Setup → Local AI → Knowledge and automatic review**. Three preferences control local
baseline learning, automatic explanations, and daily public-reference updates.
The HUD's **Review activity** link opens Findings. Each review answers **What
happened**, **Why it matters**, and **What you can do**. Measurements, source
references, alternative explanations and missing information are under Details.

In **Search the local security library**, enter a CVE ID or an ATT&CK
technique ID such as `T1046` or `T1071.004` by itself for an exact lookup.
Case and surrounding spaces do not matter. Use words to search titles and excerpts.

A CVE lookup checks the CISA Known Exploited Vulnerabilities (KEV) records
in the active library. Only a unique matching ID counts. A mention in another
entry does not count. The bundled starter is a subset and serves as fallback
if the active index cannot be read. A missing ID does not trigger fallback.
Check **Sources, freshness and licenses** for coverage. A match alone cannot
establish whether your computer is affected, and a missing result cannot clear it.

Reference results belong to the submitted search. Editing the query clears its
old results, and an older response or error cannot replace a newer search.
When a status refresh reports a different reference library after an update,
rollback or fallback, the HUD clears the previous result and ignores late
replies. It keeps your query so you can choose **Search references** again.
Saved device reviews likewise follow the current selection, including returning
to a previously selected address.

When local learning is off, the HUD says **Local learning paused**. Saved
baseline progress and reviews remain available; a separately running explanation
is identified as work on saved activity.

The endpoint inspector uses the same committed-evidence explanation pipeline.
The selected Ollama model is preserved. This feature retrieves reference text;
it does not train model weights. Background analysis proposes only. Inventory
refresh, file scanning and containment use the existing operator-reviewed
defense routes. Model text never becomes a command.

## Read the INTEL visuals

Start with **Stories**. Choose a local measure to jump to its evidence card.
Flow rows are retained TCP or UDP summaries with a port. Flagged DNS rows
come from saved findings. Recorded changes count saved entries, while the
detail card can also derive comparison leads. Eligible hours cover one
source group and count only completed hours accepted for learning.

Select a start date below the slider to replay through that block. Each
block has 24 UTC hour slots starting at the reader’s first hour. The final
slot can be partial. Teal bars count returned flow rows on the same scale
across the visible replay. A dash means no rows returned, and stripes mark
later windows. **Latest hour** returns to the latest saved snapshot.
When the latest view has no flows, use the slider or check **Sensor coverage**.
Missing records cannot establish inactivity.

**Public incident reports** follow the Atlas filters and exclude partial UTC
days. Violet columns show matching reports by date. Stripes mean that
no matching rows were returned for that date. When the local measures are empty, the public context moves above the
detail cards. The Atlas bar divides matching reports by source. Select a
source to focus the map and list, or choose **All sources** to compare them.
A missing source, an excluded source and a loaded source with zero matches
have distinct labels. Reporting periods differ. A report alone cannot link
a public incident to this computer.

## Review defensive readiness

Start in **INTEL → Defensive readiness**. Package inventory opens the saved osquery DEB count and observation time when available. A count cannot identify installed versions. Use a separate, trusted inventory to check the product, release and version against the publisher’s guidance. Local patch status stays unknown here.

**Patch readiness · Ubuntu** summarizes the selected Ubuntu notice file. Select **Compare source names** to use the same page-local list as Stories. The summary covers the whole file regardless of the replay hour or notice filters. It makes no requests. The separate **Show CVE details** control can request missing [CVE records](cve-records.md) when permitted.

| Measure | How to interpret it |
| --- | --- |
| Notices with name matches | Each notice counts once if any source name matches exactly. A blank or invalid inventory gives Unknown. A valid list with no overlap gives zero. Neither establishes local patch status. |
| Notices with CVE IDs | Counts notices with at least one validated structured ID. An empty or unusable list provides no comparable ID. |
| Published CVE records | Counts published records against distinct IDs across the file. Rejected and unavailable records stay separate. If no records can be verified the result is Unknown. |
| Supplier statements | Counts statements on published records by reported status. A shared record contributes once. Statements may describe different products or versions. |

The oldest usable local save day and its coverage show how much date evidence is available. Invalid and future save days are excluded. The latest notice date cannot establish file freshness or the date of the pasted inventory.

Open **Manual review** to see every notice, with name matches first and file order within each group. A **Review** button clears both notice filters and focuses the selected local card. Check its release and package rows against trusted installed versions and the supplier’s guidance. There is no saved completion state. **Clear list** removes names independently of **Clear notices**.

Ubuntu totals cover the entire selected page, even when the list is filtered. ABB counts vendor fix labels in one selected advisory. Repeated labels can cover different products. Zero means the file supplied no such labels. Selecting an index replaces the advisory preview. Clearing or rejecting a file removes that supplier’s totals.

Open **Sensor coverage** to check for gaps, then **Incident investigation** to review a finding on its own evidence. The links do not correlate findings with notices or start a scan, update or block.

### Guided Ubuntu maintenance

In **INTEL → Defensive readiness → Patch readiness · Ubuntu**, use **Choose Ubuntu notices** to select an existing local notice page. Return to **Patch & Remediation Center**. The picker lists the whole page regardless of search filters. Select the exact notice, Ubuntu release, source name and published version. Confirm the file against the supplier before relying on it. The Ubuntu link opens an external site only if you choose it. Stay offline by using a separately reviewed copy.

1. Check installed packages and release against the notice. The Stories list contains names only. An osquery count, KEV match, CVE statement or published source version cannot establish applicability. Stop on uncertain identity, stale evidence or conflicting versions.
2. Open **Prepare maintenance and recovery**. Verify backups and a recovery path, then schedule downtime. Any update is your separate decision in the native updater.
3. Recheck the installed source version, history and restart prompt. Use a short alias such as Lab-01, never a real hostname or credentials. Leave unavailable versions blank. **Record observation** adds a timestamped manual entry. Enter another after a restart.
4. Filter history by alias. The newest report per alias, release, source and notice contributes to the counts. Earlier entries stay visible. Failure takes priority over restart in the label. Both remain in the evidence. A matching string only compares the reported after value with the published text.
5. **Clear session notes** removes all device entries. Reloading, clearing notices or choosing another file (even an invalid file) discards them too. The limit is 32 entries. No export, disk history or automatic verification is provided.

### Windows maintenance and independent local checks

Open **Patch & Remediation Center → Maintenance platform → Windows**. No Ubuntu file is needed. Compare the matching KB in Windows Update history with the edition and OS build in System → About. Record the KB, optional before and after builds, restart prompt and outcome. Switching platforms keeps recorded entries and resets unfinished inputs. **Clear session notes** and replacing the Ubuntu file clear both platforms. Microsoft timeline entries are release metadata only. A missing KB can reflect supersedence. The [Microsoft Update Guide](https://msrc.microsoft.com/update-guide/) is an optional external reference.

Choose **Update channel** before recording a Windows observation. Each channel keeps separate records within the same 32-entry limit. Changing channels clears unfinished fields. Review the provider locally and use a short alias for each app or component. Never enter credentials, recovery keys, serial numbers or paths.

| Channel | What to check before and after maintenance |
| --- | --- |
| Windows Update | Compare the KB number, OS build and restart status. Only this channel uses the optional KB history check below. |
| Microsoft Defender | Compare the security intelligence version and time in [Windows Security](https://support.microsoft.com/en-us/windows/security/threat-malware-protection/virus-and-threat-protection-in-the-windows-security-app.). Keep engine and platform versions separate. A failed refresh warrants review with the administrator or supplier. |
| Microsoft Store | Match the publisher and app in the [Store](https://support.microsoft.com/en-us/accounts-billing/get-updates-for-apps-and-games-in-microsoft-store). Back up local data, then check the app version and reopen it after maintenance. |
| Manufacturer driver | Compare the provider, date and version in [Device Manager](https://support.microsoft.com/en-us/windows/hardware/drivers/update-drivers-through-device-manager-in-windows) with the official hardware maker’s guidance for the exact Windows release and architecture. |
| BIOS and firmware | Stop on any model or revision uncertainty. Review reliable power, backup, recovery access and vendor instructions. Only generic preparation guidance is available. |

These are manual observations. Nothing queries Defender, the Store or a manufacturer, checks for downloads or infers applicability. Documentation links are optional external references.

The optional terminal checks run separately, once, from the root of a reviewed checkout on an authorized computer. They need no elevation. The browser never invokes them, accepts their output as proof or sends inventory anywhere. Do not run a command copied from an untrusted advisory.

**Ubuntu** — use the following argument order, replacing each uppercase label. Use the reviewed codename, source and published source version from the notice. Identify the corresponding binary package and architecture separately in local package inventory. Stop if the mapping is uncertain.

```bash
python3 -B -m megalodon.maintenance_check ubuntu RELEASE BINARY ARCH SOURCE VERSION
```

The helper checks Ubuntu identity in a bounded local OS release record, then reads one binary and architecture with a fixed [dpkg-query](https://manpages.debian.org/bookworm/dpkg/dpkg-query.1.en.html) invocation. It uses the existing 64 KiB / 15 second output reader. VERIFIED means the local package database reported one installed binary with that exact source and source version at observation time. The binary version may differ. The expected value is operator supplied. This cannot authenticate the notice, prove package origin, inspect running code or establish that an installation event occurred. A different source version means REVIEW_REQUIRED, including backports. A missing, ambiguous or held record can return UNKNOWN.

**Windows** — use PowerShell in the checkout root.

```powershell
py -B -m megalodon.maintenance_check windows
```

The default Windows check still reads only CurrentBuildNumber and UBR in the 64-bit CurrentVersion registry view and compares the build with the running OS. It starts no history reader. Use the following optional commands from a reviewed checkout on your own Windows computer. Replace these **synthetic** KB labels and build with reviewed values.

```powershell
py -B -m megalodon.maintenance_check windows --kb KB1234567
py -B -m megalodon.maintenance_check windows --kb KB1234567 --replacement KB2345678 --expected-build 12345.678
```

1. Find the original KB in the relevant supplier release history. For a cumulative replacement, first verify the documented relationship, product, edition, release, architecture and exact resulting OS build. Omit the replacement pair when uncertain. Neither numeric order nor a newer build proves coverage.
2. Read `requested` and, if supplied, `replacement`. The newest matching operation controls. An INSTALL with SUCCEEDED records a historical success. UNINSTALL with SUCCEEDED records a removal. Partial success, failure, cancellation and unfinished operations remain distinct. Multiple update identities for one label, conflicting labels for one identity or tied latest events are ambiguous.
3. Check `examined`, `truncated` and `unlabelled`. The helper reads up to 64 recent operations, including unrelated updates. The KB label comes from a single exact token in an event title. A missing label, cleared history or truncated window cannot establish absence. The event date is shown as supplied by the local reader, without an inferred time zone.
4. `BUILD_AND_INSTALL_HISTORY_MATCH` means the candidate has a successful install event, later than the original event if present, and the current build matches the operator-supplied value exactly. The relationship remains operator supplied. A different build or conflicting evidence leaves the comparison INCONCLUSIVE. No supersedence chain is inferred. Both outcomes require review.
5. Confirm the current servicing state and restart prompt separately. Recheck after a required restart. The history helper never marks the PC remediated, a KB currently installed, or dashboard notes verified.

Only an explicit KB lookup launches the fixed, noninteractive Windows PowerShell reader. It uses the local [Windows Update Agent history](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-queryhistory) with online search disabled. No update search, download, installation, elevation, scheduled task or network request is requested. The KB arguments stay in Python. The reader returns only operation dates, update IDs and revisions, [operations](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/ne-wuapi-updateoperation), [results](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/ne-wuapi-operationresultcode) and bounded KB labels. Titles and descriptions are never printed. Timeout (12 seconds), inconsistent counts, malformed output or an unavailable reader leave history UNKNOWN. No third-party runtime package is required.

Both helpers print one local JSON result with a UTC observation time. Exit 0 means an observation is available, including REVIEW_REQUIRED. Exit 1 means UNKNOWN or DENY. Stage 0 admission denies collection. Neither helper persists results or changes the manual history. Treat prior observations as historical whenever state may have changed.

#### Import a Windows workstation report

Follow the [Windows maintenance kit](windows-maintenance-kit.md) to create one local report. To build the kit from the repository root, run `python -m tools.build_maintenance_kit MEGALODON-Windows11.zip` with a new output name. The portable viewer and INTEL use the same DOM code. No local server is required for the kit.

The operator starts `maintenance_snapshot.py` separately. It checks workstation type and build, reads each source once, and emits a compact report. The dashboard never launches it. The optional --save flag creates one new file exclusively. Keep report files out of source control. The display reader lists registrations. A separate v2 reader requests present Windows device nodes without initiating a hardware rescan. A restart marker is positive evidence for review. Its absence cannot clear other restart requirements.

The Windows v1, v2 and v3 envelopes use exactly schema, platform, device alias, UTC observation time and checks. Each fixed check contains a reader outcome and a bounded value or null. `dashboard_maintenance_snapshot.py` accepts only original compact JSON up to 32 KiB for v1 or 256 KiB for v2 and v3, rejects extra fields, invalid dates, duplicate keys and oversized collections, and renders text without markup interpretation. It holds at most two consecutive reports for comparison. A newer selection cancels an older pending read. Clear evidence discards both reports. Neither manual notes nor file content can assign VERIFIED. A file may have been changed even if all format checks pass. Other platforms and supplier applicability are outside this envelope.

The v2 extension in `windows_components.py` reads installed KiB, fixed application registration values and selected Plug and Play classes with driver metadata. It omits device identifiers, installation paths and uninstall commands. Names can still contain private information. Treat the entire report as private. The viewer validates row shapes, caps and state labels before display. Lists render on expansion in pages of 20. Use `--basic` to skip all three new readers. See the [kit instructions](windows-maintenance-kit.md) for limits.

Optional v3 adds boot firmware type and two lists of bounded numeric fields from local Win32_PhysicalMemory and MSFT_PhysicalDisk. The paired hardware projection is a single fixed reader under the existing timeout and Stage 0 fence. An inaccessible provider does not invalidate other channels. The desktop viewer and offline kit compare memory totals and display registration text only. These comparisons grant no authority. The optional diagnostic stream contains status, time and process counters separately from the private inventory.

#### Windows supplier evidence and review limits

The dashboard and standalone kit share the same local report reducer and reviewed links in `dashboard_maintenance_snapshot.py`. The following source facts were retrieved and reviewed 2026-12-27 UTC. Only factual identifiers, dates and links are retained. No supplier binaries, article text or redistribution rights are included. Changes require a new source check, negative controls and repository review. No service contacts these sites.

| Supplier record | Local comparison | Limit |
| --- | --- | --- |
| [Microsoft KB5135566](https://support.microsoft.com/en-au/servicing/os/windows-11/2026/12/kb5135566-windows-11-24h2-25h2-26h2-security-update), 2026-12-08 | Windows 11 24H2 build 26100.10248 for Enterprise or Education, 25H2 build 26200.10248 and 26H2 build 26300.10248 for recognized editions | A single exact successful install entry can corroborate build text. Missing, repeated, time-inconsistent or uninstall evidence cannot. No numeric or supersedence inference. |
| [GIGABYTE X870E AORUS ELITE WIFI7](https://www.gigabyte.com/Motherboard/X870E-AORUS-ELITE-WIFI7-rev-10-11/support), 2026-12-07 | F13 publication for literal revisions 1.0 and 1.1, recognized maker, exact model and a readable BIOS version | No cross-revision matching, component support decision or claim that this is the latest release. |
| [ASUS ProArt X870E-CREATOR WIFI](https://www.asus.com/us/supportonly/proart%20x870e-creator%20wifi/helpdesk_bios/), 2026-11-26 | Model listing only | The reviewed entry lacks a physical revision constraint. Withhold the firmware target. |

Inventory over 24 hours old or a source review over 30 days old suppresses release comparisons. These are review limits, not supplier policies. Refresh checks ages on demand. Store and history rows are created only on expansion. One map groups prior Store versions, with ambiguous families withheld.

The [optional board reference](windows-maintenance-kit.md#optional-board-reference) accepts one 2 KiB operator transcription. It is kept separately from signed or curated evidence, cannot supply a URL or target version, and cannot establish compatibility. The session cancels pending reads on replacement or clear. The dashboard remains loopback-only and requires no model.

#### Windows inventory checks

Run one command at a time in PowerShell from the reviewed checkout root on an authorized Windows computer. No administrator window is needed. Each invocation prints one JSON observation. Keep the output private, especially the package list. There is no background collector or automatic dashboard import.

```powershell
py -B -m megalodon.maintenance_check windows --defender
py -B -m megalodon.maintenance_check windows --store
py -B -m megalodon.maintenance_check windows --board
```

- **Defender** reads the antivirus signature version and last update time from [Get-MpComputerStatus](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus). Age is elapsed whole hours according to the local clock. A missing or future time fails closed. No policy, event history, exclusion or threat list is collected. Compare the version and date with Protection updates. Recheck after maintenance.
- **Store** reads current-user main packages with [Get-AppxPackage](https://learn.microsoft.com/en-us/powershell/module/appx/get-appxpackage) and keeps only [Store signatures](https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.packagesignaturekind). The reader uses one lookahead row to detect truncation beyond 128. Only family and version appear for each package. A Store signature cannot establish the installation channel, ownership or update availability. An empty or partial list cannot establish absence.
- **Motherboard** reads only the BaseBoardManufacturer, BaseBoardProduct and BaseBoardVersion registry values. This identifies the reported board, not the complete computer, installed firmware or a peripheral. Missing values and common placeholder strings prevent a match. Do not substitute the PC’s marketing name for the board model.

For a comparison, manually transcribe the manufacturer, model and exact board revision from the reviewed supplier document. Assign a short reference to that document. Replace the synthetic values below. Never include a serial number, path, URL or key.

```powershell
py -B -m megalodon.maintenance_check windows --compare-board "Demo Systems" "Model 100" "Rev 1.2" Guide-1
```

The record contains observed identity, expected identity, operator reference and comparison. Stop on MISMATCH, AMBIGUOUS or UNKNOWN. A revision such as `Rev 1.xx` cannot establish an exact hardware revision. EXACT_TEXT_MATCH means all three strings match exactly. It cannot authenticate the supplier record or authorize a driver or firmware installation. Verify the physical revision and vendor requirements separately.

The two PowerShell readers use fixed local commands and the existing 12-second timeout. They request no online update search. The board reader uses read-only registry access. Each result is point-in-time evidence. Neither an available update nor successful remediation is inferred.

### Maintenance evidence boundary

`dashboard_intelligence.py` owns validation and file replacement. `dashboard_maintenance.py` builds a selector on demand from those same rows (10 notices × 40 source rows maximum). It adds no polling, storage, model call, service, command, device access or automated request. Changing the Stories list only changes name matches. Manual notes are independent of those matches. The time is browser entry time, not a supplier retrieval or installation timestamp.

The [v1 observation contract](../contracts/maintenance/v1/schema.json) describes one bounded manual record. It is a review/test contract, not a new import endpoint. Both views construct manual records directly. Blank versions and null dates mean unknown. `version` is a publication label, never an inferred target. `report` is the user's statement. `state` preserves it unless a pending restart takes precedence over a nonfailure. No evidence means UNKNOWN. UPDATE_AVAILABLE, UNSUPPORTED and VERIFIED are reserved for independent evidence and rejected as manual states. A single installation check could never establish complete remediation.

| Platform | Required evidence before extending this view |
| --- | --- |
| Ubuntu and other Linux distributions | Match release, package origin and architecture with supplier applicability and fresh installed records. Respect backports and separate package managers. |
| Windows | Bind the OS build, edition, architecture and applicable cumulative update or supersedence record. Keep Store, WinGet, Defender and manufacturer channels separate. |
| macOS | Match model, OS build and supplier support statement. Separate Apple, App Store and Homebrew histories. |
| Equipment | Use product as model and before as firmware. Keep local reference labels for documentation and recovery. Require manufacturer, exact model and matching hardware revision from independent supplier evidence before any specific guidance. The contract forbids firmware targets even with a revision. No device connection. |

Keep general AI UNBOUND and release HOLD. Future explainers must use governed evidence references and ANSWER, ABSTAIN, DENY or ERROR outcomes. They cannot change state. To roll back this view, revert the feature commit and reload the dashboard. There is no database migration or host action to undo.

## Map reported cyber incidents in INTEL

Open **INTEL → Incident atlas**, MEGALODON's own incident map. It opens with
locally cached data when available. The panel shows incident counts by country,
incidents over time, the most targeted countries, the most active groups and
initiators, the most hit sectors and the incidents newest first. Use the chips
for time range (7 days to all time) and source, search for any text, or select
a country on the map, a bar in the chart or a row in a ranking to filter.
Active filters appear as chips you can remove one at a time.

- **What the data shows** lists facts computed from the current selection: the
  change over the last 7 days against the week before, a group whose count rose
  most over 30 days, groups first seen in the last 30 days, the share of the top
  three countries, the most hit sector and the busiest day. Select a fact to
  focus the atlas on it. The 7- and 30-day windows end at the newest report in
  the data, not today.
- Select **Top 3 countries** to open every report mentioning at least one
  of the three countries. A joint report appears once. The **Any of** chip
  keeps those countries fixed as you change sources or dates. Remove the
  chip to see the current ranking again, or select a country on the map
  or in the ranking to narrow the filter to that country.
- **Reports by country** compares the five countries with the most tagged
  reports and the six most frequent sectors or group and initiator labels
  in those countries. The grid follows search, filters and replay. Select a
  count to pause replay and inspect its source split, date range and newest
  title. **Show matching reports** applies both filters and focuses the list.
  Remove the filter chips to widen the view.
- The detail fraction compares the selected count with all reports for that
  country containing the chosen field, including labels outside the six shown.
  **Elsewhere** uses every tagged report in the selection that does not mention
  the chosen country, even if its country falls outside the grid. A report
  naming multiple countries contributes to only one side of this comparison.
  Brightness is relative to the largest displayed count. The coverage line
  separates missing tags from rows outside the grid. A multi-country report
  can appear in several cells but counts once in coverage and the top-three
  share. Each source row is counted separately. Reports from two sources
  may describe the same event. These counts cannot establish local exposure.
- **Latest reports** shows the five newest incidents. Rows that arrive while
  the tab is open are marked **New**, and their countries get a yellow ring on
  the map, as do countries with reports in the last 3 days. The strip also says
  roughly when the next check is due.
- **Replay** steps through the chart's periods (days, weeks, months or years,
  depending on the span) and redraws the map, totals and rankings for each.
  Drag the slider to jump, pick a speed, or tick **Build up over time** to
  accumulate instead of showing one period at a time.
- Totals count up, bars grow and cards fade in when data or filters change.
  With the system's reduce-motion setting on, all of that is still and the
  rings are drawn without animation.

Scheduled downloads are off by default. Use a saved file to stay offline.
**Update now** requests a one-time refresh. To schedule downloads from the two
publishers, enable automatic updates under **Sources, updates and licenses**.

| Source | Fetched from | Schedule | License |
| --- | --- | --- | --- |
| ransomware.live recent victims | `https://api.ransomware.live/v2/recentvictims` | every 6 hours by default; choose hourly, every 6 hours or daily next to **Update now**, which itself waits at least 30 minutes to match the publisher's cache | non-commercial use with attribution ([terms](https://www.ransomware.live/t&c)) |
| [EuRepoC Global Dataset of Cyber Incidents](https://zenodo.org/records/14965395) 1.3 | the record's global dataset CSV | weekly, conditional request | CC BY-NC 4.0 |

Downloads run in the background schedule or after **Update now**, never when
the page reads data. They use the same fixed-URL, no-redirect, size- and
time-bounded worker as public security references. Only dates, names, groups,
sectors, country tags and EuRepoC incident IDs are kept, in
`~/.local/share/megalodon/incidents` (private, about 1 MB). Links,
screenshots, onion addresses and descriptions are discarded. A failed update
keeps the previous copy. The schedule retries within an hour when enabled.

For an offline PC, choose a saved ransomware.live JSON (4 MiB) or EuRepoC CSV
(16 MiB) under **Use a saved file instead**. It replaces that source in the tab
until reload.

The map is a local document built from the bundled MapLibre library and
Natural Earth outlines. Country shapes carry one added ISO code
(`country-shapes.geojson`); small countries without a 1:110m shape appear as
dots at their label point from `megalodon/country_points.py`.
`tools/build_country_points.py` regenerates both from pinned Natural Earth
files.

A leak-site claim is not a confirmed breach, an EuRepoC initiator is the
dataset's coded attribution, and countries are the publishers' tags. The atlas
says nothing about this computer or network. An incident naming several
countries counts once for each. Neither list ships with MEGALODON.

[ThreatAtlas](https://www.threatatlas.live/) maps news-reported incidents
from sources such as CISA, NCSC, CERT-EU and ransomware.live. As checked on
2026-12-16 it published no API, export, license, terms or operator, so
MEGALODON links to it from the INTEL source directory and does not fetch,
frame or import its pages.

## Compare supplier dates in INTEL

Open **INTEL → Publisher timeline**. Save the
[Microsoft release index](https://api.msrc.microsoft.com/cvrf/v3.0/updates)
as JSON or the [Cisco release list](https://www.cisco.com/.well-known/csaf/changes.csv)
as CSV. The links contact the publishers. Choose files in the matching
controls to compare them in this browser tab. Current selections in the
Ubuntu and ABB panels appear automatically.

| Source | What determines the displayed day |
| --- | --- |
| Microsoft | The reported current release time. When it predates the initial release, the row uses the initial date and flags the conflict. |
| Cisco | The indexed release time in the second column, as defined in [CSAF §7.1.13](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html). The folder year may differ. |
| Ubuntu | The notice’s publication day as supplied. Some files omit the time zone. |
| ABB | The current index entry’s update day and the selected advisory’s release day appear separately, even for the same ID. |

Records run newest day first, grouped by supplier within each day. Search
for a displayed date such as `2026-12-16`, an ID, a path or a title.
The total for each supplier includes filtered records. **Dates or references
to check** highlights Microsoft date conflicts, Ubuntu notices without
comparable CVE IDs and ABB index entries missing integrity links.
**Reported revisions** includes later Microsoft releases, later ABB index
timestamps and ABB documents with multiple numbered revisions.
**Vendor fix labels** shows only an individual ABB advisory reporting at
least one such label. The other indexes do not establish fix availability.
An empty view leaves local patch status unknown.

The Microsoft reader accepts the MSRC v3.0 updates response with 1–500
distinct release IDs up to 1 MiB. It preserves case and checks each ID
against its alias and document URL. The Cisco reader supports 1–5,000
headerless path and UTC timestamp pairs up to 512 KiB. Repeated paths
with different times remain separate. Neither reader follows file-supplied
URLs, fetches advisory documents or compares installed versions.
Clearing or rejecting a file removes only that supplier's records.
Reloading discards the timeline.

## Find publisher updates in INTEL

[News · CISA KEV, NCSC UK and CERT-EU](news-tracking.md) compares a separate,
opt-in KEV cache with exact Debian package names and the kept local EPSS edition,
and lists NCSC UK and CERT-EU headlines with the CVE IDs they name.
Its network schedule starts off. Manual supplier selections remain in this tab.

Choose a topic to narrow the directory. Topic counts include the current
search and pin filter. Bars use the full directory as their scale. Select the
same topic again or **All sources** to clear just the topic.

Search the built-in directory by publisher or category. Pin frequently used
sources and select **Pinned only** to narrow the list. **Reset filters** keeps
pins. Reloading clears them. The directory does not poll sites, read inventory
or determine whether a patch applies. Opening a link contacts the external
publisher in a new tab. Verify product versions there. A service incident
alone does not establish a security event.

## Review ABB advisory history

In **INTEL → ABB advisory history**, select a saved [ABB index](https://psirt.abb.com/csaf/abb-csaf-feed-tlp-white.json)
or a final CSAF 2.0 JSON document from [ABB advisories](https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications).
Opening either link contacts ABB. The preview reads your selection in this
tab without uploading files, following embedded links or saving history.

1. **Read an index.** Search by advisory ID or title. **Revised** means
   the entry’s update time is later than its publication time, even on
   the same day. **Missing integrity links** checks for matching SHA-256,
   SHA-512 and signature links. Their presence cannot authenticate any file.
2. **Choose a second index.** Compare both selections by ID. Expand
   **Previous metadata** for earlier values. The selected index totals
   cover that file. Filters and pages include IDs from either file.
   Selection order does not establish chronology or withdrawal. A change
   in index metadata alone cannot establish a change to the guidance.
3. **Read a document.** Expand **Release history** for its version dates.
   An index match is by ID alone. The document can have a separate release
   time. Counts reflect [CSAF remediation labels](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html)
   across products. Two vendor fix labels may describe the same update.
   Missing labels leave fix status unknown. Check ABB for applicable
   products, supported versions and current guidance.

The preview accepts up to 1 MiB per file. It supports 1–500 distinct
index IDs, up to 12 links per entry, UTC timestamps, and ABB PSIRT
documents with up to 64 integer revisions, 256 vulnerability records
and 128 remediation entries per record. This is a limited metadata
preview. It does not validate a complete CSAF schema or inspect the host.
An unsupported selection, **Clear ABB** or a reload clears ABB history.

## Preview Ubuntu security notices

Open **INTEL** or follow the shortcut in **Setup → Local AI**.
Filter current rows by notice ID, CVE ID, release, package or version. Select another
file to compare sorted source package rows for matching notice IDs. Expand
**Previous selection** on a changed card to see the earlier rows. Selection
order does not establish chronology. A missing ID does not prove withdrawal.
An invalid replacement, **Clear notices** or reloading resets the comparison.
Open [Canonical’s JSON page](https://ubuntu.com/security/notices.json?limit=10)
in your browser, save the response as JSON and select it in the panel.
The browser reads the file locally. **Clear notices** removes the preview.
The external link contacts Canonical only when you open it. **Check references
now** and scheduled reference checks never replace the selected notice file.

Choose **Compare with local KEV** to check the file against the local copy
of CISA’s Known Exploited Vulnerabilities catalog. The browser requests
the catalog IDs once and compares them locally. It sends no notice content
or search terms. **Whole file** counts distinct IDs and comparable notices
across the selection, including cards hidden by a filter. Check the edition,
retrieval time and coverage before interpreting a result. A listing cannot
establish local exposure. A miss can reflect a limited or older catalog.
Select the button again after changing files or when a library status
refresh clears the comparison.

Choose **Rank by local EPSS** to sort the selected notices by the highest
EPSS score among their CVE IDs, and show each notice's top three. The
scores come from the edition kept on this computer by `megalodon epss update`
or `megalodon epss import FILE` ([EPSS scores](epss.md)). Only CVE IDs are
sent to the local HUD, never notice content. The coverage line names the
score date, model version and FIRST's attribution, and says when the scores
are more than three days old. EPSS estimates exploitation activity across all
systems in the next 30 days. It cannot establish local exposure, and a low
score does not establish safety.

Only the notice’s own `cves_ids` and `cves[].id` lists qualify. Each list
can contain up to 128 distinct IDs. If both are present, they must agree
regardless of order. Missing, empty, invalid or conflicting references leave
the package rows visible and the notice out of the comparison. For the same
notice ID, **References changed** shows additions and removals between two
usable lists separately from changes to package rows.

Each row shows the Ubuntu release codename, source package and version
reported by the selected file. Follow the notice ID to confirm the publication
on [Ubuntu Security Notices](https://ubuntu.com/security/notices).
A publication date does not establish file freshness. This preview cannot
verify the file’s origin, installed software, eligibility for an update or
whether a fix has been applied. A missing row leaves patch status unknown.

The preview accepts 1–10 distinct visible USNs in a file up to 2 MiB,
with up to 20 releases, 2,000 entries per release and 40 source rows per
notice. An unsupported page clears the previous results. Review the
publisher’s site directly if a larger notice exceeds these limits.

## Scope of the CISA excerpts

At [the reviewed revision](open-source-review.md), the packaged
[starter](../megalodon/reference/security-v1/starter.json) records 48 of
1,731 entries for the KEV source edition `2026.10.01`. Its five source
families total 202 excerpts. A search miss describes only the selected index.
Keep the edition and subset size visible when citing the result. The CISA
open-source guidance is a separate planning reference. This documentation
update leaves the packaged starter and refresh behavior unchanged.

## See how a rule connects

**Setup → Local AI → Knowledge → See how a rule connects to ATT&CK, ATLAS and
D3FEND** draws one MEGALODON rule or review pattern, or one library entry, as
a small graph. Choose a rule and press **Show connections**, or press **Show
connections** on an ATT&CK, ATLAS or D3FEND search result. The graph shows:

- the entries the rule names (its ATT&CK ids in the rule catalog and its
  review links);
- the library's own relationships, as the publisher states them: a mitigation
  *mitigates* a technique, a sub-technique is *subtechnique-of* its parent, an
  ATLAS case study *employs* a technique;
- the other MEGALODON rules that name the same entry.

Select a node, with the mouse or with Tab and Enter, to recentre on it, and
**Back** returns to the previous centre. **Save picture (SVG)** downloads the
drawing. **Connections as a list** gives the same links as text with each
publisher link.

The graph is two steps from its centre at most and holds at most 40 entries,
12 from any one entry; the status line counts what did not fit. It reads only
the active library generation, or the starter pack while the library needs
review, and MEGALODON's own rule tables. It reads no evidence and downloads
nothing. A link is a reference link, not a statement about this network: a
mitigation listed here is one the publisher relates to the technique, not one
this host lacks. The API is `GET /api/knowledge?view=relations&key=<rule or
library id>` (module `megalodon/knowledge_relations.py`). The idea comes from
MISP's Pivotick relationship explorer; no MISP code is used.

## Reference library

The packaged starter is a deliberately small **202-document subset**. Its JSON
contains source edition, canonical URL, retrieval time, upstream SHA-256,
attribution and license text. `starter.sha256` verifies the packaged content.
Documents are selected/truncated excerpts, identified as such.

The starter reserves space within its 48 ATT&CK entries for every technique
in the rule catalog and every explicit ATT&CK workflow link. The builder
rejects missing mappings. These references provide context only. They do
not establish detection effectiveness or confirm malicious activity.

For a rebuild, use [Enterprise ATT&CK v20.1](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json)
as `attack.json`. The builder checks its SHA-256 before parsing. Review the
release, digest, license and selected excerpts together when advancing the pin.
The starter records the release separately from the date used in document IDs.
Existing active indexes and the optional update process are unchanged.

### Every ATT&CK technique, by name

Host checks name techniques the starter has no text for: `T1190` for a
crashing web worker, `T1505.003` for a web shell. The package also carries
[`reference/attack-v1`](../megalodon/reference/attack-v1/manifest.json): every
Enterprise technique and sub-technique ID from the same pinned v20.1 bundle,
with its name, tactics and status (active, deprecated or revoked), and no
descriptions. It is 8 KiB compressed, and its manifest carries MITRE's
license text and attribution.

```bash
megalodon attack lookup T1190 T1505.003      # exit 1 if any ID is unknown
```

The Defense Matrix titles a technique the starter leaves out from this
table, marked *name only; no starter text*. A test checks that every
technique ID named in the code, the docs and the README exists in the table
and is active, so a typo or a revoked ID fails CI. Rebuild it with
`tools/build_attack_table.py` from the same `attack.json`, which checks the
pinned SHA-256. The release SBOM lists it as `bundled:attack-v1`.

| Publisher | Admitted format | License / scope |
|---|---|---|
| MITRE ATT&CK | Enterprise STIX, active techniques and mitigations | MITRE license; retired objects excluded |
| MITRE ATLAS | Published format 6 YAML, techniques, mitigations and cases | Apache-2.0; aliases and custom tags refused |
| MITRE D3FEND | JSON-LD defined concepts | MITRE D3FEND license; third-party attack graphs excluded |
| OWASP GenAI | Ten canonical 2026 Markdown documents | CC-BY-SA-4.0; adapted reference text retains this license |
| CISA KEV | Official `cisagov/kev-data` JSON mirror | CC0-1.0; vulnerability context only |
| IANA | Existing verified protocol/service library | Existing attribution and lookup contract unchanged |

OWASP editions and ATLAS format major versions are fixed in reviewed code. A new
edition/format needs a code update. Changed publisher licensing blocks activation
until reviewed. Updates cannot silently change these assumptions.

Reference checks run in the local service at **08:00 local time**. The latest
missed slot is checked once after downtime. The slot is persisted before the
attempt; failure does not cause repeated downloads on refresh. Shutdown during
a check is not recorded as a failed check; the interrupted slot runs again after
restart. A clock rollback does not repeat an earlier slot. **Check references
now** retries immediately.

Requests use fixed HTTPS publisher endpoints, no proxy or redirect, and
conditional ETags. No IP observations, hostnames, prompts or reports accompany
them. ATLAS's release pointer is restricted to an approved monthly filename
within the format-6 directory. Document links are never fetched automatically.
Each download has an outer 90-second deadline in a disposable, resource-limited
worker. The worker runs in Python isolated mode from `/`, so the dashboard's
working directory, user site and `PYTHON*` variables cannot supply its modules;
only this package's own directory is added to its import path. UTF-8 JSON
structure and YAML nesting are bounded before object materialization.
Cancellation kills and reaps the download worker.

The private `knowledge` directory beside managed evidence has a separate
**512 MiB maximum**. It holds immutable SQLite FTS5 generations, compressed
source bodies for conditional updates, provenance, relationships and an
activation manifest. Each generation is capped at 160 MiB, allowing an active
generation, its predecessor and staging. Updates need this headroom and a
16 MiB free-disk reserve. Failed validation, interruption or insufficient
space leaves the active version in place. Activation replaces the manifest
atomically; **Use previous library** swaps the retained generations. A failed
index read, including corruption detected after launch, switches status,
search and pattern references to the verified packaged starter with a fixed
review warning. These reads do not repair files, change the manifest, start an
update or download anything. The damaged generation and last good predecessor
remain available for explicit recovery. Restoring file bytes alone does not
clear the warning; a validated rollback or successful activation does.

Fallback exposes `starter:<SHA-256 of the packaged starter>` as its serving
generation, so source attribution and cached explanations can distinguish it
from the failed index. Stored active/previous identities stay unchanged during
fallback reads. Digest-cache qualification includes device and change time,
and file identity is checked around hashing and each index read. This detects
observed local index changes; it is not protection against an owner who can
rewrite the application, reference files and trust metadata together. The next
successful update keeps the last good predecessor as the rollback target
and retires the damaged generation. If an update activates but its final status
cannot be saved, the status reports the activation rather than a failure.

`pip install .[knowledge]` supplies PyYAML for ATLAS updates. The Linux installer
includes this supported extra. The packaged starter works without PyYAML.

## Measurement and learning

Pattern work uses committed, qualified historical pages and existing offline
heuristics. It starts no packet collector. Packets and flow summaries stay in
distinct groups. Sensor, interface and source device identify each baseline.
Qualified packet rollups supply weighted protocol/port counts; lost per-packet
timing is never reconstructed.

Completed hours are compared with the preceding seven days. A group needs
**24 distinct eligible hours**. An eligible hour has at least 20 observations
spanning 50 minutes, no associated finding for that device, and no known
truncation or read gap. This is not proof of complete capture. Unknown sensor
health remains unknown.

New ports need five observations. Protocol/service shifts need five observations
and an exact, unrounded 20-percentage-point difference. The existing
regular-interval rule applies to flow observations, not packet ACK timing. Port-53 bursts count observations,
not verified DNS queries. Inventory comparisons never infer departure from
absence. Ordinary backups, updates and scheduled tasks can produce candidates.

One hourly read is bounded to 20,000 returned rows, 80,000 scanned rows and an
eight-second work budget. At most 128 traffic identities are grouped; timing
checks retain at most 2,048 observations per group. Busy/incomplete windows
disclose limits and cannot train baseline-dependent alerts. These bounds are
not a claim of full high-volume server coverage.

The reader selects qualified originals or compact replacements, not both.
Separately observed sensors are never summed into one network total. Ports,
service labels and periodic traffic cannot establish a particular installed
application or AI-assisted attacker. KEV applicability requires an explicit CVE
or independently verified affected product/version evidence; search results
themselves remain context only.

Baselines, candidates, feedback and AI receipts use managed evidence segments.
Their timestamp is the oldest source used, including comparison hours. Missing
source segments invalidate derived records; verified compact replacements can
preserve provenance. Dependencies are committed alongside the segment data and
recovered after restart. Cases and reports inherit those dependencies. Source
retirement reclaims dependent segments; mixed segments may expire early. Action
ledgers keep review identifiers rather than longer-lived copies of explanations.
Up to 256 source segments can support a comparison; larger sets report a gap.
Hour completion is checkpointed after candidate persistence.

### Exact comparison arithmetic and indexed history

For a label with current count `n` out of `C` and baseline count `b` out of
`B`, the share change in percentage points is `100 × (nB − bC) / (CB)`.
Admission compares the integers `100 × abs(nB − bC)` and `20 × CB` before
rounding. A 19.96-point difference therefore stays below the 20-point threshold,
even though its one-decimal display would be 20.0. Exact 20-point changes
remain eligible. Display values round the exact fraction to one decimal with
ties to even. Counts may exceed floating-point precision after compaction and
aggregation; [Python's rational arithmetic](https://docs.python.org/3.11/library/fractions.html)
keeps this display step separate from the integer admission decision.

A 20-point change in a small hour can be chance: 9 of 20 records against a
learned 25 % share is 20 points. Since December 17, 2026, admission also needs a
two-sided score (Wilson) test against the learned share `p = b/B`, kept in
integers by scaling with `B²`: `(nB − bC)² > z² × C × b × (B − b)` with
`z² = 10.83` (z ≈ 3.29, a two-sided chance of about 0.001 under a binomial
model). From about 68 current records up, every 20-point change passes, so the
test only removes small-sample candidates. The learned share is treated as
known, and records within one hour are not independent, so the 0.001 is a
property of the model, not a measured false-candidate rate.

One hour runs one such test for every protocol or service label of every
device group, which can be hundreds of tests. At 0.001 each, a few hundred
tests would let through about one chance shift every few hours. Since
December 20, 2026, the shifts that pass are also held to the
[Benjamini–Hochberg](https://doi.org/10.1111/j.2517-6161.1995.tb02031.x)
false discovery rate of 5 % across all of that hour's share tests. Each test's
two-sided normal p-value is taken from the same score statistic. An unchanged
share counts as p = 1, and a label new to the learned hours counts as p = 0.
The k-th smallest p-value must be at most `k × 0.05 / m`. This only ever
removes shifts, and it changes nothing while an hour runs 50 tests or fewer.
It is step-up, so one strong change lets a nearby borderline one through. A
shift it removes is counted in the hour's gaps, never dropped in silence.

`NEW_DESTINATION_PORT` also asks how often this device's ordinary hours bring
a port, since December 20, 2026. It is a Good–Turing estimate for hours: hold
one learned hour out and count the ports no other hour had. Over all `T`
learned hours that total is `Q1`, the number of ports seen in exactly one
hour, so `Q1 / T` estimates how many never-seen ports an ordinary new hour
brings. Above 1 in 20 (two such ports in 24 hours), the device is in ordinary
port turnover and a new port there is left out. The hour's gaps count those.
A reported candidate carries `ports_in_one_hour` and `new_ports_per_hour`, so
a reader can see how unusual a new port was for that device.

`VOLUME_SPIKE` compares one group's record count in the completed hour with its
learned finding-free hours. It is raised when the hour has more records than
every learned hour and at least three times the median learned hour. The first
condition is distribution-free: if hours were exchangeable, a new maximum among
`n + 1` hours would have chance `1/(n + 1)`, at most 4 % with the 24-hour
minimum. The ratio keeps ordinary busy hours out. Hours with fewer than 20
records are never learned, so a busy hour after many quiet ones is compared only
with the busy hours that were learned. It counts records, not bytes, and does
not model time of day.

`VOLUME_DROP` does model time of day, since December 20, 2026. It runs an
additive Holt–Winters forecast ([Winters, 1960](https://doi.org/10.1287/mnsc.6.3.324))
over the group's learned week of hours, with a 24-hour season and fixed
smoothing (level 0.2, trend 0.01, season 0.3). The model is not fitted, so the
same history always gives the same forecast. Hours with no learned sample take
the forecast and do not update the model. The residual scale is 1.4826 × the
median absolute one-step error over the hours after the first day, and never
less than one record. An hour is a drop when it is more than 4 scales below the
forecast and at most a third of it. It needs 72 learned hours, a forecast of at
least 30 records, at least 48 residuals and two learned samples at the same
hour of the day. A device that sends nothing at all has no group that hour, so
complete silence is not compared. A drop can mean a lost capture, a stopped
service or a switched-off device, and also a holiday or a finished download.

`VOLUME_SHIFT` looks for a level that changed and stayed changed, which no
single hour may show: a device that doubles its traffic for a day never has to
beat its busiest learned hour. Since December 20, 2026 each learned hour and
the completed one become `log((count + 1) / (m + 1))`, where `m` is the median
count at that hour of the day over the learned week (two samples needed). That
takes the daily cycle out. Bayesian online changepoint detection
([Adams and MacKay, 2007](https://arxiv.org/abs/0710.3742)) then gives the
posterior over how many recent hours belong to the current run, with a
Normal–Gamma model (Student-t predictions, prior standard deviation about 0.3)
and a changepoint hazard of one a week. A shift is reported when the most
probable run holds 6 to 48 hours including the completed one, at least 90 % of
the posterior is on such runs, and the run's mean differs from the hours before
it by a factor of at least 1.75 either way. It is reported once, the first hour
this holds. It needs 72 learned hours. On simulated seasonal traffic with
log-normal noise and random bursts it reported about once in 1,200
device-hours without a shift, and caught every rise or fall of 1.75 times or
more within 30 hours. Facts: `direction`, `level_ratio`, `run_hours`,
`run_started`, `learned_hours_compared`. The pass costs about 7 ms a group.

`DESTINATION_DRIFT` asks how many of the addresses a device reached in the
completed hour it never reached in its learned week. Storing every hour's
peers would not fit in a baseline, so since December 20, 2026 each learned
hour keeps `peer_sketch`: the 256 smallest keyed 32-bit hashes of its peers
(a bottom-k sketch: [Broder, 1997](https://doi.org/10.1109/SEQUEN.1997.666900)
MinHash and the k-minimum-values estimator of Bar-Yossef et al., 2002). The
week's sketch is the bottom 256 of the hours' sketches. Its 256th value `t`
estimates the week's distinct peers as `255 × 2^32 / t`, and this hour's
peers with a hash at or under `t` are a uniform sample of them. The share of
that sample missing from the week's sketch estimates the share of new peers.
Each learned hour is measured the same way against the hours before it, once
a day of them is known, and their mean is the device's ordinary churn (at
least 2 %). The hour is reported when at least 8 peers are sampled, the new
share is at least 50 %, and a one-sided binomial tail against the ordinary
churn is under 10⁻⁴. It needs 20 peers in the hour, 72 learned hours with
sketches and 24 comparable ones. On simulated devices (pools of 50 to 3,000
peers, 2 % to 70 % churn) it made no report in 1,200 ordinary hours and
caught an hour with 70 % new peers in 81–100 % of trials, depending on the
device. Facts: `peers_this_hour`, `new_peer_share`, `sampled_peers`,
`learned_peers_estimate`, `learned_new_share`, `binomial_tail`,
`learned_hours_compared`. Hashes are keyed and truncated, so a sketch does not
list addresses. The pass costs up to about 16 ms a group.

Each hourly pass partitions retained baselines once by address, interface,
sensor and measurement. History-key selection becomes `O(H + G)` rather than
`O(H × G)`, for `H` historical rows and `G` current groups. Distribution
aggregation still visits the selected historical counts. The index holds
references for the current call only; it is not a cache that can outlive source
expiry. Existing seven-day traffic and two-hour inventory windows, distinct-hour
deduplication, input-order tie handling, coverage exclusions and dependencies
remain in force. Indexing adds `O(H)` temporary references to the history already
supplied for this call; the index is discarded when the call finishes.

The [synthetic comparison measurements](benchmarks/pattern-comparison-20261111.json)
compare complete pure hourly analysis against source revision
`16f8d33e336173c0abd8916000bc801d7768e835`, using 1, 8, 32 and 128 groups with
168 historical hours each. At 128 groups, history-key reads fell from 2,752,512
to 21,504; median runtime across seven runs fell from 149.829 ms to 31.456 ms
(about 4.8 times faster). Outputs, including two 25-point review candidates,
matched exactly on these cases. Traced temporary peak allocation increased from
425,804 to 613,780 bytes. Small histories pay indexing overhead; the one-group
case rose from 0.197 ms to 0.213 ms. These finite timings describe this synthetic
workload, not capture capacity, model performance or malware accuracy.

Reproduce from a trusted Git checkout with:

```bash
python tools/benchmark_pattern_comparison.py \
  --baseline-revision 16f8d33e336173c0abd8916000bc801d7768e835
```

The benchmark executes the selected local source snapshot and the current
implementation against synthetic compacted metadata. It creates no evidence
store and performs no capture, provider, model or host action. Boundary tests
separately use exact rational expectations, large counts, display ties,
source separation, expiry windows and duplicate hours; away-from-threshold
benchmark parity does not cover the deliberately corrected threshold cases.
Repeated work uses stable IDs. AI failure does not remove detector findings.

[PR #771](https://github.com/bartytime4life/MEGALODON/pull/771) and
[the arithmetic regression tests](../tests/test_pattern_comparison_math.py)
define this change. The [November source reading and validation record](documentation-refresh-2026-11-11.md)
keeps the saved benchmark, candidate checks and merged source distinct from
new measurements or installed/model acceptance.

## Scheduling, feedback and reports

The service learns up to four completed hours per pass. Equivalent candidates
coalesce within 24 hours. The view retains at most 1,024 reviews and returns up
to 64 per status response. **Expected activity**, **Investigate** and **Incorrect
match** are durable feedback, not detector edits. Investigate remains unresolved.

Automatic inference allows four attempts in a sliding hour, including failures.
Endpoint inspector reviews are never selected for automatic explanation; they
belong to the manual request that created them.
Budget admission persists before inference. One inference slot is shared with
existing controls. Manual requests can interrupt background generation; queued
manual reviews take the next slot. Cancellation targets that background job.

Prompts retain the existing 4 KiB and 256-output-token bounds. An oversized
prompt is refused before the provider is contacted. When a HUD question's
knowledge search returns more than one prompt holds, only the model's copy of
the excerpts is shortened; the operator still receives the complete broker
result. Responses use a
closed JSON contract with evidence/reference identifiers and a fixed workflow
ID. Unknown citations, executable fields and unsupported workflows are rejected.
Measurements are rendered from stored values. The provider schema asks for short,
nonempty text and fixed citation tokens; the validator requires the observation
citation and checks every knowledge identifier against the supplied references.
Valid citations do not prove a
model's reasoning; explanations remain advice.

A ready explanation is reused only when its selected AI settings, versioned
prompt/response contract and immutable knowledge-library generation all match.
Legacy explanations without this complete identity regenerate on request. A
model-setting or library-generation change during inference rejects the result
instead of saving it under the wrong provenance. This cache identity is an
auditability boundary, not proof that the model's interpretation is correct.

Reports include up to 128 reviews from the recent 1,024 candidates and at most
256 derived source dependencies, with coverage limits stated. Downloading a
report runs no inference. Reports containing expired source-derived explanations
become unavailable. This feature preserves the 14-day / 20-GiB evidence policy.

## Development

`tools/build_security_starter.py` selects the starter from reviewed publisher
downloads. New sources, executable workflows, thresholds and permissions require
code changes and tests. See `tests/test_security_knowledge.py`,
`tests/test_security_patterns.py` and `tests/test_intelligence_http.py` for
failure, provenance, retention and request-boundary checks. Measured acceptance
results are recorded in [the acceptance record](security-knowledge-acceptance.md).

The local HUD remains supported. The GPT Site remains retired.

### Comparing saved explanations

Review cards keep their short observation and advice visible. Expand **Advanced ·
explanations, measurements and sources** to compare a completed model's
interpretation with its alternative explanation, suggested distinguishing
information, citation references and the reviewed next workflow. Suggestions are
not verified causes; both explanations may remain unresolved. Missing values
are labeled, and failed or unfinished analyses do not display a comparison.

The comparison uses the existing saved review and refresh path. It does not
invoke a model when expanded, add confidence scores, or introduce automatic
reanalysis of changed evidence. Source-retention checks and existing opt-in
analysis scheduling still govern which reviews are available.

## Status failure and recovery

The library and pattern status pair is single-flight. While it is refreshing,
maintenance actions are visibly disabled. A failed pair clears current action
capability, reference results, learning/storage claims and selected-review
verification; a late search response cannot restore them. A subsequent successful
pair restores controls and source/learning status. Unsaved preferences stay in
the form. This recovery does not automatically start a reference update or model.

For an API-independent explanation of false alarms, denominators and uncertainty,
open **Help → Explore security science**. The [offline lab](security-science-lab.md)
uses hypothetical cases and links defensive lessons to the existing workflows.

### Comparison integrity and timing explanations (November 17 candidate)

Historical comparison hours now count only once when their complete baseline
copies agree. Conflicting copies are excluded regardless of arrival order;
comparisons still require 24 unambiguous eligible hours within seven days for
the exact source/interface/measurement key. The returned coverage diagnostic
explains the exclusion. Findings explains a cadence using its actual lower
median and longest-minus-shortest gap, with its fixed 5% tolerance and the
possibility of scheduled jobs, jitter or missing starts. These are review
explanations, not new response permissions. See [the mathematical contract](science-and-math.md).

Incomplete HTTP-successful status responses also enter the unavailable state;
rendering failures cannot leave current action authority behind or terminate the
refresh loop. A later valid pair recovers, preserving unsaved preference choices.
