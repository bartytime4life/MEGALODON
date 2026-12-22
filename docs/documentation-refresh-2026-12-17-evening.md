# December 17 evening change log

[Previous log](documentation-refresh-2026-12-17.md) · [All 7 changes](https://github.com/bartytime4life/MEGALODON/compare/56a244392e1e7a5230f5bb8d871adf6e7f2d933f...4f368b5e55eac02da049a1a2930e9e554f62beb7) · [Source at the cutoff](https://github.com/bartytime4life/MEGALODON/tree/4f368b5e55eac02da049a1a2930e9e554f62beb7) · [Identify your installed copy](updating.md)

**Read this after the [morning log](documentation-refresh-2026-12-17.md).** That log ends at `56a24439`, merged December 16 at 11:25 p.m. Central. This one counts the seven first-parent commits on `main` from there through `4f368b5e`, merged December 17 at 3:30 p.m. Central. Together with the morning's 34 they change 343 files. Open proposals, other branches and changes installed only on a workstation are not counted. The README setup blocks still select `93441c30`. The package source says **0.2.0** from `7d805a38`. No tag or release exists yet, so the [release notes](release-notes-v0.2.0.md) still describe a proposal.

## Detection

| Operator task | What changed and how to interpret it | Merged PRs |
| --- | --- | --- |
| Catch slow attacks the window rules miss | `SEQUENTIAL_SCAN`, `SLOW_EXFILTRATION` and `DNS_TUNNEL_VOLUME` add up evidence over time. [`megalodon rhythm check`](rhythm-check.md) fits jittered beacons (`BEACON_COMB`) and expected rhythms that stopped (`RHYTHM_SILENT`), and the scheduler runs it hourly. Every result comes from [synthetic receipts](detector-accuracy-receipts.md#the-bundled-slow-attack-result), which also list each rule's misses. | [#1603](https://github.com/bartytime4life/MEGALODON/pull/1603), [#1611](https://github.com/bartytime4life/MEGALODON/pull/1611) |
| Notice new internal admin paths and hard-coded addresses | `LATERAL_NEW_EDGE` reports the first SSH, SMB, RDP or WinRM connection between two internal hosts after a day of learning. Since #1615 it relearns from the store when the service restarts. With DNS names on, `DIRECT_IP_CONNECT` reports a connection to a public address that no visible DNS answer named. See [threat detection](threat-detection.md). | [#1611](https://github.com/bartytime4life/MEGALODON/pull/1611), [#1615](https://github.com/bartytime4life/MEGALODON/pull/1615) |
| Fewer DNS false alarms | `DNS_TUNNEL_CHURN` counts a new subdomain only when it adds at least eight characters not seen in sibling names. The ordinary 35-name page load that used to trip it now stays quiet. | [#1615](https://github.com/bartytime4life/MEGALODON/pull/1615) |
| Watch web workers that crash | [`megalodon web-crashes check`](host-tripwires.md#web-worker-crashes-web-crashes) reads nginx, Apache and kernel logs for workers that died on fault signals: `WEB_WORKER_CRASH`, with bursts reported as `WEB_CRASH_REPEAT`. The scheduler runs it hourly, and a crash is a lead, not proof of an exploit. | [#1614](https://github.com/bartytime4life/MEGALODON/pull/1614), [#1615](https://github.com/bartytime4life/MEGALODON/pull/1615) |
## HUD and INTEL

| Operator task | What changed and how to interpret it | Merged PRs |
| --- | --- | --- |
| See scheduled host checks in one place | **Findings → Host checks** is read-only. It shows the latest kept result of each scheduled check (rhythm, web crashes, clock, TPM and others) from the same data as `megalodon report`. A check that never ran says so; it does not read as clean. | [#1615](https://github.com/bartytime4life/MEGALODON/pull/1615) |
| Replay a day of local evidence | INTEL **Stories** gains focus controls, seven 24-hour blocks and a return to the latest snapshot. Public context moves up when local rows are missing. The atlas shows each source's share of matching reports. No new fetch or storage. | [#1607](https://github.com/bartytime4life/MEGALODON/pull/1607) |
| Use the GUI revamp | #1603 combined 17 open PRs: HUD failure states, the workspace layout, stories, operator-started Zeek sessions, KEV changes, the SQLite metadata index, Help search and the weekly digest. Browser checks ran against simulated data; a native Zeek producer is still [#445](https://github.com/bartytime4life/MEGALODON/issues/445). | [#1603](https://github.com/bartytime4life/MEGALODON/pull/1603) |
## Setup, Mac and documentation

| Review area | What changed | Merged PRs |
| --- | --- | --- |
| Release evidence | The setup pin moved to `93441c30`, and the package source reads **0.2.0**. The [release notes](release-notes-v0.2.0.md) list the owner steps for a first tag. Tagging is still the owner's decision. | [#1611](https://github.com/bartytime4life/MEGALODON/pull/1611) |
| Mac | A Mac shortcut and Finder update workflow (#1609, #1610 via #1611). Native SQLite filename and sidecar refusals are now tested on macOS arm64 with Python 3.12, 3.14 and 3.15 (#1606). A clean first installation and an Intel run are still open under [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254). | [#1606](https://github.com/bartytime4life/MEGALODON/pull/1606), [#1611](https://github.com/bartytime4life/MEGALODON/pull/1611) |
| Reading the docs | The README and Wiki gained task navigation, a platform map and a Wiki evidence flow. The 34-change snapshot, the 35-change setup pin and the 0.2.0 source are now told apart. | [#1613](https://github.com/bartytime4life/MEGALODON/pull/1613) |

## After the cutoff: combined PR #1617

[PR #1617](https://github.com/bartytime4life/MEGALODON/pull/1617) combines the two proposals that were open at the cutoff. **Update:** it merged at 6:01 p.m. Central the same day as [`33046295`](https://github.com/bartytime4life/MEGALODON/commit/33046295). The table keeps the wording from before the merge.

| Change | What it adds | Limit |
| --- | --- | --- |
| [#1616](https://github.com/bartytime4life/MEGALODON/pull/1616): feed warninglists | [Threat-feed refresh](threat-feeds.md#warninglists-common-values-kept-out-of-the-watchlist) can drop or label indicators that appear on MISP warninglists (CC0), such as public resolvers, private and documentation addresses, CDN ranges and very popular sites, before they reach the watchlist | A warninglist only says an indicator is common, not that it is harmless |
| #1616: CVE records | [`megalodon cve refresh/lookup`](cve-records.md) keeps a local copy of CVE List V5 records, with CISA-ADP SSVC, CVSS and CWE, and INTEL gains **Show CVE details** | Download not tested from the container. A record describes the flaw, not whether this host runs the affected version |
| #1616: trusted certificate watch | [`megalodon trust baseline/check/accept`](trust-store.md) reports certificate authorities added to the system, browser NSS databases or a tool's own CA settings. It runs hourly | A new CA is a lead, and an approved corporate proxy looks the same |
| DNS answers from TShark | The HUD's TShark capture and `python -m megalodon.offline.events --dns-names` read the A and AAAA answers in DNS responses from port 53, so `DIRECT_IP_CONNECT` works there too and not only with scapy or JSONL. A response row over 8 KiB is skipped and counted | Checked with TShark 4.2.2 and a synthetic capture, not on a live network |
| [#1612](https://github.com/bartytime4life/MEGALODON/pull/1612): rare letter pairs | A bigram model built from the bundled public suffix list adds a signal to `DGA_DOMAIN`. It was merged into the #1611 branch two minutes after #1611 reached `main`, so it never arrived there | 0.7% false positives on held-out public-suffix names in that PR's own measurement |
| This visual edition | The 19 rendered pictures and the evolution chart were refreshed at `4f368b5e`, and the coverage ledger was reassessed with unchanged classifications. See [visual assets](wiki/visual-assets.md) | Rendering is not a new application test |

## Checks and remaining decisions

GitHub reported success for [CI](https://github.com/bartytime4life/MEGALODON/actions/runs/50162214054), [Linux browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/50162214074), [host protection packet checks](https://github.com/bartytime4life/MEGALODON/actions/runs/50162214047), [scoped source and wheel projections](https://github.com/bartytime4life/MEGALODON/actions/runs/50162213935) and [CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/50162214155) on `4f368b5e`. Those results apply only to that source revision.

GitHub still lists **14 open issues across six [milestones](https://github.com/bartytime4life/MEGALODON/milestones)**. See the [decision list](current-state.md#open-decisions-by-milestone). The [Linux release packet](https://github.com/bartytime4life/MEGALODON/issues/1253), [native Mac and Windows receipts](https://github.com/bartytime4life/MEGALODON/issues/1254) and the [Zeek producer](https://github.com/bartytime4life/MEGALODON/issues/445) remain open. Stage 0 stays offline, operational AI stays **UNBOUND** and release acceptance stays **HOLD**. A synthetic receipt measures rule behaviour on fabricated cases. It does not establish accuracy on a real network.
