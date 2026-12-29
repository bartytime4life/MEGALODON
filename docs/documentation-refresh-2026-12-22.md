# December 22 change log

[Next: part 2](documentation-refresh-2026-12-22-part-2.md) · [Previous log](documentation-refresh-2026-12-17-evening.md) · [All 61 changes](https://github.com/bartytime4life/MEGALODON/compare/4f368b5e55eac02da049a1a2930e9e554f62beb7...82c7c3579faecbb430df25a0cf163880384da08a) · [Source at the cutoff](https://github.com/bartytime4life/MEGALODON/tree/82c7c3579faecbb430df25a0cf163880384da08a) · [Identify your installed copy](updating.md)

**What this covers.** `main` gained 61 first-parent commits between `4f368b5e`, the end of the [December 17 evening log](documentation-refresh-2026-12-17-evening.md), and `82c7c357`, merged December 21 at 9:45 p.m. Central. The first 37 end at `8f2b9f4b` and have their own [December 20 section](current-state.md#december-20-defense-platform). This log summarizes those and lists the 24 that followed. Open proposals and changes installed only on a workstation are not counted. When this log was written, the README setup blocks still selected `93441c30`. [Part 2](documentation-refresh-2026-12-22-part-2.md) moved them to a commit that includes these changes.

## See the workspace

These pictures were captured on December 22 from the source at `82c7c357`. The records are synthetic, the addresses are documentation or private ranges and the map locations are invented. [How they were made](../assets/docs/README.md#december-22-workspace-captures).

![The HUD with synthetic records. A globe shows six connections beside a local briefing that warns the network view may be incomplete.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-hud-desktop.png)

## Added since December 20

### Network and detection

| Operator task | What changed and how to read it | Merged PRs |
| --- | --- | --- |
| Name your own networks | [`internal_networks`](threat-detection.md#your-own-networks-outside-private-space) lists up to 64 networks that are yours but use addresses outside private space. Detection treats their hosts as internal. Blocking refuses to target them, and unreadable settings refuse every block. The blocking change has synthetic unit tests only. No firewall was changed to test it. | [#1684](https://github.com/bartytime4life/MEGALODON/pull/1684), [#1686](https://github.com/bartytime4life/MEGALODON/pull/1686) |
| Test the beacon rules on public data | `tools/public_zeek_case.py` turns a Zeek connection log into a labelled case. On the TQH-C2 lab data, `BEACON_COMB` fired in 25 of 36 beacon windows and 6 of 36 benign ones. [Read the misses and limits](public-dataset-cases.md#tqh-c2-results-21-dec-2026). These are counts from one lab, not a rate for your network. | [#1676](https://github.com/bartytime4life/MEGALODON/pull/1676) |
| Match an address together with its port | A MISP `ip-port` object now needs the address, port and protocol to match. Before, it became a bare address and could match unrelated traffic. [Threat feeds](threat-feeds.md#misp-feeds). | [#1659](https://github.com/bartytime4life/MEGALODON/pull/1659) |
| Reduce noise in the DNS volume rule | `DNS_TUNNEL_VOLUME` now charges less for names that repeat text already seen beside them. Scored on synthetic cases. | [#1667](https://github.com/bartytime4life/MEGALODON/pull/1667) |
| Check your site for forgotten links | [`web-exposure`](web-exposure.md#hidden-routes-and-traps) reports a route named only in hidden markup (`hidden_route`) and a trap that gives itself away (`decoy_tell`). | [#1670](https://github.com/bartytime4life/MEGALODON/pull/1670), [#1674](https://github.com/bartytime4life/MEGALODON/pull/1674) |

### Assets and recovery

| Operator task | What changed and how to read it | Merged PRs |
| --- | --- | --- |
| Find devices on nobody's list | [`megalodon fleet assets`](fleet.md#your-asset-register) compares a list you write with the machines and addresses it has seen. | [#1683](https://github.com/bartytime4life/MEGALODON/pull/1683) |
| Check recovery targets | [`megalodon recovery objectives`](host-backup-evidence.md#recovery-objectives) compares verified backup and restore receipts with the hours and minutes you accept. Meeting both does not prove a whole host can be rebuilt. | [#1683](https://github.com/bartytime4life/MEGALODON/pull/1683) |
| Run both on a schedule | Each has an hourly job that stays off until you create its file. [Scheduling](scheduling.md). | [#1683](https://github.com/bartytime4life/MEGALODON/pull/1683) |

### HUD and reports

| Operator task | What changed and how to read it | Merged PRs |
| --- | --- | --- |
| See whether capture is running | The header shows a fresh reading and links to **Capture settings**. An old reading expires after ten seconds. | [#1678](https://github.com/bartytime4life/MEGALODON/pull/1678) |
| Decide what to set up next | **Setup → Overview** says whether the data store can be read, names up to two missing optional tools and links to flagged programs with their review reasons. | [#1679](https://github.com/bartytime4life/MEGALODON/pull/1679), [#1681](https://github.com/bartytime4life/MEGALODON/pull/1681) |
| Read a finding in context | The finding timeline keeps the recorded source and matching socket evidence together. | [#1682](https://github.com/bartytime4life/MEGALODON/pull/1682) |
| Find gaps in sensor records | Reports show where four sensor channels overlap, the longest shared gap, a comparison of the two halves and any gap at the end. [How to read them](efficient-recording-reports.md#compare-sensor-histories). | [#1660](https://github.com/bartytime4life/MEGALODON/pull/1660), [#1680](https://github.com/bartytime4life/MEGALODON/pull/1680) |
| Compare like with like | Five HUD comparisons now use totals from their own source. | [#1661](https://github.com/bartytime4life/MEGALODON/pull/1661) |
| Load less | Unused styles were removed, the night map loads with the first globe and a hidden Findings page stops polling. | [#1667](https://github.com/bartytime4life/MEGALODON/pull/1667), [#1668](https://github.com/bartytime4life/MEGALODON/pull/1668), [#1669](https://github.com/bartytime4life/MEGALODON/pull/1669), [#1676](https://github.com/bartytime4life/MEGALODON/pull/1676) |

### Windows, alerts, lab plans and documentation

| Area | What changed and how to read it | Merged PRs |
| --- | --- | --- |
| Windows 11 x64 | A [monitoring candidate](../windows/WINDOWS-MONITOR.md) adds a desktop monitor and optional background protection. The pull request reports an upgrade on an existing PC. A clean Windows 11 installation was still pending there, and this repository has no record of one since. | [#1685](https://github.com/bartytime4life/MEGALODON/pull/1685) |
| Off-machine alerts | A webhook counts as accepted on a 2xx status without waiting for the response body. | [#1657](https://github.com/bartytime4life/MEGALODON/pull/1657) |
| M06 lab | A paper exercise, a [versioned VM review packet](lab-vm-review-plan.md) and a repeatable plan checker. The plan stays **PROPOSED_HOLD** and grants no authority to run anything. | [#1655](https://github.com/bartytime4life/MEGALODON/pull/1655), [#1658](https://github.com/bartytime4life/MEGALODON/pull/1658), [#1671](https://github.com/bartytime4life/MEGALODON/pull/1671) |
| Guides and diagrams | The field guide was rewritten and 23 visuals were redrawn. | [#1656](https://github.com/bartytime4life/MEGALODON/pull/1656), [#1677](https://github.com/bartytime4life/MEGALODON/pull/1677) |

## What this documentation refresh changed

- Five new captures show the HUD on desktop and phone, Findings, Reports and INTEL. The older interface pictures remain, labelled with their original dates.
- The project timeline runs through December 21: 1,302 commits over 107 days and 310 Markdown files.
- The status page no longer says [#1617](https://github.com/bartytime4life/MEGALODON/pull/1617) is waiting for review. It merged on December 17 as `33046295`.
- The Windows wording says the candidate has merged and names what is still missing.
- The [coverage ledger](cybersecurity-coverage.md) is unchanged. It was assessed at `4f368b5e`, so it does not credit anything on this page.

## Checks and remaining decisions

GitHub reported success on `82c7c357` for [CI](https://github.com/bartytime4life/MEGALODON/actions/runs/50965982923), [browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/50965982918), [host protection packet checks](https://github.com/bartytime4life/MEGALODON/actions/runs/50965982926), [scoped source and wheel projections](https://github.com/bartytime4life/MEGALODON/actions/runs/50965982954) and [CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/50965982920). Two identity artifact jobs were skipped. Those results apply only to that revision.

On December 22 GitHub listed **14 open issues across six [milestones](https://github.com/bartytime4life/MEGALODON/milestones)**. The [Linux release packet](https://github.com/bartytime4life/MEGALODON/issues/1253), [native Mac and Windows receipts](https://github.com/bartytime4life/MEGALODON/issues/1254) and the [Zeek producer](https://github.com/bartytime4life/MEGALODON/issues/445) remain open. Stage 0 stays offline, general AI stays **UNBOUND** and release acceptance stays **HOLD**.
