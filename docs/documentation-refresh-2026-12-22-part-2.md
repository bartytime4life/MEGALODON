# December 22 change log, part 2

[Previous log](documentation-refresh-2026-12-22.md) · [All 11 changes](https://github.com/bartytime4life/MEGALODON/compare/82c7c3579faecbb430df25a0cf163880384da08a...0a23b800bffc484f646acb30cefed652ba1e1716) · [Source at the cutoff](https://github.com/bartytime4life/MEGALODON/tree/0a23b800bffc484f646acb30cefed652ba1e1716) · [Identify your installed copy](updating.md)

**What this covers.** `main` gained 11 first-parent commits between `82c7c357`, the end of the previous log, and `0a23b800`, merged December 22 at 12:17 p.m. Central. The README setup blocks now select `0a23b800`, so a new copy installed from them includes everything below. An existing copy changes only when you [update it](updating.md).

## Who decides a guardian request

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/guardian-request-mobile.png">
  <img src="../assets/docs/guardian-request.png" alt="Four steps. An assistant asks for one listed action on a numbered target. MEGALODON checks it. You approve or deny it. Enforcement checks again, acts and keeps a way to undo." width="1200">
</picture>

## Added since the previous log

| Operator task | What changed and how to read it | Merged PRs |
| --- | --- | --- |
| Let an assistant ask for a response | [Guardian requests](guardian.md) let an outside assistant ask for one reversible action on a numbered target. You approve that exact request before anything happens. Off by default. `megalodon guardian rehearse` shows the refusals with synthetic findings. | [#1695](https://github.com/bartytime4life/MEGALODON/pull/1695) |
| Connect an agent on another machine | [`megalodon guardian intake`](guardian-connection.md) answers four fixed calls over a restricted SSH login. It was tried with a standard test client on one machine. No AI agent, model or second computer has used it. | [#1698](https://github.com/bartytime4life/MEGALODON/pull/1698) |
| Scan files for malware | [`megalodon malware check`](malware-check.md) scans folders you name with ClamAV and your YARA rules, then scans each match again on its own. It changes no file. With `--respond`, your response policy decides what follows. | [#1695](https://github.com/bartytime4life/MEGALODON/pull/1695) |
| Refresh Windows detection rules on demand | [**Update Now**](../windows/WINDOWS-MONITOR.md) in **Live → Protection** asks for another ET Open check on the same day. Windows asks for administrator consent. | [#1691](https://github.com/bartytime4life/MEGALODON/pull/1691) |
| Read repeated Windows alerts | [Boot alerts are grouped](../windows/WINDOWS-MONITOR.md#review-recurring-boot-alerts) by signature with a read-only timeline. Native display and keyboard review are still open. | [#1697](https://github.com/bartytime4life/MEGALODON/pull/1697) |
| Recover after the Windows clock moves back | The rule refresh fetches and checks the rules again. Temporary firewall rules dated too far ahead are removed. | [#1689](https://github.com/bartytime4life/MEGALODON/pull/1689) |
| Save a receipt when a download is cancelled | The Mac and Windows receipt pages show the JSON text when you choose download, so you can copy it. An outdated preview is cleared. | [#1692](https://github.com/bartytime4life/MEGALODON/pull/1692) |
| Use the fixed YAML library | PyYAML is now 6.0.5, which includes the upstream fix for CVE-2026-142207. | [#1690](https://github.com/bartytime4life/MEGALODON/pull/1690) |
| Check refusals and replacement | Tests only: offline readers, refused model calls, files replaced at the same path and a second Windows launch after an incomplete copy. The [Qwen packet](qwen-446-owner-decision-packet.md) lists what is still missing and stays on **HOLD**. | [#1693](https://github.com/bartytime4life/MEGALODON/pull/1693), [#1694](https://github.com/bartytime4life/MEGALODON/pull/1694), [#1696](https://github.com/bartytime4life/MEGALODON/pull/1696) |

[#1687](https://github.com/bartytime4life/MEGALODON/pull/1687) is the previous documentation refresh.

## What this documentation refresh changed

- **Setup version.** The three README blocks moved from `93441c30` (0.1.0) to `0a23b800` (0.2.0), 78 changes later. [Evidence for the new pin](release-notes-v0.2.0.md#evidence-behind-the-december-22-setup-pin).
- **Running commands.** The Linux desktop install does not add a `megalodon` command, although most guides type one. [Run commands in a terminal](../INSTALL.md#run-megalodon-commands-in-a-terminal) now shows how to add it for yourself and how to prepare a separate root-owned copy for `sudo`.
- **Pictures.** A new diagram explains guardian approval. The project timeline runs through December 22: 1,313 commits over 108 days and 314 Markdown files. The five workspace captures were taken again at `0a23b800` and matched apart from times and synthetic counts, so the originals stay.
- **Wiki.** The home page, quick start, operator guide, security boundaries, integrations, roadmap, evidence index and visual pages cover the changes above.
- **Small fixes.** `--config` now has help text in the two database reconciliation commands. A broken link in the [crypto inventory](crypto-inventory.md) works again.
- The [coverage ledger](cybersecurity-coverage.md) is unchanged. It was assessed at `4f368b5e`, so it does not credit anything on this page.

## Checks and remaining decisions

GitHub reported success on `0a23b800` for [CI](https://github.com/bartytime4life/MEGALODON/actions/runs/51133874070), [browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/51133874016), [host protection packet checks](https://github.com/bartytime4life/MEGALODON/actions/runs/51133873945), [scoped source and wheel projections](https://github.com/bartytime4life/MEGALODON/actions/runs/51133874202), [the Qwen zero-effect check](https://github.com/bartytime4life/MEGALODON/actions/runs/51133874033) and [CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/51133873926).

The Linux setup block was also run in a disposable Linux container as an ordinary user. It installed 0.2.0 and `megalodon-manage status` reported it ready. That is not a clean installation on an owner's desktop. The Mac runs for this exact source were still queued when this page was written.

NVIDIA NOCA was the reason for the guardian design. It has not been installed, connected or tested with MEGALODON. Stage 0 stays offline, general AI stays **UNBOUND** and release acceptance stays **HOLD**.
