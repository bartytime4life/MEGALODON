# Practical Applications

**Check an installed copy** · [Run the desktop checks](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md) and [read the assessment matrix](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-assessment.md). An empty history can be readable. Record that separately from a successful replay with synthetic rows.

**Practice a review** · Use the [matched fictional cases](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#offline-guide-pilot-for-issue-1419) to compare decisions with and without guidance. Keep incorrect answers, timeouts and unsupported conclusions visible even when a review feels faster.

**Practice a release decision** · In the [supplier withdrawal exercise](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#discussion-exercise), decide which evidence survives a support change. A missing platform receipt remains unknown. This is a discussion exercise only.

**For a first walkthrough**, use a saved finding and [follow its evidence](investigation-journeys.md). Add [one optional tool](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route) only when your next task needs it.

The December 4 source adds direct access to the [saved packet inspector](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md)
and bounded [conversation context](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md) when a
finding has a qualified record.

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

MEGALODON is useful when a person needs to understand a local observation and
retain the evidence behind a decision. These walkthroughs use implemented
features, with navigation reviewed at [`418fa54`](https://github.com/bartytime4life/MEGALODON/commit/418fa54474f3f77d0758e94aab5735a516d8c43b).
Older linked contracts retain their source pins. These are illustrative tasks,
not claims about customers, incident outcomes or production accuracy.

## Investigate an unexpected connection

1. Start with **HUD → Your next step** and inspect source, interface, time window
   and collection state. Refresh reads status; it does not start collection.
2. Select **Explore connections** for the connection lens and text roster. Unmapped peers remain
   visible; IP geography is approximate and does not show a physical route.
3. Review own-account **Programs on the network** for available executable and
   socket context. Other accounts, privileges and read limits create gaps.
4. If a qualified finding exists, open its linked event and ingestion receipt.
   Read all three clocks and the source qualification before making a report.

**Review sensor observations** opens returned sensor alert context in the
connection lens. That context is separate from the saved Findings queue.
Packet capture can be stopped while sensor connection summaries remain useful;
an absence of returned alert labels establishes neither safety nor complete
coverage.

An executable hash identifies bytes, not reputation. A temporary/deleted program
or unfamiliar destination can come from legitimate updates or applications.
No automatic containment follows. [Atlas](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/live-connection-globe.md),
[program review](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/host-security.md#programs-on-the-network).

## Review a system change after maintenance

Lynis can surface configuration suggestions; AIDE compares its fixed readable
scope against an explicitly created baseline. Persistence review compares
bounded startup entries. Review the private source report, baseline identity,
observation date and known package/operator changes together. A baseline is
`observed_not_known_clean` where that contract specifies it; it does not certify
an uncompromised system. Partial/unreadable scope stays disclosed.

Preserve the old baseline before any deliberate replacement. A change category
is not a file count or an attack attribution, and a no-difference comparison
does not establish recoverability. [Host checks](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/host-security.md).

## Teach deterministic detection in an owned lab

Use the checked-in synthetic corpus and offline evaluation recipes to explore
SYN bursts, distinct destination ports and DNS query-length thresholds. Explain
why a rule fires, which inputs it uses and which normal activity might also
match. Keep synthetic data in a separate private environment and label every
result. No real capture, model or firewall privilege is needed for this lesson.

The corpus has 12 deterministic scenarios / 6,492 event-shaped records; it is
synthetic-only and uncalibrated. It cannot establish operational precision,
recall or network coverage. [Reference/corpus contract](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/reference-data.md),
[safe recipes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#installation-and-first-run).

## Prepare a local investigation handoff

Reports combine retained evidence within their source-specific windows. Check
gaps, exclusions, units and timestamps before saving or printing. Keep model
commentary visibly separate from deterministic findings. A report can explain
what was observed and what needs review; it cannot make missing evidence appear.
Use **HUD → Open reports** to read existing reports; generating a report remains
the separate **Make report now** action.

Exports can contain private operational information. Inspect the finished export
before sharing, and never commit real reports, captures, host paths or tokens
as documentation examples. Downloaded copies are outside managed retention.
[Reporting](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/efficient-recording-reports.md).

## Assess recovery preparation

Setup's read-only Recovery readiness reveals the difference between an AIDE
comparison and an external backup receipt. Separately reviewed, pinned producer
and independent isolated-test records can establish that those records agree
within their validity window. MEGALODON does not perform the external test,
probe the backup or supply the operator's trust decision.

Host restore remains unavailable, even when external evidence is admitted.
Current-host conflicts, malicious causality and file cleanliness remain unknown.
The practical outcome is a clearer preparation gap and a safer handoff to a
separately authorized recovery process—not an automatic rollback recommendation.
[Receipt contract](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/host-backup-evidence.md).

## Explore local AI without delegating authority

Choose a reviewed installed model through **Setup → Local AI**, inspect provider/response
status and ask for an explanation of the bounded selected evidence. Treat the
answer as advice. Verify important claims against the linked records and use
the existing operator workflow only after its separate authorization steps.
Model availability does not complete canonical Qwen binding, provenance,
containment or representative evaluation. [Local AI](integrations-and-qwen.md).

Recorded facts remain available without a model. **Local learning paused** means
no new observations are being learned; saved reviews remain distinct from that
state. **Knowledge and automatic review** holds the related settings.

[Quick start](quick-start.md) · [Technical deep dive](technical-deep-dive.md) ·
[Roadmap and limits](roadmap-and-limits.md)

[Visual assets and provenance](visual-assets.md).
