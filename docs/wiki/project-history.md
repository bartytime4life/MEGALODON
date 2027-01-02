# From the first README to the incident timeline

[PR #1780](https://github.com/bartytime4life/MEGALODON/pull/1780) added the history edition as commit [69ce93a8](https://github.com/bartytime4life/MEGALODON/commit/69ce93a878e112974e4909e5ad736518ce90bc6d), the 1,379th commit on main. The chart and ledger deliberately stop one revision earlier. [Review the field guide additions](https://github.com/bartytime4life/MEGALODON/blob/main/docs/fieldbook-review.md).

![Project history](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/archive.svg)

On September 6, MEGALODON could record a network observation and show it on a local dashboard. By December 27 the question had become more specific. **When a report shows no later finding, was anything watching at the time?**

[Read the technical guide](technical-deep-dive.md) · [See dated screens](visual-tour.md) · [Browse the source records](https://github.com/bartytime4life/MEGALODON/blob/main/docs/history/2026-12-27/README.md)

## After the last chart point

The [first commit](https://github.com/bartytime4life/MEGALODON/commit/c56bd46f347bed995251dc17ce078c0a72abd52c) contained one README. The chart ends at #1781. This separate reading list follows merge order through [commit 1,383](https://github.com/bartytime4life/MEGALODON/commit/f7b85ae889d6c0725bc27a8a610f01c4a62eb778) on December 27. The [December 22 setup revision](https://github.com/bartytime4life/MEGALODON/commit/0a23b800bffc484f646acb30cefed652ba1e1716) predates these changes. The [current one](https://github.com/bartytime4life/MEGALODON/commit/1893b45e8fd0aaeadbbe2653376cd6bbd74c514f) includes them.

| Commit on main | What changed | What to check |
| --- | --- | --- |
| [1,379 · #1780](https://github.com/bartytime4life/MEGALODON/pull/1780) | First-source history and navigation | Each historical claim has a cutoff. |
| [1,380 · #1781](https://github.com/bartytime4life/MEGALODON/pull/1781) | Optional flood control | Configuration determines whether it is active. |
| [1,381 · #1784](https://github.com/bartytime4life/MEGALODON/pull/1784) | HUD refresh and history reads | Compare like workloads before estimating savings. |
| [1,382 · #1782](https://github.com/bartytime4life/MEGALODON/pull/1782) | Field guide, captured views and lessons | Screens use synthetic examples. |
| [1,383 · #1783](https://github.com/bartytime4life/MEGALODON/pull/1783) | Lab rehearsals and incident stories | A rehearsal cannot establish installed behavior. |

[Compare all 70 changes since the December 22 setup](https://github.com/bartytime4life/MEGALODON/compare/0a23b800bffc484f646acb30cefed652ba1e1716...f7b85ae889d6c0725bc27a8a610f01c4a62eb778). This table is a dated list and stops there. The [changelog](https://github.com/bartytime4life/MEGALODON/blob/main/CHANGELOG.md) continues it.

## How the tree changed

![Snapshots of Markdown, package Python files and Python test modules through December 29. They end at 369, 414 and 661 files.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/atlas/growth.svg)

| Checkpoint | Commits | Markdown | Package Python | Test modules |
| --- | ---: | ---: | ---: | ---: |
| First readable source, September 6 | 4 | 3 | 12 | 4 |
| September 27 | 367 | 129 | 91 | 153 |
| October 25 | 604 | 172 | 176 | 243 |
| November 29 | 868 | 235 | 263 | 405 |
| December 27, through #1781 | 1,380 | 349 | 401 | 634 |
| December 29, through #1810 | 1,402 | 369 | 414 | 661 |

The table and chart stop at [`e25f95d4`](https://github.com/bartytime4life/MEGALODON/commit/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c). [What changed after December 22](https://github.com/bartytime4life/MEGALODON/blob/main/CHANGELOG.md).

[All 20 trees and full SHAs](https://github.com/bartytime4life/MEGALODON/blob/main/docs/history/atlas/checkpoints.tsv) include the root and first readable source, then the last main commit on or before each Sunday by recorded committer date, and one Tuesday, December 29. November 15 carries November 12 forward. A checkpoint describes what was present by that date. It does not imply work occurred every Sunday.

The December 27 tree contains 2,262 paths. Count Markdown throughout the tree, Python files under `megalodon/`, and `test_*.py` under `tests/` and `windows/tests/`. Test modules are files, not executed tests. Of 1,380 subjects, 1,376 end with a PR number in parentheses. This naming convention is a cross-check only. Use the [PR destination ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/history/2026-12-27/reviews.tsv) for the older cutoff.

The largest weekly jump in test modules here was December 13–20, from 467 to 577. To study the tradeoffs hidden by file counts, compare [the recording measurements](https://github.com/bartytime4life/MEGALODON/blob/main/docs/performance-lab.md) with [earlier screens](visual-tour.md#historical-desktop-and-mobile-walkthrough).

## September · A record you can replay

The [root commit](https://github.com/bartytime4life/MEGALODON/commit/c56bd46f347bed995251dc17ce078c0a72abd52c) contained only a README. An [archive upload](https://github.com/bartytime4life/MEGALODON/commit/31d7d2773f41a6558d055df5b920c7a81524dc44) followed and was [removed](https://github.com/bartytime4life/MEGALODON/commit/b4e34e46f152be0d455a0d9159e32e05a0ff3a14) 19 seconds later. The [first directly readable source](https://github.com/bartytime4life/MEGALODON/tree/b73fe227e4eedfbc0312cddbf1f0596418bcc147) put the CLI, capture, rules, SQLite audit trail and local dashboard beside the specification and security review. The archive contents were not evaluated.

Three changes made that initial design easier to check. [Offline replay](https://github.com/bartytime4life/MEGALODON/commit/7ffeb9c7669141c03013a8f1f8de24512e0d3b18) gave reviewers a repeatable input. [Plan-only detection responses](https://github.com/bartytime4life/MEGALODON/commit/42de665afbdfd479162adef4a1ed265978026b3e) separated a proposed action from a firewall change. [Read-only dashboard access](https://github.com/bartytime4life/MEGALODON/commit/adff346c55fb41be9e51be3cea0c7d8701175c2f) separated viewing the evidence from writing it. The separate Wiki history begins September 15.

## October · When a count would mislead

After old records are summarized, a precise-looking number can imply more detail than remains. [October 4](https://github.com/bartytime4life/MEGALODON/commit/664ee48b2731b38641b68585fb81913ca81285b5) withheld hourly endpoint counts when compaction had replaced the underlying evidence. [October 18](https://github.com/bartytime4life/MEGALODON/commit/0d93647d7bd88680b8c4c5767d5203dc3f24d69d) brought passive gateway review into Setup. For an operator these views answer different questions. A setup observation cannot reconstruct a missing hour.

## November · How much of the story survives?

[November 4](https://github.com/bartytime4life/MEGALODON/commit/bf2be74e9bdbbb606d366b54b4996dbbd87f7add) required protected sign-in for file inspection. [November 10](https://github.com/bartytime4life/MEGALODON/commit/07bb670ba0485af14da606fa81625f2481e4b9cf) made coverage and timestamps explicit for compacted history. The [November 26 security report](https://github.com/bartytime4life/MEGALODON/commit/102f0731bfd4e884aa68eff81d710122bd78c314) added guided review. When comparing reports, check both their time range and what each retained. [Read the recording case study](engineering-case-studies.md).

## December · More ways to observe one incident

| Date | Change on main | What the reader should check |
| --- | --- | --- |
| Dec 6 | [Mac software readiness](https://github.com/bartytime4life/MEGALODON/commit/587a9e5f3caa0690c9ada272bee021044c7235d6) | A readiness view alone cannot certify installation. |
| Dec 14 | [Saved Qwen status and a fixed Ollama check](https://github.com/bartytime4life/MEGALODON/commit/ef6c5040f3859e9216a49c11476324f8144e01a1) | A reply demonstrates the diagnostic path. General AI remains UNBOUND. |
| Dec 20 | [Sensor overlap and shared gaps](https://github.com/bartytime4life/MEGALODON/commit/4e5fd26c949f6c81a54fe5ed0ea848d22829e5d9) | Two monitors can miss the same interval. |
| Dec 21 | [Pause hidden Findings polling](https://github.com/bartytime4life/MEGALODON/commit/5ba5a06a526c6d00ffdb727038244c9956621337) and [Windows monitoring](https://github.com/bartytime4life/MEGALODON/commit/82c7c3579faecbb430df25a0cf163880384da08a) | A scheduling change needs measurements before claiming CPU savings. |
| Dec 22 | [Setup revision](https://github.com/bartytime4life/MEGALODON/commit/0a23b800bffc484f646acb30cefed652ba1e1716) | The install commands selected this source until December 31. The [synthetic HUD gallery](visual-tour.md#the-workspace-today) has its own capture revision. |
| Dec 23 | [Zeek Setup work](https://github.com/bartytime4life/MEGALODON/commit/1a3b9473cb0b11b41b1177a9f744b7ca31403042) | [Check the guide for newer builds](https://github.com/bartytime4life/MEGALODON/blob/main/docs/zeek-hud.md). |
| Dec 26 | [Repeated SSH review](https://github.com/bartytime4life/MEGALODON/commit/87e110274bff72511618d20899c12213e1429d7a) and [shared sensor evaluation](https://github.com/bartytime4life/MEGALODON/commit/696614cc3029981d46380bedc9b6ec9ad851788a) | Matching totals cannot prove that two sensors are interchangeable. |
| Dec 27 | [Incident stages and Windows maintenance](https://github.com/bartytime4life/MEGALODON/commit/188ec75f759dcaa4953812032f5a2ad2946b9d1d) | Check monitoring coverage separately from the software inventory. |

## Try reading a quiet timeline

Suppose a synthetic incident shows a sign-in attempt at 09:00. The first recorded check for a later stage ran at 09:10. There is no later finding. What can you say about 09:00?

**Coverage is unknown for that check at 09:00.** A successful check ten 19 seconds later cannot fill the gap. Look for contemporaneous records before drawing a conclusion. To answer whether a response happened, inspect the recorded action and outcome separately from the finding.

[Interpret stage coverage](https://github.com/bartytime4life/MEGALODON/blob/main/docs/attack-stages.md) · [Read the timeline](https://github.com/bartytime4life/MEGALODON/blob/main/docs/incident-timeline.md) · [Practice offline](field-exercises.md)

## Check the record

The [main ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/history/2026-12-27/main.tsv) lists 1,378 commits through [the reviewed source](https://github.com/bartytime4life/MEGALODON/commit/188ec75f759dcaa4953812032f5a2ad2946b9d1d). Dates refer to Git commits. A merged change alone cannot establish a release, installation or successful operation on a particular machine. See the [evidence index](evidence-index.md) before comparing revisions.
