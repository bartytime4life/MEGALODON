# Estimated completeness and vision — December 2, 2026

> The [December 6 coverage ledger](cybersecurity-coverage.md) is the newer assessment. It counts 36 named outcomes using a different method. The December 2 weighted judgments below retain their original scope.

> **An estimate and a vision.** The percentages on this page are judgment, assigned by reading the
> [December 2 status](current-state.md#december-2-status-and-evidence). No test produces them, and
> they are not acceptance. The page sets no schedule and authorizes no operation.

Source basis: [`main@3c218ec1d2f9f33e4a47a5d6d5a130f0efc73368`](https://github.com/bartytime4life/MEGALODON/commit/3c218ec1d2f9f33e4a47a5d6d5a130f0efc73368),
December 2, 2026 (America/Chicago).

The estimates retain that baseline. [PR #1024](https://github.com/bartytime4life/MEGALODON/pull/1024)
subsequently addresses its TShark version-line failure; the
[offline guide](offline-analysis.md#tshark-464-on-ubuntu-26041) distinguishes
that parser correction from the remaining AppArmor restriction and native
acceptance. This follow-up does not recalculate the percentages or turn the
original failure into a passing result.

## The short answer

| Measured against | Built | Proven |
| --- | --- | --- |
| A local evidence workstation: the [MVP specification](../SPECIFICATION.md) | about 87% | about 49% |
| Layered defense of one Linux PC: the workstation plus host checks, response, sensors and Stage 0 | about 80% | about 37% |
| The whole name: a gateway that prevents, with an accepted local model, other platforms and a release | about 67% | about 28% |

MEGALODON is mostly written and mostly unproven. Roughly two thirds of the whole ambition exists as
source with passing tests. Under a third has evidence beyond fixtures: a native tool, an installed
PC, a real drill or an independent review. The gap between the two columns is the work that
remains, more than new code is.

## What the two columns mean

**Built** asks how much of an area exists in the source with automated tests that pass. A feature
that is written but deliberately switched off, such as Local AI analysis, counts as built only for
the parts that run.

**Proven** asks how much of an area has evidence from outside fixtures: a real tool or kernel, the
owner's installed PC, a drill with its failure and recovery, representative data, or an independent
review. A green CI run alone moves **Built**, not **Proven**.

Each area has a weight, and the weights sum to 100. The figures in the short answer are weighted
averages over the areas in each row's scope. Change a weight or a percentage and the result
changes: the table shows its working so you can.

## Area by area

| Area | Scope | Weight | Built | Proven | Why |
| --- | --- | --- | --- | --- | --- |
| Network metadata core and storage | Workstation | 10 | 95% | 55% | Admission, the three fixed rules, extra signals, private SQLite and retention exist with acceptance fixtures. Accuracy on representative labeled traffic, source loss and sustained load are unmeasured. |
| HUD investigation workspace | Workstation | 10 | 85% | 45% | Every workspace exists and hosted browser acceptance passes on controlled fixtures. It runs on the owner's PC. A real-data walkthrough with degraded sources and assistive technology is missing. |
| Install, update, rollback and data recovery | Workstation | 8 | 80% | 45% | Per-user install, update and rollback are in use on the owner's PC, and SQLite restores to a new destination. No restore drill with real backups has run, and host-file restore does not exist. |
| Host checks and live watches | One PC | 15 | 85% | 45% | The checks and watches in the [capability table](reference-manual.md#what-works-today) exist and are scheduled and running on the owner's PC. Live checks of the auth log, journal, nginx, sshd and PAM passed there in November. Per-sensor coverage, loss under load and other distributions are unverified. |
| Response engine, campaigns and enforcement | One PC | 10 | 75% | 25% | Decisions, campaigns, lures and guarded reversible actions exist. Shadow mode runs on the owner's PC with reported coverage gaps. Enforcement and its undo have no drill on a real installation, and no live attack traffic has been seen. |
| Evidence, reports, timeline, fleet and alerts | One PC | 8 | 80% | 30% | Reports, guided review, timelines, evidence bundles, shipping, fleet and alerts exist with fixture tests. Delivery failure and recovery drills, custody review and a real second machine are missing. |
| Sensor imports and companion tools | One PC | 8 | 65% | 15% | The JSONL, TShark and Zeek readers and the closed Suricata chain exist. Offline TShark analysis fails against TShark 4.6.4 on the owner's PC, no Zeek producer is qualified ([#445](https://github.com/bartytime4life/MEGALODON/issues/445)), and no deployed Suricata is qualified. |
| Stage 0 offline boundary | One PC | 5 | 60% | 25% | Entry fences, and kernel confinement of one command on Linux x86-64. Isolation beyond that process, other architectures, complete entry coverage and acceptance are open ([#750](https://github.com/bartytime4life/MEGALODON/issues/750)). |
| Local AI assistance | Whole name | 8 | 50% | 5% | Model selection, staging, verification, a fixed diagnostic and the advisory contracts exist. Analysis is off in this release: the binding is `UNBOUND`. Provenance, loaded-byte attestation, signed evaluation, containment and independent review are absent. |
| Gateway and prevention (M06) | Whole name | 8 | 15% | 0% | Synthetic mock experiments and a fixed traffic corpus only. There is no inline gateway and no native lab run ([#973](https://github.com/bartytime4life/MEGALODON/issues/973) to [#976](https://github.com/bartytime4life/MEGALODON/issues/976)). Host-input protection is a separate, finite control on one PC. |
| Windows and macOS | Whole name | 5 | 15% | 5% | Narrow synthetic CI lanes and a proposed platform contract. No native parity. |
| Release and distribution | Whole name | 5 | 35% | 0% | Packaging, installer and release-evidence workflows pass on fixtures. No release is published and no release packet is accepted. |

The weighted sums are 2,440 and 1,360 over 28 for the workstation, 5,925 and 2,770 over 74 with the
one-PC areas added, and 6,695 and 2,835 over 100 for everything.

## The vision: what finished looks like

**A local evidence workstation.** You open MEGALODON on a Linux PC, see what its sensors and rules
recorded, follow any finding to its event and its ingestion receipt, compare with history and print
a report. Nothing leaves the machine and nothing acts without you. This is nearly written. What it
lacks is proof on real traffic: measured false alarms, measured loss, and a walkthrough anyone can
repeat, including with a screen reader.

**Layered defense of one PC.** Every host check runs on its timer and every watch stays up. One
response engine reads all of them, the network findings included, and decides under a policy you
wrote. For the playbooks you have reviewed, enforcement acts within seconds and every action has an
undo that has been drilled. Qualified sensors feed it. Stage 0 is a mode you can rely on to change
nothing. Most of this is written and running in shadow on the owner's PC. Finishing it means closing
the coverage gaps, qualifying the sensors and proving the undo.

**The whole name.** A gateway that can stop traffic on the wire, tested first in an isolated lab. A
local model that explains evidence, accepted with its provenance and evaluation on record. Native
Windows and macOS. A release that someone else can install and verify. Here most of the work is
still ahead, and each part has its own gate.

## What would move the figures most

**PROPOSED** order, cheapest evidence first. None of it is approved by this page.

1. Review [PR #1024](https://github.com/bartytime4life/MEGALODON/pull/1024)'s correction for
   TShark 4.6.4's version line, retain the separate AppArmor limit, then obtain
   acceptance for the applicable opt-in real-tool lanes on the owner's PC.
2. Update the owner's installation to current `main` and repeat the read-only diagnostic. Name the
   HUD's findings in the response policy so the shadow pass has no network gap, and read the tamper
   check's findings.
3. Qualify one exact Zeek producer ([#445](https://github.com/bartytime4life/MEGALODON/issues/445)).
4. Drill enforcement and its undo on a real installation, and a restore from a real backup.
5. Decide Stage 0 ([#750](https://github.com/bartytime4life/MEGALODON/issues/750)).
6. Publish a first release with its evidence packet.
7. Run the M06 lab in order: the plan ([#974](https://github.com/bartytime4life/MEGALODON/issues/974)),
   passive sensing ([#975](https://github.com/bartytime4life/MEGALODON/issues/975)), then prevention
   ([#976](https://github.com/bartytime4life/MEGALODON/issues/976)).
8. Record a model binding decision with its evidence, or decide that Local AI stays off.

By the same rough reckoning, steps 1 to 4 would raise **Proven** for one PC from about 37% to
around 50% without any new feature.

## Limits of this estimate

- The percentages are one reading of the evidence on one day. Another reader could weigh the areas
  differently and land ten points away.
- **Built** counts source and tests, not quality: a passing fixture does not show a feature is
  right for real inputs.
- The owner's PC is one machine. Evidence from it is native, not representative.
- The name sets a far target. Against a smaller goal the same source scores higher, as the first
  two rows show.
