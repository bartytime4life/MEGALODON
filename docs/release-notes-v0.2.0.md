# MEGALODON 0.2.0 release notes

**Windows scope** · [Compare the setup pin and reviewed source](field-review-2026-12-22.md#which-revision-am-i-using). Both contain the ET Open refresh. The [combined app and rules prototype](windows-field-guide.md#local-combined-updater) is separate from 0.2.0.

**Status** · Proposed. The owner has not pushed the `v0.2.0` tag yet. Until then this
is a source version, not a release, and [release provenance](release-provenance.md)
has not run. Stage 0 stays offline, operational AI stays **UNBOUND** and release
acceptance stays **HOLD** ([#1253](https://github.com/bartytime4life/MEGALODON/issues/1253)).

## What 0.2.0 means

`0.2.0` is the first package version change since the project began. Every earlier
development build reported `0.1.0`. The new number marks the source after the
December 17 combine ([#1603](https://github.com/bartytime4life/MEGALODON/pull/1603))
so that `megalodon --version`, `status --json` and wheel file names can tell a new
copy from an old one.

At that point the README setup blocks moved to
[`93441c30`](https://github.com/bartytime4life/MEGALODON/commit/93441c30d456b3d01cc0b6ff88146e1c5201b3fa),
the merge of #1603, instead of December 15 source `753ec1ab`. That commit still
reports `0.1.0`. The version bump lands in the change that adds these notes, and the
tag goes on that merge.

**December 22 update.** The setup blocks now select
[`0a23b800`](https://github.com/bartytime4life/MEGALODON/commit/0a23b800bffc484f646acb30cefed652ba1e1716),
which reports `0.2.0`. It is 78 changes after `93441c30`. The tag is still the owner's
step, so this remains a source version.

**December 31 update.** The setup blocks then moved to
[`8db225b0`](https://github.com/bartytime4life/MEGALODON/commit/8db225b0b0e02e1935dfcbc79a454680c82e4b28),
102 changes after `0a23b800`. It also reports `0.2.0`, so the number alone cannot tell the
two apart. [Identify your copy](updating.md). This is still a source version, not a release,
and the tag is still the owner's step. The tag command below takes the newest `main`, which
is a later commit than the one checked here.

**January 2 update.** The setup blocks now select
[`1893b45e`](https://github.com/bartytime4life/MEGALODON/commit/1893b45e8fd0aaeadbbe2653376cd6bbd74c514f),
29 changes after `8db225b0`. It also reports `0.2.0`, so [identify your copy](updating.md) by its commit.
This is a source version, not a release. It is not the release candidate either: the owner chose the earlier
commit `ac03bcdd` for that on January 1 ([#1253](https://github.com/bartytime4life/MEGALODON/issues/1253)), and that choice, its evidence and the tag are unchanged.

## Evidence behind the January 2 setup pin

The tree of `1893b45e` (`d8f30131`) is identical to the final head of
[#1891](https://github.com/bartytime4life/MEGALODON/pull/1891) (`feba1285`), so the pull request runs on that head apply to it.

| Check | Result on tree `d8f30131` |
| --- | --- |
| [CI on the pull request](https://github.com/bartytime4life/MEGALODON/actions/runs/53323746941) | The full tests, the installed wheel, lint, Python 3.14 and database lock jobs passed. The last job, a round trip of an identity packet, was **still queued** on January 2 |
| [Native Linux installer lifecycle](https://github.com/bartytime4life/MEGALODON/actions/runs/53323747069) and [recovery rehearsal](https://github.com/bartytime4life/MEGALODON/actions/runs/53323747209) | Passed |
| [Installed wheel recovery](https://github.com/bartytime4life/MEGALODON/actions/runs/53323747562) and [Ubuntu release subjects](https://github.com/bartytime4life/MEGALODON/actions/runs/53323747020) | The first job of each passed. The second job of each was **still queued** on January 2 |
| [Linux browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/53323747053) | Passed |
| [Windows synthetic core](https://github.com/bartytime4life/MEGALODON/actions/runs/53323747045) and [Windows monitoring candidate](https://github.com/bartytime4life/MEGALODON/actions/runs/53323746990) | Passed |
| [macOS readiness](https://github.com/bartytime4life/MEGALODON/actions/runs/53323746965) | Passed on all four machines |
| [macOS M1 sample](https://github.com/bartytime4life/MEGALODON/actions/runs/53323746979) | Passed on both Intel machines. Both Apple silicon machines were **still queued** on January 2 |
| [Host protection](https://github.com/bartytime4life/MEGALODON/actions/runs/53323746937), [zero-effect AI check](https://github.com/bartytime4life/MEGALODON/actions/runs/53323746939), [package parity](https://github.com/bartytime4life/MEGALODON/actions/runs/53323746946) and [CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/53323747037) | Passed |
| Full test suite, once, on Linux with Python 3.11 as an ordinary user | 20,172 passed, 147 skipped, 3 failed. The 3 test Ctrl+C, and that run was started in a way that makes programs ignore Ctrl+C. Started normally on the same tree, the 3 passed three times out of three |
| [README Linux block in clean Ubuntu 24.04](client-brief.md#install-and-removal-run) | Install, update from `8db225b0`, repair, a failed update, uninstall and reinstall kept the settings and made-up history |

**Not run on this tree.** The [Mac source launcher](https://github.com/bartytime4life/MEGALODON/actions/workflows/macos-source-launcher-evidence.yml) and native installer kit checks run only when their own files change.
The two README launchers, `Start-MEGALODON-Evaluation.command` and `.cmd`, are the same files as at `8db225b0`.

**Going back.** Installing `8db225b0` over this version works and keeps settings and history. The older copy has no `checkup` command.

**One gap in going back by itself.** When an update installs a copy whose HUD cannot start, the installer puts the old copy back only
if the HUD was running. Otherwise it checks only that the new copy loads.

These are hosted, container and made-up results, with the same limits as the earlier pins below. A container cannot
show the menu icon, a real desktop session or anything about an owner's computer.

## Evidence behind the December 31 setup pin

The tree of `8db225b0` (`50d28175`) is identical to the final head of
[#1839](https://github.com/bartytime4life/MEGALODON/pull/1839) (`69235f03`), so the pull request runs on that head apply to it.

| Check | Result on tree `50d28175` |
| --- | --- |
| [CI on main](https://github.com/bartytime4life/MEGALODON/actions/runs/52998683859) and [on the pull request](https://github.com/bartytime4life/MEGALODON/actions/runs/52993061973) | Passed |
| [Native Linux installer lifecycle](https://github.com/bartytime4life/MEGALODON/actions/runs/52993061982) and [installed wheel recovery](https://github.com/bartytime4life/MEGALODON/actions/runs/52993061960) | Passed |
| [Ubuntu release subjects](https://github.com/bartytime4life/MEGALODON/actions/runs/52993061912) and [recovery rehearsal](https://github.com/bartytime4life/MEGALODON/actions/runs/52993062064) | Passed |
| [Linux browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/52998683928) | Passed |
| [Windows synthetic core](https://github.com/bartytime4life/MEGALODON/actions/runs/52993061919) and [Windows monitoring candidate](https://github.com/bartytime4life/MEGALODON/actions/runs/52993061986) | Passed |
| [macOS readiness](https://github.com/bartytime4life/MEGALODON/actions/runs/52993061985) and [macOS M1 sample](https://github.com/bartytime4life/MEGALODON/actions/runs/52993062045) | Passed on all four machines, each with Python 3.11 to 3.15 |
| [Host protection](https://github.com/bartytime4life/MEGALODON/actions/runs/52998684110), [zero-effect AI check](https://github.com/bartytime4life/MEGALODON/actions/runs/52998684255), [package parity](https://github.com/bartytime4life/MEGALODON/actions/runs/52998683897) and [CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/52998683842) | Passed |
| Full test suite, once, on Linux with Python 3.11 as an ordinary user | 19,025 passed, 0 failed, 144 skipped. The skips need root, a running system journal, Windows, a Mac or tools that were not installed |
| [README Linux block in clean Ubuntu 24.04](client-brief.md#install-and-removal-run) | Install, update from `0a23b800`, repair, a failed update, uninstall and reinstall kept the settings and made-up history |

**Not run on this tree.** The [Mac source launcher](https://github.com/bartytime4life/MEGALODON/actions/workflows/macos-source-launcher-evidence.yml) and native installer kit checks run only when their own files change.
The two README launchers, `Start-MEGALODON-Evaluation.command` and `.cmd`, are the same files as at `0a23b800`.

**Going back.** Installing `0a23b800` over this version is refused and changes nothing, because the older installer
does not know the added `megalodon` command. Uninstall first, then install the older version. Settings and history stay.

These are hosted, container and made-up results, with the same limits as the earlier pins below. A container cannot
show the menu icon, a real desktop session or anything about an owner's computer.

## Evidence behind the December 22 setup pin

The tree of `0a23b800` (`0169081c`) is identical to the final head of
[#1698](https://github.com/bartytime4life/MEGALODON/pull/1698) (`9f2005f0`), so the pull request runs on that head apply to it.

| Check | Result on tree `0169081c` |
| --- | --- |
| [CI on main](https://github.com/bartytime4life/MEGALODON/actions/runs/51133874070) | Passed |
| [Native Linux installer lifecycle](https://github.com/bartytime4life/MEGALODON/actions/runs/51128073602) and [installed wheel recovery](https://github.com/bartytime4life/MEGALODON/actions/runs/51128073443) | Passed |
| [Ubuntu release subjects](https://github.com/bartytime4life/MEGALODON/actions/runs/51128073227) and [recovery rehearsal](https://github.com/bartytime4life/MEGALODON/actions/runs/51128073402) | Passed |
| [Linux browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/51133874016) | Passed |
| [Windows synthetic core](https://github.com/bartytime4life/MEGALODON/actions/runs/51128073356) and [Windows monitoring candidate](https://github.com/bartytime4life/MEGALODON/actions/runs/51128073231) | Passed |
| [macOS readiness](https://github.com/bartytime4life/MEGALODON/actions/runs/51128073174) and [macOS M1 sample](https://github.com/bartytime4life/MEGALODON/actions/runs/51128073318) | **Not finished.** Still queued on December 22, so this exact tree has no Mac result here. |

The last complete Mac pass is [all 20 M1 jobs](https://github.com/bartytime4life/MEGALODON/actions/runs/50982755229) on the final head of
[#1691](https://github.com/bartytime4life/MEGALODON/pull/1691). That tree matches `main` at `6089f5cf`, seven changes before the new pin.
The Mac setup launcher itself has not changed since the earlier pin.

These are hosted synthetic runs, with the same limits as the earlier pin below.

## Evidence behind the December 17 setup pin

The tree of `93441c30` (`854e4bc4`) is identical to the final head of #1603
(`1e273190`), so the pull request runs on that head apply to it.

| Check | Result on tree `854e4bc4` |
| --- | --- |
| [CI on main](https://github.com/bartytime4life/MEGALODON/actions/runs/50014811618) (test, lint, wheel-smoke, Python 3.14, scoped jobs) | Passed |
| [Native Linux installer lifecycle](https://github.com/bartytime4life/MEGALODON/actions/runs/50004526590) | Passed |
| [Native installer kit](https://github.com/bartytime4life/MEGALODON/actions/runs/50004526619) and [installed wheel recovery](https://github.com/bartytime4life/MEGALODON/actions/runs/50004526487) | Passed |
| [Ubuntu release subjects](https://github.com/bartytime4life/MEGALODON/actions/runs/50004526377) and [recovery rehearsal](https://github.com/bartytime4life/MEGALODON/actions/runs/50004526405) | Passed |
| [Linux browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/50014811314) | Passed |
| [Windows synthetic core](https://github.com/bartytime4life/MEGALODON/actions/runs/50004526753) | Passed |
| [macOS M1 sample](https://github.com/bartytime4life/MEGALODON/actions/runs/50004526404) and [source launcher](https://github.com/bartytime4life/MEGALODON/actions/runs/50004526758) | Every job that ran passed. One and three jobs were cancelled, so each workflow shows as failed. |

These are hosted synthetic runs. They do not show a clean installation on an owner
workstation, native Zeek capture, or operational detection accuracy.

## What 0.2.0 contains since `753ec1ab`

35 first-parent changes landed between December 15 and December 17, plus the change that sets 0.2.0. The dated
change logs list them: [December 15](documentation-refresh-2026-12-15.md) and
[December 17](documentation-refresh-2026-12-17.md) (through `56a24439`), then #1603.

| Area | Highlights |
| --- | --- |
| Workspaces | Status and next actions first in all eight tabs, HUD failure states, searchable Help tasks, Intrusion Detection room, incident case files, weekly INTEL digest |
| INTEL | Automatic incident atlas, replayable stories with explicit gaps, local KEV changes, Ubuntu notice comparison, local EPSS ranking, ABB advisory history |
| Sensors | Bounded, operator-started Zeek sessions (native capture still unverified, [#445](https://github.com/bartytime4life/MEGALODON/issues/445)) |
| Detection | `SEQUENTIAL_SCAN`, `SLOW_EXFILTRATION`, `DNS_TUNNEL_VOLUME`, `LATERAL_NEW_EDGE` (first admin connection between internal hosts after learning), `DIRECT_IP_CONNECT` (opt-in: a connection to an address no visible DNS answer named), a rare-letter-pair signal for generated names, `VOLUME_SPIKE` and significance tests on baseline shifts; `megalodon rhythm check` for jittered beacons and silent rhythms, run hourly by the scheduler and kept for `megalodon report` |
| Host evidence | `megalodon clock check`, `tpm baseline/check/accept`, `crypto inventory`, `epss import/update/lookup`, `apk check` |
| Quality | Coverage-guided parser fuzzer with a nightly run, model-based detector rollback tests, private SQLite metadata index |
| Accuracy receipts | `megalodon-evaluate accuracy-receipt --bundled labelled-slow-v1` scores nine threat rules and the rhythm check on 26 labelled synthetic cases ([results](detector-accuracy-receipts.md#the-bundled-slow-attack-result)) |
| Platforms | Mac Finder launcher and sample receipt, Ubuntu update center |
| Supply chain | Tag-only SLSA build provenance |

## Cut the release (owner)

After the change that sets `0.2.0` merges and its checks pass on `main`:

```bash
git fetch origin main
git checkout --detach origin/main
python -c 'import megalodon; print(megalodon.__version__)'   # must print 0.2.0
git tag -a v0.2.0 -m "MEGALODON 0.2.0"
git push origin v0.2.0
```

The tag starts [release provenance](release-provenance.md). Its attestation is
written to Sigstore's public log and cannot be withdrawn. After the run, download
the artifact and verify each file with `gh attestation verify`. A later change can
point the setup blocks at the tag.
