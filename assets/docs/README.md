# Documentation visual sources

## December 29 space edition

The [December 29 inventory](visual-provenance-20261229.json) is the current list of PNG and GIF files. Five December 22 workspace pictures left the tree to make room for newer files. Nothing was lost: their records and digests are in the inventory under `archived`, in the [December 27 inventory](visual-provenance-20261227-storage.json) and in the [table below](#december-22-workspace-captures). Commit [`e25f95d4`](https://github.com/bartytime4life/MEGALODON/tree/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c/assets/docs) still holds the exact bytes. Smaller, newer views of the same five screens are in [fieldbook](fieldbook/). Wiki pages link the old pictures by commit, so they still open.

## Root access and password theft pictures

Made on January 2, 2027 from source [`b381abe6`](https://github.com/bartytime4life/MEGALODON/commit/b381abe655ea167732de3350bd4777015833586c). Nothing here is a result from a real computer.

- **The map from your network to root (`hud-ways-in`, JPG).** The real HUD panel, drawn by MEGALODON's own code from made-up check results. Taken by the `panels` step of `tools/capture_workspace.py`, as an ordinary Linux user with an empty home folder. The yellow strip was added to the picture. The notice for a waiting guardian request, which floats over the corner, was hidden.
- **Diagrams (SVG).** Drawn by `PYTHONPATH=. python tools/render_feature_guide.py`, which reads the time limit and the five answers from the code.

| File | Size | SHA-256 |
| --- | --- | --- |
| [firewall-answers-narrow.svg](features/firewall-answers-narrow.svg) | 600 × 1537 | `38dc21def990328e9237e9b20a4950a81e8989f49f9c9129a3aba3a5df502d05` |
| [firewall-answers.svg](features/firewall-answers.svg) | 1200 × 608 | `3da4e83dccfcd242ffc7992cfe62295d9d6bb4d70aa76ed31aec9e56bfa7f8e4` |
| [hud-ways-in-narrow.jpg](features/hud-ways-in-narrow.jpg) | 820 × 2088 | `f10d9b585e3ada153cdd8833138f88759e36ee4a4abd519fb3dbab70e78e5c05` |
| [hud-ways-in.jpg](features/hud-ways-in.jpg) | 1766 × 1337 | `40a0dab0be1c06981c9c3907932669f8dc861a9075495a75848437b1cbff1a51` |
| [password-theft-narrow.svg](features/password-theft-narrow.svg) | 600 × 1502 | `e01abfb159f8087bceada42be2520b6a51a48f833d426b16d3ce512262edb272` |
| [password-theft.svg](features/password-theft.svg) | 1200 × 584 | `423987b192c87501207e774161283cf357141ceb29c2773e5b8f93951234273f` |

## New feature pictures

Made on December 29, 2026 from source [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc). Nothing here is a result from a real computer.

- **Diagrams (SVG).** Drawn by `PYTHONPATH=. python tools/render_feature_guide.py`. The 600-wide versions are for phones. `--check` reports one that no longer matches. `what-changed` counts [CHANGELOG.md](../../CHANGELOG.md). `systems-and-logs` reads the tables in [supported systems](../../docs/supported-systems.md). `shared-attack` and `attack-stages` read limits, stages and names from the code. The example in each is made up and says so.
- **HUD panels (`hud-*`, JPG).** Taken by the `panels` step of `tools/capture_workspace.py`, as an ordinary Linux user with an empty home folder, in Chrome for Testing 159. The guardian request and the exposure rank are made-up replies shown by the real page. The lookup is a real answer from a store of made-up traffic. The yellow strip was added to the picture. It is not part of the HUD.
- **Refreshed the same day.** `client/app-suite` shows Zeek in Setup and the SIEM file. `atlas/growth.svg` runs to December 29.

| File | Size | SHA-256 |
| --- | --- | --- |
| [attack-stages-narrow.svg](features/attack-stages-narrow.svg) | 600 × 2059 | `32a199278f12460e866c3890a423af7d6bee41983d35b909f54dfac35e64364e` |
| [attack-stages.svg](features/attack-stages.svg) | 1200 × 1075 | `a86205d21b3e0225cbb0ad28e8c674d9c5fda6e378c25ea2c99538f9ed2ab0de` |
| [file-restore-narrow.svg](features/file-restore-narrow.svg) | 600 × 1694 | `0a37f0a2bcf653ce5b3380e2592589d8eb225b969d1c230ac102a48033d97ab6` |
| [file-restore.svg](features/file-restore.svg) | 1200 × 631 | `079f9d8609afd91fc6a428373b7d9bdba6a51102ceb90227303f8fa7fc127106` |
| [hud-exposure-rank-narrow.jpg](features/hud-exposure-rank-narrow.jpg) | 820 × 2084 | `6042aafeb7257f0baca1f3bdab0594146a4e50cd2943539665ec0a6901dd6106` |
| [hud-exposure-rank.jpg](features/hud-exposure-rank.jpg) | 1766 × 1092 | `db49742f843064356c9bda5ada6d773627e85036b3ac6e5a061e96641e2b1956` |
| [hud-guardian-approval-narrow.jpg](features/hud-guardian-approval-narrow.jpg) | 820 × 1618 | `fa218769fee9d83c7a1704693f2ad388d3c38b9a6e6c1f7a01aefc80e0d85748` |
| [hud-guardian-approval.jpg](features/hud-guardian-approval.jpg) | 1766 × 809 | `970c405912aed222368041d477deb7a4c2aaa85636e0c567f40d13a32bbebe2f` |
| [hud-lookup-narrow.jpg](features/hud-lookup-narrow.jpg) | 820 × 3348 | `495f4ca4ff1a947cd215aad268efe5883b27856dbfcedc5b2ab9f9dfbf33948b` |
| [hud-lookup.jpg](features/hud-lookup.jpg) | 1778 × 2145 | `f0c2651ddbe0f86d59563d245c590c0a90a3faf407dfa18da3e2ae27ea398b97` |
| [shared-attack-narrow.svg](features/shared-attack-narrow.svg) | 600 × 1864 | `bc6bc53a256bbd174c49a11be32cd472b9a33451b7679e56f7f2de4060c9f4bb` |
| [shared-attack.svg](features/shared-attack.svg) | 1200 × 1024 | `1020e5d1efc422621af96ade65eee80c7d3695affd2c69dd4d89d48ddb9ed20b` |
| [siem-export-narrow.svg](features/siem-export-narrow.svg) | 600 × 1346 | `d1829154988c82b917ef82c5f690be97f2b9d336a916e5845cfa48613d2c3e3c` |
| [siem-export.svg](features/siem-export.svg) | 1200 × 584 | `3ad66dc65902e8befd6536db6e0e6ed55d4088fc29d98c99bb7c2cb5ff2225c5` |
| [systems-and-logs-narrow.svg](features/systems-and-logs-narrow.svg) | 600 × 1975 | `f9a94ab2662b498d1d1f7c2bd0b2b603a211df8a40bf16059ca0143342a9772d` |
| [systems-and-logs.svg](features/systems-and-logs.svg) | 1200 × 748 | `1c0919473d6aa5b53640e487bf7520eaf8de37584355928e14e05a1641aeefd7` |
| [trap-trail-narrow.svg](features/trap-trail-narrow.svg) | 600 × 1361 | `4f1b7aec2146c3ffd70f246eec87914aa9b26b0aff4b5404e79b6c136c3ef4a0` |
| [trap-trail.svg](features/trap-trail.svg) | 1200 × 587 | `705ddd88fc51a874f19f8eae27b11a67826bcf2618cc7f4f2e1327edc3b4e061` |
| [what-changed-narrow.svg](features/what-changed-narrow.svg) | 600 × 1962 | `321305d1c36951b5dc32402eefaee6cfcf060d07629c4219c584d162106c1935` |
| [what-changed.svg](features/what-changed.svg) | 1200 × 1071 | `dc0a69a8b2d3ac4210083594ea452d1e2b96b39eee65bd6e998e999e93ec2a92` |

## Storage edition

The [December 27 inventory](visual-provenance-20261227-storage.json) records two smaller GIFs. The original [files and receipts](https://github.com/bartytime4life/MEGALODON/tree/f7b85ae889d6c0725bc27a8a610f01c4a62eb778/assets/docs) remain the reference for the workspace reel and finding walkthrough. The historical reel generator recreates the earlier edition. Run it in a disposable checkout.

Only the storage of unchanged pixels changed. We encoded repeated pixels as transparent over the preceding frame using giflib. The original and smaller files gave the same individual delays and the same SHA-256 over all decoded frames with ImageMagick. Check each file with `identify -format '%T,' FILE` and `convert FILE -coalesce -depth 8 rgba:- | sha256sum`.

| Animation | Decoded RGBA digest |
|---|---|
| workspace-reel.gif | `029e59de89b457b11bd5be70765857bae0479fe3d05c32660e504ac1161b7049` |
| finding-walkthrough.gif | `f9cf2a491b9853de04c855d8a2f65030c9071b303a3f2bb698dd8f2bb192ec44` |

## Atlas edition

December 27, 2026 · Linux x86-64 · Chromium 158.0.8127.0 · [Source a4fa661f](https://github.com/bartytime4life/MEGALODON/tree/a4fa661f33ae201f599558220e61e7e81708e8c5). The [screen index](../../docs/wiki/screen-index.md) covers four additional tabs. A disposable copy of [capture_workspace.py](../../tools/capture_workspace.py) used the same seed procedure and read-only routing. Only the viewports, tabs and capture timing were adapted. After HUD initialization each tab was selected and allowed 2.7 seconds to settle. The second session seeded 1,590 events and 180 flows. It supplied invented map and operations fields with automatic companions disabled. Browser checks reported no refused requests or page errors.

Desktop used 1440 × 960 at 1.25 scale and tablet 768 × 1024 at 2 scale. JPEGs were proportionally reduced to fit 1440 × 1500 with metadata removed. The project SVG was drawn again on December 29 by `python tools/render_growth.py`. It plots 18 [main snapshots](../../docs/history/atlas/checkpoints.tsv), the last one of each day listed. All new assets follow the repository license.

| Asset | Published SHA-256 |
| --- | --- |
| [analysis-desktop.jpg](atlas/analysis-desktop.jpg) | `78a9f0caa516681576807131393925dde4c419719236420a8c788996d5c0b47c` |
| [analysis-tablet.jpg](atlas/analysis-tablet.jpg) | `46dae95c7014b2a766da31c46bc6719120edba08ac9746b24cb4de03e3d441e8` |
| [growth.svg](atlas/growth.svg) | `fcd49bac186ec58bf9139276226220ae6f190a2402059e8668a7895c50379952` |
| [help-desktop.jpg](atlas/help-desktop.jpg) | `8c8e3fcc595195a1aeca2621f022595dce70abf688153d7a740424c316c89dba` |
| [help-tablet.jpg](atlas/help-tablet.jpg) | `2adc4168ecdb169d297e9041d26fcd8c6605071ce77225f3bcd0d9aea67cda24` |
| [interfaces-desktop.jpg](atlas/interfaces-desktop.jpg) | `46bcc61f4fc34c05752ebd176485e5f4ea10159ea50bb3074395f21c417ec9d4` |
| [interfaces-tablet.jpg](atlas/interfaces-tablet.jpg) | `23172dd80160e5fbb0b38856d7da8494a12845dfd0b605d4b1b184aeccbf9a3c` |
| [setup-desktop.jpg](atlas/setup-desktop.jpg) | `33d87a72442e0d8b08dacd70eec79fda511780d1532c40906b1b5cb2bb70cbcf` |
| [setup-tablet.jpg](atlas/setup-tablet.jpg) | `09576d4bad77acfd0a578dc0edcc80ff12fdc1651b9ce8b391fffc91d26175c8` |

## Field guide edition

[Screen tour](../../docs/wiki/visual-tour.md#read-one-session-five-ways) · [Recording measurements](../../docs/performance-lab.md) · [Review method](../../docs/fieldbook-review.md)

The December 27 covers use an original AI-generated ocean illustration with a separately typeset title and sonar emblem. They illustrate the project identity. No UI or telemetry appears in the artwork. The SVG section marks and the recording comparison are project illustrations. The social preview is a candidate for owner review. Repository settings are unchanged.

**Workspace captures.** Linux x86-64, Chromium 158.0.8127.0, [source 69ce93a8](https://github.com/bartytime4life/MEGALODON/tree/69ce93a878e112974e4909e5ad736518ce90bc6d), December 27. The [capture tool](../../tools/capture_workspace.py) seeded a new disposable home, used the loopback HUD with automatic companions off and limited browser requests to local reads. The map and selected operations fields use synthetic replies. The seed generated 1,594 events and 180 flows. Resource readings and locations are invented. Desktop viewport 1440 × 960 at 1.25 scale, phone viewport 390 × 844 at 2 scale. The five JPEGs retain the captured layout with compression for the guide.

**Maintenance.** Keep the fin legible on deep navy (#051927). Use teal (#65e9da) for headings and off-white (#f4fbff) for body text. Use text labels for status. Retain a narrow cover at 600 px and below. Keep the original dated galleries. For changes, update the digest and check the Wiki uses an immutable artwork revision. The new assets follow the project license. The older artwork records below remain independent.

| File | Purpose | SHA-256 |
| --- | --- | --- |
| [archive.svg](fieldbook/archive.svg) | Editorial artwork | `6828f78adf3bda44dc58a4a14e0da7ab2454240a1c7990a7fd17b661c5ef6c6a` |
| [contribute.svg](fieldbook/contribute.svg) | Editorial artwork | `c93a949dd8cfbfc3ce965f03665497e5b0d4aba97228e11585e7774262253e87` |
| [cover.jpg](fieldbook/cover.jpg) | Editorial artwork | `a7e2e6e11344ee045df24f4804ddf8c5ecd501096eec1a75483a4b80db2609ea` |
| [emblem.svg](fieldbook/emblem.svg) | Editorial artwork | `eedf796fc76b0a02e9310306c6aa620f3ec8ebd01524d142bd283cff9fe08aa2` |
| [lab.svg](fieldbook/lab.svg) | Editorial artwork | `85ddc004e4490cd38175b8d75f46384f3c01eea216bcf975896785895ad17b32` |
| [metrics.svg](fieldbook/metrics.svg) | Editorial artwork | `7b17f2ba333d1ed119528c1f854f9ae2be5fb36e9d0d2fcd821b35b9869e4e8f` |
| [mobile.jpg](fieldbook/mobile.jpg) | Editorial artwork | `061a6477ead81aa3c9cf249dac39d9ef90a6d69bcea517e3b788b8882b38b75e` |
| [recording.svg](fieldbook/recording.svg) | Benchmark chart | `23cd936dd43876ef7213085de9841ae7261362eab033a6ee456c559292a5e44b` |
| [research.svg](fieldbook/research.svg) | Editorial artwork | `967bcbbbd7db004a38ae5cd2dfb6f79f1819c856f2ea0fd584df816998bf4e3c` |
| [setup.svg](fieldbook/setup.svg) | Editorial artwork | `e7e3edf9fed099805577f6f2a18c23ee0217ea7bea3b57ee4c22824d9ba31bfd` |
| [social.jpg](fieldbook/social.jpg) | Editorial artwork | `9d537c76505c1c3715cac4ed6ffa12ccaa8a3829a0cb35f47f80f542a1a03b47` |
| [systems.svg](fieldbook/systems.svg) | Editorial artwork | `477c12f4b4e7da546f11a15ad0756c5c4e46e7bb59521ce542875a188b6f5157` |
| [trust.svg](fieldbook/trust.svg) | Editorial artwork | `0dc8edaae4e216eb56b854126e710e8ac0cdbba4db98215f6b8bd010f15d2554` |
| [wiki.jpg](fieldbook/wiki.jpg) | Editorial artwork | `9116553fe7baf570e10d05850fcf150f7dcc05ac707878f30875160548ac105f` |
| [wordmark.svg](fieldbook/wordmark.svg) | Editorial artwork | `9024281f7665b7e76d81e40e2035e9119d29f8e16a8a4122c5f27ab4f5c84e88` |
| [workspace-findings.jpg](fieldbook/workspace-findings.jpg) | Synthetic HUD capture | `5a1d128dcc88560db1ca01e7ecfe8c51882d5f384881eff9e33548e878f9f178` |
| [workspace-hud-desktop.jpg](fieldbook/workspace-hud-desktop.jpg) | Synthetic HUD capture | `a3078d38ea3071fda96d51429834f6f2e653d6b4bfe47e810207cdaf32a6bd2e` |
| [workspace-hud-mobile.jpg](fieldbook/workspace-hud-mobile.jpg) | Synthetic HUD capture | `5732a0d2b1608b267bef9040de270a2aaf4d8c0e256028cfa38eaa2b7f71eb85` |
| [workspace-intel.jpg](fieldbook/workspace-intel.jpg) | Synthetic HUD capture | `64e426e57edb2e456628e5413fe10f02f44ae99a5ff82b1474fc14713459a0ca` |
| [workspace-reports.jpg](fieldbook/workspace-reports.jpg) | Synthetic HUD capture | `5139e8bd2c8a39c755266e82b6c02d275dce81fb197f7617b846332e9ea57eb9` |

## December 27 history

Original project SVG charts under the repository license. Both use the [main ledger](../../docs/history/2026-12-27/main.tsv) through `188ec75f`. Count rows by the first seven characters of the date column. Each track spans 500 commits from zero. Exclude branch-only and Wiki commits. No system observations appear here.

| File | SHA-256 |
| --- | --- |
| [history-narrow.svg](2026-12-27/history-narrow.svg) | `37f3a82d7551441e091b28ff2412df7bdd6125a104bf49864e193e0ab197c6bb` |
| [history.svg](2026-12-27/history.svg) | `a9de37d79e7b4ead4bcb80cd88c95f3e130d64673fc2b0ea35df3d9244c5f21a` |

## Client guide pictures

Made on December 23, 2026 for the front page, the [client guides](../../docs/how-it-works.md) and the Wiki, from source [`59b5952`](https://github.com/bartytime4life/MEGALODON/commit/59b5952).

- **Diagrams (SVG).** Drawn by `PYTHONPATH=. python tools/render_client_guide.py`. Rule, check, job and command counts come from the code. `--check` reports a diagram that no longer matches. The 600-wide versions are for phones.
- **`hard-cases`.** Counts come from two accuracy receipts replayed at `59b5952`: `labelled-v1` and `labelled-slow-v1`. The samples are synthetic edge cases, not an accuracy rate.
- **`hero`.** A Chromium picture of `tools/client_hero.html` at double size. It combines the project's shark artwork with the December 22 synthetic HUD capture. That PNG [now lives in Git history](#december-29-space-edition), so the page points to the smaller December 27 view. A new render will not match the digest below.
- **`windows-*`.** The Windows app's own pages in **Demo** mode, served with the stand-ins from `windows/tests/test_window.py` and drawn by Chromium on Linux. All records are made up. These show the design and are not a Windows test.

| File | Size | SHA-256 |
| --- | --- | --- |
| [app-suite-narrow.svg](client/app-suite-narrow.svg) | 600 × 1996 | `dab4e4c458d56b3ca457fe94f09c87c7cd7a28c0074a216bd5c28e78b08ed327` |
| [app-suite.svg](client/app-suite.svg) | 1200 × 689 | `37233c9d45326635466ac637a4a183040031789a56bbf7651cb0fc5339068f30` |
| [commands-narrow.svg](client/commands-narrow.svg) | 600 × 2265 | `2875c1219e6b578f1adae1397a9c894cb1012f7b54eee84723309f965bafa581` |
| [commands.svg](client/commands.svg) | 1200 × 985 | `e132be475c032d1c7e18f40b078412987cae2eb4b91473103b290b4cbc6accc6` |
| [day-of-checks-narrow.svg](client/day-of-checks-narrow.svg) | 600 × 1445 | `c6ad51b76a034bd1d1b7db99b882239336439226ec516b658d0f5373737d3bb3` |
| [day-of-checks.svg](client/day-of-checks.svg) | 1200 × 756 | `b3c8cb3beb1482a4551a1c1cab0ac1a2468f934a7f7a4061bc2e81fc91cd5242` |
| [hard-cases-narrow.svg](client/hard-cases-narrow.svg) | 600 × 1196 | `cc03fa4a4d44447260d0f2e45b5df5e25d02d65b80731a6380ad2be41760dc17` |
| [hard-cases.svg](client/hard-cases.svg) | 1200 × 679 | `f93a605aa53aa71198a58a4f38c7bc2e4d6e3dae4933a1fd43f4a59104fd7bfe` |
| [hero-narrow.jpg](client/hero-narrow.jpg) | 1200 × 1720 | `306ab0d690784a631d14d11e722a6cdcdef94d11cae50b0c653d19c3bc6d9544` |
| [hero.jpg](client/hero.jpg) | 2400 × 1280 | `9f9168e9d97922affbdb6fd55bb549ad68d2cd377b32880c9a440520d22a7b70` |
| [how-it-works-narrow.svg](client/how-it-works-narrow.svg) | 600 × 1465 | `4145c2e643d8f1946b67ce5ae01bc9ec80da838cd9d21693ce9e0027d2623b1a` |
| [how-it-works.svg](client/how-it-works.svg) | 1200 × 687 | `f2ed5ca2544dfc2664809cf36da7f81da1c62c9dcae9f08f835ce424fab18bf8` |
| [install-footprint-narrow.svg](client/install-footprint-narrow.svg) | 600 × 1696 | `f019b0dc51748ec35d6f55b885dc0b9cc3b015b8396047757b9074f0ddb02d3a` |
| [install-footprint.svg](client/install-footprint.svg) | 1200 × 567 | `1fa51093e8320e83e84b064428d78a923cfec37d0fc74cb6242e16a588b12ea7` |
| [network-rules-narrow.svg](client/network-rules-narrow.svg) | 600 × 1750 | `c8f645c13645029f7206ecba4ddb69331d362cd14732672931530989f0487f48` |
| [network-rules.svg](client/network-rules.svg) | 1200 × 637 | `f55bdb23f243009ab4695193b599160ac62634a8aa3d8cf4c3664c46851e9e10` |
| [windows-findings.jpg](client/windows-findings.jpg) | 1800 × 1110 | `a390b34384e1ec6784814f79e9c4d7eecb5f6e90b2a7ea31bce86b556088cae9` |
| [windows-help.jpg](client/windows-help.jpg) | 1800 × 1200 | `275e03f04eba671b5aad6dd6cc2ead2b4ed4771d798984ed46aa77ca5b9d2378` |
| [windows-hud.jpg](client/windows-hud.jpg) | 1800 × 1200 | `821473df822329930b47b8acefad8eba8fd70b27ec39a8fad9d9e90a62394788` |

## Operator edition

December 23, 2026 · Original editable SVGs with text alternatives. The cover is an illustration. The update paths follow the [packaged updater](../../windows/megalodon_windows/Update-Desktop.ps1) at `daaa9858`. The 564-mark diagram is an educational rendering of the [bounded status fields](../../windows/Boot-Monitor.ps1). These are explanatory designs, not test receipts. Keep the earlier [cover](field-guide-cover.png) and dated screenshots intact.

| Source | Dimensions | SHA-256 |
| --- | --- | --- |
| [evidence.svg](2026-12-23/evidence.svg) | 1200 × 416 | `17fd606b95aa4f03df71485dae85a9f6b55c678203081412a80937e052b2a5e8` |
| [guide.svg](2026-12-23/guide.svg) | 1200 × 360 | `489bbde7d4daa6210fb6dd63ae5b9323d3b2f5ee0f850d0fd7bfe0397e0a297a` |
| [updates.svg](2026-12-23/updates.svg) | 1200 × 424 | `2b07a10634d1b3ad257f91a13df62c88bac1861064f825a05f01f30648d42d4f` |

## December 22 Windows and milestone diagrams

These hand-authored SVGs include accessible titles and descriptions. They are explanatory diagrams. No workstation screenshot or host data is embedded. Digests refer to Git blob contents with LF line endings.

| Image | Basis | SHA-256 |
| --- | --- | --- |
| [Windows updates](2026-12-22/windows-updates.svg) | [Source and local prototype boundaries](../../docs/windows-field-guide.md) at d1ccd0d | `893cb75ab8b33d25dc09e961002ef1d483f0184f47066cce6de816020995b653` |
| [Open work](2026-12-22/open-work.svg) | [13 issue rows](../../docs/field-review-2026-12-22.tsv) after #1701. One square per open issue. | `f3442e267db9d1bfe2e64f0bf0b9da2d2da0fdf1da147835bee4b37a2a46b502` |

## December 16 observations, redrawn December 21

[Evidence and reproduction commands](../../docs/current-state.md#december-16-status-and-evidence) · Source `6ea337f4f4d2863d61a165a760adf15a78f0bca6` · Linux, Python 3.14.4. These static SVGs are separate from the dated PNG and GIF sets. No browser capture or benchmark was refreshed.

| Figure | Basis | SHA-256 |
| --- | --- | --- |
| [Guide search](2026-12-16/manual.svg) | Manual search for reports and role file validation | `9d7bd9e59ba54433777115c851073bfe65aa2b0c4b9448bb971f1de586505aaa` |
| [Launch modes](2026-12-16/modes.svg) | Default and explicit offline status calls | `27e7d715cdc9f7df88ce88d3678ff239608fd481717b82a1d8555d5eadabe6d9` |
| [Protection simulator](2026-12-16/simulator.svg) | Bundled shadow-impact case counts | `02908be684d891b1b2e5a9870f85e8a0d6538d3d2026a89606b944cc02be0234` |
| [Inspection stations](2026-12-16/stations.svg) | Inline SVG from [dashboard_intrusion.py](../../megalodon/dashboard_intrusion.py), scaled and captioned without dynamic values | `00aec9fb6be0da96c4560292ec3a787f5d4ab4243cf4ad2394212d4bacfc2f50` |

## December 22 guardian diagram

The [December 22 part 2 manifest](visual-provenance-20261222-part-2.json) records an earlier edition. It covers 34 PNG and GIF files: four refreshed (the two guardian images here and the two timeline charts) and 30 unchanged.

| Asset | View | SHA-256 |
| --- | --- | --- |
| [guardian-request.png](guardian-request.png) | Ask, check, approve and act, 1200 × 620 | `57aa608dd3758cb39c68bf01be2a6ce296bd1600eb4ae0f4659e7520ba5c8bc1` |
| [guardian-request-mobile.png](guardian-request-mobile.png) | The same four steps stacked, 600 × 1230 | `5a924f80e5eba8828abc1f4a4a33647a15343c3c9b1dcdcc4753260e1dd314e0` |

[render_guardian_request.py](../../tools/render_guardian_request.py) draws both from fixed labels that summarize [guardian requests](../../docs/guardian.md) at source `0a23b800bffc484f646acb30cefed652ba1e1716`. They explain who may do what. They show no live request, and no agent or model has been accepted for this use.

## December 22 workspace captures

The first [December 22 manifest](visual-provenance-20261222.json) covers 32 PNG and GIF files: seven refreshed (these five captures and the two timeline charts) and 25 unchanged.

These five files left the tree on December 29. The links open them at the last commit that holds them.

| Asset | View | SHA-256 |
| --- | --- | --- |
| [workspace-hud-desktop.png](https://github.com/bartytime4life/MEGALODON/blob/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c/assets/docs/workspace-hud-desktop.png) | HUD at a 1440 × 960 viewport, 1800 × 1200 | `838a6054e2419d262764516922db39d295f1161f0a00339aa8c383c067c3b2e6` |
| [workspace-hud-mobile.png](https://github.com/bartytime4life/MEGALODON/blob/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c/assets/docs/workspace-hud-mobile.png) | HUD at a 390 × 844 viewport, 780 × 1688 | `c6698bb3d738d028d622e9808c22147354cae533a6199623dc3090efdb2a40bb` |
| [workspace-findings.png](https://github.com/bartytime4life/MEGALODON/blob/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c/assets/docs/workspace-findings.png) | Findings, port scan selected, 1800 × 1200 | `e0af2b8b468d9330d03e98a8c86e272c33ec2fd04066043e77635465532263b9` |
| [workspace-reports.png](https://github.com/bartytime4life/MEGALODON/blob/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c/assets/docs/workspace-reports.png) | Reports, last 24 hours, 1800 × 1200 | `f239a6bd48ebab3d5797bc67dc51ac4910cc1bf90538e5752981b0293cae4f30` |
| [workspace-intel.png](https://github.com/bartytime4life/MEGALODON/blob/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c/assets/docs/workspace-intel.png) | INTEL, Stories, 1800 × 1200 | `7184cb8f752eb523f1f191392eb0c89850a9903a787abfab47ab8fa86b23980b` |

These are browser captures of the HUD at source `82c7c3579faecbb430df25a0cf163880384da08a`. [capture_workspace.py](../../tools/capture_workspace.py) writes one day of synthetic metadata through the real detector and store, then opens the dashboard on loopback. It refuses writes and outside requests. Two replies are supplied because a real one would need a packet capture: the connection map, and the capture, background, timeline and summary fields of the operations status. **Packet capture running**, the traffic chart, the city names and the exit location are therefore invented. The captures show the interface. They do not show a working sensor, a real network or an installed desktop.

Start in the checkout root as an ordinary user. The commands move into a new, empty home folder, because the default database path is relative and a checkout can hold a real store. The tool refuses to seed anywhere else.

```bash
(
  export PYTHONPATH="$PWD" HOME="$(mktemp -d)"
  cd "$HOME" || exit
  python "$PYTHONPATH/tools/capture_workspace.py" seed || exit
  python -m megalodon hud --port 18797 --no-auto-companions & hud=$!
  sleep 5
  python "$PYTHONPATH/tools/capture_workspace.py" shoot "$HOME/out"
  kill "$hud"
  echo "Captures: $HOME/out"
)
```

Times and some values change with each run, so new captures have new digests. The committed files were recompressed without loss. A second run at `0a23b800` was compared side by side with these five: the layout matched, and only times and synthetic counts differed, so the files were kept.

## December 21, 2026 edition

The December 21 edition covered 27 PNG and GIF files. The [December 21 manifest](visual-provenance-20261221.json) records the cover, 18 rendered technical assets and eight unchanged historical captures and walkthroughs. [December 17](visual-provenance-20261217.json) is the edition before it. The diagrams still use the December 21 bytes, except the ones a later entry says were redrawn. The four SVGs above carry their own source dates and checksums.

| Evidence date | Meaning |
| --- | --- |
| December 21 rendering | New image output and a review of the source diagrams, not a new application test |
| December 17 coverage reassessment, `4f368b5e` | All 36 outcome classifications are unchanged: 15 implemented, 15 partial or held, six proposed. Two limit notes changed. DE-01 now names the December 17 slow-attack, lateral-movement and direct-address rules and the rhythm check, all scored only on synthetic receipts. DE-04 now names the hourly web-crash check and the HUD host-check panel |
| December 29 coverage update, `3cf3ba68` | The owner approved two status changes: ID-06 to implemented and RC-04 to partial or held. Totals are 16 implemented, 16 partial or held and four proposed. Both chart files were redrawn and name the two dates. The other 34 rows were not read again |
| October 1 benchmark | Same historical JSON workload, retained count and latency tradeoff. The benchmark was not rerun |
| Original browser runs | Original synthetic captures, with their own candidate revisions and receipts |

The coverage TSV remains the authoritative source for all counts and percentages. Rendering never promotes an outcome or changes the denominator, and it does not establish operational readiness, accuracy or compliance. The model diagram shows the rules-based Evidence assistant separately from the held general model analysis. The lifecycle diagram explains the controls without running an update, a removal or a service operation.

<a id="december-22-project-evolution"></a>

## December 29 project evolution

[project-evolution.png](project-evolution.png) and [project-evolution-mobile.png](project-evolution-mobile.png) plot first-parent commits on `main` from September 6 through `e25f95d4` on December 29, 2026: 1,402 commits over 115 days. Both charts are in the manifest. The [evolution ledger](../../docs/project-evolution.tsv) supplies every count, date and marker. The two newest markers are December 27, for attack stages with the mail and pressure checks, and December 28, for file restore, the exposure rank and the trap trail. Several of those guides arrived on the same day, so one marker names them together. The [December 22 chart](https://github.com/bartytime4life/MEGALODON/blob/7d7f20106b80f3e044031e072caee8b8f5b8b67d/assets/docs/project-evolution.png) counted 1,313 commits.

| Asset | Basis | SHA-256 |
| --- | --- | --- |
| [project-evolution.png](project-evolution.png) | 18 weekly bars, three totals and sixteen dated markers, 1200 × 1078 | `3b53ca5a47d566d2badee2130d7f4b54fda81e09b02150f455d70b1dcd83a81f` |
| [project-evolution-mobile.png](project-evolution-mobile.png) | Four monthly bars and the same sixteen markers as a list, 600 × 1094 | `1df0ea38421b8230989a08dc304251d853fc54966ae89658c3bef66a6a1a2ff5` |

Weeks start on Monday and use author dates in Central time. A marker is the day a guide for that area first reached `main`. Regenerate with `python tools/render_project_evolution.py` and verify with `--check`. With a full clone, `--verify-git` recounts all 1,402 first-parent commits against the ledger. This revision used Pillow 13.0.0 and local DejaVu Sans. Another Pillow or font build can produce different bytes for the same picture. The chart counts activity. It does not measure quality or readiness.

## Build and verify

The December 21 edition used Python 3.14.4, Pillow 12.1.1 and DejaVu Sans. The December 22 part 2 edition used Python 3.13.18 and Pillow 13.0.0, and every unchanged diagram came out with the same bytes. These are documentation tools only. The standard-library integrity checks run without Pillow.

```bash
python tools/render_current_visuals.py
python tools/render_current_visuals.py --check
python -m unittest discover -s tests -p test_documentation_visuals.py
```

This invokes the coverage, motion, signal-path, evolution, guardian and Wiki renderers, adds the desktop/mobile lifecycle views, and writes the unified provenance manifest. No runtime module, host telemetry, model, private data or external image/font source is used. Source diagrams use fixed labels and finite emphasis; every GIF has a PNG alternative and completes within five seconds. Reduced-motion preferences and narrow viewports have still-image sources where shown, but client rendering still requires its own browser check.

The [field guide cover](field-guide-cover.png) is AI-generated editorial artwork based on the [earlier shark illustration](../megalodon-github-hero-compact.png). The renderer inventories the supplied cover. It does not redraw it.

The Linux SVG and macOS setup icon retain their reviewed application identity. The bundled NASA Black Marble JPEG remains the original map data. See [the globe source and digest](../../docs/horizon.md#offline-map-background).

## Historical captures

The original desktop/mobile Findings inspector bytes are recorded in [capture-provenance.json](capture-provenance.json), from PR #654, candidate `424d957472ad121becec635171bc281bec2de995`, [run 39180659477](https://github.com/bartytime4life/MEGALODON/actions/runs/39180659477). Those bytes were not edited or recaptured. The annotated finding walkthrough and workspace reel remain historical compositions, not new UI interaction recordings.

The two investigation-timeline PNGs retain the December 6 [browser job](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364) and [artifact manifest](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/artifacts/16021015312). The desktop image is a 573 × 432 element inside a 1,440-pixel viewport; the narrow image is a 311 × 600 element inside a 390-pixel viewport. They show synthetic records, reported drops and skipped metadata. They do not prove current-head, native-platform or owner-installed acceptance.

The editorial cover and original project identity remain identity artwork. The October benchmark chart still uses [efficient-recording-comparison.json](../../docs/benchmarks/efficient-recording-comparison.json). It retains the query-latency increase alongside fewer OS-written bytes. A prettier graph is not new measurement evidence.

## Wiki asset identity

Repository image paths follow their branch. Wiki image URLs for refreshed assets pin their immutable asset commit; retained captures keep an immutable historical carrier. Wiki pages are generated from reviewed `docs/wiki` through the normal post-merge publisher, with ownership-manifest protection for manually edited obsolete pages. The prior [December 15 asset record](https://github.com/bartytime4life/MEGALODON/blob/4f368b5e55eac02da049a1a2930e9e554f62beb7/assets/docs/README.md) and [December 12 asset record](https://github.com/bartytime4life/MEGALODON/blob/753ec1ab267e236783987399d96d53c2272b3d91/assets/docs/README.md) preserve the earlier hashes and rendering instructions, and the [December 6 asset record](https://github.com/bartytime4life/MEGALODON/blob/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/README.md) the ones before it.

The Wiki pins the guardian diagram and timeline to the commit named in [the Wiki inventory](../../docs/wiki/visual-assets.md), and [the December 22 captures](https://github.com/bartytime4life/MEGALODON/commit/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3) and [the December 21 artwork](https://github.com/bartytime4life/MEGALODON/commit/874e9bcef6e25c2b66dd48f7910e379b44516657). Source diagrams use [the reviewed checkout](https://github.com/bartytime4life/MEGALODON/commit/c430a545d643f5200def2ae86b3c301e20ebe116).
