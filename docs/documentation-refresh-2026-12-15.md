# December 15 change log and milestone review

[Source `753ec1ab`](https://github.com/bartytime4life/MEGALODON/tree/753ec1ab267e236783987399d96d53c2272b3d91) · [24 changes since December 14](https://github.com/bartytime4life/MEGALODON/compare/b707c30efc4d72306d71cd410d7902a2492ab943...753ec1ab267e236783987399d96d53c2272b3d91) · [Earlier log](documentation-refresh-2026-12-14.md) · [Status and evidence](current-state.md#december-15-status-and-evidence)

This log covers the 24 first-parent commits on `main` after the December 14 cutoff `b707c30e`, through `753ec1ab` on December 15, 2026. The first published the previous log. The other 23 changed the application, packaging, tests or guides. [CI run 49698202569](https://github.com/bartytime4life/MEGALODON/actions/runs/49698202569) and the CodeQL, Linux browser, host protection, Stage 0 projection and Qwen zero-effect workflows passed at `753ec1ab`. Passing workflows are source checks. They are not installed, native or owner acceptance.

**Which revision am I looking at?** The [README setup commands](../README.md#install-directly-from-github) now select `753ec1ab`, the same commit as the [December 15 pictures](wiki/visual-assets.md). Earlier pastes selected `2f0529ef` from December 12. A checkout at that older revision lacks every feature below. Run `git rev-parse HEAD` in your copy before looking for them.

**After the cutoff.** [#1527](https://github.com/bartytime4life/MEGALODON/pull/1527) added a HUD concurrency test on `main`. [#1528](https://github.com/bartytime4life/MEGALODON/pull/1528), which carries this log, adds the `OAST_CALLBACK` DNS signal, a test that model text never reaches an HTML sink, `/v1/messages` among the AI probe paths and local AI servers in the process ancestry watch. Neither is in the `753ec1ab` setup pin.

| What you want to do | What changed on this revision | Where to check |
| --- | --- | --- |
| Spot web probing and exposed AI services | Five new signals: web parameter scans, ID walks, AI path probes, and exposed AI services or ADB. Outside sources are cited for each default. | [Web log review](host-tripwires.md#web-log-review-web-review) · [Listener watch](listener-watch.md) · [ARTEX defense](artex-home-network-defense.md) |
| Triage a pentest export | An offline playbook of 30 finding classes reads an ARTEX findings export and checks a written answer for skipped or misordered urgent steps. MEGALODON sends no prompt. | [ARTEX findings triage](artex-findings-triage.md) |
| See how accurate a rule is | Labelled synthetic receipts per core rule, shown in the Defense Matrix with their uncertainty. Unreplayed cases are scored outside the matrix. | [Accuracy receipts](detector-accuracy-receipts.md) · [Lab scenarios](lab-scenarios.md) · [Public dataset cases](public-dataset-cases.md) |
| Check an installed Linux build | A tester checks installed build claims, desktop health and local AI diagnostics from an ordinary account. | [Tester](megalodon-tester.md) |
| Install apps on Ubuntu | One Install click asks the OS for authorization. Wireshark and ClamTk have their own buttons. | [Choose software](software-downloads.md#choose-a-setup-route) |
| Review what ships | Offline comparison of pinned wheel inventories, a Reports preview that uploads nothing, an SBOM check against CISA minimum elements and 1.63 MB plus 45,359 bytes of recovered package capacity. | [What ships](open-source-review.md) · [CISA guidance](cisa-open-source-alignment.md) |
| Build a lab | A guide for an isolated VM lab. No lab built from it has produced a receipt yet. | [Lab setup](lab-setup.md) |

## Milestones and open work

GitHub snapshot for December 15, 2026 Central. The six open milestones still hold the same 14 open issues as on December 14. No issue closed and none was added. These counts track decisions and work items. They do not measure product readiness.

| Milestone | Open | Closed | What changed on December 15 |
| --- | ---: | ---: | --- |
| [M02 · Passive telemetry](https://github.com/bartytime4life/MEGALODON/milestone/2) | 2 | 4 | [#1418](https://github.com/bartytime4life/MEGALODON/issues/1418) gained per-rule synthetic receipts, a labelled corpus and Defense Matrix display. Representative labelled data is still needed. [#445](https://github.com/bartytime4life/MEGALODON/issues/445) is unchanged. |
| [M03 · Linux candidate](https://github.com/bartytime4life/MEGALODON/milestone/3) | 1 | 6 | [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253) is unchanged. The SBOM minimum-elements check and inventory comparison prepare the packet but do not accept it. |
| [M04 · AI and isolation](https://github.com/bartytime4life/MEGALODON/milestone/4) | 3 | 1 | [#750](https://github.com/bartytime4life/MEGALODON/issues/750) and [#732](https://github.com/bartytime4life/MEGALODON/issues/732) are unchanged, so general Local AI stays **UNBOUND / HOLD**. The tester adds a local diagnostic, not acceptance. [#1419](https://github.com/bartytime4life/MEGALODON/issues/1419) is unchanged. |
| [M05 · Portability](https://github.com/bartytime4life/MEGALODON/milestone/5) | 1 | 0 | [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) still needs owned-Mac and native Windows receipts. |
| [M06 · Optional lab](https://github.com/bartytime4life/MEGALODON/milestone/6) | 4 | 0 | The scenario compiler and lab guide prepare [#974](https://github.com/bartytime4life/MEGALODON/issues/974) and [#975](https://github.com/bartytime4life/MEGALODON/issues/975). No isolated-lab evidence exists yet. |
| [M07 · Read-only host assurance](https://github.com/bartytime4life/MEGALODON/milestone/7) | 3 | 0 | Unchanged. [Landlock read confinement](artex-home-network-defense.md) is a separate hardening step, not one of these issues. |

## Documentation checks for this refresh

These checks ran on the documentation branch, with `753ec1ab` as the content basis.

| Check | Result |
| --- | --- |
| Relative links and heading anchors in all tracked Markdown | No broken target. One reported anchor keeps an underscore, as GitHub does. |
| Commands named in guides | All 60 `megalodon` subcommands and every named `megalodon-evaluate` subcommand exist. |
| Catalog | Five new guides and one contract README were missing from the [documentation catalog](documentation-map.md). They are now listed. |
| Pictures | 19 images were re-rendered at `753ec1ab` and 8 historical captures kept their bytes. `python tools/render_current_visuals.py --check` and `python tools/render_project_evolution.py --verify-git --check` reproduce them. |
| Coverage ledger | All 36 outcomes keep their classification. ID-04 and DE-01 now name the December 15 rules in their limits. |
| Truth fixes | The `ancestry` command help and its README row now name local AI servers (Ollama, `llama-server`, Qdrant), which the same change adds to the process ancestry watch. |

## Source history

The first-parent comparison spans 268 changed files, 19,463 insertions and 11,847 deletions. Rows follow Git history, newest first. Dates use America/Chicago.

| Date | Commit | Pull request | Subject |
| --- | --- | --- | --- |
| Dec 15 | [`753ec1ab`](https://github.com/bartytime4life/MEGALODON/commit/753ec1ab267e236783987399d96d53c2272b3d91) | [#1526](https://github.com/bartytime4life/MEGALODON/pull/1526) | Check overlapping dashboard reads during SQLite commit and rollback |
| Dec 15 | [`b9dc7d68`](https://github.com/bartytime4life/MEGALODON/commit/b9dc7d680b980ee5c479acd9c3a9ff2a40427bca) | [#1525](https://github.com/bartytime4life/MEGALODON/pull/1525) | Cite vector store defaults, OWASP automated threats and AI-agent campaign evidence in the ARTEX-derived docs |
| Dec 15 | [`8f7fb552`](https://github.com/bartytime4life/MEGALODON/commit/8f7fb552cd63adcb0f2521cce51daf83f0041c94) | [#1524](https://github.com/bartytime4life/MEGALODON/pull/1524) | Cite outside evidence for the ARTEX-derived rules and match Gemini-format AI probes |
| Dec 15 | [`5fe2a779`](https://github.com/bartytime4life/MEGALODON/commit/5fe2a7798bf150bbd4edc57354ff6185c0b96579) | [#1523](https://github.com/bartytime4life/MEGALODON/pull/1523) | Act on seven ARTEX opportunities: answer completeness, web probing, AI/ADB exposure, slow campaigns, verdicts, Landlock |
| Dec 15 | [`ec9002c7`](https://github.com/bartytime4life/MEGALODON/commit/ec9002c79fb581677b4d379beb14a230584ac791) | [#1522](https://github.com/bartytime4life/MEGALODON/pull/1522) | Combine Linux rollback, Ollama retry and desktop audit checks |
| Dec 15 | [`32b4cc98`](https://github.com/bartytime4life/MEGALODON/commit/32b4cc980b743fc6505b41ecc2f98fab6234c7d3) | [#1518](https://github.com/bartytime4life/MEGALODON/pull/1518) | Share the testing guide across coding assistants and carry the reviewed HUD test onto main |
| Dec 15 | [`b4cee6b2`](https://github.com/bartytime4life/MEGALODON/commit/b4cee6b20a107366bfe2981feae904496208c8d4) | [#1513](https://github.com/bartytime4life/MEGALODON/pull/1513) | Test together: installed diagnostics, Ubuntu setup, dependency updates, accuracy receipts and ARTEX |
| Dec 15 | [`2cb07c0e`](https://github.com/bartytime4life/MEGALODON/commit/2cb07c0ecf5f3d7d4912fc7510ea36d1c875cc4e) | [#1504](https://github.com/bartytime4life/MEGALODON/pull/1504) | Add a Linux tester for installed build claims, desktop health and local AI diagnostics |
| Dec 15 | [`bfad91af`](https://github.com/bartytime4life/MEGALODON/commit/bfad91af5580df14ff57ddf1e78eb6e8130b4bd8) | [#1511](https://github.com/bartytime4life/MEGALODON/pull/1511) | Use one Ubuntu Install click with OS authorization and add Wireshark and ClamTk buttons |
| Dec 15 | [`d7c274eb`](https://github.com/bartytime4life/MEGALODON/commit/d7c274eb8b16cfe02ee5f65ff28e0772d2f39e6e) | [#1491](https://github.com/bartytime4life/MEGALODON/pull/1491) | deps(deps): bump playwright from 1.65.3 to 1.66.0 |
| Dec 15 | [`3a73f116`](https://github.com/bartytime4life/MEGALODON/commit/3a73f116801fe3a61edf3de9c5a43f1ffa0c16f9) | [#1503](https://github.com/bartytime4life/MEGALODON/pull/1503) | Score unreplayed cases outside the matrix and show accuracy uncertainty in the Defense Matrix |
| Dec 15 | [`5a3adb31`](https://github.com/bartytime4life/MEGALODON/commit/5a3adb312c63f9231bb3b6b40b79aefa85a514dc) | [#1502](https://github.com/bartytime4life/MEGALODON/pull/1502) | Qualify Playwright 1.66.0 with one Linux wheel and synchronized browser inventory |
| Dec 15 | [`a812b4ea`](https://github.com/bartytime4life/MEGALODON/commit/a812b4ea3f1661c2d265e289b0ea7db1f2e6d039) | [#1490](https://github.com/bartytime4life/MEGALODON/pull/1490) | deps(deps): bump ruff from 0.17.6 to 0.17.7 |
| Dec 15 | [`6dc803b6`](https://github.com/bartytime4life/MEGALODON/commit/6dc803b6003316db3b5ee059e92f7cee26b3f57e) | [#1501](https://github.com/bartytime4life/MEGALODON/pull/1501) | Recover 1.63 MB of package capacity with bounded, lossless synthetic corpus storage |
| Dec 15 | [`3374d3b1`](https://github.com/bartytime4life/MEGALODON/commit/3374d3b199555b2844a988060c38764438efd059) | [#1500](https://github.com/bartytime4life/MEGALODON/pull/1500) | Preview offline release inventory comparisons in Reports without uploading files |
| Dec 15 | [`f70156e2`](https://github.com/bartytime4life/MEGALODON/commit/f70156e2824542d3b29cbf79b78d5efae5132fbc) | [#1499](https://github.com/bartytime4life/MEGALODON/pull/1499) | Update Ruff to 0.17.7 with the Linux wheel hash and regenerated build inventory |
| Dec 15 | [`eb2bdb33`](https://github.com/bartytime4life/MEGALODON/commit/eb2bdb3390faba31c3889e4ef3f27eee9412e487) | [#1497](https://github.com/bartytime4life/MEGALODON/pull/1497) | Recover 45,359 package bytes by compacting the offline reference catalog |
| Dec 15 | [`bf288cc9`](https://github.com/bartytime4life/MEGALODON/commit/bf288cc954992688d86c7261147eae86ff57816b) | [#1494](https://github.com/bartytime4life/MEGALODON/pull/1494) | Add lab scenario compiler and threshold-sweep synthetic corpus |
| Dec 14 | [`c8fece4f`](https://github.com/bartytime4life/MEGALODON/commit/c8fece4fa49e846f467d0ba720a416883f5aa402) | [#1492](https://github.com/bartytime4life/MEGALODON/pull/1492) | Show labelled synthetic accuracy in the Defense Matrix |
| Dec 14 | [`5c3f5861`](https://github.com/bartytime4life/MEGALODON/commit/5c3f5861b1bb723da65e0726fd338e341dd2d857) | [#1493](https://github.com/bartytime4life/MEGALODON/pull/1493) | Compare pinned v3 wheel inventories offline using verified packet bytes |
| Dec 14 | [`4d632a9d`](https://github.com/bartytime4life/MEGALODON/commit/4d632a9d130408e3bf7178a90d3e0b7ae2e88df2) | [#1489](https://github.com/bartytime4life/MEGALODON/pull/1489) | Fix wheel-smoke after #1487, replay ARTEX pacing, check SBOM against CISA minimums |
| Dec 14 | [`23f18c1b`](https://github.com/bartytime4life/MEGALODON/commit/23f18c1b26b4f69d145854187607f7e430e0b187) | [#1488](https://github.com/bartytime4life/MEGALODON/pull/1488) | Apply CISA open-source guidance to the field guide and plan release inventory comparison |
| Dec 14 | [`10627358`](https://github.com/bartytime4life/MEGALODON/commit/106273584e8b339af4df68c9d171aff2d3915c22) | [#1487](https://github.com/bartytime4life/MEGALODON/pull/1487) | Add labelled accuracy receipts per core rule (#1418) and a coverage claim check |
| Dec 14 | [`4ef97ed0`](https://github.com/bartytime4life/MEGALODON/commit/4ef97ed025b8ca622ed323de5dcad7e8ce615499) | [#1486](https://github.com/bartytime4life/MEGALODON/pull/1486) | Reconcile December 14 documentation, Wiki sources and milestone evidence |
