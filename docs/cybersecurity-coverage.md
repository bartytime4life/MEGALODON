# MEGALODON cybersecurity coverage

**December 29 update** · The owner approved two status changes, read against [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc). The totals are now **16 implemented, 16 partial or held, and 4 proposed**. The other 34 rows were not read again.

- **ID-06 · Proposed to Implemented.** `megalodon fleet assets` compares your own asset list with enrolled machines and stored traffic. It is only as complete as the list you give it. [Fleet guide](fleet.md)
- **RC-04 · Proposed to Partial / held.** `megalodon recovery files` copies files you name from a backup into a new folder. It never replaces a file in use. Nobody has restored from a real backup with it yet. [File restore guide](file-restore.md)

Both rest on tests with made-up data.

**December 17 update** · Two limit notes (DE-01, DE-04) were updated against source `4f368b5e`; every classification stayed the same then, and the full review below kept its December 6 basis. [Visual provenance](wiki/visual-assets.md).

**December 14 evidence update** · [#1427](https://github.com/bartytime4life/MEGALODON/pull/1427) revised GV-04 after the [owner workflow retirement](exact-head-owner-lifecycle.md#the-owner-lifecycle-gate-retired). The row remains partial. [#1480](https://github.com/bartytime4life/MEGALODON/pull/1480) added per-rule [synthetic review receipts](reference-data.md). DE-06 stays open because representative accuracy and capture loss remain unmeasured. The 36 classifications and dated artwork are unchanged.

Reviewed December 6, 2026 (Central), against [`main@819deb8e`](https://github.com/bartytime4life/MEGALODON/commit/819deb8e30d4cd7526e63b5be2de2990967d016a). The same 36 outcomes were assessed on [December 4](https://github.com/bartytime4life/MEGALODON/blob/e45816423510ac5a6fb9117a0c165d20ca557cdb/docs/cybersecurity-coverage.md). The totals held at 15 implemented, 15 partial or held, and 6 proposed. [Source change log](documentation-refresh-2026-12-06.md).

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/cybersecurity-coverage-mobile.png">
  <img src="../assets/docs/cybersecurity-coverage.png" alt="Coverage by cybersecurity function. Of 36 equally weighted outcomes, 16 are implemented, 16 partial or held, and 4 proposed." width="1200">
</picture>

[Read the counts as a table](#outcome-counts) · [Open the full-size chart](../assets/docs/cybersecurity-coverage.png).

These four rows changed inside their classifications on December 6.

- **GV-03 · Partial / held.** The Evidence assistant can explain a selected finding using fixed questions and returned facts. General model-generated reviews still require an approved binding. [Findings guide](findings-review.md#ask-for-another-perspective)
- **RS-01 · Implemented.** Saved packet review already met this outcome. The browser now exercises the linked conversation, investigation timeline and evidence quality at desktop and narrow widths. [Browser job](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364)
- **RC-02 · Partial / held.** The Ubuntu rehearsal exercised real install, replacement, rollback and standard removal in a disposable directory. Recovery across versions on the owner's installation still needs a receipt. [Installer rehearsal](https://github.com/bartytime4life/MEGALODON/actions/runs/47722974576)
- **GV-05 · Partial / held.** Four hosted lanes built unsigned evaluation kits. Independent release acceptance and signing remain open. [Packaging evidence](https://github.com/bartytime4life/MEGALODON/actions/runs/47713656415)

Each cell corresponds to one ID in the [coverage ledger](cybersecurity-coverage.tsv). The chart calls **Has** “Implemented” and **Should have** “Proposed”. The six functions from [NIST CSF 2.0](https://doi.org/10.6028/NIST.CSWP.29) group the project's own outcomes. Each outcome has equal weight. Percentages are rounded independently and measure only this inventory. Detection accuracy, operational readiness and CSF compliance require separate evidence.

| Status | How an outcome earns it |
| --- | --- |
| **Has** | An implemented path matches the outcome as written and has a named source, contract, test or receipt. The row states the allowed scope. Evidence can be synthetic or limited to source inspection. |
| **Partial / held** | An implementation or preparation path exists, with a material part of the stated outcome unfinished, unverified on the target installation, or intentionally gated. The row distinguishes the reason. |
| **Should have** | A proposed product outcome lacks an accepted end-to-end path in the assessed source. Related components, lab contracts or other evidence may already exist. |

A source link establishes what the implementation or contract says. A test link
identifies an assertion to inspect. A run link records the outcome at an exact
revision. Current owner-machine behavior needs an installed-machine receipt.
When the scope changes, retain this ledger or explicitly identify the changed
denominator before comparing percentages with an earlier report.

<!-- coverage:start -->
## Outcome counts

| Function | Has | Partial / held | Should have | Total |
| --- | ---: | ---: | ---: | ---: |
| Govern | 2 | 4 | 0 | 6 |
| Identify | 5 | 1 | 0 | 6 |
| Protect | 3 | 2 | 1 | 6 |
| Detect | 2 | 3 | 1 | 6 |
| Respond | 2 | 3 | 1 | 6 |
| Recover | 2 | 3 | 1 | 6 |
| All outcomes | 16 | 16 | 4 | 36 |

## Govern

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| GV-01 A public security boundary and disclosure route | Has | [Source](../SECURITY.md), [Check or record](../SECURITY_REVIEW.md) | Written project policy and disposition register. Response times and observance are unmeasured. |
| GV-02 Stage 0 offline, no-effect operation across the supported surface | Partial / held | [Source](../docs/offline-analysis.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897381) | Package parity covers scoped fixtures. Evidence notifications and model-staging callbacks recheck refusal. Whole-program native containment and independent acceptance remain open under issue #750. |
| GV-03 Evidence-grounded local AI under an approved binding | Partial / held | [Source](../docs/qwen-runtime-unbound.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897469) | The rules-based Evidence assistant explains a selected finding without a model. Offline artifact checks support preparation. General generation still requires binding, evaluation and owner acceptance. |
| GV-04 Pull request, passing strict `test` check and linear history enforced on `main` | Partial / held | [Source](../docs/exact-head-owner-lifecycle.md), [Check or record](https://github.com/bartytime4life/MEGALODON/pull/1392) | Ruleset 22394782, read back on 2026-12-12: active, no bypass actors, pull request with 0 required approvals, required `test` check kept up to date, linear history, no force-push or deletion. The owner lifecycle gate was retired on 2026-12-11; exact-commit owner approval is not enforced and no owner record is checked. |
| GV-05 Publish an independently reviewable distribution with release evidence | Partial / held | [Source](../docs/ubuntu-release-evidence.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47713656415) | Four hosted lanes built unsigned evaluation kits on the packaging candidate. Public release, signing and independent acceptance remain open. |
| GV-06 Source-linked CI and release-input provenance for reviewers | Has | [Source](../docs/build-input-inventory.md), [Check or record](../tests/test_build_input_inventory.py) | Checked tooling and pinned inputs support repository review. This is narrower than artifact acceptance or ongoing supply-chain monitoring. |

## Identify

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| ID-01 Read-only configuration and service-health diagnostics | Has | [Source](../docs/scheduling.md), [Check or record](../tests/test_service_health.py) | Visible processes, units and latest results are observations. Root-only contents, detector accuracy and full sensor coverage require separate evidence. |
| ID-02 Local program, device and network observations in the HUD | Has | [Source](../docs/live-pc-telemetry.md), [Check or record](../tests/test_dashboard_operations_ui.py) | Observed local scope depends on permissions and sensors. An empty or stale view cannot establish complete inventory. |
| ID-03 Review pending package security updates and stale running software | Has | [Source](../docs/known-vulnerable-software.md), [Check or record](../megalodon/vuln_check.py) | Reads existing apt or dnf information. Package-index freshness and ecosystems outside the supported sources limit the result. |
| ID-04 Review exposure of recognized local service listeners | Has | [Source](../docs/open-doors.md), [Check or record](../tests/test_open_doors.py) | Recognized services and local observation only. Since December 15, local AI model and vector servers and Android debugging that listen on every interface are named by program, or by port alone at lower severity. Unknown services and broader reachability remain unverified. |
| ID-05 Equivalent native endpoint visibility on Windows and macOS | Partial / held | [Source](../docs/platform-baseline.md), [Check or record](../docs/source-evaluation-setup.md) | Windows x64 and macOS Intel/Apple Silicon offer guided Python core evaluation. Native endpoint visibility and parity with Linux still need platform-specific evidence. |
| ID-06 Track asset ownership and observation gaps for a whole organization | Has | [Source](../docs/fleet.md), [Check or record](../tests/test_asset_register.py) | megalodon fleet assets compares the owner's asset register with enrolled machines and stored traffic. It reports assets with no owner, silent or missing sensors and unknown addresses, with completeness figures. Tests are synthetic. Whole-organization completeness depends on the owner supplying a full asset list. |

## Protect

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| PR-01 Activate and restore a guarded inbound policy on the installed Linux PC | Partial / held | [Source](../docs/host-protection.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897437) | Disposable Linux packet acceptance passed. A matching owner-installed activation and rollback receipt is still needed. |
| PR-02 Refuse system jobs that would run code writable by another account | Has | [Source](../docs/scheduling.md), [Check or record](../tests/test_schedule_root_trust.py) | New system installs check their executable ancestry. Previously installed units need separate inspection. |
| PR-03 Qualify restricted, multi-engine downloaded-file inspection | Partial / held | [Source](../docs/file-inspection.md), [Check or record](../tests/test_file_inspection_native.py) | HUD workflow and engine controls exist. Installed engine parity and arbitrary-file safety are outside the demonstrated scope. |
| PR-04 Keep retained evidence in bounded, private, validated storage | Has | [Source](../docs/managed-evidence.md), [Check or record](../tests/test_evidence_storage.py) | Local access and retention checks apply to the managed catalog. OS authority and protected maintenance state remain relevant. |
| PR-05 Limit remote fleet intake to explicitly enrolled collectors and credentials | Has | [Source](../docs/fleet.md), [Check or record](../tests/test_fleet.py) | Protocol controls cover configured participants. They do not establish production trust or enrollment of every endpoint. |
| PR-06 Inline gateway prevention with bounded policy and rollback | Should have | [Source](../docs/lab-gateway-response.md), [Check or record](https://github.com/bartytime4life/MEGALODON/issues/976) | Finite synthetic lab contracts exist. An installed inline gateway with accepted prevention and rollback was not established. |

## Detect

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| DE-01 Detect fixed patterns in admitted network metadata | Has | [Source](../docs/threat-detection.md), [Check or record](../tests/test_threat_detector.py) | Records show specific matches to fixed rules. Since December 15, web log review also counts parameter guessing, numbered object walks and AI API probes on pages that exist, checked only by synthetic replays. Since December 17, slow-attack sums (SEQUENTIAL_SCAN, SLOW_EXFILTRATION, DNS_TUNNEL_VOLUME), LATERAL_NEW_EDGE, DIRECT_IP_CONNECT with DNS names and the hourly rhythm check are scored only on synthetic receipts. Capture scope and missed records bound the observation. |
| DE-02 Analyze supported saved captures with the installed TShark path | Partial / held | [Source](../docs/offline-analysis.md), [Check or record](https://github.com/bartytime4life/MEGALODON/pull/1024) | A native temporary-file header probe was reported. Current owner install and home-path AppArmor behavior remain separate. |
| DE-03 Qualify native Zeek and Suricata producer-to-evidence workflows | Partial / held | [Source](../docs/integration-hub.md), [Check or record](https://github.com/bartytime4life/MEGALODON/issues/445) | Supported reader profiles and laboratory components exist. Exact deployed producers and end-to-end qualifications are still needed. |
| DE-04 Measure live coverage of Linux host integrity and behavior watches | Partial / held | [Source](../docs/host-tripwires.md), [Check or record](../tests/test_persistence_watch.py) | A partial persistence read now reports a coverage gap. File watcher and canary handling also improved. Since December 17, web-server crash checks run hourly and the HUD lists the latest scheduled host-check results. Actual losses and elevated-path coverage still require a sensor-specific installed measurement. |
| DE-05 Translate a closed Sigma subset into review-only checks | Has | [Source](../docs/sigma-rules.md), [Check or record](../tests/test_sigma_rules.py) | Supported fields and operators are bounded. Unsupported rules are refused, with no implied Sigma parity or enforcement. |
| DE-06 Publish representative labeled detection accuracy and loss measurements | Should have | [Source](../docs/layered-evaluation.md), [Check or record](../docs/current-state.md) | Controlled corpora provide regression evidence. A representative benchmark with measured misses, false alarms and capture loss is still needed. |

## Respond

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| RS-01 Inspect the packet and bounded recorded conversation linked to a finding | Has | [Source](../docs/findings-review.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364) | Synthetic browser checks cover the linked packet, directional conversation, evidence quality and bounded investigation timeline. Returned rows can be incomplete. |
| RS-02 Turn saved checks and incidents into a local report and guided review | Has | [Source](../docs/security-report.md), [Check or record](../tests/test_report_scope_presentation.py) | Text and HTML identify account-specific evidence and system schedule metadata. Stale or absent observations remain gaps. Actions require separate confirmation. |
| RS-03 Feed all applicable network and host evidence into the installed response policy | Partial / held | [Source](../docs/response-engine.md), [Check or record](../tests/test_response_engine.py) | The earlier installed shadow run had reported gaps. Later source fixes do not establish a current complete installed run. |
| RS-04 Perform and undo policy-authorized host containment | Partial / held | [Source](../docs/enforcement.md), [Check or record](../tests/test_enforcement_recovery_admission.py) | Finite guarded actions, journaling and rollback paths exist. A native installed drill needs exact scope, permission and a verified recovery outcome. |
| RS-05 Reliably deliver authorized alerts across configured destinations | Partial / held | [Source](../docs/scheduling.md), [Check or record](../tests/test_alerts.py) | Synthetic delivery and refusal tests exist. Current destination config, failure recovery and owner acceptance remain separate. |
| RS-06 Coordinate reviewed, reversible response across multiple hosts | Should have | [Source](../docs/fleet.md), [Check or record](../docs/lab-gateway-response.md) | Proposed extension. Fleet aggregation joins evidence. A qualified cross-host action and recovery workflow was not established. |

## Recover

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| RC-01 Back up SQLite evidence and restore to a new destination | Has | [Source](../docs/sqlite-recovery-contract.md), [Check or record](../tests/test_sqlite_recovery_engine.py) | Scoped database recovery is tested. The restore destination is separate from the live catalog. Host files have their own recovery gate. |
| RC-02 Accept installed application rollback with protected evidence intact | Partial / held | [Source](../docs/installed-recovery-evidence.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47722974576) | A disposable Ubuntu installer rehearsal passed replacement, repair, rollback and uninstall with synthetic settings and data. Owner-installed cross-version recovery still needs its own receipt. |
| RC-03 Verify pinned external backup and restore-test receipts | Has | [Source](../docs/host-backup-evidence.md), [Check or record](../tests/test_backup_evidence.py) | Verification binds supplied records and scope. It cannot independently perform or confirm a host-file restore. |
| RC-04 Restore owner-approved host files and verify integrity after recovery | Partial / held | [Source](../docs/file-restore.md), [Check or record](../tests/test_file_restore.py) | megalodon recovery files copies named files from a verified backup into a new private folder after the owner approves the exact plan, and checks each copy. Tests are synthetic. Restoring over live files stays held and restore eligibility stays false. A restore from an owner's real backup has not been recorded. |
| RC-05 Independently retain evidence and rehearse collector interruption | Partial / held | [Source](../docs/evidence-shipping.md), [Check or record](../tests/test_two_collectors.py) | Synthetic multi-collector evidence exists. Exact real-machine failover, backfill, continuity and recovery remain unverified. |
| RC-06 Exercise whole-host recovery against recovery-time and recovery-point targets | Should have | [Source](../docs/completeness-vision.md), [Check or record](../docs/enforcement-recovery-acceptance.md) | Proposed acceptance milestone. Database recovery and per-action undo do not establish whole-host recovery objectives. |
<!-- coverage:end -->

## Evidence needed next

- **Operational verification on the owner PC.** Pin the installed package digest and the reviewed source, then verify the saved-capture-to-HUD path and the supported TShark file locations. Check the exact eligible sensors and review their loss or coverage readbacks. [HUD](hud-workflow.md) · [TShark](offline-analysis.md#tshark-464-on-ubuntu-26041)
- **Containment and recovery.** Independently review Stage 0 issue #750. Obtain owner-authorized, separately recorded evidence for shadow-input coverage, bounded enforcement undo, and recovery to a separate destination. Keep the host-file restore gate until independently verified evidence supports a disposition. [Stage 0](https://github.com/bartytime4life/MEGALODON/issues/750) · [Recovery](host-backup-evidence.md)
- **Representative results.** Predeclare corpus scope, sampling, ground truth, denominator, capture loss, false positives, false negatives, and measurement environment before publishing a detection rate. [Evaluation](layered-evaluation.md)
- **Qualification and release.** Follow the exact Zeek, Suricata, platform, model binding and release evidence gates. Keep ordinary configuration, scope approval, independent review and operational acceptance distinct. [Roadmap](unified-roadmap-currentness.md) · [Release evidence](ubuntu-release-evidence.md)
