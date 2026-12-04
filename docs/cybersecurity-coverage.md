# MEGALODON cybersecurity coverage

Assessment basis: [`main@23157a2e`](https://github.com/bartytime4life/MEGALODON/commit/23157a2e205c5bdc8bf8b7bf7e2c779242a93760), December 4, 2026 (Central). [Source changes and test readback](documentation-refresh-2026-12-04.md).

![Pie chart of 36 scoped outcomes. MEGALODON has 15, 15 are partial or held, and 6 are capabilities the project should have.](../assets/docs/cybersecurity-coverage.png)

Each slice counts outcomes in the [coverage ledger](cybersecurity-coverage.tsv). The
assessment uses the six functions from [NIST CSF 2.0](https://doi.org/10.6028/NIST.CSWP.29)
to group the product's own outcomes. Six outcomes per function give each function
the same footprint for this snapshot. Counts are unweighted. Percentages are rounded independently. They describe the
selected scope, with no estimate of detection probability, product completeness,
operational readiness, or CSF compliance.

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
| Identify | 4 | 1 | 1 | 6 |
| Protect | 3 | 2 | 1 | 6 |
| Detect | 2 | 3 | 1 | 6 |
| Respond | 2 | 3 | 1 | 6 |
| Recover | 2 | 2 | 2 | 6 |
| All outcomes | 15 | 15 | 6 | 36 |

## Govern

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| GV-01 A public security boundary and disclosure route | Has | [Source](../SECURITY.md), [Check or record](../SECURITY_REVIEW.md) | Written project policy and disposition register. Response times and observance are unmeasured. |
| GV-02 Stage 0 offline, no-effect operation across the supported surface | Partial / held | [Source](../docs/offline-analysis.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47393981717) | Entry guards and scoped package parity exist. Whole-program native containment and independent acceptance stay open under issue #750. |
| GV-03 Evidence-grounded local AI under an approved binding | Partial / held | [Source](../docs/qwen-runtime-unbound.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47393981540) | Model preparation and refusal are demonstrated. General generation remains UNBOUND pending binding, containment, evaluation and owner review. |
| GV-04 Exact-commit owner approval enforced before promotion | Partial / held | [Source](../docs/exact-head-owner-lifecycle.md), [Check or record](https://github.com/bartytime4life/MEGALODON/pull/1045) | Trusted workflow and recovery procedure exist. Historic event-policy failures and missing required checks are documented. The active named main ruleset listed no required status checks. Effective branch protection and event policy were not established. |
| GV-05 Publish an independently reviewable distribution with release evidence | Partial / held | [Source](../docs/ubuntu-release-evidence.md), [Check or record](../tests/test_release_evidence_packet.py) | Packaging and receipt gates exist. The GitHub Releases collection was empty at readback. |
| GV-06 Source-linked CI and release-input provenance for reviewers | Has | [Source](../docs/build-input-inventory.md), [Check or record](../tests/test_build_input_inventory.py) | Checked tooling and pinned inputs support repository review. This is narrower than artifact acceptance or ongoing supply-chain monitoring. |

## Identify

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| ID-01 Read-only configuration and service-health diagnostics | Has | [Source](../docs/scheduling.md), [Check or record](../tests/test_service_health.py) | Visible processes, units and latest results are observations. Root-only contents, detector accuracy and full sensor coverage require separate evidence. |
| ID-02 Local program, device and network observations in the HUD | Has | [Source](../docs/live-pc-telemetry.md), [Check or record](../tests/test_dashboard_operations_ui.py) | Observed local scope depends on permissions and sensors. An empty or stale view cannot establish complete inventory. |
| ID-03 Review pending package security updates and stale running software | Has | [Source](../docs/known-vulnerable-software.md), [Check or record](../megalodon/vuln_check.py) | Reads existing apt or dnf information. Package-index freshness and ecosystems outside the supported sources limit the result. |
| ID-04 Review exposure of recognized local service listeners | Has | [Source](../docs/open-doors.md), [Check or record](../tests/test_open_doors.py) | Recognized services and local observation only. Unknown services and broader reachability remain unverified. |
| ID-05 Equivalent native endpoint visibility on Windows and macOS | Partial / held | [Source](../docs/platform-baseline.md), [Check or record](../docs/windows-core-acceptance.md) | Native scope and Linux feature parity need platform-specific receipts. The macOS evidence has its own narrow synthetic/native gates. |
| ID-06 Track asset ownership and observation gaps for a whole organization | Should have | [Source](../docs/fleet.md), [Check or record](../docs/completeness-vision.md) | Proposed extension. The fleet view summarizes enrolled sources. A reconciled inventory with owner and completeness evidence was not found. |

## Protect

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| PR-01 Activate and restore a guarded inbound policy on the installed Linux PC | Partial / held | [Source](../docs/host-protection.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47393981575) | Disposable native test coverage exists. An exact installed-host receipt for this snapshot remains open. |
| PR-02 Refuse system jobs that would run code writable by another account | Has | [Source](../docs/scheduling.md), [Check or record](../tests/test_schedule_root_trust.py) | New system installs check their executable ancestry. Previously installed units need separate inspection. |
| PR-03 Qualify restricted, multi-engine downloaded-file inspection | Partial / held | [Source](../docs/file-inspection.md), [Check or record](../tests/test_file_inspection_native.py) | HUD workflow and engine controls exist. Installed engine parity and arbitrary-file safety are outside the demonstrated scope. |
| PR-04 Keep retained evidence in bounded, private, validated storage | Has | [Source](../docs/managed-evidence.md), [Check or record](../tests/test_evidence_storage.py) | Local access and retention checks apply to the managed catalog. OS authority and protected maintenance state remain relevant. |
| PR-05 Limit remote fleet intake to explicitly enrolled collectors and credentials | Has | [Source](../docs/fleet.md), [Check or record](../tests/test_fleet.py) | Protocol controls cover configured participants. They do not establish production trust or enrollment of every endpoint. |
| PR-06 Inline gateway prevention with bounded policy and rollback | Should have | [Source](../docs/lab-gateway-response.md), [Check or record](https://github.com/bartytime4life/MEGALODON/issues/976) | Finite synthetic lab contracts exist. An installed inline gateway with accepted prevention and rollback was not established. |

## Detect

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| DE-01 Detect fixed patterns in admitted network metadata | Has | [Source](../docs/threat-detection.md), [Check or record](../tests/test_threat_detector.py) | Records show specific matches to fixed rules. Capture scope and missed records bound the observation. |
| DE-02 Analyze supported saved captures with the installed TShark path | Partial / held | [Source](../docs/offline-analysis.md), [Check or record](https://github.com/bartytime4life/MEGALODON/pull/1024) | A native temporary-file header probe was reported. Current owner install and home-path AppArmor behavior remain separate. |
| DE-03 Qualify native Zeek and Suricata producer-to-evidence workflows | Partial / held | [Source](../docs/integration-hub.md), [Check or record](https://github.com/bartytime4life/MEGALODON/issues/445) | Supported reader profiles and laboratory components exist. Exact deployed producers and end-to-end qualifications are still needed. |
| DE-04 Measure live coverage of Linux host integrity and behavior watches | Partial / held | [Source](../docs/host-tripwires.md), [Check or record](../tests/test_service_health.py) | Multiple watches are implemented and some were previously observed running. Coverage, losses and elevated paths need sensor-specific evidence. |
| DE-05 Translate a closed Sigma subset into review-only checks | Has | [Source](../docs/sigma-rules.md), [Check or record](../tests/test_sigma_rules.py) | Supported fields and operators are bounded. Unsupported rules are refused, with no implied Sigma parity or enforcement. |
| DE-06 Publish representative labeled detection accuracy and loss measurements | Should have | [Source](../docs/layered-evaluation.md), [Check or record](../docs/current-state.md) | Controlled corpora provide regression evidence. A representative benchmark with measured misses, false alarms and capture loss is still needed. |

## Respond

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| RS-01 Inspect the packet and bounded recorded conversation linked to a finding | Has | [Source](../docs/findings-review.md), [Check or record](https://github.com/bartytime4life/MEGALODON/actions/runs/47393981495) | Hosted synthetic UI and source-qualified records. Conversation context can be partial and does not establish intent or cause. |
| RS-02 Turn saved checks and incidents into a local report and guided review | Has | [Source](../docs/security-report.md), [Check or record](../tests/test_security_report.py) | The report uses the latest recorded checks. Absent or stale observations remain gaps. Separate explicit confirmation governs actions. |
| RS-03 Feed all applicable network and host evidence into the installed response policy | Partial / held | [Source](../docs/response-engine.md), [Check or record](../tests/test_response_engine.py) | The earlier installed shadow run had reported gaps. Later source fixes do not establish a current complete installed run. |
| RS-04 Perform and undo policy-authorized host containment | Partial / held | [Source](../docs/enforcement.md), [Check or record](../tests/test_enforcement_recovery_admission.py) | Finite guarded actions, journaling and rollback paths exist. A native installed drill needs exact scope, permission and a verified recovery outcome. |
| RS-05 Reliably deliver authorized alerts across configured destinations | Partial / held | [Source](../docs/scheduling.md), [Check or record](../tests/test_alerts.py) | Synthetic delivery and refusal tests exist. Current destination config, failure recovery and owner acceptance remain separate. |
| RS-06 Coordinate reviewed, reversible response across multiple hosts | Should have | [Source](../docs/fleet.md), [Check or record](../docs/lab-gateway-response.md) | Proposed extension. Fleet aggregation joins evidence. A qualified cross-host action and recovery workflow was not established. |

## Recover

| Outcome | Status | Evidence | Scope and next evidence |
| --- | --- | --- | --- |
| RC-01 Back up SQLite evidence and restore to a new destination | Has | [Source](../docs/sqlite-recovery-contract.md), [Check or record](../tests/test_sqlite_recovery_engine.py) | Scoped database recovery is tested. The restore destination is separate from the live catalog. Host files have their own recovery gate. |
| RC-02 Accept installed application rollback with protected evidence intact | Partial / held | [Source](../docs/installed-recovery-evidence.md), [Check or record](../tests/test_installed_recovery_evidence.py) | Installer and rollback rehearsals exist. A current owner-installation receipt with configuration and evidence readback is pending. |
| RC-03 Verify pinned external backup and restore-test receipts | Has | [Source](../docs/host-backup-evidence.md), [Check or record](../tests/test_backup_evidence.py) | Verification binds supplied records and scope. It cannot independently perform or confirm a host-file restore. |
| RC-04 Restore owner-approved host files and verify integrity after recovery | Should have | [Source](../docs/host-backup-evidence.md), [Check or record](../docs/completeness-vision.md) | The host-file restore branch remains held and restore eligibility remains false. A recovery workflow with real backup evidence is needed. |
| RC-05 Independently retain evidence and rehearse collector interruption | Partial / held | [Source](../docs/evidence-shipping.md), [Check or record](../tests/test_two_collectors.py) | Synthetic multi-collector evidence exists. Exact real-machine failover, backfill, continuity and recovery remain unverified. |
| RC-06 Exercise whole-host recovery against recovery-time and recovery-point targets | Should have | [Source](../docs/completeness-vision.md), [Check or record](../docs/enforcement-recovery-acceptance.md) | Proposed acceptance milestone. Database recovery and per-action undo do not establish whole-host recovery objectives. |
<!-- coverage:end -->

## Evidence needed next

- **Operational verification on the owner PC.** Pin the installed package digest and the reviewed source, then verify the saved-capture-to-HUD path and the supported TShark file locations. Check the exact eligible sensors and review their loss or coverage readbacks. [HUD](hud-workflow.md) · [TShark](offline-analysis.md#tshark-464-on-ubuntu-26041)
- **Containment and recovery.** Independently review Stage 0 issue #750. Obtain owner-authorized, separately recorded evidence for shadow-input coverage, bounded enforcement undo, and recovery to a separate destination. Keep the host-file restore gate until independently verified evidence supports a disposition. [Stage 0](https://github.com/bartytime4life/MEGALODON/issues/750) · [Recovery](host-backup-evidence.md)
- **Representative results.** Predeclare corpus scope, sampling, ground truth, denominator, capture loss, false positives, false negatives, and measurement environment before publishing a detection rate. [Evaluation](layered-evaluation.md)
- **Qualification and release.** Follow the exact Zeek, Suricata, platform, model binding and release evidence gates. Keep ordinary configuration, scope approval, independent review and operational acceptance distinct. [Roadmap](unified-roadmap-currentness.md) · [Release evidence](ubuntu-release-evidence.md)
