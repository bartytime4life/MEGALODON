# MEGALODON integration hub contract

The December 4 source includes the HUD [packet inspector](hud-workflow.md) and
[linked-packet conversation](findings-review.md). [Offline TShark](offline-analysis.md#tshark-464-on-ubuntu-26041)
retains its separate executable, input and native qualification constraints.
The [coverage ledger](cybersecurity-coverage.md) records remaining producer gates.

The optional [local executable inspector](file-inspection.md) is a separate
explicit file workflow using LIEF and Detect It Easy. It does not become a
thirteenth background collector or add automatic scanning to the twelve
workflows below. Its protected submission, private runtime and metadata report
are independent of the static hub plan and aggregate ClamAV summary.

Status: ● **implemented static plan; this command performs no execution**.
The twelve workflow rows describe their named interfaces. Separately configured
HUD collectors, support setup and host-security actions are implemented outside
`hub-plan`; their existence does not change the plan command's inert boundary.

Document role: this file owns the closed workflow vocabulary and its execution
boundary. The platform baseline owns installation choices; the offline and
versioned contract documents own their input details. A capability status is
copied from code at command time, never upgraded by this prose.

`megalodon hub-plan` is the machine-readable coordination surface for the
separate applications and utilities used around MEGALODON. It joins the static
capability catalog to closed workflow definitions so documentation, UI work,
operator scripts, and future adapters can share one truthful vocabulary without
turning configuration or untrusted data into executable commands.

```bash
python -m megalodon hub-plan --platform linux
python -m megalodon hub-plan --platform linux --workflow offline-packet-metadata
```

The command reads repository constants only. It performs no filesystem or
executable discovery, version probe, subprocess launch, installation, network
request, capture, database write, firewall operation, or host configuration
change. Every receipt therefore reports `action_status=not_attempted` and all
three performed flags as false. An `entry_point` identifies the existing owner;
it is descriptive data, not an argv builder or authorization to run it.

## Closed workflow map

| Workflow | Utility | Current Linux relationship | Integration boundary |
| --- | --- | --- | --- |
| `core-metadata` | Python + SQLite | Implemented | Validated metadata to local audit; observe-only default |
| `offline-packet-metadata` | TShark/Wireshark | Optional implemented adapter | Fixed TShark argv and fields; private reports; no payload or live capture |
| `offline-flow-metadata` | Zeek | Optional implemented importer | Closed `conn.log` profile; external producer; flow and packet counts stay separate |
| `alert-metadata` | Suricata | Pinned 8.0.7 raw-EVE converter, contract-envelope reader, durable transaction, reconciliation, and startup evidence view implemented | One checksum-bound private alert-only EVE file or closed contract-envelope file can produce the same immutable publication, which can be explicitly written and exactly reconciled; the startup dashboard view remains read-only. No mixed firehose, watcher, dashboard control, sensor, or IPS |
| `live-metadata-capture` | Scapy | Optional | Explicit capture extra; metadata only; no crafting or injection feature |
| `time-limited-response` | nftables | Plan only | Deterministic review plan; every live-apply route is refused before host or process work |
| `manual-file-scan` | ClamAV | Implemented completed-summary converter | Fixed stdin converter produces counts; it does not scan, update signatures or quarantine. HUD scans/updater controls are separate workflows |
| `endpoint-inventory` | osquery | Implemented bounded inventory path | Fixed package count/completed result in the local companion worker; no arbitrary SQL or remote enrollment. This hub entry launches nothing |
| `local-ai-advisory` | Qwen via local Ollama | Original run-count advisory library call | One Airlock-admitted request to literal IPv4 loopback and an optional startup-supplied display receipt; this policy has no CLI invocation, traffic inspection, background analysis, tools, or action authority. Separate opt-in anomaly/AI paths are described below. |
| `network-inventory-import` | Nmap | Optional aggregate importer | [Nmap 7.x XML 1.05 completed report](nmap-inventory-v1.md) on stdin to aggregate JSON; importer never scans. The configured HUD private-target worker is a separate interface |
| `host-configuration-audit` | Lynis | Optional fixed local audit | Explicit unprivileged audit with private reports; no automatic hardening |
| `file-integrity-comparison` | AIDE | Optional fixed local comparison | Explicit baseline/check; comparison never replaces the baseline or quarantines files |

The Suricata record and reader contract gates are closed as prerequisites
([#9](https://github.com/bartytime4life/MEGALODON/issues/9) and
[#24](https://github.com/bartytime4life/MEGALODON/issues/24)). The Linux profile
also exposes the [pinned 8.0.7 raw-EVE producer profile](../contracts/suricata-eve/v1/producer/README.md),
the bounded envelope-reader API, an explicit transaction for the shared
immutable publication, and explicit read-only unknown-commit reconciliation.
An optional [read-only startup projection](suricata-evidence-projection.md) serves
bounded stored external-alert evidence through the local dashboard. Windows
remains `contract_only`. This completed-publication workflow adds no sensor
management or IPS. Separately configured Linux HUD service setup and recent-EVE
counts are described in [support configuration](support-configuration.md); they
are not admitted alerts in the durable store.
`hub-plan` itself remains static and writes nothing.

The `local-ai-advisory` workflow names only the original
[`invoke_qwen_advisory` policy](local-model-advisory-contract.md). It is not an
inventory of every AI entry point. The separate [anomaly command](anomaly-triage.md)
accepts explicit `--qwen`; the draft [AI control plane](ai-control-plane.md)
adds operator-invoked CLI commands, token-gated HUD requests, closed broker tools
and private receipts. The catalog now labels the local AI component `optional`; that describes its
availability, not acceptance. These paths do not expand the original policy
or establish installed-provider acceptance. Model
provenance, containment, adversarial evaluation and independent disposition
remain [separate readiness gates](local-model-readiness.md). These model paths
authorize no firewall application. Legacy CLI apply refuses; the separately
protected [HUD containment workflow](visual-operations-defense.md) has its own
operator confirmation, OS authorization, expiry and readback.

## Threat context and SIEM/SOAR exchange

The separate [external exchange contract](external-exchange-contract.md) adds a
closed, machine-validated plan for three interoperability lanes without adding
them to the executable companion-tool catalog:

| Lane | Contract state | Boundary |
| --- | --- | --- |
| Offline threat context | Bounded reader delivered by merged PR #269 | One completed owner-private, checksum-bound, size/object/depth/time-bounded STIX 2.1 file returns immutable context and a no-authority receipt; no TAXII, persistence, pattern execution, model input, attribution, detection, or action authority |
| Sigma rules (offline subset) | Translator and saved-event matcher implemented | `megalodon sigma check` and `match` accept only DNS `query` and network-connection `DestinationIp`/`DestinationPort`/`Protocol` rules with a closed set of modifiers and `and`/`or`/`not` conditions; every other construct is refused with a named reason. Matches are review-only, with no finding, alert, containment or response authority. [Sigma rules](sigma-rules.md) |
| SIEM projection | Pure mappings, bounded local writer and [`megalodon siem export`](siem-export.md) implemented | `to_ecs_record`, `to_ocsf_record` and `write_export` in `megalodon/siem_export.py`; new local file only under fixed ECS 9.5.0 and OCSF 1.9.0 profiles; no `event.original`, payload, credential, collector, or network delivery |
| SOAR handoff | Contract only | Inert local record with no destination, endpoint, credential, retry, scheduler, automation, or host action |

These are data-exchange profiles, not installed utilities, so readiness probes,
package lifecycle commands, saved console URLs, and `hub-plan` execution fields
remain unchanged. The offline reader is an explicit library call, not a feed or
background integration. SIEM projection has mapping fixtures and tests in
`tests/test_siem_export.py`; their presence does not prove all-or-nothing
publication under write failure or operational acceptance. Those guarantees
require their own validation. Runtime adoption still requires exact-head
validation, independent review, and operator acceptance.

Each capability appears exactly once. Platform support status is derived from
`megalodon.capabilities` instead of being copied into this registry. That
prevents a hub plan from upgrading `contract_only`, `manual_only`, `proposed`,
or `unsupported` software merely because it is installed or available upstream.
Npcap remains excluded from the open-source baseline and from the workflow map.

## Security basis and design consequences

The source review was refreshed on 2026-09-14. These sources guide the design;
they do not certify MEGALODON or any installed tool.

- NIST SP 800-53 Rev. 5 control CM-7 establishes least functionality as a
  configuration-management objective. MEGALODON applies that principle with a
  closed workflow/component allowlist and no arbitrary tool or command field.
- CISA Secure by Design guidance favors safe defaults and useful security
  logging. The hub is observe-only and makes status, data boundaries, action
  boundaries, and next gates explicit instead of inferring readiness.
- Python's `subprocess` security guidance warns that invoking a shell shifts
  quoting responsibility to the application. The hub starts no process; the
  existing TShark adapter remains the only native-analyzer runner and uses a
  fixed argv with `shell=False`, finite pipes, a timeout, and process cleanup.
- Wireshark publishes ongoing security advisories for malformed capture and
  dissector risks. A hub entry never makes an arbitrary capture safe; analysis
  remains non-root, local, bounded, updated, and externally contained.
- Suricata documents that EVE can emit alerts, anomalies, file information,
  metadata, and protocol-specific records. MEGALODON therefore keeps its
  Suricata relationship narrower than stock EVE: the completed-file reader
  accepts only the repository envelope. The separate checksum-bound converter
  admits only the pinned 8.0.7 alert-only completed-file profile and produces
  the same immutable publication for the durable consumer and reconciler.
  These paths do not accept a mixed stock-EVE firehose or control a producer.
- Zeek documents both TSV and JSON logs and their usefulness in pipelines.
  MEGALODON accepts only its versioned connection profile rather than arbitrary
  Zeek log streams.
- ClamAV documents separate engine and signature-database currency. It remains
  a manual companion; a future integration must record both and must not turn a
  scan label into proof or automatic quarantine.

Primary references:

- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [NIST SP 800-92, Guide to Computer Security Log Management](https://csrc.nist.gov/pubs/sp/800/92/final)
- [CISA Secure by Design](https://www.cisa.gov/securebydesign)
- [Python subprocess security considerations](https://docs.python.org/3/library/subprocess.html#security-considerations)
- [Wireshark security advisories](https://www.wireshark.org/security/)
- [Suricata 8.0.6 EVE JSON output](https://docs.suricata.io/en/suricata-8.0.6/output/eve/eve-json-output.html)
- [Zeek log formats](https://docs.zeek.org/en/v8.0.8/log-formats.html)
- [ClamAV FreshClam guidance](https://docs.clamav.net/faq/faq-freshclam.html)

## Extension rule

A new utility does not enter the hub until one bounded change supplies:

1. a capability-catalog component with platform-specific status;
2. one workflow ID, source kind, owner, input/output contract, and entry point;
3. explicit data and action boundaries plus the next unproved gate;
4. closed-schema tests proving unique coverage and truthful status derivation;
5. a versioned adapter contract before runtime ingestion; and
6. separate approval for any sensor, scheduler, egress, privileged action, or
   remote listener.

No prompt, event, document, model output, sensor field, or future configuration
may choose an executable, argv, endpoint, credential, SQL query, firewall
target, or action. Runtime orchestration is a later, separately reviewed slice.

## Verification

From an installed checkout, compare the two static surfaces without probing or
launching any external tool:

```bash
python -m megalodon capabilities --platform linux
python -m megalodon capabilities --platform windows
python -m megalodon capabilities --platform other
python -m megalodon hub-plan --platform linux
python -m megalodon hub-plan --platform windows
```

The catalog and plan tests must continue to prove unique component/workflow
coverage, closed fields, exact status derivation, `action_status=not_attempted`,
and false performed flags. Output is descriptive evidence, not a compatibility
receipt or execution authorization.

## Local host security additions

The `megalodon.hardening_review` command reads fixed kernel, OpenSSH,
automatic-update and listening-socket settings and reports each against its
expected value with a remediation note. It runs nothing and changes nothing;
[host security](host-security.md#hardening-posture-review) owns its scope.

Lynis configuration audits and AIDE file comparisons have fixed operator-invoked
lanes in `megalodon.host_security`. The static hub command still executes
nothing. [Host security](host-security.md) owns their fixed scopes, private
summaries and baseline preservation rules, plus the separate local threat-feed
cache. Feed matches are context, not admitted detections or action authority.

The separate `megalodon.persistence_review` command reads a fixed set of
autostart, systemd, cron, shell-startup, SSH and loader-preload locations and
compares them with an operator-recorded private baseline. It runs nothing and
changes nothing. The HUD shows a bounded summary under Setup and can record
only a first baseline; [host security](host-security.md#persistence-location-review)
owns its scope and limits.

The `megalodon.gateway_review` command passively reads the IPv4 routing table
and ARP cache, names the default gateway's MAC address and flags a changed or
shared one against a recorded baseline or the HUD session's first observation.
It sends nothing and changes nothing; the HUD shows it read-only under Setup,
and [host security](host-security.md#local-gateway-review) owns its limits.

The `megalodon.process_network` command maps this account's TCP and UDP
sockets to the executables holding them, without command lines or process IDs,
and flags deleted, in-memory and temporary-folder executables for review. It
stops nothing; [host security](host-security.md#programs-on-the-network) owns
its scope.
