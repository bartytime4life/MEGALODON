# ARTEX findings triage

**Two sample findings say “Now.” The source verified only one.** Review both promptly.
The report says how the assessment team classified them. It cannot establish
what happened on this computer or whether a repair worked.

[Five-minute exercise](#review-evidence-side-by-side) · [What survives import](#what-the-report-keeps) · [Proof files](#proof-files-and-replay-results) · [Signal reference](#where-to-look-for-local-evidence) · [Reading limits](#reading-limits-while-it-parses)

**Stage 0 · offline · AI UNBOUND · release HOLD.** This review reads one
saved file. It does not run ARTEX, contact a target, query the local event
store, call a model or change a host. Use only the supplied synthetic samples
for practice. Keep real reports and local observations private.

## Review evidence side by side

**Minute 1.** In a reviewed checkout with the project environment active,
run this from the repository root in a POSIX shell. Open the two printed
paths locally. No service is needed.

```bash
(
  set -eu
  umask 077
  out=$(mktemp -d)
  for format in json csv; do
    python -m megalodon.evaluation artex-triage \
      "examples/artex/findings-sample.$format" --view html > "$out/$format.html"
    printf '%s\n' "$out/$format.html"
  done
)
```

**Minutes 2–3.** Compare **Priority**, **Source verification** and **Source
status**. Why do F2 and F1 come first? Did F4 get repaired? Did the CSV change
the evidence? What would you tell someone who sees F6?

**Minutes 4–5.** Choose a row in the listener exercise below. Write one
sentence each for the claim, what you can check locally and what remains
unknown. Check your answer before deciding whether to escalate.

### Answer key

The [JSON](../examples/artex/findings-sample.json) and [CSV](../examples/artex/findings-sample.csv)
are two representations of **six** synthetic findings. Both return two Now,
two Plan, one Retest and one None. F numbers follow input order before sorting.
They apply only within one export. Never join unrelated exports on an F number.

| Row | What the JSON says | What to do with it |
| --- | --- | --- |
| F2 · Now | Critical, pending, unverified, proof level 1 | Critical puts it first even with weak support. Review the source claim privately before assuming exposure. |
| F1 · Now | High, confirmed, verified, level 3 | The source supplied support. Look for an independent, time-matched observation before describing local impact. |
| F3 · Plan | Medium, pending, not assessed, level 0 | Compare a dated local inventory with the supplier advisory. A product reference cannot establish installation. |
| F6 · Plan | Medium, pending, unverified, unclassified | Confirm scope and retain the reference for manual review. No class-specific conclusion follows. |
| F4 · Retest | High, fixed, verified, level 2 | The source reports a fix. Ask for independent evidence from after the change. No retest ran here. |
| F5 · None | Low, false positive | No action is proposed for this row. That disposition says nothing about other observations. |

**For all six**, the local observation window is unknown and the action for
this run is `not_attempted`. The HTML footer says **Action: Not attempted**.
In the JSON sample's HTML view, **0 Verification unknown** means each
row had a recognized source label, including “Unverified”. The CSV view has
six **Not supplied** labels. F1 stays urgent there because its status is
confirmed. An empty report leaves coverage unknown.

### Did the reported fix hold?

Assume a fictional change at 10:00 UTC. Compare saved listener summaries for
the same device, service and interface over 10:00–10:15 UTC. These times are
invented for practice. The triage view does not perform this comparison.
No response action was taken in any of these examples.

| Available evidence | What you can say | Safe next review |
| --- | --- | --- |
| F4 only | The producer marked it fixed. With no listener history, present state is unknown. | Request a dated post-change record for that service. |
| Local only | A listener appeared at 10:06. Routine maintenance may explain it. There is no report to tie it to. | Compare the service identity and approved maintenance window. |
| Both | F4 says fixed. A matching listener appeared at 10:06, but its clock may be ten minutes fast. The order is uncertain. | Reconcile clock offsets, interface and intended configuration before claiming a contradiction. |
| Neither | No report and no usable record during a collection gap. The answer is unknown. | Establish which intervals were actually observed. Keep the gap visible. |

A listener alone cannot prove external reachability or identify the actor. A fresh,
matching record after the change can support a narrow configuration claim.
A repair decision still needs the original acceptance condition, a dated
change record and an independent result for the same scope.

### Does the pattern show automation?

In a second fictional window, a web activity alert at 10:05 could reflect
scheduled site checks. A new listener at 10:06 could reflect an update.
A collector gap from 10:04 to 10:08 leaves part of the sequence unobserved,
even if a heartbeat arrives at 10:09. Compare clocks, source coverage and
the authorized schedule. A dashboard row and a copy of the same sensor event
count once. Preserve the source and event reference before counting independent
observations. Timing alone cannot identify ARTEX, a person or an automated tool.

For local records, follow [Findings review](findings-review.md#intrusion-detection)
and [home-network visibility](artex-home-network-defense.md). Keep these
observations separate from the file review.

## What the report keeps

[ARTEX's reporting documentation](https://github.com/BaaRai/ARTEX/blob/435500e89969469a6911544cfdf1ad35f1692833/README.md)
describes evidence strength, verification and follow-up outcomes. Those are
producer claims. The December 15 guide records `f90fb23` as its source for field names
and values. ARTEX is AGPL-3.0. The original MEGALODON playbook is Apache-2.0. This December 31, 2026 comparison covers the published
description and the supplied samples. Compatibility with every current
export is **unknown**. No ARTEX code is included in the MEGALODON playbook.

| Question | Default JSON report | Static HTML |
| --- | --- | --- |
| Which row? | Local reference, bounded display name, accepted numeric source ID if present, class and classification basis | Local reference and class. Names and source IDs are omitted. |
| What did the source say? | Severity, status, verification and optional integer proof level (0–4) | Severity, source status and verification. No numeric proof level. |
| What should I check? | Bucket, suggested action IDs, action catalog and possible corroborating signals | Priority and counts. No action list or local matches. |
| What happened? | Run-level action and network flags, binding and playbook identity | No-action statement and read confinement state. No repair history. |

- **Format matters.** The reader accepts a UTF-8 JSON array or a CSV with
  one of two exact headers, up to 16 MiB and 5,000 rows: the 11 columns of the
  sample, or the 15 that ARTEX 0.7.3 writes since December 30, 2026 (CWE and
  three CVSS columns at the end). A valid CWE in its own column helps choose
  the class. The CVSS score is shown as `reported_cvss`, what the report says,
  and changes neither severity nor order. A bad CWE or score counts as not
  given. The vector and rating are not kept or checked. CSV lacks
  verification and proof level. Missing or unrecognized JSON verification
  displays as **Missing or unknown**. Both cases yield `not_given` in the
  report. An invalid proof level becomes null. An unknown severity becomes
  `unrated` and an unknown status becomes `unknown`.
- **If you see `EXPORT_CSV_INVALID`**, check for an unfinished quoted field
  or a field over the CSV reader limit, including in the header. The traffic
  count field also has a 640-character limit. The importer
  rejects the whole file. Preserve the original and request a fresh export.
  Quoted multiline summaries are valid. A successful parse cannot establish
  that all expected rows arrived. Compare the row count with the source.
- **Keep the evidence boundary.** A source note, evidence quotation, traffic
  reference or “Found At” column is not a local observation. The reader uses
  some text for classification but does not reproduce a timeline or original
  proof in the result. No separate retest history is imported. Do not convert
  “cannot confirm” into “fixed”. If a format is refused, check its shape and
  version privately. Never fill missing fields by guessing.
- **Keep both views private.** The default report can contain names and IDs.
  The static page omits them, uses no scripts or external resources and still
  reveals classifications. Do not post either report in a public issue.

## Proof files and replay results

Since version 0.7.3, ARTEX can save the exact requests that showed a flaw, and
can send them again later. Give either file to the same command:

```bash
python -m megalodon.evaluation artex-triage poc.json
python -m megalodon.evaluation artex-triage finding.zip --view html > proof.html
```

**Store a proof file like a password.** It is a working attack on the system it
names. Do not email it, put it in a chat or add it to a code repository, and
delete copies you do not need.

| File | What you see |
| --- | --- |
| The proof, as `poc.json` or the JSON that ARTEX downloads | Which finding, whether the proof is complete, how many requests it has, and how many could change data |
| The ZIP of one finding, or a findings ZIP with a proof for each | The same for each proof inside |
| A saved replay result, from ARTEX or from `repro.py --json` | Which finding, when it was tested, and what the result means |

| ARTEX wrote | What it means |
| --- | --- |
| `reproduced` | Still open when it was tested |
| `not_reproduced` | These exact requests no longer work. The flaw may still be there another way |
| `inconclusive` | Not tested. This is not a pass |
| No requests, or `narrative_only` | No replayable proof |

- **Nothing is run or sent.** The reader never runs the scripts, sends a request
  or unpacks the ZIP to disk. It opens only `poc.json`, in memory, up to 8 MiB
  each, 200 proofs and 32 MiB for one ZIP. A ZIP that is larger, damaged, locked
  with a password or holds another ZIP is refused.
- **What is left out.** Request paths, headers, values, bodies and the scripts
  are never shown. From an address you see only the scheme, host and port. Long
  codes, queries and named secrets are cut from the title, but a title can still
  say something private, so keep the report private too.
- **"Could change data"** counts the requests the file marks that way and any
  method other than GET, HEAD or OPTIONS. A GET can still change data on a badly
  built site.
- **A result names no address.** ARTEX does not write in a result which address
  was tested, and its script can be pointed at a test copy. A result from a test
  copy says nothing about the real site.
- **It is not MEGALODON's proof of a fix.** ARTEX recorded the result and
  MEGALODON tested nothing. `megalodon vulns` keeps its own record of fixes, and
  the two stay separate.
- **No AI model reads it.** `--view prompt`, `--view model-context` and
  `artex-check-answer` refuse these files with `PROOF_NOT_FOR_A_MODEL`.

The layout comes from ARTEX 0.7.3's published source (`13afe834`). It is tested
with made-up files, not with one from a real run. Another version of the layout
is refused with `PROOF_VERSION_UNKNOWN`.

## How it works

For a detailed local comparison on the synthetic sample, use
`python -m megalodon.evaluation artex-triage examples/artex/findings-sample.json`.
The [reader](https://github.com/bartytime4life/MEGALODON/blob/178a92260ef1a3be1a65b3bf979eec9d31212a3e/megalodon/artex_findings.py)
tries a class alias, a recognized CWE, a CVE, then a matching name term.
The first applicable priority rule wins.

| Bucket | Rule |
| --- | --- |
| `none` | False-positive verification or a false-positive, duplicate or ignored status. No suggested actions or signals. |
| `retest` | Fixed or resolved. |
| `review` | Risk accepted. Check that the decision still applies. |
| `now` | Critical, or high with source support. |
| `soon` | Other high, or medium with source support. |
| `plan` | Remaining records. |

For ordering, **source support** requires at least one of three things. The
source marked the finding verified, supplied a proof level of at least 2 or
set its status to confirmed.
A bucket can therefore differ from a verification label. This ordering rule
does not validate the producer's conclusion.

### Optional answer checks

No model is needed for this guide. The `model-context` view reduces source
verification to a boolean, omits dismissed rows from groups and lists up to
four references per group. It groups by bucket, class, severity, verified flag
and action order. The compact context has a 3,072-byte budget. Check
`truncated` before interpreting a plan. A false flag on a group's `verified`
field cannot distinguish missing verification from an explicit negative.

The [evaluation CLI](https://github.com/bartytime4life/MEGALODON/blob/178a92260ef1a3be1a65b3bf979eec9d31212a3e/megalodon/evaluation.py)
can check a saved answer with `artex-check-answer`. It checks references,
permitted action IDs, urgent group coverage and order within the supplied
context. A passing plan cannot prove the explanation, apply an action or
grant authority. General AI remains UNBOUND.

To check an existing synthetic answer locally, use
`megalodon-evaluate artex-check-answer findings.json answer.json` with the
matching fixture files. Examine `missing_now_groups`, `misordered_at` and
rejection codes such as `UNKNOWN_GROUP` and `UNCITED_ACTION`. Free text in
`why_model_text` remains advice. The `prompt` view only formats a request.
These commands do not start a model.

| `status` | Meaning | Exit code |
| --- | --- | ---: |
| `citations_verified` | Every entry cited, every `now` group present, in order | 0 |
| `incomplete` | Citations hold, but a `now` group is missing | 3 |
| `misordered` | Citations hold and nothing urgent is missing, but a later bucket comes first | 3 |
| `partially_rejected` | Some entries were rejected | 1 |
| `rejected` | No entry was kept | 1 |

Exit code 2 means the export or answer could not be read.

For the rationale, see [OWASP on misinformation](https://genai.owasp.org/llmrisk/llm09/),
the [November 2025 incident report](https://www.anthropic.com/news/disrupting-AI-espionage)
and [Chain-of-Verification](https://aclanthology.org/2024.findings-acl.212).
A second explanation does not supply independent evidence.

## Reading limits while it parses

The CLI reads the file before requesting [Landlock](https://docs.kernel.org/userspace-api/landlock.html)
on Linux. Inspect `process_confinement` in the JSON report or **Read confinement**
in the HTML footer. `applied` means the kernel accepted the filesystem rules for
this process. `unavailable` or `failed` means this limit did not apply. A missing
field or `not_requested` cannot establish isolation. An in-process call with
explicit arguments does not request this limit. Never infer confinement from a
successful import. Keep practice synthetic.

The [policy](../megalodon/read_confinement.py) allows selected installation,
library and device paths. Available rights vary by kernel ABI. Open file
descriptors retain their rights. This filesystem status does not certify network
isolation. See [confinement tests](../tests/test_read_confinement.py).

## Where to look for local evidence

The [v1 playbook](https://github.com/bartytime4life/MEGALODON/blob/178a92260ef1a3be1a65b3bf979eec9d31212a3e/contracts/artex-playbook/v1/playbook.json)
lists **30 classes**. Of these, **23** suggest places to look and **seven** have
no mapping. Its 64 references name 36 distinct signals. These are pointers,
not a detection rate. The reader does not check whether a sensor was enabled.
A `none` decision suppresses the suggestions even for a mapped class. An
unclassified row has no class to look up.

### Classes with suggested signals

Use the exact class ID in the detailed report. The prefix before the colon in
each `corroborate` entry identifies the source. The table groups entries by
prefix. See the producer and test links below for the full signal names.

| Class | Sources to review | References |
| --- | --- | ---: |
| `sql_injection` | `web_review`, `suricata`, `webroot_watch`, `rule` | 5 |
| `cross_site_scripting` | `web_review`, `suricata` | 3 |
| `command_injection` | `webroot_watch`, `listener_watch`, `credential_watch`, `rule` | 6 |
| `template_injection` | `webroot_watch`, `listener_watch`, `rule` | 3 |
| `path_traversal` | `exposed_secrets`, `credential_watch` | 2 |
| `server_side_request_forgery` | `rule`, `suricata` | 3 |
| `xml_external_entity` | `rule` | 1 |
| `insecure_object_reference` | `web_review` | 1 |
| `broken_access_control` | `auth_review`, `web_review` | 3 |
| `authentication_bypass` | `auth_review`, `login_watch` | 2 |
| `weak_credentials` | `rule`, `auth_review`, `login_watch` | 4 |
| `exposed_secret` | `exposed_secrets` | 4 |
| `exposed_service` | `listener_watch`, `rule` | 7 |
| `vulnerable_component` | `suricata` | 1 |
| `file_upload` | `webroot_watch` | 3 |
| `insecure_deserialization` | `webroot_watch`, `listener_watch`, `rule` | 3 |
| `information_disclosure` | `exposed_secrets`, `web_review` | 2 |
| `transport_security` | `rule` | 1 |
| `session_management` | `login_watch` | 1 |
| `injection_other` | `suricata`, `rule` | 2 |
| `missing_rate_limit` | `rule` | 2 |
| `mobile_component_exposure` | `listener_watch` | 1 |
| `llm_prompt_injection` | `auth_review`, `web_review`, `rule` | 4 |

### Classes without a suggested signal

Use existing, authorized records for manual review. If the record is missing,
leave the claim open. An empty list tells you only that this playbook supplies
no local signal for the class.

| Class | Unanswered question | Record worth reviewing |
| --- | --- | --- |
| `cross_site_request_forgery` | Was the change intended? | Application approval and change history |
| `open_redirect` | Was the destination authorized at that time? | Approved destination policy and configuration history |
| `cors_misconfiguration` | Which origins were approved? | Dated application policy and deployed configuration |
| `security_misconfiguration` | Did the setting differ from the applicable baseline? | Versioned baseline and recorded exceptions |
| `request_smuggling` | Did the services agree on the event? | Existing incident timeline and service-owner review |
| `business_logic` | Was the transaction permitted? | Business rules and approval record |
| `subdomain_takeover` | Who controlled the service at that date? | Ownership inventory and retirement history |

### Trace a suggested signal

The ARTEX test checks rule registration, source names and the literal Suricata event type. The synthetic tests below check the individual producers or the import of an external alert. Neither check ties a local observation to a particular report. Match the asset, interval and source before inferring a connection.

| Source | Signal names after the prefix | Synthetic checks |
| --- | --- | --- |
| [`auth_review`](../megalodon/auth_review.py) | `ACCOUNT_CREATED`, `AUTH_FAILURE_BURST`, `AUTH_SUCCESS_AFTER_FAILURES`, `PASSWORD_SPRAY`, `PRIVILEGE_GRANT` | [auth_review](../tests/test_auth_review.py) |
| [`auth_review`](../megalodon/auth_review.py) | `LURE_FOLLOWED`, `LURE_USED` | [plain_lures](../tests/test_plain_lures.py) |
| [`credential_watch`](../megalodon/credential_watch.py) | `CREDENTIAL_READ` | [credential_watch](../tests/test_credential_watch.py) |
| [`exposed_secrets`](../megalodon/exposed_secrets.py) | `PRIVATE_KEY_EXPOSED`, `SECRET_FILE_IN_WEB_ROOT`, `SECRET_IN_EXPOSED_FILE`, `SECRET_IN_WEB_ROOT`, `VERSION_CONTROL_IN_WEB_ROOT` | [exposed_secrets](../tests/test_exposed_secrets.py) |
| [`listener_watch`](../megalodon/listener_watch.py) | `ADB_EXPOSED`, `AI_SERVICE_EXPOSED`, `LISTENER_EXPOSED`, `NEW_LISTENER` | [listener_watch](../tests/test_listener_watch.py) |
| [`login_watch`](../megalodon/login_watch.py) | `LOGIN_NEW_SOURCE` | [login_watch](../tests/test_login_watch.py) |
| [`rule`](../megalodon/detector.py) | `PORT_SCAN`, `SYN_FLOOD` | [detector](../tests/test_detector.py) |
| [`rule`](../megalodon/threat_detector.py) | `BEACONING`, `BRUTE_FORCE`, `DECOY_TOUCH`, `IOC_MATCH` | [threat_detector](../tests/test_threat_detector.py) |
| [`rule`](../megalodon/threat_detector.py) | `OAST_CALLBACK`, `SLOW_SCAN`, `TLS_WITHOUT_SNI` | [oast_callback](../tests/test_oast_callback.py), [slow_scan](../tests/test_slow_scan.py), [tls_fingerprints](../tests/test_tls_fingerprints.py) |
| [`suricata`](../megalodon/offline/suricata.py) | `alert` | [suricata_projection](../tests/test_suricata_projection.py) |
| [`web_review`](../megalodon/web_review.py) | `WEB_PATH_SCAN`, `WEB_PARAM_SCAN`, `WEB_ID_WALK`, `AI_SURFACE_PROBE` | [web_scan](../tests/test_web_scan.py), [web_probe](../tests/test_web_probe.py) |
| [`webroot_watch`](../megalodon/webroot_watch.py) | `CODE_IN_NON_SCRIPT_FILE`, `SCRIPT_IN_UPLOAD_FOLDER`, `WEB_SCRIPT_ADDED`, `WEB_SHELL_PATTERN` | [webroot_watch](../tests/test_webroot_watch.py) |

The external `suricata:alert` row covers a saved EVE record through [read-only projection](../megalodon/suricata_projection.py). A producer-reported action remains separate from MEGALODON's `not_attempted`. No live Suricata engine is exercised.

## What it does not do

An imported finding cannot attribute an event, prove present exposure or
confirm a repair. A suggested signal does not establish collection, a match or
a response. The reader performs no blocking, patching or retesting.

## Files

The December 31 review used [MEGALODON at 178a9226](https://github.com/bartytime4life/MEGALODON/tree/178a92260ef1a3be1a65b3bf979eec9d31212a3e).
[Offline triage](https://github.com/bartytime4life/MEGALODON/pull/1513),
[provenance work](https://github.com/bartytime4life/MEGALODON/pull/1533) and
[the static review](https://github.com/bartytime4life/MEGALODON/pull/1734)
are separate changes. Recheck the contract and
[synthetic tests](https://github.com/bartytime4life/MEGALODON/blob/178a92260ef1a3be1a65b3bf979eec9d31212a3e/tests/test_artex_findings.py)
before reusing these counts on another revision.

```bash
python tools/build_artex_playbook.py --check
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -ra tests/test_artex_findings.py
```

The first command compares the [source](../contracts/artex-playbook/v1/playbook.json)
with the packaged copy and pin without rewriting them. The tests cover
`test_json_and_csv_samples_triage_the_same_classes`,
`test_evidence_view_keeps_priority_separate_from_source_verification` and
`test_evidence_view_excludes_raw_fields_and_handles_empty_results`.
A passing example establishes only the behavior exercised by that fixture.
The [separate detector receipts](detector-accuracy-receipts.md#the-bundled-name-and-network-result)
measure labelled cases. Do not add these six report examples to their denominators.

### How other tools handle the same decision

Vendor documentation reviewed December 31, 2026. These are design comparisons.
Neither product was run.

- Microsoft Defender XDR separates [alert status and classification](https://learn.microsoft.com/en-us/defender-xdr/investigate-alerts)
  from [pending actions and history](https://learn.microsoft.com/en-us/defender-xdr/m365d-autoir-results).
  Apply that distinction to F2 by recording priority, verification and action separately.
- Elastic Security offers an optional [closing reason](https://www.elastic.co/docs/solutions/security/detect-and-alert/manage-detection-alerts).
  A duplicate can be closed without a repair. For F4, ask what changed on the
  device, even when the report already says “Fixed”.
