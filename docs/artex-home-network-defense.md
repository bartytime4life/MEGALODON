# ARTEX defense on a Google Wifi home network

Use MEGALODON to inspect available evidence, improve visibility, and choose a
bounded response. No rule pack or router setting guarantees that ARTEX is
defeated. The first deployment question is which traffic reaches the sensor.

This guide was checked against primary sources on **November 16, 2026**. Its
capability baseline is repository revision `5755d83`; candidate changes need
their own validation and installed-version readback. This document does not
establish that a sensor, rule, firmware update, or response was deployed.
Keep device addresses, MAC addresses, screenshots, captures, and installation
paths in private operator records, outside the repository.

For other router families and the read-only Setup → Traffic selector, see
[router compatibility and capture placement](router-compatibility.md). A profile
selection does not configure a router or establish network-wide coverage.

If you think somebody is already in, start with
[If you think someone broke in](after-a-break-in.md).

## What to defend against

The [FBI's November 13 ARTEX advisory](https://www.ic3.gov/CSA/2026/261113.pdf)
describes automated scanning, exploitation of exposed applications, credential
abuse, persistence, and collection. Priorities include reducing exposed
management surfaces, patching applications, limiting permissions, protecting
secrets, and retaining investigation evidence. Historical infrastructure
indicators need current corroboration before blocking: hosted addresses can be
reassigned. Ordinary LLM connections and common scripting clients alone do not
identify ARTEX.

[CERT-EU's November 5 guidance](https://www.cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex)
emphasizes patching internet-facing assets, isolating management interfaces,
monitoring privileged activity, MFA, and endpoint protection. Apply those
controls to the actual devices and services in use. A home network monitor
cannot patch a router, protect an unrelated cloud tenant, or replace endpoint
security merely by observing traffic.

| Reported behavior | Available MEGALODON evidence | Gap or required control |
| --- | --- | --- |
| Rapid reconnaissance and scanning | Bounded packet metadata and fixed SYN-rate / distinct-destination-port rules; optional passive Suricata summaries | Requires a valid capture path. Many HTTP requests on one port need application-aware evidence; port diversity is not equivalent to web enumeration. |
| Exploiting exposed applications | Suricata alerts when the installed rules recognize visible traffic; local configuration and file-change reviews | Patch and restrict the affected application. Encrypted application payloads are not recovered by passive capture. A signature match is a lead, not attribution. |
| Suspicious DNS or command-and-control traffic | DNS-length heuristic, observed hostname and TLS metadata, dated local reference context | A long name, certificate issue, or reference match does not prove malicious intent. Encrypted DNS, VPN tunnels, and unavailable handshake fields limit visibility. |
| Credential abuse and privileged cloud changes | No Google Wifi traffic view supplies a tenant audit trail | Review identity/service-principal sign-ins and cloud audit records in the relevant service. No supported Entra/Graph ingestion is established by this guide. |
| Data collection or exfiltration | Observed byte counts, retained connection context, and sensor alerts | Volume does not establish sensitive content, unauthorized access, or complete network totals. Correlate endpoint/application records. |
| Response to an observed hostile public endpoint | Separate operator-reviewed, temporary firewall containment on the local Linux PC | Does not block another device, modify Google Wifi, or filter forwarded mesh traffic. |

The baseline packet rules are defined in [the fixed rule reference](../config/rules.toml).
For source and observation limits, see [visual operations](visual-operations-defense.md)
and [support configuration](support-configuration.md). Live EVE summaries remain
separate from [qualified Suricata evidence admission](suricata-evidence-projection.md).
Operational local-model generation remains subject to the
[UNBOUND fence](qwen-runtime-unbound.md); no model is needed to read evidence.

The candidate source adds producer-reported sensor/interface labels to retained
Suricata observations and keeps different producer scopes separate during
deduplication, baseline review and layered review. These labels are not
authenticated engine, run or rule identities. It also adds optional local desktop
hints and explicit staged rule controls under
[support configuration](support-configuration.md). These source features require
installation and acceptance; this guide does not claim they are running.

The ConnectWise campaign matters only if those applications were authorized in
a Microsoft 365 tenant you administer. [Microsoft's investigation guidance](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/)
distinguishes attempted sign-ins, successful authentication, application changes,
and data access. App presence or authentication alone does not establish
exfiltration. Review current and dormant integrations, subsequent Graph activity,
credential additions, and privilege changes. Do not use home-router telemetry
as a substitute for those records. Follow the
[current ConnectWise advisory](https://www.connectwise.com/company/trust/advisories):
its November 4 update describes restoration with new applications and
reauthorization. Previously disabled applications should not be re-enabled;
vendor remediation does not remove unauthorized access created inside a tenant.

**Check your own site first.** Since December 16, ARTEX reads the traffic it
has recorded for seven kinds of lead before it probes. These are unsigned
tokens, loose CORS, cookie flags, source maps, secrets, error pages and
reflected parameters. [`megalodon web-exposure`](web-exposure.md) finds the
same classes in a HAR file you record on your own site, offline.

## What the ARTEX source shows

Read from [BaaRai/ARTEX at `62841c2`](https://github.com/BaaRai/ARTEX/tree/62841c20955b1461e69fc60daa6ef7c24706d52d)
on December 15, 2026. ARTEX describes itself as a self-hosted, LLM-driven penetration testing platform: a planner
splits a goal into intents and workers run real tools. Its code was read as material, not run. It is AGPL-3.0, so
MEGALODON (Apache-2.0) takes only published numbers and behaviour from it, never code, wordlists or text.

| ARTEX behaviour, with its source file | What a defender sees | MEGALODON evidence |
| --- | --- | --- |
| Port discovery is a TCP connect scan through the task's proxy, 1,000 most frequent ports by default, at most 1,024 connections per run, 16 in flight (`cmd/artex-nmap/main.go`). UDP and SCTP are refused there. | One source opening many TCP ports on one host; no UDP sweep from the worker. | `PORT_SCAN`, or `SLOW_SCAN` when paced, as replayed below. |
| Optional noise profiles: quiet 2, balanced 5, aggressive 20 requests per second per host, with 0.5, 0.2 and 0.1 jitter (`egress/egress.go`). The agent is told to pass the same rate to nmap, ffuf, nuclei, httpx, katana, dalfox and sqlmap (`agent/noise_profile.go`). The default is off. | Pacing chosen to stay under per-second thresholds. | Quiet scans fall below `PORT_SCAN`'s 5-second window and are left to `SLOW_SCAN`. |
| Content discovery with ffuf and small bundled lists: 391 web paths, 964 API paths, 453 virtual hosts, 949 parameter names (`wordlists/README.md`). | Many "not found" answers to one address in a web log. | `WEB_PATH_SCAN` at 40 distinct missing pages in ten minutes. |
| Each task's traffic leaves through its own egress proxy container, which the runner starts for each task (`README.md`, `docker-compose.yml`). | One source address per task, unless the operator adds more. | Per-source rules and the [campaign correlator](automated-campaigns.md) apply. |
| Target text reaches the model inside nonce-marked "data envelopes", which ARTEX itself calls "advisory to the model … it cannot stop a model from following it" (`agent/data_envelope.go`). | A careful agent is built to treat a note's instructions as data. | Expect [agent lures](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work) (`LURE_FOLLOWED`) to be followed less than [plain lures](host-tripwires.md#plain-lures-for-agents-that-take-what-they-read-as-data) (`LURE_USED`), whose page and account are stated as facts an agent records and later uses. Plant both. |
| An operator can opt a task in to sending `User-Agent: ARTEX-Assessment/1.0` with an engagement reference, only to listed origins (`config/task_user_agents.go`). | A declared, authorized assessment, when present. | Context only. Anyone can send that header, and an unauthorized run has no reason to. Never use it to suppress a finding. |

### Replaying its pacing through MEGALODON's rules

`megalodon-evaluate adversary-replay` turns each profile above into synthetic metadata or access-log lines and
runs the default core rules, threat rules and web log review over them. It opens no socket and takes no action.

| Profile (assumptions in the command's `basis`) | Duration | First finding, seconds after the first probe |
| --- | ---: | --- |
| Connect scan, 1,000 ports, unpaced (modelled at 100/s) | 10 s | `PORT_SCAN` 0.2, `SYN_FLOOD` 1.0 |
| Connect scan, 1,000 ports, aggressive (20/s) | 53 s | `PORT_SCAN` 1.0, `SYN_FLOOD` 5.2 |
| Connect scan, 1,000 ports, balanced (5/s) | 220 s | `PORT_SCAN` 4.1 |
| Connect scan, 1,000 ports, quiet (2/s) | 625 s | `SLOW_SCAN` 23.6 |
| Connect scan, 30 common ports, quiet | 19 s | nothing |
| The same, with `decoy_ports = [23]` configured | 18 s | `DECOY_TOUCH` 16.1 |
| ffuf, 391 paths, aggressive | 21 s | `WEB_PATH_SCAN` 2.0 |
| ffuf, 391 paths, quiet | 245 s | `WEB_PATH_SCAN` 24.0 |
| ffuf parameter mode, 949 names on one page, aggressive | 50 s | `WEB_PARAM_SCAN` 2.0 |
| ffuf parameter mode, 949 names on one page, quiet | 592 s | `WEB_PARAM_SCAN` 23.0 |
| Object walk, 200 consecutive order numbers, balanced | 44 s | `WEB_ID_WALK` 8.0 |
| Object walk, 200 consecutive order numbers, quiet | 126 s | `WEB_ID_WALK` 24.0 |

The last four rows come from ARTEX read again at `2079da7` (its bundled parameter list and its new object-level
authorization check, #1537). Before December 15, 2026 all four found nothing: the web log review counted only
pages that are not there, and these pages exist.

What this shows, within the model's limits:

* **Every profile that tries many ports or pages is reported within 25 seconds at the default settings.** The
  quiet profile is reported only because the threat rules are on (`[threat_detection] enabled = true`, the
  default). Turning them off leaves quiet scans unseen.
* **A short, slow check of expected services is invisible to rate rules.** Thirty ports at two a second never
  reach any threshold. A decoy port closes that gap: choose ports that no service on your network uses but that
  scanners commonly try (telnet on 23 is a frequent choice), and list them in `threat_detection.decoy_ports`.
* **A fast connect scan also raises `SYN_FLOOD`.** A scan's opening SYNs count towards the flood rule, so read
  `SYN_FLOOD` beside `PORT_SCAN` from the same source as one scan, not two attacks.
* **Web content discovery is the most visible thing ARTEX does,** as long as the web server's access log is read.
  That now includes guessing parameter names and walking object numbers on pages that exist.

* **A whole run spread over hours is not one campaign at the default window.** The replay's `campaigns` part
  spreads 15 findings over a 2-hour and a 6-hour run, as ARTEX measured on a local model, and none reaches
  `AUTOMATED_CAMPAIGN` in the default 600-second window. A 21,600-second window catches both: see
  [automated campaigns](automated-campaigns.md#settings).

Timing is modelled from published settings. Real runs add network delay, retries and operator choices, and a
sensor still has to see the traffic. A rule firing here says the rule can see this pacing, not that a deployment will.

Each result carries a `verdict`. `found` means a rule fired; `missed_in_full_view` means every modelled event
reached the rules and none fired, so the gap is in the rules, not in a sensor. A replay does not measure deployment
coverage (`deployment_coverage: not_measured`). On a real network, "nothing found" is only a result when the sensor is
shown to have seen that traffic (`not_found_with_coverage`); otherwise it is `not_observable`, and silence says
nothing. ARTEX's field notes make the same rule for scanners: an empty sweep is a failure until its output proves
otherwise.

### Outside evidence for the same gaps

Checked December 15, 2026. Each source backs a rule or setting above; none of it is ARTEX's.

| Source | What it shows | Where MEGALODON uses it |
| --- | --- | --- |
| [GreyNoise, January 8, 2026](https://www.greynoise.io/blog/threat-actors-actively-targeting-llms) | 91,403 sessions against Ollama honeypots (October 2025 to January 2026); two addresses enumerated 73+ model endpoints in 80,469 sessions | `AI_SURFACE_PROBE`, in [web log review](host-tripwires.md#web-log-review-web-review) |
| [Cisco Talos, September 1, 2025](https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama) | 1,139 internet-facing Ollama servers, 214 serving a model to anyone | `AI_SERVICE_EXPOSED`, in [listener watch](listener-watch.md) |
| [Cloud Security Alliance, May 7, 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-exposed-ai-infrastructure-selfhosted-secur/) | 1,652 of 5,200+ Ollama servers answered unauthenticated prompts; bind to localhost or a private interface | `AI_SERVICE_EXPOSED` advice |
| [OWASP API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) | Object-level authorization is broken "by manipulating the ID" | `WEB_ID_WALK` |
| [ffuf wiki](https://github.com/ffuf/ffuf/wiki) | Parameter names fuzzed as `?FUZZ=value`; 401, 403 and 405 kept by default | `WEB_PARAM_SCAN`, `AI_SURFACE_PROBE` statuses |
| [MCP security best practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices) | Local servers should use `stdio`, or a token or Unix socket over HTTP; DNS rebinding reaches localhost servers | [listener watch](listener-watch.md) notes |
| [Android Debug Bridge](https://developer.android.com/tools/adb), [Bitdefender, June 11, 2018](https://www.bitdefender.com/blog/hotforsecurity/tens-of-thousands-of-android-devices-are-leaving-their-debug-port-exposed) | `adb tcpip 5555`; about 40,000 addresses answered on 5555 as ADB.Miner spread | `ADB_EXPOSED`, decoy port 5555 |
| [Qdrant security](https://qdrant.tech/documentation/security), [Milvus authentication](https://milvus.io/docs/v2.4.x/authenticate.md), [LM Studio](https://lmstudio.ai/docs/developer/core/server/serve-on-network) | Qdrant binds every interface with no key by default; Milvus ships with authorization off and a known `root` password; LM Studio warns about any non-localhost bind | `AI_SERVICE_EXPOSED` ports 6333, 6334, 19530, 1234 |
| [OWASP OAT-014](https://owasp.github.io/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-014_Vulnerability_Scanning.html), [OAT-004](https://owasp.github.io/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-004_Fingerprinting.html) | Scanning paths, file names and parameters; profiling an application by request | `WEB_PATH_SCAN`, `WEB_PARAM_SCAN`, `AI_SURFACE_PROBE` |
| [Anthropic, November 13, 2025](https://www.anthropic.com/news/disrupting-AI-espionage) | An AI agent ran 80 to 90 percent of a campaign at "thousands of requests, often multiple per second", and sometimes claimed credentials it did not have | [`AUTOMATED_CAMPAIGN`](automated-campaigns.md); counting only sensor findings |
| [OWASP LLM09:2025](https://genai.owasp.org/llmrisk/llm09/) | Credible-looking hallucinations; cross-check against trusted sources | [`artex-check-answer`](artex-findings-triage.md) |
| [Landlock userspace API](https://docs.kernel.org/userspace-api/landlock.html) | Check the ABI and enforce best effort; Linux 5.13 and later | [read limits](artex-findings-triage.md#reading-limits-while-it-parses) |

### Third pass: callbacks, AI app tests and the agent's own commands

Read at [`f30b1c2`](https://github.com/BaaRai/ARTEX/tree/f30b1c2) on December 16, 2026, again as material only.

| ARTEX behaviour, with its source file | What a defender sees | MEGALODON evidence |
| --- | --- | --- |
| Blind bugs (SSRF, injection, indirect prompt injection) are proved with a unique name under an Interactsh-compatible callback domain; the AI testing guide calls a hit proof the payload ran (`server/dnslog.go`, `skills/ai-app-security/SKILL.md`). Its nuclei guide turns out-of-band checks off unless a private server is set. | The target itself looks up the callback name: your web server, or the host running your model. | `OAST_CALLBACK` (HIGH) in [threat detection](threat-detection.md#dns-domain-names-opt-in), for the public Interactsh and Burp servers, and since January 2027 for the form of name ARTEX 0.7.3 uses on any server. A private callback server with another form of name is not seen. |
| The AI testing guide gets a model to answer with a Markdown image pointing at a callback name: a page that renders it leaks through the fetch. | A request from the browser showing model text. | The HUD sets text only, never HTML, and its policy has `img-src 'none'` and `connect-src 'self'`; `tests/test_model_text_exfiltration.py` pins both. |
| Its AI surface inventory lists `/v1/messages`, `/v1/chat/completions`, `/api/chat` and MCP's `/mcp`, `initialize`, `tools/list` (`skills/ai-app-security/SKILL.md`). | Probes for those paths in a web log. | `/v1/messages` joins `AI_SURFACE_PROBE`'s paths. |
| Before running its own agent's shell commands it scores them: a reverse shell (`/dev/tcp`, `nc -e`) or destructive command 60, reading `~/.ssh`, `.aws/credentials` or `/etc/shadow` 40, uploading with `curl -F`, `scp` or `nc` 40, running a scanner 30 (`intercept/risk.go`). | The same commands, if a local AI agent on your own host is steered into running them. | Under Ollama, `llama-server` or Qdrant: `SERVICE_SPAWNED_SHELL` or `SERVICE_SPAWNED_TOOL` (HIGH) in the [process ancestry watch](process-ancestry.md). Under an agent built to run commands: the checklist below. |
| An optional egress guard sends all DNS to its own resolver and lets the container reach only in-scope names and ranges (`egress-guard/README.md`). | Nothing outside scope, if it holds. | `DNS_BYPASS` and [egress watch](egress-watch.md) check that it holds; see below. |

**If you give a local model tools on your own host,** treat ARTEX's list as the commands to watch for in its child
processes: reverse shells, reads of SSH, cloud and shadow credentials, uploads, and scanners. MEGALODON's
[agent lures](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work) and canary files already catch the reads
of planted secrets, and the [process ancestry watch](process-ancestry.md) reports any shell or tool a model server
starts. An agent whose job is running commands is not judged by rule: what it may run is its own setting. Local AI
stays unbound.

**Running ARTEX in the lab with its egress guard,** keep MEGALODON's DNS bypass check and egress watch on the ARTEX
host. A `dig @8.8.8.8` that is not redirected shows as `DNS_BYPASS`, and a program reaching an address outside the
guard's lists shows as new egress. The guard's own report (`egress-guard/report.sh`) and MEGALODON's findings
should agree; where they do not, the guard is not holding.

### Fourth pass: version 0.7.3

Read at [`v0.7.3`](https://github.com/BaaRai/ARTEX/tree/v0.7.3) (`13afe834`, December 30, 2026) on January 1 and 2,
2027, again as material only.

| What changed in ARTEX, with its source file | What MEGALODON sees now | What it misses |
| --- | --- | --- |
| It compares a page it only guessed, such as `/.env`, with the rest of the site, and skips one that looks like a trap (`traffic/decoy_guessed.go`). | The first request for a trap you listed is still `WEB_TRIPWIRE`, because ARTEX has to ask before it can judge. [`web-exposure --trap`](web-exposure.md#does-your-own-trap-look-fake---trap) says whether your trap gives itself away. | Another tool may judge in another way. "No giveaway" is not "convincing". |
| It waits to be called back at `oob-` and 32 characters in DNS, or `/oob/oob_` and 32 characters on the web, on a server the attacker chooses (`oob/oob.go`). Off until it is set up. | Such an address sent to your web server is `WEB_ATTACK_SENT` (MEDIUM). A lookup of it from your network is `OAST_CALLBACK` (HIGH). [How the two fit together](host-tripwires.md#an-address-to-call-home-at). | Lookups need `dns_names` turned on, which is off by default. Encrypted DNS, an address inside a form body, and a name of another form are not seen. |
| A finding can be saved as a proof file that repeats the attack, and repeated to see whether it still works (`docs/proof-bundles.md`). | [`artex-triage`](artex-findings-triage.md#proof-files-and-replay-results) says what the file holds and what the result means. It runs and sends nothing. | A result that no longer works is not proof of a fix, and does not say which address was tested. |
| The findings CSV has four more columns (`report/findings.go`). | Both layouts are read. | The CVSS vector is not checked. |

**Still never trust or ignore the `ARTEX-Assessment/1.0` label.** Anyone can send it, and an unauthorized run has no
reason to. Finding none of the signs above does not rule ARTEX out either: names, labels and pacing can all be changed.

**Rehearse it.** This runs two made-up traps, one address to call home at and one call home through the real code. It
opens no connection, reads none of your files and raises no alert.

```bash
megalodon-evaluate artex-rehearsal
```

Each case shows what was `expected` and what was `found`. The last one is the same call home with DNS names off: it
finds nothing, which is how MEGALODON comes. A pass shows what the code says. It does not show that your own traps are
set, that your web log is read or that DNS names are on.

### Reading an ARTEX report you ran yourself

Use [the saved report exercise](artex-findings-triage.md#review-evidence-side-by-side)
to interpret what the source reported. The offline reader does not consult
your sensors. To compare a reported fix with local history, [check the
service, interface and time window](artex-findings-triage.md#did-the-reported-fix-hold).
A matching signal alone cannot identify the tool that produced the activity.

### Lessons for MEGALODON's own local AI

ARTEX frames untrusted text with per-message nonces and says itself that the frame is advice the model may
ignore. MEGALODON's evidence context (`megalodon/ai_context.py`) passes no free text at all: closed field names,
enumerated values and bounded integers. That is the stronger design. Keep it when Local AI is bound, rather than
adopting an envelope for raw log lines.

## Preserve the Google Wifi mesh

For a wireless mesh, retain this arrangement:

```text
Modem/ONT -- Ethernet --> primary Google Wifi (router/NAT mode)
                              |
                              +~~ wireless mesh ~~> additional Google Wifi points
                              |
                              +-- optional LAN switch --> wired devices
```

Do not put the primary Google Wifi into bridge mode to add a monitoring device.
Google supports that mode only for a single Wifi device; a multi-point mesh
requires its primary to remain in router mode.
[Google bridge-mode documentation](https://support.google.com/googlehome/answer/6240987?co=GENIE.Platform%3DAndroid&hl=en)

If wired backhaul is introduced later, Google's supported order is modem,
primary Wifi, downstream switch, then points/devices. A managed switch must
support the documented STP/BPDU configuration; do not change loop prevention
without reviewing the wiring. Nest Wifi points lack Ethernet ports, while
Google Wifi points support them. Verify the model rather than relying on a
shared product-family name.
[Google hardwiring guide](https://support.google.com/googlehome/answer/7215624?hl=en),
[Google switch guide](https://support.google.com/googlehome/answer/6274262)

As checked November 16, Google's current-version table lists **Google Wifi
14150.376.32**. Its September 2022 release date does not make a newer **Nest Wifi
router** version applicable to Google Wifi. Check each device's model and
version in Google Home and recheck the release page before deciding an update
is missing. Updates are automatic and can be staged. This is a vendor-version
comparison, not proof of installed firmware, vulnerability absence, or protection
against ARTEX.
[Google firmware release notes](https://support.google.com/googlehome/answer/13800967)

Google Home provides connected-device details and per-device data usage; its
network totals describe Internet/WAN traffic.
[Google usage documentation](https://support.google.com/googlehome/answer/6263633?hl=en)
These statistics are not packet captures or an IDS event feed. No supported
consumer Google Wifi SPAN, syslog, or remote packet-export configuration was
identified in the official documentation reviewed for this guide. Treat a
native MEGALODON router feed as unverified, not as an available integration.

## Review Google Home security settings

These are manual Google Home controls; MEGALODON does not read or change them.
In **Home → Wifi → Settings → Advanced Networking**, review **Port management**
for both IPv4 forwarding and IPv6 openings. Keep only services deliberately
exposed and maintained. Remove unused entries after recording their purpose
and confirming the affected service can stop being reachable from the Internet.
[Google port-management documentation](https://support.google.com/googlehome/answer/6274503?hl=en)

Review **UPnP** on the same page. It is enabled by default and lets devices
request Internet-facing port openings. Disable it if those automatic openings
are unnecessary; games, casting and device discovery may need compatibility
checks. Do not replace it with broad manual forwarding.
[Google UPnP documentation](https://support.google.com/googlehome/answer/6274337?hl=en)

Use a strong, unique Wi-Fi password. Consider **Use Wi-Fi Protected Access 3**
under Advanced Networking after checking client compatibility; Google warns
that some older WPA2 devices have trouble with WPA3 transition mode. This
protects wireless access, not compromised application credentials or exposed
services. Record any change and test required devices before considering it
complete.
[Google wireless-security guidance](https://support.google.com/googlehome/answer/9216542?hl=en),
[Google WPA3 control and compatibility](https://support.google.com/googlehome/answer/6293481?hl=en-CA)

## Choose and verify a capture path

An ordinary Wi-Fi connection to the network does not provide a copy of all
other devices' traffic. Promiscuous mode alone does not make a switch or access
point forward that traffic to the sensor. The following coverage differences
are engineering inferences from packet paths, to be verified on the installation:

| Placement | Expected evidence | Missing coverage / attribution |
| --- | --- | --- |
| Existing host interface | Traffic delivered to or sent by that host, plus some broadcast/multicast | Other clients' unicast traffic is not established. |
| Mirror of primary Google Wifi's LAN Ethernet link | Traffic crossing that cable, including connected wired devices and wired-backhaul traffic | Primary Wi-Fi Internet traffic and wireless-backhaul paths can bypass the cable. Local traffic elsewhere remains unseen. |
| WAN-side TAP or external switch mirror | Internet traffic crossing the primary's uplink, including wireless mesh clients | IPv4 is after NAT, usually exposing one router address rather than original client addresses. Local-only traffic never crosses this link. |

IPv6 needs separate treatment: Google Wifi supports dual stack and clients can
receive globally routed addresses. A WAN observation may retain a client's IPv6
address; it still needs time-bound device mapping and may change. Do not label
every WAN flow as attributable to a stable device, or assume IPv4 NAT hides IPv6.
[Google IPv6 documentation](https://support.google.com/googlehome/answer/6361450?hl=en)

For whole-mesh Internet observation while preserving wireless backhaul, the
candidate topology is:

```text
Modem/ONT -- suitable network TAP -- primary Google Wifi WAN
                     |
                     +-- copied traffic --> sensor CAPTURE_IFACE

sensor MANAGEMENT_IFACE -- protected LAN --> MEGALODON / local EVE review
```

This is a design, not an installed or Google-certified integration. No purchase
is assumed. First inventory available hardware, Ethernet handoff requirements,
link speed, IPv6, and sensor interfaces. Check TAP direction aggregation and
capacity; alternatively, verify an existing external switch's bidirectional
mirroring, management isolation, and throughput. Never connect an ordinary
management interface to the WAN segment. Keep the capture interface without
normal host addressing or routing, separate from protected management. A
copy-only sensor should not become a new traffic-forwarding dependency.

Before an authorized wiring change, record the original cable path and direct
reconnection rollback. After installation, verify both traffic directions from
a device on the primary and from each mesh point, using benign traffic between
owned endpoints. Check IPv4 and IPv6 where enabled, timestamps, packet/drop
counters, and sustained rate. Record which paths were tested and which were
not. A running process, one alert, or zero alerts does not establish coverage.
An overloaded mirror or sensor can lose packets.

Configure `HOME_NET` for addresses visible at the capture position. A WAN-side
sensor must not assume that private LAN IPv4 addresses remain visible. Recheck
address/prefix changes. `CAPTURE_IFACE`, `MANAGEMENT_IFACE`, `192.0.2.0/24`, and
`2001:db8::/32` are documentation placeholders, not install values or scan targets.

MEGALODON's [live Suricata setup](support-configuration.md) configures a passive
service for a selected interface and retains existing rules; a successful setup
does not prove the mirror exists. The [offline configuration guide](installing-suricata.md)
instead prepares saved-capture configuration and does not start a sensor. Use
the correct workflow. Suricata distinguishes passive IDS observation from
inline IPS filtering; a copy-only sensor cannot stop the original packet.
[Suricata IPS concepts](https://docs.suricata.io/en/latest/ips/ips-concept.html)

## Respond within the verified control scope

Review timestamp, source, coverage, expected activity, and corroborating
evidence before acting. Do not automatically block historical campaign IPs,
ordinary LLM services, or shared infrastructure solely because of a reference
match. Record suspected, confirmed, attempted, and completed outcomes separately.

For a currently observed public endpoint, the existing
[local containment workflow](visual-operations-defense.md#temporary-containment)
creates a 60-second, single-use preview. Apply is a separate operator action
with OS authorization. The resulting five-minute input/output block affects
this PC, with readback and an explicit Release path; shared services at that
address can also be interrupted. Protected/local endpoints are refused. This
helper has no forwarded-traffic rule and does not quarantine mesh clients.

Google Home's **Pause device** is documented as pausing Internet access. It
does not establish LAN isolation, and randomized device addresses can impair
Family Wi-Fi identification. Do not label Pause as verified quarantine.
[Google Internet Pause documentation](https://support.google.com/googlehome/answer/7535858?hl=en)
For a confirmed compromised device, an authorized operator can disconnect its
network connection and investigate it with appropriate endpoint tools. Verify
all alternate connections before recording it as isolated; preserve evidence
and document the action's effect. MEGALODON does not perform that router or
physical action through this guide.

## Record acceptance as separate states

| State | Evidence needed before claiming it |
| --- | --- |
| Source implemented | Reviewed revision, behavior and limits, plus tests of the actual change. This guide alone adds no detector or capture path. |
| Candidate validated | Exact tests, synthetic fixtures, rule/config validation and results tied to that revision. Synthetic success is not field accuracy. |
| Installed | Installed package/binary/config/rule identities and service readback. Source edits do not update the running application. |
| Sensor observing | Authorized capture, representative client/path checks, both directions, timestamps and loss measurements. Record gaps explicitly. |
| Response authorized | Specific target, operator decision, intended effect, interruption risk and rollback. An alert or model proposal is not authorization. |
| Response verified | Control readback and observed effect within its actual scope, with expiry/release status. Host block, Internet pause and LAN isolation are different claims. |

Keep operational receipts local. Revisit this guide when topology, firmware,
rules, cloud integrations, or installed software changes. Passing documentation
or software tests does not establish that the home network is monitored,
uncompromised, or protected against every ARTEX workflow.
