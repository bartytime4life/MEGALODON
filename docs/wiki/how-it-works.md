# How MEGALODON works

[Project home](https://github.com/bartytime4life/MEGALODON/blob/main/README.md) · [Install](install.md) · [App suite](app-suite.md) · [Help center](help-center.md) · [Evaluate it for your team](for-evaluators.md)

MEGALODON turns activity on one computer into a short list of things worth a look, and keeps the record behind each one. This page follows that path in order.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/how-it-works-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/how-it-works.svg" alt="Five steps on this computer: watch, trim, check, keep and show. You decide what happens next. Reference data comes in when you ask. Alerts go out only if you set them up." width="1200">
</picture>

## The path of one finding

Say a device on your network tries 20 different ports on another device within five seconds.

1. **Watch.** A tool you chose, such as Zeek or TShark, reports each connection attempt.
2. **Trim.** MEGALODON keeps the time, addresses, ports and size. It checks each value and refuses a record that is malformed. The audit record has no field for packet contents.
3. **Check.** The `PORT_SCAN` rule counts the ports and reaches its limit of 20.
4. **Keep.** The records, the finding and a receipt of what was read go into a private database file.
5. **Show.** Findings lists it with a plain explanation, a first step, and what the record cannot tell you.
6. **You decide.** The scan may be your own inventory tool. If it is not, you can approve one action, such as blocking that address for a limited time.

[See this in the workspace](visual-tour.md) · [Exact limits and formats](technical-deep-dive.md)

## What stays, comes in and goes out

| | What | When |
| --- | --- | --- |
| **Stays here** | Network records, findings, reports, settings and history | Always, in files only your account can read. The HUD answers only on this computer unless you change its address |
| **Comes in** | App and rule updates, known-flaw lists, news, map data | When you ask, or on a schedule you turn on. [Sources](https://github.com/bartytime4life/MEGALODON/blob/main/docs/security-knowledge.md) |
| **Goes out** | Alerts, a heartbeat, or reports to your own collector | Only after you set up a destination. [What an alert contains](https://github.com/bartytime4life/MEGALODON/blob/main/docs/off-machine-alerts.md#what-leaves-the-machine) |

Some features you start yourself do handle contents: a Wireshark capture holds packets, [memory capture](https://github.com/bartytime4life/MEGALODON/blob/main/docs/memory-capture.md) copies a program's memory, and an [evidence bundle](https://github.com/bartytime4life/MEGALODON/blob/main/docs/evidence-collection.md) can hold private files. Keep those as carefully as the computer itself.

## Network patterns

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/network-rules-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/network-rules.svg" alt="Thirty-two network patterns in five groups: looking around, getting in, pretending, calling out and taking data." width="1200">
</picture>

<details>
<summary><strong>All 32 rules, with a first step for each</strong></summary>

| Group | Rule | What it means | What to check first |
| --- | --- | --- | --- |
| **Looking around** | `PORT_SCAN` | A computer knocked on many doors (ports) of one of your devices to see which are open. | If you do not know the sender, check that only the services you need are open. |
| **Looking around** | `SLOW_SCAN` | A computer slowly checked many doors (ports) of one device over half an hour. | If you do not know the sender, check that only the services you need are open. |
| **Looking around** | `HOST_SWEEP` | One computer contacted many of your devices in a short time, looking for what is there. | Check whether the sender is a tool you run, such as a network scanner or a backup app. |
| **Looking around** | `SEQUENTIAL_SCAN` | A computer kept trying places on your network that did not answer, like someone searching in the dark. | If you do not know the sender, find it; a stale setting can also do this. |
| **Looking around** | `DECOY_TOUCH` | Something touched a decoy you set up that nothing should use. | Treat it as worth a look now: find the device that touched it. |
| **Looking around** | `SHARED_PORT_SCAN` | Many computers together checked the doors (ports) of one of your devices. | Check that only the services you need are open to the internet. |
| **Getting in** | `BRUTE_FORCE` | One computer connected to a sign-in service many times in a row, as password guessing does. | Make sure that service uses a strong password or a key, and that you know the sender. |
| **Getting in** | `SLOW_BRUTE_FORCE` | One computer kept connecting to a sign-in service, slowly, over a long time. | Make sure that service uses a strong password or a key, and that you know the sender. |
| **Getting in** | `LATERAL_NEW_EDGE` | One of your devices connected to another for remote control for the first time. | Check whether you or an app you trust started that remote connection. |
| **Getting in** | `DISTRIBUTED_BRUTE_FORCE` | Many different networks connected to one of your sign-in services within minutes. | Use a key instead of a password there, and check for sign-ins you do not know. |
| **Getting in** | `SYN_FLOOD` | One computer sent a flood of connection requests, enough to slow a service down. | Check whether a service was slow at that time and whether the sender is a device you know. |
| **Getting in** | `DISTRIBUTED_SYN_FLOOD` | Many computers together started connections to one of your services and never finished them, which can make it stop answering. | Check whether the service still works. If it does not, ask your internet provider or host for help with a flood. |
| **Getting in** | `UDP_REFLECTION` | Many servers on the internet sent one of your devices large answers it never asked for. | Your device did nothing wrong. If your connection is slow, tell your internet provider. |
| **Getting in** | `UDP_FLOOD` | One of your devices received a great many packets and hardly answered any. | Check whether a stream, call or VPN was running. If not, tell your internet provider. |
| **Pretending** | `ARP_SPOOFING` | Two devices claimed the same local address, which can let one listen to another. | Check both devices; a router swap or a virtual machine can also do this. |
| **Pretending** | `NDP_SPOOFING` | Two devices claimed the same local IPv6 address, which can let one listen to another. | Check both devices; a router swap or a virtual machine can also do this. |
| **Pretending** | `ROGUE_DHCP` | A device you have not approved offered network settings to others. | Find it: a new router, mesh point or phone hotspot can do this. |
| **Pretending** | `ROGUE_IPV6_ROUTER` | A device you have not approved announced itself as a router. | Find it: a new router, mesh point or computer sharing its connection can do this. |
| **Pretending** | `LOOKALIKE_DOMAIN` | A device looked up a name that imitates one of your own names. | Be careful with links or messages that led there, and find which app made the lookup. |
| **Calling out** | `BEACONING` | A device contacted the same place on a steady timer, like a check-in. | Find which app makes those contacts; updaters and chat apps do this too. |
| **Calling out** | `IOC_MATCH` | A device talked to an address or name on a list of known bad places. | Find which device and app made the contact, and check the list entry is current. |
| **Calling out** | `DGA_DOMAIN` | A device looked up a name that looks randomly made, as some unwanted software does. | Find which app made the lookup; some ad, tracking and cloud services use names like this. |
| **Calling out** | `OAST_CALLBACK` | A device looked up a name used by security testing tools to confirm a weakness. | Check whether you or someone you hired ran a security test then. |
| **Calling out** | `DIRECT_IP_CONNECT` | A device connected to an internet address without looking up its name first. | Find which app made the connection; some apps carry fixed addresses. |
| **Calling out** | `TLS_WITHOUT_SNI` | A device opened an encrypted connection without saying which site it wanted. | Find which app made the connection; some VPNs and devices do this. |
| **Calling out** | `DNS_BYPASS` | A device skipped your usual name lookup service and used another one. | Check whether that device or its browser is set to use a different service on purpose. |
| **Taking data** | `DATA_EXFILTRATION` | A device sent a large amount of data to one place in a short time. | Check whether a backup, upload or sync you know of was running then. |
| **Taking data** | `SLOW_EXFILTRATION` | A device kept sending data out at a steady pace for a long time. | Check whether a backup, sync, video call or upload you know of was running. |
| **Taking data** | `DNS_TUNNELING` | A device asked for an unusually long internet name, a way data can be hidden in lookups. | Find which app on that device made the lookup and whether you trust it. |
| **Taking data** | `DNS_TUNNEL_CHURN` | A device looked up many different names under one domain in a minute. | Check whether that domain belongs to a security, telemetry or content service. |
| **Taking data** | `DNS_TUNNEL_VOLUME` | A device sent a lot of information through name lookups to one domain. | Check whether that domain belongs to a security, telemetry or content service. |
| **Taking data** | `ICMP_TUNNEL` | One of your devices exchanged unusually many or large pings with one internet address. | Find the program that sends them. A line test left running can do this. |

</details>

These words come from the program itself. Three rules (`SYN_FLOOD`, `PORT_SCAN`, `DNS_TUNNELING`) are the fixed core. The rest form the [threat layer](https://github.com/bartytime4life/MEGALODON/blob/main/docs/threat-detection.md), where you can set limits. Some need extra records, such as name lookups, or your own list of trusted routers.

### One attacker, many addresses

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/features/shared-attack-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/features/shared-attack.svg" alt="Two made-up scans of 120 doors. One address is reported by the rule that counts each sender. Thirty addresses with four doors each are missed by that rule and reported by the one that counts at the computer under attack." width="1200">
</picture>

*A made-up example. A test runs both scans through the rules. Limits read from the code at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc). [How the shared rules work](https://github.com/bartytime4life/MEGALODON/blob/main/docs/threat-detection.md#floods-and-work-shared-between-many-addresses).*

## Checks on this computer

Each check runs on its own command, and all 32 feed [one report](https://github.com/bartytime4life/MEGALODON/blob/main/docs/security-report.md). Most learn what is normal first, then tell you what changed.

| Check | What it looks for |
| --- | --- |
| [`persistence`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/persistence-watch.md) | Programs set to start by themselves |
| [`listeners`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/listener-watch.md) | Programs waiting for connections |
| [`logwatch`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/log-integrity.md) | Logs that were deleted, cut or changed |
| [`devices`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/device-watch.md) | USB and other devices plugged in |
| [`webroot`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/webroot-watch.md) | New or changed files on your website |
| [`binaries`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/binary-integrity.md) | System programs that changed |
| [`ebpf`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ebpf-watch.md) | Small programs loaded into the kernel |
| [`containers`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/container-watch.md) | Containers with too much access |
| [`hardening`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hardening-drift.md) | Security settings that got weaker |
| [`packages`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/package-sources.md) | Software sources and their signing keys |
| [`secrets`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/exposed-secrets.md) | Passwords and keys left where others can read them |
| [`vulns`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/known-vulnerable-software.md) | Security fixes waiting to be installed |
| [`extensions`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/extensions-check.md) | Browser and editor add-ons that are new or ask for more |
| [`access`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/root-access.md) | Who can become root, and by which rule or group |
| [`keys`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/login-keys.md) | SSH keys that can sign in, their limits and last use |
| [`doors`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-doors.md) | Services that let anyone in without a password |
| [`assistants`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ai-assistants.md) | AI assistants here that another device can steer |
| [`boot`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/boot-integrity.md) | Files the computer starts from |
| [`rootkit`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/rootkit-check.md) | Hidden programs, by comparing two views |
| [`logins`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/login-watch.md) | Sign-ins from new places or at odd hours |
| [`egress`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/egress-watch.md) | Programs that started connecting out |
| [`credentials`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/credential-watch.md) | Programs reading saved sign-in secrets |
| [`ancestry`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/process-ancestry.md) | Programs started by an unlikely parent |
| [`tamper`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/tamper-detection.md) | Changes to MEGALODON's own files |
| [`clock`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/clock-quality.md) | Whether the clock can be trusted |
| [`tpm`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/measured-boot.md) | What the security chip measured at startup |
| [`rhythm`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/rhythm-check.md) | Contacts that repeat like a timer |
| [`web-crashes`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-tripwires.md) | Web server crashes that may be attacks |
| [`trust`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/trust-store.md) | Certificates this computer trusts |
| [`assets`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/fleet.md) | Computers missing from your own list |
| [`recovery`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-backup-evidence.md) | Backups older than your target |
| [`malware`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/malware-check.md) | Known malware in folders you choose |

Most of these need Linux, and some need root. A check that could not run says so. It is never counted as clean.

### Other checks you run yourself

These have their own commands. They came after December 22. If you installed before December 31, [update](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) first.

| Command | What it does |
| --- | --- |
| [`mail check`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/mail-check.md) | Reads one saved email offline and lists signs of forgery. It never says that a message is safe |
| [`exposure rank`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/exposure-rank.md) | Puts open services in order, with the one to close first at the top |
| [`pressure check`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/pressure-check.md) | Shows whether this computer is dropping connections, as in a flood |
| [`trap new`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/trap-trail.md) | Makes a trail of traps for your own web site and tells you when somebody follows it |
| [`recovery files`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/file-restore.md) | Copies files you name from a verified backup into a new folder. It never replaces a live file |
| [`siem export`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/siem-export.md) | Writes findings to a file for your own security log tool. It sends nothing |

## Run them on a schedule

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/day-of-checks-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/day-of-checks.svg" alt="A 24-hour clock of 42 jobs: 9 live watches, 7 every one to five minutes, 6 every fifteen minutes, 14 every hour and 6 once a day." width="1200">
</picture>

Look at the plan before you turn anything on:

```bash
megalodon schedule plan
```

It lists each job, why it would be skipped, and what it still needs. Root jobs need [their own protected copy](install.md#commands-that-start-with-sudo). [Schedule guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/scheduling.md)

The clock shows how often each job runs, not the exact minute. The timers add a short random delay, and some systems use different times.

## When you want it to act

Acting is separate from watching, and it is off by default.

| Step | What happens |
| --- | --- |
| **Decide** | The [response engine](https://github.com/bartytime4life/MEGALODON/blob/main/docs/response-engine.md) writes down what it would do, and why. It changes nothing |
| **Approve** | You turn on [enforcement](https://github.com/bartytime4life/MEGALODON/blob/main/docs/enforcement.md) for chosen actions, or approve one request at a time through the [guardian](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian.md) |
| **Act** | It checks the target again, then does the one thing you approved |
| **Undo** | `megalodon enforce undo ID` reverses most actions. Address blocks end by themselves |

A local AI model can never approve an action. General AI analysis stays **UNBOUND** in this release. [AI boundaries](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-integrations.md)

## Where the rules miss

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/hard-cases-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/hard-cases.svg" alt="Synthetic edge cases for 13 rules: 21 caught, 21 missed, 3 false alarms and 62 rightly quiet." width="1200">
</picture>

These are 44 made-up traffic samples built to sit at each rule's edge: a scan paced just slowly enough, a long name that is harmless, a flood split between ten senders. One sample can test several rules. Use the chart to see where a rule stops. **It is not an accuracy rate**, and nobody has measured accuracy on real networks yet.

<details>
<summary><strong>The same results as a table</strong></summary>

| Rule | Caught | Missed | False alarm | Rightly quiet |
| --- | ---: | ---: | ---: | ---: |
| Port scan (`PORT_SCAN`) | 3 | 5 | 1 | 14 |
| Run of dead ends (`SEQUENTIAL_SCAN`) | 3 | 1 | 0 | 2 |
| Beacon rhythm (`BEACON_COMB`) | 3 | 1 | 0 | 1 |
| New remote link (`LATERAL_NEW_EDGE`) | 2 | 0 | 0 | 2 |
| Long DNS name (`DNS_TUNNELING`) | 2 | 2 | 1 | 16 |
| No name lookup (`DIRECT_IP_CONNECT`) | 1 | 0 | 0 | 1 |
| Many odd names (`DNS_TUNNEL_CHURN`) | 1 | 1 | 0 | 2 |
| Too much in lookups (`DNS_TUNNEL_VOLUME`) | 1 | 1 | 0 | 2 |
| Steady upload (`SLOW_EXFILTRATION`) | 1 | 1 | 0 | 3 |
| Slow scan (`SLOW_SCAN`) | 1 | 2 | 0 | 3 |
| Large upload (`DATA_EXFILTRATION`) | 1 | 2 | 0 | 2 |
| Request flood (`SYN_FLOOD`) | 1 | 2 | 1 | 13 |
| Steady check-in (`BEACONING`) | 1 | 3 | 0 | 1 |

Replayed on December 23, 2026 at [`59b5952`](https://github.com/bartytime4life/MEGALODON/commit/59b5952) from the bundled `labelled-v1` and `labelled-slow-v1` samples. [Repeat it yourself](https://github.com/bartytime4life/MEGALODON/blob/main/docs/detector-accuracy-receipts.md)

</details>

## Under the hood

- **Python 3.11 or newer.** The core uses only Python's standard library. Scapy is an optional extra.
- **SQLite.** One private database file, with checks before it is opened or replaced. [Storage](https://github.com/bartytime4life/MEGALODON/blob/main/docs/storage-layout.md)
- **A local web page.** The HUD is served from this computer to your browser. [HTTP contract](https://github.com/bartytime4life/MEGALODON/blob/main/docs/dashboard-http-contract.md)
- **Fixed rules.** With the same settings, the same records give the same findings. No model takes part.
- **Receipts.** Each run notes how many records were read, refused or skipped. [Ingestion integrity](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ingestion-integrity.md)

[Technical deep dive](technical-deep-dive.md) · [Specification](https://github.com/bartytime4life/MEGALODON/blob/main/SPECIFICATION.md) · [Security review](https://github.com/bartytime4life/MEGALODON/blob/main/SECURITY_REVIEW.md) · [Reference manual](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md)

---

*This page is made from [`docs/how-it-works.md`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/how-it-works.md). Change it there.*
