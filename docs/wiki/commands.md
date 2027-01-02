# Command reference

[Help center](help-center.md) · [How it works](how-it-works.md) · [Install](install.md) · [App suite](app-suite.md)

MEGALODON has **91 commands** with 195 actions between them. You need none of them to use the HUD. This page is written from the program's own command list, so the names match the source it ships with.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/commands-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/commands.svg" alt="All commands, grouped into ten families by purpose." width="1200">
</picture>

## Before you type one

```bash
megalodon --version
megalodon report --help
```

- **`megalodon: command not found`?** [Add the terminal command](install.md#run-megalodon-commands-in-a-terminal).
- **Add `--help` to anything.** It prints the options for that command and changes nothing.
- **`baseline`, then `check`, then `accept`.** Most watches learn what is normal, report what changed, and wait for you to accept a change you recognize.
- **`sudo` needs its own copy.** Never run the desktop copy as root. [Set up the root-owned copy](install.md#commands-that-start-with-sudo).
- **An exit code of 1 often means "something to look at"**, not a crash. The command's guide says which.

## Five to try first

| Command | What you get | Changes anything? |
| --- | --- | --- |
| `megalodon drill --fixtures-only` | A self-test on made-up data in temporary folders | No |
| `megalodon report` | One plain-language summary of every check you have run | No |
| `megalodon doors check` | Services on this computer that let anyone in | No. It asks each local service one question |
| `megalodon vulns check` | Security fixes waiting to be installed | No |
| `megalodon schedule plan` | What a daily schedule would run, and what it still needs | No. `install --yes` is separate |

## Find a command

[Start and look around](#start-and-look-around) · [Watch the network](#watch-the-network) · [Watch this computer](#watch-this-computer) · [Protect accounts and secrets](#protect-accounts-and-secrets) · [Check files and software](#check-files-and-software) · [Look things up](#look-things-up) · [Respond, with your approval](#respond-with-your-approval) · [Run it every day](#run-it-every-day) · [Look after saved data](#look-after-saved-data) · [Local AI, on hold](#local-ai-on-hold)

## Start and look around

Open the workspace, check this copy and try it safely.

| Command | What it does | Actions |
| --- | --- | --- |
| [`hud`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/gui-quick-start.md) | Open the local workspace in your browser | — |
| [`dashboard`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/dashboard-operations.md) | Serve the local dashboard; hud also checks tool presence and supports first launch | — |
| [`run`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#event-input) | Process metadata events | — |
| [`drill`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/self-test-drill.md) | Self-test selected detection layers in temporary folders (exit 1 if one failed) | — |
| [`report`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/security-report.md) | One security report for this machine in plain language: every check's latest result, incidents, how the protection is set up, and your choices for each finding | — |
| [`checkup`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/checkup.md) | Run the read-only checks once and write one page that is safe to send: no names, addresses or folders (Linux) | — |
| [`review`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/security-report.md) | Go through the report's findings one at a time and choose what to do; a command runs only after you confirm it | — |
| [`lookup`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/lookup.md) | Every record kept on this machine of one address, program, package or CVE | — |
| [`timeline`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/incident-timeline.md) | Each incident's findings, decisions and actions in order, from every check | `push`, `list`, `show`, `names` |
| [`defense`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/attack-stages.md) | Which stages of an attack are being watched for here, and what is off | `status` |
| [`readiness`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/tool-readiness.md) | Print a bounded local executable-presence receipt without running tools | — |
| [`capabilities`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/platform-baseline.md) | Print the static platform and free-software catalog | — |
| [`posture`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-posture.md) | Print a bounded package-level posture receipt without probing the host | — |
| [`detectors`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/threat-detection.md) | Print the core specification and threat-signal detector registries | — |
| [`stage0-status`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md) | Print the in-memory application boundary, not acceptance | — |
| [`hub-plan`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/integration-hub.md) | Print the static, non-executing integration workflow plan | — |
| [`automation-preview`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/automation-contract.md) | Preview a bounded recurrence without scheduling a job | — |

## Watch the network

Who is listening, what connects out and what keeps a rhythm.

| Command | What it does | Actions |
| --- | --- | --- |
| [`listeners`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/listener-watch.md) | Baseline and check which programs listen for connections (exit 1 on changes, Linux) | `baseline`, `check`, `watch`, `accept` |
| [`egress`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/egress-watch.md) | Learn which programs connect out, and report new ones and dropped tools phoning home | `learn`, `check`, `watch`, `allow` |
| [`doors`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-doors.md) | Network services that let anyone in with no password: notebook servers, container APIs, debuggers, databases, remote desktops | `check`, `allow` |
| [`exposure`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/exposure-rank.md) | Rank which internet-facing service to close first, as context (changes nothing) | `rank` |
| [`assistants`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ai-assistants.md) | AI assistants here (ChatGPT's Codex, Claude, Gemini, Grok) that another device can steer (Linux) | `check`, `allow` |
| [`pressure`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/pressure-check.md) | Whether this machine is asked for more connections or packets than it can take, from Linux's own counters | `check` |
| [`rhythm`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/rhythm-check.md) | Fit a Dirac comb to outbound contacts: beacons the interval rule misses, and expected rhythms that went silent (read-only) | `check` |
| [`watchlist`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/threat-detection.md) | Check, query or import a local IP/CIDR and domain indicator watchlist | `check`, `match`, `import-stix` |
| [`feeds`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/threat-feeds.md) | Refresh threat feeds into one local watchlist (run from a timer) | `refresh`, `status`, `warninglists`, `lifetimes` |
| [`sigma`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/sigma-rules.md) | Check Sigma DNS and network-connection rules, and match them against saved packet events | `check`, `match` |
| [`web-exposure`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/web-exposure.md) | Review a HAR file you recorded on your own site for what passive attack tools flag first, offline (exit 1 on high) | — |
| [`web-review`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-tripwires.md) | Review a web server access log for requests for a lure's page, scans and known attacks in the address (exit 1 on HIGH+) | — |
| [`web-crashes`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-tripwires.md) | Review a web server error log or kernel log for workers that crashed on fault signals, one at a time (WEB_WORKER_CRASH) and in bursts (WEB_CRASH_REPEAT) (exit 1 on HIGH+) | `check` |

## Watch this computer

Changes to startup, programs, logs, devices and settings.

| Command | What it does | Actions |
| --- | --- | --- |
| [`persistence`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/persistence-watch.md) | Baseline and check where attackers hide to survive reboots (exit 1 on changes) | `baseline`, `check`, `accept`, `scan` |
| [`extensions`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/extensions-check.md) | Baseline and check installed browser and editor extensions (exit 1 on changes) | `baseline`, `check`, `accept` |
| [`logwatch`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/log-integrity.md) | Baseline and check system logs for wiping, truncation or rewriting (exit 1 on findings) | `baseline`, `check`, `accept` |
| [`binaries`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/binary-integrity.md) | Detect trojaned system programs and libraries (exit 1 on findings) | `verify`, `baseline`, `check`, `accept` |
| [`rootkit`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/rootkit-check.md) | Cross-check processes, kernel modules, ports and folders for hidden ones (Linux) | `check` |
| [`ebpf`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ebpf-watch.md) | Baseline and check loaded eBPF programs, the kernel code modern rootkits use (root) | `baseline`, `check`, `accept` |
| [`ancestry`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/process-ancestry.md) | Catch web, database, mail and local AI servers starting shells or attack tools (Linux) | `check`, `watch`, `allow` |
| [`exec-graph`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/exec-graph.md) | Learn which programs each program starts and report a new one where what it starts had settled (Good-Turing missing mass; Linux) | `check`, `show` |
| [`commands`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/command-log.md) | A signed log of every program started on this machine, that cannot be quietly rewritten | `init`, `record`, `verify`, `show`, `status` |
| [`devices`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/device-watch.md) | Baseline and check USB devices, keyboards, network adapters and removable disks (Linux) | `baseline`, `check`, `watch`, `accept` |
| [`webroot`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/webroot-watch.md) | Baseline and check web roots for dropped scripts, hidden code and web shells | `baseline`, `check`, `watch`, `accept` |
| [`containers`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/container-watch.md) | Baseline and check containers for escapes and for ways out to the host (root) | `baseline`, `check`, `accept`, `watch` |
| [`hardening`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hardening-drift.md) | Baseline and check protections that get weaker, file capabilities and root's search path | `baseline`, `check`, `accept` |
| [`boot`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/boot-integrity.md) | Baseline and check the kernel, initramfs, bootloader and boot-time protections | `baseline`, `check`, `accept` |
| [`tpm`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/measured-boot.md) | Replay the firmware's measured-boot event log against the TPM's PCRs (read-only) | `baseline`, `check`, `accept` |
| [`clock`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/clock-quality.md) | Report whether the clock is synchronized and whether it stepped, and label uncertain times | `check` |

## Protect accounts and secrets

Sign-ins, credentials, certificates and keys.

| Command | What it does | Actions |
| --- | --- | --- |
| [`access`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/root-access.md) | Who can become root here: sudo rules, groups that are as good as root, and empty passwords (Linux) | `check`, `allow` |
| [`keys`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/login-keys.md) | Which SSH keys can sign in here, as whom, with what limits and when each was last used (Linux) | `check`, `allow` |
| [`logins`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/login-watch.md) | Learn who logs in from where, how and when, and report successful logins that do not fit | `learn`, `check` |
| [`auth-review`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-tripwires.md) | Review an auth log for brute force, spraying and suspicious logins (exit 1 on HIGH+) | — |
| [`credentials`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/credential-watch.md) | Report programs opening SSH keys, browser password stores, app logins, cloud tokens and wallets | `watch`, `check`, `allow` |
| [`secrets`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/exposed-secrets.md) | Find private keys, tokens and passwords other people can read, on command lines, or under web roots | `scan`, `baseline`, `check`, `accept`, `reach` |
| [`trust`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/trust-store.md) | Baseline and check trusted root certificates, browser certificate databases and certificate overrides | `baseline`, `check`, `accept` |
| [`crypto`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/crypto-inventory.md) | Inventory host cryptography and label each item's NIST IR 8547 transition era (read-only) | `inventory`, `keys` |
| [`canary`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-tripwires.md) | Plant and check bait files that reveal reading, change or deletion | `plant`, `check`, `rearm` |
| [`trap`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/trap-trail.md) | Make a trail of traps for a web site of yours: a hidden link, an error page and a made-up token | `new`, `read` |

## Check files and software

Malware, ransomware, packages and known flaws.

| Command | What it does | Actions |
| --- | --- | --- |
| [`malware`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/malware-check.md) | Check folders with ClamAV and your YARA rules, and name each confirmed match | `check`, `set` |
| [`yara`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/file-inspection.md) | Your own YARA rules for the optional file inspector | `check`, `install` |
| [`ransomware`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ransomware-watch.md) | Watch folders for ransomware-style file encryption (Linux) | `watch`, `init`, `selftest` |
| [`memory`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/memory-capture.md) | Find code that lives only in process memory, and save it before the process is gone (root) | `inspect`, `sweep`, `capture` |
| [`vulns`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/known-vulnerable-software.md) | Security fixes waiting, kernels not booted and old code still running, exposed services first | `check`, `mac`, `notices` |
| [`packages`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/package-sources.md) | Baseline and check package sources, signing keys and package manager hooks | `baseline`, `check`, `accept`, `inventory` |
| [`apk`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/apk-review.md) | Check Android app files offline for debug signing, backup, and open components (nothing is installed or run) | `check` |
| [`firmware`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/firmware-keys.md) | Look inside firmware images and update packages offline for private keys, and keys shared between files (nothing is run) | `keys` |
| [`mail`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/mail-check.md) | Check a saved email offline for phishing and malware marks (no link is opened, no attachment is run) | `check` |

## Look things up

Reference data kept on this computer.

| Command | What it does | Actions |
| --- | --- | --- |
| [`cve`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cve-records.md) | Keep CVE Program records (with CISA's SSVC exploitation decision points) for the CVEs you name | `lookup`, `refresh` |
| [`epss`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/epss.md) | Keep FIRST's daily EPSS exploitation-likelihood scores locally and look CVEs up in them | `import`, `update`, `lookup` |
| [`attack`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/security-knowledge.md) | Look up MITRE ATT&CK technique IDs offline (names, tactics, status) | `lookup` |
| [`misp`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/misp-export.md) | Export stored findings as one MISP event file for your own MISP | `export`, `sightings`, `share-check` |
| [`siem`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/siem-export.md) | Export stored findings as ECS or OCSF records for your own SIEM | `export` |
| [`intel`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#commands) | Build or read a private local metadata snapshot | `index`, `query`, `export`, `backup`, `restore` |

## Respond, with your approval

Decide, act and undo. Acting is off until you turn it on.

| Command | What it does | Actions |
| --- | --- | --- |
| [`respond`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/response-engine.md) | Automated response engine in shadow mode: decide and record, never carry out | `init`, `run`, `watch`, `ingest`, `report`, `missing`, `allow` |
| [`enforce`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/enforcement.md) | Carry out the response engine's decisions you allowed, with a way to undo each (off by default) | `init`, `run`, `list`, `undo` |
| [`guardian`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian.md) | Let an outside assistant ask for a response, one request at a time, each approved by you (off by default) | `playbook`, `enable`, `disable`, `status`, `notify`, `rehearse`, `incidents`, `request`, `intake`, `advise`, `briefing`, `screen`, `case`, `outcome`, `show`, `approve`, `deny` |
| [`alerts`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/off-machine-alerts.md) | Alerts: webhooks (JSON, Slack, Discord, ntfy), syslog and desktop pop-ups | `test` |
| [`evidence`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/evidence-collection.md) | Collect a read-only, hashed evidence snapshot of this machine, or verify one | `collect`, `verify`, `push` |
| [`firewall-plan`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#linux-firewall-boundary) | Print a non-mutating nftables plan | — |
| [`firewall-install`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#linux-firewall-boundary) | Print MEGALODON's isolated nftables table plan | — |
| [`block`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#linux-firewall-boundary) | Print one non-mutating, time-limited block plan | — |

## Run it every day

Schedules, several machines and proof that the watch is still on.

| Command | What it does | Actions |
| --- | --- | --- |
| [`schedule`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/scheduling.md) | Run every host watch on a schedule with alerts (systemd timers; plan first) | `plan`, `install`, `remove` |
| [`fleet`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/fleet.md) | Collect every machine's heartbeats and alerts in one place, and show them together | `enroll`, `remove`, `serve`, `status`, `timeline`, `evidence`, `advise`, `assets` |
| [`heartbeat`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/tamper-detection.md) | Send a signed heartbeat off the machine, and check received ones for silence or forgery | `init`, `add-url`, `remove-url`, `send`, `monitor` |
| [`tamper`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/tamper-detection.md) | Notice when MEGALODON's code, schedule or configuration is changed or switched off | `baseline`, `check`, `accept` |
| [`assets`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/fleet.md) | Check the asset register at ~/.config/megalodon/assets.json against enrolled machines and stored traffic (see `fleet assets` to try or draft one) | `check` |
| [`recovery`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-backup-evidence.md) | Check recovery targets against verified backup evidence, and restore named files to a new folder | `objectives`, `set`, `check`, `files` |

## Look after saved data

Back up, restore and move the evidence database.

| Command | What it does | Actions |
| --- | --- | --- |
| [`database-backup`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/sqlite-recovery-contract.md) | Back up the configured audit database to a new local artifact | — |
| [`database-restore`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/sqlite-recovery-contract.md) | Restore a reviewed backup into a new, inactive database | — |
| [`database-migrate`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#local-dashboard-and-storage) | Explicitly back up and migrate the configured audit database | — |
| [`database-reconcile`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ingestion-integrity.md) | Mark one pinned orphaned run as requiring reconciliation | — |
| [`database-reconciliation-status`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ingestion-integrity.md) | List bounded run receipts that require operator reconciliation | — |

## Local AI, on hold

Checks and preparation only. General AI analysis stays UNBOUND.

| Command | What it does | Actions |
| --- | --- | --- |
| [`ai`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-integrations.md) | Bounded local AI doctor, question and tool broker | — |

## Keep this page current

```bash
PYTHONPATH=. python tools/render_command_reference.py
```

Run it from a checkout after adding or renaming a command.

---

*This page is made from [`docs/command-reference.md`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/command-reference.md). Change it there.*
