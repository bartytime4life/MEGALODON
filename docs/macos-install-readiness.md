# MEGALODON on macOS: prepare, check, evaluate

**Choose the check you need.** The Finder app checks supporting software and can separately prepare ClamAV and AIDE. In the HUD, **Setup → Apps → Check Mac software** produces a [local receipt](gui-quick-start.md#2-check-this-computer) after success. Save it before another check or reload. A new check clears the previous result even if it fails. A receipt cannot establish that signatures are current or that a baseline is trusted.

If the check times out after five seconds, the HUD hides the receipt and enables **Check Mac software** again. Retry when ready. A late reply cannot replace the new result. If only the download failed, keep the result open and use **Preview or copy JSON** before starting another check.

**HOLD — core evaluation, not a supported native desktop release.** Apple
Silicon and Intel are separate targets. See [installation](../INSTALL.md),
[macOS acceptance](macos-core-acceptance.md), [update](updating.md#macos-core-evaluation)
and [removal](../UNINSTALL.md#macos-core-evaluation).

**Already set up?** [Choose the right Mac icon](source-evaluation-setup.md#which-mac-icon-should-i-open). A version check can find an executable even when the tool still needs data. Check ClamAV definitions separately and review the AIDE baseline before relying on it. Keep prior baselines for comparison.

To maintain an existing Git installation, choose [**Update MEGALODON… → Check all**](updating.md#macos-core-evaluation)
in the Finder window. Only eligible installed Mac formulas appear in the upgrade list.
Use **Prepare ClamAV & AIDE** separately for private files.

## Check for known Safari flaws

**Does this Mac have Apple's fixes for the flaws the d0wnp0ur attacks use?** In the Mac setup view, choose
**Check Safari fixes**. The answer comes first, then the two versions it read, then what to do. In Terminal,
`megalodon vulns mac` gives the same answer as JSON, which you can save.

| Answer | Exit code | What it means |
| --- | --- | --- |
| Fix installed | 0 | This Mac has the version Apple says fixes the flaw, or a newer one |
| Fix missing | 1 | This Mac has an older version. Open **System Settings > General > Software Update** |
| Not known | 3 | A version could not be read, or Apple's notes do not name this macOS. This is not a pass |

A missing fix wins over "not known", and "not known" wins over "installed". Exit code 2 means the check did not run.

| Flaw | What it does | macOS 27 (Golden Gate) | macOS 26 (Tahoe) and 15 (Sequoia) |
| --- | --- | --- | --- |
| CVE-2026-132519 | A bad web page can corrupt the memory of Apple's browser engine. The way in | [macOS 27.3](https://support.apple.com/en-us/150143) | [Safari 27.3](https://support.apple.com/en-us/150149) |
| CVE-2026-113897 | An attacker may be able to break out of the browser's protected area. The way out | [macOS 27.2](https://support.apple.com/en-us/149521) | [Safari 27.2](https://support.apple.com/en-us/149527) |

- **On macOS 26 and 15 the Safari version decides.** Apple's notes for macOS 26.7.4 and 15.8.4 list neither flaw,
  so a current macOS with an old Safari still has the gap. Install the Safari update even if macOS looks current.
- **macOS 14 and older, and macOS 28 and newer, are "not known".** Apple's notes for these flaws do not name them.
- **Other browsers do not remove the need.** Other Mac apps show web pages with Apple's engine.
- **The same flaws are on the Mac. The reported attacks were on iPhones and iPads.**
  [Report URI](https://blog.report-uri.com/discovering-d0wnp0ur-a-new-ios-27-exploit-kit-in-the-wild/) and
  [iVerify](https://iverify.com/blog/attackers-build-d0wnp0ur-ios-27-exploit-kit) do not mention Macs.

**What it reads.** The macOS version from the system's version file, and Safari's version from the `Info.plist`
inside the Safari app. No command runs, Safari does not start, no page opens and nothing is fetched or sent. No
serial number, account name, history or cookie is read.

**What it cannot tell.**

- Whether this Mac was already attacked. Installing the fix does not undo a theft. If you think you opened a hacked
  page, sign out of all sessions on your important accounts: a stolen sign-in can keep working after a password change.
- Anything about a flaw that is not in the table. It never says a Mac is up to date.
- Whether the list is current. It was last checked against Apple's pages on January 1, 2027. After 30 days the answer
  says how old the list is.

**What was tested.** Made-up versions in [`tests/test_macos_fixes.py`](../tests/test_macos_fixes.py), and the real
versions of GitHub's hosted macOS 15 and 26 machines in the
[readiness workflow](../.github/workflows/macos-readiness-evaluation.yml). GitHub's machines are not an owner's Mac,
and macOS 27 was tested with made-up versions only.

**Add a flaw when Apple publishes a fix.** In [`megalodon/macos_fixes.py`](../megalodon/macos_fixes.py), add one
entry to `FLAWS`: the CVE, and for each macOS that Apple's page names, whether macOS or Safari decides, the first
fixed version and the page. Set `CHECKED_ON` to the day you read the pages, add the flaw's cases to the tests, and
add its row to the table above. `megalodon vulns check` does not run on a Mac: it reads Linux package managers, and
it now says so and exits 2.

## Which apps do I need?

**For the Mac core, use one native Python installation with SQLite and venv.**
For a Dock shortcut, [set up the local Mac app](source-evaluation-setup.md#set-up-the-local-mac-app)
with Swift. The Terminal route needs no Swift. Both use a browser for
the dashboard. A reviewed source archive works without Git. Check the [signed-in sample summary and receipt](source-evaluation-setup.md#read-the-mac-sample-dashboard)
before adding tools. If the sample shows 13 stored events, no optional
software is required to complete that check.

From a fresh, private checkout, run `./Start-MEGALODON-Evaluation.command --check`
before installing. After [guided setup](source-evaluation-setup.md), run
`./Open-MEGALODON-Evaluation.command` to open a disposable synthetic sample.
Follow the Terminal prompts. The check expects an absent `.venv`, so do not
use it to diagnose an already installed environment.

### Check supporting apps in the Finder app

Choose **Check supporting apps** for one background check. To repeat it
when each sample opens, select **Check tools when opening a sample this session**.
This option starts off and resets when you quit the app. **Cancel check**
stops the current check and clears its results. You can run it again.
**Stop sample** ends the dashboard independently. Quitting ends both.

Each row shows elapsed time, CPU time and peak resident memory for one
short version command. Elapsed time includes launch and the wait for exit.
These figures do not predict the cost of running a sensor continuously.
A dash means no measurement was available. The table stays in memory
and clears when the next check starts or the app quits.

With a sample running, choose **Open app setup** to review optional
installations. Sign in if prompted, then choose **Check Mac software**.
The dashboard checks locations separately. It never runs version commands.

With a trusted native Homebrew installation, the app can run version commands for TShark,
Zeek, Suricata, YARA, ClamAV and AIDE in parallel. No capture, scan or
service starts. Lynis is a script and is never run.

- **Responded** means the version command succeeded. It cannot establish
  update status, service health or integration with MEGALODON.
- **Check signatures** means a default ClamAV main or daily signature file
  appears missing or empty. **Check config & baseline** means the same
  for the AIDE configuration or baseline. Check custom locations first. File presence cannot establish
  freshness or validity.
- **Script skipped** means Lynis was not run.
- **Not found** or **Unverified** can reflect an alternate installation,
  an unsupported executable or a failed check. For example, the dashboard
  may find TShark inside Wireshark while the app checks only Homebrew.

### Prepare ClamAV and AIDE

Use this optional check in a reviewed checkout that contains the new Finder
launcher. One private setup belongs to one checkout. You can run it without
opening the sample dashboard. It uses the native Homebrew executables and
never writes the Homebrew configuration or starts a service.

1. In **MEGALODON.app**, choose **Prepare ClamAV & AIDE**. Review the
   source first. Select **Prepare** to allow the official ClamAV download
   and initial AIDE baseline. **Cancel** is the default.
2. Check the two rows independently. **Signatures verified** and
   **Baseline matches** indicate that the private checks passed.
3. Choose **Verify offline** to repeat the tests with existing files.
   No download or baseline creation occurs. The ordinary version check
   only reports **Verify offline** when it finds private files. It cannot
   renew a verification result.
4. To update signatures, choose **Prepare ClamAV & AIDE** again. An
   existing AIDE baseline is compared and never replaced. Cancelling an
   operation can leave completed files in place. Recheck them offline.

| What the app checks | What it leaves alone |
| --- | --- |
| [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) requests the official main and daily signature databases, about 110 MB in the first trial. The app checks both CVD signatures, requires a daily build between now and 72 hours ago by the Mac clock, enables the scanner’s three-day age check and scans one generated ordinary file. | Downloads are a separate maintenance choice. There is no upload of scan targets, background update schedule, live scanner or claim about detection rates. Bytecode signatures are disabled in this check. |
| [AIDE](https://aide.github.io/doc/) checks private copies of `tools/macos_companion_check.py`, `tools/macos_evaluation_open.py`, `megalodon/cli.py` and `megalodon/dashboard_macos.py`. A one-byte change to one copy must be detected, then the restored copy must match. | No home-directory traversal or system baseline. The first comparison records your chosen source. It cannot establish that the original source or machine was trustworthy. |

**If a check fails**

- **Baseline changed** means the saved baseline and selected source differ.
  Preserve both, investigate the difference and review the revision. Use a
  fresh private checkout for a deliberate upgrade. Never replace a baseline
  just to dismiss a warning.
- **Verification failed** means the check did not qualify. Confirm the
  binaries are native, the checkout is private and there is space for
  signatures. If ClamAV signatures are missing or stale, review the network
  choice and run Prepare. Respect any updater cooldown. Do not remove files
  or disable platform protections to bypass a failure.
- **Not found** or **Unverified** means the app could not run a qualified
  executable. See [optional tool setup](#set-up-several-optional-apps-together).
  Each tool can qualify independently.

**Terminal alternative** · From the reviewed checkout with its own
`.venv`, the first command authorizes the download and private baseline.
Use only the second command to stay offline. Check each tool's `status`
for `private_verified`. A successful helper exit alone means it returned
a report.

```bash
.venv/bin/python -IB tools/macos_companion_check.py --prepare-private
```

```bash
.venv/bin/python -IB tools/macos_companion_check.py --verify-private
```

Private files live under `.macos-support/` in this checkout. Keep them
local and out of Git, screenshots and support bundles. Preserve
`baseline.db` when investigating a change. [Removal instructions](../UNINSTALL.md#macos-core-evaluation).

### Choose software by task

Reviewed December 13, 2026. These links describe upstream software and package
availability. Check the exact OS and CPU before selecting a build. Only the
first row is required for the guided core. The dashboard checks fixed locations
for 18 entries without installing, running or connecting them.

In **Prepare your Mac**, search for an app or choose a task. **Show all** clears
both filters. Expand **Set up** for instructions. **Check Mac software**
checks all 18 catalog entries with fixed locations even when the list is filtered.
Six tools offer a downloadable setup script and a copyable command when
the tool is unseen and Homebrew is found. Check for custom installations first.

The separate [native kit](native-installer-kits.md) setup assistant keeps **Python downloads** separate and
lists the other 24 guides under **Optional software guides**. Selecting a
guide opens the browser. It does not install software or grant permissions.

Seven entries marked **Manual review** are outside the location check.

| Task | Optional references | Limit |
| --- | --- | --- |
| Local AI research | Qwen3.8, MLX-LM, Qwen4 3-bit | See the [M4 comparison](qwen-m4-research.md). The Qwen4 experiment used a specific MLX-LM revision. No model is required. |
| Python extras | MaxMind DB reader, PyYAML | The reader needs its own database. Neither library enables a Mac dashboard feature by itself. |
| File tools | LIEF, Detect It Easy | Independent tools only. The integrated inspector remains Linux-only. |

### Core and optional tool guide

| Goal | Mac software | What MEGALODON can use today |
| --- | --- | --- |
| Run the core | [CPython](https://www.python.org/downloads/macos/) 3.11–3.15 with SQLite and venv | Synthetic samples, bounded JSONL replay, local SQLite storage and the read-only evaluation dashboard. No separate database server. |
| Obtain or build source | [Git](https://git-scm.com/download/mac), [Homebrew](https://docs.brew.sh/Installation), [Apple developer tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/) | Optional routes. Git manages a checkout, Homebrew distributes packages, and Swift builds the candidate setup assistant. None enables the Linux installer. |
| Review saved network captures | [Wireshark and its TShark command-line tool](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html) | Separate viewing only. Check the Wireshark bundle before looking for another TShark installation. The Mac core needs no capture helper. The [offline adapter](macos-core-acceptance.md) still needs Mac qualification. |
| Understand network logs and alerts | [Zeek](https://formulae.brew.sh/formula/zeek) for activity logs and [Suricata](https://formulae.brew.sh/formula/suricata) for alerts | Mac packages exist. Neither presence nor a running sensor proves that MEGALODON receives its records. The sample launcher does not import external logs. |
| Review files and changes | [ClamAV](https://formulae.brew.sh/formula/clamav) for signatures and [AIDE](https://formulae.brew.sh/formula/aide) for file baselines | Separate tools. Neither provides the isolation required by the [Linux file inspector](file-inspection.md). A standalone [YARA](https://formulae.brew.sh/formula/yara) package does not enable that inspector either. |
| Review host inventory and settings | [osquery](https://osquery.readthedocs.io/en/stable/installation/install-macos/) for inventory and [Lynis](https://cisofy.com/lynis/) for configuration review | Independent utilities. The catalog also lists Nmap for reference. No Mac inventory operation or Linux host watch is enabled by these entries. |
| Evaluate local AI separately | [Ollama for Mac](https://docs.ollama.com/macos) | Upstream lists macOS 14+, Apple M-series CPU/GPU and x86 CPU only. A model is separate. MEGALODON's [Qwen runtime](qwen-runtime-unbound.md) remains UNBOUND even when Ollama is found. |
| Explore maps or knowledge features | Optional Python extras in [pyproject.toml](../pyproject.toml) | `geo` supplies a MaxMind reader, not a database. `knowledge` supplies YAML support. Neither extra qualifies a Mac HUD feature or belongs in the core setup. |

### What still needs Mac engineering?

There is no install-all command for Linux feature parity. The following are
design options, not implemented adapters or permission requests.

| Missing capability | Candidate direction | Evidence needed before enabling it |
| --- | --- | --- |
| Process and file events | Apple's [Endpoint Security](https://developer.apple.com/documentation/endpointsecurity) requires an [Apple entitlement](https://developer.apple.com/documentation/BundleResources/Entitlements/com.apple.developer.endpoint-security.client). Separately, [KnockKnock](https://objective-see.org/products/knockknock.html) reviews persistent items and [BlockBlock](https://objective-see.org/products/blockblock.html) monitors changes. | Review permissions, privacy and external lookups first. Test a native metadata adapter, denied access and missing data. Neither utility feeds the dashboard. |
| Live network visibility and firewall actions | Evaluate [Network Extension](https://developer.apple.com/documentation/networkextension) separately. [LuLu](https://objective-see.org/products/lulu.html) is an independent outbound firewall with its own policy. | Scapy and nftables do not port the Linux controls. Require a reviewed Mac provider, consent, expiry, rollback and readback. MEGALODON does not control LuLu or Apple's firewall. |
| Desktop startup, update and removal | Evaluate [Service Management](https://developer.apple.com/documentation/servicemanagement/smappservice) for user-controlled startup and the [native kit](native-installer-kits.md) for packaging. | Verify signing, notarization, clean install, upgrade, rollback and removal on each target. Do not enable a login item for the sample. |
| Local file inspector | Design a separately isolated Mac worker. Reading a Mach-O file on Linux does not establish a Mac runtime. | Verify isolation, resource limits, cancellation and cleanup before accepting files. |

The three Objective-See apps above are independent alternatives for specific
tasks. The dashboard checks only their expected bundle locations. They may require privileges or
change host behavior. Do not install them just to complete setup.

## Prepare the Mac

- Use macOS 15 or macOS 26 (the qualified releases) and a reviewed checkout or approved
  evaluation artifact in a private local folder, not a mounted DMG, shared
  location or cloud-synced directory.
- Select one maintained native CPython 3.15, 3.14, 3.13, 3.12 or 3.11 build.
  Review [Python distribution choices](source-evaluation-setup.md#choosing-python-on-a-mac)
  for the selected minor. Guided setup refuses Rosetta translation.
- Keep the checkout out of `/Volumes`, iCloud Drive and `~/Library/CloudStorage`
  sync folders; guided setup refuses those locations and notes `~/Desktop` and
  `~/Documents`, which iCloud Desktop & Documents may sync.
- Do not install Xcode, Homebrew, Rosetta or developer tools unless a separately
  chosen workflow requires them. The system Git command can exist as an Apple
  developer-tools shim; file presence does not prove Git is available.
- Stop on an unresolved signing, quarantine or Gatekeeper warning. Keep SIP,
  system security, firewall and privacy protections enabled. Do not grant
  Full Disk Access, BPF access, helper/service permissions or a security
  exception just to run the core evaluation.

For the current source installer, see [guided source setup](source-evaluation-setup.md).
The native Linux installer, desktop manager, update script, systemd startup,
Ubuntu companion setup and protected host checks are not Mac scripts.

## Mac software and OS readiness in the evaluation dashboard

On the [Mac sample page](source-evaluation-setup.md#read-the-mac-sample-dashboard),
go to **Prepare your Mac**. The Finder app's **Open app setup** button
links to this section (`#macos-software-title`). If prompted, enter the
password from **Show password** in the app or from the Terminal session
that started the sample. Choose **Check Mac software** to check standard
locations. Opening the section alone runs no software check.

**Direct dashboard launch.** If you already have a qualified private
synthetic database and want the standard dashboard, use the local sign-in
option. On macOS, find the panel under **Setup → Apps → Prepare your Mac**.

```bash
.venv/bin/python -m megalodon dashboard --host 127.0.0.1 --port 8797 --require-sign-in --no-auto-companions
```

Use an already qualified private synthetic database as required by the
[core acceptance instructions](macos-core-acceptance.md). Do not use
the full Linux HUD launch or enable automatic tools. The terminal provides
the local sign-in password. **Check Mac software** requires sign-in and
a loopback listener.

### Set up several optional apps together

1. After signing in, select **Check Mac software**. If Homebrew is found,
   **Optional Homebrew tools** offers only supported tools marked **Not seen**.
   Check for custom installations before selecting anything.
2. Select the tools you want. Review the single `brew install --formula`
   command as it changes, then choose **Copy command for selected tools**.
   Run it in Terminal only if you agree to the downloads and possible
   dependency updates. The browser never runs the command.
3. Wait at least five seconds after installation and check again. A fresh
   check clears your selections. Review each tool's configuration separately.

### Set up one optional app

1. Under **Prepare your Mac**, select **Check Mac software**.
   Expand **Set up** beside the tool you want. A location match means you
   should review configuration before considering another installation.
2. **Publisher guide** opens an external site. Review the Mac build and its
   permissions. The dashboard does not download a package or verify its signature.
3. When Homebrew is found and a supported tool is **Not seen**, review its
   exact command. Choose one of the following routes. Both stay hidden if
   the check fails, a location is unreadable or Homebrew is missing.

   - **Download setup script (.zip)** saves a single fixed script from the
     HUD. Extract it in Finder, inspect the `.command` file and open it in
     Terminal. Review the Homebrew path and package. The dialog defaults
     to **Cancel**. Choose **Install** to allow a package check and, if
     missing, installation. Stop if macOS blocks the file or the Homebrew
     path does not match your installation. Keep Gatekeeper enabled.
   - **Copy command** puts one line on the clipboard for review in Terminal.

   Homebrew can download or update dependencies. The dashboard does not
   execute the script. A successful package listing does not confirm setup.
4. Follow the app-specific configuration notes. Wait at least five seconds
   for the cached result to expire, then select **Check all locations again**.
   The result covers location only. It cannot verify permissions, definitions,
   source coverage, runtime health or successful integration.

The fixed Homebrew choices are [ClamAV](https://formulae.brew.sh/formula/clamav),
[YARA](https://formulae.brew.sh/formula/yara), [Lynis](https://formulae.brew.sh/formula/lynis),
[AIDE](https://formulae.brew.sh/formula/aide), [Zeek](https://formulae.brew.sh/formula/zeek)
and [Suricata](https://formulae.brew.sh/formula/suricata). Review
[signature updates](https://docs.clamav.net/manual/Usage/SignatureManagement.html)
separately for ClamAV. For local KnockKnock review disable VirusTotal
integration first and do not submit files or hashes. The dashboard neither
starts external tools nor changes login items, firewall rules or model settings.

### Read the result

The result reports the macOS version, Python process architecture, running
Python/SQLite versions, and a fixed-location presence observation (found,
not seen, unknown). It does not return paths, usernames, identifiers, process
information or permission configuration. It checks the standard system app
locations, Python framework and two conventional Homebrew prefixes,
`/opt/homebrew` and `/usr/local`, not the whole disk, custom PATH, user app
folders or all package-manager records. Unreadable locations remain unknown;
not seen is not proof of absence. No discovered program is run.

The summary counts fixed-location results separately for found, not seen
and unknown. **Hardware and Rosetta** remain unverified in this panel.
The Python process label cannot establish the Mac's CPU or live sensor
coverage. Use the [owned-Mac receipt](macos-core-acceptance.md#owned-mac-receipts)
for a separate native evaluation.

The software publisher links are informational; the core does not require
third-party sensor or model downloads. Native Linux tool management is not
promoted by a Mac presence observation.

### Interpreting a partial Mac evaluation

An operator report for [source `2c578a1c`](https://github.com/bartytime4life/MEGALODON/tree/2c578a1cbdd826a683bae3b42b934376730241d1)
on macOS 26.7.3 described three isolated arm64 core runs on Python 3.12,
3.14 and 3.15. Each read back 165 synthetic events. The dashboard returned
its initial page on loopback. Browser rendering and platform acceptance
remain unverified on that Mac.

The same evaluation reported restricted system queries and two
`iconutil` failures. The cause of the icon conversion failure is unknown.
Stop the app build on that error. A separate Swift compile or kit self-test
does not qualify the incomplete bundle for Finder launch, signing or
installation. Keep the original OS protections enabled.

## Script and OS qualification checklist

| Area | Current disposition |
| --- | --- |
| `Start-MEGALODON-Evaluation.command`, `tools/source_evaluation_setup.py` | Guided source core evaluation; finds Python 3.15, 3.14, 3.13, 3.12 or 3.11 at fixed python.org/Homebrew locations or on `PATH`, refuses Rosetta-translated Python, mounted/external volumes and cloud-sync folders; hosted `--check` on macOS 15 and 26, both architectures |
| `Start-MEGALODON.sh`, `scripts/install-local.sh`, `scripts/update-megalodon.sh`, systemd launchers | Linux-specific: do not use on Mac |
| Linux kernel host watches: `ancestry`, `commands`, `credentials`, `ebpf`, `egress`, `enforce`, `hardening`, `listeners`, `schedule` | Refuse on macOS with `megalodon: PLATFORM:LINUX_REQUIRED` (exit 2) before checking or saving anything; hosted check on macOS 15 and 26, both architectures |
| Read-only dashboard store | Hosted M1 rows open the database the sample and JSONL runs wrote through the dashboard's read-only store and count every event; no listener or browser check |
| `scripts/start-hud-data.sh`, companion setup, capture, host-monitoring and firewall tools | Linux integrations; no automatic native substitute |
| Core package, storage, CLI synthetic samples, bounded JSONL replay | Hosted PR rows for macOS 15 and 26, Apple Silicon and Intel, each with Python 3.15, 3.14, 3.13, 3.12 and 3.11; owned-Mac receipts for each architecture still required |
| Read-only dashboard and Mac readiness panel | Hosted evaluation tests; same-host sign-in required for the new explicit check, not native same-account peer proof |
| DMG, Finder/Dock icon, install/uninstall, upgrade and rollback | Candidate setup assistant is ad-hoc sealed and verified after the DMG round trip; no Developer ID signature or notarization; separate from native installed-PC acceptance |
| TCC, SIP, Gatekeeper, App Translocation, managed-device policy | Do not bypass. Test a signed candidate on clean native Macs before public distribution |
| Native OS permissions, per-user locations, data migration, no automatic login items | Separate native desktop design and approval gates |

For the OS itself, use Apple's [Software Update guide](https://support.apple.com/en-us/108382) and [firewall guidance](https://support.apple.com/guide/mac-help/block-connections-to-your-mac-with-a-firewall-mh34041/mac). MEGALODON does not claim the current update, firewall or privacy setting state.

Apple's [app security guidance](https://support.apple.com/en-us/102445),
[privacy permissions explanation](https://support.apple.com/en-us/149699)
and [app distribution packaging requirements](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)
inform the release checklist. Installer signing and notarization are not
substituted by checksums or hosted runner success.
