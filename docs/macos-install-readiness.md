# MEGALODON on macOS: prepare, check, evaluate

**HOLD — core evaluation, not a supported native desktop release.** Apple
Silicon and Intel are separate targets. See [installation](../INSTALL.md),
[macOS acceptance](macos-core-acceptance.md), [update](updating.md#macos-core-evaluation)
and [removal](../UNINSTALL.md#macos-core-evaluation).

## Prepare the Mac

- Use macOS 15 or macOS 26 (the qualified releases) and a reviewed checkout or approved
  evaluation artifact in a private local folder, not a mounted DMG, shared
  location or cloud-synced directory.
- Use a documented native CPython 3.15, 3.14, 3.13, 3.12 or 3.11 environment. Python.org
  and Homebrew offer different distribution routes: python.org still
  publishes 3.15 and 3.14 macOS installers, but its last 3.13, 3.12 and 3.11 macOS
  installers are 3.13.17, 3.12.10 and 3.11.9, while Homebrew `python@3.13`,
  `python@3.12` and `python@3.11` follow the later source-only security releases. Select the architecture deliberately: a Python process
  running under Rosetta is not proof of an Intel Mac, and guided setup refuses
  one.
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

The **Setup → Apps → Prepare your Mac** panel appears only when the serving
Python process runs on macOS. For the documented read-only core dashboard,
use the local sign-in option:

```bash
.venv/bin/python -m megalodon dashboard --host 127.0.0.1 --port 8797 --require-sign-in
```

Use an already qualified private synthetic database as required by the
[core acceptance instructions](macos-core-acceptance.md). Do not use
the full Linux HUD launch or enable automatic tools. The terminal provides
the local sign-in password. The explicit **Check Mac software** action
requires that sign-in and a loopback listener. No host observation occurs
when merely opening this panel.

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

| Software | Scope on macOS |
| --- | --- |
| [Python](https://www.python.org/downloads/macos/) | 3.15, 3.14, 3.13, 3.12 or 3.11 required for the current guided core evaluation; reports running interpreter separately |
| [Homebrew](https://docs.brew.sh/Installation) | Optional; standard architecture-specific prefixes may differ from Terminal or Finder PATH |
| [Git](https://git-scm.com/download/mac) | Optional for source checkouts; presence can be an OS shim |
| [Apple developer tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/) | Optional Command Line Tools/Xcode locations; no toolchain selection or actual binary verification |
| [Wireshark](https://www.wireshark.org/download.html), [TShark](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html) | Separate viewer/CLI; Linux offline adapter and live capture remain unsupported; the core does not need ChmodBPF |
| [Ollama](https://ollama.com/download/mac) | Optional separate software; model selection, runtime qualification and authorization remain separate |
| [Zeek](https://zeek.org/get-zeek/), [Suricata](https://suricata.io/download/) | Separate optional tools, no accepted Mac integration |
| [ClamAV](https://www.clamav.net/downloads), [osquery](https://github.com/osquery/osquery/releases/latest) | Separate optional tools, no accepted Mac integration |
| [Nmap](https://nmap.org/download), [Lynis](https://cisofy.com/lynis/), [AIDE](https://aide.github.io/) | Separate optional tools; no Mac operation enabled |
| Scapy, nftables | Not checked in this panel; Linux capture/firewall controls are not macOS support |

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
