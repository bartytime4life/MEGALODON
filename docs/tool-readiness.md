# Local tool readiness receipt

**Which check do you need?** Use **Overview → This computer** for the running
environment, **Apps → Check presence** for the latest heartbeat, and **Sensors** for
source activity. For which stages of an attack are watched for here, run
[`megalodon defense status`](attack-stages.md#megalodon-defense-status-what-is-watching-here). [Compare setup methods](software-downloads.md#choose-a-setup-route).

> For live green/red status lights, uptime and one-click installs in the local
> HUD, see [Tool heartbeat and one-click install](tool-heartbeat.md). This page
> describes the separate executable-only readiness receipt.

For a point-and-click check, start the local HUD and choose **Setup → Overview →
This computer → Check now**. It refreshes executable presence and process-name
observations, checks the selected data file and shows the running Python/SQLite
versions. You can download that combined local-check report from the interface.
See the [visual quick start](gui-quick-start.md) for the steps and
[HTTP contract](dashboard-http-contract.md#first-launch-hud-and-companion-controls)
for the explicit request boundary. The combined report has its own schema; it is
not the standalone readiness-only import file described below.

## Terminal alternative

`python -m megalodon readiness` prints a bounded JSON receipt describing whether
one fixed executable name for each companion tool can be found on the current
Linux process's `PATH`. It never runs those executables. The separate
`capabilities` command remains a static support catalog and performs no host
probe.

From the MEGALODON checkout, using its existing Python environment:

```bash
.venv/bin/python -m megalodon readiness
```

To save an operator-selected snapshot for manual local viewing or a compatible
browser's local import:

```bash
.venv/bin/python -m megalodon readiness > megalodon-readiness.json
```

The command only writes stdout; shell redirection creates or replaces the named
file. The receipt contains no executable paths, hostnames, usernames, version
strings, network metadata or model artifacts. It is an unauthenticated
self-report, can be edited, and may immediately become stale. It grants no
authority to execute, install or enable anything.

## What the statuses mean

| Status | Exact meaning |
| --- | --- |
| `executable_found` | At least one fixed-name candidate in an accepted absolute PATH directory is a regular file and passes the current effective user's executable-access check. Symlinks may resolve to such a file. |
| `not_found` | The fixed executable was not discoverable in the accepted PATH directories at the time of the check. This does not prove the product is absent elsewhere. |
| `not_checked` | The tool has no executable-only probe, the platform is not Linux, PATH fails validation, or a filesystem error prevents establishing absence. |

None of these statuses establish installation integrity, provenance, a supported
version, compatibility, a running process, an active integration, a trusted
binary, or operational acceptance. A substituted executable can satisfy the
presence check. No executable contents, digests, output or version commands are
read. In particular, finding `tshark` does not satisfy the separate adapter's
fixed `/usr/bin/tshark` path or installed-tool acceptance gate, and finding
`ollama` says nothing about a Qwen model or provider availability.

| Capability ID | Fixed executable name |
| --- | --- |
| `python-sqlite` | Not checked; an active interpreter is not proof of SQLite support |
| `wireshark-tshark` | `tshark` |
| `zeek` | `zeek` |
| `suricata` | `suricata` |
| `scapy` | Not checked; package imports are intentionally omitted |
| `nftables` | `nft` |
| `clamav` | `clamscan` |
| `osquery` | `osqueryi` |
| `qwen-ollama` | `ollama` |
| `nmap` | `nmap` |
| `lynis` | `lynis` |
| `aide` | `aide` |

For tools with multiple separately installed components, this checks only the
named representative; it does not infer the other components' state. Neither
Python package discovery nor imports of Scapy, Ollama or other companion packages
are attempted.

## Closed receipt and bounds

The closed object contains exactly `schema`, `checked_at`, `platform`,
`probe_mode`, `tools` and `boundaries`. `schema` is
`megalodon-tool-readiness-v2`; `probe_mode` is `path_presence_only`;
`checked_at` is the process clock's UTC `YYYY-MM-DDTHH:MM:SSZ` time; and
`platform` is `linux`, `windows` or `other`. The clock is not independently
authenticated. `tools` contains exactly the 12 capability IDs above, in that
order, each with only `id` and `status`. `boundaries` contains the five fixed
strings in `megalodon.readiness.BOUNDARIES`. The serialized report including its
stdout newline is at most 8,192 UTF-8 bytes.

The local readiness parser rejects v1 imports. It accepts current twelve-ID
v2/v3 receipts and normalizes historical ten-ID v2 receipts by adding Lynis and
AIDE as `not_checked`; retired OSSEC and Zabbix IDs are not accepted. This is
separate from the hosted viewer's `megalodon-hud-snapshot-v1` import contract.

Before any filesystem lookup, the complete PATH must satisfy all limits:

- At most 16,384 UTF-8 bytes and 64 colon-separated entries.
- Every directory is absolute and at most 4,096 UTF-8 bytes.
- No empty or relative entries, leading double slash, `.` or `..` components,
  ASCII control characters, DEL, or invalid UTF-8 text.

Any failed PATH condition makes all executable probes `not_checked`; the
command never falls back to a default PATH or the current directory. Duplicate
directories are removed. Ten executable probes across at most 64 directories
permit at most 640 candidate `stat` calls and 640 executable access checks.
Directories are never enumerated. Errors and paths do not appear in the output. No arbitrary executable, PATH or platform override is
accepted by the CLI.

These are input and operation-count bounds, not a wall-clock deadline: the
operating system, symlink targets and mounted filesystems can delay metadata
lookups. No application socket is opened, but underlying mounted filesystems
retain their own behavior. The receipt performs no subprocess, package import,
model request, service management, capture, configuration change, database
operation or firewall action. A compatible browser should parse it locally in
memory, reject oversized or non-closed input, label it as a user-supplied
snapshot, and never treat an imported status as permission to control a host.

## Validation scope

`tests/test_readiness.py` checks exact input and operation bounds, closed output,
catalog alignment, rejection before probes, unsupported-platform behavior,
redaction, error currentness, representative file/symlink handling and prohibited
process/network/store/configuration paths. These tests do not validate actual
installed companion-tool versions or satisfy those tools' acceptance gates.

## Current HUD discovery

The local Setup check emits `megalodon-tool-readiness-v3` with
`probe_mode=known_install_presence`. It shares the heartbeat's bounded PATH,
known-prefix registry, and owner-selected tool directories. It does not execute
binaries. CLI v2 PATH-only receipts remain supported for compatibility. Neither
receipt establishes configuration, running state or accepted telemetry; those
are displayed separately by the background-tool workflows.

For a tool installed outside the HUD service's PATH, open **Setup → Advanced →
Installed tool directories**. Select the tool, enter the absolute
directory containing its fixed executable name, and save. Clear the field and
save to restore automatic discovery. The selection is stored in an owner-only
local profile; it is used by the HUD presence check and heartbeat. Zeek's
bounded sampler uses the same selected directory. Other tool workflows may
still require their packaged executable or system service location, so a
presence result alone does not make those workflows runnable. After changing a
location, choose **Setup → Overview → This computer → Check now** and, for Zeek with monitoring already
enabled, **Start background tools** to retry the sampler. No tool is run merely
by saving a directory.
