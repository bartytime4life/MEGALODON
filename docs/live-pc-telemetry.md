# Live PC graphs and free local tools

Open the installed **MEGALODON** app or <http://127.0.0.1:8797/> while the
local HUD is running. **Live PC** starts collecting automatically with the HUD.
No account, additional package, data upload, API key, or separate monitoring
service is needed. The hosted Defense Console links to this local view; its
optional private hosting sign-in is separate from running MEGALODON on the PC.

The standalone `dashboard` command has no Live PC collector. In that view,
**Unavailable** means there are no readings to request. The page leaves the
counters blank, disables the live controls and skips automatic PC requests.
Use the local HUD to view these counters. If a reading fails while the HUD
is running, the view continues to retry every two seconds while visible.
A missing counter cannot establish zero activity.

**Reading quality** flags incomplete process, socket and adapter counters. Interface drops refer to the selected adapter over the last measured interval. Check the sensor's own drop counters separately. A paused view shows a snapshot. A stale or failed read clears current counters. The [earlier screenshots](#which-app-is-using-resources) predate this quality indicator. See the [chart comparison](performance-lab.md#performance-and-resource-efficiency) for the latest measurements.

## How to compare memory readings

In **Live PC resources**, expand **What these readings tell you**. The first
two lines are the memory comparison. **Help → How do I compare Live PC
resources?** gives the short version of these steps. Compare the first and last resident memory readings with the highest
sampled value. A short spike can disappear between readings. Check how
many retained samples include memory and whether any intervals exceed
six seconds. The process mix may change during a session. A rise alone
cannot establish a leak. Measure the browser renderer separately.

These lines reuse the current history of up to 300 samples. It makes no
additional requests. Failed or stale reads clear the displayed peak.
The worker publishes each observation once. Callers of the sampling
and snapshot APIs still receive independent copies.

## Which app is using resources?

Open **Live PC resources** and compare the three cards with the app table.
Only active, recognized processes with a reading compete for the CPU and
resident memory cards. A tie shows the number of apps sharing the highest
reading. Disk coverage counts active apps reporting both read and write
rates. A dash means the value is unavailable. Check coverage before relying
on a ranking. Companions can also run independently of MEGALODON.

![Synthetic Live PC view showing MEGALODON using 96 MiB and disk readings for all three active apps](../assets/docs/performance/after.jpg)

[Earlier desktop view](../assets/docs/performance/before.jpg) ·
[390-pixel mobile view](../assets/docs/performance/mobile.jpg) ·
[Measure one process](workstation-validation.md)

These captures show a standalone panel with simulated values. For a workstation
comparison, keep the build, visible panels, process identity and workload in
your notes. Compare equal intervals and check sensor freshness and drop counts
alongside resource use. If a reading goes stale, check the collector before
interpreting a fall in CPU use.

### Reproduce the rendering comparison

From a source checkout with test dependencies and Playwright Chromium available,
run `PYTHONPATH=. python tools/benchmark_resource_view.py`. To compare a prior
checkout, run the same script there with that checkout's modules and fixture.
The script supplies synthetic data, intercepts the timer and rejects network
requests. No service needs to be running.

| 81 refreshes per trial | New rows per trial | Median ms | p95 ms |
| --- | ---: | ---: | ---: |
| Identical samples | 729 → 0 | 8.4 → 4.2 | 15.8 → 9.4 |
| One read rate alternates | 729 → 80 | 9.1 → 4.1 | 28.4 → 8.4 |

[Three trials per revision](benchmarks/resource-view.json) compared
[533b8a29](https://github.com/bartytime4life/MEGALODON/commit/533b8a29dadea833624b48ac0406e5a0b4664cf8)
with the revised panel in Chromium 158. All baseline trials ran first.
Timings include the callback and forced layout at 1160 pixels, excluding
six warm-ups per trial. The median and nearest-rank p95 pool 225 readings
per case per revision. Each trial made all 81 requests per case and produced
the same final table text across revisions. At 390 pixels the document width
fell from 529 to 390 pixels. These timings depend on the test environment.
They do not measure whole-dashboard performance or desktop CPU savings.

## What the graphs measure

| View | Source and unit | What it tells you |
| --- | --- | --- |
| PC CPU and memory | Linux processor ticks and MemAvailable | Total computer CPU capacity used; physical memory currently in use |
| MEGALODON and companion gauges | Recognized local processes | CPU share of the entire PC and summed resident memory |
| Resources over time | Two-second observations | Whether PC and companion resource demand are rising together |
| Receive / send trend | Selected interface's byte counters | Bytes per second on one adapter, without summing VPN/bridge duplicates |
| Packet rate and errors / drops | Selected interface's counters | Packets per second and counter changes since the preceding observation |
| TCP / UDP and TCP states | Kernel socket tables | Current socket counts, established TCP sockets, listeners and TIME_WAIT |
| Remote peers | Remote IPs in socket tables | Up to ten non-loopback remote addresses ranked by socket count, without reverse DNS; IPv4-mapped IPv6 peers merge with their IPv4 address |
| Saved traffic / protocol / conversation charts | Existing qualified metadata adapters | Recorded packet/flow observations and linked detector findings |

Network activity and CPU load appearing together does not prove that one caused
the other. Socket counts are not packet protocol shares. Interface counters do
not provide application-specific byte totals. GPU use is not currently measured.
MEGALODON keeps packet evidence, network counters, inventory and scan results in
their own units.

The first observation warms up rate measurements. Missing permissions, new
processes, restarted processes, counter resets and long sampling gaps produce
unavailable rates. Process totals are a lower bound when visibility is partial.
On a computer booted without IPv6 (no `/proc/net/if_inet6` and no
`/proc/sys/net/ipv6`), the absent IPv6 socket tables count as zero sockets
only when both are absent; a readable IPv6 table proves the stack exists. Any
other missing or unreadable table makes socket counts unavailable. Process names
truncated mid-character are shown with a replacement character, and only the
first 8 KiB of a Python command line is examined for MEGALODON attribution.
Summed resident memory can count shared pages more than once. Companion totals
include recognized instances started outside MEGALODON. Browsers opened by the
HUD are excluded because they can contain unrelated tabs. A process-name match is
an observation, not proof of software identity or health.

For CPU percentages, the sampler sums integer process ticks within each app
and across the recognized suite before validating them against the machine's
measured tick interval. Each displayed percentage is then rounded once to three
decimal places. A sum above the interval remains unavailable, even if rounding
would display 100%; missing process measurements also remain unavailable.
Adding individually displayed app percentages can differ slightly from the
suite's independently rounded total. This is the arithmetic contract from
[PR #772](https://github.com/bartytime4life/MEGALODON/pull/772), implemented in
[`host_telemetry.py`](../megalodon/host_telemetry.py) and covered by
[`test_host_telemetry.py`](../tests/test_host_telemetry.py). It adds no traffic
attribution, sensor-health claim or measurement precision.

Saved reports separately preserve weighted means and known-sample counts
through intermediate compaction, rounding percentages only at final report
output; see [report evidence and limits](efficient-recording-reports.md#report-evidence-and-limits).

History is held in memory for this HUD session, up to 300 points (ten minutes at
two-second intervals). The browser pauses its requests when hidden; the shared
sampler continues so reopening the tab retains recent history. Pausing the view
does not stop running apps. Restarting the HUD clears this history. Process IDs,
command lines and file paths are never returned by Live PC; the separate,
read-only [programs on the network](host-security.md#programs-on-the-network)
review under Setup names this account's executables, never PIDs or command lines. Interface names and remote IP
addresses remain inside the loopback HUD.

### When the network reading is incomplete

A missing or empty interface table, or two rows for the same adapter, makes
network readings unavailable. Other PC readings can still be useful. The next
valid table starts a new baseline. Wait for a second comparable sample before
interpreting rates. Never substitute zero for a missing rate.

A counter moving backwards, an adapter appearing or disappearing, or a long
sampling gap limits coverage. The panel retains valid counters and marks the
network partial. Check which adapter is selected and whether the computer
slept or changed networks. If the warning persists, check that the local
collector can read the interface table in its own network namespace.
A ready interval describes these counters only. It cannot prove complete
packet collection or identify which application transferred data.

## Account-free tool choices

The active catalog already excludes Greenbone, Nagios, OSSEC and Zabbix console
integrations. Retired IDs remain only where needed to discard old saved browser
preferences. No new cloud connector or signup service is introduced here.

These local editions have public downloads and can be used locally without a
vendor account. Their license terms remain those of their publishers.

| Tool | Useful data | Current connection |
| --- | --- | --- |
| Built-in Linux counters | Live resources, interface rates, sockets | Automatic with the local HUD |
| [Wireshark / TShark](https://www.wireshark.org/download.html) | Packet metadata and protocol dissection | Existing completed-capture adapter |
| [Zeek](https://zeek.org/get-zeek/) | Connection summaries | Existing completed conn.log adapter |
| [Suricata](https://suricata.io/our-story/suricata/) | Network detector alerts | Managed EVE intake during enabled monitoring; optional external-alert store remains separate |
| [Nmap](https://nmap.org/download.html) | Host and port-state inventory | Automatic bounded loopback scan and completed-report watcher |
| [ClamAV](https://www.clamav.net/) | Scanned files and signature matches | Automatic Downloads scan and completed-report watcher |
| [osquery](https://osquery.io/downloads) | Package inventory | Automatic bounded package count and result watcher |
| [Ollama with local Qwen](https://github.com/ollama/ollama) | Explicit installed-model preparation and fixed no-telemetry response diagnostic | Operational generation remains [UNBOUND](qwen-runtime-unbound.md) across model families |

The catalog also retains local Python/SQLite, Scapy and nftables. A running
tool does not automatically supply packet evidence. Missing packet capture or a
missing qualified store leaves the corresponding evidence charts unavailable.
The live PC graphs remain useful independently. Qwen is not required for counter
collection and cannot select commands, execute scripts or invent missing data.

## Implementation contract

The Suricata card in **Sensors** distinguishes the recent bounded EVE log tail
from managed intake into Findings and Reports. It shows the intake check time,
findings admitted this session, and intake records skipped this session. A
missing, failed, stale or partial intake needs review even when recent log
activity is visible. Skipped-record counts persist for the running session;
they do not vanish after an empty read. An intake check with no new findings
does not prove that the sensor is healthy or the host is safe.

The optional external-alert database is a separate path. Its unconfigured
status does not establish that managed EVE intake is missing. No status read
starts monitoring, opens a new input, changes permissions or requests AI.

`GET /api/host-telemetry` returns `megalodon-host-telemetry-v1` only in local HUD
mode, using the existing loopback Host and optional sign-in boundaries plus
`X-Megalodon-Check: 1`. Query parameters are rejected. Cross-origin CORS access
is not enabled. This endpoint has no write or execution operation.

One background sampler is shared by all browser tabs. It reads bounded Linux
procfs counters, with at most 32 interfaces, 32,768 process directory entries,
10,000 sockets per table and ten remote peers. Each process belongs to a single
resource bucket. PID start ticks prevent reused IDs from producing false deltas.
No subprocesses, package imports, DNS lookups, external network calls, packet
captures, database writes or files are created by the sampler.

Checks: `tests/test_host_telemetry.py` verifies counter arithmetic, reset/gap
handling, process reuse, attribution, missing access, IPv6-disabled hosts,
remote-peer normalization, truncated process names, history limits and HTTP
boundaries. UI checks cover the live/paused/stale/unavailable transitions.
