# Listener watch

A backdoor has to be reachable. Bind shells, remote-access tools and dropped
servers all start listening on a port. `megalodon listeners` records which
programs listen on this machine, and where they can be reached from, then
reports what changes.

```bash
megalodon listeners baseline
```

```bash
megalodon listeners check
```

```bash
megalodon listeners watch
```

```bash
megalodon listeners accept
```

* **`baseline`** records every listening TCP port and every bound UDP
  service port in `~/.config/megalodon/listeners.json` (mode 600). Take it on
  a system you trust.
* **`check`** reports what changed since the baseline, most severe first. It
  exits 1 when anything changed and 2 on an error. With `--alert`, a one-line
  summary also goes to the [off-machine alerts](off-machine-alerts.md)
  configured in the settings file. Listeners that stopped are listed under
  `closed` and are not findings.
* **`watch`** checks every `--interval` seconds (default 10) and prints each
  change as a JSON line, once while it lasts and again if it comes back or
  becomes reachable more widely. Coverage gaps, such as owners it cannot
  see without root, are told once on standard error. As
  root it also hears listeners that opened and closed between two checks
  (see below). With `--alert`, each finding also goes to the off-machine
  alerts. An `accept` made while it runs is picked up at the next check.
* **`accept`** records the current listeners as the new baseline once you
  have reviewed the changes, for example after installing a service.

Run it as root so every program's sockets can be matched to their owner, and
run `check` from cron or a systemd timer:

```bash
( sudo crontab -l 2>/dev/null; echo '17 * * * * /usr/local/bin/megalodon listeners check --alert >/dev/null' ) | sudo crontab -
```

Adjust the program path to where MEGALODON is installed for root.

## What it reports

| Finding | Severity | Meaning | ATT&CK |
| --- | --- | --- | --- |
| `NEW_LISTENER` | HIGH, MEDIUM or LOW | A port that was not listening at the baseline | T1571, plus T1059 for a shell or relay tool |
| `LISTENER_PROGRAM_CHANGED` | MEDIUM, or HIGH | A known port is now served by a different program | T1543 |
| `LISTENER_EXPOSED` | MEDIUM, or HIGH | A known port became reachable more widely: from loopback to a network address, to every interface, or on another address or address family (such as IPv6) that it did not listen on before | T1133 |
| `LISTENER_OPENED_AND_CLOSED` | MEDIUM | `watch`, as root: a TCP port reachable from other machines opened and closed between two checks, as a bind shell that takes one connection does | T1571 |
| `AI_SERVICE_EXPOSED` | MEDIUM, or LOW by port alone | A local AI model or vector store server listens on every interface, at the baseline or not | T1133 |
| `ADB_EXPOSED` | HIGH, or LOW by port alone | Android's debug bridge listens on every interface, at the baseline or not | T1133 |

The ATT&CK mappings are the closest fit; none of these is proof of an attack.

**Listeners between checks.** As root, `watch` hears every TCP socket the
kernel closes, in this network namespace and every other one a check has
read, the way the [egress watch](egress-watch.md) hears short connections. A
socket that closed without a peer, on an address other machines reach, is a
listener, most likely; one the baseline records or a check of this watch has
already seen is left out, and so is one on loopback only. The kernel's
announcement names no program, so the finding has none. Each port is
reported at most once every five minutes, and at most 30 an hour in all,
since an FTP server opens and closes a passive data port for every transfer.
Past that, they are counted and a warning says so.

**Services that should never face every network.** Two findings are not
changes: they are reported on every check while the exposure lasts, since one
that was there when the baseline was taken is still an exposure.

* `AI_SERVICE_EXPOSED`: Ollama, llama.cpp's `llama-server`, LocalAI,
  KoboldCpp or Qdrant, recognized by the name its process runs under (MEDIUM),
  or a listener on Ollama's 11434, LM Studio's 1234, Qdrant's 6333 or 6334, or
  Milvus's 19530 (LOW: another program can use the port). These servers ask no
  password by default, so anyone who reaches the port can use the model or read
  the store; Ollama also lets them pull and delete models. Agents look for them:
  ARTEX has inventoried AI, LLM, RAG and MCP endpoints since its #1538.
* `ADB_EXPOSED`: `adbd` (HIGH) or port 5555 (LOW), as an Android emulator,
  Waydroid or `adb tcpip` opens. Whoever reaches it can run commands on that
  Android system. ARTEX has driven ADB and Frida against Android targets since
  its #1524.

Only a listener on every interface (`0.0.0.0` or `::`) is reported. A server
bound to loopback, or to one chosen address such as a lab network's, is taken
as deliberate. For a lab whose VMs reach Ollama on this machine, set
`OLLAMA_HOST` to the lab interface's address, not `0.0.0.0`. Phones and TVs
elsewhere on the network that leave ADB open are not seen here: add 5555 to
`threat_detection.decoy_ports` on a machine where nothing uses it, so a sweep
for it is reported as `DECOY_TOUCH`.

**Why these two, from the public record** (checked December 15, 2026):

* Ollama listens on `127.0.0.1:11434` by default and is opened to the network
  with `OLLAMA_HOST`; its FAQ describes no authentication, and suggests a proxy
  such as nginx in front of it
  ([Ollama FAQ](https://docs.ollama.com/faq)). On a systemd install, set the
  lab address rather than `0.0.0.0` with `systemctl edit ollama.service`:

  ```ini
  [Service]
  Environment="OLLAMA_HOST=192.0.2.1:11434"
  ```

  then `systemctl daemon-reload` and `systemctl restart ollama`. The address
  above is a documentation placeholder; use the lab interface's own.
* Cisco Talos found 1,139 Ollama servers open to the internet through Shodan
  in September 2025, 214 of them serving a loaded model to anyone, and noted
  that most AI endpoints answered on OpenAI-style routes such as
  `/v1/chat/completions`
  ([Cisco, September 1, 2025](https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama)).
  The Cloud Security Alliance reported 1,652 of more than 5,200 Ollama API
  servers answering an unauthenticated test prompt, and asks that Ollama be
  bound to localhost or a private interface, never `0.0.0.0`
  ([CSA research note, May 7, 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-exposed-ai-infrastructure-selfhosted-secur/)).
* GreyNoise's Ollama honeypots recorded 91,403 attack sessions from October
  2025 to January 2026, including server-side request forgery through Ollama's
  model pull and an eleven-day enumeration of more than 73 model endpoints
  ([GreyNoise, January 8, 2026](https://www.greynoise.io/blog/threat-actors-actively-targeting-llms)).
* The vector stores and LM Studio say the same of themselves. Qdrant's
  security page: an open source deployment "binds to all network interfaces",
  "accepts requests from anyone who can reach it" and is unencrypted by default;
  set `service.api_key` (or `QDRANT__SERVICE__API_KEY`) and bind to
  `127.0.0.1` or a private interface
  ([Qdrant security](https://qdrant.tech/documentation/security)). Milvus
  leaves `common.security.authorizationEnabled` off in its Docker Compose
  example, and once it is turned on the `root` user starts with the password
  `Milvus`, so change it at once
  ([Milvus authentication](https://milvus.io/docs/v2.4.x/authenticate.md)).
  LM Studio's "Serve on Local Network" binds to a non-localhost address and
  warns that any bind other than `127.0.0.1` exposes the server; its examples
  use port 1234
  ([LM Studio](https://lmstudio.ai/docs/developer/core/server/serve-on-network)).
* An MCP server meant to run locally should use the `stdio` transport, or,
  over HTTP, require an authorization token or listen on a Unix socket; a local
  server left on localhost can also be reached through DNS rebinding
  ([MCP security best practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices)).
  MCP has no usual port, so a network-facing MCP server is reported only as a
  new or wider listener, not by name.
* `adb tcpip 5555` makes a device listen for ADB on port 5555 until it
  restarts; wireless debugging on Android 11 and later pairs with a code
  instead, and "Revoke USB debugging authorizations" removes every paired
  workstation ([Android Debug Bridge](https://developer.android.com/tools/adb)).
  In June 2018 about 40,000 addresses answered on port 5555 while the
  ADB.Miner worm spread through it
  ([Bitdefender, June 11, 2018](https://www.bitdefender.com/blog/hotforsecurity/tens-of-thousands-of-android-devices-are-leaving-their-debug-port-exposed)).

**Severity follows the owner and the reach.** A finding is HIGH when the
program that owns the port is:

* a shell such as `sh` or `bash`;
* a network relay tool such as `nc`, `ncat` or `socat`;
* running from a temporary folder (`/tmp`, `/var/tmp`, `/dev/shm`), from
  memory, or from a file that was deleted after it started. An AppImage's
  program is named by the AppImage file, not the folder in `/tmp` its
  runtime mounts it at: see [egress watch](egress-watch.md);
* an installed interpreter or shell running a script from a temporary folder,
  such as `python3 /tmp/.x/bind.py`. The script is read from the command line,
  a relative one from the process's working folder, as egress watch reads it,
  and the finding names it. A program given as text on the command line
  (`python3 -c CODE`, `sh -c CMD`, `perl -e CODE`) names no script, wherever
  it runs.

Otherwise a new listener is MEDIUM when other machines can reach it and LOW
when it only listens on loopback. A script interpreter (Python, Node, Perl...)
running an installed script or a module is noted in the finding's reasons, but
it doesn't raise the severity on its own, because development servers are
written in those languages too.

## Containers and other network namespaces

Run as root, the listeners of every network namespace are read, not only this
one's, through one of each namespace's processes (`/proc/PID/net`), or through
a thread when only a thread is in it (`/proc/PID/task/TID/net`): `unshare`
and `setns` move only the calling thread. A listener
in a container is recorded as `container/tcp:8080`, one in another namespace
as `namespace/tcp:8080`. It never merges with the host's `tcp:8080`. All
containers share one key per port, so a container recreated with a new ID is
not a new listener. Each entry, and each finding, lists the containers or
namespaces that hold it now under `where`.

A bind shell started inside a container is a `NEW_LISTENER` on
`container/tcp:4444`, rated as on the host. A baseline taken before this, or
without root, never read other namespaces. `check` lists their listeners
under `newly_watched` until you run `accept`. A check without root cannot
read them, so they are a gap, not a closed port.

## What is recorded

For each listener: protocol, port, the local addresses it is bound to, its
reach (`loopback`, `specific` or `all` interfaces), and each owning program's
executable path and process name. Command lines, process IDs, connections and
traffic are never read or stored. Nothing is stopped, closed or changed.

## Is a firewall in front of it

Each check also says what this computer's own firewall does with connections
from your network to every port in the list: `blocked`, `allowed`, only from
some addresses, no firewall, or not known. It needs root to read the rules.
See [Is a firewall in front of it](firewall-view.md).

## Limits

* **Root sees every owner.** Without root, sockets of other accounts' and
  system services' processes have no visible owner. The report lists that as
  a coverage gap, and a change of owner is not reported for those ports. A
  port where only some sockets have a visible owner is listed too.
* **Root reads every namespace.** Without root, only this namespace and
  those of your own processes are read. A port Docker publishes on the host
  appears there only while `docker-proxy` listens for it. With Docker's
  userland proxy turned off, firewall rules forward it, and only the
  container's own listener is seen. As root, the port itself is then listed
  under `firewall`, in `published`.
* **UDP services only.** An unconnected UDP socket on a port in the kernel's
  outgoing range (`ip_local_port_range`, usually 32768 to 60999) is treated
  as a client and skipped, unless a shell, a relay tool such as `nc` or
  `socat`, a program run from a temporary folder, from memory or from a
  deleted file, or a script run from a temporary folder holds it: then it is reported like any other port. A UDP
  backdoor on such a port that runs as an ordinary installed program, or
  whose owner cannot be seen without root, is missed.
* **Changes between checks.** `check` misses a listener that opens and
  closes between two runs. `watch`, as root, hears TCP ones as they close,
  but without their program, and not UDP sockets or loopback-only
  listeners. A TCP socket that was only bound to a port, never listening,
  looks the same when it closes. The
  [programs on the network](host-security.md#programs-on-the-network) review
  shows live sockets, including reverse-shell shapes.
* **Desktops change often.** Browsers, chat apps and development tools open
  listeners as they run. `accept` after review keeps the reports clean.
* **A root attacker can edit the baseline too.** Keep a copy off the machine,
  or send `--alert` summaries off it.

## Offline workspace sharing review

A temporary file server can share a different directory from the one its
process started in. For example, [Python's HTTP server](https://docs.python.org/3/library/http.server.html#command-line-interface)
lets the operator select a directory. A working directory alone cannot tell
you what the service offers.

From a reviewed checkout, compare ten **synthetic** cases. The first command
prints the decisions. The second includes the scope, evidence gaps and time
basis for each decision.

```bash
python -IB tools/replay_workspace_exposure.py
python -IB tools/replay_workspace_exposure.py --json
```

| Replay decision | Example | What to review |
| --- | --- | --- |
| ELEVATED | A file server declares an AI workspace as its root on all interfaces | Check the intended audience and whether a dedicated export directory would suffice. |
| REVIEW | The same workspace on loopback, or a dedicated export on a network interface | Check which local clients or network users should have access. |
| NO_SIGNAL | Dedicated export on loopback | This rule produced no warning. Access controls and directory contents remain unverified. |
| UNKNOWN | Multiple owners, different instances or only a working directory | Keep the bind observation separate until the service and its sharing root can be linked. |
| HISTORICAL | Closed listener or old snapshot | Preserve the observation without assuming the service is still active. |

[The assessment](../megalodon/workspace_exposure.py) takes two categorized
fixture records and a fixed reference time in whole Unix seconds. Both records
must name the same fixture instance and observation second. The listener
must have one known owner. A fixture instance represents one socket lifetime
within one case. Never substitute a port, process ID or grouped listener entry.
The 60-second freshness limit is a replay convention. Future times and
unrecognized fields are rejected. Home, project, AI workspace and evidence
directories count as sensitive only when explicitly declared as sharing roots.

The [replay](../tools/replay_workspace_exposure.py) reads no machine inventory,
files under review, conversations or network traffic. It has no live adapter,
HUD feed or enforcement action. Network reachability, disclosure and AI
involvement remain unknown in every case. These examples test the decision
rules and cannot estimate real-world accuracy.

### Reconstruct a synthetic sharing timeline

Use the same checkout to inspect five fictional timelines. Both commands
write to standard output and take no user evidence.

```bash
python -IB tools/replay_workspace_exposure.py --timeline
python -IB tools/replay_workspace_exposure.py --timeline --json
```

In the first case, an owner process starts six seconds before the sharing
snapshot. A change to the shared directory follows nine seconds after the
snapshot, and the listener closes at 24 seconds. The replay counts one exact
repeat separately and sets aside a change observed at 27 seconds. In the
second case the same initial rating stands, but **none** of the additional
records match. The remaining cases illustrate missing root evidence,
multiple owners and simultaneous observations on a local export.

[The reconstruction](../megalodon/workspace_timeline.py) recomputes the
snapshot before linking records. The fixture assigns a case number, a socket
lifetime within that case and a root number for each declared export. Process
and closure records must match the case and lifetime. Integrity changes must
also match the exact root. A shared directory category or a nearby time alone
cannot qualify. These relationships are stipulated by the fixture. Existing
grouped listener records cannot supply them on their own.

- The replay considers at most 32 additional records within the last 60
  seconds of fixture time. Owner starts must be at or before the snapshot.
  Changes must be at or after the snapshot and strictly before any recorded
  closure. A tie with closure cannot establish whether the change preceded it.
- Reference zero denotes the snapshot. Other references are unique across
  the batch. Exact repeats count once. Conflicting reuse, inconsistent linked
  starts or closures, and malformed inputs reject the whole batch.
- The report sorts equal seconds by reference for display only. It lists
  exclusions separately and names missing evidence. An unresolved share
  produces no linked timeline. OPEN_AT_SAMPLE says nothing about current
  availability. CLOSED preserves the original snapshot decision.

Source labels do not establish independent confirmation or causality. The
replay leaves the snapshot rating unchanged and never writes to the incident
ledger, contacts a model or invokes a response.

### Compare AI role decisions with the timeline

Run from the same checkout to review the five synthetic cases alongside
[AI activity receipts](local-ai-integrations.md#reading-an-ai-activity-receipt).

```bash
python -IB tools/replay_workspace_exposure.py --decisions
python -IB tools/replay_workspace_exposure.py --decisions --json
```

In **Temporary workspace share**, reference 0 shows the model contribution
was denied under the release policy. At reference 2 the example records a
completed request write with delivery still unknown. In **Local export with
simultaneous changes**, an example answer passed the role checks without any
transport observation. Neither result changes the original sharing assessment.

These are **review annotations**. A receipt has no event reference, workspace
identity or timestamp of its own. The fixture supplies the case, listener
instance, observation reference and event type. The [reviewer](../megalodon/workspace_decisions.py)
reconstructs the timeline and requires all four to match a retained observation.
It lists excluded references and reasons separately, without their receipts.
Nothing infers who caused an event or whether AI was involved.

The fixed label and empty manual examples use the offline role code. The
remaining transport and reply outcomes are constructed examples. No provider
is contacted. A write, response headers, a complete body and an accepted reply
are different observations. JSON preserves unknown transport as `null`.

The review accepts at most eight fixture notes. It checks a closed subset of
v1 receipt states, including the unbound refusal, absent material, generation
failure, abstention, rejection and acceptance. Exact repeats count once.
Conflicting notes for the same case, instance, reference and use reject the
batch. Full answers, unknown fields, inconsistent states and claims of action
authority are refused. There is no file import, live association or storage.
The original `--timeline` output is unchanged.
