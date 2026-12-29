# Fleet view

Each MEGALODON machine checks itself, sends signed heartbeats
(`megalodon heartbeat send`) and sends alerts to its webhook destinations.
With more than one machine, you want them in one place:
- which machines are quiet;
- which have gone silent;
- whose heartbeats were forged or replayed;
- what each has reported today.

`megalodon fleet` is that place: a collector that receives every machine's
heartbeats and alerts and shows them together.

## Setting up the collector

On the collector, enroll each machine with the key its `heartbeat init`
printed, saved in a mode-600 file:

```bash
megalodon fleet enroll web-1 --key-file web-1-heartbeat.key
```

This prints a new **alert token** for that machine, once. Only its SHA-256 is
kept, in `~/.local/share/megalodon/fleet/machines.json` (mode 600). Pass
`--sensor` when the machine's heartbeats carry a name other than the one you
enroll it under. A sensor name belongs to one machine only.

`--replace` gives a machine a new key and token, for example after it is set
up again. Its earlier heartbeats are kept, but set aside as
`heartbeats-before-TIME.jsonl`, so they are not checked against the new key.

Then run the collector:

```bash
megalodon fleet serve --listen 0.0.0.0:8650 --certificate fleet.crt --private-key fleet.key
```

It receives heartbeats at `/heartbeat` and alerts at `/alert`, and answers
nothing else. Off loopback it needs TLS, because alert tokens would otherwise
cross the network in the clear. `--plain-http` is only for running behind a
TLS proxy. A certificate or key file that can't be used stops the collector
with the file's name and what is wrong with it. `--private-key` alone is
refused, because without `--certificate` there would be no TLS; one file may
hold both, given as `--certificate`. A key behind a passphrase is asked for on
its terminal, even with standard input redirected; with no terminal, as
under systemd, it is refused. Each connection is handled on its own: one that stays silent for
30 seconds, in its TLS handshake or partway through a request, is closed,
and it holds up no other machine's. An IPv6 address goes in brackets:
`--listen [::]:8650` listens on IPv6, and `--view [::1]:8651` puts the
view on IPv6 loopback.

## Setting up each machine

* **Heartbeats:** point them at the collector.

  ```bash
  megalodon heartbeat init --url https://collector:8650/heartbeat
  ```

  The scheduler's `heartbeat` job sends one every 5 minutes.
* **Alerts:** add a webhook alert destination with `format = "json"`. Its
  `url_file` holds `https://collector:8650/alert`, and its `token_file` holds
  the alert token. Each file is mode 600.

Nothing is sent to the machines: the collector only listens.

## A second collector

One collector is one machine an intruder has to silence. A machine can report
to two or more, each kept on its own and checking for itself. A collector that
misses a heartbeat reports the gap even if the other got it.

* **Each machine names every collector.** Either give `--url` once per
  collector at `heartbeat init`, or add one later and keep the key:

  ```bash
  megalodon heartbeat add-url https://collector-2:8650/heartbeat
  ```
* **Each collector enrolls the machine with the same key file.**

  ```bash
  megalodon fleet enroll web-1 --key-file web-1-heartbeat.key
  ```

  Each collector prints its own alert token. Add a second webhook alert
  destination with that collector's `/alert` URL and token, so alerts reach
  both too.
* **Heartbeats** go to every collector, the same signed body to each.
* **Timelines and evidence go to each collector separately.** `timeline push`
  and `evidence push` keep a separate push record for each collector. They
  send each one what it does not have yet, and evidence within its own
  budget. The first collector uses the usual record file. Each added one
  uses the same name with part of its URL's SHA-256 added. So a collector
  that was down, or added later, catches up from where it stands, and the
  others are not sent anything twice.
* **The results list each collector.** `heartbeat send`, `timeline push` and
  `evidence push` list each collector with its result. One that could not be
  reached, refused, or answered with something other than HTTP (listed as
  `not an HTTP answer`) is listed with its error, and the command exits
  non-zero while still sending to the rest. A destination that is only a
  heartbeat monitor and answers 404 is listed with a note, not an error.

The collectors do not talk to each other. Each holds what the machines sent
it, and `fleet status`, `fleet timeline` and `fleet evidence` on each show its
own view.

## What the collector checks

* **Heartbeats** must name an enrolled machine, or they are refused (403).
  They are stored exactly as sent and checked with the same rules as
  `megalodon heartbeat monitor`:

  | Rule | Severity | When |
  | --- | --- | --- |
  | `HEARTBEAT_SILENT` | CRITICAL | The machine sent no valid heartbeat for longer than `--max-gap` (default 900 s), or never sent one. A heartbeat dated more than 5 minutes ahead of the collector's clock does not count. |
  | `HEARTBEAT_FORGED` | CRITICAL | A heartbeat's signature does not match the machine's key. Kept and shown, and answered 401. |
  | `HEARTBEAT_REPLAYED` | HIGH | A heartbeat repeated or went back in sequence |
  | `HEARTBEAT_REPORTS_TAMPER` | HIGH | The machine's own tamper check reported findings |
  | `TAMPER_BASELINE_LOST` | HIGH | Its tamper baseline disappeared |
  | `SENSOR_STATE_CHANGED`, `HEARTBEAT_GAP` | MEDIUM | Its state digest changed, or heartbeats went missing |
  | `COMMAND_LOG_ROLLED_BACK` | CRITICAL | Its [command log](command-log.md) went back to an earlier line |
  | `COMMAND_LOG_LOST`, `COMMAND_LOG_RESTARTED` | HIGH, MEDIUM | Its command log stopped being reported, or started over with a new key |

  The full rules are in [tamper detection](tamper-detection.md). A signed
  heartbeat whose findings are not a list of findings reports only those
  that are. It no longer stops the status of every machine.
* **Alerts** must carry an enrolled machine's token, or they are refused (401).
  The machine is the one the token belongs to, whatever the alert's own
  `sensor` field says. That claim is kept as `claimed_sensor`, so a mismatch
  shows.
* **Bodies** over 64 KiB are refused, except at `/evidence`, which takes up to
  1 MiB. Each machine's heartbeats, alerts and timeline events are kept in two
  files of up to 8 MiB each: the current file and the previous one.
* **Evidence** arrives at `/evidence`: each machine's command log lines and
  evidence bundles, sent by `megalodon evidence push` and signed with its
  heartbeat key. The collector keeps the first copy of each. A line or bundle
  sent again with other content is reported as `SHIPPED_COMMANDS_REWRITTEN` or
  `SHIPPED_EVIDENCE_CHANGED`, and lines missing when later ones arrive as
  `SHIPPED_COMMANDS_GAP`. `megalodon fleet evidence` lists the copies and
  `--verify` checks them. See [evidence off the machine](evidence-shipping.md).

## The view

```bash
megalodon fleet status
```

This shows every enrolled machine:
- **its state:**
  - `ok`;
  - `attention`, for heartbeat findings or CRITICAL or HIGH alerts;
  - `silent`, when it is overdue;
- its last heartbeat and sequence number;
- its heartbeat findings;
- its alerts by severity over the last `--hours` (default 24), with the
  latest five.

It exits 1 when any machine is not `ok`, and `--alert` sends the heartbeat
findings through the collector's own alerts. Schedule it on the collector to
be told when a machine goes quiet.

With no machine enrolled, `status`, `timeline`, `evidence` and `advise` still
exit 0, and say so under `gaps`: nothing was looked at.

`fleet serve` also shows the same view on a **separate listener**,
`--view 127.0.0.1:8651` by default, which binds to loopback only:
- at `/status`, as JSON;
- at `/`, as a page that refreshes every minute and has no scripts.

A rule name in an alert that UTF-8 cannot carry, such as one holding a lone
surrogate, shows on the page as `\uNNNN`. It no longer stops the page for
every machine.

The receiving listener never shows the view. A proxy in front of it forwards
requests from loopback, and keeping the two apart means a proxy can only ever
reach the receiving side. The view answers only requests that name this
machine (`Host` a loopback address or `localhost`, with any port), so a web
page whose own name was pointed at `127.0.0.1` cannot read it from a browser
on the collector. `--view off` turns the view off. Reach it from elsewhere
through an SSH tunnel:

```bash
ssh -L 8651:127.0.0.1:8651 collector
```

`megalodon fleet remove NAME` stops accepting a machine. What it already sent
is kept.

## Incidents across machines

Each machine's [incident timeline](incident-timeline.md) can be sent to the
collector. The collector joins incidents on different machines when they share
something only an intruder's activity would, seen by two machines within a
day:
- **an address:** the same outside address, or one machine reaching another.
  A loopback address (`127.0.0.1`, `::1`) is each machine's own, so it never
  joins machines: behind a reverse proxy on each machine, every web request
  comes from `127.0.0.1`;
- **a domain name that is itself the finding:** one on your watchlist, or one
  spelled the way generated names are (`OUTBOUND_TO_WATCHLISTED_NAME` and
  `OUTBOUND_TO_GENERATED_NAME`). Case and a final dot do not matter. This
  joins machines that reached the same server at different addresses;
- **a dropped tool's place:** a program or file in `/tmp`, `/var/tmp`,
  `/dev/shm` or memory (`/memfd:`) at the same path. A program on one machine
  and a file on another at that path count as the same thing, and so does a
  deleted one.

Every incident on each machine that saw it in that day is joined, not only the
most recent one. An attacker moving between machines, or working through
several, then shows up as one fleet incident. `linked_by` lists what joined
it. Addresses are listed bare, and other links say what they are, such as
`name:c2.example` or `file:/tmp/.cache/kworker`.

Names a new program reaches, and paths and accounts every machine has (such as
`/usr/bin/curl`, `/etc/passwd` or `root`), never join machines. Neither do
ports, devices or services.

On each machine:

```bash
megalodon timeline push
```

On the collector:

```bash
megalodon fleet timeline
```

```bash
megalodon fleet timeline 7d41c0
```

```bash
megalodon fleet timeline --entity address:203.0.113.9
```

* **`timeline push`** sends the events this machine has not sent yet:
  findings, decisions, actions and undos. It also sends merges: when a later
  finding makes two of the machine's incidents one, the collector joins the
  two as well, including events it received before the merge. It sends them
  in batches to
  `/events` on the collector, at the heartbeat address with `/events` in place
  of `/heartbeat` (or `--url`). Each batch is signed with the machine's
  heartbeat key, so enrolling the machine is all it needs. The
  [scheduler](scheduling.md) runs it every five minutes. A heartbeat monitor
  that is not a fleet collector answers 404, and the push then sends nothing
  and does not fail. Records carry the time their pass or run began, and the
  response pass, enforcement and the live watches write them side by side, so
  one can be written after a later one was sent. The push keeps the identities
  of what it sent within an hour of the latest (in UTC, and no earlier than the
  start of year 1), and sends a record it finds there that it has not sent.
* **The collector checks each batch.** It must be:
  - from an enrolled machine (else 403);
  - signed with that machine's key (else 401, and nothing is kept);
  - newer than the last batch it accepted from it (a replay gets 409).

  Each event is kept once, even if a machine that lost its record of what it
  sent sends it again.
* **`fleet timeline`** lists the fleet's incidents of the last `--hours` (168
  by default), worst first. Each shows its machines and the addresses that
  joined them. With an ID, or the start of one, it tells that incident, every
  machine's events in one order. With `--entity`, it shows every incident that
  involved that entity. `--format text|json|html` and `--output FILE` (mode
  600) work as for `timeline show`.
  Text a machine sent that UTF-8 cannot carry, such as a name that is not
  UTF-8 or an incident ID that holds a lone surrogate, shows as `\xNN` or
  `\uNNNN` in text and HTML. It no longer stops the list or the view.
  Nor does a time that UTC cannot tell, such as year 1 at +05:00: that event
  is shown, and its time is left out, like one that does not parse.
* **The view also shows it:**
  - `/timeline` lists the incidents, as a page with no scripts;
  - `/timeline/ID` tells one;
  - `/timeline.json` gives the list as JSON.

  Like the rest of the view, these are on the loopback listener only.

## Advising the other machines

When one machine reports an attacker, the others often have no sign of it yet.
`megalodon fleet advise` turns that into a suggestion for you:

```bash
megalodon fleet advise             # exit 1 if there is anything to suggest
megalodon fleet advise --hours 72  # only sightings from the last 72 hours
```

For each indicator one machine saw at MEDIUM or worse — a public attacker
address, a watchlisted or generated-looking domain name, or a tool dropped in a
temporary folder — it lists the other enrolled machines that have no sign of it
yet, and the exact step you would run on each to watch it. For an address or a
name that is adding it to that machine's threat watchlist; for a dropped file it
is checking whether the file is there and scanning it.

**The collector still sends nothing to any machine, and blocks nothing.** The
output is advice for you; you run the step on each machine yourself, after
weighing it. A private, loopback, link-local, unique-local or shared-NAT (CGNAT)
address is never suggested: it is each machine's own, or it could belong to a
real person behind one carrier address. A shared address can belong to a real
person too, so every suggestion is yours to judge. The finding is
`FLEET_ATTACKER_SEEN_ELSEWHERE`; it is raised on the collector's own view and is
never written back into any machine's response-engine state.

## Your asset register

The collector knows which machines send heartbeats. It does not know which
machines *should*, who answers for each one, or which devices on your network
are on nobody's list. An asset register is that list, written by you:

```json
{
  "schema": "megalodon-asset-register-v1",
  "assets": [
    {"name": "web-1", "owner": "Ops team", "sensor": true, "addresses": ["192.168.1.10"]},
    {"name": "db-1", "owner": "Data team", "sensor": true, "machine": "database-1",
     "addresses": ["192.168.1.11"]},
    {"name": "printer", "owner": "Front desk", "role": "printer", "addresses": ["192.168.1.50"]}
  ]
}
```

* `name`: up to 64 letters, digits, `.`, `_` or `-`, unique.
* `owner`: who is asked when the asset raises an alert.
* `sensor`: true when a MEGALODON machine runs on it. `machine` is its
  fleet name when that differs from `name`, up to 253 characters as
  `fleet enroll` accepts.
* `addresses`: up to 16. An address belongs to one asset only.
* `role`: an optional note.

Check it against what is observed:

```bash
megalodon fleet assets assets.json
```

It reads the collector's folder and this machine's traffic store for the last
168 hours (`--hours`), and reports:

| Finding | Severity | Meaning |
| --- | --- | --- |
| `ASSET_SENSOR_SILENT` | high | The asset's sensor is enrolled but silent |
| `ASSET_NO_OWNER` | medium | Nobody is named for the asset |
| `ASSET_SENSOR_NOT_ENROLLED` | medium | A sensor is expected, but no machine of that name is enrolled, so nothing from it is checked |
| `MACHINE_UNREGISTERED` | medium | A machine sends heartbeats, but no asset claims it |
| `ADDRESS_UNREGISTERED` | low | An internal address (private, 100.64/10, ULA, link-local, or in [`threat_detection.internal_networks`](threat-detection.md#your-own-networks-outside-private-space)) is in stored traffic but on no asset; the 200 busiest are listed |
| `ASSET_NOT_OBSERVED` | info | None of the asset's addresses is in stored traffic for the window |

It also gives completeness figures: assets with an owner, expected sensors
that are live, and the share of internal addresses seen that belong to a
registered asset. It exits 1 on a high or medium finding.

What was not read is listed under `gaps` and never counted as clean. Without
the collector's folder, whether sensors report is unknown. Without the traffic
store (`--no-store`, or none yet), devices missing from the register are
unknown, not absent. An address seen here is one this machine's sensor
observed: devices on other network segments need a sensor that can see them.

To start a register, `megalodon fleet assets --draft` prints one built from
the enrolled machines and the internal addresses in stored traffic. Every
owner in it is empty, and the names are placeholders, for you to correct. A
register holds 5,000 assets; a draft that had to leave some out says so.
Nothing is changed or sent anywhere.

### Check it every hour

Save the register as `~/.config/megalodon/assets.json`, on the machine that
runs the collector, then add the job:

```bash
megalodon assets check
megalodon schedule install --yes --only assets
```

`assets check` makes the same comparison and keeps its result for
`megalodon report` and the HUD's Host checks panel. The job adds `--alert`,
which sends each new high or medium finding once to your
[alert destinations](off-machine-alerts.md): a silent sensor is sent when it
goes silent, not every hour after. Low findings are listed, not sent. Two
things are left out of the findings so they do not repeat every hour:
machines that were only quiet (`not_observed`) and assets with no address
(`notes`).

The job is optional. Until the file exists, `schedule plan` lists it as
skipped and the report does not mention it. With `sudo`, the register,
collector folder and settings are root's, under `/root`.

## Limits

* **Collectors are not replicated.** With one collector, if it is down,
  heartbeats are missed and show as gaps later. A second collector
  ([above](#a-second-collector)) keeps its own copy. Collectors never
  merge or compare what they hold: compare `fleet status` on each. Alerts
  the machines could not deliver are retried by each machine's own alert
  queue, within its limits. Heartbeats are not retried, so a collector that
  was down shows the gap.
* **Alert content is what each machine chose to send.** The destination's
  `detail` setting decides whether addresses and messages are included.
* **No user accounts.** The view is shown to the collector machine itself and
  to nobody else. Anyone who can log in there can see it.
* **Joined by addresses, finding names and dropped tools only.** Only these
  join machines, as described above. An ordinary path or account name on two
  machines is not taken to be the same thing, and neither is a USB device: one
  without a serial number is named by its model, which identical devices
  share. A tool dropped at a different path on each machine is not joined by
  its path. File contents are not compared.
* **Timelines are only as recent as the last push.** With the scheduler, that
  is at most five minutes old. The collector keeps about 16 MiB of events per
  machine: the current file and the one before it.
