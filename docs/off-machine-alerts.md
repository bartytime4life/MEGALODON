# Off-machine alerts

MEGALODON can forward new findings to a phone, a chat channel or a SIEM, so an
alert still reaches you when the monitored computer is the one under attack. It
can also show them as [desktop pop-ups](#desktop-pop-ups) on this computer.
This is **off by default**. It applies to `megalodon run` and to the HUD's
managed capture.

## Configure

Add an `[alerts]` table and one or more destinations to the settings file used
by `megalodon run --config` or the HUD (usually
`~/.config/megalodon/settings.toml`):

```toml
[alerts]
enabled = true
min_severity = "HIGH"        # LOW, MEDIUM, HIGH or CRITICAL
detail = "standard"          # minimal, standard or full (see below)
sensor_name = "home-gateway" # default: this computer's host name
max_per_minute = 10          # per destination, 1-120

[[alerts.destination]]
name = "phone"
kind = "webhook"
format = "ntfy"              # json, slack, discord or ntfy
url_file = "~/.config/megalodon/alerts/ntfy.url"
# token_file = "~/.config/megalodon/alerts/ntfy.token"   # sent as Authorization: Bearer

[[alerts.destination]]
name = "siem"
kind = "syslog"
host = "192.168.1.20"
port = 514
protocol = "udp"             # udp or tcp
facility = "local0"
```

A syslog `host` is a host name, an IPv4 address or an IPv6 address written
without brackets, such as `2001:db8::5` or `fe80::1%eth0`.

Webhook URLs usually contain a secret (a Slack or Discord token, an ntfy topic),
so they are never written in the settings file. Put each URL on one line in its
own file, readable only by you:

```bash
install -m 600 /dev/null ~/.config/megalodon/alerts/ntfy.url
```

```bash
echo 'https://ntfy.sh/your-private-topic' > ~/.config/megalodon/alerts/ntfy.url
```

Then send a labeled test alert to every destination:

```bash
megalodon alerts test --config ~/.config/megalodon/settings.toml
```

It prints each destination's result and exits 1 if any did not accept the
test. The test is a synthetic `LOW` notice that says no finding occurred.

### Formats

| `format` | Sends | Works with |
| --- | --- | --- |
| `json` | the `megalodon-alert-v1` record below | your own receiver, n8n, Home Assistant, SOAR intake |
| `slack` | `{"text": …}` with `<`, `>` and `&` escaped | Slack, Mattermost, Rocket.Chat incoming webhooks |
| `discord` | `{"content": …}` with all mentions disabled | Discord channel webhooks |
| `ntfy` | plain-text body; `Title`, `Priority` and `Tags` headers | ntfy.sh or a self-hosted ntfy (phone push) |

Syslog messages are RFC 5424 with structured data under
`megalodon@32473`, which uses the documentation example enterprise number
(RFC 5612). TCP uses RFC 6587 octet counting. The syslog priority follows the
finding: CRITICAL is `crit`, HIGH `err`, MEDIUM `warning` and LOW `notice`.

### What leaves the machine

| `detail` | Fields |
| --- | --- |
| `minimal` | sensor name, rule, severity, detection time, ATT&CK techniques, the rule's fixed summary |
| `standard` (default) | the above plus the source and destination addresses |
| `full` | the above plus the finding message, which can name a domain, server name or port |

Raw packets, payloads, stored evidence, file contents and the HUD's address
book are never sent. An alert carries `suppressed_before` when earlier findings
were held back by the rate limit, a full queue or a failed delivery. An
[evidence collection](evidence-collection.md) notice carries `digest`, the
bundle's manifest SHA-256, at every detail level and in every format.

A file name in the message need not be UTF-8. Each byte of it that is not
UTF-8 is written as `\xNN`, so every format can send the alert.

### Desktop pop-ups

A `desktop` destination shows each finding as a pop-up on this computer's desktop, through
`/usr/bin/notify-send` (Debian and Ubuntu package `libnotify-bin`). Nothing leaves the machine. The scheduled jobs
(`schedule install`) given `--alert` use it as they use the other kinds:

```toml
[alerts]
enabled = true

[[alerts.destination]]
name = "screen"
kind = "desktop"
user = "alice"      # needed in root's settings: whose desktop shows it
```

* **What it shows.** The rule, its severity and the sensor's name, for example "MEGALODON HIGH NEW_LISTENER" and
  "A new HIGH finding on devil. Open MEGALODON (the HUD, or timeline list) to review it." It never shows the
  finding's message, addresses or other text: anyone at the screen can read a pop-up, and the desktop may keep it
  in its notification history. Rule names and sensor names that are not plain labels are replaced, so a finding
  cannot write its own text on the screen. `CRITICAL` findings are shown as critical, which many desktops keep on
  screen until dismissed.
* **Whose desktop.** In a user's own settings, their own session; `user` may be left out or must be their own name.
  Root's jobs have no desktop session, so root's settings (`/root/.config/megalodon/settings.toml`) must name the
  user. The helper then runs as that user, with their group only and none of root's, with a fixed environment
  pointing at their own session bus (`/run/user/<uid>/bus`). It is never run as root, and never on a bus another
  account owns.
* **Not logged in.** A finding while the user has no session (logged out, or not logged in since boot) is a failed
  delivery: retried as above, counted, and written to the job's journal. The finding itself is saved as always.
* **Refused at startup.** A desktop destination without the helper, off Linux, as root without `user`, naming root
  or an unknown user, or naming someone else when not run as root, is refused as the job starts, and
  `schedule plan` and `install` say so before installing. It takes only `name`, `kind` and `user`.

`alerts test` shows a pop-up titled "MEGALODON alert test" that says no finding occurred. Run it as the user whose
settings you are testing; for root's, `sudo megalodon alerts test` while that user is logged in.

## How delivery works

* **After saving, never before.** A finding is forwarded only after its audit
  bundle has been saved. A finding whose save fails is never sent, and a
  failed alert never changes or removes the saved finding.
* **Never in the way.** Each destination has its own background thread and a
  queue of at most 256 findings. Packet processing never waits for the
  network, and a dead SIEM does not hold back a phone push.
* **Bounded.** Each destination has a token-bucket rate limit
  (`max_per_minute`, with a burst of the same size). A delivery gets three
  attempts, 0, 2 and 8 seconds apart, each with a 5-second timeout. Findings
  beyond the limits are counted, not queued forever.
* **A flood cannot use up the alert that matters.** Of `max_per_minute`, a
  quarter is left for CRITICAL findings and half for HIGH and CRITICAL ones
  together, rounded down: at the default of 10, a burst sends at most 5 MEDIUM
  or 8 HIGH, and CRITICAL can use all 10. Below 4 a minute nothing is kept for
  CRITICAL alone. A full queue gives up its oldest least severe finding first.
* **Webhook acceptance uses the status.** A 2xx HTTP response counts as
  accepted, and the response is closed without waiting for its unused body.
  A delayed body cannot turn that acceptance into a timeout and unnecessary
  retries. Error statuses and redirects still count as failures.
* **A scheduled check knows whether you were told.** `megalodon <name> check --alert`
  waits up to 30 seconds for its alert. If no destination accepted it, the check
  says so, exits 2 and leaves its findings new, so the next run sends them again:
  a receiver that was down hears of them once it is back. One destination
  accepting is enough. The one that missed the alert is named in the journal and
  is not sent it again.
* **Commands that keep running send again.** `megalodon run`, the HUD's capture
  and the always-running watches hold a finding a destination did not accept, in
  memory, and send it again: after a minute, then at growing intervals of up to
  five, and at once when that destination accepts another. Each destination
  holds at most 256, for a day. Half the rate limit stays free for new findings.
  Those given up are counted in `suppressed_before`.
* **Short runs still deliver.** When `megalodon run` exits, it waits up to
  10 seconds for queued alerts.
* **HTTPS only.** Webhooks must use `https://`. Plain `http://` is accepted only
  for a literal loopback or private address, such as a self-hosted ntfy on your
  LAN, and never for a link-local one. An IPv4-mapped address such as
  `[::ffff:192.168.1.5]` follows the rule for the IPv4 address, and
  a 6to4 or Teredo address is refused, as it crosses the internet. URLs with
  `user:password@` are refused. A redirect counts as a failure, so a secret URL
  is never forwarded to another host.
* **Secrets stay put.** URL and token files must be regular, single-line,
  owned by you and mode 600. Links, FIFOs and shared files are refused. Logs
  and `alerts test` report only the destination name and the error type,
  never the URL or token.
* **Refused at startup.** If a configured secret file is missing or unsafe,
  `megalodon run` and the HUD capture refuse to start rather than run without
  the alerts you expect.

## Is anything arriving?

Settings say where alerts should go. They do not say that alerts arrive: a
deleted webhook, a changed token or a closed port refuses every one. Each
attempt's outcome is therefore kept in
`~/.local/state/megalodon/alert-delivery.json` (mode 600), and `megalodon
report` says when a destination refuses what it is sent. After you fix it,
`megalodon alerts test` clears the report as soon as the destination accepts
the test.

The file holds each destination's name and kind, when it last accepted and
refused an attempt, how many it refused in a row, and the error type. It never
holds alert text, an address, a URL or a token. Each account has its own, so
root's scheduled checks show in root's report.

"Accepted" is the destination's own reply. It does not show that anyone read
the alert. Syslog over UDP has no reply, so its alerts are only ever "sent".

## Requests from an assistant

A [guardian request](guardian.md#hear-about-a-request) that waits for your
answer uses the same destinations, through its own scheduled job. It is not a
finding, so `min_severity` does not apply. The notice gives the number of
requests and the time they expire, never what they target. A destination that
did not accept it is tried again every minute. Syslog over UDP cannot report a
failure, so a lost message there is not repeated.

## Limits

* Delivery is best effort and in memory. Queued alerts are lost if the process
  is killed, and there is no delivery receipt or acknowledgement. The local
  store remains the record. Review findings in the HUD.
* A finding held to be sent again is lost if the command stops or restarts
  first. When it ends normally, its journal says how many. A clock step or lost clock synchronization
  is sent by one check only, as each clock check measures from the one before.
* This notifier is separate from the draft
  [alert lifecycle contract](alert-lifecycle-contract.md). It has no
  acknowledgement, assignment or durable outbox, and it changes nothing that
  contract describes.
* Syslog over UDP can be lost or spoofed on the network, and there is no TLS
  syslog. Use TCP to a collector on a trusted network.
* An alert is a notice to look, not evidence of compromise and not authority
  to act. Rule severities are uncalibrated review signals (see
  [threat detection](threat-detection.md)).
* A destination provider (Slack, Discord, ntfy.sh) receives whatever `detail`
  you choose. Use `minimal` or a self-hosted receiver if that matters.
