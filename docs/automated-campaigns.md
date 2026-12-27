# Automated attack campaigns

A person at a keyboard tries a few things and waits on each one. An attack tool, or an AI agent driving one, tries
many kinds of attack against many targets within minutes, and moves to the next as soon as one fails. Each attempt
is already a finding of its own: a port scan, password guesses, a decoy touched, a sweep of the network, a login from
a new place. What no single finding shows is how many *different* ones came from the same address, how fast, and
through how many sensors.

The [response engine](response-engine.md) sees the findings of every sensor, so it is where this is measured. For
each address it keeps the last `window_seconds` of what was reported about it, and raises `AUTOMATED_CAMPAIGN` when:

* there were at least `min_attempts` **different** attempts, one rule against one target each. Repeats of the same
  attempt are not counted, since each sensor already holds those back; and
* they were of at least `min_kinds` different kinds (rules).

It is **CRITICAL** when the attempts span `broad_kinds` kinds or more, or were seen by two sensors or more (the network
and the login records, for example): breadth no single scanner produces. Otherwise it is HIGH.

Distinct-attempt counts and sensor coverage are measured separately. If two sensors report the same rule against
the same target, it remains one attempt and both sensor labels appear in the qualifying window. Seven distinct
attempts plus a second observation still fall below the default threshold of eight. Eight distinct attempts seen
through two sensor labels satisfy the existing two-sensor severity rule; a second sensor can therefore raise HIGH
to CRITICAL during the cooldown without adding another distinct attack. Observations outside that window do not
contribute sensor coverage. Labels describe reported coverage; different labels alone do not establish independent
collection or authentic evidence, and a campaign remains a derived finding rather than independent corroboration.

**Why pace and breadth, from the public record** (checked December 15, 2026). Anthropic reported on November 13,
2025 that a state-sponsored group used an AI agent for 80 to 90 percent of an intrusion campaign against about thirty
organizations, with people stepping in at only four to six decision points per campaign, and that the agent made
"thousands of requests, often multiple per second"
([Anthropic, November 13, 2025](https://www.anthropic.com/news/disrupting-AI-espionage)). Pace that no person keeps
up, across many kinds of attempt, is what this rule counts. The same report notes the agent sometimes claimed
credentials or secrets that were not real, which is why its claims are not taken as findings here: only what a
sensor saw is counted.

When a followed [agent lure](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work) (`LURE_FOLLOWED`) from the same
address is among the attempts, the campaign is CRITICAL and its summary ends "It followed an agent lure: an AI agent
is driving it." That is evidence, not pace alone: the address read a note written for automated agents and acted on
it. A campaign already raised, HIGH or CRITICAL, is raised again once it follows a lure.

A used [plain lure](host-tripwires.md#plain-lures-for-agents-that-take-what-they-read-as-data) (`LURE_USED`) is
counted as an attempt like any other, seen by the login records or the web log. It states its account and page as
facts, which a person would use too, so it does not make a campaign say an AI agent is driving it.

Attempts are placed by when they happened, not when a pass read them, so findings read late, or across several
passes, are counted the same. Every window that holds a new attempt is looked at, not only the latest: a backlog
read at once can hold a campaign that ended before its newest finding. When several qualify, the most severe is
raised, of those one that followed a lure, and of equals the latest.

A finding is counted against the address it says the activity came from: the source of a finding piped in, or the
one address a finding names. A finding that names several addresses and no source is not counted, so an address
under attack is never taken for the attacker. This machine's own addresses, its gateways and its DNS servers are
never followed: a gateway stands for everyone behind it, and none of them may be blocked.

### Spread over one network

An attacker can rotate through the addresses of one cloud range or provider block, each staying below the thresholds.
So each network (a /24, or an IPv6 /64) is judged the same way as an address, over its addresses' findings together,
when at least `min_addresses` of them (three by default) took part. A different attempt is still one rule against one
target: the same attempt made from many addresses counts once. The campaign is about the network, for example:

```
203.0.113.0/24: 4 addresses, 9 different attacks of 3 kinds in 64 s (8.4 a minute), seen by network; ...
```

It names the addresses that took part, never the network, so the `automated-campaign` playbook would block those
addresses (up to eight), not their neighbours. An address that is a campaign on its own is raised as well, by itself.

Unknown, malformed, timezone-naive and future event times are not accumulated;
reading a finding cannot supply its missing event time. On the first pass of
this event-time admission version, earlier address/network accumulators start
fresh because their inferred timestamps cannot be reconstructed. This resets
only the rolling measurement cache, not saved findings, decisions or incident
history. Subsequent passes retain their qualified accumulation normally.
An event time of any year is kept so that it reads back: one before
year 1000, as a finding piped in can carry, is old and counts in no
window with today's attempts, but it no longer stops the pass.

## What you see

The campaign is a finding of its own, about the attacker's address. It joins the incident of the findings it was
made from, so:

* **`megalodon report`** lists the incident first among those that need you, with what it means in plain words. It
  adds a warning when a login was part of the same incident, since the attacker may have got in;
* **`megalodon timeline show INCIDENT`** lists each attempt in order, then the campaign. Its summary reads, for example:

  ```
  203.0.114.9: 9 different attacks of 4 kinds in 96 s (5.6 a minute), seen by logins, network; next kind after
  8 s (median): BRUTE_FORCE, DECOY_TOUCH, HOST_SWEEP, PORT_SCAN. Machine speed: an attack tool or an AI agent,
  not a person.
  ```

  "Next kind after" is how soon a different kind of attack followed the one before. An agent moves on in seconds.

## What is done

The default `automated-campaign` playbook would collect evidence, block the address for 60 minutes and notify you.
As with every playbook, the response engine only records this. [Enforcement](enforcement.md) carries it out only if
you list `automated-campaign` in its policy, and every block can be undone with `megalodon enforce undo ID`.

Port scans, fast or [slow](threat-detection.md#slow-port-scans), host sweeps, beaconing and generated domain names
are always MEDIUM, so on their own they are alerted and not acted on. Many of them from one address, of several kinds, within minutes, are a campaign, and that is HIGH.

A campaign finding is not a second, independent source. It is made from the findings it counts, so it never
corroborates a playbook that waits for one (`require_corroboration`).

## Settings

In the response policy (`megalodon respond init` writes them out):

```toml
[response.campaign]
enabled = true
window_seconds = 600      # 60 to 86400
min_attempts = 8          # 2 to 256: different attempts within the window
min_kinds = 3             # 2 to 100: different kinds of attack among them
broad_kinds = 5           # 2 to 100, at least min_kinds: CRITICAL from this many kinds
cooldown_minutes = 30     # 1 to 1440: before the same address is raised again
ignore_addresses = []     # your own scanners and test machines: addresses or networks
networks = true           # also judge each network over its addresses together
min_addresses = 3         # 2 to 64: addresses of one network that must take part
network_prefix_v4 = 24    # 8 to 32: the size of an IPv4 network
network_prefix_v6 = 64    # 16 to 128: the size of an IPv6 network
```

**A slow agent needs a longer window.** An LLM-driven agent on a local model thinks between steps: ARTEX's own
measured runs on a 27B local model took 2 to 6 hours. `megalodon-evaluate adversary-replay` spreads 15 findings of 5
kinds over such runs and shows which windows raise a campaign:

| Run | Between findings | 600 s (default) | 3,600 s | 21,600 s |
| --- | ---: | --- | --- | --- |
| 15 minutes | 1 min | CRITICAL at 7 min | CRITICAL at 7 min | CRITICAL at 7 min |
| 2 hours | 8 min | nothing | CRITICAL at 56 min | CRITICAL at 56 min |
| 6 hours | 24 min | nothing | nothing | CRITICAL at 2 h 48 min |

The spacing is an assumption, not a capture. Where the machine is not routinely scanned by strangers (a home network,
a lab), `window_seconds = 21600` catches a run paced like this; on a server open to the internet, background scanning
from shared addresses makes a long window raise more campaigns that are not one actor.

An address is raised again within `cooldown_minutes` only if its campaign becomes CRITICAL, or first follows a lure.
A policy without the
table uses these values. A policy written before this table existed also needs the `automated-campaign` playbook
added before campaigns are decided. Until then they are still recorded, and reach the timeline and the report.

The engine follows up to 512 addresses and 256 networks. For each, it retains at most 256 observation rows from up
to a day before its newest. One latest row per distinct rule/target takes priority, then the latest witnesses of
other participating addresses, then other sensor labels, then earlier observations. Duplicate sensor reports never
displace a distinct attempt, and additional labels for one address never displace another address's latest witness.

Within those bounds, each rule/target's observation times are thinned separately for each sensor and participating
address. A middle observation is removed only when surrounding observations from that same timeline cover every
window it could contribute to. Each timeline keeps at most 16 times, the latest. Retention preserves sensor coverage
when the row and timeline caps do not bind; hitting a cap can discard older coverage, which is not reconstructed
or treated as complete. Existing saved row shapes remain readable, but an accumulator without the event-time
admission marker starts fresh as described above; source observations already
discarded by an older version cannot be recovered. An address with nothing new for a day is forgotten.

## Limits

* **It measures pace and breadth, not who is typing.** An AI agent, an attack framework and a scripted scanner are
  all automated, and are answered the same way. The detector does not claim to tell them apart. What does is an
  [agent lure](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work): a note only something that reads and
  acts on text follows. A followed lure (`LURE_FOLLOWED`) from the same address joins the campaign's incident.
* **A scanner you run yourself is a campaign too,** unless its address or network is in `ignore_addresses`, or in
  the network detector's allow list, whose findings never reach the response engine.
* **It sees what the sensors report.** It counts the network detections, failed logins and password spraying from
  the auth log (with `auth_log` set), slow and mail password guessing (with `mail_log` set for mail), and the findings of the host checks that name an address, such as logins.
  Suricata's alerts are not counted: they are stored as external evidence that this project has qualified on
  fixtures only, not on a deployed sensor, and so never drive a response. The web server's access log (`web_log`) is
  read for a lure's page and, with `web_scan`, for one address asking for many pages that are not there
  ([`WEB_PATH_SCAN`](host-tripwires.md#web-log-review-web-review)): each counts, as a sensor of its own. So does
  a known attack in an address asked for ([`WEB_ATTACK_SENT`](host-tripwires.md#attacks-in-the-address)), being refused at many pages (`WEB_REFUSAL_RUN`), many refused
  sign-ins ([`WEB_LOGIN_GUESSING`](host-tripwires.md#guessed-passwords)) and asking for a trap address you named
  ([`WEB_TRIPWIRE`](host-tripwires.md#trap-addresses-you-choose)), and a flood or many unfinished requests from one
  address, or a script asked for in an upload folder. What many networks did together names no address, and does not count. Attacks sent in a form or a header count only as far as the network rules see them.
* **One network at a time.** A campaign spread over addresses of one network is joined into one; one spread over
  unrelated networks (residential proxies, a botnet) is not, since a public server sees background scans from
  thousands of unrelated addresses, and joining them all would raise a campaign every day. A busy shared range
  (a large cloud provider's /24) can hold unrelated attackers, who would be joined: `min_addresses`,
  `network_prefix_v4` and `ignore_addresses` narrow it, and `networks = false` turns it off.
