# Export findings to your own MISP

`megalodon misp export FILE` writes the newest stored findings as one MISP
event in MISP's core JSON format. It only writes a new local file. Nothing is
sent anywhere: you import the file into your own MISP instance with
**Events → Import from… → MISP JSON**, or with the MISP API.

```bash
megalodon misp export ~/megalodon-findings.json             # newest 200 findings, TLP:AMBER
megalodon misp export lab.json --exercise --tlp green        # lab or replayed data
megalodon misp export all.json --limit 2000 --include-internal
```

## What the event holds

- One attribute for each distinct **public** address (`ip-src` or `ip-dst`)
  and for each **domain** a rule recorded (a DGA, OAST or watchlist name).
  Each attribute has the first and last time it was seen and, in its comment,
  the rules and severities that named it, such as
  `MEGALODON finding, unverified: PORT_SCAN (MEDIUM), SLOW_SCAN (LOW)`.
- `to_ids` is **false** on every attribute. A MEGALODON finding is
  unverified, so nothing in the file is offered to MISP's IDS exports or to
  blocklists. Change that in MISP only after your own review.
- Event tags from MISP's own taxonomies (CC0): `tlp:amber` by default
  (`--tlp clear|green|amber|amber+strict|red`), and `exercise:generic` for
  synthetic data. Findings from the bundled **sample** source always make the
  event an exercise; `--exercise` marks lab or replayed data the same way, so
  it is never mistaken for a real incident.
- The event is unpublished, shared with *your organisation only*, analysis
  *Initial*, and its threat level follows the highest finding severity
  (critical and high → High, medium → Medium, low → Low).

## What stays out

Private, loopback, link-local and other non-public addresses (unless
`--include-internal`), finding messages, measurements and other evidence
details, payloads, and this machine's names. The JSON summary printed after
the write counts findings read and used, rows skipped as invalid, internal
addresses left out and attributes over the 2,000 limit.
An IPv6 address that stands for an IPv4 host (`::ffff:a.b.c.d`, or
`64:ff9b::a.b.c.d` on a NAT64 network) is judged, and written, as that host.

## Report feed matches back as sightings

When traffic matches an indicator that came from a threat feed (an
`IOC_MATCH` finding labelled `feed:<name>`), the feed's owner only learns the
indicator is still live if someone reports a sighting back.
`megalodon misp sightings FILE` writes the newest of those matches as one
new local file. Each entry under `requests` is one body that MISP's
`/sightings/add` API takes as it is. That API reads one request per call,
and `timestamp` keeps the time of the match; without it, MISP would record
the sighting as seen now:

```json
{"requests": [{"value": "203.0.113.66", "timestamp": "1797710400", "type": "0", "source": "MEGALODON"}]}
```

After reading the file, post each entry to your own MISP:

```bash
jq -c '.requests[]' feed-sightings.json | while read -r body; do
  curl -sS -H "Authorization: $MISP_KEY" -H 'Accept: application/json' -H 'Content-Type: application/json' \
       -d "$body" https://misp.example.internal/sightings/add
done
```

```bash
megalodon misp sightings ~/feed-sightings.json              # newest 500 IOC_MATCH findings
megalodon misp sightings lab.json --include-watchlist --source lab-1
```

Each sighting carries the indicator as the feed wrote it (an address, a
network or a domain; for a `flow:` indicator, its address), so MISP attaches
it to the attribute that holds that value, with the time of the match and type 0 ("seen"). Matches on your own
watchlist stay out unless `--include-watchlist`. Sample-source findings,
non-public indicators and everything else about the match (your addresses,
the direction, messages) stay out too. Nothing is sent: post the entries to
your own MISP with PyMISP or `curl`, after reading them. The summary counts
sightings per feed and what was left out. Module: `megalodon/misp_sightings.py`.

## Practise with a synthetic exercise

MISP's [Synthetic Exercise World](https://github.com/MISP/Synthetic-Exercise-World-Format)
(CC BY 4.0) describes the fictional planet Nacre, with countries, companies
and threat actors that do not exist, so teams can practise without naming
real victims. Its NACRE-02 exercise shares a flow indicator and a replay of
observations, including near misses that differ only by port, address or
protocol. A copy of the event and the replay is in
`tests/fixtures/nacre-02/`, with its attribution, and
`tests/test_nacre_exercise.py` runs MEGALODON through the exercise:

- as shared, the event offers nothing for detection (`to_ids` is false);
- once a partner stages FLOW01 for detection, the feed reader turns the
  `ip-port` object into one `flow:` indicator, and only R03 alerts, which is
  the facilitator's expected result. A bare address would also have alerted
  on R04 and R06;
- after the correction retires FLOW01, R07 no longer alerts;
- `misp share-check` holds the event back (no TLP, documentation addresses),
  and a sighting of a documentation address is left out as non-public.

## Check an event before you share it

Your own MISP may later push an event to partners or a sharing group.
`megalodon misp share-check FILE` reads any MISP event JSON file, yours or
one edited in MISP and exported again, and says whether it is fit to pass
on. It changes nothing and sends nothing.

```bash
megalodon misp share-check ~/megalodon-findings.json         # exit 0: fit to share, 1: not, 2: unreadable
megalodon misp share-check lab.json --allow-exercise         # sharing with exercise partners
megalodon misp share-check event.json --rules share-rules.json
```

It refuses an event when:

- it has **no TLP tag**, or a TLP the rules do not allow. By default
  `tlp:red` ("do not pass on") and `tlp:amber+strict` ("this organisation
  only") are refused; attributes with their own TLP tag are checked too;
- it is tagged **`exercise:*`**, unless `--allow-exercise`: lab data passed to
  a partner would read as real activity;
- an address attribute (`ip-src`, `ip-dst`, `ip-src|port`, `ip-dst|port`,
  `domain|ip`), in the event or in an object, holds a **private, loopback,
  link-local, shared (100.64.0.0/10) or other non-public address**, which
  describes your own network;
- it carries a tag, attribute type, attribute category or distribution level
  the rules file blocks.

The rules file is a JSON object with any of these lists:

```json
{
  "allowed_tlp": ["clear", "green"],
  "blocked_tags": ["customer:*", "internal"],
  "blocked_attribute_types": ["email-src", "email-dst"],
  "blocked_attribute_categories": ["Person"],
  "blocked_distribution_levels": ["0"]
}
```

`*` at the end of a blocked tag matches every tag that starts that way.
The report names each refused attribute by uuid, type and reason, never by
value, so it can go into a ticket. It counts every refusal and lists the
first 50 of them. Notes say when MISP itself would hold the event back
anyway (distribution *your organisation only*, or unpublished).

The idea comes from MISP's misp-guard, which filters what one MISP instance
pushes to another; no misp-guard code is used. Module:
`megalodon/misp_share_guard.py`.

## File safety

The file is created new with mode 0600 in a directory you own; an existing
file is never replaced (exit 2: *already exists*). The store is opened
read-only and reads the same columns the HUD's traffic view already reads.
The writer is the same one the SIEM export uses
([external exchange contract](external-exchange-contract.md)).

The format and tag choice come from MISP's event format and its Dec 2026
`exercise` taxonomy update; no MISP code is used. Module:
`megalodon/misp_export.py`.
