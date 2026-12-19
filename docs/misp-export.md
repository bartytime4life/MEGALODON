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

## File safety

The file is created new with mode 0600 in a directory you own; an existing
file is never replaced (exit 2: *already exists*). The store is opened
read-only and reads the same columns the HUD's traffic view already reads.
The writer is the same one the SIEM export uses
([external exchange contract](external-exchange-contract.md)).

The format and tag choice come from MISP's event format and its Dec 2026
`exercise` taxonomy update; no MISP code is used. Module:
`megalodon/misp_export.py`.
