# Export findings to your own SIEM

`megalodon siem export FILE` writes stored findings as one new local file, one
JSON record on each line, with the field names of
[Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) 9.5.0 or
[OCSF](https://schema.ocsf.io/) 1.9.0. Nothing is sent: you load the file
yourself.

```bash
megalodon siem export ~/findings.ecs.jsonl --format ecs
megalodon siem export ~/findings.ocsf.jsonl --format ocsf --limit 10000
```

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/siem-export-narrow.svg">
  <img src="../assets/docs/features/siem-export.svg" alt="Stored findings go into one new private file. Nothing is sent. You load the file into your own tool." width="1200">
</picture>

*How the export works at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc). No SIEM product was tried.*

## What a record holds

The time, rule, severity and message of the finding, its two addresses, the
event's ports, protocol and byte count, and the record numbers in this
machine's database. What neither standard has a name for is under `megalodon`
in ECS and `unmapped` in OCSF.

- A finding is an `alert` in ECS. In OCSF it is a *Network Activity* record
  with the activity *Other*, because MEGALODON stores a finding with the event
  it came from.
- `DNS` is written as the application's protocol. The database does not say
  whether UDP or TCP carried it, so no transport is given.
- `event.ingested` is when the import or capture ended. The database holds no
  arrival time for each event.
- `completeness` is `partial` when the import or capture did not run to its end.

## What is left out, and counted

The summary printed after the write says how many findings are stored, how many
were written, and why the rest were not:

| Count | Means |
| --- | --- |
| `older_than_the_limit` | Not read. The findings stored last come first; `--limit` goes up to 10,000 |
| `sample` | From the bundled sample, so synthetic. `--include-sample` writes them, with `source_kind` set to `sample` |
| `no_record_of_the_run` | The database does not say which import or capture the event came from |
| `damaged` | A stored value is not one MEGALODON writes |

A finding's measurements and other evidence are in neither format. Packet
contents are never stored, so they cannot be in the file. **Addresses are
written as they are, internal ones too**, so treat the file as you treat the
database. For sharing with another organisation, use
[MISP export](misp-export.md), which leaves internal addresses out.

The file is new and only you can read it. An existing file is never replaced.

## How this was checked

| Format | Result |
| --- | --- |
| ECS 9.5.0 | 20 synthetic findings were loaded into Elasticsearch 9.2.3 with Elastic's own ECS 9.5.0 field templates, set to refuse any other field. All 20 were accepted, and a search by address range found them. On December 29, 2026, in a container |
| OCSF 1.9.0 | **Schema-checked only.** Each record is checked against the published class and object definitions. No other program has read one |

[`test_siem_command.py`](../tests/test_siem_command.py) repeats the checks
against the published definitions. No SIEM product's alert rules, dashboards or
import wizards were tried.
