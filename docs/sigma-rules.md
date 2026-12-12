# Sigma rules (offline subset)

`megalodon sigma` reads [Sigma](https://sigmahq.io) rules and checks them
against saved packet metadata. It supports a small, closed subset: DNS query
rules and network-connection rules whose fields map onto metadata MEGALODON
already records. Everything else is refused with a named reason, never
approximated, so a rule either means here what it means in Sigma or is not used.

A match is a reason to look at the traffic. It is not a detection: an imported
rule creates no finding, alert, containment plan or response, and the output
carries `detection_authority: false` and `action_authority: none`. Nothing is
fetched, run or written.

## Commands

```sh
# Which rules fit the subset, and why the others do not (exit 1 if any is refused).
megalodon sigma check rules/*.yml

# Turn a saved capture into packet-event JSONL, then list what one rule matches.
python -m megalodon.offline.events --input-root /srv/captures --input day.pcapng --dns-names > events.jsonl
megalodon sigma match --rule rules/bad-domain.yml --events events.jsonl
```

`check` takes at most 64 rule files. `match` reads packet-event JSONL from a
file or from standard input (`-`) through the same bounded reader as
`megalodon run --source jsonl`. It counts every match and lists the first 64.
DNS rules need the capture read with `--dns-names`; without it, events carry no
query name and DNS rules match nothing.

## Supported subset

| Category (`logsource.category`) | Sigma field | Matched against | Modifiers |
| --- | --- | --- | --- |
| `dns` | `query` | DNS query name, case-insensitive. A trailing dot (the DNS root) is ignored in the name and in equals and `endswith` values; in `startswith` and `contains` values it is kept as a label boundary, so `evil.` does not match `evilnot.example`; the end of the name is a boundary too, so `evil.example.` matches `c2.evil.example` | none (equals), `contains`, `startswith`, `endswith` |
| `network_connection` | `DestinationIp` | Destination address. An IPv4-mapped IPv6 address or mapped range (prefix 96 or longer) in a rule is read as IPv4, and a peer is compared both as observed and in IPv4 form, so `::/0` still contains a mapped peer | none (equals), `cidr` |
| `network_connection` | `DestinationPort` | Destination port | none |
| `network_connection` | `Protocol` | `tcp` or `udp`, case-insensitive | none |

- A selection is a mapping of fields: every field must match (AND), and a
  field's list of values matches if any value does (OR).
- The condition uses selection names with `and`, `or`, `not` and parentheses.
- `logsource.product` and `service` may be given but do not change matching.
- Rule metadata (`id`, `status`, `level`, `tags`, `references` and the other
  documented attributes) is accepted. `level` must be one of informational,
  low, medium, high or critical.

## Refused, with the reason named

| Code | Examples |
| --- | --- |
| `LOGSOURCE_UNSUPPORTED` | Any other category, such as `process_creation` or `firewall` |
| `FIELD_UNSUPPORTED` | `Image`, `Initiated`, `SourceIp`, `DestinationHostname`, `QueryName` |
| `MODIFIER_UNSUPPORTED` | `re`, `base64`, `windash`, `all`, chained modifiers, an empty modifier (`query\|`), `cidr` outside `DestinationIp` |
| `VALUE_UNSUPPORTED` | Wildcards (`*`, `?`) or escapes, nulls, booleans, ports outside 0–65535, a `query` value that is not ASCII, a CIDR with host bits, other protocols, over 256 values |
| `SELECTION_UNSUPPORTED` | List-form selections, keyword lists, names that are not plain identifiers, over 16 selections or 8 fields |
| `CONDITION_UNSUPPORTED` | `1 of`, `all of`, `them`, wildcard selection names, `\|` aggregations, `timeframe`, unknown names, over 64 tokens or 8 nesting levels |
| `SCHEMA` | No title, an unknown top-level attribute, an unknown level, a file with more than one rule |
| `YAML_UNSUPPORTED` | YAML aliases, anchors, tags, merge keys, duplicate keys, deep nesting, non-UTF-8 text |
| `RULE_TOO_LARGE` | A rule file over 64 KiB |
| `SOURCE_UNSUPPORTED` | A symlinked, non-regular or unreadable rule file |
| `DEPENDENCY_MISSING` | PyYAML is not installed (the `knowledge` extra) |

A rule file is opened without following a final symlink and read up to 64 KiB.
Its YAML is scanned before loading, and aliases, anchors and tags are refused
at that point, so no object is ever built from them.

## Limits

Packet metadata is not host telemetry. A `network_connection` rule written for
an endpoint log describes a process's own connection; here it is checked
against what crossed the capture interface, without a process. The supported
fields mean the same in both, which is why the subset is limited to them.
Imported rules are not part of the fixed detectors, the HUD or the alert
pipeline. Wiring them in would give imported text detection authority, and
that needs an owner decision first.
