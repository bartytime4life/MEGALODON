# Threat-feed refresh

`megalodon feeds refresh` keeps the IOC watchlist current from threat feeds
you choose. It downloads each feed and writes one owner-private watchlist
file: your own entries first, then each feed's indicators labeled
`feed:<name>`. The threat-signal layer then raises `IOC_MATCH` for matching
addresses, domains (with `dns_names` or `tls_fingerprints` on) and JA3
fingerprints.

Nothing is refreshed by default, and no feed is built in. Feeds change
address and terms, so pick and verify your own.

## Configure

```toml
[feeds]
output = "~/.config/megalodon/feeds.watchlist"   # generated; do not edit
base = "~/.config/megalodon/watchlist.txt"       # optional: your own entries, kept first
state_dir = "~/.local/state/megalodon/feeds"     # last good copy of each feed
stale_hours = 48

[[feeds.source]]
name = "feodo"
url = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
format = "ip"

[[feeds.source]]
name = "urlhaus"
url = "https://urlhaus.abuse.ch/downloads/hostfile/"
format = "hosts"

[[feeds.source]]
name = "sslbl-ja3"
url = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"
format = "ja3"

[threat_detection]
watchlist_path = "~/.config/megalodon/feeds.watchlist"
```

The URLs above are examples of well-known public feeds; check each
provider's current address and terms of use before relying on it.

| `format` | Reads | Examples |
| --- | --- | --- |
| `ip` | the first IP or CIDR on each line; `#` and `;` comments | Feodo Tracker, Spamhaus DROP (text), FireHOL, CINS Army |
| `domain` | the first domain on each line | plain domain blocklists |
| `hosts` | hosts-file lines (`0.0.0.0 name`, `127.0.0.1 name`) or bare names | URLhaus hostfile, many DNS blocklists |
| `ja3` | the first CSV column as a JA3 MD5 | abuse.ch SSLBL JA3 |
| `misp` | a MISP feed folder: `manifest.json`, then the newest events (see below) | CIRCL OSINT feed, your own MISP's feed |

A hosts-file line can give several names after the address, as
"compressed" blocklists do. Every name on the line is read.

A feed that needs a key takes `header_name = "Auth-Key"` and
`token_file = "~/.config/megalodon/feeds/abusech.key"`. The token file holds
one line, is owned by you and has mode 600, and the key is never logged. The
key is never sent on a redirect, whatever its header name. Header names the
client sets itself (`User-Agent`, `Accept`, `Host`, `If-None-Match` and
similar) are refused.

## Run on a schedule

```bash
megalodon feeds refresh
```

```bash
megalodon feeds status
```

`refresh` exits 1 if any source failed, and `status` exits 1 if any source is
older than `stale_hours`, so both work from cron or a systemd timer. With
`--if-older 360`, a source with usable cache timestamps and a successful
check within the last six hours is skipped. The refresh result still reports
whether that copy is stale under `stale_hours`. A validation time ahead of
the local clock is treated as unknown and stale. A future check or validation
time cannot defer a refresh.
A user crontab entry that refreshes every six hours, using the installed application's environment:

```bash
( crontab -l 2>/dev/null; echo '17 */6 * * * $HOME/.local/share/megalodon/current/venv/bin/python -I -m megalodon feeds refresh --if-older 300 >/dev/null' ) | crontab -
```

The service reads the watchlist when `megalodon run` or a HUD capture starts,
so a refreshed list applies from the next start.

## What a refresh does

* **Fetching.** HTTPS only, or plain HTTP to a literal private or loopback
  address. Up to three redirects are followed, only to HTTPS, and the key
  header is dropped on a redirect. A redirect to an address that cannot be
  read (such as `http://[`) fails that feed only. Each feed is capped at 16
  MiB and a 20-second timeout, and compressed responses are refused.
  Requests are conditional (`If-None-Match`, `If-Modified-Since`), so an
  unchanged feed costs a 304.
* **Parsing.** Feed content is untrusted text. Each line goes through the
  watchlist's own validation: networks broader than IPv4 /8 or IPv6 /16 and
  bare TLDs are refused, and lines over 512 characters are skipped. Labels
  from the feed are not used; every indicator is labeled `feed:<name>`.
* **Last good copy.** A source fails when its download fails, it is not
  UTF-8, it yields no indicators, or more of its lines are unreadable than
  readable, such as an HTML error page. A failed source keeps its last good
  copy in `state_dir`, so a bad download never empties coverage. A
  download cut short fails too: fewer bytes than the server's
  `Content-Length`, or a chunked reply that ends early. So does a reply that
  is not HTTP. One source's failure does not stop the others. `status`
  reports each source's age since its last successful check, a download or a
  304 confirming nothing changed; failed attempts do not count. A cached copy
  belongs to one URL and format: changing either starts the source over.
* **Bounds.** Each source keeps at most `max_entries` (default 50,000)
  indicators, and the report counts the rest as `truncated`. The output stays
  under the watchlist's limits of 200,000 indicators and 8 MiB. The base list
  comes first, then the feeds in order; anything over the limits is counted
  as `dropped_over_limit`.
* **Output.** Written atomically with mode 600, after checking that it parses
  exactly as the service will read it. The state folder must be a private
  directory you own. The base list gets the same owner-private checks as any
  watchlist.

## Warninglists: common values kept out of the watchlist

Feeds sometimes list values that are almost never malicious on their own: a
public resolver such as 8.8.8.8, a private or documentation address, a very
popular site, a CDN edge range or a URL shortener. A match on one raises
`IOC_MATCH` for ordinary traffic. The MISP project publishes curated lists of
these values, the [warninglists](https://github.com/MISP/misp-warninglists)
(CC0 1.0), and MEGALODON can check every feed indicator against them.

```bash
megalodon feeds warninglists --update    # fetch the chosen lists once
megalodon feeds warninglists             # status: version, entries, age (exit 1 if one is missing)
megalodon feeds refresh                  # now drops feed indicators the lists cover
```

```toml
[feeds]
# Default: public-dns-v4, public-dns-v6, rfc1918, rfc5735, rfc6598, rfc3849,
# rfc6761, multicast, cloudflare, fastly, akamai, google, tranco10k, url-shortener.
warninglists = ["public-dns-v4", "rfc1918", "rfc5735", "tranco10k"]
warninglist_action = "drop"      # or "label": keep it, labelled feed:<name> warninglist:<list>
```

* The first download requires `--update`. Downloads use one fixed address per list name,
  through the knowledge library's download worker (no redirect, no proxy,
  4 MiB per list). Only a closed set of 20 list names is accepted. A list that
  fails to download keeps its last good copy. `feeds refresh` renews a kept
  list once it is a week old, and never fetches one that was not kept.
* Only `cidr`, `hostname` and `string` lists are read. Nothing in a list is
  used as a pattern.
* An address range covers a feed network only when the whole network is
  inside it. A name covers itself, and its subdomains only inside the same
  registrable domain by the packaged Public Suffix List. So `pages.dev` in
  the top-sites list never hides `evil.pages.dev`. The special-use names list
  (RFC 6761: `test`, `example`, `invalid`, `localhost`) covers every name below
  its entries.
* Only feed indicators are checked. Your own base list is never filtered.
* The refresh report lists the lists applied, those missing, and the hits per
  list and per feed, so a noisy feed is easy to spot.

A warninglist hit means "this value is common", not "this value is safe".

## MISP feeds

A source with `format = "misp"` reads a MISP feed: `url` is the feed's
folder, holding `manifest.json` and one `<uuid>.json` per event.

```toml
[[feeds.source]]
name = "circl-osint"
url = "https://www.circl.lu/doc/misp/feed-osint"
format = "misp"
lifetime_days = 120      # optional decay, per indicator (below)
```

* The manifest is asked conditionally (ETag / Last-Modified). When it is
  unchanged, nothing else is downloaded.
* Up to 100 of the newest events in the manifest are read, each one through
  the same HTTPS, redirect, 16 MiB and token rules, at most 64 MiB together.
  Any event that cannot be read fails that source, and its last good copy
  stays.
* Only attributes MISP marks for detection (`to_ids`) are kept, of the types
  a watchlist holds: `ip-src`, `ip-dst`, `ip-src|port`, `ip-dst|port` (the
  address), `domain`, `hostname`, `domain|ip` (both) and
  `ja3-fingerprint-md5`. Attributes inside objects count too. An `ip-port`
  object with exactly one `ip-dst`, one `dst-port` and a `protocol` of `tcp`
  or `udp` becomes one `flow:ADDRESS,PORT,PROTOCOL` line, which matches only
  that service, not the whole address (see
  [the watchlist](threat-detection.md#local-ioc-watchlist)). Deleted
  attributes and objects, and events tagged `exercise:*` (in the manifest or
  the event), are left out. The refresh report counts events, attributes,
  those used, those not for detection and those that could not be read.
* Each indicator keeps the time MISP last saw it (`last_seen`, else the
  attribute's `timestamp`, else the event's). With `lifetime_days` set, an
  indicator decays from that time, never scoring above its source's copy, so
  an old indicator in a fresh feed drops out on its own.

`megalodon misp export` writes MEGALODON's own findings as a MISP event, the
other way round; see [MISP export](misp-export.md).

## Tor exit relays

The Tor Project publishes the addresses its exit relays connect from, one per
line, which the `ip` format reads as it is:

```toml
[[feeds.source]]
name = "tor-exits"
url = "https://check.torproject.org/torbulkexitlist"
format = "ip"
lifetime_days = 7        # exits come and go; a copy a week old should stop matching
```

A match labelled `feed:tor-exits` means the other end of the connection was a
Tor exit at the time of the last refresh: someone reached this machine through
Tor, or something on it talked to an exit address directly. That is a reason
to look, not a sign of an attack. Many people use Tor for ordinary privacy.
MEGALODON bundles no Tor data. You choose the source and accept its terms, and
the list is only as current as your last refresh.

## Decay: a copy that is not renewed stops matching

A feed that keeps failing keeps its last good copy, so without decay its
indicators match forever. Set `lifetime_days` on a source to let that copy
fade instead. MEGALODON scores the copy with the polynomial formula from the
MISP decaying models (CC0 1.0; [misp-decaying-models](https://github.com/MISP/misp-decaying-models)):

    score = base_score * (1 - (age / lifetime_days) ** (1 / decay_speed))

The age counts from the last time the copy was confirmed current: a download
or a 304 "not modified" answer. When the score falls below `decay_threshold`,
the source's indicators are left out of the watchlist until the next
successful refresh. The defaults are the MISP NIDS simple model's numbers.

```toml
[[feeds.source]]
name = "feodo"
url = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
lifetime_days = 120     # 0 (the default): no decay
decay_speed = 2         # 0.1-10; above 1 drops fast early, below 1 holds then drops
decay_threshold = 30    # below this score the copy stops matching
base_score = 80         # score of a copy confirmed just now
```

With these numbers a copy confirmed 30 days ago scores 40, and one not
confirmed for about 47 days drops out. Each kept indicator is labelled
`feed:<name> score:<n>`, so an `IOC_MATCH` shows how current its source was
when the watchlist was built. `feeds status` gives each source's `score` and
`decayed`, and the refresh report's `output.decay` gives how many indicators
were left out. The score is the source's, not each indicator's: line-based
feeds carry no per-indicator dates (MISP feeds do: see above). The watchlist is rebuilt on each refresh,
so the score in a label is from that rebuild.

## How long does a feed keep an indicator? (`feeds lifetimes`)

The 120-day lifetime above is MISP's general default, not your feed's. Each
successful refresh also records which indicators appeared and which dropped
out, in `<name>.listing.json` next to the cached copy. `megalodon feeds
lifetimes` turns that into a Kaplan-Meier survival estimate (the product-limit
estimator, with Greenwood standard errors) of how long the feed keeps an
indicator listed. Nothing is downloaded.

```bash
megalodon feeds lifetimes
```

For each source it reports the number of listing spells, how many were
`removed` and how many are `still_listed` (right-censored: listed at least
that long), the `median_days`, `removed_90_days` (when 90% had been removed),
the share still listed after 7, 30, 90 and 180 days, and
`suggested_lifetime_days` next to the `configured_lifetime_days`. A suggestion
is only made after at least 20 removals and once 90% of spells have ended.
Otherwise the status is `insufficient_evidence`, with the reason in `gaps`.

What the estimate cannot see:

* Indicators already listed on the first recorded refresh have no known start.
  They are left out and counted as `listed_before_history`.
* A removal is noticed at the next refresh or 304 answer, so times are only as
  fine as `resolution_hours`, the longest gap between them.
* A refresh that kept only `max_entries` of a longer list closes nothing,
  because a cut-off indicator was not removed by the feed. Those are counted
  as `skipped_closures`. Indicators such a refresh could not confirm are kept
  open up to twice `max_entries`, the oldest discarded first and counted as
  `discarded_open`.
* A spell still open is censored at the last successful refresh, not at the
  time of the report, so a feed that stopped refreshing does not gain survival.
* A MISP feed keeps only its 100 newest events, so there "removed" also means
  "aged out of that window".
* A changed URL starts the history again. A damaged history file is ignored
  and rebuilt from the next refresh.

## Limits

* Feed quality decides finding quality. Lists go stale, and shared hosting,
  CDNs and NAT put innocent traffic behind listed addresses. An `IOC_MATCH`
  from a feed is a reason to look, not attribution.
* Only line-based formats and MISP feeds are read. STIX bundles still go through
  `megalodon watchlist import-stix` with a pinned digest, and TAXII is not
  supported.
* A refresh has no signature check. It trusts HTTPS and the provider.
