# EPSS: how likely a CVE is to be exploited

The [Exploit Prediction Scoring System](https://www.first.org/epss/) (EPSS)
from FIRST estimates, every day, how likely each published CVE is to see
exploitation activity in the next 30 days. It also gives that score's
percentile among all scored CVEs. CISA KEV, which the knowledge library
already keeps, says a flaw *has been* exploited. EPSS estimates how likely it
is to be. Used together, they help decide which fix comes first.

```bash
megalodon epss import ~/Downloads/epss_scores-2026-12-16.csv.gz
megalodon epss update                       # fetch the current file instead
megalodon epss lookup CVE-2024-3400 CVE-2021-44228
megalodon epss lookup --from ~/Downloads/usn-7000-1.json
```

## What each command does

* **`import FILE`** reads a daily scores file (`.csv.gz` or `.csv`) and checks
  every row before keeping it. Each row must be a CVE ID with two numbers from
  0 to 1, and each CVE may appear once. The header must name the model version
  and score date. Anything else refuses the whole file, and the previous
  edition stays. The kept copy and its description are mode 600 under
  `~/.local/share/megalodon/epss/`, with the file's SHA-256. Each edition's
  scores are written to a file of their own first. Replacing `edition.json`
  then publishes them in one step, so a refresh that fails part way leaves the
  previous edition readable. A lock on the folder lets only one import or
  update change the edition at a time. A gzip file made of several members is read
  member by member, under one decompression limit.
* **`update`** fetches `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`
  through the same fixed download worker the knowledge library uses. The
  worker uses no proxy and stops past 16 MiB or 90 seconds. That address
  redirects to the dated daily file, so the worker follows exactly one hop,
  and only to `https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz`.
  If that fails, the dated files for today and the two days before are asked
  for directly. The address that answered is recorded with the edition. Decompression stops past 96 MiB. Nothing is
  fetched unless you run this command.
* **`lookup`** lists each CVE's score and percentile, highest first. A CVE not
  in the edition is said to be unscored, not scored 0. An edition more than
  three days old says so. `--from` reads CVE IDs out of any local text or JSON
  file, such as a saved Ubuntu security notice. The kept edition is checked
  against its recorded SHA-256 before every lookup.

## What a score does not mean

EPSS is an estimate across all systems. It does not establish that a flaw is
present on this machine, reachable or exploitable here, and a low score does
not establish safety.

## In the INTEL tab

**Rank by local EPSS**, beside **Compare with local KEV** in INTEL's Ubuntu
notices panel, ranks a selected notice file by these scores. See
[security-knowledge.md](security-knowledge.md) and the
`/api/knowledge?view=epss` route in
[dashboard-http-contract.md](dashboard-http-contract.md).

## Source and attribution

FIRST grants free use of EPSS scores and asks for attribution. Each result
carries "EPSS scores from FIRST (https://www.first.org/epss/)" with the model
version and score date. MEGALODON bundles no scores.

Evidence covered: `tests/test_epss.py` uses made-up scores in FIRST's file
format. It covers gzip and plain CSV, ten malformed files, a decompression
bomb, a changed kept copy, an old edition, reading IDs from a notice, the fixed
download address and the command line. No live download was made from the
test environment.
