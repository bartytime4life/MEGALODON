# Review security news

Open **INTEL → News · CISA KEV, NCSC UK and CERT-EU** to read the last saved headlines.
Opening this panel reads local status only. A missing cache leaves the timeline empty.

1. **Check now** asks GitHub for the CISA license and then the public catalog.
   The list shows up to 100 recent entries grouped by the day CISA added each CVE.
2. **Compare this PC and EPSS** looks for package name matches and scores from
   a local [FIRST edition](epss.md). Each source can be unavailable separately.
3. After review, expand **Review history and schedule** to mark all saved IDs as
   seen, including filtered rows. **New since review** compares against that
   list. No prior review means there is no comparison yet.

## Coverage and gaps

**Package lead** means the complete, lowercased KEV product name matches
an installed Debian binary or source package name in the bounded local
`/var/lib/dpkg/status` view. The comparison excludes aliases, version ranges,
other package managers, and service reachability. No match can clear a PC.
Check the release and installed version with the supplier. FIRST EPSS estimates
population-wide exploitation activity over the next 30 days. Its edition,
attribution, stale dates and missing scores accompany the results. A low score
does not establish safety.

Dates refer to catalog additions. Revised entries can retain the same date.
An item can fall outside the latest 100 or reappear after a gap. A new ID is
relative to the marked list. The view cannot prove withdrawal, freshness of a
publisher, actual exploitation on this machine or the outcome of a patch.

## Source decisions

This table describes [the compiled catalog](../megalodon/news.py).
An unknown license or terms URL keeps automatic reads and saving disabled.
Browser limits apply to a file selected by the operator. Link destinations
open only on navigation. No vendor site was contacted to check current terms
during this change.

| Source | Mode and cadence | Cap | License and terms |
| --- | --- | ---: | --- |
| [CISA KEV mirror](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) | Check now or every 6 or 24 hours, off initially | 16 MiB | [CC0-1.0](https://raw.githubusercontent.com/cisagov/kev-data/develop/LICENSE), existing license pin checked first |
| [CISA advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | Directory only | 0 | CISA stopped publishing advisory and KEV RSS feeds in May 2025; email and X replaced them, so there is no feed to read |
| [NCSC UK all-content RSS](https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml) | With the KEV check, same schedule | 1 MiB | [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/) per the [NCSC terms](https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions); attribution shown with the rows |
| [CERT-EU security advisories RSS](https://cert.europa.eu/publications/security-advisories-rss) | With the KEV check, same schedule | 1 MiB | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) under Commission Decision 2011/833/EU per the [CERT-EU legal notice](https://cert.europa.eu/legal-notice); credit and the change note shown with the rows |
| [Ubuntu USN](https://ubuntu.com/security/notices.json?limit=10) | Manual JSON, 1–10 visible notices | 2 MiB | Automated access and storage terms unverified |
| [Microsoft MSRC](https://api.msrc.microsoft.com/cvrf/v3.0/updates) | Manual JSON | 1 MiB | Automated access and storage terms unverified |
| [Cisco](https://www.cisco.com/.well-known/csaf/changes.csv) | Manual CSV | 512 KiB | Automated access and storage terms unverified |
| [ABB](https://psirt.abb.com/csaf/abb-csaf-feed-tlp-white.json) | Manual index or CSAF JSON | 1 MiB | Automated access and storage terms unverified |
| [ransomware.live](https://www.ransomware.live/) | Separate opt-in atlas, 1, 6 or 24 hours | 8 MiB | [Non-commercial, attribution required](https://www.ransomware.live/t&c), no redistribution. Source: Ransomware.live |

Use the [publisher timeline](security-knowledge.md) for local file selections.
They remain in this browser tab. Check news does not download Ubuntu notices or
change existing supplier files. The [incident atlas](security-knowledge.md#map-reported-cyber-incidents-in-intel)
keeps its own source permissions and attribution. No atlas data enters this
cache. The general reference library has a separate daily update setting.

## Network and retention

**Save schedule** stores the choice. An overdue check can begin during the
next service tick. The scheduler runs while the HUD service is active.
A check reserves a 30-minute minimum interval before downloading, including
after failure or restart. A backwards clock can delay the next check.
Turning scheduling off prevents future scheduled checks. Closing the panel
stops display refreshes. Service shutdown signals the worker to stop.

Each check uses only the two fixed KEV URLs and the two fixed headline feeds
above, through the existing approved HTTPS worker. A KEV failure does not stop
the feeds, and one feed failing keeps the other and its own previous rows. License text has a 256 KiB cap. Each request has a 90-second
worker deadline and rejects redirects and proxies. The publisher can see
the connection address and public-reference user agent. No package names,
scores, searches or telemetry accompany downloads. HTTPS and a license pin
do not establish independent data signatures. Live publisher compatibility,
availability and production acceptance remain unverified.

`~/.local/share/megalodon/knowledge/news.json` is a private mode-0600 file
with a 512 KiB cap. Successful checks replace the previous edition. Failed
or interrupted checks retain its rows with a warning. It stores the headline,
publisher, addition day, a fixed CISA link, CVE, vendor, product and any ATT&CK
technique IDs spelled in the headline. Settings, check times, the edition,
a generation ID, source count and at most 100 last-marked IDs support review.
No article bodies, local package inventory, installation status or model output
are saved. A validated read is available for optional offline metadata indexing.
No finding, response action or model request results from a match.

## Publisher headlines

The same check reads the NCSC UK and CERT-EU RSS 2.0 feeds. The parser refuses
DTDs and entity declarations, anything but one RSS 2.0 channel, non-UTF-8 bytes
and documents over 1 MiB. An item is skipped, and counted, when its link leaves
the publisher's own HTTPS host or carries a query, its date is missing or more
than a day ahead, or its title is longer than 200 characters. A feed with items
but none usable counts as a failed check.

`~/.local/share/megalodon/knowledge/headlines.json` (mode 0600, 512 KiB cap)
keeps up to 50 rows per publisher: the unchanged title, link, publication day
in UTC and up to eight CVE IDs named in the title or summary. Summaries are
read for IDs and never saved. Each row shows its publisher, and the panel lists
each publisher's licence notice and terms. A CVE that is also in the saved KEV
list is marked **in KEV**. A headline is not an alert for this PC, and
CVE IDs extracted from free text can be incomplete.

The feed terms were read on December 23, 2026. Live downloads from both feeds
were not exercised from the build container, whose network policy blocks
those hosts.

