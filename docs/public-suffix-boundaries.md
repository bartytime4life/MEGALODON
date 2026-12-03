# Offline domain boundaries

DNS churn and generated-name findings group names by the registrant boundary
from a packaged Public Suffix List (PSL), including its ICANN and PRIVATE
sections. `tenant-a.github.io` and `tenant-b.github.io` remain separate;
`x.tenant-a.github.io` belongs to the first group. This replaces the earlier
two-label/common-suffix approximation. TLS SNI generated-name review uses the
same boundary and cooldown key.

The [upstream format](https://github.com/publicsuffix/list/wiki/Format) specifies
longest matching rules, whole-label wildcards, exception precedence and the
implicit wildcard for unmatched suffixes. A bare public suffix has no
registrable domain. An unknown suffix uses that implicit rule; it is not
evidence that a domain exists. DNS names, private tenants, shared IP addresses
and ownership are different concepts. A grouping result never grants an
allowance, establishes reputation or supplies response authority.

## Pinned data

| Field | Packaged profile |
| --- | --- |
| Source | <https://publicsuffix.org/list/public_suffix_list.dat> |
| Version | `2026-12-02_10-00-59_UTC` |
| Upstream commit | `bbe3e322e3f50c1dac7c7c9cff740fe2a319467f` |
| SHA-256 | `37a3594101a4be044f222a47643b451ec6453cc511264fd58f145e1a9746657d` |
| Bytes | 348264 |
| Rules | 6953 ICANN and 3583 PRIVATE |
| Data terms | MPL-2.0; original source and notices retained |

The unmodified list, manifest, notice and Mozilla license text live in
`megalodon/reference/psl-v1/` and are included in wheels and source archives.
The independently written lookup code remains Apache-2.0. The upstream test
packet in `tests/fixtures/public_suffix_test_psl.txt` retains its separate CC0
public-domain dedication. The core runtime dependency list is still empty.

Distribution license metadata identifies `Apache-2.0 AND MPL-2.0 AND CC0-1.0`
and includes their texts and the PSL notice in its license-file entries. The
CC0 text also covers the existing IANA reference data. These labels describe
different bundled parts; project-authored source keeps its Apache license.

The loader verifies the list against a code-pinned digest and verifies the
manifest's source, version, commit, license, size and rule counts before caching
an immutable parsed value. Parsing has a 2 MiB / 40000-rule ceiling. Digest
agreement identifies accepted bytes; it is not publisher signature verification.
`DGA_DOMAIN` and `DNS_TUNNEL_CHURN` evidence records the version and digest that
supplied its boundary. Previously saved findings keep their original evidence.

## Failure and name handling

There is no runtime download or fallback approximation. A missing, changed,
oversized or invalid snapshot explicitly refuses startup of an enabled
`dns_names` or `tls_fingerprints` review path. Disabled name review does not
load the data. A running process retains its already verified in-memory value;
it does not watch files or install updates.

Capture's existing ASCII DNS-name contract is unchanged. Lookups lowercase
names, accept one root dot, preserve ASCII A-label spellings and support
lossless NFC/IDNA conversions through the Python standard library. Lossy
Unicode mappings such as `faß.de` to `fass.de` are explicitly refused rather
than combined; the distinct ASCII spelling `xn--fa-hia.de` is preserved.
This helper is not a full UTS #46 / IDNA2008 validator. Underscore service
labels remain accepted for DNS grouping. A bare suffix returns no group;
malformed helper input raises `InvalidDomain`.

Privacy, opt-in flags, thresholds, state bounds, provider exemptions and
cooldowns remain in place. Separate tenants now have separate counters and
cooldowns, so more genuinely distinct groups can be visible. The PSL says
nothing about whether their activity is malicious.

## Maintainer updates and validation

Refresh the snapshot as an explicit source change using the official list URL;
upstream asks downloaders not to fetch more than once per day. Keep its source
form and notices, update the code pin and manifest together, review changed
boundaries and run the parser, detector and package tests. Recheck license and
notice terms for any changed asset. No updater or scheduled download is added.

`tests/test_public_suffix.py` checks all 78 cases from the pinned upstream
test packet, ICANN/private boundaries, wildcard/exception cases, case and IDN
handling, corruption refusals and DNS/TLS integration. It checks that unrelated
private tenants cannot complete one churn threshold, that one tenant's actual
churn still qualifies, and that DGA cooldowns remain tenant-specific.
With `MEGALODON_TEST_WHEEL` and `MEGALODON_TEST_SDIST` explicitly set, it also
checks exact resource bytes and notices in both artifacts. These tests establish
lookup and fixture behavior, not operational detection accuracy.
