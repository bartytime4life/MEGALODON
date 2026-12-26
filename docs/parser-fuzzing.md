# Parser fuzzing: hostile files must not end a check

MEGALODON reads files that someone else shaped: a side-loaded APK, a downloaded EPSS or incident feed, a HAR
recording, a certificate or OpenPGP key a web server or package manager names, a TPM event log, wtmp and auth logs.
Each parser promises one thing to its caller: return a result, or raise the one error the caller turns into a gap
or a refusal. A parser that raises anything else ends the whole check with a traceback (and, for `megalodon apk
check` on a folder, the rest of the batch). A parser that does work out of proportion to its input lets a small
file stall the check.

`tools/parser_fuzz.py` hunts for both, with no third-party fuzzer and nothing sent anywhere. It is a development
tool: it is not part of the installed package.

```bash
python tools/parser_fuzz.py --list
python tools/parser_fuzz.py --runs 20000 --seed 1 --out /tmp/megalodon-fuzz
python tools/parser_fuzz.py --target apk-file --replay /tmp/megalodon-fuzz/apk-file-crash-0.bin
```

Exit 0 means nothing was found, 1 that a finding was written, 2 a usage error.

## How it searches

* **Coverage guidance.** Each run records the line-to-line edges it takes inside `megalodon/`, with AFL's
  hit-count classes (1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+). An input that reaches a new edge or class joins the
  corpus. On Python 3.12 and later this uses PEP 669 `sys.monitoring`, which switches itself off for code outside
  `megalodon/`; Python 3.11 falls back to `sys.settrace`. Edge identifiers are CRC-32 values, so a seed repeats
  exactly in every process.
* **Resource guidance.** As in PerfFuzz, an input that drives any one edge more often than every earlier input
  also joins the corpus, so the search climbs towards a parser's worst case and not only towards new code.
* **A work budget.** A run that executes more than 2,000,000 lines is stopped and reported as WORK, a
  deterministic stand-in for a hang. Clean seeds need under 50,000.
* **Structure-aware mutation.** Bit flips, interesting 8/16/32/64-bit integers in either byte order (sizes, counts
  and offsets are where binary parsers fail), chunk copy, repeat, insert and delete, and splicing with other
  corpus entries.
* **Minimisation.** A finding is reduced by chunk deletion while it still gives the same kind of finding and the
  same exception type, and one finding is kept for each (kind, exception, place in `megalodon/`).

## Targets and their contracts

| Target | Parser | May raise |
| --- | --- | --- |
| `apk-file` | the whole `megalodon apk check` | `ApkError` |
| `apk-manifest` | binary AndroidManifest.xml | `ApkError` |
| `firmware-keys` | the whole `megalodon firmware keys` on one file | nothing (unreadable layers become gaps) |
| `squashfs` | the squashfs 4.0 reader on a firmware root filesystem | `SquashfsError` (damage inside a readable image becomes a gap) |
| `block-codecs` | the pure-Python lz4 and lzo block decoders that squashfs uses | `CodecError` |
| `tpm-event-log` | `measured_boot.parse` and `replay` | nothing (errors are reported inside the result) |
| `x509` | `crypto_inventory.certificate` | `ValueError`, `IndexError`, `UnicodeDecodeError` (what its caller turns into a gap) |
| `ssh-key`, `openpgp` | OpenSSH key lines, OpenPGP keyrings | `ValueError` |
| `public-keys` | what `megalodon crypto keys` reads from one file (OpenSSH lines, PEM and DER keys and certificates, keyrings), then the RSA weakness tests | nothing (unreadable keys are skipped) |
| `wtmp`, `auth-log` | login records | `LoginError`; nothing |
| `journal-header` | systemd journal file header | nothing |
| `epss-scores` | daily EPSS scores file, gzip or not | `EpssError` |
| `ransomware-live`, `eurepoc-csv` | Incident atlas feeds | `ValueError` |
| `har` | `megalodon web-exposure` (`read_har` and `review`) | `ExposureError` |
| `web-attack` | what `megalodon web-review` looks for in a request's address | nothing |
| `known-addresses` | a list of a search engine's or a scanner's addresses for `megalodon web-review --known` | a list refused in one line |
| `web-crash-log` | `megalodon web-crashes` (nginx, Apache and kernel crash lines) | nothing |
| `zeek-conn-case` | a public dataset's Zeek conn.log, TSV or JSON, gzip or not, cut by `tools/public_zeek_case.py` | `PublicCaseError` |
| `domain-name` | a name capture admits, then the DGA and DNS churn rules | `ValidationError` at admission only |

Every seed is assembled in `tools/fuzz_targets.py` from synthetic values: no real app, key, certificate, log or
feed is used.

## What it found (December 17, 2026, main 56a2443)

| Input | Before | Fixed by |
| --- | --- | --- |
| An APK whose central directory points a member's local header before the start of the file | `OSError` ended the check | `_member` refuses it as `ApkError` |
| An APK entry claiming ZIP version 11.8 | `NotImplementedError` ended the check | opening refuses it as `ApkError` |
| An APK member name flagged UTF-8 that is not (in the directory or the local header) | `UnicodeDecodeError` ended the check | both refuse it as `ApkError` |
| A binary manifest element claiming 65,535 zero-width attributes | one record re-read 65,535 times per element: 812 bytes took 0.2 s and 5.8 KiB 2 s; at the 100,000-element cap, an estimated half hour | attributes must be 20 bytes or more and lie inside their element |
| A HAR request URL with an unbalanced IPv6 bracket (`https://[x/`) | `ValueError` ended `megalodon web-exposure` | the entry is skipped like any other unreadable entry |
| An EuRepoC CSV with a stray quote, or an empty one | `csv.Error` or `StopIteration` escaped the parser's `ValueError` refusal | both are refused as `ValueError` |

The manifest blowup was found by review and confirmed by the work budget; the fuzzer found the others. Each input
is kept, minimised, under `tests/fixtures/parser-fuzz/` and replayed by `tests/test_parser_fuzz.py`, where each one
fails on the code before the fix.

## In the test suite

`tests/test_parser_fuzz.py` runs in a few seconds:

* negative controls: a planted parser with a trusted count and an unchecked index must yield both a WORK and a
  crash finding, under `sys.monitoring` and under `sys.settrace`, and the crash must minimise to its 4 bytes;
* every target's seeds parse inside their contract and under 50,000 lines;
* every saved finding now stays inside its contract;
* a 150-run seeded campaign per target finds nothing.

## What it does not establish

A campaign that finds nothing shows only that the inputs it tried stayed inside the contracts. It is not a proof
that a parser is safe, and coverage is measured in lines, not branches. Scapy's packet dissection, the kernel BTF
reader (its input comes from the kernel) and the eBPF programs are not fuzzed here. Coverage of a 150-run campaign is
shallow by design, to keep the pull request suite fast.

## Nightly campaign

`.github/workflows/parser-fuzz.yml` runs every night at 05:23 UTC (and on demand): up to 50,000 inputs or 150
seconds per target on Python 3.13, seeded with the run number so each night searches differently. It needs only
read access to the repository. A finding fails the job and keeps its minimised input as an artifact for 14 days;
replay it with `--replay` and add it under `tests/fixtures/parser-fuzz/` with the fix.
