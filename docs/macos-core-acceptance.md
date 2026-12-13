# macOS core acceptance

> **Current disposition — October 22, 2026:** [#345](https://github.com/bartytime4life/MEGALODON/issues/345) closed as completed on October 19 after [PR #656](https://github.com/bartytime4life/MEGALODON/pull/656), merge `bb24d2c0fb97e2d4c4ca5c519521b21d6027bf09`. The repair classifies raced connection failures and uses the verified Darwin writable path for AI receipts and evidence-segment writers. Older statements below that the issue remains open are historical. No fresh native run was performed in this documentation pass; M1 scope and the unsupported catalog remain unchanged. [Current source and checks](current-state.md) govern present orientation.

Status: ◐ **Proposed M-track. The implemented PR-only M1 sample receipt passed
on one hosted arm64 runner; native macOS acceptance remains unproved.**

This document is the macOS counterpart to `docs/windows-core-acceptance.md`.
It tracks what has and has not been evaluated on macOS, following the same
acceptance-gate discipline used for the Linux reference lane and the Windows
W-track: a recipe or adapter is described as available only once it has a
recorded, reproducible acceptance result on this platform. An installed
Python interpreter or upstream tool does not by itself establish support.

macOS is currently listed as **unsupported in the platform catalog** (see the
main `README.md`, "Platform and environment choices", and
`docs/platform-baseline.md`). This document proposes a staged M-track to close
that gap in the same order and with the same evidence bar as the existing
Windows track, starting from the narrowest, lowest-risk surface.

## Linux entry-point audit

The root `Start-MEGALODON.sh` and the local desktop Python manager already
refuse non-Linux installations. Every shell wrapper in `scripts/` now also
refuses non-Linux before interpreter selection, source/network updates or
service/tool work. This includes `configure-support-apps.sh`, `defense.sh`,
`hud-autostart.sh`, `install-local.sh`, `manage-companion.sh`,
`start-hud-data.sh`, `start-local.sh`, `start-support-apps.sh` and
`update-megalodon.sh`. In particular, the multi-copy updater uses GNU
utilities and Bash associative arrays; the macOS system Bash and BSD
utilities are not a supported substitute. The separate
`scripts/configure-suricata-offline.py` already requires an ordinary Linux
user before reading or writing configuration. No launchd, privileged helper,
Linux kernel interface or native firewall translation is added.

Use [guided macOS core evaluation](source-evaluation-setup.md) instead of
trying to run the Linux wrappers. The Mac dashboard does not offer a copied
full-HUD relaunch command, and the direct `hud` CLI refuses on Darwin before
configuration loading; use the separate read-only `dashboard` evaluation. This is an explicit supported-scope boundary,
not a claim that every other Python tool is portable.
The CLI host watches built on Linux kernel interfaces (`ancestry`, `commands`,
`credentials`, `ebpf`, `egress`, `enforce`, `hardening`, `listeners`,
`schedule`) likewise refuse off Linux with `megalodon: PLATFORM:LINUX_REQUIRED`
and exit 2 before checking or saving anything, instead of ending in a
traceback or saving an empty baseline that would read as clean.

## Track overview

| Stage | Scope | Status |
| --- | --- | --- |
| M0 | This document; no code change | Proposed |
| M1 | Synthetic/JSONL-only core evaluation; no capture, no adapters, no firewall backend | One hosted arm64 sample receipt passed; JSONL, dashboard/browser, x86_64, second-major-version, and operator-review evidence remain open |
| M2 | Offline TShark adapter, mirroring the Linux contract | Not started |
| M3 (deferred) | Native live capture evaluation (BPF-based) | Not proposed; gated on M1/M2 evidence and a separate permission/isolation review |

Each stage requires its own recorded acceptance evidence (macOS version,
architecture, Python version, exact commands run, and pass/fail) before the
platform table in the README is updated. Closing M1 does not imply M2 is
supported, and closing M2 does not imply M3 is proposed, let alone accepted.

## M1 — synthetic core evaluation

Mirrors the existing W1 recipe. Scope: the core package only, using the
built-in sample generator or a bounded JSONL replay. No capture extra, no
offline adapter, no firewall backend.

| Requirement | Note |
| --- | --- |
| macOS version | macOS 15 and macOS 26, each a separate acceptance row; a pass on one is not evidence for the other; record the exact version tested (`sw_vers`); other releases are not qualified |
| Python | 3.15, 3.14, 3.13, 3.12 or 3.11, from python.org or Homebrew (`python@3.15`, `python@3.14`, `python@3.13`, `python@3.12`, `python@3.11`); each minor version is a separate row; record `python3 --version` and installation source |
| Architecture | Apple Silicon (arm64) and Intel (x86_64) are separate acceptance rows; a pass on one is not evidence for the other |
| Dependencies | None beyond the core package; the `capture` and `test` extras are out of scope for M1 |

Proposed evaluation commands (synthetic data only, no network, no elevated
privilege):

```
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m megalodon run --source sample --max-events 14
.venv/bin/python -m megalodon run --source sample --demo-threat --max-events 150
.venv/bin/python -m megalodon run --source jsonl --input examples/events.jsonl --max-events 4
.venv/bin/python -m megalodon dashboard --host 127.0.0.1 --port 8797
```

Record `sw_vers`, `python3 --version`, `uname -m`, and the pass/fail of each
command, matching the evidence format used for the existing W1 acceptance
record.

The caps exceed the finite 13- and 149-event sample lengths and the 3-event
replay fixture by one so the terminal receipt can record `source_exhausted`
rather than `event_limit_reached`. (Receipts below from before the demo sample
grew record 114 events; they are kept as recorded.)
The PR-only `macos-m1-sample` job runs as twenty separate rows: macOS 15 and
macOS 26, each on Apple Silicon (`macos-15`, `macos-26`) and Intel
(`macos-15-intel`, `macos-26-intel`), each with Python 3.15, 3.14, 3.13, 3.12
and 3.11. Each row refuses a mismatched macOS major version or architecture
or a Rosetta-translated process and records its exact candidate
head/tree, hosted runner image, `sw_vers`, architecture, Python, and outcomes
for the two built-in sample commands and the bounded JSONL replay above. It
installs only the core package and runs in a private temporary directory. It
does not run a dashboard listener/browser check. Hosted runner labels are
mutable images, not qualified hardware; a hosted pass on any row does not
replace operator review on an owned Mac. The unsupported platform catalog
remains unchanged.

At PR #339 head `af43e527fdaeb17bc7fea7bbd70b7969b743ab96`, hosted
[run 35639424857](https://github.com/bartytime4life/MEGALODON/actions/runs/35639424857)
recorded macOS 26.6.2 (build 25G83), arm64, Python 3.12.10, and a failed first
sample command with `STORAGE_PATH:DATABASE_CHANGED`. The demo-threat command
did not run. This remains the historical failure receipt that motivated
[issue #345](https://github.com/bartytime4life/MEGALODON/issues/345).

The separately reviewed storage repair in PR #377 used the admitted canonical
path on Darwin only after descriptor identity had been established, while
retaining database, directory, and sidecar refusal checks. At exact candidate
head `302b58811124c1c064a0322a41d443b45eefd7b6`, hosted
[run 35785575307](https://github.com/bartytime4life/MEGALODON/actions/runs/35785575307)
recorded macOS 26.6.2 (build 25G83), arm64, and Python 3.12.10. Its native
negative controls refused a database symlink, a symlinked SQLite sidecar, and a
runtime database replacement without changing the replacement bytes. The two
sample commands then completed with `source_exhausted` receipts for exactly 13
and 114 processed events. PR #377 merged as
`727382077d7b460ee8e6cf0a99fc50ae01cc8d7e`.

A later review of that repair found a check-to-open gap: the admitted pathname
was compared with its descriptor before `sqlite3.connect`, but SQLite resolves
the pathname again, and neither `PRAGMA database_list` nor the admission
descriptor identifies the file SQLite opened. A same-owner ancestor swap that
is restored after the connect could therefore admit a schema-compatible
alternate database. The Darwin writable path now connects through
`_connect_verified_sqlite`, which requires a descriptor SQLite newly opened to
share the admitted file's device and inode. When SQLite instead reuses a
descriptor it deferred closing for an inode still locked in this process, it
accepts only if no unattributed file was opened and every ancestor directory's
identity and timestamps are unchanged; the pathname and its parent directory
are re-checked against the admitted file and directory descriptors after that
ancestor baseline is taken, so a swap made before the baseline cannot pass as
unchanged. In-process opens of admitted databases are serialized for that
window. Unrelated activity (another thread opening a file, an entry created in
`/tmp` or `$HOME`) during that window looks the same as a swap, so a refused
reuse closes its unused connection and repeats the whole verified connect, at
most three attempts in total; only an attempt that passes every check on its
own is kept, and a swap or change present on every attempt still refuses.
The `Store` open similarly repeats a connect whose window saw its admitted
directory's entries change (another opener's `-journal`/`-wal`/`-shm`),
re-validating sidecars and taking a fresh directory baseline each time, with
a short growing pause, for up to 10 seconds before refusing
`STORAGE_PATH:DIRECTORY_CHANGED`. A database file this open created is never
removed after any connection to it has opened, because another opener may
already share it. The PR-only workflow adds two native
negatives, a connect-time ancestor swap and the same swap onto a file with a
reusable SQLite descriptor; both must refuse with `STORAGE_PATH:DATABASE_CHANGED`
and leave the swapped-in file unchanged. Hosted
[run 38071148443](https://github.com/bartytime4life/MEGALODON/actions/runs/38071148443/job/114268639280)
(PR #528; macOS arm64, Python 3.12.10, SQLite 3.49.1) recorded both refusals
natively with the earlier eight controls and the 13/114 samples.

PR #529 added the post-baseline pathname and parent re-checks after that run,
so the workflow now carries two further negatives for its orderings:
`baseline-ancestor-swap` (an ancestor swap taken before the verifier's ancestor
baseline and restored after the second sample) and `baseline-parent-hardlink`
(a swapped-in parent whose `audit.db` is a temporary hard link to the admitted
inode, which must refuse on the parent check right after the first sample).
Both must refuse with `STORAGE_PATH:DATABASE_CHANGED` and leave the swapped-in
files unchanged, and the step requires all 12 refusals. Removing either
re-check makes the step fail when it runs on Linux with the Darwin branch
selected. Hosted
[run 38812472872](https://github.com/bartytime4life/MEGALODON/actions/runs/38812472872/job/116688838537)
(PR #602 head `9db7bd5`; macOS arm64, Python 3.12.10, SQLite 3.49.1) recorded
all 12 refusals natively, including both new cases, and the 13/114 samples
ended `source_exhausted`. That is one hosted runner, not independent storage
review.

That exact-head result advances only the hosted arm64 sample portion of M1. It
does not exercise JSONL replay, a dashboard listener or browser, x86_64, a
second recent macOS major version, an operator-managed host, privacy review,
M2/M3, release, or deployment. M1 therefore remains incomplete. At that historical receipt, #345 still
awaited maintainer disposition; it has since closed after #656, as recorded
above. The unsupported platform catalog remains unchanged.

### Owned-Mac receipts

Each hosted result above covers its runner only. [Issue #1254](https://github.com/bartytime4life/MEGALODON/issues/1254)
tracks separate owner evidence. To record a receipt on your own Mac, use an
ordinary account, a clean reviewed checkout in a private local folder, and any
qualified Python already installed. Nothing is installed outside temporary
environments.

```bash
python3 -I -B tools/macos_owned_receipt.py --output ~/megalodon-owned-mac-receipt.json
```

The tool never replaces a file. If the `--output` file already exists, it is
refused before anything is installed or run. If the file appears while the
receipt runs, the receipt is printed but not saved.

The tool looks for each of Python 3.11 to 3.15 at the python.org and Homebrew
locations, then on `PATH` (or use `--python /absolute/path`, repeated). For
each one it creates a fresh environment outside the checkout and installs only
the core package from a `git archive` copy of the exact commit. It then runs the
three M1 sample commands above (13, 149 and 3 events, each `source_exhausted`)
and a read-only dashboard store read of all 165 events.

A Python running under Rosetta, or one built for the other architecture, is
recorded as refused instead of run. Versions not installed are listed as
missing.

If the hardware query is denied or returns a malformed value, the receipt
reports `hardware.architecture` as `unknown` and refuses the rows before
installation. A missing arm64 key only permits the Intel label when the
running process reports x86_64 and the translation check establishes native
execution. An inconclusive interpreter check also refuses that row. Retry in
ordinary Terminal with a new output filename. Keep the result on hold if
the query remains unavailable.

The JSON receipt records:

- the commit and tree;
- `sw_vers`, the Mac model and the architecture;
- each interpreter's version, source (python.org, Homebrew or other) and process architecture;
- each step's outcome.

It records no host name, user name, home path or event content.

The guided setup launcher, a dashboard listener or browser, the storage
negative controls, adapters, capture and privacy review are not part of it.
Apple Silicon and Intel need separate receipts. An owned-Mac receipt is
evidence for that one Mac; it does not change the platform catalog. The M1
hosted job runs this tool natively on each row to prove it, but a hosted run is
not an owned-Mac receipt.

## M2 — offline TShark adapter

Mirrors the Linux `megalodon.offline --source tshark` contract exactly:
non-root, private input/output directories, a fixed and reviewed executable
path, no live-capture permission, no raw-EVE conversion, no persistence
beyond the isolated report.

| Item | Linux | Proposed macOS equivalent |
| --- | --- | --- |
| Install source | Ubuntu `tshark` package | Homebrew `wireshark` formula (CLI-only; the GUI app is not required) |
| Fixed path | `/usr/bin/tshark` | `/opt/homebrew/bin/tshark` (Apple Silicon default prefix) or `/usr/local/bin/tshark` (Intel default prefix) — record which prefix the evaluation host used; do not treat one as canonical for both architectures |
| Capture permission | Declined at install (`wireshark-common/install-setuid boolean false`) | Not requested; this adapter never touches `/dev/bpf*` |
| First-run friction | None | Homebrew-installed binaries can carry a quarantine attribute; record the exact Gatekeeper/notarization state observed rather than instructing operators to disable Gatekeeper |

This is not only a path-resolution or packaging change. The current adapter
explicitly requires Linux and verifies capability state through
`/proc/self/status` in `megalodon/offline/common.py`; TShark receives its pinned
input as `/proc/self/fd/<fd>` in `megalodon/offline/tshark.py`. Those interfaces
are not a macOS admission or descriptor-identity contract.

M2 first requires a separately reviewed native design for unprivileged
admission, private descriptor-bound input, child-process ownership and cleanup,
timeouts, and output/resource limits. Reusing the closed metadata parser may be
possible, but neither its reuse nor a Homebrew executable proves those controls.
Do not weaken the Linux gate or substitute an unpinned pathname to make a macOS
probe pass. Until exact-platform negative fixtures and installed-tool receipts
exist, M2 remains not started and the adapter must refuse macOS.

## M3 — native live capture (deferred, not proposed)

macOS packet capture rides on the BSD BPF devices (`/dev/bpf*`) rather than a
third-party driver, which avoids the Npcap licensing question this project
deliberately sidestepped on Windows. That is a genuine long-term advantage —
but it is not evaluated here, and this document does not propose enabling it.
Before any M3 proposal:

- BPF device access on modern macOS requires either running as root or a
  dedicated helper that adjusts device group/permissions at boot (the model
  Wireshark's own `ChmodBPF` launch daemon uses) — that helper is
  out-of-scope infrastructure this repository has not built or reviewed;
- the same single-thread, bounded-queue, fail-closed discipline used for the
  Linux Scapy adapter would need its own macOS-specific review, not an
  assumption that the Linux adapter runs unmodified;
- as with Linux, an operator's authorization to observe the traffic in
  question is a precondition, not a technical detail.

## Non-goals

This document does not propose macOS support for the firewall-plan backend.
macOS's packet filter (`pf`) is architecturally distinct from Linux
`nftables` and would need its own plan-only design, not a port. This document
also does not change any existing Linux or Windows acceptance record.
