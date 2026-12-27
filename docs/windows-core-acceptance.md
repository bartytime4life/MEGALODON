# Native Windows core acceptance v1

[Windows desktop lifecycle work](windows-field-guide.md#path-to-a-supported-update) has its own checklist. A passing Demo, rule refresh or shortcut switch cannot fill the ACL, storage, process or browser fields in this contract.

**Manual review and native acceptance are separate.** On builds with the [Setup → Apps checklist](gui-quick-start.md#2-check-this-computer), the first answer enables a private receipt. A partial review is valid as a record of what you answered. Keep installation status unknown and use the acceptance criteria below for a native result.

Status: **EVALUATION CONTRACT AND SYNTHETIC NEGATIVE CONTROLS; NATIVE SUPPORT
UNPROVED.** This document implements the bounded planning/test-fixture slice in
[issue #27](https://github.com/bartytime4life/MEGALODON/issues/27). It follows the
canonical [platform baseline](platform-baseline.md) and does not add a driver,
analyzer, firewall backend, service, installer, privilege, or support claim.

When native Windows Python serves the dashboard, **Setup → Apps** offers
publisher links for Python, Git, Wireshark with TShark, ClamAV, osquery,
Suricata, YARA and Ollama. Check the publisher, architecture and optional
components before running a download. These links do not check installation
status, run installers or enable services. WSL uses the Linux view.
[Mac setup](macos-install-readiness.md) has separate controls.

The machine-readable matrix is
[`contracts/platform/windows-core-v1/acceptance.json`](../contracts/platform/windows-core-v1/acceptance.json).
Its historical inspection basis is
`7435eee1503f76b6b07ccbc45278f4ad71aec4cf`; that baseline is not an execution
target. Because a file cannot embed the SHA of a commit that contains itself,
the exact candidate commit and tree must come from the current PR or operator
handoff receipt and must be recorded with the native result.
`synthetic_reusable` means a test is a candidate for native execution; it does
not mean that test has run on Windows. `native_receipt_required` identifies a
boundary that Linux execution or platform monkeypatching cannot settle.

## Acceptance matrix

| Feature | Current evidence | Required native W1 evidence | Promotion boundary |
| --- | --- | --- | --- |
| Metadata validation and bounded JSONL/sample processing | Portable-looking deterministic tests; no native result | Standard CPython 3.13 on maintained Windows 11 x64; exact-head selected tests and CLI sample/JSONL receipts | May be called tested only for the recorded OS/build/interpreter |
| Fixed detectors | Deterministic synthetic acceptance fixtures | Same fixtures on native W1 with exact counts and no blanket skips | Does not establish real-world detection accuracy |
| Windows Update history | Synthetic events, Python result checks and a Windows PowerShell 5.1 fixture replacing COM activation | Exercise the fixed reader on Windows against the fixture, then review an authorized machine separately | Hosted fixture results cannot verify live COM, an installed KB or supplier applicability |
| Windows maintenance inventory | Synthetic Defender and Store objects through Windows PowerShell and a simulated read-only board registry | Confirm fields, privacy and incomplete results on an authorized Windows system | Fixtures cannot prove live provider availability or hardware compatibility |
| SQLite audit | Linux transaction/failure tests | Local non-synced NTFS database plus WAL/SHM behavior, transaction tests, reopen/integrity result and ACL inventory | Temporary-directory success or POSIX modes do not certify privacy |
| Read-only dashboard | Linux DOM/API/bind tests | Numeric loopback listener readback and real native browser/API flow, including error recovery and no mutation endpoints | No remote bind, proxy, tunnel, or authentication claim |
| Private storage | Documentation only | Reviewed owner/access entries for checkout, database, WAL/SHM and any receipts; reject redirected/shared locations | Displaying an ACL is not remediation or approval |
| Offline analysis/projection | Linux-only implementation | Deterministic `LINUX_REQUIRED`; use a separately validated Linux guest for supported analysis | Installing Windows Wireshark/TShark does not enable the adapter |
| Live Scapy capture | Unsupported | Bounded Linux-only refusal before Scapy import or interface access | No Npcap/driver installation or substitution |
| nftables planning | Unsupported | Bounded Linux-only plan refusal before executable discovery; live apply is always refused first | No Windows Firewall translation or host change |

## Native execution handoff

Obtain the exact candidate commit and tree from the current PR or reviewed
operator handoff, verify both after a fresh detached checkout, and confirm that
the checkout contains this matrix. Do not substitute `repository_baseline` or a
branch name. Run the matrix's exact selected paths and node IDs in a non-elevated,
local, non-synced directory. Record Windows edition/build, x64 architecture, the
exact standard CPython 3.13 version, dependency resolution, commit/tree, and every
selected test's pass/fail/skip count. Exercise sample and bounded synthetic JSONL
only. Do not use a live interface, real telemetry, offline analyzer, firewall
command, service, scheduled task, Administrator session, or security exception.

Before opening SQLite, inventory the target NTFS owner and access entries. After
the synthetic writes, inspect the database and any `-wal`/`-shm` sidecars, reopen
the database, run the existing integrity/transaction checks, and record only
bounded metadata. Do not publish paths containing personal data, database rows,
addresses, or the database files themselves.

For the UI, start the foreground server on `127.0.0.1`, read back the native
listener, and use a real local browser to test the current summary/events API,
five-field projection, text/review-priority/exact-rule/time filters, the
at-most-12-bin timeline, sequential priority-count states, keyboard controls,
pause/hidden polling, and recovery. Verify the explicit no-capture-health and
no-alert-lifecycle labels. Stop the server manually. A source assertion or CI
server process is not a native Windows 11 browser receipt.

## Owned-PC receipt tool

`tools/windows_owned_receipt.py` runs most of the handoff above and writes one
JSON receipt. Use your own Windows 11 x64 PC, an ordinary PowerShell window, Git
and standard CPython 3.13. Clone into a new local folder that no cloud service
syncs, check out the reviewed commit, then run this from that folder:

```powershell
py -3.13 -I -B tools\windows_owned_receipt.py --output "$HOME\megalodon-owned-windows.json"
```

It copies the exact commit into a private temporary folder, installs the core
and test tools there from PyPI, and removes the folder afterwards. It ends with
one of these lines:

| Line | Meaning |
| --- | --- |
| `RESULT: PASSED` | Every check the tool runs passed. The items under `not_run` are still open. |
| `RESULT: INCOMPLETE` | Nothing failed, but a check could not run, such as Microsoft Edge missing. |
| `RESULT: FAILED` | The failed checks are listed below the line and in the receipt. |
| `RESULT: STOPPED` | It refused to start or could not finish. No receipt was written. |

| Native evidence | What the tool checks |
| --- | --- |
| Edition, build, architecture and CPython | Reads them, and refuses anything but Windows 11 x64 with CPython 3.13 in a window without administrator rights |
| Selected tests | Runs every test the matrix names, with pass, fail and skip counts for each feature |
| Access lists | Reads the owner and entries of the working folder, database, `-wal` and `-shm`. Any account besides you, SYSTEM and Administrators fails the check |
| SQLite | A second writer is refused, the database reopens with its integrity intact, and the two side files are gone after closing |
| Dashboard | Listens only on `127.0.0.1`, returns the five event fields, refuses a write and a foreign host name, and stops when told to |
| Browser | One page load in headless Microsoft Edge draws the stored event count |
| Unsupported operations | Each of the five refuses with its exact message |

**Still needs a person:** the filters, keyboard controls, pause and recovery in a
visible browser window, an access review of the checkout, and independent review.
The receipt lists these under `not_run`. It names no account, computer or folder.

The `windows-synthetic-core` job rehearses the tool with `--hosted-rehearsal`,
which allows its elevated Windows Server runner and marks the receipt as a
rehearsal. That run is not a W1 receipt. No owned-PC receipt has been recorded.

## Unsupported-operation controls

The runtime refuses Windows Scapy capture and nftables planning before optional
imports or executable discovery. Every live-apply route, on every platform,
returns its fixed evaluation-release diagnostic before configuration, platform,
executable, privilege, or subprocess work. The existing offline command and the
offline-dashboard projection return `LINUX_REQUIRED` before POSIX descriptor or
ownership operations. Tests use only platform substitution and forbidden-boundary
sentinels; they do not emulate a Windows kernel, NTFS, Winsock, browser, or
process model.

## Evidence and lifecycle rules

Keep the Ubuntu 24.04/Python 3.11 job named `test` unchanged and required. A
`windows-synthetic-core` pull-request job is additive. It selects only the
matrix's `synthetic_reusable` tests, records the exact PR head/tree and hosted
runner details, reports actual pytest counts or `not_run`, and names the
`native_receipt_required` checks its test selection leaves unrun. Its last step
rehearses the [owned-PC receipt tool](#owned-pc-receipt-tool). This hosted Windows Server result is
not a native Windows 11 W1 receipt; dependency versions are constrained but
Windows wheel bytes and the runner image are not locked by the Linux CI
wheelhouse. Skipped Linux-only operations are negative evidence, not positive
feature passes. Do not promote the capability catalog from `evaluation_only`
until the native receipts
above exist at one exact head and have independent review. Green hosted checks,
a merged PR, or issue closure do not supply that review.

### Windows maintenance inventory validation

The existing inventory selector includes `tests/test_maintenance_snapshot.py`.
On Windows its empty-set test loads the native API and enumerates an empty
in-memory SetupAPI list. It never asks for the runner's devices. Synthetic
records cover driver state, application views and output bounds. Neither
test verifies a real workstation. For a separate authorized Windows 11 lab
run, follow the [offline kit instructions](windows-maintenance-kit.md).
Compare a sample of local versions with Installed apps and Device Manager.
Record the commit, kit digest, elapsed time, reader outcomes and discrepancies
privately. Do not attach inventory reports to CI or a pull request.
