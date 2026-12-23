# Audit-write failure and retention boundaries

Status: ● implemented per-event ingestion transaction handling plus standalone
write regression coverage, a finite storage high-water stop, and an internal
preview-bound retention batch. [Issue #28](https://github.com/bartytime4life/MEGALODON/issues/28)
is closed as a documentation/test gate; operator retention choices and native
operational acceptance remain OPEN. This is not production approval. The
[specification](../SPECIFICATION.md) and [security review](../SECURITY_REVIEW.md)
remain authoritative.

Current repository interpretation: one service event, all of its detections,
one policy-plan action per detection, their links, and run counters commit or
roll back in one transaction. Detector state is staged and advances only after
that commit succeeds. Standalone low-level writes retain their narrower
transaction boundary. These properties do not select a retention policy or
prove exactly-once ingestion, power-loss durability, or continuous operation.
The remaining operator-policy and operational-failure decisions are not closed
by issue lifecycle state.

## Capacity high-water stop

The writer `Store` accepts a bounded `max_database_bytes` setting. The checked-in
configuration defaults to 256 MiB and operators may select another value between
1 MiB and 4 GiB. The guard measures the private SQLite main database plus any
`-wal`, `-shm`, and rollback-journal sidecars through the already-verified
database directory. Before each event-bearing write, it rechecks identity under
the store lock and refuses the write with the fixed
`STORAGE_CAPACITY:HIGH_WATER` error when the observed size plus a bounded
256 KiB one-write reserve would cross the configured budget. No event transaction
is opened, no row ID is returned, and the writer does not purge, redirect,
compress, upload, or silently discard evidence. Run-finalization writes remain
available so a capacity-stopped intake can record a failed terminal receipt.
The standalone `firewall-plan`, `firewall-install`, and `block` audit writes
take the same stop: the command prints `megalodon: STORAGE_CAPACITY:HIGH_WATER`
(or another fixed `STORAGE_CAPACITY` code), prints no plan, and exits 2. Other
storage or I/O failures of those commands print a fixed path-free message and
also exit 2.

This is a preflight high-water control, not proof against a physical disk-full
condition or a guarantee that filesystem growth cannot race the next write.
The existing SQLite rollback and uncertain-commit handling remains authoritative;
a native storage-exhaustion test is still not a physical disk or power-loss test.

The application schema is explicitly marked as SQLite `user_version = 3`.
Startup validates the closed set of application tables and indexes, rejects
additional non-internal tables, indexes, triggers, and views, and checks the
normalized declared DDL, column, foreign-key, required-index, primary-key, and
uniqueness shape before enabling WAL. A fresh database is created atomically.
The version and schema are read, then created or validated, under one
`BEGIN IMMEDIATE` lock, so openers that meet a new database at the same time
(for example the HUD and a CLI command on first launch) all open it: one
creates the schema and the others validate it. A directory or database file
another opener created first is opened and validated like an existing one,
the first WAL switch waits out a concurrent writer for the busy timeout, and
the other openers' sidecar churn is waited out, re-verifying from scratch,
for up to 10 seconds.
Exact v1, unversioned-v1, and v2
layouts fail with `STORAGE_SCHEMA:MIGRATION_REQUIRED`; they are not changed by
ordinary startup. Partial, altered, extended, unsupported, and future layouts
also fail closed with fixed schema errors instead of being repaired or downgraded.

The explicit `database-migrate` command is the only v1/v2-to-v3 path. Run it with all
other MEGALODON processes stopped. On POSIX, the database must be in an
operator-owned mode-`0700` directory, and the source must be an owner-private,
regular, single-link database (normally mode `0600`). The migration refuses
symlink sources, hardlinks, public modes, unsafe sidecars, and missing files,
opens the source and newly created
backup with no-follow descriptors, and keeps those descriptors bound through
SQLite backup and validation. It fails if either pathname stops identifying its
opened file. The command creates a sibling `<database>.pre-v3.bak` without
overwriting any existing path, verifies it with SQLite `quick_check` and the
matching v1 or v2 structural contract, checks that the source did not change,
and applies the schema migration and version marker in one transaction. A pre-migration
failure removes only the backup path that still identifies the file it created;
a migration-stage failure rolls back the source and retains the verified backup.
POSIX creation uses mode 0600. Writer and reader startup require a stable
descriptor path through `/proc/self/fd` or `/dev/fd` for POSIX admission.
Absence is a fixed refusal. On Linux, SQLite reads the descriptor link
and reopens the pathname it names, so an ancestor directory swapped in between
could substitute another same-owner file under the expected name. On POSIX,
every connection that can write (`Store`, the AI receipt store and managed-evidence
segment writers) therefore proves after connecting that SQLite opened the
admitted inode, repeating the whole check a bounded number of times before
refusing `DATABASE_CHANGED`. If SQLite cannot open the pathname at all (for
example, an ancestor renamed away during its resolution), the connect refuses
`DATABASE_CHANGED` when the pathname, the admitted directory or an ancestor
changed since the baseline, and `OPEN_FAILED` otherwise, instead of raising a
raw `sqlite3.OperationalError`. On Darwin, where SQLite cannot create a
rollback journal through `/dev/fd/N`, all three writers connect by the
canonical admitted pathname after proving it names the admitted descriptor,
as `Store` already did. Descriptor enumeration uses `/proc/self/fd` if
`/dev/fd` is unavailable, refusing if neither can be listed. When SQLite reuses
a descriptor, the verifier checks the admitted directory's generation as well
as its ancestors, including for receipt and evidence writers.

On macOS, SQLite also needs the canonical filename to coordinate WAL reads.
`DashboardStore` and read-only evidence segment connections use the same
verified open as writers and check the filename SQLite reports before reading.
On Linux these readers use the descriptor path and check SQLite's reported
path without the writer's additional inode verification. A substituted
reader could show another file's rows.

Root or the runtime user must own each ancestor directory. Group or world
write permission is allowed only when a trusted sticky directory prevents
another user from renaming the next entry. Windows confidentiality and replacement
resistance remain part of the separately unverified private-directory/NTFS ACL
control. Re-running against v3 is an idempotent no-op. Version-2 run receipts
retain their original state with `receipt_version = 2` and a null reason; the
migration does not invent source exhaustion for an ambiguous legacy completion.

## SQLite lock preservation

On POSIX, closing any descriptor a process holds for a file releases all of
that process's `fcntl` locks on it, including those a live SQLite connection in
the same process holds: the database `SHARED` lock and the `-shm` dead-man-switch
and read/write-mark locks. Another process would then treat the WAL index as
unused and could reinitialize or truncate `-shm` under the live writer
(observed as `SIGBUS`). Rule: while a connection to a database may be open in
the process, MEGALODON never opens and closes a readable or writable descriptor
for that database or its `-shm`/`-journal` sidecars. On Linux, the database
descriptors held by `Store`, `DashboardStore`, managed evidence, and the AI
receipt store, the sidecar validator, and the capacity check's sidecar sizing
use `O_PATH` no-follow descriptors, which Linux never lets release POSIX
locks; mode normalization goes through a verified `/proc/self/fd` or `/dev/fd`
alias instead of `fchmod` and
runs only when the mode is not already `0600`. Every existing no-follow,
regular-file, single-link, owner, mode, and permission check and error code is
unchanged. `-wal` is read with an ordinary descriptor because SQLite takes no
locks on it. The Suricata store reads and OFD-locks its database descriptor,
so it keeps an ordinary one. Without `O_PATH` (Darwin), the sidecar validator
and the capacity check's sidecar sizing hold no descriptor at all, because
every write's capacity check would otherwise release the writing `Store`'s own
`-shm` locks. They inspect each sidecar with a no-follow `stat` and an access
check that refuse where the replaced open would (`ELOOP`, `ENXIO`, `EISDIR`,
`EACCES`), with the same error codes; a name replaced during that inspection
is looked up again, as an unlinked descriptor is. A non-`0600` mode is tightened with a
no-follow `chmod` by name, refused as `UNSAFE_SIDECAR` unless the name still
holds the inspected inode afterwards. Database descriptors there remain
ordinary ones, so the hazard remains while two connections to one database
share a process (for example a `Store` and a `DashboardStore`).

The [sidecar tests](../tests/test_storage_schema.py) change a temporary file
after the descriptor opens on Linux or between the two no-follow `stat`
calls on macOS. They check removal, replacement and the retry limit.
The separate [lock tests](../tests/test_sqlite_lock_preservation.py) read
Linux `/proc/locks`. Native macOS lock preservation remains unconfirmed.

On Linux with `O_PATH`, an absent or unusable
`/proc/self/fd` alias uses `/dev/fd` only if it names the held inode. If neither
alias is usable, identity inspection refuses with `ENOTSUP`, classified as
`STORAGE_PATH:OPEN_FAILED` for a database and `STORAGE_PATH:UNSAFE_SIDECAR`
for a sidecar (or the corresponding caller prefix). It never reopens an
existing inode with an ordinary descriptor as an availability fallback.
The descriptor-path admission rule still refuses an unanchored database path.
A newly created file whose descriptor cannot be converted to `O_PATH` is
closed before SQLite connects, and retained for inspection; opening refuses.

`tests/test_sqlite_lock_preservation.py` checks real Linux `/proc/locks` and
competing SQLite processes. Its alias-visibility tests simulate filesystem
behavior and do not establish restricted-filesystem acceptance.
`tools/probe_sqlite_lock_preservation.py` creates only disposable databases.
The `sqlite-lock-acceptance` CI job runs it as a non-root user in containers
with ordinary, absent, placeholder, and usable `/dev/fd`-only descriptor
filesystems. These use real
mounts and syscalls, without filesystem-call emulation. Test-image acquisition
is setup; each probe runs with networking disabled. Restricted cases use an
exported image as a disposable chroot. Only the container bootstrap has
chroot/set-ID capabilities; it drops groups and root identity before executing
the probe, which independently refuses root operation. No host security setting
is changed. The immutable pre-fix
baseline is a negative control for lock loss. Passing these bounded cases
does not establish behavior under every sandbox policy, filesystem or race.

## Dashboard read isolation

`DashboardStore` is separate from the writer `Store`. It requires an existing
schema-v3 database and never creates a directory/database, initializes or
migrates schema, changes `user_version`/journal mode, or exposes a write method.
On POSIX it anchors and rechecks the private parent and regular single-link
database descriptors, and validates any WAL/SHM coordination files before and
after reads. A missing, unsafe, linked, corrupt, replaced, or incompatible store
is refused before serving with a fixed, path-free error. Native NTFS ACL and
replacement evidence remains open under issue #27. Supported POSIX serving also
requires `/proc/self/fd` or `/dev/fd`; an environment without either stable
descriptor path receives `DASHBOARD_STORE:DESCRIPTOR_PATH_UNAVAILABLE`.

When no sidecars are observed, startup uses a short-lived
`mode=ro&immutable=1` connection only to validate the static schema without
creating WAL/SHM. This is not a quiescence claim: a writer starting during the
immutable open or changing entries after the stable generation sample
causes refusal; a writer accepted between those points is revalidated through
the later normal connections. The immutable connection is never used for served
data. An unserved normal connection next
establishes any required WAL/SHM files and validates them as private, regular,
single-link files. While that connection remains open, startup opens the final
`mode=ro&cache=private` connection. Before any schema query, SQLite's
`database_list` must report the configured private path for the held database
descriptor. Final schema validation, closing the coordination connection, and
every served read must preserve the same parent directory-entry generation and
path/descriptor identity. Use a dedicated database directory: any entry-level
change, including an unrelated file rename, forces restart rather than letting
SQLite retain an unlinked main or sidecar file.

A writer opening or closing the same database creates and removes sidecar
entries, so an open can observe a directory-generation change or a momentarily
mixed WAL/SHM set. In that case only (`DIRECTORY_CHANGED` or
`UNSAFE_SIDECAR_STATE` during the open), every connection of that attempt is
closed unserved and the whole open sequence -- identity and sidecar validation,
the preflight choice, fresh generation baselines, and the served-connection
proofs -- is repeated after a short growing pause, for up to one second. The
kept connection is always one whose own attempt passed every check, so a retry
accepts nothing a single attempt would refuse. A change that persists for the
whole bound still refuses, every other refusal is final, and served reads keep
their per-read identity and generation checks.

The served connection enables `PRAGMA query_only=ON` and installs a
deny-by-default SQLite authorizer. It permits only `SELECT`, `count`, and reads
of the summary inputs or the five public detection columns; it denies `ATTACH`,
DDL/DML, write PRAGMAs, internal row-ID reads, and private-column reads. SQLite
3.22.0 is the minimum because that release added supported read-only WAL access.

Summary counts are four scalar counts in one `SELECT`, hence one SQLite read
snapshot. Recent detections select exactly `detected_at`, `rule_id`, `severity`,
`src_ip`, and `message`, ordered by the indexed public `detected_at` field;
private destination/evidence/recommendation/suppression columns and internal IDs
are neither selected nor decoded. Successful WAL reads can create private
coordination entries during the unserved startup step and can later update their
contents in the already verified directory. They do
not mutate the main database, schema, version, journal mode, or application
rows. Missing or incompatible no-sidecar databases and unsafe symlink paths are
refused without creating WAL/SHM. A runtime identity, sidecar, or directory
generation refusal returns a fixed generic HTTP `503`; it does not disclose the
diagnostic cause or configured path to the browser.

`/api/summary` and `/api/events` are separate reads, not a shared SQLite
snapshot. A browser comparison of successive `high_or_critical` summary totals
is not an ingestion receipt, unique-alert count, or terminal alert lifecycle;
[#67](https://github.com/bartytime4life/MEGALODON/issues/67) now has this
per-event integrity slice, but exact-head review remains a gate and no durable
alert lifecycle follows. The 200-row API ceiling and 12-bin browser timeline bound
only this projection and do not close the detector/capture/storage resource gate
in [#68](https://github.com/bartytime4life/MEGALODON/issues/68).

The success receipt reports only the fixed backup state `created`, not the
configured filesystem path. The operator can derive the local sibling name from
the reviewed configuration and fixed `.pre-v3.bak` suffix without copying a
personal or case directory into shared logs.

Retain the backup until operational verification. To recover, stop all MEGALODON
processes, preserve the failed database and its `-wal`/`-shm` sidecars for
investigation, copy the backup to a new private path, and point a reviewed config
at that copy. Run `database-migrate` on the copy if it is v1 or v2, then point the
reviewed runtime config at the migrated copy. Do not overwrite either database in
place. This repository does not automatically restore, delete, rotate, upload, or
claim secure erasure of backups.

## What a successful write means

`Store.record_event_bundle()` holds the store lock from `BEGIN IMMEDIATE` through
one explicit commit. The transaction inserts one event, its run association, all
detections, one action decision for each detection, each detection/action link,
and increments processed/detection/action counters. Any exception before commit,
including an interruption, rolls the transaction back. A success row ID is
returned only after commit.

`MegalodonService.process()` serializes detector evaluation and uses a bounded
undo journal for provisional window, exact port-frequency, and cooldown
changes; it does not copy or traverse a whole source port window per event.
Only one unresolved preparation is allowed, and reentrant preparation is
refused. High-water and source-LRU changes wait for commit. Removing a synthetic
storage fault and retrying the same event therefore produces the same decision;
the failed attempt did not consume state.
Policy planning remains non-executing and may run before persistence, but no host
action is authorized or applied.

Do not convert an exception into an audited-success receipt or retry blindly.
If commit outcome is uncertain, the writer is poisoned and returns the fixed
`INGESTION_RUN:RECONCILIATION_REQUIRED` result. No later write is accepted on
that connection. After reopen, bounded readback exposes `running` and already
classified receipts; an exact run-ID/started-at operation can preserve its rows,
re-derive counts, and mark it `reconciliation_required`. It cannot label the run
complete or decide whether an upstream event should be replayed.

Run finalization re-derives all three counters from run, detection, and action
links. A mismatch becomes `reconciliation_required`, never the requested
terminal success. Once terminal, those counters are historical ingestion
receipts and are not decremented by later use of the internal retention hook.
Natural source exhaustion, operator event limit, interruption,
and failure have distinct closed reasons. These guarantees are per event, not
one transaction for a whole run. There is no upstream ID, automatic retry,
duplicate suppression, or exactly-once recovery. A crash after database commit
but before detector-state commit can lose in-memory continuity on restart. No
software receipt here guarantees survival of power loss or faulty storage. See
[ingestion integrity and reconciliation](ingestion-integrity.md) for the exact
state matrix and operator sequence.

## Retention decision matrix

These are two independent policy decisions. Neither currently has an operator-
selected duration or byte budget, and a decision for one row does not authorize
the operation in the other.

| Data class | Included evidence | Cutoff/budget basis | Authorized surface today | Required operator decision |
| --- | --- | --- | --- | --- |
| Live SQLite audit | `events`, `detections`, `actions`, plus the database's WAL/SHM sidecars | One timezone-aware cutoff normalized to UTC; one explicit 1–256-row batch limit; separate finite database/disk stop budget | Configured `Store` high-water intake stop plus internal preview/apply API; no CLI, timer, default cutoff, policy choice, or automatic purge call | Retention duration, capacity threshold, intake-stop point, backup interaction, owner, review/confirmation and recovery procedure |
| Standalone offline reports | One complete private `offline-run-v1` report set and its fixed files | Case/run policy based on completion and operator inventory; never SQLite row timestamps | No deletion API, filesystem sweep, scheduler, or dashboard control | Retention duration, case closure authority, storage budget, backup/export relationship, exact selected run sets and recovery procedure |

`Store.preview_purge()` starts a read transaction and returns only
`retention-purge-v1`, a path-free digest of the descriptor-backed store identity,
the normalized UTC cutoff, the batch limit, exact per-table candidate counts,
the total, a saturation flag, and a token bound to the ordered candidate IDs.
It does not mutate rows. The default preview limit is 100 and every limit must be
a native integer from 1 through 256. `batch_full = true` means only that the
preview filled its limit; it is not a completeness claim.

`Store.purge_before()` has no implicit mode. It requires the exact preview
cutoff, limit, and token, takes an immediate transaction, recomputes the same
finite candidate set, compares the token, and deletes only those IDs. Detections
are removed before events, and an event is eligible in that batch only when no
non-candidate detection still references it. An action is likewise eligible only
when no non-candidate detection/action link would be severed. Actions use any
remaining slots.
The success receipt reports exact committed deletion counts and `complete`,
which is true only when no eligible detection, orphan-safe event, or action
remains for that cutoff in the committed transaction. A later concurrent write
can of course add new eligible data, so the receipt is not a permanent database
state claim.

Preview and apply both refuse an unrelated open transaction and any ingestion
run in `running` (`RETENTION:ACTIVE_RUN`) or `reconciliation_required`
(`RETENTION:RECONCILIATION_EVIDENCE_HELD`) state. The second is not an active
run: that terminal classification preserves its evidence and has no resolve or
evidence-disposition transition yet, so it keeps retention refused until that
separately reviewed decision exists; stopping ingestion does not clear it.
`running` takes precedence when both are present. Apply also refuses malformed
or stale tokens, database-path replacement, and candidate row-count mismatch.
Any statement failure rolls the whole batch back. Rollback failure or uncertain
commit poisons the writer and returns `RETENTION:RECONCILIATION_REQUIRED` without
a success receipt. The token is freshness binding, not user authentication,
authorization, or a durable audit log. It intentionally contains no path or row
contents and may be carried across a clean reopen of the same inode.

## Failure behavior matrix

| Failure | Required observable outcome | Recovery boundary |
| --- | --- | --- |
| Configured SQLite high-water | The preflight raises before the event transaction; no row ID or success receipt is returned and prior committed rows remain truthful | Stop intake, preserve the store, review the budget or retention decision, then reopen/verify before resuming |
| SQLite page budget / physical storage exhaustion | The failing write raises; no row ID or success receipt is returned; prior committed rows remain truthful | Stop intake, preserve the store, free or provision reviewed local capacity, then reopen/verify before resuming |
| Database open/create permission denial | Initialization raises and no usable `Store` is returned | Correct the selected private location/permissions outside MEGALODON; no fallback directory or upload |
| Bundle statement failure | The event, detections, actions, links, and counters all roll back; detector state does not advance | Investigate the fixed failure class; do not retry until input identity and policy permit it |
| Commit outcome uncertain | No clean-state claim; the writer is poisoned and the run remains discoverable | Stop intake, reopen for bounded readback, and explicitly reconcile the pinned run without replay |
| Handled interruption | The active bundle rolls back and finalization records `failed/interrupted` when possible | SIGINT/SIGTERM handling is not power-loss or kill-proof durability evidence |
| Hard kill, rollback failure, or terminal-write uncertainty | No automatic completion or retry; a `running` receipt blocks a new run | Preserve database and sidecars, stop every writer, then perform exact operator reconciliation |
| Retention preview changed before apply | The apply returns `RETENTION:STALE_PREVIEW`; no candidate row is deleted | Obtain a new bounded preview after checking store and ingestion state; never substitute a count or old token |
| Retention statement or row-count failure | The entire finite batch rolls back and no success receipt is returned | Preserve the store, investigate the fixed failure class, then preview again only after the cause is resolved |
| Retention commit or rollback uncertain | The writer is poisoned, returns `RETENTION:RECONCILIATION_REQUIRED`, and accepts no later write | Stop all access, preserve database and sidecars, reopen for readback, and reconcile externally before any new retention attempt |

Diagnostics and shared receipts must remain bounded and metadata-only. They may
name a fixed failure class, counts, UTC cutoff and synthetic test identity, but
must not include audit rows, addresses, packet material, credentials, or personal
paths.

## Recovery contract boundary

The [SQLite recovery workflow](sqlite-recovery-contract.md) is the explicit
recovery layer above these storage behaviors. Its CLI backs up the configured
store with SQLite's online-backup API and restores a digest- and
manifest-verified artifact only to a new inactive destination. It retains the
contract's fixed limits, closed reason codes, path-free terminal receipts, and
fault matrix. It adds no `Store` mutation, dashboard surface, ordinary
live-file copy, in-place restore, overwrite, cleanup, retention, migration,
repair, or configuration activation.

The existing `.pre-v3.bak` path remains limited to explicit v1/v2 schema
migration. It must not be presented as implementation of the general recovery
contract. Conversely, a schema-v3 backup receipt cannot authorize
migration or select the restored destination for runtime use.

## Reproducible synthetic confirmation

From the repository root in its supported test environment:

```bash
python -m compileall -q megalodon tests
python -m pytest tests/test_storage.py tests/test_storage_failures.py tests/test_storage_schema.py tests/test_retention_batches.py tests/test_dashboard_store.py tests/test_dashboard_binding.py tests/test_cli.py tests/test_ingestion_runs.py
```

The failure suite covers standalone writes plus every event-bundle stage with a
statement failure, an uncertain commit, and SQLite query-only refusal.
It also exercises a real fixed SQLite page budget until `SQLITE_FULL`, an
injected connection permission denial, and SQLite progress interruption. The
transaction cases verify closure, prior-row preservation, visibility from a
separate connection, successful recovery writes and reopened-database counts.
They prevent tentative failed rows being committed by the next call.
Retention cases cover strict finite limits, path-free non-mutating previews,
cutoff/limit/store/candidate token binding, stale and malformed refusal, clean
restart, exact per-transaction deletion ceilings, terminal completion, active
and ambiguous-run refusal, unrelated transaction refusal, path replacement,
whole-batch rollback, and uncertain-commit poisoning.
Only synthetic temporary databases and fixed test triggers are used.
The schema-lifecycle cases separately cover fresh creation, explicit legacy
migration, required-migration refusal, backup preservation/non-overwrite,
idempotence, partial and altered schema refusal, future-version non-mutation, and
atomic rollback for initial creation and the v1/v2-to-v3 migration.
The dashboard-store cases cover no-create refusal, private path/object identity,
URI encoding, query-only/authorizer enforcement, incompatible no-sidecar refusal,
exact-field indexed SQL, one-statement summary snapshots, coherent returned
counts when a WAL commit overlaps execution, committed-versus-uncommitted WAL
visibility, a writer starting during immutable preflight, transient public-path
replacement, between-request sidecar ABA replacement, and fixed browser-facing
read failure. On macOS, the [path tests](../tests/test_dashboard_store.py)
separate a missing filename from an open redirected to a temporary public
directory. The first must fail without SQL. The second may run only
`PRAGMA database_list` before refusing the connection. Neither case may leave
a journal, WAL or shared-memory file in the public directory.
The ingestion-run cases cover source exhaustion, event-limit, interruption, and
failed terminal reasons; event/detection/action provenance; derived counters;
malformed reached and deliberately unread suffixes; stage rollback; detector
retry state; uncertain-commit poisoning; concurrent-start refusal; bounded orphan
readback; target-pinned idempotent reconciliation; and legacy v2 preservation.
They use only synthetic metadata and temporary databases.

The PR execution receipt must separately record its exact head/base, environment,
full-suite result, and independent review state.
Injected permission denial is not an operating-system ACL test; SQLite's page
budget is not a physical disk-full test; progress interruption is not a process
crash or power-loss test. Those native environments remain unproved.

## Retention decisions still required

The operator must separately review finite retention periods and storage
budgets for the SQLite audit database and for standalone offline report sets.
The checked-in writer default is a 256 MiB high-water stop; an operator may
select a different bounded value in configuration before collection. The
high-water stop does not purge rows or sidecars. SQLite/WAL/SHM files are not
offline reports, and permission to remove one class never authorizes deleting
another.
Use explicit timezone-aware UTC-normalized cutoffs; no ambient local timezone,
scheduler, default cleanup, dashboard control, or destructive command is
introduced. The internal preview/apply methods are library primitives, not an
operator workflow: they do not choose the cutoff, authenticate an operator,
record approval, inventory backups, or schedule another batch. Counting rows in
a live database does not authorize deletion; only the exact preview token can
bind one later transaction, and every subsequent batch requires a new preview.
Deletion is not a secure-erasure or backup-retention guarantee. Private parent
directories and SQLite sidecars require deployment review; native Windows ACL
acceptance remains unproved after #27's closed handoff. Stop intake on unresolved storage
failure; do not silently redirect evidence, purge history or upload a backup.

Independent review, physical storage-exhaustion/permission/interruption evidence,
and operator policy values remain separate gates. Closed #3 records the
owner-directed review workflow; it did not establish an enforced independent-human
approval floor.
No timer, filesystem sweep, command/dashboard deletion surface, firewall action,
or telemetry sharing is authorized by these tests or this document.

## Transaction semantics references

- [Python 3.11 SQLite connection context manager](https://docs.python.org/3.11/library/sqlite3.html#how-to-use-the-connection-context-manager).
- [SQLite FAIL conflict behavior](https://www.sqlite.org/lang_conflict.html).
- [SQLite deferred foreign-key constraints](https://www.sqlite.org/foreignkeys.html#fk_deferred).
- [SQLite URI filenames and `mode=ro`](https://www.sqlite.org/uri.html).
- [SQLite `PRAGMA query_only`](https://www.sqlite.org/pragma.html#pragma_query_only).
- [SQLite read-only WAL behavior](https://www.sqlite.org/wal.html#read_only_databases).
