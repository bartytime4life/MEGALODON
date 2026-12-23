# Rehearse an archive restore on Linux

This exercise uses a newly generated schema-v3 database and the installed MEGALODON SQLite recovery engine. It takes no arguments, cannot select an operator file and never opens the managed evidence catalog. It creates a private temporary folder in /dev/shm and requires 256 MiB free there. On a typical Linux desktop this is memory-backed storage, which can use swap. There is no disk fallback.

Run from the extracted kit or repository root in a regular desktop terminal. No pytest or sudo is needed.

```bash
"${XDG_DATA_HOME:-$HOME/.local/share}/megalodon/current/venv/bin/python" -IB tools/archive_rehearsal.py
```

The launcher checks the installed wheel against its local records. It needs the reviewed sibling files megalodon_tester.py and preview_rollup.py. It prints aggregate JSON and removes its disposable workspace on normal exit. An external kill can interrupt cleanup.

## Read the receipt

A PASS requires a native backup, rejection of a mismatched digest, a worker exit during an SQLite page copy, refusal to overwrite the interrupted destination and a native restore to a different file. The worker uses the SQLite backup API directly. The application and operating system stay running.

The verifier compares every generated event, ingestion links and run receipt. It replays the recovered events through the conversation preview and rechecks both source and archive fingerprints. The fixed fixture contains 49,823 events, 3,238,496 recorded bytes and 98 conversation summaries. Counts here belong only to this synthetic distribution. BLOCKED identifies an incomplete rehearsal. Preserve any existing real evidence and review the reported stage.

## Boundaries

This is a disposable restore test. It creates no lasting archive, authenticates no historical material and does not test hardware loss, power failure, catalog publication or restoration of real evidence. HOLD remains in force. A real archive requires a separate destination, explicit retention decision and verified restore before any change to a protected source. Do not release protected history based on this receipt.
