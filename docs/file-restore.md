# Restore files from a verified backup

`megalodon recovery files` brings back files you name from a backup you have
approved. It writes them to a new private folder and checks each one after
writing. It never replaces a file on the running system.

Linux and macOS only. Everything runs on this machine; nothing is sent.

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/file-restore-narrow.svg">
  <img src="../assets/docs/features/file-restore.svg" alt="Five steps. Plan, approve, restore into a new folder, put the file back yourself, then verify. Files in use are never replaced for you." width="1200">
</picture>

*The steps as they work at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc). Tested with made-up files.*

## Before you start

* **Verified evidence.** The three records in
  [host-backup evidence](host-backup-evidence.md) must verify now: the backup
  receipt, the independent restore test and your own trust record. They last
  seven days at most. If they have expired, the restore is refused until a new
  test is approved.
* **A tar archive.** Plain, gzip, bzip2 or xz. Its SHA-256 must be the
  `artifact_sha256` in those records. Other backup formats, such as a restic or
  Borg repository, are not read. The archive must belong to you or root, and no
  other account may be able to change it.
* **A private folder** for the plan and the restored copy, such as one made
  with `mkdir -m 700 ~/recovery`.

## 1. Plan

```bash
megalodon recovery files plan /mnt/backup/host.tar.gz \
  --file /etc/ssh/sshd_config --file /etc/hosts \
  --plan ~/recovery/plan.json
```

This lists each file's size, mode and owner in the backup, and prints
`plan_sha256`. Nothing is restored. The plan file (mode 600) also holds each
file's SHA-256. Keep it private: the digest of a short secret can be guessed.

Name files, not folders. Links, devices, a path that appears twice in the
archive and a path containing `..` are refused. The limits are 200 files, 1 GiB
a file and 4 GiB in all.

## 2. Approve and restore

Read the list. To approve exactly that plan, give its SHA-256:

```bash
megalodon recovery files restore /mnt/backup/host.tar.gz \
  --plan ~/recovery/plan.json --approve PLAN_SHA256 --to ~/recovery/restored
```

An edited plan, another archive, or evidence that was withdrawn or replaced is
refused before anything is written. `restored` must not exist yet, and the
folder holding it must be open to your account only. System folders such as
`/etc` are not, so they are refused.

The copies have mode 600 and belong to you. Each is read back from disk and
compared with the plan. The receipt says `completed` only when all of them
match. If a write fails part-way, the receipt says `failed` and the folder stays
for you to look at. Nothing is deleted.

## 3. Put files back, then check

Putting a file back is your step. Compare it with the current one first: the
backup is older, and may undo an update or your own edit. Set the mode and
owner the plan lists. Then check the running system against the same plan:

```bash
megalodon recovery files verify \
  --plan ~/recovery/plan.json --plan-sha256 PLAN_SHA256 --root /
```

`verify` is read-only. Each file is `matches`, `differs`, `missing`,
`not_a_regular_file` or `unreadable` (no permission, or a link in the path). It
also says whether the mode and owner are as backed up. It works before you
restore too, to see which files have changed.

| Exit code | Meaning |
| --- | --- |
| 0 | The step finished; for `verify`, every file matches |
| 1 | `verify` only: at least one file does not match |
| 2 | Refused, or the restore failed |

## Why live files are not replaced

Host restoration was held until a separately authorized design existed. This
design keeps the reasons for that hold:

* A working backup is not advice to go back to it. AIDE changes can be ordinary
  updates, so `restore_eligible` stays false in Setup.
* The digests match reviewed bytes. They are not signatures, and do not show
  that the backup was clean.
* The tested [database restore](sqlite-recovery-contract.md) also writes only to
  a new destination.

There is no HUD button, schedule, response action or model access for this.
Extended attributes, ACLs, SELinux labels and timestamps are not restored.

## What has been tested

[Synthetic tests](../tests/test_file_restore.py) cover the three steps, the
refusals above, a full disk, a failed write and a copy changed before the read
back. No restore from an owner's real backup has been recorded, so that
acceptance is still open.
