# MEGALODON tester for Linux

Run the [tester](../tools/megalodon_tester.py) from a reviewed checkout under your ordinary Linux desktop account. Never run it with sudo.

## Before installation

```bash
python3 -IB tools/megalodon_tester.py --preflight
```

Use the Python you plan to install with. This standalone check verifies Python 3.11+ and imports `sqlite3`, `tomllib`, `venv` and `ensurepip`. A blocked check exits 1. See [Linux setup](../INSTALL.md#linux-reference-desktop) for package guidance. You can add `--format json` or `--format html`.

### Directory permissions

The same command checks seven Linux installation directories and their parent paths. Reports use symbolic names so they can identify a problem without printing your home directory or custom paths. The defaults for `XDG_DATA_HOME` and `XDG_CONFIG_HOME` are `~/.local/share` and `~/.config`.

| Directories | What to check |
| --- | --- |
| `~/.local/bin`, `$XDG_DATA_HOME/applications`, `$XDG_DATA_HOME/icons/hicolor/scalable/apps` | Your account must own existing directories. Group and other users must have no write permission. A launcher directory with mode `0775` is blocked. |
| `$XDG_DATA_HOME/megalodon`, its `releases` and `data` subdirectories, and `$XDG_CONFIG_HOME/megalodon` | Existing directories must belong to your account and exclude group and other access. |

Preflight rejects symbolic links, non-directories, unreadable metadata and parents owned by anyone except you or root. A sticky parent may allow shared writes. The destination itself must meet the stricter rules above. An absent destination can pass when its nearest existing parent permits writing and traversal.

If blocked, inspect the named directory or ancestor and review intended sharing before making changes. Rerun the check with the same account and environment. A pass is a snapshot. The installer still validates paths when it runs. Preflight never creates a test file, changes permissions, starts the HUD or contacts a model. Run installed checks separately.

## First run

From the repository root in Bash, set the active interpreter and run the checks you want. The first command after the assignment stays offline. Open the HUD for the second command, which also reads local installation evidence and checks the managed HUD.

```bash
app_python="${XDG_DATA_HOME:-$HOME/.local/share}/megalodon/current/venv/bin/python"
"$app_python" -IB tools/megalodon_tester.py --fixtures
"$app_python" -IB tools/megalodon_tester.py --fixtures --desktop
```

If the interpreter is missing, check `"$HOME/.local/bin/megalodon-manage" status`. For an isolated wheel, use that virtual environment's Python and omit `--desktop`. An editable checkout or the system interpreter is outside the installed-wheel check. Isolated mode prevents a checkout on the import path from substituting for the installed package. The tester assumes a trusted local interpreter and installation.

## Check one build claim

An ordinary run compares installed package files with their local wheel RECORD and prints the package SHA-256. A matching local record cannot authenticate a publisher. To check an independent claim, add `--expect-package` with a reviewed MEGALODON **package digest**, which differs from a Git commit ID and from the hash of a wheel archive. A mismatch stops all further checks.

For example, this reference is for package files at [6dc803b6](https://github.com/bartytime4life/MEGALODON/commit/6dc803b6003316db3b5ee059e92f7cee26b3f57e) only. A different release may legitimately produce a different digest.

```bash
"$app_python" -IB tools/megalodon_tester.py --expect-package efe43adf8944d18796d2e76046c167d9e5b5fd20620c88eaa822bdb8b1668f32
```

The digest covers installed `megalodon/` files, excluding Python cache directories. It excludes the tester, third-party dependencies and release metadata. A package match does not identify a unique commit. Several commits can share identical package contents. The tester bounds the input to 8 MiB per file and 32 MiB in total. Running the tester does not modify recovery limits.

## What the checks mean

**Read results in order.** A wheel can match its supplied digest while the managed installation remains blocked. Check the selected environment, then the running HUD and audit read. Treat SKIP as untested. A fixed READY response cannot lift UNBOUND / HOLD. [Resolve conflicting desktop results](workstation-validation.md#when-the-package-passes-but-the-desktop-does-not).

| Check | Positive evidence | Remaining limit |
| --- | --- | --- |
| Detector replay | All expected and observed counts agree across the installed synthetic scenario corpus | No estimate of real-world detection accuracy |
| Temporary fixtures | Four checks from the [fixture-only drill](self-test-drill.md) ran, including temporary canary, persistence and program integrity files | No live watches, packet capture or alert delivery |
| Managed installation | Installer status, selected virtual environment, version and release digest agree | An older release may lack a required interface or receipt |
| Running HUD | Existing managed-service verifier checks systemd user service ownership and loopback health against the package digest | A manually launched HUD may fail this check. Browser interactions need [separate acceptance](dashboard-browser-acceptance.md) |
| Managed history | The saved catalog identifies the selected source and reports eligible packet segments, record totals, protected segments and missing rollup links | Metadata only. Protected segments or missing links keep the report at REVIEW |
| Audit read | A read of one sealed segment matched its catalog event count, or the standard desktop database passed the dashboard reader check | Counts may include samples. PASS applies only to the database read. It cannot establish live collection |
| AI release policy | The installed status API reports the expected UNBOUND hold | Operational AI remains unavailable |
| Saved Ollama profile | A private v2 selection and the fixed local endpoint passed validation | No proof the model is loaded or reachable |

### Interpreting the audit check

The desktop check first verifies the configured path. Custom paths require
review. With rotating storage, the tester uses the newest nonempty open or
closed packet segment in the saved catalog, following the HUD selection rule.
The HUD can have newer in-memory counts. The totals exclude rollups and
protected segments and do not independently verify every file.

For **Audit read**, the tester checks only the newest nonempty sealed segment.
It validates the registered file identity and schema and compares its event
count with the catalog. An open segment receives a metadata check only. This
keeps an outside SQLite reader from interfering with rotation. If only an open
segment is available, wait for it to seal. If selection changes during the
read, retry. A refused read never substitutes an older or default database.

**Managed history** can be **BLOCKED** alongside a passing **Audit read**.
Preserve protected segments and investigate any completed compaction missing
a reciprocal catalog link to a closed rollup. A missing link alone cannot
establish data loss. The tester never takes the HUD writer lease or initializes,
migrates, repairs or deletes evidence.

With no eligible managed segment, the standard database check reports aggregate
counts and the latest Scapy run if available. An absent database or directory
produces **BLOCKED** and overall **REVIEW**. A valid empty database can pass.
This read can succeed even if the last run failed.

The HUD's **Setup → Storage** panel checks the configured database separately
from rotating evidence. Ready means the reader validated the schema and read
the latest ingestion history. The size limit is the configured database cap.
The time is shown only if the most recent run completed with a timestamp.
The store does not provide a reliable timestamp for every successful write.
These checks cannot establish whether collection is currently running.

## Explicit AI integration check

In Setup → Local AI, save an installed Ollama model. To request **one** fixed local READY diagnostic, run the following command. This may load the model, consume CPU/GPU memory and use the provider's short idle lease. Allow up to five minutes for the response.

```bash
"$app_python" -IB tools/megalodon_tester.py --desktop --test-ollama
```

Start with `--desktop` alone to review the prerequisites without contacting Ollama.
An explicit request repeats the checks. Any failed or blocked check prevents
model contact, including a failed detector replay, a failed optional drill
when requested, or blocked managed history alongside a passing audit read.
The response row names the checks to resolve. Omitting an optional drill or
independent package digest still leaves that check marked SKIP.

Only the existing [fixed response test](ollama-response-test.md) is used. It targets Ollama at 127.0.0.1 port 11434. There is no prompt, model, endpoint or command argument. The tester rechecks the selected release, saved profile and running HUD identity before and after the response. If the final check fails, the model may already have run and the tester withholds READY. It never sends the report or audit history to the model. This is a local CLI test, independent of the HUD's in-memory result. Use the HUD test separately to verify button behavior. Other runtime adapters, inference quality, operational model binding and live analysis are outside this check.

## Keep a private report

Text is the default. Use `--format json` for automation or `--format html` for a standalone printable report with no scripts or external assets. The tester only writes to standard output. For a new private file in the current directory, run:

```bash
(
  umask 077
  report=$(mktemp ./megalodon-test.XXXXXXXX.html) || exit 1
  "$app_python" -IB tools/megalodon_tester.py --desktop --fixtures --format html > "$report"
  result=$?
  printf 'Report saved to %s\n' "$report"
  exit "$result"
)
```

Exit **0** means requested checks passed. **1** means review a failure or a blocked request. **2** indicates invocation or platform errors. SKIP marks an omitted check. BLOCKED means a prerequisite could not be established. A sandbox can map system directories to untrusted owners even when installer status says ready. Retry in the ordinary desktop session before considering repairs. A failed desktop identity check prevents dependent checks. A failed HUD or audit check blocks the model diagnostic. Review reports before sharing. They may contain times, counts and build identity. These local reports are unsigned and grant no release or enforcement authority.
