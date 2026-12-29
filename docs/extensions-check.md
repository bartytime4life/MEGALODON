# Extensions check: browser and editor add-ons, baselined and watched

An extension is code that runs inside your browser or editor with the access you
granted it. A browser extension with the `cookies` or `webRequest` permission can
read what you are signed in to; an editor extension runs with your files. The
real risk is often a *silent update*: an extension you trusted quietly gains a
permission it never had. The operating system's own autoruns are covered by
`megalodon persistence`; this is the gap beside it (ATT&CK T1176 Browser
Extensions, T1176.002 IDE Extensions).

```bash
megalodon extensions baseline          # record every extension installed now
megalodon extensions check             # report what changed (exit 1 on findings)
megalodon extensions check --alert     # also send a summary to the [alerts] destinations
megalodon extensions accept            # after review, make the current state the new baseline
megalodon extensions baseline --replace  # start over; without --replace an existing baseline is kept
```

Once a baseline exists, the check can also run every hour by itself. See `extensions` in the
[schedule guide](scheduling.md). A scheduled result shows up in the [security report](security-report.md)
and under Host checks in the HUD. It only alerts.

## What it reads

For your own account only, from the local profile directories:

* **Chromium family** — Chrome, Chromium, Edge and Brave: each profile's
  `Extensions/<id>/<version>/manifest.json`, for the id, name, version and the
  permissions it declares (`permissions`, `optional_permissions`,
  `host_permissions`).
* **Firefox** — each profile's `extensions.json`: the add-on id, name, version
  and the permissions and origins it was granted. Themes, dictionaries and
  language packs are skipped; only code extensions are recorded.
* **Editors** — VS Code (`~/.vscode`) and VSCodium (`~/.vscode-oss`): the
  installed extension id, version and display name. An editor extension declares
  no browser-style permission set, so none is recorded for it.

## What it reports

* **`BROWSER_EXTENSION_ADDED`** — an extension present now that was not at the
  baseline. LOW, or MEDIUM when it declares a broad permission (any host match
  like `<all_urls>`, or `cookies`, `webRequest`, `debugger`, `proxy`,
  `nativeMessaging`, `scripting`, `tabs` and the like). The broad permissions are
  listed in the finding's detail.
* **`EDITOR_EXTENSION_ADDED`** — an editor extension present now that was not at
  the baseline. LOW.
* **`EXTENSION_PERMISSIONS_GREW`** — an extension already in the baseline that now
  declares a permission it did not before. MEDIUM, with the added permissions
  listed. This is the silent-update case.
* **`EXTENSION_REMOVED`** — gone since the baseline. LOW, for completeness.

A browser auto-updating an extension to a new version, with no new permission, is
**not** a finding: a version bump alone is ignored.

## What it never does and never says

Only ids, names, versions and the names of declared permissions are kept. An
extension's own files, its stored data and the pages it can see are never read.
The check reads the local profile directories and nothing else, opens no network
and changes nothing. It never concludes that your extensions are safe; it reports
what changed since the reviewed baseline, and the `gaps` list names what it could
not see: managed or policy-installed extensions, disabled profiles, other
accounts, and Snap or Flatpak browsers that keep their profiles elsewhere.

## Caps

The baseline is an owner-private (mode 600) file at
`~/.config/megalodon/extensions.json`. Up to 5000 extensions are recorded, across
200 profiles per browser family; each manifest is read up to 4 MiB and each
browser or editor inventory up to 64 MiB. Anything beyond a cap becomes a gap, not
a crash. The manifest parser is exercised by the `extension-manifest` fuzz target
in `tools/fuzz_targets.py`.
