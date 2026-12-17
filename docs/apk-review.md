# APK review: Android app files checked offline

Phones in the house run apps from many places: side-loaded installers, a
relative's build, a "mod" from a forum. `megalodon apk check` opens an Android
app file (`.apk`) as an archive and reports settings that expose the phone's
data. It never installs, runs or sends the app.

```bash
megalodon apk check ~/Downloads/some-app.apk     # exit 1 on findings, 2 if a file cannot be read
megalodon apk check a.apk b.apk                  # a JSON list, one result per file
```

## What it reads

* **The binary `AndroidManifest.xml`**: package, version, minimum and target
  SDK, requested permissions (sensitive ones listed separately), and each
  activity, service, receiver and provider with its exported state and
  guarding permission. Attribute names an obfuscator stripped are read by
  their Android resource IDs.
* **The signature data**: whether v1 (JAR) signature files and a v2/v3 APK
  Signing Block are present, and whether the certificate named is the Android
  SDK's public debug certificate (`CN=Android Debug`).

| Rule | Severity | Meaning |
|---|---|---|
| `APK_DEBUG_SIGNED` | HIGH | Signed with the SDK debug certificate, which anyone can sign with. |
| `APK_DEBUGGABLE` | HIGH | `android:debuggable="true"`: with USB debugging on, code can run as the app and read its data. |
| `APK_EXPORTED_PROVIDER` | HIGH | A content provider every app can reach, with no permission. |
| `APK_EXPORTED_SERVICE` | MEDIUM | A service every app can start or bind, with no permission. |
| `APK_EXPORTED_RECEIVER` | MEDIUM | A broadcast receiver every app can send to, with no permission. |
| `APK_ALLOW_BACKUP` | MEDIUM, LOW when unset | The app's data can be copied out by backup. Unset means true. |
| `APK_CLEARTEXT_TRAFFIC` | LOW | Unencrypted HTTP is allowed, explicitly or by a target SDK below 28. |
| `APK_UNSIGNED` | MEDIUM | No signature data at all. |

Exported activities are listed under `components` but are not findings,
because apps export activities so that they can be opened. Defaults follow the
target SDK: before SDK 31 a component with an intent filter is exported when
nothing says otherwise, and before SDK 17 so is a provider.

## Gaps, never passes

* **Resource references are not resolved.** `resources.arsc` is not read, so a
  setting given as a reference is reported as a gap.
* **The network security configuration file is not read.** Whether it allows
  cleartext traffic or user-added certificates is a gap.
* **Signatures are not verified.** The check reads which certificate is named,
  not whether the signature over the file is valid. A file that passes may
  still be tampered with.
* **Malformed, truncated, plain-text or protected manifests are refused**, with
  the reason.

A clean result does not establish that an app is safe. It says these settings
were not found. The code is MEGALODON's own. ARTEX's APK checks (AGPL-3.0)
suggested what to look for, and none of their code or wordlists is used.

Evidence covered: `tests/test_apk_review.py` builds synthetic APKs (a binary
manifest writer, fake signature bytes, an APK Signing Block) for a careful
app, a risky app, SDK-dependent defaults, stripped attribute names, references
and a network configuration, an unsigned file, five malformed files and the
command line. No real app was checked in this environment.
