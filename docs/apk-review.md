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
  Signing Block are present, and whether the certificate named is an Android
  SDK debug certificate (`CN=Android Debug`).
* **The string tables of `classes*.dex`** (up to 64 files, 64 MiB each): every
  web address the code names. `web_addresses` lists the `https` and `http`
  hosts (200 each at most, `*_more` counts the rest), leaving out XML namespace,
  licence and schema hosts (`schemas.android.com`, `www.w3.org`,
  `www.apache.org` and the like) and local ones (`localhost`, `10.0.2.2`, the
  emulator's host address, `127.*`). Only the string table is read: the code is
  never decoded, so a listed address is one the app *may* use, and an address
  built at run time from parts is not seen. A DEX file that cannot be read, or
  is too large, is a gap.

| Rule | Severity | Meaning |
|---|---|---|
| `APK_DEBUG_SIGNED` | MEDIUM | Signed with a debug certificate: a development build, with a weakly protected signer. Android Studio makes each debug key locally, so this alone does not mean anyone can sign an update. |
| `APK_DEBUGGABLE` | HIGH | `android:debuggable="true"`: with USB debugging on, code can run as the app and read its data. |
| `APK_EXPORTED_PROVIDER` | HIGH | A content provider every app can reach with no permission guarding read access, write access, or both. |
| `APK_EXPORTED_SERVICE` | MEDIUM | A service every app can start or bind, with no permission. |
| `APK_EXPORTED_RECEIVER` | MEDIUM | A broadcast receiver every app can send to, with no permission. |
| `APK_ALLOW_BACKUP` | MEDIUM, LOW when unset | The app's data can be copied out by backup. Unset means true. |
| `APK_CLEARTEXT_TRAFFIC` | LOW | Unencrypted HTTP is allowed, explicitly or by a target SDK below 28. With a network security configuration, the flag only counts below Android 7.0 (SDK 24), where the configuration does not apply. |
| `APK_UNSIGNED` | MEDIUM | No signature data at all. |
| `APK_CLEARTEXT_ENDPOINT` | LOW | The code names plain `http://` addresses on these hosts (the first 10 in the detail). Whether the app can reach them also depends on its cleartext settings. Libraries often carry documentation links, so read the hosts before acting. |

Exported activities are listed under `components` but are not findings,
because apps export activities so that they can be opened. Defaults follow the
target SDK: before SDK 31 a component with an intent filter is exported when
nothing says otherwise, and before SDK 17 so is a provider. A component with
no `android:permission` of its own takes the application's, and an explicit
empty value removes it. A provider's `readPermission` and `writePermission`
each override that for one direction, so each direction is judged apart. A
component switched off by its own or the application's `android:enabled="false"`
is listed with `enabled: false` but is not a finding; an unresolved
`android:enabled` reference is a gap.

## Gaps, never passes

* **Resource references are not resolved.** `resources.arsc` is not read, so a
  setting given as a reference is reported as a gap.
* **The network security configuration file is not read.** Whether it allows
  cleartext traffic or user-added certificates is a gap.
* **Signatures are not verified.** The check reads which certificate is named,
  not whether the signature over the file is valid. A file that passes may
  still be tampered with.
* **Malformed, truncated, plain-text or protected manifests are refused**, with
  the reason. So is a damaged archive member (a bad CRC, say). When several
  files are checked, the others are still reported and the command exits 2.

A clean result does not establish that an app is safe. It says these settings
were not found. The code is MEGALODON's own. ARTEX's APK checks (AGPL-3.0)
suggested what to look for, and none of their code or wordlists is used.

Evidence covered: `tests/test_apk_review.py` builds synthetic APKs (a binary
manifest writer, fake signature bytes, an APK Signing Block) for a careful
app, a risky app, SDK-dependent defaults, stripped attribute names, references
and a network configuration, an unsigned file, five malformed files and the
command line. No real app was checked in this environment.
