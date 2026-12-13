# Native installation packaging: candidate evidence, not a release

[December 12 arm64 build observation](current-state.md#december-12-setup-evidence) · [Guided source setup](source-evaluation-setup.md) · [Platform limits](platform-baseline.md)

The setup assistant checks the enclosed files. A passing self-test gives no
evidence that the desktop opened in Finder or that the core was installed.

**Status: proposed / HOLD for public installation.** The PR-only native kit
workflow builds an exact-source, dependency-free Python wheel with the existing
hash-locked Linux build requirements, records its bytes and tree, and retains
an unsigned evaluation kit as a short-lived Actions artifact. Six configured
[runner lanes](../.github/workflows/native-installer-kit-evidence.yml) retrieve that exact same-run artifact by ID
with digest mismatch treated as an error, verify the externally pinned
candidate manifest and closed file set, then build:

| Lane | Candidate output (not a stable installer) |
| --- | --- |
| Ubuntu 24.04 x64 | Portable compressed archive |
| Windows Server 2025 x64 | Per-user Inno Setup EXE, uninstaller in Installed Apps |
| macOS 15 Apple Silicon | Read-only DMG with branded native setup assistant and enclosed core wheel |
| macOS 15 Intel | Separate read-only DMG with Intel setup assistant and enclosed core wheel |
| macOS 26 Apple Silicon | Separate read-only DMG built and verified on macOS 26 |
| macOS 26 Intel | Separate read-only DMG built and verified on macOS 26 Intel |

The Windows setup program installs only the kit's three files and an instruction
shortcut. It never executes a wheel, launches Python, installs drivers, creates
a service, requests Administrator rights, or starts the HUD. The commit-specific
Windows kit location prevents a newer candidate from replacing an older
candidate's wheel by default. Removing the kit does not uninstall a separate
core environment. The macOS disk image contains a native **setup assistant .app** with the
MEGALODON icon and Applications shortcut, but does not contain or launch a
native HUD. The assistant opens the enclosed files, Python downloads or a
[task-specific software guide](macos-install-readiness.md#which-apps-do-i-need)
only after an explicit choice. The optional guides open in the browser. The Linux archive is not
a .deb or AppImage. Each kit has
explicit offline core evaluation, update and uninstall instructions, with a
new environment rather than a copied virtual environment.

The container receipt binds output filename, bytes, SHA-256, source commit,
input manifest digest and hosted runner. These are consistency checks, not
signatures, independent source review or native installation results. No
installer is run by the packaging workflow. Native containers are retained for
14 days with `UNSIGNED` in the name. No Releases upload, signing credentials,
notarization, OS security exception, app self-update, or production publication
is introduced. Do not present candidate links on the main installation page
as stable downloads.

## macOS candidate app

The app uses native AppKit and bundles the exact three-file evaluation kit
under Contents/Resources/CoreKit. Its Finder/Dock icon is derived directly
from the existing Linux project SVG (source SHA-256
`1bfa11fae29cb04c415c4c817d21c7e0bf639ff6fc385e6ddc6756ce102b8332`),
rasterized to a transparent 1024×1024 PNG (SHA-256
`19cbd718bfe10997728bb944f390c06402cba0cc5e1a8343554ff88e804a4802`),
and converted with Apple `sips` and `iconutil`. No new artwork license,
service, app privilege, or bundled Python is introduced.

The builder converts the icon in a temporary directory before creating the
app. If resizing or conversion fails or the icon is empty, check the Apple
tool diagnostics and retry with the same unused destination. A later failure
can leave a partial bundle. Use a new destination if the old one exists.

The hosted Mac builds compile one architecture-specific native executable,
lint the bundle plist, check executable architecture and run its non-GUI
self-test against the enclosed wheel and local manifest. The read-only DMG
is mounted on the disposable runner to compare the executable, icon and plist
bytes, verify the enclosed kit with the existing source-bound verifier, and
then detach. No GUI session, Finder installation or third-party program is run
by CI. This verifies packaging and custom native setup code, not installer
trust, usability on a physical Mac, or a native HUD.

After its final layout the bundle is sealed with an **ad-hoc** code
signature (`codesign --sign -`). The Swift linker signs only the executable,
which leaves `Info.plist` and the enclosed kit unsealed; macOS reports such a
bundle as damaged. The ad-hoc seal binds every bundle byte, CI verifies it
with `codesign --verify --strict` both before and after the DMG round trip,
and the job summary records Gatekeeper's `spctl` assessment, which is expected
to reject it. An ad-hoc seal has no publisher identity, is not a Developer ID
signature or notarization, and grants no Gatekeeper trust, so the receipt
still records `"signed": false` and artifact names keep `UNSIGNED`.

The displayed app is an **unsigned evaluation assistant**, not a signed
MEGALODON application release. A real native desktop bundle still requires
release-specific runtime, native permissions, data migration, update/uninstall,
clean Mac testing, Developer ID and notarization. Do not override Gatekeeper
to run this candidate. The app does not request Full Disk Access or create
login items. Deleting the setup assistant is separate from removing any
manually prepared Python environment or saved data.

## Qualification checklist before a real public installer

- [ ] Prove the target feature envelope: Linux reference, Windows 11 x64,
  macOS Apple Silicon and Intel separately; Windows Arm64/Linux Arm64 are
  further targets, not implied support. See the existing [Windows](windows-core-acceptance.md)
  and [macOS](macos-core-acceptance.md) contracts.
- [ ] Decide on architecture-specific runtime packaging. Python virtual
  environments must be recreated at their destinations; do not relocate
  a build machine's venv. Qualify bundled Python, license notices, dependencies,
  platform assets, version metadata and deterministic source/manifest binding.
- [ ] Establish a real Windows installer that installs an accepted core app,
  ordinary per-user Start menu and removal, with no elevation or unattended
  operation. Verify uninstall on Windows 11, not only a hosted Server build.
- [ ] Establish a real macOS app bundle and drag-to-Applications disk image,
  signing the code with the appropriate Developer ID and notarizing/stapling
  the distributed container. Verify Gatekeeper on clean supported Macs.
- [ ] For Linux, retain the proven private desktop installer; consider .deb or
  AppImage only after reviewing package-manager ownership, system/user
  boundaries, runtime compatibility, desktop integration and rollback.
- [ ] Exercise fresh install, existing install detection, same-source repair,
  cross-version upgrade and rollback, interrupted install, insufficient disk,
  unsupported architecture/OS, untrusted or changed files, Unicode/spaces in
  paths, non-admin use, and standard uninstall preserving data and preferences.
- [ ] Verify explicit optional full removal separately: ownership receipts,
  scope preview, backup and restore, protected shared dependencies,
  unrecognized paths held for review, and post-removal inventory. No automatic
  purge or guessing previous permissions.
- [ ] Qualify update selection, version/architecture/channel matching, verified
  signature and digest, downgrade refusal, interrupted download/retry,
  preflight/data migration and rollback, and a separately confirmed native
  package-manager/installer handoff. No runtime payload or downloaded command
  is executable on the authority of a HUD click or model output.
- [ ] Record exact commits, trees, artifact IDs and bytes, target OS/build/arch,
  test and failure receipts, build-tool/dependency identity, SBOM and license
  review. Independently verify a signed release packet under the existing
  [release evidence boundary](ubuntu-release-evidence.md). Do not infer
  publisher authenticity from a hash stored beside its file.
- [ ] Obtain independent review and owner acceptance for publication. Only then
  attach signed, architecture-labeled installers, checksums, provenance,
  release notes and uninstall instructions to GitHub Releases. Preserve all
  Stage 0, model, capture, host-action and platform support gates.

## Research basis

- [GitHub workflow artifacts](https://docs.github.com/en/actions/concepts/workflows-and-actions/workflow-artifacts)
  are build/test outputs, distinct from accepted release assets.
- [Standard hosted runner labels](https://docs.github.com/en/actions/how-tos/write-workflows/choose-where-workflows-run/choose-the-runner-for-a-job)
  distinguish Intel and Apple Silicon. Hosted images are mutable; record exact
  image and tool versions, never treat a runner label as qualified hardware.
- [Windows 2025 runner inventory](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md)
  lists Inno Setup; the build refuses if its compiler is unavailable instead of
  silently installing a tool.
- [Inno Setup privilege mode](https://jrsoftware.org/inno-setup/documentation/topic_setup_privilegesrequired.htm)
  and [architecture identifiers](https://jrsoftware.org/inno-setup/documentation/topic_archidentifiers.htm)
  support a per-user x64-only candidate.
- [Apple distribution packaging](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)
  and [notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
  explain read-only disk images, appropriate signing and separate notarization.
  No paid signing account or certificate is acquired here.
- [Python virtual environments](https://docs.python.org/3/library/venv.html)
  are not relocatable application bundles.
