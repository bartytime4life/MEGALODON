# Package inventory: what is installed, as CycloneDX

`megalodon packages inventory FILE` writes this machine's installed packages as
one [CycloneDX](https://cyclonedx.org/) 1.7 JSON file, which other tools can
read. Nothing is sent and nothing is refreshed.

```bash
megalodon packages inventory ~/packages.cdx.json
```

**It is an inventory, not a statement that anything is safe.** The file says so
itself. It copies what the package manager has on record. For missing updates
use [`vulns check`](known-vulnerable-software.md), and for changed programs
[`binaries verify`](binary-integrity.md).

## What it reads

| Packages | From |
| --- | --- |
| Debian, Ubuntu | `/var/lib/dpkg/status` |
| Fedora, openSUSE and other RPM systems | `rpm -qa`, which only reads its database |
| Arch | `/var/lib/pacman/local` |
| Alpine | `lib/apk/db/installed` |

Each package has its name, version, architecture, the source package where that
has another name, and a [package URL](https://github.com/package-url/purl-spec).
The file names the operating system and its version. It does not name the
machine or its users.

## What it does not hold

Programs no package put there, Snap, Flatpak and AppImage, packages of Python,
Node and other languages, and container images. The file marks itself
`incomplete` for that reason. It has no licenses, checksums or dependencies.

If a list cannot be read, the summary and the file both name the gap and the
command exits 1. If no package could be listed at all, no file is written and it
exits 2. There is no Windows or macOS inventory.

## How this was checked

[`test_package_inventory.py`](../tests/test_package_inventory.py) checks the
output for all four package managers against the official CycloneDX 1.7 schema.
On December 29, 2026 the command was also run in stock containers without a
network. `cyclonedx-python-lib` 11.14.0 read all five files, and each number
matched the package manager's own count:

| Container | Packages |
| --- | --- |
| Debian 13 | 78 |
| Fedora 43 | 141 |
| openSUSE Leap 15.6 | 135 |
| Arch | 137 |
| Alpine 3.25 | 29 |

These are container results. No owner's machine was tried.
