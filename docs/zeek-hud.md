# Install Zeek and prepare the HUD sampler

**Which versions work with live sessions?** The [session view](../megalodon/dashboard_zeek.py) accepts Zeek 8.0.10 and 8.0.12. Before capture, the sandboxed decoder reads an empty stream and reports its version. The session must report the same version. Session records and replay show the reported producer. The aggregate INTEL index has no version column, so its label omits the version. Both producers remain unqualified (#445). [Compare the two screens](wiki/screen-index.md#sensors).

**Installed from the README before December 31?** That copy (`0a23b800`) only offers a
guide for Zeek. [Update MEGALODON](updating.md#linux-application-only) and
reopen the HUD to use **Install Zeek**. These steps apply to builds with
the **Source build** option for Zeek.

MEGALODON on Ubuntu can build Zeek 8.0.12 for your account. If **Check
presence** already finds Zeek, skip installation and go straight to **Configure
Zeek sampler**. You can use an existing installation without changing your PATH.

## Setup → Apps → Installed apps → Zeek

1. Choose **Check presence**. The app card checks known private prefixes as well
   as PATH. A separate PATH-only readiness check can miss private installations.
2. If Zeek is missing, use **Install Zeek** in a [tool management
   session](tool-heartbeat.md#install-button). On the installed Linux desktop,
   close the running HUD before launching
   `~/.local/bin/megalodon-hud --enable-tool-management` as your ordinary user.
   Review the confirmation. If Ubuntu requests missing packages, approve them in
   the system dialog. The HUD never needs your password.
3. Keep the HUD process running. You can switch views while the card shows
   compiler progress. The installer allows four hours, uses up to four jobs
   and requires at least 12 GiB free at startup. It checks the installed version
   before reporting success.
4. Choose **Configure Zeek sampler → Prepare Zeek sampler**. Check the displayed
   version. This creates the private sampler folder. If another copy wins
   discovery, use the tool directory setting for Zeek and select the absolute
   directory containing the executable, such as
   `/home/user/.local/zeek-8.0.12/bin`. Clear a stale override to restore discovery.
5. For live summaries, separately choose your authorized interface, prepare
   capture access and enable or retry background monitoring. Check Sensors for
   a recent sample. An installed executable alone cannot confirm a live feed.

Installation creates no Zeek service and grants no capture permissions. Leave
monitoring off if you only need the executable. The [offline producer
profile](reference-manual.md#3-build-zeek-as-a-private-non-service-producer) remains
8.0.10. Do not label logs from the HUD build as 8.0.10.

## What the installer checks

The installer downloads the [source archive](https://download.zeek.org/zeek-8.0.12.tar.gz),
its detached signature and the public key over HTTPS. Before extraction it checks
the SHA-256 digest and requires a valid GnuPG signature in a fresh private keyring.

| Check | Expected value |
| --- | --- |
| SHA-256 | `dba31cff76b52c684d516047a475f2a9ed3569e79bca4bd65f22e9d0f4238431` |
| Primary fingerprint | `962FD2187ED5A1DD82FC478A33F15EAEF8CB8019` |
| Signing fingerprint | `E9690B2B7D8AC1A19F921C4AC68B494DF56ACC7E` |

The build runs under your user account. It stages the installation in a private
temporary directory and moves it to `~/.local/zeek-8.0.12`. An existing prefix
or symlink stops installation. Review it before retrying. A failed signature or
digest check stops the build. Do not bypass it.

## Ubuntu ZeroMQ recovery

On the development PC, CMake reported missing `ZeroMQ_LIBRARY` and
`ZeroMQ_INCLUDE_DIR` even with `libzmq5` installed. Ubuntu supplies the headers
and unversioned linker name in `libzmq3-dev`. The missing Node.js check was
optional. The HUD checks prerequisites before configuring Zeek.

When only the ZeroMQ development files are missing, the installer asks APT for
the exact development package version matching the installed runtime. It extracts
the headers locally and supplies CMake with the include directory and the
installed `libzmq.so.5` path. If Ubuntu no longer offers that version, the HUD
requests the development package through the system authorization dialog.

For a manual build with administrator access, install `libzmq3-dev` with APT
and rerun configure. For a build without elevation on the dev PC, the following
reproduces the fix from the directory containing the verified, extracted source.
Use a fresh working directory for a new build. Skip this section for an installed
copy.

```bash
(
  set -euo pipefail
  umask 077
  prefix="$HOME/.local/zeek-8.0.12"
  [[ ! -e "$prefix" && ! -L "$prefix" ]] || exit 1
  work="$PWD"
  apt-get download "libzmq3-dev=$(dpkg-query -W -f='${Version}' libzmq5)"
  dpkg-deb -x libzmq3-dev_*.deb zmq-dev
  runtime=$(dpkg-query -L libzmq5 | grep '/libzmq\.so\.5$')
  cd zeek-8.0.12
  ./configure --prefix="$prefix" -D "ZeroMQ_LIBRARY=$runtime" \
    -D "ZeroMQ_INCLUDE_DIR=$work/zmq-dev/usr/include" |& tee ../configure.log
  make -j4 |& tee ../build.log
  make install |& tee ../install.log
  "$prefix/bin/zeek" --version
)
```

Look for `ZeroMQ: ON` in the configuration summary. The version command and
**Prepare Zeek sampler** both work without a network interface.

## Dev PC verification, December 20, 2026

On Ubuntu 26.04.1, the four-job build took about 40 minutes. The build
directory used 5.8 GiB and the installed prefix used 1.3 GiB. The installed
binary reported 8.0.12 and listed `Zeek::Cluster_Backend_ZeroMQ` as built in.
The updated HUD detected the executable and prepared the sampler folder with
mode 0700. An offline replay of one synthetic UDP packet returned one UDP
connection. Background monitoring stayed off.

To repeat the opt-in replay from the checkout with the test dependencies installed,
point the test at the verified private prefix.

```bash
MEGALODON_TEST_PRIVATE_ZEEK="$HOME/.local/zeek-8.0.12" \
  python3 -m pytest tests/test_zeek_install.py -k private_sampler_replay
```
