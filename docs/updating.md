# Updating MEGALODON: which copy you have

A PC can run MEGALODON from more than one place, and each is updated on its own. Updating the wrong one, or one of
them only, leaves the others on old code: the desktop app on one version and the scheduled checks on another.

## Choose the installation you are updating

The HUD's **Setup → Overview → Update MEGALODON** opens only the relevant
instructions for the OS running the HUD. It does not contact an update service,
download a package, execute a command, or determine whether an update exists.
No public native installer is accepted; use a separately reviewed newer source
commit. An update is not authorization to start other tools or change host
protection.

### Linux application only

For the installed Linux desktop app, first obtain a newer reviewed checkout in
a private user-owned directory. Review its commit and tree and close active
work. From its root, run as the ordinary user:

```bash
./scripts/install-local.sh status
./scripts/install-local.sh install
```

The private release manager retains the previous selected release if its
upgrade checks fail, and preserves settings and evidence. Open the existing
application-menu entry afterward. This does not fetch the checkout or update
separately configured schedules. If you run from source instead, prepare a
fresh environment in the new checkout; retain the previous environment until
its replacement is qualified. The separate multi-copy updater below has a
broader scope and may need OS authorization; it is **not** invoked by the HUD.

### Windows core evaluation

Native desktop support remains unproved. Use a separately reviewed newer
checkout in a new local directory, the
[Windows ACL checks](platform-baseline.md#5-w1-windows-installation-and-evaluation),
and an ordinary PowerShell session. Do not overwrite the existing environment.

```powershell
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath '.venv') { throw 'Existing .venv; stop.' }
py -3.13 -m venv .venv
if ($LASTEXITCODE -ne 0) { throw 'Environment creation failed.' }
& .\.venv\Scripts\python.exe -m pip install .
if ($LASTEXITCODE -ne 0) { throw 'Installation failed.' }
& .\.venv\Scripts\python.exe -m pip check
if ($LASTEXITCODE -ne 0) { throw 'Dependency check failed.' }
& .\.venv\Scripts\python.exe -m megalodon --help
if ($LASTEXITCODE -ne 0) { throw 'Core check failed.' }
```

Keep the old environment and evidence until the new synthetic core passes the
[Windows evaluation contract](windows-core-acceptance.md). No driver, service,
firewall change or native updater is provided.

### macOS core evaluation

Native desktop support remains unproved. From a separately reviewed newer
checkout in a new private local directory:

```bash
(
  set -eu
  umask 077
  test ! -e .venv && test ! -L .venv
  python3.12 -m venv .venv
  .venv/bin/python -m pip install .
  .venv/bin/python -m pip check
  .venv/bin/python -m megalodon --help
)
```

Keep the old environment and evidence until the new synthetic core passes the
[macOS evaluation contract](macos-core-acceptance.md). No notarized app or
native updater is provided. Intel and Apple Silicon require separate evidence.

## The copies

| Copy | What runs it | Where |
| --- | --- | --- |
| Your checkout | You, typing `python3 -m megalodon …` in it; the desktop app is installed from it | Usually `~/MEGALODON` |
| The desktop app (the HUD) | Its launcher, its menu entry, and `megalodon-hud.service` if you start it at login | Its own private releases, built from your checkout by `./Start-MEGALODON.sh` or `./scripts/install-local.sh install` |
| Root's copy | Root's scheduled checks (`megalodon schedule install --system`) | A copy only root can change, usually `/opt/megalodon` ([scheduling](scheduling.md#roots-units-run-only-code-root-alone-can-change)) |
| Your scheduled checks | `megalodon schedule install` run as you | The copy you ran it from |

To see which you have:

```bash
~/.local/bin/megalodon-manage status
```

```bash
grep -h '^ExecStart=' /etc/systemd/system/megalodon-*.service ~/.config/systemd/user/megalodon-*.service 2>/dev/null | sort -u
```

The first shows the desktop app's release. The second shows the command each set of scheduled checks runs: the
folder after `PYTHONPATH=` is the copy it runs.

## Update them all at once

From your checkout, as yourself:

```bash
./scripts/update-megalodon.sh --check
```

```bash
./scripts/update-megalodon.sh
```

`--check` says which copies are behind GitHub's `main` and changes nothing. Without it, the script:

1. **Updates your checkout** (the one it is in; `MEGALODON_DIR` names another), by fast-forward only, from GitHub
   itself rather than the copy's `origin`: a root copy cloned from your checkout would otherwise take its code
   from a folder your account can change.
2. **Reinstalls the desktop app** from it when it changed (`--desktop` reinstalls it anyway). The installer stops
   and restarts the HUD, and keeps the previous release if the new one fails its checks.
3. **Updates each copy that scheduled checks run,** found from their units, with `sudo` where the copy is root's.
   Before it pulls, the copy's own tamper check must find nothing. Recording the update afterwards would also record
   whatever changed MEGALODON's code, units or settings before it, so a finding stops the update of that copy and
   names the command that shows it.
4. **Restarts those checks.** It writes their units again with `megalodon schedule install --only` for the jobs that
   are installed, which restarts the watches that run all the time. Timed checks run the new code on their next run.
5. **Records the update** with `persistence accept` and `tamper accept`, so the next checks do not report the update
   itself. Persistence is recorded only when its check found nothing just before. Otherwise the script names the
   commands, for you to run once you have reviewed the findings.

It leaves a checkout alone, and says so, when it is not on `main`, has uncommitted changes, belongs to another
account, or cannot be fast-forwarded. It refuses to run as root, since it uses `sudo` only where a copy is root's.
Checks run from an installed package (no `PYTHONPATH` in their units) are named, not updated: update the package with
pip, then run `schedule install` again with the same `--only` jobs.

After an update, an eBPF check may report MEGALODON's own watches' tracers as new if the update changed them. Once
the watches have started, record them, and then record that: the tamper check keeps every other check's baseline, so
it reports an `ebpf accept` it has not recorded as a changed baseline, and the next update stops at it.

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon ebpf accept
```

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon tamper accept
```

The same holds for any other check's `accept` or `baseline` run by hand: `tamper accept` afterwards, once
`tamper check` shows nothing else changed.

## By hand

The same steps, for root's copy at `/opt/megalodon`:

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon tamper check
```

```bash
sudo git -C /opt/megalodon pull --ff-only https://github.com/bartytime4life/MEGALODON.git main
```

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon schedule install --system --yes --only JOB --only JOB
```

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon persistence accept
```

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon tamper accept
```

Name each installed job with `--only`: the jobs are the names in `/etc/systemd/system/megalodon-NAME.service`.
`schedule install` with no `--only` also selects jobs that need setting up first (enforcement, heartbeat, the fleet
pushes, the command log), and refuses until they are.

Root's commands name the copy with `PYTHONPATH` and run Python with `-s -P`, as root's units do, so that nothing in
the folder they are typed in, or in a user's site-packages, is loaded as root. A shell variable that holds the
command (`M='sudo env …'`) is set only in the terminal it was typed in: in another one it is empty, and `$M schedule`
runs a program named `schedule`.

## What it does not do

- It does not update a checkout that is not on `main`, or another branch, or install packages for your checkout's own
  `.venv`. The desktop app builds its own environment.
- It does not take baselines that are missing or set up jobs that are not installed: see
  [scheduling](scheduling.md).
- It has been run against stand-in copies, units and commands in its tests (`tests/test_update_megalodon_script.py`),
  not against every way a PC can be set up. Read what it prints.
