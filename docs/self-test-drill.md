# Self-test drill

`megalodon drill` exercises selected detection paths on the installed
machine and version using controlled inputs.

Run the four temporary fixture checks on Linux, including systems where
loopback sockets or child processes are unavailable:

```bash
megalodon drill --fixtures-only
```

This profile exercises network detection in memory, plus temporary canary,
persistence and program-integrity fixtures. Its JSON report sets `profile`
to `fixtures_only` and reports the native ransomware, listener,
ancestry and alert checks as `SKIPPED`. It uses temporary disk storage.
`--fixtures-only` and `--alerts` are mutually exclusive. Stage 0 refuses
the drill before temporary storage is created.

Run the standard profile to include SQLite audit verification and the
supported native checks:

```bash
megalodon drill
```

```bash
megalodon drill --alerts
```

Each line on the screen reads `PASSED`, `FAILED` or `SKIPPED`, followed by
what was exercised. The full JSON report goes to standard output. The command
exits 1 when any check failed, so it can run after updates or from a monthly
timer.

## What each check does

| Check | Exercises | Must report |
| --- | --- | --- |
| network | The built-in demo metadata and a paced scan fixture. The fixture profile runs both through the detectors in memory. The standard drill uses the service and commits its results to temporary SQLite | `SYN_FLOOD`, `DNS_TUNNELING`, `BRUTE_FORCE`, `HOST_SWEEP`, `DATA_EXFILTRATION`, `BEACONING`, `SLOW_SCAN`. The standard drill also verifies their storage |
| canary | Plants one bait file in a temporary folder, changes it, then runs `check` | `CANARY_MODIFIED` |
| ransomware | The ransomware self-test: throwaway files encrypted under a live inotify watch (Linux) | `RANSOMWARE_ENCRYPTION`, `RANSOM_NOTE` |
| persistence | Baselines a throwaway folder tree, then adds a comment-only cron file and a comment line in a profile | `cron`, `shell_startup` changes |
| binaries | Baselines a throwaway tree with a one-package dpkg database, then changes its packaged program and adds an unpackaged one | `PACKAGE_MISMATCH`, `PROGRAM_ADDED` |
| listeners | Baselines this machine's listeners into a temporary manifest, then listens on a loopback port of its own (Linux) | `NEW_LISTENER` for that port |
| ancestry | A copy of the system shell named `nginx` starts a shell while the [process ancestry watch](process-ancestry.md) runs (Linux). Where the copy cannot run, as with a temporary folder mounted `noexec`, the check is `SKIPPED` as not testable here, with the reason | `SERVICE_SPAWNED_SHELL` for that copy |
| alerts | With `--alerts`: the same labeled test notice as `megalodon alerts test`, sent to every configured destination | Every destination accepts it |

## What it never touches

* **Your data.** Every check runs in a fresh temporary folder that is
  removed afterwards. Your audit database, canaries, watched folders,
  persistence and listener baselines and system files are not changed. The
  listeners check reads the kernel's socket tables, as `megalodon listeners
  check` does.
* **Your network.** No packet is sent or captured. The network check feeds
  stored sample metadata through the detector. The listeners check opens one
  loopback port for a moment, reachable only from this machine.
* **Destinations, without `--alerts`.** Nothing is sent to an alert
  destination unless you pass `--alerts`. The notice then says plainly that it
  is a test.

## Limits

* **Controlled evidence.** A pass covers the checked path and fixture.
  Live capture, TShark, inotify load and scheduler acceptance need separate
  measurements. The HUD and each tool's status show available observations.
* **Some layers are not covered.** Opt-in DNS, TLS and LAN rules, the IOC
  watchlist, login review and YARA file inspection have their own tests, but
  no drill check yet.
* **A passing drill is not proof of safety.** It shows the alarms can ring.
  It doesn't show that nothing has happened.

## Break-in stories

```bash
megalodon drill --stories
```

`--stories` plays six made-up break-ins from start to finish: a guessed
password, a web shell, ransomware, a stolen key moving between machines, a
flood that hides a sign-in, and somebody who is thrown out and comes back two
hours later ([after a break-in](after-a-break-in.md#rehearse-it)). Each story's synthetic events pass through
MEGALODON's own detectors, its findings become response-engine signals, the
engine decides in a throwaway policy with nothing protected (so it only records
what it *would* do), and every finding is placed on the attack timeline. Each
story names the rules that must fire and the stage they belong to, and the drill
fails (exit 1) if any rule stops firing or lands on another stage. It needs no
lab and touches no real file, store or network; the ransomware story needs a
live inotify watch and is skipped off Linux. `--stories`, `--fixtures-only` and
`--alerts` are mutually exclusive.
