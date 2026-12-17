# Measured boot: the event log replayed against the PCRs

[Boot integrity](boot-integrity.md) checks the files that start the machine.
It cannot say whether what the firmware measured agrees with what the TPM
recorded. `megalodon tpm` replays the firmware's event log and compares it with
the TPM's platform configuration registers (PCRs). It addresses
[#1420](https://github.com/bartytime4life/MEGALODON/issues/1420).

```bash
sudo megalodon tpm baseline   # record the replayed values
sudo megalodon tpm check      # exit 1 on findings
sudo megalodon tpm accept     # after a reviewed firmware or bootloader update
```

The event log, `/sys/kernel/security/tpm0/binary_bios_measurements`, is
readable by root only.

## What it does

1. Parses the log in the TCG2 crypto-agile format, or the older SHA-1 format,
   with bounded sizes (16 MiB log, 4 MiB event, 100,000 events).
2. Replays it for each bank the log records (SHA-1, SHA-256, SHA-384,
   SHA-512). A `StartupLocality` event sets PCR 0's starting value.
3. Compares the replay with `/sys/class/tpm/tpm0/pcr-<bank>/N`, which Linux
   5.12 and later show for a TPM 2.0.
4. Compares the replay with the baseline.

| Rule | Severity | Meaning |
|---|---|---|
| `MEASURED_BOOT_MISMATCH` | HIGH | A PCR from 0 to 9 does not equal the replay of the complete log. |
| `MEASURED_BOOT_CHANGED` | MEDIUM | A PCR from 0 to 9 replays differently from the baseline. A firmware or bootloader update does this. |

Every result names the log's SHA-256, its format and the parser version. A
check shows the baseline's own values beside the current ones. When the parser
version differs, or the log cannot be read now, the check says so. It never
presents the earlier result as a current match.

## What is not compared

* **PCR 10** is extended by IMA from its own log.
* **PCRs 11 to 15** can be extended after the firmware hands over (systemd,
  for example). A difference there is shown as `differs` but is not a finding.

## Gaps, never passes

No TPM, no event log, no read permission, a truncated or malformed log, a bank
the TPM has but the log does not record, and a bank the log records but the
TPM does not show are each reported under `gaps`. So is a bank the baseline
holds that the current replay does not, since its registers were not compared. A truncated log is replayed
up to the break, but no PCR is called a match.

## Boundaries

Read-only. Nothing is sent to the TPM, no quote or key is created, and nothing
is attested to anyone. Attestation evidence is not permission to act.

Evidence covered: the fixture tests in `tests/test_measured_boot.py` (match,
startup locality, mismatch, later PCRs, missing banks, truncated and four kinds
of malformed log, an older SHA-1 log, no TPM, no log, denied access, baseline
change, parser change). They use synthetic digests only. No native TPM run is
claimed.
