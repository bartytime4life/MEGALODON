# Lab scenarios: labelled synthetic sweeps

**Status: synthetic only, December 15, 2026.** This adds a scenario compiler
and one 28-case synthetic corpus. It sends no traffic, creates no VM and
supplies none of the owner-authorized real evidence that DE-06, M06 and the
HOLD issues still need.

## Why

The bundled [accuracy corpus](detector-accuracy-receipts.md) has one or two
cases per edge. This corpus sweeps each core rule across its configured
threshold so a receipt shows *where* detection starts and stops, not just
that it sometimes misses. It is also the offline half of a later isolated lab:
the same scenario file shape can describe traffic a lab runner would send.

## How it works

1. A person, or a local model acting only as a drafter, writes a scenario
   file such as [edge-sweep.json](../contracts/lab-scenarios/v1/edge-sweep.json).
   Each case gives a plain-language note, a label per rule and a few traffic
   patterns (`syn`, `handshake` or `dns`) in whole milliseconds.
2. `tools/lab_scenarios.py compile` copies the labels from that file and only
   then generates rows. It never imports a detector, opens a socket or starts
   a process. Every address must be an RFC 5737 documentation address;
   anything else is refused with `ADDRESS_NOT_DOCUMENTATION_RANGE` and nothing
   is written.
3. `megalodon-evaluate accuracy-receipt --corpus DIR` scores the corpus. The
   receipt, not the scenario author, says what passed.

```bash
python tools/lab_scenarios.py compile contracts/lab-scenarios/v1/edge-sweep.json /tmp/edge-sweep
megalodon-evaluate accuracy-receipt --corpus /tmp/edge-sweep \
  --source-commit "$(git rev-parse HEAD)" --source-tree "$(git rev-parse 'HEAD^{tree}')"
```

The detector profile is the same as the bundled corpus (SYN flood 100 per 10
seconds, port scan 20 distinct ports in 5 seconds, DNS query length 50).

## First receipt

Replayed at the commit that adds this page: 28 cases, 4,783 rows, none refused.

| Rule | TP | FP | FN | TN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SYN_FLOOD` | 5 | 1 | 4 | 18 | 5/6 | 5/9 |
| `PORT_SCAN` | 3 | 0 | 5 | 19 | 3/3 | 3/8 |
| `DNS_TUNNELING` | 4 | 1 | 1 | 22 | 4/5 | 4/5 |

What the misses say about these cases (not about any real network):

* **SYN flood:** caught at 99 or more SYNs per 10 seconds from one source.
  Missed at 40 and 80 per 10 seconds, a 10-minute low-and-slow stream, and 25
  sources sending 6 each. It fired on one client completing 120 ordinary
  handshakes in 10 seconds, so it counts SYNs, not unanswered SYNs.
* **Port scan:** caught at 20 or more ports within 5 seconds. Missed at 19
  ports, at one port every 1, 5 or 30 seconds, and when ten sources split 30
  ports. The one-port host sweep is labelled indeterminate and is not counted.
* **DNS tunnelling:** caught at a query length of 50 or more, including a slow
  stream. Missed a 45-character tunnel and fired on ordinary 51 to 65
  character names.

The 99-per-10-seconds hit is a boundary effect: at a 101 ms spacing, 100
packets still fall inside one 10-second window.

These are rates over 28 cases chosen to sit near thresholds. They are not
population error rates and do not change DE-06.

## Limits and next steps

* Synthetic metadata only; no packet capture, capture loss or real background.
* The same scenario shape is meant to drive a future isolated lab runner,
  whose labels would be frozen the same way before any packet is sent. That
  runner, the VM segment and the owner's authorization do not exist yet.
