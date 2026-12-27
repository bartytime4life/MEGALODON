# Pressure check: more than this machine can take

Linux counts the connections and packets it could not serve.
`megalodon pressure check` reads those counters, compares them with the last
run and names what rose. It captures nothing, needs no root and takes a moment,
so it still answers while a flood drowns packet capture.

```bash
megalodon pressure check              # compare with the last run; exit 1 when something rose too far
megalodon pressure check --no-record  # look, and leave the last run as it is
megalodon pressure check --alert      # also send findings to your [alerts] destinations
```

The first run, and the first after a restart, only write down where the
counters stand. Run it now and then, or during trouble twice a minute apart.

| Rule | Severity | Raised when, since the last run | What it means |
|---|---|---|---|
| `PRESSURE_SYN_QUEUE` | MEDIUM | 1,000 SYN cookies sent or connection requests dropped | More connections were asked for than were finished |
| `PRESSURE_ACCEPT_QUEUE` | MEDIUM | 100 finished connections that no program took | A program is too slow, hangs, or is asked for too much |
| `PRESSURE_UDP_DROPPED` | LOW | 10,000 UDP packets dropped unread | UDP came faster than a program read it |
| `PRESSURE_CPU_DROPPED` | LOW | 10,000 packets dropped before any program | A packet capture on this machine is incomplete too |

Smaller rises are listed under `rose` without a finding. The numbers come from
`/proc/net/netstat`, `/proc/net/snmp` and `/proc/net/softnet_stat`. The last run is
kept in `~/.local/state/megalodon/pressure.json`, readable by you alone.

## Limits

- The counters say that it was too much, not who sent it or why. A flood, a busy
  hour and a program that hangs all raise them.
  [`DISTRIBUTED_SYN_FLOOD`](threat-detection.md#floods-and-work-shared-between-many-addresses)
  looks at the senders.
- One rise counts whether it took a minute or a month: `seconds` says how long.
- A counter this kernel does not keep is listed under `gaps`, never taken as 0.
- A container has its own counters. Run the check where the service runs.
- A flood that fills your internet line never reaches these counters. Your
  provider sees it.
- It is not part of the scheduled checks.
