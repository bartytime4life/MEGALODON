# Zeek 8.0.12 conn.log profile

Status: **built and run once in a container on made-up traffic; native producer NOT QUALIFIED**.

Zeek 8.0.12 wrote the same 22 fields, in the same order and with the same types, as the
[8.0.10 profile](../producer/README.md) declares. Both its JSON and its TSV log pass the
[profile reader](../../../../megalodon/offline/zeek_profile.py). Four smaller findings are below.
The 8.0.10 profile and its hold are unchanged. This advances
[#445](https://github.com/bartytime4life/MEGALODON/issues/445) and does not close it.

**This is the container's binary.** Setup builds its own copy on each computer. The binary contains the
path of its build folder, and Setup uses a new random folder each time, so another build has another
SHA-256. This record proves nothing about a copy on any other computer, and the reader refuses a log
declared with another binary.

## What was built

| Item | Recorded |
| --- | --- |
| Profile | `zeek-8.0.12-conn-json-tsv-v1` |
| Source archive | SHA-256 `dba31cff76b52c684d516047a475f2a9ed3569e79bca4bd65f22e9d0f4238431`, checked again before the build |
| Binary | SHA-256 `6a6129eb433bce6016313ec53a7e055c626b209b471821ecc75dd7df96956a23` |
| Compiler | g++ 13.3.0 (`13.3.0-6ubuntu2~24.04.2`), Ubuntu 24.04.5 |
| Options | `./configure --prefix=...` and nothing else, what [Setup](../../../../megalodon/zeek_install.py) runs when its Ubuntu packages are present |
| Everything together | [build.json](build.json), [configuration.json](configuration.json), [schema.json](schema.json) |

The 19 build options recorded for 8.0.10 have the same values here. The build and every run had no
network and no elevated rights. The owner's written exception for the SHA-1 release signature covers the
source archive only.

## What it was run on

[A script](../../../../tools/zeek_made_up_traffic.py) writes two small traffic files with addresses from
documentation ranges and packet headers only. Zeek read them twice in each format. Apart from Zeek's
random connection IDs and the open and close times, the rows were the same both times.

| Log | Flows | Reader |
| --- | --- | --- |
| [native.jsonl](fixtures/native.jsonl), [native.tsv](fixtures/native.tsv) | 12: TCP, UDP and ping, over IPv4 and IPv6, one inside a tunnel | Accepted |
| [native-other-transports.jsonl](fixtures/native-other-transports.jsonl), [.tsv](fixtures/native-other-transports.tsv) | 2: SCTP and ESP | Refused, `UNSUPPORTED_ZEEK_PROTOCOL` |

## Compared with the 8.0.10 declaration

| Point | Zeek 8.0.12 |
| --- | --- |
| Field order and types | Same |
| TSV separators, markers, open and close lines | Same |
| JSON leaves out unset fields, times are epoch numbers | Same |
| Start times | Microseconds in both formats |
| Durations | TSV: microseconds. JSON: a longer, slightly inexact number (finding 1) |
| Packet counters | Present, and right for whole packets (finding 2) |

**Findings, none fixed here.** The ordinary import (`zeek-json`, `zeek-tsv`) has since handled findings 1 and 3: it
rounds durations, and [leaves out and counts](../../../../docs/offline-analysis.md#flows-of-other-protocols) other
protocols. This profile's reader has not changed.

1. **JSON durations can lose one microsecond.** Zeek writes 0.020000 s as `0.019999980926513672` in
   JSON. The reader cuts off everything below a microsecond, so it stores 19,999 instead of 20,000. Five of
   the 12 flows differ this way, and a one-microsecond flow becomes zero. TSV is exact. The 8.0.10
   example files use rounded JSON numbers, so they never showed this.
2. **A ping that the capture cut short has zero packets and zero IP bytes**, though Zeek still reports its
   56 data bytes. Whole pings count correctly. TCP and UDP count correctly even when cut short.
3. **One SCTP or ESP flow refuses the whole log.** Zeek 8 writes these as `unknown_transport`. The
   reader accepts only TCP, UDP and ICMP and never returns part of a file.
4. **`missed_bytes` includes data the capture cut off.** Here it is 2,500 for a complete connection
   whose contents were left out on purpose.

## Not covered

No `service` value was seen, because naming a service needs packet contents. Extra packages, live
capture, packet loss under load and real traffic were not tried. Authenticated provenance from archive
to binary, independent review and the owner's decision stay open.

## Check it

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q tests/test_zeek_profile_8012.py
```

The tests read the recorded logs. They never start Zeek.
