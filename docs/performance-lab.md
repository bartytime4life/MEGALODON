# Performance lab

[Field guide](README.md) · [Engineering case studies](wiki/engineering-case-studies.md) · [Source history](wiki/project-history.md)

**Where does the work go?** Saving fewer bytes can make a history query slower. Sharing data between two monitors can cost more CPU than reading it twice. This lab separates those effects so you can decide which change is worth testing on your own machine.

Source reviewed on December 27, 2026 at [69ce93a8](https://github.com/bartytime4life/MEGALODON/commit/69ce93a878e112974e4909e5ad736518ce90bc6d). All experiments below use finite synthetic input unless explicitly described as model trials. No owner-PC idle baseline is established here.

## Storage · the cost of keeping evidence

![October 1 synthetic recording. With 10,000 records retained per run, OS writes fell 98.1% for packet metadata and 43.6% for connection summaries.](../assets/docs/fieldbook/recording.svg)

**Observed, October 1.** The [paired recording runs](benchmarks/efficient-recording-comparison.json) used fresh stores with a concurrent history reader. The chart scales each pair against its own prior run. Comparing the two teal bar lengths directly would obscure how many more bytes the packet workload originally wrote.

| Input and mode | OS bytes written | Elapsed | History reads | Query p95 |
| --- | ---: | ---: | ---: | ---: |
| Packet metadata, before | 400,125,952 | 18.64 s | 823 | 4.21 ms |
| Packet metadata, Balanced | 7,479,296 | 0.91 s | 23 | 27.06 ms |
| Summaries, before | 8,306,688 | 0.71 s | 20 | 27.45 ms |
| Summaries, Balanced | 4,681,728 | 0.25 s | 9 | 22.10 ms |

The 95th percentile describes a slow read near the upper end of each sample. With just nine summary reads, one slow query has substantial influence. Every run retained all 10,000 records and reported zero query errors. In [Balanced recording](efficient-recording-reports.md#what-balanced-recording-changes), a sudden loss of power can still lose an unflushed batch. OS byte counts cannot predict drive life.

Two other [October audit](https://github.com/bartytime4life/MEGALODON/pull/476) records answer different questions.

- [Recording](benchmarks/repository-audit-recording.json) retained 10,000 packet records at 26,092 records/s with 13 queries. The evidence storage implementation hash differs from the paired run. Keep it separate.
- [Compaction](benchmarks/repository-audit-compaction.json) represented 50,000 records in 540,672 bytes from 10,051,584 bytes of detail. The run used 2,035,168 peak extra bytes. Budget working space and expect reduced detail. Its 0.41 seconds exclude ingestion.

## Ingestion · can the importer catch up?

**Observed, October 1.** Each linked Linux x86_64 / Python 3.12.3 run below persisted 100,000 summaries. The timer excludes one priming record. The earlier and later sets are separate observations with background activity. A difference between columns cannot establish a code improvement.

| Synthetic source | Earlier records/s | Later audit records/s |
| --- | ---: | ---: |
| Suricata backlog | [4,962](benchmarks/expanded-hud-suricata-burst.json) | [7,071](benchmarks/repository-audit-suricata.json) |
| Zeek backlog | [4,997](benchmarks/expanded-hud-zeek-burst.json) | [7,012](benchmarks/repository-audit-zeek.json) |
| Suricata paced at 3,000/s | [2,824](benchmarks/expanded-hud-suricata-sustained.json) | [2,957](benchmarks/repository-audit-sustained.json) |

Burst runs drained existing files. The paced run included source generation, worker sleeps and the final drain. For continuous use, check backlog growth, drops and how long the last records take to appear. [Read the audit](repository-audit.md) before sizing a deployment.

## Analysis · when more memory buys time

**Observed, November 11.** The [pattern comparison](benchmarks/pattern-comparison-20261111.json) ran seven repeats for each of four synthetic histories on Linux x86_64 with Python 3.12.3. At one group the median rose from 0.197 to 0.213 ms. At 128 groups with 168 hours each it fell from 149.83 to 31.46 ms. Peak extra traced allocation rose from 425,804 to 613,780 bytes in the large case. The four output comparisons matched. This timing applies to [hourly analysis](https://github.com/bartytime4life/MEGALODON/pull/771) alone.

The separate [rolling review](benchmarks/rolling-review-20261111.json) covered 25 cases, including five excluded as indeterminate. Keep detection quality and runtime measurements separate. A fast result can still miss a case.

**Observed, December 13.** On a 32 GB M4 MacBook Air, the [six-question low-reasoning comparison](qwen-m4-research.md) took about 84 seconds per model. Qwen4 generated more tokens per second but returned four exact objects to Qwen3.8 MLX's six. Read the [larger pilot](research/m4-pilot/README.md) separately. General AI remains UNBOUND.

## Dashboard · which work did we remove?

| Change | User benefit to test | Evidence still needed |
| --- | --- | --- |
| [Pause hidden Findings polling](https://github.com/bartytime4life/MEGALODON/pull/1676) and [reuse chart elements](https://github.com/bartytime4life/MEGALODON/pull/1750) | Fewer unnecessary refreshes | Count requests and redraws while hidden, then check the first visible result for freshness. |
| [Bound network panel memory](https://github.com/bartytime4life/MEGALODON/pull/1751) and [avoid rebuilding Setup](https://github.com/bartytime4life/MEGALODON/pull/1752) | Less navigation churn | Repeat tab changes. Record heap after each cycle, startup time and keyboard focus. |
| [Separate monitor resources](https://github.com/bartytime4life/MEGALODON/pull/1754) | Tell desktop and inspection costs apart | Match process identity and sample windows before comparing with whole-PC CPU. |

**Observed, December 26.** In the [Windows endpoint study](ssh-incident-review.md#offline-reproduction), 15 timed renders of 4,000 IPv6 endpoints gave median times of 33.406 → 3.610 ms with 32 distinct peers and 40.885 → 30.120 ms with 4,000. Repeated addresses benefited most. The separate grouped-alert JSON loop grew from 0.163 to 0.264 ms. Fewer visible rows need not mean less processing.

## December 27 · replay on the reviewed source

**Verified in an isolated Linux x86_64 environment, Python 3.12.16.** Three fresh processes per workload used temporary RAM-backed storage. Each retained 10,000 of 10,000 records with zero query errors. Values in each cell follow run order. Temporary memory storage rules out comparing physical drive performance with October.

| Workload | Elapsed seconds | History reads | Query p95 ms | Process peak RSS KiB |
| --- | --- | --- | --- | --- |
| Packet metadata | 2.379 / 2.221 / 2.250 | 40 / 41 / 41 | 91.25 / 42.65 / 51.07 | 27,260 / 27,256 / 27,264 |
| Summaries | 0.281 / 0.299 / 0.249 | 6 / 10 / 8 | 12.67 / 10.56 / 10.53 | 26,232 / 26,232 / 26,068 |

**Should two monitors share one feed?** The [bounded experiment](../windows/tests/test_sensor_feed.py) verified matching outputs on 250 synthetic SSH alerts and passed four fixture tests. Across 30 rotating trials per mode, encoding and validating the 7,298-byte batch cost more CPU than a second JSON parse in this environment.

| Mode | Median process CPU per batch | Peak traced Python bytes in a separate run |
| --- | ---: | ---: |
| Parse twice | 5.477 ms | 332,856 |
| Binary batch | 6.774 ms | 369,982 |
| Same-process projection | 4.630 ms | 335,226 |

The same-process control has no transport cost. The experiment excludes actual sensors, interprocess communication and drops. The [coverage study](ssh-incident-review.md#can-the-desktop-safely-reuse-boot-observations) shows how two different sender histories can yield identical boot summaries. Keep the sensors independent.

### Repeat the offline checks

From the checkout root on Linux, use an unprivileged account and a writable RAM-backed temporary directory with enough space. Verify the mount first. Stop on an error or missing records. The [recording harness](../tools/benchmark_recording.py) uses Linux process counters. The Windows fixture runs locally without starting a monitor.

```bash
(
  set -eu
  git rev-parse HEAD
  python -V
  test "$(findmnt -n -o FSTYPE -T /dev/shm | head -n 1)" = tmpfs
  export TMPDIR=/dev/shm
  for kind in packets summaries; do
    for trial in 1 2 3; do
      python -B tools/benchmark_recording.py --kind "$kind" --records 10000
    done
  done
  python -B windows/tests/test_sensor_feed.py
  python -B windows/tests/test_sensor_feed.py --bench
)
```

## Next workstation comparison · proposed

Record the build, hardware, power profile, runtime, storage and sensor health first. Compare the same protected workload on each revision. Use three fresh launches, ten minutes idle, ten minutes with the same demonstration open and a longer repeated-navigation session. Separate the desktop, inspection process, browser and optional model server.

Record startup and installation duration separately. Measure CPU time per minute, memory trend, disk byte deltas, request frequency, background process count, query p95 and first usable dashboard paint. Check retained evidence, alert parity, missed events, cancellation and recovery alongside speed. Reject a saving that loses evidence or leaves stale findings. Stop if coverage becomes uncertain. Keep the previous reviewed build available and follow the [update guide](updating.md).

No full-machine savings, 24-hour stability or protection improvement are established by these runs. The [HUD load procedure](../AGENTS.md#optional-linux-hud-load-comparison) is a separate loopback test. It includes client and server costs and cannot establish browser heap behavior.
