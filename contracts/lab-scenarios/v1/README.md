# Lab scenarios v1

Status: **synthetic-only**. Nothing here sends a packet, starts a sensor or
names a real host. See [the lab scenario guide](../../../docs/lab-scenarios.md).

* [edge-sweep.json](edge-sweep.json) is the written scenario file: what each
  case contains and its label for each core rule.
* [lab-config.example.json](lab-config.example.json) is a placeholder lab
  address map for `tools/lab_runner.py`; it records no authorization.
* [edge-sweep/](edge-sweep/) is the corpus `tools/lab_scenarios.py` compiled
  from it. A test checks that the two still agree byte for byte.

Rebuild after editing the scenario file:

```bash
python tools/lab_scenarios.py compile contracts/lab-scenarios/v1/edge-sweep.json contracts/lab-scenarios/v1/edge-sweep
```

## Attack rehearsal

* [attack-rehearsal.json](attack-rehearsal.json) is a second scenario file: the
  attacks a lab can rehearse, each beside one or two ordinary twins, and a
  lab-only `outside` network so the internet-only rules fire in an isolated lab.
  Its compiled corpus is **not** checked in: the floods and 120 MiB uploads
  make it far larger than the Stage 0 packaged-input budget allows, and it is
  fully derivable from the scenario file above. Compile it on demand into a
  throwaway directory. The red-team guide
  ([docs/redteam.md](../../../docs/redteam.md)) drives it end to end.

```bash
python tools/lab_scenarios.py compile contracts/lab-scenarios/v1/attack-rehearsal.json /tmp/attack-rehearsal
```
