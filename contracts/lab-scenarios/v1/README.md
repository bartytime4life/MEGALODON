# Lab scenarios v1

Status: **synthetic-only**. Nothing here sends a packet, starts a sensor or
names a real host. See [the lab scenario guide](../../../docs/lab-scenarios.md).

* [edge-sweep.json](edge-sweep.json) is the written scenario file: what each
  case contains and its label for each core rule.
* [edge-sweep/](edge-sweep/) is the corpus `tools/lab_scenarios.py` compiled
  from it. A test checks that the two still agree byte for byte.

Rebuild after editing the scenario file:

```bash
python tools/lab_scenarios.py compile contracts/lab-scenarios/v1/edge-sweep.json contracts/lab-scenarios/v1/edge-sweep
```
