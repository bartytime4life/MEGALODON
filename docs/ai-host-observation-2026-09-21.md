# Operator-host AI observation — 2026-09-21

Repository source pin before this branch: `main@bdddd427df3c06e30c0d7e6e3405a0e1932fc971`.
This is one host snapshot, not a portable installation claim or provider
acceptance record.

**Public summary updated December 17, 2026.** The findings below come from
the September observation. No new host check took place. The summary omits
account details, paths, service settings, device identifiers and model inventory.

| Question | September finding | What it meant |
| --- | --- | --- |
| Could the adapter use the provider? | The listener failed the loopback-only requirement. | The adapter refused inference. |
| Was isolation established? | The observation did not establish effective egress or resource limits. | Provider containment remained unproved. |
| Which build was verified? | One installation was active and another disabled. The active binary's origin was unresolved. | Recheck the serving executable and provenance before qualification. |
| Did the model use the GPU? | The host could see a driver. The sandbox check could not. | No inference ran through the control plane. GPU use remained unverified. |

The observation changed no service setting, model, firewall rule, package
or GPU driver. See the [provider binding plan](qwen-provider-binding-plan.md)
for the evidence a future decision would require.
