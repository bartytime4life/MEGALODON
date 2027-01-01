# The two cases where the readers differ

[rejected.json](rejected.json) holds 37 files that must be refused. MEGALODON reads Zeek logs in two ways, and
they no longer agree on two of them:

| Case | Pinned profile reader (`zeek_profile.py`) | Ordinary import (`zeek-json`, `zeek-tsv`) |
| --- | --- | --- |
| `json-unknown-transport` | Refuses the file, `UNSUPPORTED_ZEEK_PROTOCOL` | Reads four flows, leaves one out and counts it |
| `tsv-unknown-transport` | Refuses the file, `UNSUPPORTED_ZEEK_PROTOCOL` | Reads four flows, leaves one out and counts it |

Zeek writes `unknown_transport` for a flow that is not TCP, UDP or ICMP. Home networks send such flows all the time
(IGMP, for example), so the ordinary import would refuse most real logs. The pinned reader promises an exact file and
keeps refusing. Both readers refuse the other 35 cases with the code written beside each one. No case and no digest was
changed. [How the ordinary import counts them](../../../../../docs/offline-analysis.md#flows-of-other-protocols).
