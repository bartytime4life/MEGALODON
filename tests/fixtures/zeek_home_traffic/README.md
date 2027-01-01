# Made-up home traffic, written by Zeek 8.0.12

Evidence level: synthetic traffic, real Zeek output. `home.jsonl` and `home.tsv` are the unchanged `conn.log` files that
Zeek 8.0.12 wrote for `home.pcap`, which `tools/zeek_made_up_traffic.py` builds. The traffic has documentation
addresses, packet headers only, and no captured data. It holds one TCP, one UDP and one ping flow, with an IGMP, an
SCTP and an ESP flow between them.

| Item | Value |
| --- | --- |
| Zeek | Official container image `zeek/zeek:8.0.12`, `sha256:5eb423520d93734dcac6a05ac9a81069e020a2badabe40a8c98739420af37eb2` |
| Zeek program in the image | SHA-256 `93ff9bfd250fab212cdcab18aa72e54d1188b8eb960873069e54109b10777568` |
| Command | `zeek -C -r home.pcap LogAscii::use_json=T` (and `F`), container with no network, January 1, 2027 |
| `home.pcap` | SHA-256 `5bea900d5962092ac3ae0a54370a08e9402d38b33ff39d67e97d96d0ed1171dd` |
| `home.jsonl` | SHA-256 `18ec8da10f8d4ffc7d3c5a6f1f753c024ea43e6a58e7547e52621cfdd1bbee3e` |
| `home.tsv` | SHA-256 `6a3c91bfa1412844228fb9beed0551ebe09e1563fe6238293406aebcce4d30c3` |

This image is not the program recorded in the
[8.0.12 profile](../../../contracts/zeek-conn-log/v1/producer-8.0.12/README.md), and these files do not qualify any Zeek.
They show what the ordinary import meets. Accuracy on a real network is not measured.
