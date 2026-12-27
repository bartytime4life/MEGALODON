# Design: a brake for floods (`limit_service`)

Status: approved by the owner on December 27, 2026, to be built **off by
default**. This note is the short design; the guide is in
[Enforcement](../enforcement.md#a-brake-for-floods).

## The problem

Blocking 800 addresses one at a time does not stop a flood, and shared
addresses belong to real people. The shared flood rules name no address to
block, so today their playbooks only tell the owner.

## The action

`limit_service` limits how fast each source network may open **new** TCP
connections to **one port the owner listed**, for a limited time.

| Question | Answer |
| --- | --- |
| What is counted | The first packet of a TCP connection (SYN without ACK, FIN or RST), per IPv4 /24 or IPv6 /64, per port |
| What is dropped | Only first packets over the rate. Every other packet is let past unread, so an established connection is never touched |
| Where | A table of MEGALODON's own, `inet megalodon_limits`, at prerouting, for addresses of this machine only. Ports published by containers count too |
| How it ends | The port is a timed element: the kernel drops it by itself, even if MEGALODON has crashed or been removed |
| Undo | `megalodon enforce undo ID` |

## What has to be true first

1. The port is in `limit_ports` of the response policy (empty by default).
2. The response policy is the one pinned by `enforce init`.
3. `enforce.toml` is enabled and lists the action `limit_service`.
4. `enforce.toml` lists the playbook, `flood-brake` by default.
5. The finding is a fresh one about this machine's own service.

It is refused for a port that is not listed, when the owner's own networks
cannot be read, and when it cannot be told who is signed in over SSH.

## Who is never limited

Loopback, private and link-local networks, `internal_networks`,
`never_touch_addresses`, the gateway and DNS servers, and the address of every
remote session signed in when the limit starts.

## A crash halfway

The table, its rules and the timed port are loaded in one nftables
transaction: all of it or none. A `pending` record is written and synced
first, so a crash at any point leaves an ID to undo, the same decision is not
carried out twice, and the limit still ends by itself.

## What it cannot do

* A full internet line is upstream of this machine. Only the provider can help.
* A flood from thousands of networks that each open few connections stays under
  a per-network rate. A lower rate would turn real visitors away instead.
* Many requests over one open connection are not new connections.
* UDP is not covered. Telling a new UDP exchange from a running one needs
  connection tracking, which a flood can fill.

## Alternatives not taken

* **One total rate for the port.** The flood would use it up and real visitors
  would be turned away with it.
* **Connection tracking (`ct state new`).** It costs memory for every forged
  first packet, on machines that may not track connections today.
* **The existing `inet megalodon` table.** Tables already loaded lack the new
  rules, and blocks should not depend on a limit's rules.
* **Letting a guardian model ask for it.** Not now: the guardian's list of
  actions is unchanged.
