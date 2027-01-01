# Exposure rank: which internet-facing service to close first

Three checks already look at the ways in. `megalodon doors` finds services that
let a stranger in without a password. `megalodon vulns` finds services that listen
beyond this machine with a security fix waiting. The response engine's own records
show which services attackers actually reached or tried. Each reports on its own;
`megalodon exposure rank` puts them in one order, worst first.

```bash
megalodon exposure rank            # exit 1 if there is anything to close, 0 if not
megalodon exposure rank --hours 72 # count attacks on a service from the last 72 hours
```

It reads the **last kept** `doors` and `vulns` results (so run those checks first)
and the engine's recent records. It is **context only**: it ranks and explains, it
blocks nothing, and it is deliberately **not** a response-engine source — a test
asserts `exposure` is not in `response_engine.SOURCES`.

## How a service is ranked

Each exposed service gets a score, highest first:

* **Severity** sets the base: CRITICAL 100, HIGH 70, MEDIUM 40, LOW 20.
* **A door that lets a stranger in** (`doors`) adds 15, so at the same severity a
  door ranks above a service that merely has a fix waiting.
* **Attackers reached or tried it this week** (from the engine's records, matched
  by the local port) adds 25. This is deliberate: a service under active attack can
  rise above a dormant open door. Each row says why it ranks where it does.

The same port seen by both `doors` and `vulns` is one row, with both sources and
the worse severity. Each row names what to do to close it: turn on a login or stop
it listening (for a door), or install the waiting fix and restart it (for a vuln).

A service whose port this computer's firewall blocks is ranked lower among the others, with the reason beside it, and is never left out. That uses the last `doors check` run as root. See [Is a firewall in front of it](firewall-view.md).

## When a feed is missing

If `doors` or `vulns` has not been run, or there is no incident history in the
window, the report sets `partial: true` and lists what is missing. It does the same
for a `doors` or `vulns` result that is more than 7 days old, or that has gaps of its
own (such as programs it could not read without root). What an old result found is
still ranked. A partial rank
is never read as "nothing to close": it says plainly which reader to run. **Check
`partial` before you trust the exit code.** With no kept `doors` or `vulns` result, the
list is empty and the command still ends with 0.

The HUD shows the same order under **Host checks**.

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/hud-exposure-rank-narrow.jpg">
  <img src="../assets/docs/features/hud-exposure-rank.jpg" alt="Host checks in the HUD with three made-up services to close first: Jupyter, then nginx, which was attacked recently, then Redis." width="1200">
</picture>

*Made-up data. The real page at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc), with a yellow strip added to the picture. The order was worked out by the real ranking.*

## Limits

Reads only what the other checks already produced and the engine's own records; it
opens no socket, probes nothing and changes nothing. Up to 500 services are ranked.
Ports are matched between readers and attacks by the local listening port, so a
service reached on a port no reader recorded is ranked without the attack bump.
