# Firewall cases for the answer beside each open port

`cases.json` was written, with the answers it expects, before the code that gives them. Each case is a list of commands
that set up a firewall on a made-up computer, and the answer for each port: `blocked`, `allowed`, `some` (only from some
addresses), `no_firewall` or `not_known`. The made-up computer has one network card, `lan0`, at `10.9.0.1` and
`fd00:9::1`. Two neighbours at `10.9.0.5` and `10.9.0.6` (and `fd00:9::5`, `fd00:9::6`) try to connect.

Every address is private or reserved for documentation. Nothing here came from a real network.
