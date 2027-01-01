# Firewall cases for the answer beside each open port

`cases.json` was written, with the answers it expects, before the code that gives them. Each case is a list of commands
that set up a firewall on a made-up computer, and the answer for each port: `blocked`, `allowed`, `some` (only from some
addresses), `no_firewall` or `not_known`. The made-up computer has one network card, `lan0`, at `10.9.0.1` and
`fd00:9::1`. Two neighbours at `10.9.0.5` and `10.9.0.6` (and `fd00:9::5`, `fd00:9::6`) try to connect.

Every address is private or reserved for documentation. Nothing here came from a real network.

## Recorded from real firewalls

`recorded/` holds one file for each case: the rules as the kernel listed them, and which neighbour got through to which
port. They were made with `tools/firewall_lab.py` in a throwaway Ubuntu 26.04 virtual machine (Linux 7.0, nftables,
ufw, firewalld and Docker 29.1), because the cloud computer used for this work has no IPv6. Rule numbers and packet
counts are left out of the files.

To record them again, in an empty container or virtual machine with those packages installed, as root:

```bash
python3 tools/firewall_lab.py --out /tmp/recorded
```

Random rule sets, one run at a time:

```bash
PYTHONPATH=. python3 tools/firewall_random.py 21 80
```

Recording changes the firewall of the machine it runs on, so both refuse to start outside a container.

After the first run, the cases that drop IPv6 by default were given a rule that lets IPv6 neighbours find each other,
and the case with a port sent on also tries the port it is sent to. No expected answer was changed.
