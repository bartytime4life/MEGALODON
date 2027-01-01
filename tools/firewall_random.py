"""Try the firewall reader on random rules: load each set into the kernel, connect, and compare.

For a throwaway container only, as root; it uses the made-up computers of tools/firewall_lab.py. IPv4 and nftables only.
It prints each rule set where a sender the reader was sure about fared otherwise, and exits 1 if there was one. Run one
at a time: two would share the same made-up computers.

    PYTHONPATH=. python3 tools/firewall_random.py SEED [SECONDS]
"""
from __future__ import annotations

from collections import Counter
import ipaddress
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).parent))
import firewall_lab as lab

from megalodon import firewall_view

PORTS = [9000, 9001, 9002, 9003]
NEIGHBOURS = ("10.9.0.5", "10.9.0.6")
SENDERS = ["10.9.0.5", "10.9.0.6", "10.9.0.4/31", "10.9.0.0/24", "198.51.100.0/24", "0.0.0.0/0"]
ODD = ["udp dport 9000", "ip ttl < 200", "tcp sport > 1", "ether saddr 02:00:00:00:00:99", "meta mark 1", "ip protocol tcp"]
MAX_WRONG = 3


def condition(pick):
    no = pick.choice(["", "", "!= "])
    first, second = pick.sample(PORTS, 2)
    return pick.choice([
        f"tcp dport {no}{first}", f"tcp dport {no}{{ {first}, {second} }}",
        f"tcp dport {no}{min(first, second)}-{max(first, second)}", f"ip saddr {no}{pick.choice(SENDERS)}",
        f"ip saddr {no}{{ 10.9.0.5, 198.51.100.7 }}", f'iifname {no}"{pick.choice(["lan0", "lan*", "wg0"])}"',
        f"ct state {pick.choice(['new', 'established,related', 'invalid'])}", f"ip daddr {no}10.9.0.1",
        f"meta l4proto {no}{pick.choice(['tcp', 'udp'])}", "fib daddr type local",
        f"tcp flags & (fin|syn|rst|ack) {pick.choice(['==', '!='])} syn",
        f"ip saddr . tcp dport {{ {pick.choice(NEIGHBOURS)} . {first}, 10.9.0.6 . 9003 }}", pick.choice(ODD)])


def verdict(pick, chains):
    first, second = pick.sample(PORTS, 2)
    return pick.choice(["accept", "accept", "drop", "drop", "reject", "return", "counter", "meta mark set 1",
                        *(f"{word} {chain}" for word in ("jump", "goto") for chain in chains),
                        f"tcp dport vmap {{ {first} : accept, {second} : drop }}"])


def body(pick, chains, most):
    return "\n".join("  " + " ".join([condition(pick) for _ in range(pick.choice([0, 1, 1, 2]))] + [verdict(pick, chains)])
                     for _ in range(pick.randint(1, most)))


def rule_set(pick):
    tables = []
    for number in range(pick.choice([1, 1, 2])):
        text = (f"table {pick.choice(['inet', 'ip'])} t{number} {{\n chain c2 {{\n{body(pick, [], 3)}\n }}\n"
                f" chain c1 {{\n{body(pick, ['c2'], 3)}\n }}\n"
                f" chain i {{ type filter hook input priority {pick.choice([-5, 0, 5])}; "
                f"policy {pick.choice(['accept', 'drop'])};\n{body(pick, ['c1', 'c2'], 5)}\n }}\n")
        if pick.random() < 0.3:
            text += (f" chain p {{ type filter hook prerouting priority {pick.choice([-300, -200, -150])}; policy accept;\n"
                     f"{body(pick, ['c2'], 2)}\n }}\n")
        if pick.random() < 0.3:
            text += (" chain n { type nat hook prerouting priority -100; policy accept;\n"
                     f"  {condition(pick)} redirect to :{pick.choice(PORTS)}\n }}\n")
        tables.append(text + "}")
    return "\n".join(tables)


def within(address, spans):
    number = int(ipaddress.ip_address(address))
    return any(low <= number <= high for low, high in spans)


def main():
    seed, seconds = int(sys.argv[1]), float(sys.argv[2]) if len(sys.argv) > 2 else 60
    if not Path("/.dockerenv").exists():
        raise SystemExit("run this as root in a throwaway container")
    pick, asked = random.Random(seed), [f"tcp:{port}" for port in PORTS]
    lab.network()
    server = subprocess.Popen(["ip", "netns", "exec", "fw", sys.executable, lab.__file__, "--serve", *asked],
                              stdout=subprocess.PIPE, text=True)
    server.stdout.readline()
    sets, wrong, answers, end = 0, 0, Counter(), time.monotonic() + seconds
    with tempfile.TemporaryDirectory() as folder:
        rules = Path(folder, "rules.nft")
        while time.monotonic() < end and wrong <= MAX_WRONG:
            text = rule_set(pick)
            rules.write_text("flush ruleset\n" + text)
            if lab.sh(f"ip netns exec fw nft -f {rules}", False).returncode:
                continue                                    # not every random set is one nft takes
            sets += 1
            view = firewall_view.View(json.loads(lab.inside("fw", "nft -j list ruleset").stdout), lab.facts())
            reached = json.loads(lab.sh(f"ip netns exec near {sys.executable} {lab.__file__} --wait 0.25 --connect "
                                        f"{' '.join(asked)}").stdout)
            for port in PORTS:
                answers[view.answer("tcp", port, ["10.9.0.1"])["answer"]] += 1
                let_in, _, doubt, _ = view._walk("tcp", 4, "lan0", "10.9.0.1", port)
                for address in NEIGHBOURS:
                    said, real = within(address, let_in), address in reached[f"tcp:{port}"]["4"]
                    if said != real and not within(address, doubt):
                        wrong += 1
                        print(f"WRONG: port {port} from {address}: said {said}, really {real}\n{text}", flush=True)
    server.kill()
    print(json.dumps(dict(seed=seed, rule_sets=sets, wrong=wrong, answers=answers)))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
