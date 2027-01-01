"""Rebuild the second synthetic local-network and callback corpus (megalodon/reference/labelled-network-v2).

Labelled cases for three rule changes asked for in issue #1418: ROGUE_DHCP checking where a reply came from,
ROGUE_IPV6_ROUTER remembering each expected router's hardware address, and OAST_CALLBACK knowing Burp's services.
The cases and labels were committed before any of the three rules changed, so one corpus can be replayed before and
after. Some attacks copy so much of the real device that no change here can see them, and some ordinary activity is
expected to set a changed rule off. Helpers and addresses come from tools/build_network_corpus.py, whose 62 cases
are not touched. Output is deterministic; a test checks the checked-in bytes.

    python tools/build_network_corpus_v2.py            # rewrite the corpus
    python tools/build_network_corpus_v2.py --check    # exit 1 if it differs
"""

from __future__ import annotations

import argparse
import bz2
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_network_corpus as first  # noqa: E402
from build_network_corpus import (  # noqa: E402
    BACKUP_MAC, GATEWAY, GATEWAY6, GATEWAY_MAC, HOST, HOST6, INTRUDER, INTRUDER_MAC, NEW_MAC, SERVER, SITE, advert,
    dhcp, hello, lease, lookup, mac, router, solicit,
)
from build_slow_corpus import encoded  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "megalodon" / "reference" / "labelled-network-v2"
IFACE = "synthetic-labelled-network-v2"
# The expected list holds the server, the IPv6 server, and the relay the owner has already added.
LISTED_RELAY, NEW_RELAY, BACKUP6 = "192.168.2.1", "192.168.3.1", "fe80::2"


def cases():
    c = {}
    rogue = "ROGUE_DHCP"
    hour = [r for n in range(4) for r in lease(600 * n, GATEWAY, GATEWAY)]
    c["dhcp-forged-name-race"] = (
        "Attack: a machine answers the same request as the expected server, a moment earlier and from its own "
        "address, and writes the expected server's address in the server field.",
        {rogue: "positive"},
        [*hour, dhcp(1800.05, INTRUDER, 2, GATEWAY), dhcp(1800.25, INTRUDER, 5, GATEWAY)])
    c["dhcp-forged-name-and-sender"] = (
        "Attack: a machine copies the expected server's address into the server field and into the packet's sender.",
        {rogue: "positive"},
        [*hour, *lease(1900, GATEWAY, GATEWAY)])
    c["dhcp-unlisted-server-behind-relay"] = (
        "Attack: a machine that is not an expected server answers from another part of the network, through the "
        "relay on the list.",
        {rogue: "positive"},
        [*lease(0, LISTED_RELAY, GATEWAY), *lease(900, LISTED_RELAY, INTRUDER)])
    c["dhcp-listed-relay"] = (
        "Ordinary: a relay that the owner has added to the list passes on the expected server's answers.",
        {rogue: "negative"},
        [r for n in range(4) for r in lease(500 * n, LISTED_RELAY, GATEWAY)])
    c["dhcp-new-relay"] = (
        "Ordinary look-alike: a new relay that the owner has not added to the list yet passes on the expected "
        "server's answers.",
        {rogue: "negative"},
        [*lease(0, GATEWAY, GATEWAY), *lease(700, NEW_RELAY, GATEWAY)])
    c["dhcp-renewals"] = (
        "Ordinary: the expected server confirms renewals straight to three hosts.",
        {rogue: "negative"},
        [dhcp(300 * n, GATEWAY, 5, GATEWAY, f"192.168.1.{50 + n}") for n in range(3)])

    ra, poison6 = "ROGUE_IPV6_ROUTER", "NDP_SPOOFING"
    steady = [router(200 * n, GATEWAY6, GATEWAY_MAC) for n in range(6)]
    c["router-forged-after-20-minutes"] = (
        "Attack: the expected router has been quiet for 20 minutes when a machine advertises itself from the "
        "router's address with its own hardware address.",
        {ra: "positive", poison6: "positive"},
        steady + [router(2200 + 5 * n, GATEWAY6, INTRUDER_MAC) for n in range(5)])
    c["router-forged-claim-then-advert"] = (
        "Attack: a machine first claims the expected router's address as a neighbour, then advertises itself as "
        "that router ten seconds later, both with its own hardware address.",
        {ra: "positive", poison6: "positive"},
        [*steady, advert(1050, GATEWAY6, INTRUDER_MAC), router(1060, GATEWAY6, INTRUDER_MAC)])
    c["router-forged-after-two-hours"] = (
        "Attack: the expected router has been quiet for two hours when a machine advertises itself from the "
        "router's address with its own hardware address.",
        {ra: "positive", poison6: "positive"},
        steady + [router(8200 + 5 * n, GATEWAY6, INTRUDER_MAC) for n in range(5)])
    c["router-forged-hardware-too"] = (
        "Attack: a machine advertises itself from the expected router's address and copies its hardware address, "
        "telling clients the router is gone.",
        {ra: "positive", poison6: "positive"},
        steady + [router(1050 + 2 * n, GATEWAY6, GATEWAY_MAC, 0) for n in range(5)])
    c["router-forged-no-hardware"] = (
        "Attack: a machine advertises itself from the expected router's address and leaves the hardware address out "
        "of the message.",
        {ra: "positive", poison6: "positive"},
        steady + [router(1050 + 2 * n, GATEWAY6, None, 0) for n in range(5)])
    c["router-two-expected"] = (
        "Ordinary: two routers on the expected list advertise themselves in turn, each with its own hardware "
        "address.",
        {ra: "negative", poison6: "negative"},
        steady + [router(100 + 200 * n, BACKUP6, BACKUP_MAC) for n in range(6)])
    c["router-restarted"] = (
        "Ordinary: the expected router restarts, is quiet for 30 minutes and comes back with the same hardware "
        "address, while hosts look for it.",
        {ra: "negative", poison6: "negative"},
        steady + [solicit(1500 + 60 * n, HOST6, mac(0x50)) for n in range(3)]
        + [router(2800 + 200 * n, GATEWAY6, GATEWAY_MAC) for n in range(4)])
    c["router-swapped-in-20-minutes"] = (
        "Ordinary look-alike: the owner swaps the router for a new one at the same address; 20 minutes pass "
        "between the last message of the old one and the first of the new one.",
        {ra: "negative", poison6: "negative"},
        steady + [router(2200 + 200 * n, GATEWAY6, NEW_MAC) for n in range(6)])
    c["router-swapped-next-day"] = (
        "Near miss: the owner swaps the router for a new one at the same address the next day.",
        {ra: "negative", poison6: "negative"},
        steady + [router(86400 + 200 * n, GATEWAY6, NEW_MAC) for n in range(4)])

    oast = "OAST_CALLBACK"
    c["oast-burp-lookup"] = (
        "Attack: a payload makes an internal server look up a random name under oastify.com, Burp's callback "
        "service.",
        {oast: "positive"},
        [lookup(0, SERVER, f"{encoded(11, 30, 'oast')}.oastify.com")])
    c["oast-burp-tls-only"] = (
        "Attack: a payload makes an internal server open TLS to a random name under oastify.com; the lookup itself "
        "is not seen.",
        {oast: "positive"},
        [hello(0, SERVER, SITE, f"{encoded(12, 30, 'oast')}.oastify.com")])
    c["oast-burp-second-service"] = (
        "Attack: a payload makes an internal server look up a random name under burpcollaborator.net, the other "
        "callback service Burp uses.",
        {oast: "positive"},
        [lookup(0, SERVER, f"{encoded(13, 30, 'oast')}.burpcollaborator.net")])
    c["oast-private-service"] = (
        "Attack: a payload makes an internal server look up a random name under a callback service the attacker "
        "runs at their own domain.",
        {oast: "positive"},
        [lookup(0, SERVER, f"{encoded(14, 30, 'oast')}.callbacks.example.net")])
    c["oast-burp-similar-names"] = (
        "Near miss: a host looks up names that only contain the letters of Burp's services.",
        {oast: "negative"},
        [lookup(10 * n, HOST, name) for n, name in enumerate((
            "www.toastify.com", "oastify.com.example.net", "myburpcollaborator.net", "burpcollaborator.net.example"))])
    c["oast-burp-home-page"] = (
        "Ordinary: a person looks up the bare name oastify.com after reading about it.",
        {oast: "negative"},
        [lookup(0, HOST, "oastify.com")])
    c["oast-testers-own-tool"] = (
        "Ordinary look-alike: a security tester's own copy of Burp asks its callback service for results, under a "
        "name of that service, from the tester's own computer.",
        {oast: "negative"},
        [lookup(60 * n, HOST, "polling.oastify.com") for n in range(3)])
    return c


def render() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    entries = []
    for case_id, (note, labels, rows) in cases().items():
        ordered = sorted(({**r, "interface": IFACE} for r in rows),
                         key=lambda r: (r["observed_at"], r["src_ip"], r.get("src_port") or 0))
        data = ("\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in ordered) + "\n").encode()
        name = f"{case_id}.jsonl.bz2"
        files[name] = bz2.compress(data, 9)
        entries.append({"id": case_id, "file": name, "sha256": hashlib.sha256(data).hexdigest(),
                        "records": len(ordered), "labels": dict(sorted(labels.items())), "note": note})
    shared = json.loads(first.render()["manifest.json"])
    manifest = {
        "schema": shared["schema"],
        "corpus_id": "synthetic-labelled-network-v2",
        "origin": "synthetic",
        "population": f"{len(entries)} synthetic cases for forged and relayed DHCP answers, forged and replaced "
                      "IPv6 routers, and callback names of security testing tools. Each rule has attacks, ordinary "
                      "look-alikes and near misses, several of them chosen to slip past it or to set it off.",
        "labelling_rules": [
            "Labels were decided from each case's written description and committed before any of the three rules "
            "was changed.",
            "positive: the case contains what the rule exists to warn about, whether or not its records show it.",
            "negative: the case is ordinary activity, even when its records look the same as an attack's. Such a case "
            "counts as a false alarm if the rule fires.",
            "A forged router is positive for both ROGUE_IPV6_ROUTER and NDP_SPOOFING. The router rule stays quiet on "
            "purpose where the other one has reported the same change, and is then counted as a miss.",
            "A rule with no label for a case was not reviewed for that case and is counted as unlabelled.",
        ],
        "labeller": "tools/build_network_corpus_v2.py (synthetic, written with the case descriptions)",
        "limitations": [
            "Synthetic cases chosen to exercise edges; their mix is not the mix of any real network.",
            "Rates here describe these cases only and are not population error rates.",
            "The cases were written by someone who knew the three planned changes.",
            "Internal addresses are RFC 1918 or link-local, hardware addresses are from the RFC 7042 documentation "
            "block, and most names are under RFC 2606 domains. Callback services appear under their real names; no "
            "traffic was sent to any of them.",
            "DHCP servers and IPv6 routers are checked against a configured list. The mode that learns them, used "
            "when no list is set, is not measured here.",
        ],
        "detector_profile": shared["detector_profile"],
        "threat_profile": {"dns_names": True, "lan_integrity": True, "tls_fingerprints": True,
                           "dhcp_servers": [GATEWAY, LISTED_RELAY, GATEWAY6], "ipv6_routers": [GATEWAY6, BACKUP6]},
        "detector_clock": shared["detector_clock"],
        "capture_loss": {"status": "not_recorded"},
        "cases": entries,
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    files = render()
    if args.check:
        current = {p.name: p.read_bytes() for p in OUT.glob("*")} if OUT.is_dir() else {}
        if current != files:
            print("labelled-network-v2 differs from tools/build_network_corpus_v2.py output", file=sys.stderr)
            return 1
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for stale in OUT.glob("*"):
        if stale.name not in files:
            stale.unlink()
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
