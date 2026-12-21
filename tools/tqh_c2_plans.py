"""Write a label plan per TQH-C2 cell for ``tools/public_zeek_case.py``.

TQH-C2 (Jeon and Park, v1.2.0, CC BY 4.0, https://doi.org/10.5281/zenodo.21523144) runs a
fleet of victim agents beaconing to a C2 server in 36 cells: three encryption profiles (A
Sliver TLS, B Merlin QUIC, C Mythic HTTP) by four sleeps (30, 300, 1,800, 3,600 s) by three
jitter levels (0, 30, 70 percent), with benign browsing beside it. Its labels archive
(``TQH-C2_labels_v110.zip``) holds, per cell, a Zeek ``conn.log``, a ``labeled.jsonl`` with
the authors' per-flow label and a ``manifest.json`` with the cell's times and topology.

    python tools/tqh_c2_plans.py EXTRACTED_LABELS_DIR PLANS_DIR

writes ``PLANS_DIR/<cell>.json`` for every cell, then for each cell:

    python tools/public_zeek_case.py PLANS_DIR/A_i300_j30.json \\
        EXTRACTED_LABELS_DIR/A/A_i300_j30/conn.log CORPUS_DIR \\
        --flow-labels EXTRACTED_LABELS_DIR/A/A_i300_j30/labeled.jsonl

Each plan has two windows over the cell's manifest times and internal network:

* ``cell``: every flow, positive for BEACONING and BEACON_COMB (the fleet beacons throughout);
* ``benign``: only flows the authors labelled ``benign`` or ``benign_external``, negative.

Labels come from the manifest and the authors' per-flow labels, never from a detector. The
C2 server runs on a private address in every testbed, and both beacon rules only judge
traffic from internal to public addresses, so each plan declares a public stand-in for
it (``address_map``). Testbed C's internal network, 172.40.0.0/24, is not private address
space, so its plans also show it as 10.40.0.0/24. The corpus limitations name every
replacement. The tool reads local
files only and fetches nothing.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import sys

CELL = re.compile(r"([ABC])_i(30|300|1800|3600)_j(0|30|70)")
SOURCE = {
    "name": "TQH-C2 v1.2.0, labels archive TQH-C2_labels_v110.zip",
    "url": "https://doi.org/10.5281/zenodo.21523144",
    "license": "CC BY 4.0",
    "citation": ("Jeon, D. and Park, D. (2026). TQH-C2: An Encrypted Command-and-Control Traffic Dataset Across "
                 "Protocols and Encryption Layers, version 1.2.0. Zenodo. doi:10.5281/zenodo.21523144"),
    "labels_basis": ("Each cell's manifest.json (start_utc, end_utc, topology) and the authors' per-flow labels in "
                     "labeled.jsonl (malicious_c2, benign, benign_external), joined to conn.log by uid."),
}
# Public stand-ins for the C2 server addresses: one per address, never used by the testbed itself.
STAND_INS = ("8.8.250.7", "8.8.251.7", "8.8.252.7", "8.8.253.7")
PRIVATE_STAND_IN = ipaddress.ip_network("10.40.0.0/24")


def plan_for(cell_dir: Path, retrieved_at: str) -> dict:
    manifest = json.loads((cell_dir / "manifest.json").read_text())
    match = CELL.fullmatch(cell_dir.name)
    if match is None:
        raise ValueError(f"not a TQH-C2 cell: {cell_dir.name}")
    profile, interval, jitter = match.group(1), int(match.group(2)), int(match.group(3))
    if (manifest["profile"], manifest["interval_s"], manifest["jitter_pct"]) != (profile, interval, jitter):
        raise ValueError(f"manifest does not match {cell_dir.name}")
    topology = manifest["topology"]
    c2 = [str(ipaddress.ip_address(address)) for address in topology["c2"]]
    if len(c2) > len(STAND_INS):
        raise ValueError(f"too many C2 addresses in {cell_dir.name}")
    prefix = ipaddress.ip_network(topology["internal_prefix"] + "0/24")
    hosts = [str(prefix), *(f"{address}/32" for address in c2 if ipaddress.ip_address(address) not in prefix)]
    # Public stand-ins for the C2 server addresses, so the beacon rules (public destinations only) can see them.
    address_map = {}
    if not prefix.is_private:
        # Testbed C numbers its internal network 172.40.0.0/24, which is not private space: show it as private,
        # each host keeping its offset. A C2 address inside it becomes private too (in C it serves only recon).
        address_map[str(prefix)] = str(PRIVATE_STAND_IN)
    outside = [a for a in c2 if prefix.is_private or ipaddress.ip_address(a) not in prefix]
    for address, stand_in in zip(outside, STAND_INS, strict=False):
        address_map[str(ipaddress.ip_network(address))] = str(ipaddress.ip_network(stand_in))
    window = {"start": manifest["start_utc"], "end": manifest["end_utc"], "hosts": hosts}
    labels = ("BEACONING", "BEACON_COMB")
    name = cell_dir.name.lower().replace("_", "-")
    return {
        "schema": "megalodon-public-label-plan-v1",
        "corpus_id": f"tqh-c2-{name}",
        "source": {**SOURCE, "retrieved_at": retrieved_at},
        "population": (f"TQH-C2 cell {cell_dir.name} ({manifest['framework']}, {manifest['encryption_profile']}): "
                       f"{len(topology['victims'])} victim agents beaconing every {interval} s with {jitter} percent "
                       f"jitter, beside benign browsing, {manifest['start_utc']} to {manifest['end_utc']}."),
        "labelling_rules": [
            "cell: every flow of the cell; positive, because the victim fleet beacons to the C2 server throughout.",
            "benign: only flows the authors labelled benign or benign_external; negative.",
        ],
        "labeller": "tools/tqh_c2_plans.py from the dataset's manifests and per-flow labels",
        "limitations": [
            "The C2 server runs on a private testbed address; a public stand-in replaces it so the beacon rules, "
            "which judge only traffic from internal to public addresses, can see it. Testbed C's internal network "
            "is not private address space, so it is shown as 10.40.0.0/24.",
            "A positive cell may also fire on benign traffic inside it; the benign window measures that apart.",
        ],
        "address_map": address_map,
        "windows": [
            {"id": "cell", **window, "labels": dict.fromkeys(labels, "positive"),
             "note": f"Whole cell {cell_dir.name}."},
            {"id": "benign", **window, "labels": dict.fromkeys(labels, "negative"),
             "flow_labels": ["benign", "benign_external"], "note": f"Benign flows of cell {cell_dir.name}."},
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("labels_dir", help="the extracted TQH-C2_labels_v110.zip")
    parser.add_argument("plans_dir")
    args = parser.parse_args(argv)
    out = Path(args.plans_dir)
    out.mkdir(parents=True, exist_ok=False)
    retrieved_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    written = []
    for cell_dir in sorted(Path(args.labels_dir).glob("[ABC]/[ABC]_i*_j*")):
        conn = (cell_dir / "conn.log").read_text()
        if any(f'"{address}"' in conn for address in STAND_INS) or '"10.40.0.' in conn:
            raise SystemExit(f"{cell_dir.name}: a stand-in address already appears in conn.log")
        (out / f"{cell_dir.name}.json").write_text(json.dumps(plan_for(cell_dir, retrieved_at), indent=2) + "\n")
        written.append(cell_dir.name)
    print(json.dumps({"plans": written}))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
