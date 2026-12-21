from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
import json
from pathlib import Path
import random
import sys

import pytest

from megalodon.accuracy_receipt import build_receipt

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import public_pcap_case  # noqa: E402
import public_zeek_case  # noqa: E402

T0 = datetime(2026, 7, 1, tzinfo=timezone.utc)
FIELDS = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\n"


def _grid():
    """A TQH-C2-shaped cell grid: one beacon host and one browsing host per cell, two hours each."""
    rows, windows = [], []
    for n, (sleep, jitter) in enumerate([(30, 0), (300, 0), (30, 70)]):
        start = T0 + timedelta(days=n)
        end = start + timedelta(hours=2)
        rng, browse = random.Random(n), random.Random(100 + n)
        at = start
        while at < end:
            rows.append((at.timestamp(), f"10.0.{n}.20", f"8.8.{n}.7", 443))
            at += timedelta(seconds=sleep * (1 + rng.uniform(-jitter / 100, jitter / 100)))
        at = start
        while at < end:
            rows.append((at.timestamp(), f"10.0.{n}.30", f"8.8.{browse.randrange(100, 200)}.7", 443))
            at += timedelta(seconds=browse.expovariate(1 / 90))
        cell = f"cell-{sleep}s-j{jitter}"
        for host, label in ((20, "positive"), (30, "negative")):
            windows.append({"id": f"{cell}-{host}", "start": start.isoformat(),
                            "end": (end + timedelta(minutes=1)).isoformat(), "hosts": [f"10.0.{n}.{host}/32"],
                            "labels": {"BEACONING": label, "BEACON_COMB": label}})
    # Zeek writes a record when the connection ends, so the log is not in ts order.
    rows.sort(key=lambda row: row[0] + random.Random(int(row[0])).uniform(0, 40))
    return rows, windows


def _tsv(rows, extra=""):
    body = "#separator \\x09\n" + FIELDS + "".join(
        f"{at:.6f}\tC{i}\t{src}\t{40000 + i}\t{dst}\t{port}\ttcp\tSF\n" for i, (at, src, dst, port) in enumerate(rows))
    return (body + extra).encode()


def _plan(windows, **changes):
    plan = {
        "schema": "megalodon-public-label-plan-v1", "corpus_id": "tqh-shaped-grid",
        "source": {"name": "Synthetic TQH-C2-shaped grid", "url": "https://doi.org/10.5281/zenodo.21523144",
                   "license": "CC BY 4.0", "citation": "Test plan only", "labels_basis": "Cell design",
                   "retrieved_at": "2026-12-21T00:00:00Z"},
        "population": "Three synthetic cells.", "labelling_rules": ["The beacon host is positive."],
        "labeller": "test", "windows": windows,
    }
    plan.update(changes)
    return json.dumps(plan).encode()


def _run(tmp_path, plan: bytes, log: bytes, name="conn.log"):
    (tmp_path / "plan.json").write_bytes(plan)
    (tmp_path / name).write_bytes(log)
    return public_zeek_case.main([str(tmp_path / "plan.json"), str(tmp_path / name), str(tmp_path / "corpus")])


def test_grid_corpus_scores_both_beacon_rules_and_names_the_source(tmp_path, capsys):
    rows, windows = _grid()
    log = _tsv(rows)
    assert _run(tmp_path, _plan(windows), log) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["log_sha256"] == hashlib.sha256(log).hexdigest() and out["malformed"] == 0
    manifest = json.loads((tmp_path / "corpus" / "manifest.json").read_text())
    assert manifest["source"]["archive_sha256"] == hashlib.sha256(log).hexdigest()
    assert any("one connection-start row" in line for line in manifest["limitations"])
    # Every case is written in time order although the log was not.
    for case in manifest["cases"]:
        times = [json.loads(line)["observed_at"] for line in (tmp_path / "corpus" / case["file"]).read_text().splitlines()]
        assert times == sorted(times) and "sorted by ts" in case["note"]
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=tmp_path / "corpus")
    assert receipt["corpus"]["origin"] == "public_labelled"
    found = {case["id"]: case["findings"] for case in receipt["results"]["cases"]}
    for cell in ("cell-30s-j0", "cell-300s-j0"):
        assert found[f"{cell}-20"]["BEACON_COMB"] and found[f"{cell}-20"]["BEACONING"]
    assert not any(found[f"{cell}-30"]["BEACON_COMB"] or found[f"{cell}-30"]["BEACONING"]
                   for cell in ("cell-30s-j0", "cell-300s-j0", "cell-30s-j70"))
    # 70 percent jitter is the grid's hard end: neither rule sees it here.
    assert not found["cell-30s-j70-20"]["BEACON_COMB"] and not found["cell-30s-j70-20"]["BEACONING"]
    assert receipt["results"]["rules"]["BEACON_COMB"]["matrix"] == {
        "true_positive": 2, "false_positive": 0, "false_negative": 1, "true_negative": 3}


def test_gzip_and_json_logs_give_the_same_cases(tmp_path):
    rows, windows = _grid()
    plain = _tsv(rows)
    lines = [json.dumps({"ts": at, "uid": f"C{i}", "id.orig_h": src, "id.orig_p": 40000 + i, "id.resp_h": dst,
                         "id.resp_p": port, "proto": "tcp", "conn_state": "SF"}) for i, (at, src, dst, port) in enumerate(rows)]
    bodies = {}
    for name, log in (("plain", plain), ("gz", gzip.compress(plain)), ("json", ("\n".join(lines) + "\n").encode())):
        capture, cases = public_zeek_case.cut(public_pcap_case.load_plan(_plan(windows), public_zeek_case.FLOW_RULES),
                                              io.BytesIO(log))
        assert capture["sha256"] == hashlib.sha256(log).hexdigest()  # the file as stored, not the gunzipped text
        bodies[name] = [[(r["observed_at"], r["src_ip"], r["dst_ip"]) for r in case["rows"]] for case in cases]
    assert bodies["plain"] == bodies["gz"] == bodies["json"]


def test_packet_rules_cannot_be_labelled_from_flow_records(tmp_path, capsys):
    rows, windows = _grid()
    windows[0]["labels"] = {"PORT_SCAN": "negative"}
    assert _run(tmp_path, _plan(windows), _tsv(rows)) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "INVALID_LABELS"
    assert not (tmp_path / "corpus").exists()


def test_icmp_and_malformed_records_are_counted_not_replayed():
    rows, windows = _grid()
    extra = (f"{T0.timestamp():.6f}\tCx\t10.0.0.20\t8\t8.8.0.7\t0\ticmp\tOTH\n"
             f"not-a-time\tCy\t10.0.0.20\t1\t8.8.0.7\t443\ttcp\tSF\n"
             f"{T0.timestamp():.6f}\tCz\t10.0.0.20\t1\t8.8.0.7\n")
    plan = public_pcap_case.load_plan(_plan(windows), public_zeek_case.FLOW_RULES)
    capture, _cases = public_zeek_case.cut(plan, io.BytesIO(_tsv(rows, extra)))
    assert capture["no_ports"] == 1 and capture["malformed"] == 2 and capture["records"] == len(rows) + 3


@pytest.mark.parametrize("log, code", [
    (FIELDS.encode() + b"1\t" + b"x" * (70 * 1024) + b"\n", "LOG_LINE_TOO_LONG"),
    (gzip.compress(FIELDS.encode() * 50, mtime=0)[:-12], "LOG_UNREADABLE"),
    # A damaged deflate stream raises zlib.error, not OSError (found by the zeek-conn-case fuzz target).
    ((lambda z: z[:14] + bytes(b ^ 0xA5 for b in z[14:30]) + z[30:])(gzip.compress(FIELDS.encode() * 50, mtime=0)),
     "LOG_UNREADABLE"),
], ids=["long-line", "truncated-gzip", "damaged-deflate"])
def test_damaged_logs_are_refused(log, code):
    _rows, windows = _grid()
    plan = public_pcap_case.load_plan(_plan(windows), public_zeek_case.FLOW_RULES)
    with pytest.raises(public_pcap_case.PublicCaseError, match=code):
        public_zeek_case.cut(plan, io.BytesIO(log))


def test_pcap_plans_can_now_label_threat_rules_with_a_threat_profile():
    _rows, windows = _grid()
    plan = public_pcap_case.load_plan(_plan(windows[:1], threat_profile={"lateral_learning_hours": 1}))
    assert plan["threat_profile"] == {"lateral_learning_hours": 1}
    for rule in ("NOT_A_RULE", "DNS_TUNNEL_CHURN", "DNS_TUNNEL_VOLUME", "DIRECT_IP_CONNECT"):
        # A cut capture keeps no DNS names or answers, so the DNS-name rules could never see their traffic.
        with pytest.raises(public_pcap_case.PublicCaseError, match="INVALID_LABELS"):
            public_pcap_case.load_plan(_plan([{**windows[0], "labels": {rule: "positive"}}]))
    assert public_pcap_case.load_plan(_plan([{**windows[0], "labels": {"SLOW_SCAN": "positive"}}]))


def test_threat_profile_in_the_plan_reaches_the_receipt(tmp_path):
    rows, windows = _grid()
    assert _run(tmp_path, _plan(windows, threat_profile={"beacon_jitter_percent": 25}), _tsv(rows)) == 0
    manifest = json.loads((tmp_path / "corpus" / "manifest.json").read_text())
    assert manifest["threat_profile"] == {"beacon_jitter_percent": 25}
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=tmp_path / "corpus")
    assert receipt["effective_threat_settings"]["beacon_jitter_percent"] == 25


def test_address_map_moves_hosts_and_networks_and_is_named_in_the_corpus(tmp_path):
    rows = [(T0.timestamp() + 60 * i, "172.40.0.50", "192.168.1.99", 80) for i in range(12)]
    windows = [{"id": "c2", "start": T0.isoformat(), "end": (T0 + timedelta(hours=1)).isoformat(),
                "hosts": ["172.40.0.0/24"], "labels": {"BEACON_COMB": "positive"}}]
    plan = _plan(windows, address_map={"172.40.0.0/24": "10.40.0.0/24", "192.168.1.99/32": "8.8.250.7/32"})
    assert _run(tmp_path, plan, _tsv(rows)) == 0
    first = json.loads((tmp_path / "corpus" / "c2.jsonl").read_text().splitlines()[0])
    assert (first["src_ip"], first["dst_ip"]) == ("10.40.0.50", "8.8.250.7")  # hosts matched the original addresses
    manifest = json.loads((tmp_path / "corpus" / "manifest.json").read_text())
    assert any("172.40.0.0/24 -> 10.40.0.0/24" in line and "192.168.1.99/32 -> 8.8.250.7/32" in line
               for line in manifest["limitations"])
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=tmp_path / "corpus")
    assert receipt["results"]["cases"][0]["findings"]["BEACON_COMB"] == 1


@pytest.mark.parametrize("address_map", [
    {"10.0.0.0/24": "10.0.0.0/24"},                       # no change
    {"10.0.0.0/24": "10.1.0.0/16"},                       # different size
    {"10.0.0.5": "2001:db8::5"},                          # different family
    {"10.0.0.0/24": "10.1.0.0/24", "10.0.0.7/32": "8.8.8.7/32"},   # overlapping sources
    {"10.0.0.0/24": "10.1.0.0/24", "10.1.0.0/24": "10.2.0.0/24"},  # a chain
    {"10.0.0.1/24": "10.1.0.0/24"},                       # host bits set
    ["10.0.0.1", "8.8.8.7"],
])
def test_bad_address_maps_are_refused(address_map):
    _rows, windows = _grid()
    with pytest.raises(public_pcap_case.PublicCaseError, match="INVALID_ADDRESS_MAP"):
        public_pcap_case.load_plan(_plan(windows, address_map=address_map))


def _labels(rows, label_of):
    return "".join(json.dumps({"uid": f"C{i}", "label": label_of(src)}) + "\n"
                   for i, (_at, src, _dst, _port) in enumerate(rows)).encode()


def test_flow_labels_select_the_authors_benign_flows(tmp_path):
    rows, windows = _grid()
    cell = {"start": windows[0]["start"], "end": windows[0]["end"], "hosts": ["10.0.0.0/24"]}
    plan = _plan([{"id": "cell", **cell, "labels": {"BEACON_COMB": "positive"}},
                  {"id": "benign", **cell, "labels": {"BEACON_COMB": "negative"}, "flow_labels": ["benign"]}])
    labels = _labels(rows, lambda src: "malicious_c2" if src.endswith(".20") else "benign")
    (tmp_path / "labeled.jsonl").write_bytes(labels)
    (tmp_path / "plan.json").write_bytes(plan)
    (tmp_path / "conn.log").write_bytes(_tsv(rows))
    assert public_zeek_case.main([str(tmp_path / "plan.json"), str(tmp_path / "conn.log"), str(tmp_path / "corpus"),
                                  "--flow-labels", str(tmp_path / "labeled.jsonl")]) == 0
    kept = (tmp_path / "corpus" / "benign.jsonl").read_text()
    assert "10.0.0.20" not in kept and "10.0.0.30" in kept
    manifest = json.loads((tmp_path / "corpus" / "manifest.json").read_text())
    assert any(hashlib.sha256(labels).hexdigest() in line for line in manifest["limitations"])
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=tmp_path / "corpus")
    assert receipt["results"]["rules"]["BEACON_COMB"]["matrix"] == {
        "true_positive": 1, "false_positive": 0, "false_negative": 0, "true_negative": 1}


def test_flow_label_windows_need_a_label_file_and_one_label_per_flow():
    rows, windows = _grid()
    plan = public_pcap_case.load_plan(_plan([{**windows[0], "flow_labels": ["benign"]}]), public_zeek_case.FLOW_RULES)
    with pytest.raises(public_pcap_case.PublicCaseError, match="FLOW_LABELS_REQUIRED"):
        public_zeek_case.cut(plan, io.BytesIO(_tsv(rows)))
    with pytest.raises(public_pcap_case.PublicCaseError, match="FLOW_LABEL_CONFLICT"):
        public_zeek_case.read_flow_labels(io.BytesIO(b'{"uid":"C1","label":"benign"}\n{"uid":"C1","label":"x"}\n'))
    with pytest.raises(public_pcap_case.PublicCaseError, match="FLOW_LABELS_UNSUPPORTED"):
        public_pcap_case.cut(plan, io.BytesIO(b""))
