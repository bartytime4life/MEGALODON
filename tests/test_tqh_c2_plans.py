import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import public_pcap_case  # noqa: E402
import public_zeek_case  # noqa: E402
import tqh_c2_plans  # noqa: E402


def _cell(root: Path, name: str, prefix: str, c2: list[str], conn: str = "") -> Path:
    profile, interval, jitter = name[0], int(name.split("_i")[1].split("_")[0]), int(name.split("_j")[1])
    cell = root / profile / name
    cell.mkdir(parents=True)
    (cell / "manifest.json").write_text(json.dumps({
        "profile": profile, "interval_s": interval, "jitter_pct": jitter, "framework": "synthetic",
        "encryption_profile": "synthetic", "start_utc": "2026-06-29T09:15:07.380807Z",
        "end_utc": "2026-06-29T11:18:02.512999Z",
        "topology": {"c2": c2, "victims": [prefix + "50", prefix + "51"], "internal_prefix": prefix},
    }))
    (cell / "conn.log").write_text(conn)
    return cell


def test_plans_map_the_c2_server_to_a_public_stand_in_and_name_the_source(tmp_path):
    _cell(tmp_path, "A_i300_j30", "172.20.0.", ["172.20.0.10"])
    _cell(tmp_path, "C_i30_j70", "172.40.0.", ["192.168.1.99", "172.40.0.10"])
    assert tqh_c2_plans.main([str(tmp_path), str(tmp_path / "plans")]) == 0
    a = json.loads((tmp_path / "plans" / "A_i300_j30.json").read_text())
    c = json.loads((tmp_path / "plans" / "C_i30_j70.json").read_text())
    assert a["address_map"] == {"172.20.0.10/32": "8.8.250.7/32"}
    # 172.40.0.0/24 is not private space: shown as private, and only the outside C2 address becomes public.
    assert c["address_map"] == {"172.40.0.0/24": "10.40.0.0/24", "192.168.1.99/32": "8.8.250.7/32"}
    assert c["windows"][0]["hosts"] == ["172.40.0.0/24", "192.168.1.99/32"]
    assert a["source"]["license"] == "CC BY 4.0" and "10.5281/zenodo.21523144" in a["source"]["url"]
    for plan in (a, c):
        parsed = public_pcap_case.load_plan(json.dumps(plan).encode(), public_zeek_case.FLOW_RULES)
        assert [w["id"] for w in parsed["windows"]] == ["cell", "benign"]
        assert parsed["windows"][1]["flow_labels"] == {"benign", "benign_external"}


def test_a_stand_in_already_in_the_log_stops_the_plans(tmp_path):
    _cell(tmp_path, "A_i30_j0", "172.20.0.", ["172.20.0.10"], conn='{"id.resp_h":"8.8.250.7"}\n')
    with pytest.raises(SystemExit):
        tqh_c2_plans.main([str(tmp_path), str(tmp_path / "plans")])


def test_a_manifest_that_disagrees_with_its_cell_name_is_refused(tmp_path):
    cell = _cell(tmp_path, "B_i300_j0", "172.30.0.", ["172.30.0.10"])
    manifest = json.loads((cell / "manifest.json").read_text())
    (cell / "manifest.json").write_text(json.dumps({**manifest, "jitter_pct": 30}))
    with pytest.raises(ValueError, match="does not match"):
        tqh_c2_plans.plan_for(cell, "2026-12-21T00:00:00Z")
