import json
from tools import workstation as runner
from tools import workstation_soak as soak


def test_gates():
    report = {"package_sha256": "d" * 64, "checks": [
        dict(check=name, state="PASS") for name in ("Installed wheel", "AI release policy")]}
    assert runner.eligible(report, None)
    assert not runner.eligible(report, "c" * 64)
    report["checks"][-1]["state"] = "BLOCKED"
    assert not runner.eligible(report, None)


def test_snapshot(tmp_path):
    runner.snapshot(tmp_path, dict(result="INCOMPLETE"))
    runner.snapshot(tmp_path, dict(result="CANCELLED"))
    assert json.loads((tmp_path / "receipt.json").read_text())["result"] == "CANCELLED"


def test_duplicate():
    parser = runner.Controls()
    parser.feed('<button id="a" disabled></button><input id="a">')
    assert parser.ids["a"] == 2
    assert parser.items[0]["disabled"]


def test_control(tmp_path):
    result, = soak.sqlite_control(tmp_path)
    assert result["state"] == "PASS"
    assert result["metrics"]["inserted"] == 100
    assert not list(tmp_path.iterdir())


def test_trends(tmp_path):
    from tools.workstation_report import _trends
    path = tmp_path / "soak.jsonl"
    path.write_text('{"rss_bytes":20}\n{"rss_bytes":30}\n')
    assert "max 30" in _trends(tmp_path)
    path.write_text('{"rss_bytes":20}\n{"rss_bytes":')
    assert "incomplete" in _trends(tmp_path)
