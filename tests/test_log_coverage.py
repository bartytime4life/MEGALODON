"""Only synthetic log lines, with documentation addresses."""
from datetime import datetime, timezone
import json

import pytest

from megalodon import auth_review, cli, response_engine, web_review

NOW = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)
WEB = '192.0.2.7 - - [01/Nov/2026:11:59:00 +0000] "GET / HTTP/1.1" 200 12 "-" "-"'
SSH = "2026-11-01T11:59:00Z host sshd[7]: Accepted publickey for example from 192.0.2.7 port 1234 ssh2"
DROP = "Nov  1 11:59:00 host dropbear[7]: Bad password attempt for 'example' from 192.0.2.7:1234"
RFC = "<38>1 2026-11-01T11:59:00Z host sshd 7 - - Accepted publickey for example from 192.0.2.7 port 1234"


def collect(tmp_path, kind, lines):
    path = tmp_path / "sample.log"
    path.write_text("".join(line + "\n" for line in lines))
    sources = dict(audit_db="", process_review=False, rootkit_check=False, logins_manifest="",
                   credential_allow_file="", ancestry_allow_file="", web_scan=True)
    sources[kind + "_log"] = str(path)
    policy = response_engine.Policy("fixture", (), sources=sources)
    return response_engine.collect(policy, {}, NOW, root=str(tmp_path))


@pytest.mark.parametrize("kind,line", [
    ("web", '{"request":{"uri":"/private-marker"}}'),
    ("web", "2026-11-01 11:59:00 GET /private-marker 200"),
    ("web", "example.org:443 " + WEB),
    ("auth", DROP), ("auth", RFC),
])
def test_unsupported_input_is_a_gap_in_both_paths(tmp_path, capsys, kind, line):
    signals, gaps = collect(tmp_path, kind, [line] * 40)
    assert not signals and len(gaps) == 1
    assert "sample.log" in gaps[0] and "not understood" in gaps[0]
    with pytest.raises(SystemExit) as result:
        cli.main([kind + "-review", "--input", str(tmp_path / "sample.log")])
    assert result.value.code == 0
    output = capsys.readouterr().out
    assert "not understood" in json.loads(output)["gaps"][0]
    assert "private-marker" not in output + str(gaps)


@pytest.mark.parametrize("kind,lines", [
    ("web", []), ("auth", []), ("web", [" ", ""]), ("web", [WEB] * 9 + ["odd"]),
    ("auth", ["Nov  1 11:59:00 host cron[4]: unrelated"] * 40),
    ("auth", ["Nov  1 11:59:00 host sshd[7]: Server listening on port 22."] * 40),
    ("auth", [SSH] * 9 + [DROP]),
])
def test_empty_quiet_and_mostly_readable_stay_quiet(tmp_path, kind, lines):
    assert collect(tmp_path, kind, lines)[1] == []


def test_coverage_boundary():
    for reader, good, bad in [(auth_review, SSH, DROP), (web_review, WEB, "odd")]:
        for count in [1, 2]:
            report, _ = reader.review([s.encode() for s in [good] + [bad] * count], source="fixture", reference=NOW)
            assert bool(report.get("gaps")) == (count == 2)
