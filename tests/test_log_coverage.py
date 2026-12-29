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
    ("web", "example.org:443 " + WEB.replace("192.0.2.7", "unknown")),
    ("auth", DROP.replace("192.0.2.7", "unknown")), ("auth", RFC.replace("192.0.2.7", "unknown")),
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
    for reader, good, bad in [(auth_review, SSH, DROP.replace("192.0.2.7", "unknown")), (web_review, WEB, "odd")]:
        for count in [1, 2]:
            report, _ = reader.review([s.encode() for s in [good] + [bad] * count], source="fixture", reference=NOW)
            assert bool(report.get("gaps")) == (count == 2)


def records(uri):
    return {
        "vhost-combined": ["example.org:443 " + WEB.replace("GET / ", f"GET {uri} ")],
        "nginx-json": [json.dumps(dict(remote_addr="192.0.2.7", request_method="GET", request_uri=uri,
                                       status="200", time_iso8601="2026-11-01T11:59:00Z",
                                       http_x_forwarded_for="198.51.100.1", cookie="private-marker"))],
        "traefik-json": [json.dumps(dict(ClientHost="192.0.2.7", RequestMethod="GET", RequestPath=uri,
                                         DownstreamStatus=200, StartUTC="2026-11-01T11:59:00Z",
                                         Authorization="private-marker"))],
        "caddy-json": [json.dumps(dict(request=dict(remote_ip="192.0.2.7", method="GET", uri=uri,
                                                     headers={"X-Forwarded-For": ["198.51.100.1"],
                                                              "Cookie": ["private-marker"]}),
                                       ts=NOW.timestamp()-60, status=200))],
        "iis-w3c": ["#Fields: date time c-ip cs-method cs-uri-stem sc-status",
                    f"2026-11-01 11:59:00 192.0.2.7 GET {uri} 200"],
        "haproxy-http": [f'192.0.2.7:1234 [01/Nov/2026:11:59:00.000 +0000] front back/web 0/0/0/1/1 200 12 '
                         f'- - ---- 1/1/0/0/0 0/0 "GET {uri} HTTP/1.1"'],
    }


@pytest.mark.parametrize("kind", list(records("/")))
def test_server_fields_and_coverage(kind):
    def read(lines):
        return web_review.review([line.encode() for line in lines], source="fixture",
                                 reference=NOW, lure_pages=["/fixture"])[0]

    example = records("/fixture?key=private-marker")[kind]
    report = read(example)
    assert report["formats"] == {kind: 1}
    assert report["findings"][0]["subject"] == "192.0.2.7"
    assert "private-marker" not in json.dumps(report)
    assert "198.51.100.1" not in json.dumps(report)
    assert not read(records("/")[kind])["findings"]
    broken = read([line.replace("192.0.2.7", "unknown") for line in example])
    assert broken["gaps"] and not broken["findings"]
    for end in (1, 13, 39):
        assert not read([example[-1][:end]])["findings"]


def test_supported_login_formats_share_review_rules():
    for line, label in [(DROP, "dropbear"), (RFC.replace("Accepted publickey", "Failed password"), "rfc5424")]:
        report, _ = auth_review.review([line.encode()] * 40, source="fixture", reference=NOW, zone=timezone.utc)
        assert report["formats"][label] == 40 and not report.get("gaps")
        assert report["observed"]["failed_logins"] == 40
        assert "AUTH_FAILURE_BURST" in [item["rule_id"] for item in report["findings"]]
        for end in (1, 13, 39):
            broken, _ = auth_review.review([line[:end].encode()], source="fixture", reference=NOW)
            assert not broken["findings"]
    clean, _ = auth_review.review([RFC.encode()], source="fixture", reference=NOW)
    assert clean["observed"]["successful_logins"] == 1 and not clean["findings"]
