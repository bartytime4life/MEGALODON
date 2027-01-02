"""The count of programs beside an incident: what it counts, whom, and that it decides nothing."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

import pytest

from megalodon import command_pace as pace
from megalodon import timeline

T0 = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
SERVICES = {33: "www-data", 65534: "nobody"}


def entry(seq, seconds, uid=33, program="/usr/bin/id", **more):
    at = (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dict(kind="exec", seq=seq, at=at, uid=uid, program=program, argv=[program, "--key=hunter2"], **more)


def counted(entries):
    return pace.busiest([(pace._time(e["at"]), e) for e in entries], SERVICES)


def test_the_busiest_ten_minutes_of_a_slower_hour():
    """Like the published case: 270 in under an hour, 82 of them in ten minutes."""
    slow = [entry(n, n * 18) for n in range(1, 189)]                 # 188 over 56 minutes, 33 or 34 in any ten
    burst = [entry(1000 + n, 3600 + n * 7, program=f"/usr/bin/{n % 5}") for n in range(82)]
    row, = counted(slow + burst)
    assert (row["account"], row["count"], row["programs"]) == ("www-data", 82, 5)
    assert (row["first_line"], row["last_line"], row["minutes"]) == (1000, 1081, 10)


def test_ten_minutes_apart_are_not_one_window():
    assert counted([entry(1, 0), entry(2, 600)])[0]["count"] == 1
    assert counted([entry(1, 0), entry(2, 599)])[0]["count"] == 2


def test_a_clock_set_back_does_not_join_two_times():
    row, = counted([entry(1, 1200), entry(2, 0), entry(3, 1)])
    assert (row["count"], row["minutes"], row["first_line"]) == (2, 1, 2)
    row, = counted([entry(1, 5), entry(2, 4), entry(3, 6)])
    assert (row["count"], row["minutes"]) == (3, 1), "entries written a moment late are one window"


def test_a_long_burst_is_counted_once_per_program():
    """A burst inside ten minutes: 20,000 entries took 22 seconds when each new one counted the whole window again."""
    row, = counted([entry(n, n * 0.02, program=f"/p{n % 7}") for n in range(20_000)])
    assert (row["count"], row["programs"]) == (20_000, 7)


def test_people_root_and_lost_programs_are_not_counted():
    lost = entry(4, 3)
    lost.pop("uid")
    assert counted([entry(1, 0, uid=0), entry(2, 1, uid=1000), entry(3, 2, uid=True), lost]) == []


def test_who_runs_services(tmp_path):
    passwd = tmp_path / "passwd"
    passwd.write_text("root:x:0:0::/root:/usr/sbin/nologin\nweb:x:33:33::/:/usr/sbin/nologin\n"
                      "ann:x:1000:1000::/home/ann:/bin/bash\nbad\nci:x:998:998::/:/bin/sh\n")
    assert pace._services(str(passwd)) == {33: "web"}


@pytest.fixture
def shown(tmp_path):
    log, passwd = tmp_path / "c.jsonl", tmp_path / "passwd"
    passwd.write_text("www-data:x:33:33::/:/usr/sbin/nologin\n")
    lines = [entry(n, n, program="/usr/bin/id") for n in range(1, 21)] + [entry(30, 9 * 3600)]
    lines.append(dict(kind="exec", seq=31, at=lines[0]["at"], gone=True))
    log.write_text("".join(json.dumps(line) + "\n" for line in lines) + "not json\n")
    log.chmod(0o600)
    at = T0.strftime("%Y-%m-%dT%H:%M:%SZ")
    row = dict(incident="one", severity="HIGH", first=at, last=at, sources=["webroot"], entities={}, findings=1,
               actions_applied=0, returns=dict(links=[], together=None))
    result = dict(action="show", incident="one", incidents=[row], events=[])
    return lambda **options: pace.add(result, **{"log": log, "passwd": str(passwd), **options})


def test_an_incident_shows_the_count_and_never_a_command(shown):
    result = shown()
    for page in (timeline.text(result), timeline.page(result), json.dumps(result)):
        assert "hunter2" not in page
    text = timeline.text(result)
    assert "www-data started 20 programs (1 different) in 1 minute from 2026-11-26T12:00:01Z, command log lines 1 to 20" \
        in text
    assert "A count, not a finding" in text and "1 more ended before" in text
    assert "www-data started 20" in timeline.page(result)


def test_a_long_incident_says_what_was_not_looked_at(shown, tmp_path):
    result = shown()
    row = result["incidents"][0]
    assert row["commands"]["complete"] and "only" not in " ".join(pace.said(row))
    row["last"] = (T0 + timedelta(days=17)).strftime("%Y-%m-%dT%H:%M:%SZ")
    shown()
    assert not row["commands"]["complete"] and "www-data started 20" in pace.said(row)[0]
    for page in (timeline.text(result), timeline.page(result)):
        assert "only 2026-11-26T11:00:00Z to 2026-12-03T13:00:00Z was looked at" in page and "unknown" in page
    row["first"] = (T0 + timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")         # nothing started in the part read
    shown()
    assert row["commands"]["busiest"] == [] and len(pace.said(row)) == 1 and "unknown" in pace.said(row)[0]
    del row["commands"]
    assert "commands" not in shown(log=tmp_path / "none")["incidents"][0]


def test_without_a_log_nothing_is_said(shown, tmp_path):
    assert "commands" not in shown(log=tmp_path / "none")["incidents"][0]
    open_log = tmp_path / "open"
    open_log.write_text("{}\n")
    open_log.chmod(0o644)
    os.utime(open_log, (T0.timestamp() + 60,) * 2)
    assert "commands" not in shown(log=open_log)["incidents"][0], "a log others can read is not trusted"


def test_it_decides_nothing():
    package = Path(pace.__file__).parent
    users = {p.name for p in package.rglob("*.py") if "command_pace" in p.read_text("utf-8")}
    assert users == {"cli.py", "timeline.py"}
