"""`megalodon trap read`: a trail's records in a saved application log. All of it is made up."""
from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import cli, trap_log, trap_trail, web_review
from megalodon.validation import ValidationError

NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)
ONE, TWO = "203.0.113.77", "198.51.100.9"
TRAIL = trap_trail.Trail("site.example", "abcdefghjkmnpqrstuvw", "/staff-abcdefghjk", "/console-mnpqrstuvw")
SECRET = "jane.doe@example.com asked for the blue plan"


def record(stage, at=0, address=ONE, trail=TRAIL.id):
    return trap_trail.format_record(NOW + timedelta(seconds=at), address, trail, stage)


def entry(message, at=0, **more):
    when = (NOW + timedelta(seconds=at)).strftime("%Y-%m-%dT%H:%M:%S.123Z")
    return {"timestamp": when, "level": "INFO", "source": "STDOUT", "message": message, **more}


def page(*entries, pages=1, total=None):
    return json.dumps({"totalItems": len(entries) if total is None else total, "totalPages": pages, "links": [],
                       "items": entries}).encode()


def read(*logs, **how):
    return trap_log.review([(f"log{i}", log) for i, log in enumerate(logs)], [TRAIL],
                           reference=NOW + timedelta(days=30), **how)


def found(report):
    return [(f["rule_id"], f["severity"], f["subject"], f["evidence"]["stages"]) for f in report["findings"]]


WALK = [("opened", 0, ONE), ("followed", 3, ONE), ("forged", 9, ONE), ("opened", 20, TWO)]


def test_a_saved_log_says_what_the_bare_records_say():
    bare = b"".join(record(stage, at, who).encode() + b"\n" for stage, at, who in WALK)
    entries = [entry(SECRET), *(entry(record(stage, at, who) + "\n", at) for stage, at, who in WALK), entry("x", level="ERROR")]
    report = read(page(*entries))
    direct = web_review.review([line + b"\n" for line in bare.splitlines()], source="", scan=False, trails=[TRAIL],
                               reference=NOW + timedelta(days=30))[0]
    assert report["findings"] == direct["findings"] and report["trails"] == direct["trails"]
    assert found(report) == [("TRAP_TRAIL_FOLLOWED", "HIGH", ONE, ["followed", "forged"])]
    assert report["findings"][0]["evidence"]["seconds_after_opening"] == 3
    assert report["entries"] == 6 and report["lines_refused"] == 0 and report["gaps"] == []
    assert "jane" not in json.dumps(report) and "blue plan" not in json.dumps(report)


def test_the_access_log_review_does_not_find_them():
    """Why this command exists: the record does not begin the line there."""
    log = page(entry(record("followed")))
    assert not web_review.review([log], source="", trails=[TRAIL], reference=NOW)[0]["findings"]


@pytest.mark.parametrize("front", ["", "2027-01-02T12:00:00Z INFO ", "2027-01-02T12:00:00.123456789+00:00\tINFO\tSTDOUT\t",
                                   "[2027-01-02 12:00:00] [STDOUT] ", "│ 2027-01-02T12:00:00Z │ INFO │ ",
                                   "2027-01-02 12:00:00,123 - error - ", "  2027-01-02T12:00:00Z\u00a0INFO: "])
def test_lines_with_a_time_in_front(front):
    end = " │" if "│" in front else ""
    report = read(f"2027-01-02T11:59:00Z INFO {SECRET}\r\n{front}{record('followed')}{end}\r\n".encode())
    assert found(report) == [("TRAP_TRAIL_FOLLOWED", "HIGH", ONE, ["followed"])]
    assert report["files"][0]["format"] == "text" and report["gaps"] == []


def test_a_visitors_words_are_no_record():
    forged = record("followed", trail="a" * 20)
    report = read(page(entry("search: " + record("followed")), entry(forged), entry("say\n" + forged)),
                  f"2027-01-02T12:00:00Z INFO search: {record('followed')}\n".encode())
    assert report["findings"] == [] and report["lines_refused"] == 2
    assert report["trails"]["records"] == 0 and report["trails"]["records_of_other_trails"] == 2
    assert "hold none in its exact form" in report["gaps"][0]


def test_a_record_cut_or_wrapped_on_the_way_is_told_and_not_guessed():
    whole = record("followed")
    report = read(f"2027-01-02T12:00:00Z INFO {whole[:90]}\n{whole[90:]}\n".encode(), page(entry(whole[:-3] + "...")))
    assert report["findings"] == [] and report["lines_refused"] == 2


def test_logs_that_overlap_count_once_and_two_touches_in_one_count_twice():
    a, b, c = (entry(record("opened", at), at) for at in (0, 5, 10))
    assert read(page(a, b), page(b, c))["trails"]["opened"] == 3
    assert read(page(a, b), f"{b['timestamp']} INFO {b['message']}\n".encode())["trails"]["opened"] == 2
    assert read(page(a, a))["trails"]["opened"] == 2


def test_what_is_missing_is_told():
    one, two, three = (page(entry(text), pages=3, total=3) for text in "xyz")
    assert read(one)["gaps"] == ["1 of 3 pages of a saved log were given: the rest was not read"]
    assert read(one + b"\n" + two, three, one)["gaps"] == []
    # The same page again is not another page, and the first pages of two logs are not one whole log.
    assert read(one, one, one)["gaps"] == ["1 of 3 pages of a saved log were given: the rest was not read"]
    first, other = (page(entry(text), entry(text), pages=2, total=3) for text in "ab")
    assert read(first, other)["gaps"] == ["the pages given hold 4 entries where the log names 3: some may be missing"]
    assert read(one, two, three, page(entry("w"), pages=3, total=3))["gaps"] == [
        "4 of 6 pages of a saved log were given: the rest was not read"]
    later = read(page(entry("x")), page(entry("y", 3 * 86400)), page(entry("z", 3 * 86400 + 60)))["gaps"]
    assert len(later) == 1 and "2027-01-02T12:00:00+00:00 and 2027-01-05T12:00:00+00:00" in later[0]
    # However the same entries are packed, and under a log that spans them all.
    inside = read(page(entry("x"), entry("y", 4 * 86400)))["gaps"]
    assert inside == read(page(entry("x")), page(entry("y", 4 * 86400)))["gaps"] and len(inside) == 1
    many = read(page(*(entry("x", day * 2 * 86400) for day in range(15))))["gaps"]
    assert len(many) == 11 and many[-1] == "4 more times without an entry for over a day"
    assert read(page(*(entry("x", day * 86400) for day in range(15))))["gaps"] == []
    assert read(page())["gaps"] == ["log0 holds no entry"]
    assert "differ by more than 5 minutes" in read(page(entry(record("opened"), 400)))["gaps"][0]
    assert "cannot be right" in read(page(entry(record("opened", 90 * 86400), 90 * 86400)))["gaps"][0]


@pytest.mark.parametrize("log, said", [
    (page(entry("x"))[:-20], "cut short"), (b'{"findings": []}', "not a saved application log"), (b"[1, 2]", "not a saved"),
    (b'{"items": [{"message": "x"}]}', "not a saved"), (b"hello\nthere\n", "no line of this file begins with a time"),
    (b"[" * 100000, "no line of this file")])
def test_another_file_is_refused_and_never_called_clean(log, said):
    with pytest.raises(ValidationError, match=said):
        read(log)


def test_a_time_keeps_its_fraction():
    """Two touches 3599.2 seconds apart are within one hour, as they are in the review of an access log."""
    lines = [record("followed").replace("12:00:00Z", at) for at in ("12:00:00.900Z", "13:00:00.100Z")]
    direct = web_review.review([line.encode() + b"\n" for line in lines], source="", scan=False, trails=[TRAIL],
                               reference=NOW + timedelta(days=30))[0]
    report = read(page(entry(lines[0]), entry(lines[1], 3600)))
    assert report["findings"] == direct["findings"] and len(report["findings"]) == 1


def test_entries_without_a_page_around_them():
    two = [entry(record("opened")), entry(record("followed", 2), 2)]
    assert found(read(json.dumps(two).encode())) == found(read("\n".join(map(json.dumps, two)).encode())) != []


def test_the_command(tmp_path, capsys):
    trap_trail.create("site.example", tmp_path / "kit", tmp_path / "trail.json")
    trail = trap_trail.load(tmp_path / "trail.json")
    now = datetime.now(timezone.utc)
    log = tmp_path / "log.json"

    def run(stage):
        message = trap_trail.format_record(now, ONE, trail.id, stage)
        log.write_bytes(page({"timestamp": now.isoformat(), "level": "INFO", "source": "STDOUT", "message": message}))
        with pytest.raises(SystemExit) as ended:
            cli.main(["trap", "read", str(log), "--trail", str(tmp_path / "trail.json")])
        return ended.value.code, capsys.readouterr()

    code, out = run("followed")
    assert code == 1 and found(json.loads(out.out))[0][:3] == ("TRAP_TRAIL_FOLLOWED", "HIGH", ONE)
    assert trail.id not in out.out and trail.second not in out.out
    assert run("opened")[0] == 0
    log.write_text("nothing\n")
    with pytest.raises(SystemExit) as ended:
        cli.main(["trap", "read", str(log), "--trail", str(tmp_path / "trail.json")])
    assert ended.value.code == 2 and "not read as an application log" in capsys.readouterr().err
