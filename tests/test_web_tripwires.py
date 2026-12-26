"""WEB_TRIPWIRE: requests for the trap addresses the owner names. Every request here is made up, from documentation
addresses."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import advisor, cli, web_review
from megalodon import response_engine as re_
from megalodon.validation import ValidationError

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
ONE = "203.0.113.77"
RULE = "WEB_TRIPWIRE"
TRAPS = ("/old-admin/", "/export.csv")


def line(target, status=404, *, at=0, address=ONE, method="GET"):
    when = NOW + timedelta(seconds=at)
    return (f'{address} - - [{when.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {target} HTTP/1.1" {status} 64 '
            f'"-" "-"\n').encode()


def review(*lines, traps=TRAPS, **how):
    return web_review.review(lines, source="synthetic", reference=NOW + timedelta(days=1), traps=traps, **how)[0]


def found(report):
    return [(f["severity"], f["evidence"]["tripwire"]) for f in report["findings"] if f["rule_id"] == RULE]


# ------------------------------------------------------------------ what springs a trap

@pytest.mark.parametrize("target, trap", [
    ("/old-admin/", "/old-admin/"), ("/old-admin", "/old-admin/"), ("/OLD-admin/login.php?x=1", "/old-admin/"),
    ("//old-admin/./a", "/old-admin/"), ("/x/../old%2Dadmin/a", "/old-admin/"), ("/export.csv", "/export.csv"),
    ("/export.csv?all=1", "/export.csv"), ("https://site.example/export.csv", "/export.csv")])
@pytest.mark.parametrize("status", [200, 302, 403, 404, 500])
def test_any_request_for_a_trap_is_reported_whatever_the_answer(target, trap, status):
    report = review(line(target, status))
    assert found(report) == [("MEDIUM", trap)] and report["tripwires"]["requests"] == 1


@pytest.mark.parametrize("target", ["/", "/old-administrator", "/old-adminx/", "/a/old-admin/", "/export.csv.gz",
                                    "/export.csv/below", "/?next=/old-admin/", "/exports"])
def test_other_addresses_spring_none(target):
    report = review(line(target))
    assert found(report) == [] and report["tripwires"] == {"watched": 2, "requests": 0, "may_be_in_use": []}


def test_each_address_and_trap_is_reported_once_an_hour():
    report = review(line("/export.csv"), line("/export.csv", at=9), line("/old-admin/a", at=10), line("/old-admin/b", at=11),
                    line("/export.csv", at=12, address="198.51.100.9"), line("/export.csv", at=3601))
    assert found(report) == [("MEDIUM", "/export.csv"), ("MEDIUM", "/old-admin/"), ("MEDIUM", "/export.csv"),
                             ("MEDIUM", "/export.csv")]


def test_the_finding_names_the_trap_and_not_what_was_asked_below_it():
    report = review(line("/old-admin/reset/alice@example.com?token=abcdef"))
    assert "alice" not in json.dumps(report) and "abcdef" not in json.dumps(report)


def test_a_lures_page_stays_a_lure_and_traps_work_without_scans():
    report = review(line("/ops-k3x9qe7m2a"), line("/export.csv", at=1), lure_pages=["/ops-k3x9qe7m2a"], scan=False,
                    traps=("/ops-k3x9qe7m2a", "/export.csv"))
    assert [f["rule_id"] for f in report["findings"]] == ["LURE_FOLLOWED", RULE]


def test_a_trap_does_not_hide_a_scan():
    report = review(*(line(f"/old-admin/{n}x", at=n) for n in range(45)))
    assert [f["rule_id"] for f in report["findings"]] == [RULE, "WEB_PATH_SCAN"]


def test_a_known_address_is_low(tmp_path):
    path = tmp_path / "searchbot.txt"
    path.write_text("203.0.113.0/24\n")
    report = review(line("/export.csv"), known=web_review.KnownAddresses([path]))
    assert found(report) == [("LOW", "/export.csv")]


# ------------------------------------------------------------------ what may be a trap

@pytest.mark.parametrize("path", ["", "/", "//", "/.", "/a/..", "old-admin", "https://site.example/a", "/a?b=1", "/a#b", "/a b",
                                  "/a\n", "/" + "a" * 256, None, 7])
def test_a_path_that_could_not_be_a_trap_is_refused(path):
    with pytest.raises(ValidationError):
        web_review.tripwires([path])


def test_at_most_so_many_traps():
    assert len(web_review.tripwires([f"/a{n}" for n in range(64)])) == 64
    with pytest.raises(ValidationError):
        web_review.tripwires([f"/a{n}" for n in range(65)])


def test_a_trap_that_is_still_in_use_is_named():
    visitors = [line("/export.csv", 200, at=n, address=f"198.51.{n}.9") for n in range(3)]
    assert review(*visitors)["tripwires"]["may_be_in_use"] == ["/export.csv"]
    assert review(*visitors[:2])["tripwires"]["may_be_in_use"] == []
    # Three visitors of one network, or being turned away, are no sign of use.
    assert review(*(line("/export.csv", 200, address=f"198.51.100.{n}") for n in range(9)))["tripwires"]["may_be_in_use"] == []
    assert review(*(line("/export.csv", 404, address=f"198.51.{n}.9") for n in range(9)))["tripwires"]["may_be_in_use"] == []


def test_a_trap_folder_in_use_is_named_with_traps_below_it():
    visitors = [line(target, 200, at=n, address=f"198.51.{n}.9") for n, target in enumerate(("/old/a", "/old/a", "/old/b"))]
    for traps in (["/old/"], ["/old/", "/old/a", "/old/b"], ["/old/a", "/old/b", "/old/"]):
        assert review(*visitors, traps=traps)["tripwires"] == {"watched": len(traps), "requests": 3, "may_be_in_use": ["/old/"]}


def test_web_review_takes_traps_and_warns(tmp_path, capsys):
    log = tmp_path / "access.log"
    log.write_bytes(b"".join(line("/export.csv", 200, at=n, address=f"198.51.{n}.9") for n in range(3)))

    def code(*argv):
        with pytest.raises(SystemExit) as ended:
            cli.main(["web-review", "--input", str(log), *argv])
        return ended.value.code
    assert code("--tripwire", "/export.csv") == 0
    said = capsys.readouterr()
    assert json.loads(said.out)["severity_counts"]["MEDIUM"] == 3 and "/export.csv was served" in said.err
    assert code("--tripwire", "/") == 2


# ------------------------------------------------------------------ the response engine

def _policy(folder, traps, log="", **sources):
    text = re_.DEFAULT_POLICY_TEXT.replace("web_tripwires = []", f"web_tripwires = {json.dumps(traps)}")
    path = folder / "policy.toml"
    path.write_text(text)
    path.chmod(0o600)
    policy = re_.load_policy(path)
    off = {name: False if isinstance(value, bool) else "" for name, value in policy.sources.items()}
    return re_.Policy(**{**policy.__dict__, "sources": {**off, "web_tripwires": policy.sources["web_tripwires"],
                                                         "web_log": str(log), **sources}})


def test_a_pass_reports_traps_with_scans_off_and_says_when_one_is_in_use(tmp_path):
    log = tmp_path / "access.log"
    log.write_bytes(line("/old-admin/<b>x"))
    at = NOW + timedelta(minutes=5)
    signals, gaps = re_.collect(_policy(tmp_path, ["/old-admin/"], log), {}, at)
    assert [(s.rule_id, s.severity, s.summary) for s in signals] == [
        (RULE, "MEDIUM", f"{ONE} asked this site for the trap address /old-admin/: nothing on the site should lead there.")]
    assert not any("trap address" in gap for gap in gaps)
    log.write_bytes(b"".join(line("/old-admin/", 200, at=n, address=f"198.51.{n}.9") for n in range(3)))
    assert any("/old-admin/ was served to visitors" in gap for gap in re_.collect(_policy(tmp_path, ["/old-admin/"], log), {}, at)[1])


def test_long_traps_that_differ_at_the_end_are_separate_signals(tmp_path):
    traps = ["/" + "a" * 203 + end for end in "xy"]
    log = tmp_path / "access.log"
    for address in (ONE, "2001:db8:1111:2222:3333:4444:5555:6666"):
        log.write_bytes(b"".join(line(trap, at=n, address=address) for n, trap in enumerate(traps)))
        signals, _ = re_.collect(_policy(tmp_path, traps, log), {}, NOW + timedelta(minutes=5))
        assert [s.rule_id for s in signals] == [RULE, RULE]


def test_traps_without_a_log_are_a_gap(tmp_path):
    _, gaps = re_.collect(_policy(tmp_path, ["/old-admin/"]), {}, NOW)
    assert any("no log to watch them in" in gap for gap in gaps)
    for none in ([], ""):       # "" turns this off as it does the other sources
        assert not any("trap" in gap for gap in re_.collect(_policy(tmp_path, none), {}, NOW)[1])


@pytest.mark.parametrize("traps", [["/"], ["old"], [""], [3], "/old-admin/", True])
def test_a_policy_with_a_bad_trap_is_refused(tmp_path, traps):
    with pytest.raises(re_.ResponseError, match="web_tripwires"):
        _policy(tmp_path, traps)


def test_the_playbook_only_notifies_and_the_guardian_knows_the_rule(tmp_path):
    books = [p for p in _policy(tmp_path, []).playbooks if RULE in p.rules]
    assert [(p.name, tuple(p.actions)) for p in books] == [("web-tripwire", ("notify",))]
    assert RULE in advisor.SIGNS
