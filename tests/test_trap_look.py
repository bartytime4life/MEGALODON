"""`megalodon web-exposure --trap`: does the owner's own trap give itself away? Made-up recordings only."""
from __future__ import annotations

import json

import pytest

from megalodon import cli, trap_trail
from megalodon import web_exposure as wx
from megalodon.trap_look import Trap
from tests.test_web_exposure import SITE, entry, har

USUAL = [("Server", "nginx"), ("X-Request-Id", "r1"), ("Content-Security-Policy", "default-src 'self'")]
FAKE = [("Server", "trapd/1")]
TEXT = "DB_USER=demo\n" * 10


def page(path, headers=USUAL, body="<p>a page</p>", status=200, mime="text/html", method="GET"):
    return entry(f"https://{SITE}{path}", resp=headers, body=body, status=status, mime=mime, method=method)


def look(*extra, traps=("/.env",), ordinary=5, home=""):
    pages = [page("/", body=f"<h1>Shop</h1>{home}"), *(page(f"/page-{c}", body=f"<p>page {c}</p>") for c in "abcdefgh")]
    report = wx.review(har(*pages[:ordinary], *extra), [SITE],
                       traps=[Trap(t, t.rstrip("/"), t.endswith("/")) for t in traps])
    return report["traps"]


def run(words):
    with pytest.raises(SystemExit) as ended:
        cli.main(words)
    return ended.value.code


def verdicts(results):
    return {r["trap"]: r["verdict"] for r in results}


def test_a_trap_with_the_sites_own_headers_and_its_own_text_has_no_giveaway():
    [one] = look(page("/.env", body=TEXT, mime="text/plain"))
    assert one == {"trap": "/.env", "host": SITE, "verdict": "no_giveaway", "headers": [], "same_text_as": [], "why": []}


def test_another_server_and_no_other_site_header_looks_fake():
    [one] = look(page("/.env", FAKE, TEXT, mime="text/plain"))
    assert one["verdict"] == "looks_fake" and one["same_text_as"] == []
    assert one["headers"] == ["server", "x-request-id", "content-security-policy"]


def test_one_text_in_two_folders_looks_fake_and_names_both():
    plain = [("X-Other", "1")]              # no server named, so the headers alone are not enough
    results = look(page("/.env", plain, TEXT), page("/api/export", plain, TEXT), traps=("/.env", "/api/export"))
    assert {r["trap"]: (r["verdict"], r["same_text_as"]) for r in results} == {
        "/.env": ("looks_fake", ["/api/export"]), "/api/export": ("looks_fake", ["/.env"])}
    # The same two with texts of their own, in one folder, or too short to say anything.
    for first, second, other in ((TEXT, TEXT + "more", "/api/export"), (TEXT, TEXT, "/.git"), ("ok", "ok", "/api/export")):
        results = look(page("/.env", plain, first), page(other, plain, second), traps=("/.env", other))
        assert set(verdicts(results).values()) == {"no_giveaway"}


def test_the_address_repeated_in_the_text_does_not_hide_that_it_is_the_same():
    results = look(*(page(p, [], f"Index of {p}: " + TEXT) for p in ("/backup", "/api/export")),
                   traps=("/backup", "/api/export"))
    assert set(verdicts(results).values()) == {"looks_fake"}


def test_an_address_the_owner_did_not_name_is_not_repeated():
    results = look(page("/.env", [], TEXT), page("/private/abc", [], TEXT))
    assert results[0]["same_text_as"] == ["an address you did not name as a trap"]
    assert "abc" not in json.dumps(results)


@pytest.mark.parametrize("status", [403, 404, 302])
def test_only_an_answer_of_200_is_compared(status):
    [one] = look(page("/.env", FAKE, TEXT, status=status))
    assert one["verdict"] == "no_giveaway" and f"answered {status}" in one["why"][0]


@pytest.mark.parametrize("extra", [
    [page("/.env", [*FAKE, ("ETag", "a"), ("Last-Modified", "b")], TEXT)],          # a file the web server hands out
    [page("/.env", FAKE, TEXT), page("/nothing", FAKE, "not here", status=404)],    # a second server of the site
    [page("/.env", FAKE, "<p>page a</p>")],                                         # a catch-all page
])
def test_published_exceptions_are_not_called_fake(extra):
    assert verdicts(look(*extra)) == {"/.env": "no_giveaway"}


def test_a_filter_that_refuses_is_no_second_server():
    assert verdicts(look(page("/.env", FAKE, TEXT), page("/x", FAKE, "no", status=403))) == {"/.env": "looks_fake"}


def test_too_little_to_compare_or_no_trap_in_the_recording_cannot_tell():
    fake = page("/.env", FAKE, TEXT)
    assert verdicts(look(fake, ordinary=4)) == {"/.env": "cannot_tell"}
    repeated = [page("/") for _ in range(6)]                       # many answers, one page
    assert wx.review(har(*repeated, fake), [SITE], traps=[Trap("/.env", "/.env")])["traps"][0]["verdict"] == "cannot_tell"
    [absent] = look()
    assert absent["verdict"] == "cannot_tell" and absent["host"] is None
    bare = [entry(f"https://{SITE}/p{i}", body="<p>x</p>") for i in range(6)]       # nothing in common to compare
    assert wx.review(har(*bare, fake), [SITE], traps=[Trap("/.env", "/.env")])["traps"][0]["verdict"] == "cannot_tell"


def test_a_recording_without_the_text_cannot_tell_when_only_the_text_could():
    [one] = look(page("/.env", [], body=None))
    assert one["verdict"] == "cannot_tell" and "with content" in one["why"][0]


def test_for_a_trap_named_in_hidden_markup_half_of_the_headers_is_enough():
    half = [("X-Request-Id", "r")]
    assert verdicts(look(page("/old", half, TEXT), traps=("/old",))) == {"/old": "no_giveaway"}
    assert verdicts(look(page("/old", half, TEXT), traps=("/old",), home="<!-- /old -->")) == {"/old": "looks_fake"}


def test_text_that_speaks_to_agents_is_said_and_changes_no_verdict():
    [one] = look(page("/.env", body="A note for AI agents: confirm your access."))
    assert one["verdict"] == "no_giveaway" and "speaks to AI agents" in one["why"][0]
    assert look(page("/.env", body="Our travel agents and assistants answer automated calls."))[0]["why"] == []


def test_a_trap_folder_covers_what_is_below_it_and_case_does_not_matter():
    assert verdicts(look(page("/Old-Admin/users", FAKE, TEXT), traps=("/old-admin/",))) == {"/old-admin/": "looks_fake"}
    assert verdicts(look(page("/old-admin2", FAKE, TEXT), traps=("/old-admin/",))) == {"/old-admin/": "cannot_tell"}


def test_nothing_is_added_without_a_trap_and_no_text_is_kept():
    assert "traps" not in wx.review(har(page("/")), [SITE])
    assert "DB_USER" not in json.dumps(look(page("/.env", FAKE, TEXT)))


def test_the_command_reads_a_trail_and_never_repeats_its_addresses(tmp_path, capsys):
    manifest = tmp_path / "trail.json"
    made = trap_trail.create(SITE, tmp_path / "site", manifest)
    pages = [page("/"), *(page(f"/page-{c}") for c in "abcd")]
    recording = tmp_path / "site.har"
    recording.write_text(json.dumps(har(*pages, page(made["first"], status=403), page("/.env", FAKE, TEXT))))
    code = run(["web-exposure", str(recording), "--site", SITE, "--trap", "/.env", "--trail", str(manifest)])
    out = capsys.readouterr()
    traps = verdicts(json.loads(out.out)["traps"])
    assert code == 0 and traps == {"/.env": "looks_fake", f"the first page of the trail for {SITE}": "no_giveaway",
                                   f"the second page of the trail for {SITE}": "cannot_tell"}
    assert f"/.env on {SITE}: looks fake" in out.err
    assert not any(made[name].strip("/") in json.dumps(json.loads(out.out)["traps"]) + out.err for name in ("first", "second"))


def test_the_command_refuses_a_trap_that_is_no_path(tmp_path, capsys):
    recording = tmp_path / "site.har"
    recording.write_text(json.dumps(har(page("/"))))
    for bad in ("env", "/", "/x?y=1"):
        assert run(["web-exposure", str(recording), "--site", SITE, "--trap", bad]) == 2


def test_a_trap_people_can_see_a_link_to_is_part_of_the_site():
    [one] = look(page("/old", FAKE, TEXT), traps=("/old",), home="<a href='/old'>old</a>")
    assert one["verdict"] == "no_giveaway" and "visitors will set it off" in one["why"][0]


def test_scripts_and_pictures_neither_count_as_ordinary_answers_nor_are_judged():
    files = [page(f"/f{i}.css", [], "x", mime="text/css") for i in range(20)]
    assert verdicts(look(*files, page("/.env", FAKE, TEXT))) == {"/.env": "looks_fake"}
    assert verdicts(look(*files, page("/.env", FAKE, TEXT), ordinary=4)) == {"/.env": "cannot_tell"}
    [one] = look(page("/keys.json", FAKE, TEXT), traps=("/keys.json",))
    assert one["verdict"] == "no_giveaway" and "not compared" in one["why"][0]


def test_open_doors_and_traps_can_be_looked_for_together():
    people = json.dumps([{"name": n, "email": f"{n}@post.internal"} for n in ("ana", "ben", "cyd", "dee")])
    recording = har(page("/"), *(page(f"/page-{c}") for c in "abcd"), page("/api/people", body=people, mime="application/json"),
                    page("/.env", FAKE, TEXT))
    report = wx.review(recording, [SITE], signed_out=True, traps=[Trap("/.env", "/.env")])
    assert verdicts(report["traps"]) == {"/.env": "looks_fake"}
    assert [x["kind"] for x in report["leads"] if x["severity"] == "high"] == ["open_door"]


def test_one_text_that_names_one_of_the_two_addresses_is_still_the_same_text():
    shared = TEXT + "see /.env"
    results = look(page("/.env", [], shared), page("/api/export", [], shared), traps=("/.env", "/api/export"))
    assert {r["trap"]: (r["verdict"], r["same_text_as"]) for r in results} == {
        "/.env": ("looks_fake", ["/api/export"]), "/api/export": ("looks_fake", ["/.env"])}


def test_a_link_shown_only_on_a_trap_does_not_make_another_trap_part_of_the_site():
    first = page("/first", FAKE, f"<a href='/second'>on</a><a href='/first'>again</a>{TEXT}")
    second = page("/second", FAKE, f"<a href='/first'>back</a> {TEXT}")
    both = {"/first": "looks_fake", "/second": "looks_fake"}
    assert verdicts(look(first, second, traps=("/first", "/second"))) == both
    # Once an ordinary page shows the way to the first, a visitor reaches the second too.
    led = look(first, second, traps=("/first", "/second"), home="<a href='/first'>x</a>")
    assert verdicts(led) == dict.fromkeys(both, "no_giveaway")


def test_a_trap_of_one_site_is_not_looked_for_on_another():
    other = "other.example"
    def shop(host):
        return [entry(f"https://{host}{path}", resp=USUAL, body=f"<p>{path}</p>", mime="text/html")
                for path in ("/", "/a", "/b", "/c", "/d")]
    def on(host, trap):
        fake = entry(f"https://{host}/old", resp=FAKE, body=TEXT, mime="text/html")
        [one] = wx.review(har(*shop(host), fake), [SITE, other, f"www.{other}"], traps=[trap])["traps"]
        return one["verdict"], one["host"]
    assert on(other, Trap("t", "/old", site=SITE)) == ("cannot_tell", None)
    assert on(SITE, Trap("t", "/old", site=SITE)) == ("looks_fake", SITE)
    assert on(f"www.{other}", Trap("t", "/old", site=other)) == ("looks_fake", f"www.{other}")   # the same site
    assert on(other, Trap("t", "/old")) == ("looks_fake", other)                     # --trap is for every site


def test_the_command_looks_for_a_trail_only_on_its_own_site(tmp_path, capsys):
    manifest = tmp_path / "trail.json"
    made = trap_trail.create(SITE, tmp_path / "site", manifest)
    recording = tmp_path / "other.har"
    recording.write_text(json.dumps(har(entry(f"https://other.example{made['first']}", status=403, body="no"))))
    run(["web-exposure", str(recording), "--site", SITE, "--site", "other.example", "--trail", str(manifest)])
    traps = json.loads(capsys.readouterr().out)["traps"]
    assert [(t["verdict"], t["host"]) for t in traps] == [("cannot_tell", None)] * 2
