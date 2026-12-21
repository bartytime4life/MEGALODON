"""Offline review of a HAR file recorded on the owner's own site: seven passive lead kinds, no values kept."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from megalodon import cli
from megalodon import web_exposure as wx

SITE = "shop.example.test"
# Fixed-format stand-ins assembled at run time, so no file in the repository holds a key-shaped string.
FAKE_AWS = "AKIA" + "IOSFODNN7" + "EXAMPLE"
SECRET_VALUES = ("s3cr3t-session-value", FAKE_AWS, "probe<script>x", "attacker.test")


def jwt(alg: str) -> str:
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
    return f"{part({'alg': alg, 'typ': 'JWT'})}.{part({'sub': '42'})}."


def entry(url, *, method="GET", status=200, req=(), resp=(), body=None, mime="text/html", b64=False):
    content = {"mimeType": mime, "size": len(body or "")}
    if body is not None:
        content["text"] = base64.b64encode(body.encode()).decode() if b64 else body
        if b64:
            content["encoding"] = "base64"
    return {"request": {"method": method, "url": url, "headers": [{"name": k, "value": v} for k, v in req]},
            "response": {"status": status, "headers": [{"name": "Content-Type", "value": mime}]
                         + [{"name": k, "value": v} for k, v in resp], "content": content}}


def har(*entries):
    return {"log": {"version": "1.2", "entries": list(entries)}}


def kinds(report):
    return sorted((x["kind"], x["severity"], x["template"], x["name"]) for x in report["leads"])


def test_each_lead_kind_from_a_recording_of_your_own_site():
    report = wx.review(har(
        entry(f"https://{SITE}/login", method="POST",
              resp=[("Set-Cookie", "sessionid=s3cr3t-session-value; Path=/"),
                    ("Set-Cookie", "theme=dark; Path=/; Secure; HttpOnly")]),
        entry(f"https://{SITE}/api/orders/1234", req=[("Origin", "https://attacker.test")],
              resp=[("Access-Control-Allow-Origin", "https://attacker.test"),
                    ("Access-Control-Allow-Credentials", "true")], mime="application/json", body="{}"),
        entry(f"https://{SITE}/static/app.js.map", mime="application/json", body="{}"),
        entry(f"https://{SITE}/static/app.js", mime="application/javascript",
              body="console.log(1)\n//# sourceMappingURL=app.js.map\n"),
        entry(f"https://{SITE}/config.js", mime="application/javascript", body=f"var k='{FAKE_AWS}';", b64=True),
        entry(f"https://{SITE}/checkout", status=500,
              body="<pre>Traceback (most recent call last):\n  File \"app.py\"</pre>"),
        entry(f"https://{SITE}/", resp=[("X-Powered-By", "PHP/8.1.2")], body="<html></html>"),
        entry(f"https://{SITE}/search?q=probe<script>x&page=2", body="<p>Results for probe<script>x</p>"),
    ), [SITE])
    found = {(x["kind"], x["severity"], x["template"], x["name"]) for x in report["leads"]}
    assert found == {
        ("cookie_flags", "medium", "/login", "sessionid"),
        ("cookie_flags", "low", "/login", "theme"),
        ("cors_misconfig", "high", "/api/orders/{id}", "Access-Control-Allow-Origin"),
        ("sourcemap_exposed", "medium", "/static/app.js.map", ""),
        ("sourcemap_exposed", "low", "/static/app.js", ""),
        ("secret_leak", "high", "/config.js", ""),
        ("error_disclosure", "medium", "/checkout", ""),
        ("error_disclosure", "info", "/", "x-powered-by"),
        ("reflected_param", "medium", "/search", "q"),
    }
    assert [x["severity"] for x in report["leads"]] == sorted(
        (x["severity"] for x in report["leads"]), key=wx.SEVERITIES.index)
    assert report["severity_counts"] == {"high": 2, "medium": 4, "low": 2, "info": 1}
    theme = next(x for x in report["leads"] if x["name"] == "theme")
    assert theme["detail"] == "set without SameSite"
    shown = json.dumps(report)
    for value in SECRET_VALUES:
        assert value not in shown, "values are never kept"


def test_an_unsigned_token_is_high_only_where_the_route_refuses_others():
    public = f"https://{SITE}/api/catalog"
    private = f"https://{SITE}/api/account"
    unsigned = [("Authorization", f"Bearer {jwt('none')}")]
    report = wx.review(har(
        entry(public, req=unsigned, mime="application/json", body="{}"),
        entry(private, req=unsigned, mime="application/json", body="{}"),
        entry(private, status=401, mime="application/json", body="{}"),
        entry(f"https://{SITE}/api/catalog", req=[("Authorization", f"Bearer {jwt('HS256')}")],
              mime="application/json", body="{}"),
    ), [SITE])
    assert kinds(report) == [("weak_jwt", "high", "/api/account", "Authorization"),
                             ("weak_jwt", "low", "/api/catalog", "Authorization")]
    assert "unverified" in report["leads"][1]["detail"]


def test_a_site_that_issues_an_unsigned_token_is_high():
    report = wx.review(har(entry(f"https://{SITE}/", resp=[("Set-Cookie", f"auth={jwt('none')}; Secure; HttpOnly; "
                                                                           "SameSite=Lax")], body="<p></p>")), [SITE])
    assert kinds(report) == [("weak_jwt", "high", "/", "auth")]


def test_negative_controls_stay_quiet():
    report = wx.review(har(
        entry(f"https://{SITE}/", resp=[("Set-Cookie", "sid=x; Secure; HttpOnly; SameSite=Strict"),
                                        ("Set-Cookie", "sid=; Max-Age=0"),
                                        ("Access-Control-Allow-Origin", f"https://{SITE}"),
                                        ("Server", "nginx")],
              req=[("Origin", f"https://{SITE}")], body="<p>hello</p>"),
        entry(f"https://{SITE}/a.js", mime="application/javascript",
              body="//# sourceMappingURL=data:application/json;base64,e30="),
        entry(f"https://{SITE}/search?q=short&term=widgets", body="<p>no echo here</p>"),
        entry(f"https://{SITE}/broken", status=500, body="<p>Something went wrong</p>"),
    ), [SITE])
    assert report["leads"] == [] and report["gaps"] == []


def test_other_peoples_hosts_are_not_reviewed_and_a_site_is_required():
    recording = har(entry("https://fonts.example.net/x.js.map", mime="application/json", body="{}"),
                    entry(f"https://{SITE}/", body="<p></p>"))
    report = wx.review(recording, [SITE.upper() + "."])
    assert report["leads"] == [] and report["other_hosts_skipped"] == 1 and report["entries_in_scope"] == 1
    with pytest.raises(wx.ExposureError, match="--site"):
        wx.review(recording, [" "])
    assert wx.review(recording, ["nothing.example"])["gaps"] == ["no entry in the recording is for the named site"]


def test_a_recording_without_bodies_says_what_was_not_checked():
    report = wx.review(har(entry(f"https://{SITE}/", body=None)), [SITE])
    assert len(report["gaps"]) == 1 and "no response bodies" in report["gaps"][0]


def test_the_file_is_read_safely(tmp_path):
    good = tmp_path / "site.har"
    good.write_text(json.dumps(har(entry(f"https://{SITE}/", body="<p></p>"))))
    assert wx.read_har(good)["log"]["entries"]
    for name, text, message in (("bad.har", "{", "not valid JSON"), ("odd.har", "[]", "not a HAR file"),
                                ("odd2.har", '{"log": {}}', "not a HAR file")):
        (tmp_path / name).write_text(text)
        with pytest.raises(wx.ExposureError, match=message):
            wx.read_har(tmp_path / name)
    fifo = tmp_path / "pipe.har"
    os.mkfifo(fifo)
    with pytest.raises(wx.ExposureError, match="regular file"):
        wx.read_har(fifo)


def run(*argv):
    with pytest.raises(SystemExit) as stop:
        cli.main(["web-exposure", *argv])
    return stop.value.code


def test_cli_exit_codes(tmp_path, capsys):
    clean = tmp_path / "clean.har"
    clean.write_text(json.dumps(har(entry(f"https://{SITE}/", body="<p></p>"))))
    assert run(str(clean), "--site", SITE) == 0
    leaking = tmp_path / "leak.har"
    leaking.write_text(json.dumps(har(entry(f"https://{SITE}/c.js", mime="application/javascript",
                                            body=f"k='{FAKE_AWS}'"))))
    capsys.readouterr()
    assert run(str(leaking), "--site", SITE) == 1
    assert json.loads(capsys.readouterr().out)["severity_counts"]["high"] == 1
    assert run(str(tmp_path / "missing.har"), "--site", SITE) == 2
    assert Path(clean).read_text()          # the recording is only read


def test_a_login_redirect_is_not_acceptance():
    unsigned = [("Authorization", f"Bearer {jwt('none')}")]
    report = wx.review(har(
        entry(f"https://{SITE}/account", req=unsigned, status=302, resp=[("Location", "/login")]),
        entry(f"https://{SITE}/account", status=401),
    ), [SITE])
    assert kinds(report) == [("weak_jwt", "low", "/account", "Authorization")]
    assert report["severity_counts"]["high"] == 0


def test_a_refusal_counts_only_for_the_exact_path_not_its_template():
    unsigned = [("Authorization", f"Bearer {jwt('none')}")]
    report = wx.review(har(
        entry(f"https://{SITE}/documents/123", req=unsigned, mime="application/pdf", body="x"),
        entry(f"https://{SITE}/documents/456", status=403),
    ), [SITE])
    assert kinds(report) == [("weak_jwt", "low", "/documents/{id}", "Authorization")]


def test_malformed_headers_are_refused_not_a_traceback(tmp_path):
    bad = har(entry(f"https://{SITE}/", body="<p></p>"))
    bad["log"]["entries"][0]["response"]["headers"] = 1
    with pytest.raises(wx.ExposureError, match="headers are not a list"):
        wx.review(bad, [SITE])
    path = tmp_path / "bad.har"
    path.write_text(json.dumps(bad))
    assert run(str(path), "--site", SITE) == 2


def test_the_har_mime_type_stands_in_for_a_missing_content_type():
    page = entry(f"https://{SITE}/search?q=widget-blue", body="<p>widget-blue</p>")
    page["response"]["headers"] = []
    assert kinds(wx.review(har(page), [SITE])) == [("reflected_param", "low", "/search", "q")]


@pytest.mark.parametrize("path, shown", [
    ("/reset/abcdefgh", "/reset/{id}"),
    ("/reset/kq2b7w", "/reset/{id}"),
    ("/u/Ab3xYz9Q/profile", "/u/{id}/profile"),
    ("/static/app.3f9a2c.js", "/static/{id}"),
    ("/wp-content/themes/shop/style.css", "/wp-content/themes/shop/style.css"),
    ("/api/v2/orders/77", "/api/v2/orders/{id}"),
])
def test_routes_never_show_a_token(path, shown):
    report = wx.review(har(entry(f"https://{SITE}{path}", resp=[("Set-Cookie", "sid=x; Path=/")], body="<p></p>")),
                       [SITE])
    assert report["leads"][0]["template"] == shown


def test_partial_body_coverage_is_disclosed():
    big = entry(f"https://{SITE}/big.js", mime="application/javascript", body="x" * (wx.MAX_BODY + 10))
    bare = entry(f"https://{SITE}/bare", body=None)
    report = wx.review(har(big, bare, entry(f"https://{SITE}/", body="<p></p>")), [SITE])
    assert report["gaps"] == [
        "1 of 3 responses have no body in the recording: those were checked for headers and cookies only",
        f"1 response bodies were longer than {wx.MAX_BODY >> 10} KiB: only their first {wx.MAX_BODY >> 10} KiB "
        "were checked"]
    encoded = entry(f"https://{SITE}/big2.js", mime="application/javascript", body="y" * (wx.MAX_BODY + 10), b64=True)
    assert any("longer than" in g for g in wx.review(har(encoded), [SITE])["gaps"])


# Hidden routes and decoy tells, after ARTEX #1859's reading of recorded traffic.
BACKEND = [("Server", "nginx/1.25.3"), ("Set-Cookie", "sid=v; Path=/; Secure; HttpOnly; SameSite=Lax"),
           ("X-Request-Id", "r1"), ("Content-Security-Policy", "default-src 'self'")]
HOME = ("<html><body><a href='/about'>About</a> <a href='https://other.test/x'>x</a>"
        "<!-- old console: /backstage/console and /static/old.css -->"
        "<div style='display: none'><a href='/staff-login'>staff</a></div>"
        "<template><a href='/drafts/2024/7781'>draft</a></template>"
        "<link rel='prefetch' href='/next-page'><link rel='stylesheet' href='/site.css'>"
        "<a href='/next-page' hidden>n</a></body></html>")


def _site(*extra, baseline=5):
    pages = [entry(f"https://{SITE}/", resp=BACKEND, body=HOME)]
    pages += [entry(f"https://{SITE}/page{i}", resp=BACKEND, body="<p>ok</p>") for i in range(baseline - 1)]
    return har(*pages, *extra)


def _decoys(report):
    return sorted((x["kind"], x["template"], x["name"]) for x in report["leads"]
                  if x["kind"] in ("hidden_route", "decoy_tell"))


def test_routes_named_only_in_hidden_markup_are_hidden_routes():
    report = wx.review(_site(entry(f"https://{SITE}/about", body="<p>about</p>")), [SITE])
    assert _decoys(report) == [
        ("hidden_route", "/backstage/console", ""),
        ("hidden_route", "/drafts/{id}/{id}", ""),
        ("hidden_route", "/next-page", ""),
        ("hidden_route", "/staff-login", ""),
    ]
    assert all(x["severity"] == "info" for x in report["leads"] if x["kind"] == "hidden_route")


def test_a_hidden_route_answering_without_the_sites_headers_is_a_decoy_tell():
    report = wx.review(_site(
        entry(f"https://{SITE}/backstage/console", body="<p>console</p>"),        # a stand-in: no backend headers
        entry(f"https://{SITE}/staff-login", resp=BACKEND, body="<p>login</p>"),  # served like every other page
    ), [SITE])
    tells = [x for x in report["leads"] if x["kind"] == "decoy_tell"]
    assert [(x["template"], x["severity"]) for x in tells] == [("/backstage/console", "low")]
    assert tells[0]["name"] == "server, set-cookie, x-request-id, content-security-policy"


def test_another_server_banner_counts_as_missing():
    report = wx.review(_site(entry(f"https://{SITE}/backstage/console", body="<p>c</p>",
                                   resp=[("Server", "SimpleHTTP/0.6"), ("Set-Cookie", "a=b"),
                                         ("X-Request-Id", "z")])), [SITE])
    tells = [x for x in report["leads"] if x["kind"] == "decoy_tell"]
    assert [x["name"] for x in tells] == ["server, content-security-policy"]


def test_no_tell_without_enough_ordinary_answers_to_compare():
    report = wx.review(_site(entry(f"https://{SITE}/backstage/console", body="<p>c</p>"), baseline=3), [SITE])
    assert not [x for x in report["leads"] if x["kind"] == "decoy_tell"]
    assert ("hidden_route", "/backstage/console", "") in _decoys(report)


def test_a_route_also_linked_visibly_is_not_hidden_and_hiddenness_spreads():
    visible = entry(f"https://{SITE}/page0", resp=BACKEND, body="<a href='/staff-login'>Staff</a>")
    console = entry(f"https://{SITE}/backstage/console", body="<a href='/backstage/export'>export</a>")
    report = wx.review(_site(visible, console), [SITE])
    found = _decoys(report)
    assert ("hidden_route", "/staff-login", "") not in found
    assert ("hidden_route", "/backstage/export", "") in found          # found only inside a hidden route's answer
    redirect = entry(f"https://{SITE}/go", status=302, resp=BACKEND + [("Location", "/next-page")], body="")
    assert ("hidden_route", "/next-page", "") not in _decoys(wx.review(_site(redirect), [SITE]))


def test_hidden_routes_keep_no_identifier_and_ignore_unclosed_markup():
    page = entry(f"https://{SITE}/x", resp=BACKEND,
                 body="<div hidden><a href='/reset/AbC123tokenValue?code=s3cr3t-session-value'>r</a><div><p>")
    report = wx.review(_site(page), [SITE])
    assert ("hidden_route", "/reset/{id}", "") in _decoys(report)
    assert "AbC123tokenValue" not in json.dumps(report) and "s3cr3t" not in json.dumps(report)


def test_a_long_chain_of_hidden_routes_is_followed_to_its_end():
    names = ["hop-" + "a" * (i + 1) for i in range(24)]               # letters only, so routes are not collapsed
    chain = [entry(f"https://{SITE}/{a}", body=f"<a href='/{b}'>n</a>") for a, b in zip(names, names[1:], strict=False)]
    start = entry(f"https://{SITE}/x", resp=BACKEND, body=f"<!-- /{names[0]} -->")
    report = wx.review(_site(start, *chain), [SITE])
    assert ("hidden_route", f"/{names[-1]}", "") in _decoys(report) and not report["gaps"]


def test_a_hidden_page_linking_to_itself_or_back_stays_hidden():
    page = entry(f"https://{SITE}/staff-login", resp=BACKEND,
                 body="<form action='/staff-login'></form><a href='/staff-help'>help</a>")
    helper = entry(f"https://{SITE}/staff-help", body="<a href='/staff-login'>back</a>")
    found = _decoys(wx.review(_site(page, helper), [SITE]))
    assert ("hidden_route", "/staff-login", "") in found and ("hidden_route", "/staff-help", "") in found


def test_links_follow_the_documents_base_url():
    other = entry(f"https://{SITE}/y", resp=BACKEND,
                  body="<base href='https://other.test/'><a hidden href='/external'>x</a>")
    sub = entry(f"https://{SITE}/z", resp=BACKEND, body="<base href='/app/'><a hidden href='panel'>p</a>")
    found = _decoys(wx.review(_site(other, sub), [SITE]))
    assert ("hidden_route", "/external", "") not in found and ("hidden_route", "/app/panel", "") in found


def test_a_banner_without_a_majority_is_not_compared():
    pages = [entry(f"https://{SITE}/p{i}", resp=[("Server", f"srv-{i % 3}")], body="<p>x</p>") for i in range(6)]
    home = entry(f"https://{SITE}/", resp=[("Server", "srv-0")], body="<!-- /trap -->")
    trap = entry(f"https://{SITE}/trap", resp=[("Server", "srv-2")], body="<p>t</p>")
    assert not [x for x in wx.review(har(home, *pages, trap), [SITE])["leads"] if x["kind"] == "decoy_tell"]


def test_closing_tags_in_commented_markup_are_not_routes():
    page = entry(f"https://{SITE}/w", resp=BACKEND,
                 body="<!-- <a href='/retired'>Retired</a><div>note</div><br/> -->")
    found = {t for k, t, _n in _decoys(wx.review(_site(page), [SITE]))}
    assert "/retired" in found and "/a" not in found and "/div" not in found


def test_ordinary_pages_linking_to_each_other_are_not_hidden():
    home = entry(f"https://{SITE}/", resp=BACKEND, body="<a href='/'>Home</a><a href='/about'>About</a>")
    about = entry(f"https://{SITE}/about", resp=BACKEND, body="<a href='/'>Home</a>")
    assert _decoys(wx.review(har(home, about), [SITE])) == []


def test_a_base_inside_a_template_does_not_move_the_pages_links():
    page = entry(f"https://{SITE}/v", resp=BACKEND,
                 body="<template><base href='https://cdn.example.test/'></template><a hidden href='/staff'>S</a>")
    assert ("hidden_route", "/staff", "") in _decoys(wx.review(_site(page), [SITE]))
