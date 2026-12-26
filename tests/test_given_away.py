"""open_door: private data a site gave to somebody who was not signed in. Every person here is made up."""
from __future__ import annotations

import base64
import json

import pytest

from megalodon import cli, given_away
from megalodon import web_exposure as wx

SITE = "www.shop.test"
FIRST = ("Ana", "Bo", "Cy", "Di", "Ed", "Flo", "Gus", "Hal", "Ivy", "Jo", "Kim", "Lou")


def person(n, **more):
    return {"id": n, "name": f"{FIRST[n % 12]} Made-Up", "email": f"{FIRST[n % 12].lower()}{n}@post.internal", **more}


def entry(path, body, mime="application/json", *, status=200, method="GET", headers=(), b64=False):
    body = body if isinstance(body, (str, bytes)) else json.dumps(body)
    raw = body if isinstance(body, bytes) else body.encode()
    content = {"mimeType": mime, "text": base64.b64encode(raw).decode(), "encoding": "base64"} if b64 \
        else {"mimeType": mime, "text": body}
    return {"request": {"method": method, "url": f"https://{SITE}{path}",
                        "headers": [{"name": k, "value": v} for k, v in headers]},
            "response": {"status": status, "headers": [{"name": "Content-Type", "value": mime}], "content": content}}


def review(*entries, signed_out=True):
    return wx.review({"log": {"entries": list(entries)}}, [SITE], signed_out=signed_out)


def doors(*entries):
    return [(x["severity"], x["template"], x["name"]) for x in review(*entries)["leads"] if x["kind"] == "open_door"]


def gives(body, path="/api/customers", mime="application/json"):
    found = doors(entry(path, body, mime))
    return found[0][0] if found else None


PEOPLE = [person(n, city="Nowhere") for n in range(42)]
DUMP = "-- made-up dump\nDROP TABLE IF EXISTS users;\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n"


# ------------------------------------------------------------------ what is an open door

def test_records_of_several_people_are_high_and_shown_as_a_rounded_count_only():
    report = review(entry("/api/customers?page=1", {"total": 42, "data": PEOPLE}), entry("/api/customers?page=2", PEOPLE[:5]))
    lead, = report["leads"]
    assert lead == {"kind": "open_door", "severity": "high", "host": SITE, "method": "GET", "template": "/api/customers",
                    "name": "records of people", "count": 2,
                    "detail": "one answer gives anybody the records of about 40 people (address, mail address, name)"}
    said = json.dumps(report)
    assert not any(word in said for word in ("Made-Up", "post.internal", "Nowhere", "42"))


@pytest.mark.parametrize("body", [
    [{"order_id": n, "customer": {"email": person(n)["email"]}} for n in range(4)],
    [{"customer": {"email": person(n)["email"], "shipping": {"street": "1 Way"}}} for n in range(4)],
    {"users": {str(n): person(n) for n in range(4)}},
    {person(n)["email"]: {"first_name": "Ana"} for n in range(4)},
    [{"first_name": "Ana", "phone": f"+1 555 010 {n:04}"} for n in range(4)],
    [{"name": "Ana", "phone": f"555 010 {n:04}"} for n in range(4)],
    [{"name": "Ana", "email": f"ana{n}@163.internal"} for n in range(4)],
    {"stores": [{"name": "North", "staff": [person(n) for n in range(4)]}]},
    "\n".join(json.dumps(person(n)) for n in range(4)),
    ")]}',\n" + json.dumps([person(n) for n in range(4)])])
def test_people_are_found_however_the_answer_is_built(body):
    assert gives(body, "/api/export") == "high"


@pytest.mark.parametrize("mark", [",", ";", "\t"])
def test_a_table_of_customers(mark):
    rows = "\r\n".join([mark.join(("Email", "First Name", "City"))]
                       + [mark.join((person(n)["email"], "Ana", "Nowhere")) for n in range(12)])
    assert gives("\ufeff" + rows, "/files/list.csv", "text/csv") == "high"


def test_mail_addresses_alone_are_medium():
    assert gives([person(n)["email"] for n in range(4)]) == "medium"
    assert gives([{"email": person(n)["email"]} for n in range(4)]) == "medium"


def test_a_long_answer_is_read_to_its_end():
    padding = [{"id": n, "title": "x" * 80} for n in range(3000)]
    assert gives(padding + [person(n) for n in range(4)], "/api/export") == "high"


@pytest.mark.parametrize("path, mime, body", [
    ("/x", "text/plain", DUMP.encode()), ("/data", "application/octet-stream", b"SQLite format 3\x00" + b"\0" * 80),
    ("/backup.tar", "application/x-tar", b"db.sql".ljust(257, b"\0") + b"ustar\x0000"),
    ("/backup-2026.zip", "application/zip", b"PK\x03\x04rest"), ("/shop.sql.gz", "application/gzip", b"\x1f\x8brest")])
def test_a_copy_of_a_database_is_high(path, mime, body):
    assert doors(entry(path, body, mime, b64=True))[0][::2] == ("high", "database copy")


def test_a_dump_whose_contents_are_not_in_the_recording_is_medium():
    lead, = review(entry("/db.sql", "", "application/octet-stream"))["leads"]
    assert lead["severity"] == "medium" and "does not hold" in lead["detail"]


# ------------------------------------------------------------------ what is not

@pytest.mark.parametrize("path, body", [
    ("/api/me", person(1)), ("/api/orders/7", {"customer": person(1), "seller": person(2)}),
    ("/api/team", [{"name": f"N{n}", "email": f"n{n}@shop.test"} for n in range(9)]),               # the site's own
    ("/api/contacts", [{"name": "A", "email": f"{who}@post{n}.internal"} for n, who in enumerate(("info", "sales", "support"))]),
    ("/api/stores", [person(n, phone="555 010 0000", address="1 Way") for n in range(9)]),
    ("/api/map", {"offices": [person(n, city="Nowhere") for n in range(9)]}),
    ("/api/events", [{"title": "x", "venue": person(n)} for n in range(9)]),
    ("/api/stores", [{"name": "North", "phone": f"555 010 {n:04}"} for n in range(9)]),
    ("/api/find", [{"name": "North", "phone": f"555 010 {n:04}", "website": "x"} for n in range(9)]),
    ("/api/find", [person(n, opening_hours="9-5") for n in range(9)]),
    ("/locales/de.json", {"people": [person(n) for n in range(9)]}),
    ("/api/packages", [{"name": "vue", "id": f"vue{n}@3.4.21"} for n in range(9)]),
    ("/api/packages", [{"name": "vue", "id": f"vue{n}@3.4.21-beta.next"} for n in range(9)]),
    ("/api/pictures", [{"name": "gloves", "src": f"gloves{n}@2x.avif"} for n in range(9)]),
    ("/api/docs", [{"name": "A", "email": f"a{n}@example.com"} for n in range(9)]),
    ("/api/calendar", [{"name": "A", "uid": f"a{n}@post.internal"} for n in range(9)]),
    ("/api/products", [{"id": n, "name": "Lamp", "phone": None, "city": "Nowhere"} for n in range(99)])])
def test_what_is_there_for_everybody_is_left_out(path, body):
    assert gives(body, path) is None


@pytest.mark.parametrize("path, mime, body", [
    ("/blog/sql", "text/html", DUMP), ("/app.js", "application/javascript", json.dumps(PEOPLE)),
    ("/schema.sql", "text/plain", "CREATE TABLE a (b int);"), ("/how.md", "text/markdown", "Type this:\n" + DUMP),
    ("/brochure.zip", "application/zip", "PK\x03\x04"), ("/backup.sql", "", "<!doctype html><p>not here")])
def test_pages_scripts_and_ordinary_files_are_left_out(path, mime, body):
    assert gives(body, path, mime) is None


def test_only_answers_that_gave_something_count():
    assert doors(entry("/api/customers", PEOPLE, status=403), entry("/db.sql", "", "", status=404),
                 entry("/db.sql", "", "", method="HEAD")) == []


# ------------------------------------------------------------------ the owner's word

def test_without_the_owners_word_nothing_is_reported_and_the_report_says_so(tmp_path, capsys):
    report = review(entry("/api/customers", PEOPLE), signed_out=False)
    assert report["leads"] == [] and "not checked" in report["open_doors"]
    har = tmp_path / "site.har"
    har.write_text(json.dumps({"log": {"entries": [entry("/api/customers", PEOPLE)]}}))

    def code(*argv):
        with pytest.raises(SystemExit) as ended:
            cli.main(["web-exposure", str(har), "--site", SITE, *argv])
        return ended.value.code
    assert code() == 0 and "open doors were not checked" in capsys.readouterr().err
    assert code("--signed-out") == 1 and "not checked" not in capsys.readouterr().err


def test_signs_that_somebody_was_signed_in_are_told():
    report = review(entry("/login", "{}", method="POST"),
                    entry("/api/customers", PEOPLE, headers=[("Authorization", "Bearer made-up")]))
    assert any("looks like a sign-in" in gap for gap in report["gaps"])
    assert "Authorization header" in report["leads"][0]["detail"] and "made-up" not in json.dumps(report)


def test_an_answer_that_cannot_be_read_is_a_gap(monkeypatch):
    assert any("could not be read" in gap for gap in review(entry("/api/a", '[{"a": '))["gaps"])
    assert any("could not be read" in gap for gap in review(entry("/api/a", "[" * 200_000))["gaps"])
    monkeypatch.setattr(given_away, "MAX_VALUES", 20)
    assert any("could not be read" in gap for gap in review(entry("/api/a", PEOPLE))["gaps"])


@pytest.mark.parametrize("count, said", [(3, "fewer than 10"), (10, "about 10"), (42, "about 40"), (96, "about 100"),
                                         (1499, "about 1,000"), (123456, "about 100,000")])
def test_counts_are_rounded(count, said):
    assert given_away.about(count) == said
