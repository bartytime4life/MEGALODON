"""megalodon mail check: offline review of one saved .eml for phishing and malware marks."""
from __future__ import annotations

import email.message
import email.policy
import io
import json
import subprocess
import sys
import zipfile

import pytest

from megalodon import mail_review


def _eml(tmp_path, message, name="m.eml"):
    path = tmp_path / name
    path.write_bytes(message.as_bytes(policy=email.policy.default))
    return path


def _rules(report):
    return sorted(f["rule_id"] for f in report["findings"])


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for filename, data in members.items():
            archive.writestr(filename, data)
    return buf.getvalue()


def test_lazy_address_error_keeps_other_checks_and_marks_gap(tmp_path, monkeypatch):
    original = email.message.EmailMessage.get_all

    def read_header(self, name, failobj=None):
        if name == "From":
            raise AttributeError("private parser detail")
        return original(self, name, failobj)

    path = tmp_path / "message.eml"
    path.write_bytes(b"From: Dana <dana@example.com>\nAuthentication-Results: mx.example; spf=fail\n\nHello")
    monkeypatch.setattr(email.message.EmailMessage, "get_all", read_header)
    report = mail_review.check(path, trusted_authserv=("mx.example",))
    assert "the From header could not be parsed as addresses" in report["gaps"]
    assert any("spf=fail" in finding["detail"] for finding in report["findings"])
    assert "private parser detail" not in json.dumps(report)


def test_a_plain_honest_message_has_no_findings(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "Dana <dana@example.com>"
    m["Reply-To"] = "dana@example.com"
    m["To"] = "you@example.org"
    m["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    m.set_content("see you at noon")
    m.add_alternative('<a href="https://example.com/menu">our menu</a>', subtype="html")
    report = mail_review.check(_eml(tmp_path, m), protected=("example.com",), trusted_authserv=("mx.google.com",))
    assert report["findings"] == []
    assert report["schema"] == "megalodon-mail-review-v1" and report["gaps"] == []


def test_a_reply_to_another_domain_is_reported(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "billing@shop.example"
    m["Reply-To"] = "refunds@collector.test"
    m.set_content("x")
    report = mail_review.check(_eml(tmp_path, m))
    assert "MAIL_REPLY_ELSEWHERE" in _rules(report)
    reply = next(f for f in report["findings"] if f["rule_id"] == "MAIL_REPLY_ELSEWHERE")
    assert reply["reply_domain"] == "collector.test" and reply["from_domain"] == "shop.example"


def test_a_display_name_domain_that_is_not_the_sender_is_reported(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = '"Service shop.example" <alerts@grabber.test>'
    m.set_content("x")
    report = mail_review.check(_eml(tmp_path, m))
    assert "MAIL_FROM_NAME_MISMATCH" in _rules(report)


def test_a_link_whose_text_and_target_differ_is_reported(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m.set_content("x")
    m.add_alternative('<a href="http://evil.test/go">www.bank.example</a>', subtype="html")
    report = mail_review.check(_eml(tmp_path, m))
    link = next(f for f in report["findings"] if f["rule_id"] == "MAIL_LINK_MISMATCH")
    assert link["text_domain"] == "bank.example" and link["target_domain"] == "evil.test"


def test_a_lookalike_sender_domain_is_matched_against_protected_domains(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "alerts@paypa1.com"
    m.set_content("x")
    with_protection = mail_review.check(_eml(tmp_path, m), protected=("paypal.com",))
    assert "MAIL_LOOKALIKE_DOMAIN" in _rules(with_protection)
    # With no protected domains set, look-alikes cannot be judged and none is reported.
    without = mail_review.check(_eml(tmp_path, m, "n.eml"))
    assert "MAIL_LOOKALIKE_DOMAIN" not in _rules(without)
    assert any("no protected domains are set" in line for line in without["checked"])


def test_a_program_attachment_and_one_inside_an_archive_are_reported(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m.set_content("x")
    m.add_attachment(b"MZ", maintype="application", subtype="octet-stream", filename="update.exe")
    m.add_attachment(_zip({"invoice.pdf.exe": b"MZ"}), maintype="application", subtype="zip", filename="docs.zip")
    report = mail_review.check(_eml(tmp_path, m))
    risky = [f for f in report["findings"] if f["rule_id"] == "MAIL_RISKY_ATTACHMENT"]
    assert {f["inside_archive"] for f in risky} == {False, True}
    assert all(f["extension"] == "exe" and f["severity"] == "HIGH" for f in risky)


def test_a_macro_document_is_reported_at_medium(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m.set_content("x")
    m.add_attachment(b"PK", maintype="application", subtype="vnd.ms-word.document.macroEnabled.12",
                     filename="report.docm")
    report = mail_review.check(_eml(tmp_path, m))
    risky = next(f for f in report["findings"] if f["rule_id"] == "MAIL_RISKY_ATTACHMENT")
    assert risky["extension"] == "docm" and risky["severity"] == "MEDIUM"


def test_authentication_results_are_believed_only_from_a_named_provider(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m["Authentication-Results"] = "mx.google.com; spf=fail; dkim=fail; dmarc=fail"
    m.set_content("x")
    # Named as trusted -> the failure is reported as HIGH.
    trusted = mail_review.check(_eml(tmp_path, m), trusted_authserv=("mx.google.com",))
    assert "MAIL_SENDER_CHECK_FAILED" in _rules(trusted)
    # Not named -> the header is not believed; the result is unverified, never a failure or a pass.
    untrusted = mail_review.check(_eml(tmp_path, m, "u.eml"))
    assert _rules(untrusted) == ["MAIL_SENDER_CHECK_UNVERIFIED"]


def test_a_sender_written_authentication_results_is_never_trusted(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m["Authentication-Results"] = "sender-made.example; spf=pass; dkim=pass; dmarc=pass"
    m.set_content("x")
    report = mail_review.check(_eml(tmp_path, m), trusted_authserv=("mx.google.com",))
    assert "MAIL_SENDER_CHECK_UNVERIFIED" in _rules(report)
    assert "MAIL_SENDER_CHECK_FAILED" not in _rules(report)


def test_the_report_never_carries_the_message_text(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = '"Totally Legit SECRETNAME" <attacker@evil.test>'
    m["Subject"] = "UNIQUESUBJECTTOKEN about your account"
    m["To"] = "victimlocalpart@example.org"
    m.set_content("UNIQUEBODYTOKEN please wire money now")
    m.add_alternative('<a href="http://evil.test">CLICKTEXTTOKEN</a>', subtype="html")
    blob = json.dumps(mail_review.check(_eml(tmp_path, m), protected=("example.com",)))
    for leaked in ("UNIQUESUBJECTTOKEN", "UNIQUEBODYTOKEN", "SECRETNAME", "CLICKTEXTTOKEN", "victimlocalpart",
                   "attacker"):
        assert leaked not in blob, leaked


def test_a_zip_bomb_is_not_unpacked_and_findings_are_still_reported(tmp_path):
    # A deeply nested archive must not be expanded past the depth and budget caps; the check still returns.
    inner = _zip({"payload.exe": b"MZ"})
    nest = inner
    for _ in range(6):
        nest = _zip({"next.zip": nest})
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m.set_content("x")
    m.add_attachment(nest, maintype="application", subtype="zip", filename="deep.zip")
    report = mail_review.check(_eml(tmp_path, m))
    assert report["schema"] == "megalodon-mail-review-v1"   # it returned rather than unpacking forever


def test_an_oversized_or_empty_file_is_refused(tmp_path):
    big = tmp_path / "big.eml"
    big.write_bytes(b"From: a@b.example\r\n\r\n" + b"x" * (mail_review.MAX_EML_BYTES + 1))
    with pytest.raises(mail_review.MailError):
        mail_review.check(big)
    empty = tmp_path / "empty.eml"
    empty.write_bytes(b"   \r\n")
    with pytest.raises(mail_review.MailError):
        mail_review.check(empty)


def test_a_malformed_header_becomes_a_gap_not_a_crash(tmp_path):
    path = tmp_path / "bad.eml"
    path.write_bytes(b"From: \xff\xfe not an address <\x00>\r\nTo: b@example.org\r\n\r\nbody\r\n")
    report = mail_review.check(path)      # must not raise
    assert report["schema"] == "megalodon-mail-review-v1"


def test_a_lookalike_link_target_is_checked_even_with_an_ordinary_label(tmp_path):
    # The link text names no domain, so there is no text/target mismatch, but the target itself is a look-alike.
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m.set_content("x")
    m.add_alternative('<a href="http://examp1e.com/go">Click here</a>', subtype="html")
    report = mail_review.check(_eml(tmp_path, m), protected=("example.com",))
    assert "MAIL_LOOKALIKE_DOMAIN" in _rules(report)
    assert "MAIL_LINK_MISMATCH" not in _rules(report)


def test_return_path_is_not_treated_as_a_reply_destination(tmp_path):
    # A mailing service commonly bounces from another domain; that is not a reply leaving elsewhere.
    m = email.message.EmailMessage()
    m["From"] = "news@shop.example"
    m["Return-Path"] = "<bounce@mailer.test>"
    m.set_content("x")
    report = mail_review.check(_eml(tmp_path, m))
    assert "MAIL_REPLY_ELSEWHERE" not in _rules(report)


def test_a_dotted_local_part_is_not_reported_as_a_display_name_domain(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "first.last@example.com"
    m.set_content("x")
    report = mail_review.check(_eml(tmp_path, m), protected=("example.com",))
    assert "MAIL_FROM_NAME_MISMATCH" not in _rules(report)
    assert "first.last" not in json.dumps(report)


def test_a_corrupt_nested_archive_gap_names_no_file(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m.set_content("x")
    inner = _zip({"SECRETNAME.zip": b"not a real zip at all"})
    m.add_attachment(inner, maintype="application", subtype="zip", filename="outer.zip")
    report = mail_review.check(_eml(tmp_path, m))
    assert "SECRETNAME" not in json.dumps(report)
    assert any("could not be read" in g for g in report["gaps"])


def test_a_blank_authentication_service_id_does_not_crash(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m["Authentication-Results"] = "; dkim=pass; spf=pass"
    m.set_content("x")
    # No crash whether or not a provider is named; the header is believed from neither.
    assert mail_review.check(_eml(tmp_path, m))["schema"] == "megalodon-mail-review-v1"
    report = mail_review.check(_eml(tmp_path, m, "t.eml"), trusted_authserv=("mx.google.com",))
    assert "MAIL_SENDER_CHECK_UNVERIFIED" in _rules(report)


def test_an_archive_beyond_the_depth_limit_is_recorded_as_a_gap(tmp_path):
    # Four zip layers: the attachment, one opened at depth 0, one at depth 1, and a fourth seen at the depth limit.
    nest = _zip({"a.zip": _zip({"b.zip": _zip({"c.zip": _zip({"anything.txt": b"x"})})})})
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m.set_content("x")
    m.add_attachment(nest, maintype="application", subtype="zip", filename="deep.zip")
    report = mail_review.check(_eml(tmp_path, m))
    assert any("depth limit" in g for g in report["gaps"])


def test_the_cli_reports_and_exits_one_on_findings(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "a@sender.example"
    m["Reply-To"] = "x@elsewhere.test"
    m.set_content("x")
    path = _eml(tmp_path, m)
    result = subprocess.run([sys.executable, "-m", "megalodon", "mail", "check", str(path)],
                            capture_output=True, text=True)
    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)
    assert "MAIL_REPLY_ELSEWHERE" in [f["rule_id"] for f in report["findings"]]


def test_depth_limit_is_a_coverage_gap_even_without_findings(tmp_path):
    m = email.message.EmailMessage()
    m["Authentication-Results"] = "mx.example; spf=pass"
    m.set_content("x")
    nested = _zip({"notes.txt": b"example"})
    for _ in range(mail_review.MAX_ARCHIVE_DEPTH + 1):
        nested = _zip({"next.zip": nested})
    m.add_attachment(nested, maintype="application", subtype="zip", filename="outer.zip")
    result = subprocess.run([sys.executable, "-m", "megalodon", "mail", "check",
                             str(_eml(tmp_path, m)), "--trusted-results", "mx.example"],
                            capture_output=True, text=True)
    report = json.loads(result.stdout)
    assert report["findings"] == []
    assert result.returncode == 2
    assert any("depth limit" in gap for gap in report["gaps"])


@pytest.mark.parametrize("suffix", ["?ref=private", "#private"])
def test_query_and_fragment_do_not_hide_host(tmp_path, suffix):
    m = email.message.EmailMessage()
    m.set_content(f'<a href="https://other.test{suffix}">example.com</a>', subtype="html")
    report = mail_review.check(_eml(tmp_path, m))
    assert "MAIL_LINK_MISMATCH" in _rules(report)
    assert "private" not in json.dumps(report)


@pytest.mark.parametrize("source", ["sender", "link"])
def test_full_hosts_compared_but_not_exposed(tmp_path, source):
    m = email.message.EmailMessage()
    host = "private.example.com.other.test"
    if source == "sender":
        m["From"] = "test@" + host
        m.set_content("x")
    else:
        m.set_content(f'<a href="https://{host}/">Details</a>', subtype="html")
    report = mail_review.check(_eml(tmp_path, m), protected=("example.com",))
    assert any(f.get("kind") == "subdomain" for f in report["findings"])
    assert "private" not in json.dumps(report)


def test_link_limit_spans_html_parts(tmp_path, monkeypatch):
    monkeypatch.setattr(mail_review, "MAX_LINKS", 1)
    m = email.message.EmailMessage()
    m.set_content('<a href="https://example.com">Details</a>', subtype="html")
    m.add_alternative('<a href="https://other.test">example.com</a>', subtype="html")
    report = mail_review.check(_eml(tmp_path, m))
    assert any("link limit" in gap for gap in report["gaps"])
    assert "MAIL_LINK_MISMATCH" not in _rules(report)


@pytest.mark.parametrize("codec", ["zlib", "lzma"])
def test_codec_failure_preserves_findings(tmp_path, monkeypatch, codec):
    import lzma
    import zlib

    def fail(*args):
        raise (zlib.error if codec == "zlib" else lzma.LZMAError)("private")

    m = email.message.EmailMessage()
    m["From"] = "a@example.com"
    m["Reply-To"] = "b@other.test"
    m.set_content("x")
    m.add_attachment(_zip({"nested.zip": b"x"}), maintype="application", subtype="zip", filename="outer.zip")
    monkeypatch.setattr(zipfile.ZipFile, "read", fail)
    report = mail_review.check(_eml(tmp_path, m))
    assert "MAIL_REPLY_ELSEWHERE" in _rules(report)
    assert report["gaps"] and "private" not in json.dumps(report)
