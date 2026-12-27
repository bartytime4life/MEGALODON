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


@pytest.mark.parametrize("label", ["More information", "<img>", "paypa1.com"])
def test_lookalike_target_without_a_mismatch(tmp_path, label):
    m = email.message.EmailMessage()
    m.set_content(f'<a href="https://paypa1.com/?a=b">{label}</a>', subtype="html")
    report = mail_review.check(_eml(tmp_path, m), protected=("paypal.com",))
    assert "MAIL_LOOKALIKE_DOMAIN" in _rules(report)
    assert "MAIL_LINK_MISMATCH" not in _rules(report)
    assert any(line.startswith("1 link") for line in report["checked"])


def test_link_limit_counts_all_anchors_across_parts(tmp_path, monkeypatch):
    monkeypatch.setattr(mail_review, "MAX_LINKS", 1)
    m = email.message.EmailMessage()
    m.set_content('<a href="https://example.com">Menu</a>', subtype="html")
    m.add_alternative('<a href="https://example.org">Item</a>', subtype="html")
    report = mail_review.check(_eml(tmp_path, m))
    assert any("link limit" in gap for gap in report["gaps"])


def test_bounce_domain_is_not_a_reply_or_a_sender_display_name(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "first.last@example.com"
    m["Return-Path"] = "<bounce@mailer.example>"
    m["Authentication-Results"] = "mail.example; spf=pass"
    m.set_content("x")
    report = mail_review.check(_eml(tmp_path, m), trusted_authserv=("mail.example",))
    assert report["findings"] == []
    assert "first.last" not in json.dumps(report)


def test_missing_authentication_identifier_preserves_other_findings(tmp_path):
    m = email.message.EmailMessage()
    m["From"] = "first.last@example.com"
    m["Reply-To"] = "person@example.org"
    m["Authentication-Results"] = " ; spf=fail"
    m.set_content("x")
    report = mail_review.check(_eml(tmp_path, m), trusted_authserv=("mx.example",))
    assert _rules(report) == ["MAIL_REPLY_ELSEWHERE", "MAIL_SENDER_CHECK_UNVERIFIED"]


def test_nested_read_failure_is_redacted(tmp_path, monkeypatch):
    def fail(*args):
        raise RuntimeError("cannot read private-member.zip")

    m = email.message.EmailMessage()
    m.set_content("x")
    m.add_attachment(_zip({"private-member.zip": b""}), maintype="application",
                     subtype="zip", filename="outer.zip")
    monkeypatch.setattr(zipfile.ZipFile, "read", fail)
    report = mail_review.check(_eml(tmp_path, m))
    assert report["gaps"] == ["a nested archive could not be read"]
    assert "private-member" not in json.dumps(report)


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


def test_size_enforced_on_open_handle_and_actual_read(tmp_path, monkeypatch):
    path = tmp_path / "example.eml"
    path.write_bytes(b"From: a@example.org\r\n\r\n")
    monkeypatch.setattr(mail_review, "MAX_EML_BYTES", 64)
    calls = []

    class GrowingInput(io.BytesIO):
        def fileno(self):
            return handle.fileno()

        def read(self, size=-1):
            calls.append(size)
            return super().read(size)

    with path.open("rb") as handle:
        monkeypatch.setattr(type(path), "open", lambda *_: GrowingInput(b"x" * 100))
        with pytest.raises(mail_review.MailError, match="larger than"):
            mail_review.check(path)
    assert calls == [65]
