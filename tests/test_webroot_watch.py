"""Web-root watch: dropped scripts, hidden code and web-shell shapes in a constructed document root."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from megalodon import response_engine as re_
from megalodon import webroot_watch as ww

# Minimal, inert examples of the shapes the watch looks for. None of them is a working tool.
SHELL_CALL = '<?php system($_GET["c"]); ?>\n'
OBFUSCATED = '<?php eval(gzinflate(base64_decode("AAAA"))); ?>\n'
JSP_CALL = '<% Runtime.getRuntime().exec(request.getParameter("c")); %>\n'


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "www"
    (root / "html/wp-content/uploads/2026").mkdir(parents=True)
    (root / "html/index.php").write_text("<?php require 'wp-blog-header.php'; ?>\n")
    (root / "html/wp-blog-header.php").write_text("<?php // loads the site\n")
    (root / "html/style.css").write_text("body { color: #333; }\n")
    (root / "html/wp-content/uploads/2026/photo.jpg").write_bytes(b"\xff\xd8\xff\xe0JFIF" + b"\0" * 64)
    (root / "html/node_modules/x").mkdir(parents=True)
    (root / "html/node_modules/x/shell.php").write_text(SHELL_CALL)    # skipped folder
    return root


def rules(report):
    return sorted((f["rule_id"], Path(f["path"]).name) for f in report["findings"])


def test_dropped_scripts_hidden_code_and_web_shell_shapes(site, tmp_path):
    manifest = tmp_path / "webroot.json"
    result = ww.baseline(manifest, web_roots=[str(site)])
    assert result["files"] == 2 and result["findings"] == [] and oct(manifest.stat().st_mode & 0o777) == "0o600"
    assert ww.check(manifest)["findings"] == []
    html = site / "html"
    (html / "wp-content/uploads/2026/cache.php").write_text(SHELL_CALL)          # dropped into uploads
    (html / "wp-content/uploads/2026/logo.png").write_bytes(b"\x89PNG\r\n" + OBFUSCATED.encode())   # polyglot
    (html / "about.php").write_text("<?php echo 'about'; ?>\n")                  # an ordinary new page
    with open(html / "index.php", "a") as page:                                    # an injected backdoor
        page.write(OBFUSCATED)
    report = ww.check(manifest)
    assert rules(report) == [
        ("CODE_IN_NON_SCRIPT_FILE", "logo.png"), ("SCRIPT_IN_UPLOAD_FOLDER", "cache.php"),
        ("WEB_SCRIPT_ADDED", "about.php"), ("WEB_SCRIPT_CHANGED", "index.php"),
        ("WEB_SHELL_PATTERN", "cache.php"), ("WEB_SHELL_PATTERN", "index.php"), ("WEB_SHELL_PATTERN", "logo.png")]
    assert report["findings"][0]["severity"] == "CRITICAL" and report["findings"][0]["techniques"] == ["T1505.003"]
    patterns = {Path(f["path"]).name: f["detail"] for f in report["findings"] if f["rule_id"] == "WEB_SHELL_PATTERN"}
    assert "request input" in patterns["cache.php"] and "decoded" in patterns["logo.png"]


@pytest.mark.parametrize("where", ["end", "start"])
def test_code_added_to_a_large_image_is_found_at_either_end(site, tmp_path, where):
    manifest = tmp_path / "webroot.json"
    ww.baseline(manifest, web_roots=[str(site)])
    image = b"\xff\xd8\xff\xe0JFIF" + bytes(range(256)) * 64       # 16 KiB of picture
    code = SHELL_CALL.encode()
    photo = site / "html/wp-content/uploads/2026/holiday.jpg"
    # PHP runs code wherever it is: added to the end (`cat shell.php >> photo.jpg`) or in the image's metadata.
    photo.write_bytes(image + code if where == "end" else image[:20] + code + image[20:])
    assert ("CODE_IN_NON_SCRIPT_FILE", "holiday.jpg") in rules(ww.check(manifest))


def test_an_opener_split_between_the_two_ends_read_is_not_one(site, tmp_path):
    manifest = tmp_path / "webroot.json"
    ww.baseline(manifest, web_roots=[str(site)])
    # `<?` ends the first 4 KiB and `php` starts the last: in the file they are 4 KiB apart.
    gap = b"\0" * ww.SNIFF_BYTES
    image = b"\xff\xd8" + gap[4:] + b"<?" + gap + b"php" + gap[3:]
    (site / "html/wp-content/uploads/2026/scan.jpg").write_bytes(image)
    assert ww.check(manifest)["findings"] == []


def test_a_web_shell_already_present_is_reported_at_baseline(site, tmp_path):
    (site / "html/legacy.jsp").write_text(JSP_CALL)
    result = ww.baseline(tmp_path / "webroot.json", web_roots=[str(site)])
    assert [(f["rule_id"], Path(f["path"]).name) for f in result["findings"]] == [("WEB_SHELL_PATTERN", "legacy.jsp")]


def test_ordinary_code_stays_quiet(site, tmp_path):
    html = site / "html"
    (html / "lib.php").write_text("<?php\n$query = $_GET['q'];\necho htmlspecialchars($query);\n"
                                  "$data = base64_decode($stored);\nexec_query($db, $sql);\n")
    report = ww.baseline(tmp_path / "webroot.json", web_roots=[str(site)])
    assert report["findings"] == []


def test_accept_and_large_files(site, tmp_path, monkeypatch):
    manifest = tmp_path / "webroot.json"
    monkeypatch.setattr(ww, "MAX_HASH", 16)
    (site / "html/big.php").write_text("<?php // " + "x" * 100 + "\n")
    ww.baseline(manifest, web_roots=[str(site)])
    assert ww.check(manifest)["findings"] == [], "an unhashed file is compared by size and time, not re-reported"
    (site / "html/new.php").write_text("<?php\n")
    assert rules(ww.check(manifest)) == [("WEB_SCRIPT_ADDED", "new.php")]
    ww.accept(manifest)
    assert ww.check(manifest)["findings"] == []
    with pytest.raises(ww.WebrootError, match="use accept"):
        ww.baseline(manifest, web_roots=[str(site)])
    os.chmod(manifest, 0o644)
    with pytest.raises(ww.WebrootError, match="mode-600"):
        ww.check(manifest)


def test_server_settings_that_decide_what_runs_are_recorded_as_scripts(site, tmp_path):
    html = site / "html"
    (html / ".htaccess").write_text("RewriteEngine On\n")
    manifest = tmp_path / "webroot.json"
    assert ww.baseline(manifest, web_roots=[str(site)])["files"] == 3, "an existing .htaccess is recorded"
    uploads = html / "wp-content/uploads/2026"
    (uploads / ".htaccess").write_text("AddType application/x-httpd-php .jpg\n")      # makes uploaded images run
    (html / ".user.ini").write_text("auto_prepend_file=/tmp/.x.php\n")               # runs before every page
    (html / ".htaccess").write_text("RewriteEngine On\nphp_value auto_prepend_file /tmp/.x.php\n")
    (html / ".htaccess.bak").write_text("RewriteEngine On\n")                       # the server reads neither
    (html / "notes.user.ini.txt").write_text("auto_prepend_file=/tmp/.x.php\n")
    assert rules(ww.check(manifest)) == [
        ("SCRIPT_IN_UPLOAD_FOLDER", ".htaccess"), ("WEB_SCRIPT_ADDED", ".user.ini"),
        ("WEB_SCRIPT_CHANGED", ".htaccess")]


def test_no_web_root_is_a_gap(tmp_path):
    report = ww.baseline(tmp_path / "webroot.json", web_roots=[str(tmp_path / "absent")])
    assert report["files"] == 0 and report["gaps"] == [f"{tmp_path / 'absent'} was not searched: no folder is there"]


def test_a_named_root_that_is_not_there_is_a_gap_beside_one_that_is(site, tmp_path, capsys):
    """A mistyped --root beside a real one was dropped without a word, and a root the baseline kept that is gone
    since was too: the rest alone read as all of it, unchanged."""
    manifest = tmp_path / "webroot.json"
    report = ww.baseline(manifest, web_roots=[str(site), str(tmp_path / "wwww")])
    assert report["roots"] == [str(site)] and report["gaps"] == [f"{tmp_path / 'wwww'} was not searched: no folder is there"]
    other = tmp_path / "other"
    other.mkdir()
    ww.accept(manifest, web_roots=[str(site), str(other)])
    other.rmdir()
    assert ww.check(manifest)["gaps"] == [f"{other} was not searched: no folder is there"]
    from megalodon.cli import main
    with pytest.raises(SystemExit) as exit_:
        main(["webroot", "check", "--manifest", str(manifest), "--root", str(tmp_path / "wwww")])
    assert exit_.value.code == 2 and "is not a folder here" in capsys.readouterr().err


def test_findings_reach_the_response_engine(site, tmp_path):
    manifest = tmp_path / "webroot.json"
    ww.baseline(manifest, web_roots=[str(site)])
    (site / "html/wp-content/uploads/2026/x.php").write_text(SHELL_CALL)
    signals = re_.path_signals(ww.check(manifest), "webroot", "path")
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=signals, protected=set())
    decisions = [json.loads(line) for line in (tmp_path / "ledger.jsonl").read_text().splitlines()]
    assert {d["playbook"] for d in decisions} == {"web-shell-file"}
    target = str(site / "html/wp-content/uploads/2026/x.php")
    assert any(a["action"] == "quarantine_file" and a["target"] == target for d in decisions for a in d["actions"])


def test_cli(site, tmp_path, capsys):
    from megalodon.cli import main
    manifest = tmp_path / "webroot.json"

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    assert code("webroot", "baseline", "--manifest", str(manifest), "--root", str(site)) == 0
    assert code("webroot", "check", "--manifest", str(manifest)) == 0
    (site / "html/x.php").write_text(SHELL_CALL)
    capsys.readouterr()
    assert code("webroot", "check", "--manifest", str(manifest)) == 1
    assert {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]} == {
        "WEB_SCRIPT_ADDED", "WEB_SHELL_PATTERN"}


def test_a_script_replaced_by_a_link_and_new_links_are_reported(site, tmp_path):
    manifest = tmp_path / "webroot.json"
    ww.baseline(manifest, web_roots=[str(site)])
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "kit").mkdir(parents=True)
    (elsewhere / "shell.php").write_text(SHELL_CALL)
    html = site / "html"
    (html / "index.php").unlink()
    os.symlink(elsewhere / "shell.php", html / "index.php")          # the served page now runs the dropped file
    os.symlink(elsewhere / "kit", html / "kit")                      # a linked folder: recorded, not followed
    report = ww.check(manifest)
    assert rules(report) == [("WEB_LINK_ADDED", "kit"), ("WEB_SCRIPT_REPLACED_BY_LINK", "index.php"),
                             ("WEB_SHELL_PATTERN", "index.php")]
    assert report["removed"] == [] and report["gaps"] == [
        "1 link to folders was recorded but not followed; its contents are not checked"]
    ww.accept(manifest)
    assert ww.check(manifest)["findings"] == []
    (elsewhere / "shell.php").write_text(OBFUSCATED)                 # the link's target changes
    assert rules(ww.check(manifest)) == [("WEB_LINK_CHANGED", "index.php"), ("WEB_SHELL_PATTERN", "index.php")]


def test_code_past_the_searched_part_is_a_gap_not_a_clean_file(site, tmp_path):
    # ARTEX #1605: a part that was not read must not read like a clean one.
    padded = site / "html/padded.php"
    padded.write_text("<?php /*" + "a" * ww.MAX_PATTERN_READ + "*/ " + SHELL_CALL[6:])
    entry = ww.examine(str(padded))
    assert entry["indicators"] == [] and entry["indicators_unread_bytes"] > 0
    assert "indicators_unread_bytes" not in ww.examine(str(site / "html/index.php"))
    gaps = ww.snapshot([str(site)])["gaps"]
    assert "1 file was checked for code patterns only in its first 2 MiB; the rest was hashed but not searched" in gaps
