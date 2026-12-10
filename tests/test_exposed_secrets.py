"""Exposed secrets: who can read keys, tokens and passwords, from a stand-in root. No real secret is used.

Every secret-shaped value is assembled at run time, so this file holds no literal token or key for scanners to flag.
"""
from __future__ import annotations

import base64
import json
import os

import pytest

from megalodon import response_engine as re_
from megalodon import exposed_secrets as sc
from megalodon import posix_acl as pa
from test_process_network import proc

GITHUB = "gh" + "p_" + "Zq7rT2" * 6
AWS = "AK" + "IA" + "QW3RTY7UIOPASDF2"
PASSWORD = "S3cr3t" + "Value9"


def private_key(cipher="none"):
    blob = b"openssh-key-v1\x00" + len(cipher).to_bytes(4, "big") + cipher.encode() + bytes(range(256))
    body = base64.b64encode(blob).decode()
    return ("-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + "\n".join(body[i:i + 70] for i in range(0, len(body), 70))
            + "\n-----END " + "OPENSSH PRIVATE KEY-----\n")


def put(root, path, text, mode=0o644):
    target = root / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    os.chmod(target, mode)
    return target


@pytest.fixture
def root(tmp_path):
    base = tmp_path / "root"
    gid = os.getgid()
    put(base, "/etc/passwd", f"root:x:0:0::/root:/bin/sh\nalice:x:{os.getuid()}:{gid}::/home/alice:/bin/sh\n"
                             f"bob:x:{os.getuid() + 1}:{gid + 1}::/home/bob:/bin/sh\n")
    # The test account's own group stands in for alice's private group: nobody else is in it.
    put(base, "/etc/group", f"alice:x:{gid}:\nbob:x:{gid + 1}:\n")
    for folder in ("home/alice", "var/www/html", "opt", "tmp", "proc"):
        (base / folder).mkdir(parents=True, exist_ok=True)
    for folder in [base, *base.rglob("*")]:
        if folder.is_dir():
            os.chmod(folder, 0o755)
    return base


def scan(root, **kw):
    return sc.scan(str(root), **kw)


def rules(findings):
    return sorted((f["severity"], f["rule_id"], f["subject"]) for f in findings)


def test_secrets_are_recognized_and_never_shown():
    text = (f"token = {GITHUB}\naws_access_key_id = {AWS}\n{private_key()}"
            f"url = postgres://app:{PASSWORD}@db.internal/app\n")
    found = sc.secrets_in(text)
    assert [(kind, line) for kind, _s, _f, line in found] == [
        ("private key", 3), ("AWS access key", 2), ("GitHub token", 1), ("password in a URL", len(text.splitlines()))]
    shown = " ".join(s for _k, s, _f, _l in found)
    assert GITHUB not in shown and AWS not in shown and PASSWORD not in shown
    assert "40 characters, hmac-sha256 " in shown
    assert f"password in a URL ({len(PASSWORD)} characters)" in shown, "passwords get no hash"
    assert [k for k, *_ in sc.secrets_in(private_key("aes256-ctr"))] == ["encrypted private key"]
    # Examples, placeholders and header strings in code are not secrets.
    quiet = ("PEM = '-----BEGIN " + "RSA PRIVATE KEY-----' % name + '-----END'\n"
             "db = postgres://user:password@localhost/x\nurl = https://me:${TOKEN}@host/x\n"
             "api = https://a:b3t7e9x2@example.com/\nid = " + "AK" + "IAIOSFODNN7EXAMPLE\n")
    assert sc.secrets_in(quiet) == []
    google = "key = AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
    assert [k for k, *_ in sc.secrets_in(google)] == ["Google API key"]
    assert sc.secrets_in(google, passwords=False) == [], "SDKs ship public client keys in their code"


def test_who_can_read_a_file(root):
    accounts = sc._Accounts(str(root))
    reach = sc._Reach(str(root), accounts)
    open_file = put(root, "/home/alice/notes.conf", "x", 0o644)
    assert reach.who("/home/alice/notes.conf", open_file.stat()) == "everyone"
    os.chmod(root / "home/alice", 0o700)                              # nobody else can enter the home folder
    assert sc._Reach(str(root), accounts).who("/home/alice/notes.conf", open_file.stat()) is None
    os.chmod(root / "home/alice", 0o750)
    os.chmod(open_file, 0o640)
    assert sc._Reach(str(root), accounts).who("/home/alice/notes.conf", open_file.stat()) is None, \
        "the file's group is alice's own, with nobody else in it"
    put(root, "/etc/group", f"staff:x:{os.getgid()}:bob\n")
    shared = sc._Accounts(str(root))
    assert sc._Reach(str(root), shared).who("/home/alice/notes.conf", open_file.stat()) == "accounts bob"
    put(root, "/etc/group", f"ssl-cert:x:{os.getgid()}:bob\n")
    assert sc._Reach(str(root), sc._Accounts(str(root))).who("/home/alice/notes.conf", open_file.stat()) is None, \
        "ssl-cert members are meant to read TLS keys"


# glibc's files backend reads an ID with strtoul: ASCII digits only, and at most 32 bits. A line it rejects names
# nobody, and the scan goes on with the others.
@pytest.mark.parametrize("number", ["\u00b2", "\u0664", "1" * 5000, "4294967296"],
                         ids=["superscript", "arabic-indic", "5000-digits", "past-32-bits"])
def test_an_id_glibc_cannot_read_names_nobody(root, number):
    put(root, "/etc/passwd", f"root:x:0:0::/root:/bin/sh\nodd:x:{number}:2000::/:/bin/sh\n"
                             f"also:x:3000:{number}::/:/bin/sh\nbob:x:1001:2000::/:/bin/sh\n")
    put(root, "/etc/group", f"odd:x:{number}:carol\ndeploy:x:2000:bob\n")
    accounts = sc._Accounts(str(root))
    assert accounts.names == {2000: "deploy"}
    assert accounts.people == [("root", 0, frozenset({0})), ("bob", 1001, frozenset({2000}))]


@pytest.mark.parametrize("members", ["alice, bob", "alice,\tbob", "alice,  bob,"])
def test_a_group_member_written_after_white_space_can_read(root, members):
    # glibc 2.39 drops the white space before a member's name: given `deploy:x:2000:alice, bob`, `id bob` named the
    # group and bob read a file only it could read.
    open_file = put(root, "/home/alice/notes.conf", "x", 0o640)
    os.chmod(root / "home/alice", 0o750)
    put(root, "/etc/group", f"deploy:x:{os.getgid()}:{members}\n")
    reach = sc._Reach(str(root), sc._Accounts(str(root)))
    assert reach.who("/home/alice/notes.conf", open_file.stat()) == "accounts bob"


def test_web_roots_hand_out_what_is_under_them(root):
    put(root, "/var/www/html/.env", "APP_ENV=production\n")
    put(root, "/var/www/html/wp-config.php.bak", "<?php define('DB_PASSWORD', 'x');\n")
    put(root, "/var/www/html/backup/site.sql", "INSERT INTO users VALUES (1);\n")
    put(root, "/var/www/html/.htpasswd", "admin:$apr1$abc$def\n")
    put(root, "/var/www/html/assets/app.js", f"const token = '{GITHUB}';\n")
    put(root, "/var/www/html/index.php", f"<?php $t = '{GITHUB}';\n", 0o600)   # run by the server, not handed out
    put(root, "/var/www/html/index.html", "<p>hello</p>\n")
    put(root, "/var/www/html/.git/config", "[core]\n")
    findings, gaps = scan(root, search=("/var/www",))
    assert rules(findings) == [
        ("CRITICAL", "SECRET_FILE_IN_WEB_ROOT", "file:/var/www/html/.env"),
        ("CRITICAL", "SECRET_FILE_IN_WEB_ROOT", "file:/var/www/html/backup/site.sql"),
        ("CRITICAL", "SECRET_FILE_IN_WEB_ROOT", "file:/var/www/html/wp-config.php.bak"),
        ("CRITICAL", "SECRET_IN_WEB_ROOT", "file:/var/www/html/assets/app.js"),
        ("CRITICAL", "VERSION_CONTROL_IN_WEB_ROOT", "file:/var/www/html/.git"),
        ("HIGH", "SECRET_FILE_IN_WEB_ROOT", "file:/var/www/html/.htpasswd"),
    ] and gaps == []


@pytest.mark.parametrize("name", [
    "site-backup.tar.xz", "db-dump.tar.bz2", "backup.tar.zst", "backup.tar.lzma", "backup.tar.Z", "backup.txz",
    "backup.tbz2", "backup.tbz", "backup.tz2", "backup.tlz", "backup.tzst", "backup.taz", "site.sql.zst", "site.sql.lz",
])
def test_an_archive_or_dump_tar_compresses_by_its_name_is_reported(root, name):
    # The suffixes GNU tar's -a compresses by: `tar -caf site-backup.tar.xz site` writes an xz archive.
    put(root, f"/var/www/html/{name}", "x")
    put(root, "/var/www/html/photos.tar.xz", "x")       # an archive, but not named as a backup or dump
    findings, _ = scan(root, search=("/var/www",))
    assert rules(findings) == [("CRITICAL", "SECRET_FILE_IN_WEB_ROOT", f"file:/var/www/html/{name}")]


def test_credential_files_and_keys_by_who_can_read_them(root):
    put(root, "/home/alice/.aws/credentials", f"[default]\naws_access_key_id = {AWS}\n")
    put(root, "/home/alice/.ssh/id_ed25519", private_key("aes256-ctr"))
    put(root, "/home/alice/.ssh/id_ed25519.pub", "ssh-ed25519 AAAA alice\n")
    put(root, "/etc/shadow", "root:*:19000:0:99999:7:::\n")
    put(root, "/opt/sdk/tests/data/server.key", private_key())                # a library's own test key
    findings, _ = scan(root, search=("/etc", "/home", "/opt"))
    assert rules(findings) == [
        ("CRITICAL", "CREDENTIAL_FILE_EXPOSED", "file:/etc/shadow"),
        ("CRITICAL", "CREDENTIAL_FILE_EXPOSED", "file:/home/alice/.aws/credentials"),
        ("HIGH", "PRIVATE_KEY_EXPOSED", "file:/home/alice/.ssh/id_ed25519"),
    ], "an encrypted key is one step lower; public keys and library test data are not secrets"
    # Readable only by root and the shadow group, as installed: nothing to report.
    put(root, "/etc/group", f"alice:x:{os.getgid()}:\nshadow:x:{os.getgid() + 5}:bob\n")
    os.chmod(root / "etc/shadow", 0o600)
    os.chmod(root / "home/alice", 0o700)
    assert scan(root, search=("/etc", "/home"))[0] == []


def test_tokens_in_readable_files_and_histories(root):
    put(root, "/home/alice/.bash_history", f"git push https://alice:{GITHUB}@github.com/x\n")
    put(root, "/etc/app/app.conf", f"database = postgres://app:{PASSWORD}@db.internal/app\n")
    put(root, "/opt/runtime/lib/uri.rb", f"# URI.parse('http://user:{PASSWORD}@db.internal/')\n")  # library docs
    put(root, "/tmp/private.conf", f"token = {GITHUB}\n", 0o600)                       # only its owner can read it
    findings, _ = scan(root, search=("/etc", "/home", "/opt", "/tmp"))
    assert [(f["rule_id"], f["path"], f["kind"]) for f in findings] == [
        ("SECRET_IN_EXPOSED_FILE", "/etc/app/app.conf", "password in a URL"),
        ("SECRET_IN_EXPOSED_FILE", "/home/alice/.bash_history", "GitHub token"),
    ]
    assert "a shell history" in findings[1]["detail"] and findings[1]["readable_by"] == "everyone"


def test_a_home_full_of_files_does_not_hide_the_other_folders(root, monkeypatch):
    # Searched in the listed order, the homes used the whole count before /opt and /tmp were reached.
    for n in range(120):
        put(root, f"/home/alice/photos/{n % 5}/p{n}.jpg", "")
    put(root, "/opt/app/app.conf", f"database = postgres://app:{PASSWORD}@db.internal/app\n")
    put(root, "/tmp/leak.env", f"token = {GITHUB}\n")
    monkeypatch.setattr(sc, "MAX_FILES", 60)
    findings, gaps = scan(root, search=("/etc", "/home", "/opt", "/tmp"))
    assert {f["path"] for f in findings} >= {"/opt/app/app.conf", "/tmp/leak.env"}
    assert any(g.startswith("only part of the folders") for g in gaps)


def test_command_lines(root):
    cases = {("mysql", "-uroot", "-p" + PASSWORD): ["password given with -p"],
             ("curl", "-u", "me:" + PASSWORD, "https://api.internal"): ["password given with --user"],
             ("deploy", "--token=" + GITHUB): ["value of --token", "GitHub token"],
             ("deploy", "--password", "${DEPLOY_PASSWORD}"): [],
             ("ls", "-p"): []}
    for argv, kinds in cases.items():
        assert [k for k, *_ in sc.command_line_secrets(list(argv))] == kinds, argv
    proc(root, 4242, "/usr/bin/mysql", [], cmdline=b"\0".join([b"mysql", b"-p" + PASSWORD.encode()]))
    findings, gaps = sc.scan_processes(str(root))
    assert [(f["rule_id"], f["subject"], f["program"]) for f in findings] == [
        ("SECRET_IN_COMMAND_LINE", "process:4242", "/usr/bin/mysql")] and gaps == []
    assert PASSWORD not in json.dumps(findings)
    put(root, "/proc/mounts", "proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=invisible 0 0\n")
    assert sc.scan_processes(str(root)) == ([], [
        "process command lines are hidden from other users (hidepid); they were not checked"])



PROC = "proc /proc proc rw,nosuid,nodev,noexec,relatime{} 0 0\n"
# Characters Python's splitlines() or split() takes for a line end or a field gap, which the kernel leaves as they are.
ODD = ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x1f", "\x85", "\xa0", "\u1680", "\u2007", "\u2028",
       "\u2029", "\u3000"]


@pytest.mark.parametrize(("mounts", "hidden"), [
    # Linux 5.8's hidepid mode: a process its reader could not trace is hidden (`ps` as another user sees none).
    (PROC.format(",hidepid=ptraceable"), True),
    (PROC.format(",hidepid=noaccess"), True),
    (PROC.format(",hidepid=2"), True),
    (PROC.format(",hidepid=off"), False),
    (PROC.format(""), False),
    # A proc mounted on /proc covers the one under it: the last /proc line is the one ps reads.
    (PROC.format("") + PROC.format(",hidepid=invisible"), True),
    (PROC.format(",hidepid=invisible") + PROC.format(""), False),
    (PROC.format(",hidepid=invisible") + "tmpfs /proc tmpfs rw 0 0\n", False),
    (PROC.format(",hidepid=invisible") + "tmpfs /proc/sys tmpfs rw 0 0\n", True),
    # The kernel escapes only space, tab, line feed and backslash: any other character in a source is part of it,
    # and ends neither its line nor its field.
    *[(PROC.format(",hidepid=invisible").replace("proc ", f"proc{odd}x ", 1), True) for odd in ODD],
    *[(PROC.format(",hidepid=invisible") + PROC.format("").replace("proc ", f"proc{odd}x ", 1), False) for odd in ODD],
])
def test_the_proc_that_is_read_decides_whether_command_lines_are_hidden(tmp_path, mounts, hidden):
    root = tmp_path / "root"
    proc(root, 4242, "/usr/bin/mysql", [], cmdline=b"\0".join([b"mysql", b"-p" + PASSWORD.encode()]))
    put(root, "/proc/mounts", mounts)
    findings, gaps = sc.scan_processes(str(root))
    assert (findings == [] and gaps == [
        "process command lines are hidden from other users (hidepid); they were not checked"]) is hidden
    assert len(findings) == (0 if hidden else 1)

@pytest.mark.parametrize("argv", [
    ("curl", "-s", "-ume:" + PASSWORD, "file:///dev/stdin"),
    ("curl", "-ume:" + PASSWORD, "https://api.internal:8443/v1"),
    ("curl", "-u", "me:" + PASSWORD, "https://api.internal:8443/v1"),
])
def test_a_password_given_with_curl_u_is_read_where_it_is_written(argv):
    # curl's `-uuser:pass` holds the password itself, as getopt allows; the next argument is not it.
    found = sc.command_line_secrets(list(argv))
    assert [(kind, said) for kind, said, *_ in found] == [
        ("password given with --user", f"password given with --user ({len(PASSWORD)} characters)")]


# Each as curl 8.5 reads it: it sent these passwords and tokens to a test server.
@pytest.mark.parametrize(("argv", "kind"), [
    # Switches written together, the last taking the rest of the word or else the next argument.
    (("curl", "-su", "me:" + PASSWORD, "https://api.internal/v1"), "password given with --user"),
    (("curl", "-sume:" + PASSWORD, "https://api.internal:8443/v1"), "password given with --user"),
    (("curl", "-svu", "me:" + PASSWORD, "https://api.internal/v1"), "password given with --user"),
    # The proxy's login, and the tokens and passwords curl's other options take.
    (("curl", "-U", "me:" + PASSWORD, "-x", "http://proxy.internal:3128", "https://example.org"),
     "password given with --proxy-user"),
    (("curl", "-sU", "me:" + PASSWORD, "https://example.org"), "password given with --proxy-user"),
    (("curl", "--proxy-user", "me:" + PASSWORD, "https://example.org"), "password given with --proxy-user"),
    (("curl", "--oauth2-bearer", PASSWORD, "https://api.internal"), "value of --oauth2-bearer"),
    (("curl", "--proxy-pass", PASSWORD, "--proxy-key", "k.pem", "https://example.org"), "value of --proxy-pass"),
    (("curl", "--tlspassword", PASSWORD, "--tlsuser", "me", "https://example.org"), "value of --tlspassword"),
    # curl takes a long option's name cut short while only one option starts so.
    (("curl", "--oauth2-b", PASSWORD, "https://api.internal"), "value of --oauth2-bearer"),
    (("curl", "--proxy-use", "me:" + PASSWORD, "https://example.org"), "password given with --proxy-user"),
    # A client certificate's password, after the file's name and a colon; -E written apart or attached.
    (("curl", "-E", "client.pem:" + PASSWORD, "https://api.internal"), "password given with --cert"),
    (("curl", "-sEclient.pem:" + PASSWORD, "https://api.internal"), "password given with --cert"),
    (("curl", "--cert", "client.pem:" + PASSWORD, "https://api.internal"), "password given with --cert"),
    (("curl", "--proxy-cert", "proxy.pem:" + PASSWORD, "-x", "https://proxy.internal:3128", "https://example.org"),
     "password given with --proxy-cert"),
    # Every long option that takes a value takes the next argument, even one that looks like an option.
    (("curl", "--header", "-o", "--user", "me:" + PASSWORD, "https://example.org"), "password given with --user"),
    (("curl", "--data", "-u", "--user", "me:" + PASSWORD, "https://example.org"), "password given with --user"),
    # A name in any case; an exact name before a longer one (--head, not --header); --expand- before a name.
    (("curl", "--HEADER", "-o", "--User", "me:" + PASSWORD, "https://example.org"), "password given with --user"),
    (("curl", "--head", "--user", "me:" + PASSWORD, "https://example.org"), "password given with --user"),
    (("curl", "--expand-user", "me:" + PASSWORD, "https://example.org"), "password given with --user"),
    # curl 8.16 and later also take a long option's value after `=` (tool_getparam.c).
    (("curl", "--user=me:" + PASSWORD, "https://api.internal"), "password given with --user"),
    (("curl", "--pass=" + PASSWORD, "--key", "k.pem", "https://example.org"), "value of --pass"),
    (("curl", "--proxy-user=me:" + PASSWORD, "https://example.org"), "password given with --proxy-user"),
])
def test_curl_options_are_read_as_curl_reads_them(argv, kind):
    assert [found[0] for found in sc.command_line_secrets(list(argv))] == [kind]


# Each as wget 1.21 reads it: it sent these passwords to a test server, and keeps them on its command line.
@pytest.mark.parametrize(("argv", "kind"), [
    (("wget", "--http-user=me", "--http-password=" + PASSWORD, "http://mirror.internal/f"), "value of --http-password"),
    (("wget", "--http-user", "me", "--http-password", PASSWORD, "http://mirror.internal/f"),
     "value of --http-password"),
    (("wget", "--user=me", "--http-passwd=" + PASSWORD, "http://mirror.internal/f"), "value of --http-passwd"),
    (("wget", "--proxy-user=me", "--proxy-password=" + PASSWORD, "http://mirror.internal/f"),
     "value of --proxy-password"),
    (("wget", "--ftp-user=me", "--ftp-password", PASSWORD, "ftp://mirror.internal/f"), "value of --ftp-password"),
    # getopt takes a long option's name cut short while only one option starts so.
    (("wget", "--user=me", "--passw=" + PASSWORD, "http://mirror.internal/f"), "value of --password"),
])
def test_wget_password_options_are_read(argv, kind):
    assert [found[0] for found in sc.command_line_secrets(list(argv))] == [kind]


# Each as wget 1.21.4 ran it: `-e` runs a .wgetrc command, and wget sent each password to a test server.
@pytest.mark.parametrize(("argv", "kind", "password"), [
    (("wget", "-e", "http_password=" + PASSWORD, "--user=me", "http://mirror.internal/f"),
     "password given with -e http_password", PASSWORD),
    (("wget", "-qehttp_password=" + PASSWORD, "--user=me", "http://mirror.internal/f"),
     "password given with -e http_password", PASSWORD),
    (("wget", "-qe", "http_password=" + PASSWORD, "--user=me", "http://mirror.internal/f"),
     "password given with -e http_password", PASSWORD),
    # The name in any case, its `_` and `-` left out; blanks around the name and the value dropped.
    (("wget", "--execute", "  Http-PassWord  =  " + PASSWORD + "  ", "--user=me", "http://mirror.internal/f"),
     "password given with -e Http-PassWord", PASSWORD),
    (("wget", "--exec=http_pass_word=" + PASSWORD, "--user=me", "http://mirror.internal/f"),
     "password given with -e http_pass_word", PASSWORD),
    (("wget", "-e", "--password=" + PASSWORD, "--user=me", "http://mirror.internal/f"),
     "password given with -e --password", PASSWORD),
    # The old names, and the FTP and proxy passwords.
    (("wget", "-e", "HTTPPASSWD=" + PASSWORD, "http://mirror.internal/f"),
     "password given with -e HTTPPASSWD", PASSWORD),
    (("wget", "-e", "ftp_password = " + PASSWORD, "ftp://mirror.internal/f"),
     "password given with -e ftp_password", PASSWORD),
    (("wget", "-e", "proxy_passwd=" + PASSWORD, "http://mirror.internal/f"),
     "password given with -e proxy_passwd", PASSWORD),
    # A quote is part of the value, and so is every `=` after the first.
    (("wget", "-e", 'password="' + PASSWORD + '"', "http://mirror.internal/f"),
     "password given with -e password", '"' + PASSWORD + '"'),
    (("wget", "-e", "password=a=" + PASSWORD, "http://mirror.internal/f"), "password given with -e password",
     "a=" + PASSWORD),
])
def test_wget_execute_commands_that_set_a_password_are_read(argv, kind, password):
    found = sc.command_line_findings(list(argv))
    assert [(k, said) for k, said, *_ in found] == [(kind, f"{kind} ({len(password)} characters)")]
    holder, start, end = found[0][4]
    assert argv[holder][start:end] == password


@pytest.mark.parametrize("argv", [
    # Other commands, a comment wget refuses, -O's value, and what follows `--`.
    ("wget", "-e", "http_user=me", "-e", "robots=off", "http://mirror.internal/f"),
    ("wget", "-e", "#http_password=" + PASSWORD, "http://mirror.internal/f"),
    ("wget", "-O", "-e", "http_password=" + PASSWORD),
    ("wget", "--", "-e", "password=" + PASSWORD),
])
def test_wget_execute_commands_that_set_no_password_are_not_read(argv):
    assert sc.command_line_secrets(list(argv)) == []

# Each as sshpass 1.09 reads it: it hid these passwords in its own command line, and ran the command after them.
@pytest.mark.parametrize(("argv", "argument"), [
    (("sshpass", "-p", PASSWORD, "ssh", "-p", "41235", "admin@db.internal"), 1),
    (("sshpass", "-p" + PASSWORD, "ssh", "admin@db.internal"), 1),
    # getopt takes options grouped in one word, and a value after another option's.
    (("sshpass", "-vp" + PASSWORD, "ssh", "admin@db.internal"), 1),
    (("sshpass", "-vp", PASSWORD, "ssh", "admin@db.internal"), 1),
    (("sshpass", "-P", "assword:", "-p", PASSWORD, "ssh", "admin@db.internal"), 3),
])
def test_sshpass_reads_its_password_where_its_getopt_does(argv, argument):
    found = sc.command_line_secrets(list(argv))
    assert [(kind, index) for kind, _said, _print, index in found] == [("password given with sshpass -p", argument)]


@pytest.mark.parametrize("argv", [
    # sshpass's options end at the command it runs: a -p after it is that command's, ssh's port or scp's flag.
    ("sshpass", "-f", "/root/.ssh/db.pass", "ssh", "-p", "41235", "admin@db.internal"),
    ("sshpass", "-e", "scp", "-p", "report.csv", "backup@db.internal:/srv"),
    ("sshpass", "-d", "3", "--", "ssh", "-p", "41235", "admin@db.internal"),
    # -f takes the next word as its file, whatever it looks like.
    ("sshpass", "-f", "-p", "ssh", "admin@db.internal"),
])
def test_a_p_that_sshpass_does_not_read_is_not_its_password(argv):
    assert sc.command_line_secrets(list(argv)) == []


@pytest.mark.parametrize("argv", [
    # -o takes the rest of the word: the file is `u`, and `me:...` is the URL.
    ("curl", "-sou", "me:" + PASSWORD),
    # -H takes the next argument, whatever it looks like.
    ("curl", "-H", "-ume:" + PASSWORD, "https://api.internal"),
    ("curl", "--header", "--user", "me:" + PASSWORD),
    # After `--` every argument is a URL.
    ("curl", "-s", "--", "-u", "me:" + PASSWORD),
    # --proxy is an option of its own, not --proxy-user cut short.
    ("curl", "--proxy", "proxy.internal:3128", "https://example.org"),
    # `=` gives --user-agent its value, not --user's.
    ("curl", "--user-agent=me:" + PASSWORD, "https://example.org"),
])
def test_what_curl_does_not_read_as_a_login_is_not_one(argv):
    assert sc.command_line_secrets(list(argv)) == []


# As curl 8.5 split these for a test server that asked for a client certificate with an encrypted key.
@pytest.mark.parametrize(("value", "password"), [
    ("client.pem:" + PASSWORD, PASSWORD),
    # A backslash keeps a colon in the file's name: the file is `cli:x.pem`.
    ("cli\\:x.pem:" + PASSWORD, PASSWORD),
    # The first colon left ends the name: the file is `cli`, and the rest is all password.
    ("cli:x.pem:" + PASSWORD, "x.pem:" + PASSWORD),
    ("client.pem\\\\:" + PASSWORD, PASSWORD),
])
def test_a_client_certificate_s_password_is_split_as_curl_splits_it(value, password):
    found = sc.command_line_findings(["curl", "--cert", value, "https://api.internal"])
    assert [(kind, said, where) for kind, said, _, _, where in found] == [
        ("password given with --cert", f"password given with --cert ({len(password)} characters)",
         (2, len(value) - len(password), len(value)))]


@pytest.mark.parametrize("argv", [
    # A certificate alone, with a colon kept in its name, or named by a PKCS#11 URI: no password.
    ("curl", "-E", "client.pem", "https://api.internal"),
    ("curl", "--cert", "cli\\:x.pem", "https://api.internal"),
    ("curl", "--cert", "pkcs11:token=ops;object=client", "https://api.internal"),
    ("curl", "--cert", "client.pem:", "https://api.internal"),
    # --cert-type is an option of its own.
    ("curl", "--cert-type", "PEM", "https://api.internal:8443/v1"),
])
def test_a_client_certificate_without_a_password_has_none(argv):
    assert sc.command_line_secrets(list(argv)) == []


@pytest.mark.parametrize("argv", [
    # wget's `--user=name` holds the name; its password is given with --password, if at all.
    ("wget", "--user=alice", "http://mirror.internal:8080/file"),
    ("wget", "-q", "--user=alice", "http://127.0.0.1:18080/file", "-O", "/dev/null"),
    ("curl", "-ualice", "https://api.internal:8443/v1"),
])
def test_a_user_name_alone_does_not_make_the_next_url_a_password(argv):
    assert sc.command_line_secrets(list(argv)) == []


def test_each_option_value_on_a_long_command_line_is_looked_at_once(monkeypatch):
    # A command line with thousands of options must not be read once per argument: /proc gives it whole.
    looked = []

    class Values(list):
        def __iter__(self):
            for value in super().__iter__():
                looked.append(value)
                yield value

    option_values = sc._option_values
    monkeypatch.setattr(sc, "_option_values", lambda argv, program: Values(option_values(argv, program)))
    argv = ["tool"] + [f"--password={PASSWORD}{n}" for n in range(500)]
    assert len(sc.command_line_secrets(argv)) == 500
    assert len(looked) == 500


@pytest.mark.parametrize("argv", [
    # PostgreSQL's --password (-W) takes no value: it asks for the password. What follows is another argument.
    ("/usr/lib/postgresql/16/bin/psql", "--password", "--username=app", "-h", "127.0.0.1", "appdb"),
    ("pg_dump", "--password", "inventory_production"),
    ("createdb", "--pass", "--owner=application", "reporting_db"),
    # MySQL's --password takes its value only after `=`; alone it asks, and the next argument is the database.
    ("mysql", "--password", "customer_records"),
    ("mysqldump", "--password", "--single-transaction", "warehouse"),
])
def test_a_password_option_that_asks_for_it_does_not_make_the_next_argument_one(argv):
    assert sc.command_line_secrets(list(argv)) == []


@pytest.mark.parametrize("argv", [
    # A container tool's --secret names a secret (a BuildKit id with its file or variable, or a stored secret's
    # name); the value is not the secret.
    ("docker", "build", "--secret", "id=npmrc,src=/home/u/.npmrc", "."),
    ("docker", "build", "--secret=id=aws,src=/root/.aws/credentials", "."),
    ("/usr/libexec/docker/cli-plugins/docker-buildx", "buildx", "build", "--secret", "id=npmrc,env=NPM_TOKEN", "."),
    ("podman", "run", "--secret", "db_password", "registry.internal/app"),
    ("docker", "service", "create", "--secret", "site_key", "nginx"),
    ("buildctl", "build", "--secret", "id=mysecret,src=/run/secrets/key"),
])
def test_a_container_secret_reference_is_not_a_secret(argv):
    assert sc.command_line_secrets(list(argv)) == []


@pytest.mark.parametrize("argv", [
    # After the image, the words are the container's own command: its --secret may hold a secret.
    ("docker", "run", "registry.internal/deploy", "--secret", PASSWORD),
    ("podman", "run", "--rm", "registry.internal/deploy", "deploy", "--secret", PASSWORD),
    # A container tool's --secret that is neither a BuildKit reference nor a name among its own options.
    ("docker", "run", "-e", "MODE=prod", "registry.internal/deploy", "--secret=" + PASSWORD),
])
def test_a_secret_given_to_the_container_command_is_still_found(argv):
    assert [kind for kind, *_ in sc.command_line_secrets(list(argv))] == ["value of --secret"]


def test_a_token_in_a_container_secret_reference_is_still_found():
    found = sc.command_line_secrets(["docker", "build", "--secret", "id=gh,src=" + GITHUB, "."])
    assert [kind for kind, *_ in found] == ["GitHub token"]
    assert [kind for kind, *_ in sc.command_line_secrets(["deploy", "--secret", PASSWORD])] == ["value of --secret"]


@pytest.mark.parametrize("argv", [
    ("mysql", "--password=" + PASSWORD, "customer_records"),
    ("psql", "--password=" + PASSWORD, "appdb"),
    ("deploy", "--password", PASSWORD),
])
def test_a_password_written_on_the_command_line_is_still_found(argv):
    assert [kind for kind, *_ in sc.command_line_secrets(list(argv))] == ["value of --password"]

def test_baseline_check_accept_and_no_value_in_any_report(root, tmp_path):
    manifest = tmp_path / "secrets.json"
    put(root, "/etc/app/app.conf", f"token = {GITHUB}\n")
    first = sc.baseline(manifest, root=str(root), search=("/etc",))
    assert [f["rule_id"] for f in first["findings"]] == ["SECRET_IN_EXPOSED_FILE"], "everything found is reported"
    assert oct(manifest.stat().st_mode & 0o777) == "0o600"
    for text in (json.dumps(first), manifest.read_text()):
        assert GITHUB not in text and AWS not in text and PASSWORD not in text
    assert sc.check(manifest)["findings"] == [] and sc.check(manifest)["still_present"] == 1
    # Lines added above the secret do not make it new.
    put(root, "/etc/app/app.conf", f"# comment\n# another\ntoken = {GITHUB}\n")
    assert sc.check(manifest)["findings"] == []
    put(root, "/home/alice/.aws/credentials", f"aws_access_key_id = {AWS}\n")
    report = sc.check(manifest)
    assert [f["rule_id"] for f in report["findings"]] == ["CREDENTIAL_FILE_EXPOSED"]
    assert AWS not in json.dumps(report)
    assert sc.accept(manifest)["action"] == "accept" and sc.check(manifest)["findings"] == []
    os.chmod(manifest, 0o644)
    with pytest.raises(sc.SecretsError, match="mode-600"):
        sc.check(manifest)


def test_a_file_name_that_is_not_utf8_is_baselined_checked_and_accepted(root, tmp_path):
    """A file name is bytes, and need not be UTF-8: Python reads such a name with surrogates in place of the odd bytes.
    The baseline, check, accept and the response engine must take it as any other name, not stop with an encoding
    error."""
    manifest = tmp_path / "secrets.json"
    folder = os.fsencode(root / "etc" / "app")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, b"old\xffname.conf"), "w") as stream:
        stream.write(f"token = {GITHUB}\n")
    first = sc.baseline(manifest, root=str(root), search=("/etc",))
    assert [f["path"] for f in first["findings"]] == ["/etc/app/old\udcffname.conf"]
    assert sc.check(manifest)["findings"] == [] and sc.check(manifest)["still_present"] == 1
    with open(os.path.join(folder, b"new\xfe.conf"), "w") as stream:
        stream.write(f"token = {GITHUB}\n")
    report = sc.check(manifest)
    assert [f["path"] for f in report["findings"]] == ["/etc/app/new\udcfe.conf"]
    # The response engine opens an incident for it, as for any other file.
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=re_.secret_signals(report), protected=set())
    assert len(json.loads((tmp_path / "state.json").read_text())["incidents"]) == 1
    assert sc.accept(manifest)["action"] == "accept" and sc.check(manifest)["findings"] == []


def test_findings_become_shadow_decisions_and_the_cli(root, tmp_path, capsys, monkeypatch):
    put(root, "/var/www/html/.env", "APP_ENV=production\n")
    findings, gaps = scan(root, search=("/var/www",))
    report = sc.report(findings, gaps, "check")
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=re_.secret_signals(report), protected=set())
    decisions = [json.loads(line) for line in (tmp_path / "ledger.jsonl").read_text().splitlines()]
    assert [(d["playbook"], [a["action"] for a in d["actions"]]) for d in decisions] == [
        ("secret-exposed", ["notify"])]
    from megalodon.cli import main
    real = sc.scan
    monkeypatch.setattr(sc, "scan", lambda search=sc.SEARCH, **kw: real(str(root), search=("/var/www",)))
    with pytest.raises(SystemExit) as exit_:
        main(["secrets", "scan"])
    assert exit_.value.code == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == "SECRET_FILE_IN_WEB_ROOT"


def test_a_folder_only_one_group_can_enter(root):
    from types import SimpleNamespace as Info
    # /srv/app is root:app 750; the file in it is root:root 644. Members of app read it through the other bits.
    put(root, "/etc/passwd", "root:x:0:0::/root:/bin/sh\ncarol:x:1001:1001::/home/carol:/bin/sh\n"
                             "dave:x:1002:1002::/home/dave:/bin/sh\n")
    put(root, "/etc/group", "root:x:0:\napp:x:50:carol\ncarol:x:1001:\ndave:x:1002:\n")
    reach = sc._Reach(str(root), sc._Accounts(str(root)))
    table = {"/": Info(st_mode=0o40755, st_uid=0, st_gid=0), "/srv": Info(st_mode=0o40755, st_uid=0, st_gid=0),
             "/srv/app": Info(st_mode=0o40750, st_uid=0, st_gid=50)}
    reach._stat = table.get
    secret = Info(st_mode=0o100644, st_uid=0, st_gid=0)
    assert reach.who("/srv/app/app.conf", secret) == "accounts carol", "carol can enter; dave cannot"
    table["/srv/app"] = Info(st_mode=0o40751, st_uid=0, st_gid=50)
    reach.through.clear()
    assert reach.who("/srv/app/app.conf", secret) == "everyone"


def test_a_second_token_in_a_reviewed_file_is_new(root, tmp_path):
    manifest = tmp_path / "secrets.json"
    other = "gh" + "p_" + "Mn4bV8" * 6
    put(root, "/var/www/html/app.js", f"const a = '{GITHUB}';\n")
    first = sc.baseline(manifest, root=str(root), search=("/var/www",))
    put(root, "/var/www/html/app.js", f"const a = '{GITHUB}';\nconst b = '{other}';\n")
    found = sc.check(manifest)["findings"]
    assert [(f["rule_id"], f["kind"]) for f in found] == [("SECRET_IN_WEB_ROOT", "GitHub token")]
    assert found[0]["fingerprint"] != first["findings"][0]["fingerprint"]


def test_a_folder_named_for_the_scan_that_is_not_there_is_a_gap(root, tmp_path, capsys):
    """`secrets scan --path /srv/aap` (mistyped) searched nothing and reported no finding and no gap: a clean
    result. A default folder that is not there (no /var/lib/jenkins) is still nothing to say."""
    put(root, "/srv/app/app.conf", f"token = {GITHUB}\n")
    findings, gaps = sc.scan(root, search=("/srv/aap", "/srv/app"))
    assert [f["rule_id"] for f in findings] == ["SECRET_IN_EXPOSED_FILE"]
    assert any(g.startswith("/srv/aap was not searched") for g in gaps)
    assert not any("was not searched" in g for g in sc.scan(root, search=("/etc", "/var/lib/jenkins"))[1])
    from megalodon.cli import main
    with pytest.raises(SystemExit) as exit_:
        main(["secrets", "scan", "--path", str(tmp_path / "nowhere")])
    assert exit_.value.code == 2 and "is not a folder" in capsys.readouterr().err


def test_token_fingerprints_are_scoped_and_passwords_have_no_fingerprint():
    text = f"token = {GITHUB}\nurl = postgres://app:{PASSWORD}@db.internal/app\n"
    def fingerprints(key):
        return {kind: fingerprint for kind, _shown, fingerprint, _line in
                sc.secrets_in(text, fingerprint_key=key)}
    left = fingerprints(b"a" * 32)
    right = fingerprints(b"b" * 32)
    assert left == fingerprints(b"a" * 32)
    assert len(left["GitHub token"]) == 32
    assert left["GitHub token"] != right["GitHub token"]
    assert left["password in a URL"] is None and right["password in a URL"] is None
    assert all(fingerprint is None for _, _, fingerprint, _ in
               sc.command_line_secrets(["deploy", "--password", PASSWORD]))


def test_baseline_key_is_private_stable_and_never_in_reports(root, tmp_path):
    manifest = tmp_path / "secrets.json"
    put(root, "/etc/app/app.conf", f"token = {GITHUB}\n")
    first = sc.baseline(manifest, root=str(root), search=("/etc",))
    stored = json.loads(manifest.read_text())
    key = stored["fingerprint_key"]
    assert stored["schema"] == sc.SCHEMA and len(bytes.fromhex(key)) == 32
    assert oct(manifest.stat().st_mode & 0o777) == "0o600"
    assert sc.check(manifest)["still_present"] == 1
    accepted = sc.accept(manifest)
    assert json.loads(manifest.read_text())["fingerprint_key"] == key
    assert accepted["findings"][0]["fingerprint"] == first["findings"][0]["fingerprint"]
    for result in (first, accepted, sc.check(manifest)):
        assert key not in json.dumps(result) and GITHUB not in json.dumps(result)
    manifest_before = manifest.read_bytes()
    one, _ = sc.scan(str(root), search=("/etc",))
    two, _ = sc.scan(str(root), search=("/etc",))
    assert one[0]["fingerprint"] != two[0]["fingerprint"]
    assert manifest.read_bytes() == manifest_before


def test_legacy_baseline_requires_explicit_review_before_migration(root, tmp_path):
    manifest = tmp_path / "secrets.json"
    put(root, "/etc/app/app.conf", f"token = {GITHUB}\n")
    old = dict(schema=sc.LEGACY_SCHEMA, root=str(root), search=["/etc"], accepted=["legacy-id"])
    manifest.write_text(json.dumps(old))
    os.chmod(manifest, 0o600)
    before = manifest.read_bytes()
    result = sc.check(manifest)
    assert len(result["findings"]) == 1 and result["still_present"] == 0
    assert any("legacy secrets baseline" in gap for gap in result["gaps"])
    assert manifest.read_bytes() == before
    assert sc.accept(manifest)["action"] == "accept"
    assert json.loads(manifest.read_text())["schema"] == sc.SCHEMA
    assert sc.check(manifest)["findings"] == []


@pytest.mark.parametrize("key", [None, "", "x" * 64, "ab" * 31, "ab" * 33, 7])
def test_invalid_baseline_fingerprint_key_is_refused(root, tmp_path, key):
    manifest = tmp_path / "secrets.json"
    manifest.write_text(json.dumps(dict(schema=sc.SCHEMA, root=str(root), search=["/etc"],
                                        accepted=[], fingerprint_key=key)))
    os.chmod(manifest, 0o600)
    with pytest.raises(sc.SecretsError, match="unsupported format"):
        sc.check(manifest)


def test_same_token_in_file_and_process_has_one_scan_scope(root):
    put(root, "/etc/app/app.conf", f"token = {GITHUB}\n")
    proc(root, 4242, "/usr/bin/deploy", [], cmdline=b"\0".join([b"deploy", GITHUB.encode()]))
    found, _ = sc.scan(str(root), search=("/etc",))
    fingerprints = [f["fingerprint"] for f in found if f.get("kind") == "GitHub token"]
    assert len(fingerprints) == 2 and fingerprints[0] == fingerprints[1]

# Each as libpq 16 reads it: psql and pg_dump sent these passwords to a test server.
@pytest.mark.parametrize(("argv", "password"), [
    (("psql", "host=db.internal user=app password=" + PASSWORD + " dbname=sales", "-c", "select 1"), PASSWORD),
    (("psql", "host=db.internal password = 'two words\\'s' dbname=sales"), "two words\\'s"),
    (("psql", "-d", "host=db.internal password=" + PASSWORD), PASSWORD),
    (("psql", "--dbname=host=db.internal password=" + PASSWORD), PASSWORD),
    (("psql", "-dhost=db.internal password=" + PASSWORD), PASSWORD),
    (("psql", "postgresql://app@db.internal:5432/sales?password=" + PASSWORD), PASSWORD),
    (("psql", "postgres://app@db.internal/sales?sslmode=disable&password=" + PASSWORD + "%21"), PASSWORD + "%21"),
    (("pg_dump", "host=db.internal user=app password=" + PASSWORD + " dbname=sales"), PASSWORD),
])
def test_a_password_in_a_libpq_connection_string_is_found(argv, password):
    found = sc.command_line_findings(list(argv))
    assert [kind for kind, *_ in found] == ["password in a connection string"]
    holder, start, end = found[0][4]
    assert argv[holder][start:end] == password


@pytest.mark.parametrize("argv", [
    # SQL is not a connection string: libpq reads only `keyword=value` pairs, every one of them.
    ("psql", "-c", "update accounts set password=" + PASSWORD + " where id=1", "sales"),
    ("psql", "host=db.internal password='" + PASSWORD),
    # Only PostgreSQL's tools read one.
    ("mysql", "host=db.internal password=" + PASSWORD),
])
def test_what_libpq_does_not_read_as_a_connection_string_is_not_one(argv):
    assert sc.command_line_secrets(list(argv)) == []

def set_acl(path, entries):
    """Write an access ACL as setfacl does: (tag, permissions, id) entries, sorted."""
    import struct
    raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, who) for tag, perm, who in sorted(entries))
    try:
        os.setxattr(path, "system.posix_acl_access", raw)
    except OSError as exc:
        pytest.skip(f"this filesystem takes no ACLs: {exc.strerror}")


ANY = 0xFFFFFFFF


def test_an_account_an_acl_lets_read_a_credential_file_is_named(root):
    # alice's .pgpass is 640 in her own group, which only she is in, so by its mode only she reads it. An ACL entry
    # (`setfacl -m u:bob:r`) lets bob read it too, as the kernel checks it.
    bob = os.getuid() + 1
    pgpass = put(root, "/home/alice/.pgpass", "db.internal:5432:*:app:" + PASSWORD + "\n", 0o640)
    assert [f["rule_id"] for f in scan(root, search=())[0]] == []
    set_acl(pgpass, [(pa.USER_OBJ, 6, ANY), (pa.USER, 4, bob), (pa.GROUP_OBJ, 0, ANY),
                     (pa.MASK, 4, ANY), (pa.OTHER, 0, ANY)])
    found = scan(root, search=())[0]
    assert [(f["rule_id"], f["readable_by"]) for f in found] == [("CREDENTIAL_FILE_EXPOSED", "accounts bob")]


@pytest.mark.parametrize(("mode", "acl", "groups", "readable"), [
    # Its own entry decides for an account, whatever its groups or other's allow.
    (0o644, [(0x02, 4, 7)], {50}, True),
    (0o644, [(0x02, 0, 7), (0x04, 4, ANY)], {50}, False),
    # Any group entry it matches is enough; matching one shuts it out of other's.
    (0o640, [(0x08, 4, 60)], {60}, True),
    (0o644, [(0x04, 0, ANY), (0x08, 0, 60)], {60}, False),
    # The mask, which the group bits show, cuts named and group entries.
    (0o624, [(0x02, 4, 7), (0x10, 2, ANY)], {60}, False),
    # Linux reads no ACL while the mask (the group bits) allows nothing: the mode bits decide.
    (0o604, [(0x02, 0, 7), (0x10, 0, ANY)], {60}, True),
])
def test_an_acl_is_read_as_linux_checks_it(mode, acl, groups, readable):
    from types import SimpleNamespace as Info
    entries = [(pa.USER_OBJ, 6, ANY), *acl, (pa.OTHER, mode & 7, ANY)]
    if not any(tag == pa.GROUP_OBJ for tag, _p, _i in entries):
        entries.append((pa.GROUP_OBJ, (mode >> 3) & 7, ANY))
    if any(tag in (pa.USER, pa.GROUP) for tag, _p, _i in entries) and \
            not any(tag == pa.MASK for tag, _p, _i in entries):
        entries.append((pa.MASK, (mode >> 3) & 7, ANY))
    info = Info(st_mode=0o100000 | mode, st_uid=0, st_gid=50)
    assert sc._Reach._allowed(info, 7, frozenset(groups), 0o4, sorted(entries)) is readable
