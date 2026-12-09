"""A crontab's PATH as cron reads its setting lines (Debian's cron 3.0pl1, checked with `cron -x load`)."""
from __future__ import annotations

import os

import pytest

from megalodon import hardening_drift as hd
from test_hardening_drift import GOOD, reviewer, root, rules  # noqa: F401
from test_hardening_paths import place


def test_a_crontab_path_is_read_as_cron_reads_it(root):  # noqa: F811
    lines = {
        "double": '"PATH"=/srv/double:/usr/bin',
        "single": "'PATH' = /srv/single:/usr/bin",
        "blanks": '\tPATH\t=\t" /srv/blanks:/usr/bin "\t',
        "carriage": "PATH=/srv/carriage:/usr/bin\r",
        "inner": 'PATH=/srv/inner "x"',
        "empty": "PATH=''",
        # cron takes none of these for a setting (it then reads the line as a job, fails, and skips the file)
        "bare": "PATH=",
        "after": 'PATH="/srv/after" # note',
        "open": 'PATH="/srv/open',
        "named": '"PATH=/srv/named"',
        "spaced": "'PATH '=/srv/spaced",
        "comment": "  # PATH=/srv/comment",
        # a form feed does not end a crontab line: this whole line sets MAILTO
        "feed": "MAILTO=root\fPATH=/srv/feed",
        # nor does a carriage return: cron keeps it in the value
        "middle": "PATH=/usr/bin\r:/srv/middle",
    }
    for name, line in lines.items():
        place(root, f"/etc/cron.d/{name}", line + "\n* * * * * root job\n")
    found = {where.split()[0].rsplit("/", 1)[1]: value for where, value in hd._paths(str(root))
             if where.startswith("/etc/cron.d/")}
    assert found == {
        "double": "/srv/double:/usr/bin", "single": "/srv/single:/usr/bin", "blanks": " /srv/blanks:/usr/bin",
        "carriage": "/srv/carriage:/usr/bin", "inner": '/srv/inner "x"', "empty": "",
        "middle": "/usr/bin\r:/srv/middle",
    }, "cron's own reading of each line"


def test_a_carriage_return_in_a_crontab_does_not_end_the_line(root, tmp_path):  # noqa: F811
    """cron -x load read this line's value as /usr/bin:/bin\\r:/srv/cronw, so /srv/cronw is on the jobs' PATH."""
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    (root / "srv/cronw").mkdir(parents=True)
    os.chmod(root / "srv/cronw", 0o777)
    (root / "etc/crontab").write_bytes(b"PATH=/usr/bin:/bin\r:/srv/cronw\n* * * * * root job\n")
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/cronw")]


# What anacron 2.3 put in the jobs' PATH for each table line (run with -t on a scratch table): only a newline ends
# the line, and the value is kept as written, a \r before the newline included.
@pytest.mark.parametrize("line, value", [
    (b"PATH=/usr/bin:/bin\r:/srv/a1", "/usr/bin:/bin\r:/srv/a1"),
    (b"PATH=/usr/bin:/bin\f:/srv/a2", "/usr/bin:/bin\f:/srv/a2"),
    (b"PATH=/usr/bin:/bin\v:/srv/a3", "/usr/bin:/bin\v:/srv/a3"),
    (b"PATH=/usr/bin:/bin\x1c:/srv/a4", "/usr/bin:/bin\x1c:/srv/a4"),
    ("PATH=/usr/bin:/bin\x85:/srv/a5".encode(), "/usr/bin:/bin\x85:/srv/a5"),
    (b"PATH=/usr/bin:/srv/a6\r", "/usr/bin:/srv/a6\r"),
    ("PATH=/usr/bin:/bin\u2028:/srv/a7".encode(), "/usr/bin:/bin\u2028:/srv/a7"),
])
def test_an_anacrontab_line_ends_at_a_newline_only(root, line, value):  # noqa: F811
    (root / "etc/anacrontab").write_bytes(line + b"\n1\t5\tcron.daily\trun-parts /etc/cron.daily\n")
    assert [v for where, v in hd._paths(str(root)) if where == "/etc/anacrontab PATH"] == [value]
