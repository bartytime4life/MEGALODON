"""A crontab's PATH as cron reads its setting lines (Debian's cron 3.0pl1, checked with `cron -x load`)."""
from __future__ import annotations

from megalodon import hardening_drift as hd
from test_hardening_drift import root  # noqa: F401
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
    }
    for name, line in lines.items():
        place(root, f"/etc/cron.d/{name}", line + "\n* * * * * root job\n")
    found = {where.split()[0].rsplit("/", 1)[1]: value for where, value in hd._paths(str(root))
             if where.startswith("/etc/cron.d/")}
    assert found == {
        "double": "/srv/double:/usr/bin", "single": "/srv/single:/usr/bin", "blanks": " /srv/blanks:/usr/bin",
        "carriage": "/srv/carriage:/usr/bin", "inner": '/srv/inner "x"', "empty": "",
    }, "cron's own reading of each line"
