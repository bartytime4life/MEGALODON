"""Where an entry's lines end, as the program that reads it ends them, when persistence watch looks for signs."""
from __future__ import annotations

import pytest

from megalodon import persistence_watch as pw

SIGNED = [
    # cron ends a line at \n alone; /bin/sh then reads \x1c as part of a word, so /tmp/.x/run is run.
    ("cron", "/etc/cron.d/separator", "* * * * * root /usr/bin/true\x1c; /tmp/.x/run\n", "runs_from_temporary"),
    # bash reads its script the same way: the -c script holds both commands.
    ("shell_startup", "/etc/profile.d/separator.sh", "bash -c 'echo a\x1c; /tmp/.x/run'\n", "runs_from_temporary"),
    # systemd's read_line takes \n\r, and \n with a NUL after it, as one end of a line, so the join goes on.
    ("systemd", "/etc/systemd/system/newline-carriage.service", "[Service]\nExecStart=\\\n\r/tmp/.x/run\n",
     "runs_from_temporary"),
    ("systemd", "/etc/systemd/system/newline-nul.service", "[Service]\nExecStart=\\\n\0/tmp/.x/run\n",
     "runs_from_temporary"),
]

QUIET = [
    # cron reads the whole line as one MAILTO value; there is no job on it.
    ("cron", "/etc/cron.d/vertical-tab", "MAILTO=root\x0b* * * * * root /tmp/.x/run\n"),
    # bash passes one word to echo; nothing is run from /tmp.
    ("shell_startup", "/etc/profile.d/form-feed.sh", "echo start\f/tmp/.x/run\n"),
    # A NUL and then \n are two ends of a line for systemd: the blank line between ends the join.
    ("systemd", "/etc/systemd/system/nul-newline.service", "[Service]\nExecStart=/usr/bin/true \\\0\n/tmp/.x/run\n"),
]


@pytest.mark.parametrize("category, path, text, sign", SIGNED)
def test_a_command_is_read_whole_where_its_reader_reads_one_line(category, path, text, sign):
    assert sign in [item["sign"] for item in pw._signs(text, category, path)]


@pytest.mark.parametrize("category, path, text", QUIET)
def test_a_line_its_reader_does_not_end_runs_nothing_more(category, path, text):
    assert pw._signs(text, category, path) == []
