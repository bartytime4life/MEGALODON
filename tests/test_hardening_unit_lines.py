"""A unit file's lines as systemd reads them, when the hardening drift check reads services' PATH."""
from __future__ import annotations

from megalodon import hardening_drift as hd
from test_hardening_drift import root  # noqa: F401
from test_hardening_paths import place


def test_a_continued_line_is_read_as_systemd_reads_it(root):  # noqa: F811
    """systemd 255 joins a line ending in an odd number of backslashes to the next and passes over comment lines."""
    units = {
        "joined": "Environment=LANG=C \\\n    PATH=/srv/joined\n",
        "commented": "Environment=LANG=C \\\n# the tools first\n    ; and then the rest\n    PATH=/srv/commented\n",
        "swallowed": "Environment=PATH=/srv/swallowed\nExecStart=/usr/bin/agent \\\n    User=nobody\n",
        "end": "Environment=PATH=/srv/end \\",
        "double": "Environment=PATH=/srv/double\nExecStart=/usr/bin/agent \\\\\nUser=nobody\n",
        "spaced": "Environment=PATH=/srv/spaced\nExecStart=/usr/bin/agent \\ \nUser=nobody\n",
        "carriage": "Environment=LANG=C \\\r\n    PATH=/srv/carriage\r\n",
        "nul": "Environment=PATH=/srv/nul\nExecStart=/usr/bin/agent\0User=nobody\n",
        "formfeed": "Description=agent\fUser=nobody\nEnvironment=PATH=/srv/formfeed\n",
        "blank": "Environment=PATH=/srv/blank\nExecStart=/usr/bin/agent \\\n\nUser=nobody\n",
        "newline-carriage": "Environment=LANG=C \\\n\r    PATH=/srv/newline-carriage\n",
        "newline-nul": "Environment=LANG=C \\\n\0    PATH=/srv/newline-nul\n",
        "nul-newline": "Environment=PATH=/srv/nul-newline\nExecStart=/usr/bin/agent \\\0\nUser=nobody\n",
    }
    for name, lines in units.items():
        place(root, f"/lib/systemd/system/{name}.service", "[Service]\n" + lines)
    found = dict(hd._paths(str(root)))
    assert sorted(found[w] for w in found if ".service: " in w) == [
        "/srv/carriage", "/srv/commented", "/srv/end", "/srv/formfeed", "/srv/joined", "/srv/newline-carriage",
        "/srv/newline-nul", "/srv/swallowed"], \
        "a PATH on a continued line counts, and User= inside another setting's continued line does not"
