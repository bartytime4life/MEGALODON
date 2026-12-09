"""Whether a service runs as root, with DynamicUser= read as systemd reads it."""
from __future__ import annotations

from megalodon import hardening_drift as hd
from test_hardening_drift import root  # noqa: F401
from test_hardening_paths import place


def test_dynamic_user_is_yes_or_no_as_systemd_reads_it(root):  # noqa: F811
    """systemd takes y and t as yes, a later no as no again, and ignores a value it cannot read (systemd 255)."""
    for name, lines in (("short", "DynamicUser=y\n"), ("upper", "DynamicUser=T\n"),
                        ("undone", "DynamicUser=yes\nDynamicUser=n\n"), ("kept", "DynamicUser=yes\nDynamicUser=\n"),
                        ("unread", "DynamicUser=yes\nDynamicUser=maybe\n")):
        place(root, f"/lib/systemd/system/{name}.service", f"[Service]\nEnvironment=PATH=/srv/{name}\n{lines}")
    place(root, "/lib/systemd/system/later.service", "[Service]\nDynamicUser=yes\nEnvironment=PATH=/srv/later\n")
    place(root, "/etc/systemd/system/later.service.d/10-root.conf", "[Service]\nDynamicUser=no\n")
    found = dict(hd._paths(str(root)))
    assert sorted(found[w] for w in found if ".service: " in w) == ["/srv/later", "/srv/undone"], \
        "only the services a later no runs as root again"


def test_dynamic_user_named_root_is_root(root):  # noqa: F811
    """An account of the name DynamicUser= takes that is already there is used: root is always there."""
    place(root, "/lib/systemd/system/named.service",
          "[Service]\nDynamicUser=yes\nUser=root\nEnvironment=PATH=/srv/named\n")
    place(root, "/lib/systemd/system/first.service",
          "[Service]\nUser=root\nDynamicUser=yes\nEnvironment=PATH=/srv/first\n")
    place(root, "/lib/systemd/system/root.service", "[Service]\nDynamicUser=yes\nEnvironment=PATH=/srv/root\n")
    place(root, "/lib/systemd/system/other.service",
          "[Service]\nUser=root\nDynamicUser=yes\nEnvironment=PATH=/srv/other\nUser=\n")
    found = dict(hd._paths(str(root)))
    assert sorted(found[w] for w in found if ".service: " in w) == ["/srv/first", "/srv/named", "/srv/root"], \
        "User=root, or a unit named root, runs as root; with User= emptied again the name is the unit's"
