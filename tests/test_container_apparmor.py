"""AppArmor off in a container: no profile, or one only complaining, where the kernel runs AppArmor. Labels and the
kernel's setting are fed as files under a stand-in root."""
from __future__ import annotations

import pytest

from megalodon import container_watch as cw

from test_container_watch import API, EVERYTHING, WEB, in_container, process, root  # noqa: F401  (the fixture)

OTHER = "f" * 64


def listed():
    """The API's list, with OTHER on it unnamed: these containers are all ones `docker ps` shows."""
    return API() + [dict(Id=OTHER, Names=[], Image="")]


def apparmor(base, enabled="Y"):
    path = base / "sys/module/apparmor/parameters/enabled"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(enabled + "\n")


def label(base, pid, text, *, own=True, shared=None):
    attr = base / "proc" / str(pid) / "attr"
    if own:
        (attr / "apparmor").mkdir(parents=True, exist_ok=True)
        (attr / "apparmor/current").write_text(text)
    if shared is not None:
        attr.mkdir(parents=True, exist_ok=True)
        (attr / "current").write_text(shared)


def risks(base, tmp_path, name="docker:web"):
    rows = {r["container"]: r["risks"] for r in cw.baseline(tmp_path / "m.json", root=str(base), api=listed)["containers"]}
    return rows[name]


@pytest.mark.parametrize("text, off", [("docker-default (enforce)\n", False), ("unconfined\n", True),
                                       ("docker-default (complain)\n", True), ("unconfined\x00", True),
                                       ("cri-containerd.apparmor.d (enforce)", False)])
def test_a_container_without_an_enforced_profile_is_unconfined(root, tmp_path, text, off):  # noqa: F811
    apparmor(root)
    label(root, 300, text)
    assert ("apparmor_off" in risks(root, tmp_path)) is off


def test_a_new_apparmor_off_is_reported_as_unconfined(root, tmp_path):  # noqa: F811
    apparmor(root)
    label(root, 300, "docker-default (enforce)\n")
    manifest = tmp_path / "m.json"
    cw.baseline(manifest, root=str(root), api=API)
    label(root, 300, "unconfined\n")
    (finding,) = [f for f in cw.check(manifest, api=API)["findings"] if f["rule_id"] == "CONTAINER_UNCONFINED"]
    assert finding["subject"] == "container:docker:web:apparmor_off" and finding["severity"] == "MEDIUM"
    assert finding["detail"].endswith(": apparmor off")
    assert finding["summary"] == "A container runs with seccomp or AppArmor off."


@pytest.mark.parametrize("enabled", ["N", None])
def test_where_the_kernel_runs_no_apparmor_a_label_is_not_judged(root, tmp_path, enabled):  # noqa: F811
    if enabled is not None:
        apparmor(root, enabled)
    label(root, 300, "unconfined\n", own=False, shared="system_u:system_r:spc_t:s0")    # an SELinux label
    label(root, 300, "unconfined\n")
    assert "apparmor_off" not in risks(root, tmp_path)


def test_apparmors_own_view_is_read_before_the_shared_one(root, tmp_path):  # noqa: F811
    apparmor(root)
    label(root, 300, "docker-default (enforce)\n", shared="unconfined\n")       # stacked: the shared one is not AppArmor's
    assert "apparmor_off" not in risks(root, tmp_path)
    (root / "proc/300/attr/apparmor/current").unlink()
    (root / "proc/300/attr/apparmor").rmdir()
    assert "apparmor_off" in risks(root, tmp_path / "x"), "without its own view, the shared one is AppArmor's"


def test_a_privileged_container_is_reported_once_as_privileged(root, tmp_path):  # noqa: F811
    apparmor(root)
    process(root, 800, exe="/usr/bin/app", caps=EVERYTHING, seccomp="0", **in_container(OTHER, 80))
    label(root, 800, "unconfined\n")
    assert risks(root, tmp_path, "docker:ffffffffffff") == ["privileged"]


def test_a_privileged_container_with_a_lesser_process_too_is_still_reported_once(root, tmp_path):  # noqa: F811
    """A lesser process scanned first adds apparmor_off before the container is known to be privileged: dropped
    once the whole container is seen, as for seccomp."""
    apparmor(root)
    process(root, 800, exe="/usr/bin/helper", **in_container(OTHER, 80))
    label(root, 800, "unconfined\n")
    process(root, 801, exe="/usr/bin/app", caps=EVERYTHING, **in_container(OTHER, 80))
    label(root, 801, "unconfined\n")
    assert risks(root, tmp_path, "docker:ffffffffffff") == ["privileged"]
