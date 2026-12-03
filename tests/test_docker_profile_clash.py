"""Two Docker daemons under different AppArmor confinement share the one profile named docker-default, so one of them
cannot stop its own containers. Daemons, labels and the kernel's setting are fed as files under a stand-in root."""
from __future__ import annotations

import pytest

from megalodon import container_watch as cw

from test_container_apparmor import apparmor, label, listed
from test_container_watch import HOST_NS, WEB, in_container, process, root  # noqa: F401  (the fixture)
from test_security_report import build, home, keep, view  # noqa: F401  (the fixture)

PACKAGE, SNAP = "/usr/bin/dockerd", "/snap/docker/3618/bin/dockerd"


def daemon(base, pid, exe, text, *, uid=0, cgroup=None, ns=HOST_NS):
    """A dockerd process: its program, account and AppArmor label (None: no label to read)."""
    process(base, pid, cgroup=cgroup or "0::/system.slice/docker.service", ns=ns, exe=exe, comm="dockerd",
            start=pid * 10)
    (base / "proc" / str(pid) / "status").write_text(f"Name:\tdockerd\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    if text is not None:
        label(base, pid, text)


def both(base):
    apparmor(base)
    daemon(base, 1200, PACKAGE, "unconfined\n")
    daemon(base, 1300, SNAP, "snap.docker.dockerd (enforce)\n", cgroup="0::/system.slice/snap.docker.dockerd.service")


def clashes(base, tmp_path, name="m.json"):
    report = cw.baseline(tmp_path / name, root=str(base), api=listed)
    return [f for f in report["findings"] if f["rule_id"] == "DOCKER_PROFILE_CLASH"], report["gaps"]


def test_a_snaps_docker_and_a_packages_share_one_profile(root, tmp_path):  # noqa: F811
    both(root)
    found, gaps = clashes(root, tmp_path)
    assert gaps == [] and len(found) == 1
    finding = found[0]
    assert (finding["severity"], finding["subject"]) == ("MEDIUM", "apparmor:docker-default")
    assert finding["profiles"] == {"1200": "unconfined", "1300": "snap.docker.dockerd"}
    assert f"{PACKAGE} (pid 1200, unconfined); {SNAP} (pid 1300, snap.docker.dockerd)" in finding["detail"]
    assert finding["evidence"]["processes"] == [dict(pid=1200, start=12000, program=PACKAGE),
                                                dict(pid=1300, start=13000, program=SNAP)]


def test_the_clash_is_reported_on_every_check_even_after_accept(root, tmp_path):  # noqa: F811
    both(root)
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=listed)
    assert [f["rule_id"] for f in cw.check(manifest, api=listed)["findings"]] == ["DOCKER_PROFILE_CLASH"]
    cw.accept(manifest, api=listed)
    assert [f["rule_id"] for f in cw.check(manifest, api=listed)["findings"]] == ["DOCKER_PROFILE_CLASH"]


@pytest.mark.parametrize("second", [
    pytest.param(None, id="one daemon"),
    pytest.param(("unconfined\n", 0, None, None), id="two daemons under the same label"),
    pytest.param(("snap.docker.dockerd (enforce)\n", 1000, None, None), id="a rootless daemon loads no profile"),
    pytest.param(("snap.docker.dockerd (enforce)\n", 0, f"0::/system.slice/docker-{WEB}.scope", None),
                 id="a daemon inside a container is the container's"),
    pytest.param(("snap.docker.dockerd (enforce)\n", 0, None, "/usr/bin/python3"),
                 id="named dockerd but running another program"),
])
def test_no_clash(root, tmp_path, second):  # noqa: F811
    apparmor(root)
    daemon(root, 1200, PACKAGE, "unconfined\n")
    if second:
        text, uid, cgroup, exe = second
        ns = in_container(WEB, 10)["ns"] if cgroup else HOST_NS
        daemon(root, 1300, exe or SNAP, text, uid=uid, cgroup=cgroup, ns=ns)
    assert clashes(root, tmp_path) == ([], [])


@pytest.mark.parametrize("enabled", ["N", None])
def test_where_the_kernel_runs_no_apparmor_there_is_no_profile_to_share(root, tmp_path, enabled):  # noqa: F811
    both(root)
    if enabled is None:
        (root / "sys/module/apparmor/parameters/enabled").unlink()
    else:
        apparmor(root, enabled)
    assert clashes(root, tmp_path) == ([], [])


def test_a_label_that_cannot_be_read_is_a_gap_not_a_clash(root, tmp_path):  # noqa: F811
    apparmor(root)
    daemon(root, 1200, PACKAGE, "unconfined\n")
    daemon(root, 1300, SNAP, None)
    found, gaps = clashes(root, tmp_path)
    assert found == [] and len(gaps) == 1 and "2 Docker daemons run" in gaps[0] and "docker-default" in gaps[0]


def test_an_unreadable_label_does_not_hide_two_that_differ(root, tmp_path):  # noqa: F811
    both(root)
    daemon(root, 1400, "/opt/docker/bin/dockerd", None)
    found, gaps = clashes(root, tmp_path)
    assert len(found) == 1 and len(gaps) == 1 and "3 Docker daemons run" in gaps[0]
    assert "/opt/docker/bin/dockerd (pid 1400, label not readable)" in found[0]["detail"]
    assert found[0]["profiles"] == {"1200": "unconfined", "1300": "snap.docker.dockerd", "1400": None}


def test_an_upgraded_daemon_still_running_its_old_program_counts(root, tmp_path):  # noqa: F811
    apparmor(root)
    daemon(root, 1200, PACKAGE + " (deleted)", "unconfined\n")
    daemon(root, 1300, SNAP, "snap.docker.dockerd (enforce)\n")
    found, _ = clashes(root, tmp_path)
    assert len(found) == 1 and f"{PACKAGE} (pid 1200, unconfined)" in found[0]["detail"]


@pytest.mark.parametrize("own, shared, expected", [
    ("snap.docker.dockerd (enforce)\n", None, "snap.docker.dockerd"),
    ("snap.docker.dockerd (complain)\n", None, "snap.docker.dockerd"),
    ("unconfined\n", None, "unconfined"),
    ("unconfined\x00", None, "unconfined"),
    (None, "snap.docker.dockerd (enforce)\n", "snap.docker.dockerd"),
    ("unconfined\n", "system_u:system_r:container_runtime_t:s0\n", "unconfined"),
    (None, None, None),
])
def test_a_label_is_read_as_docker_reads_its_own(tmp_path, own, shared, expected):
    proc = tmp_path / "proc" / "7"
    proc.mkdir(parents=True)
    label(tmp_path, 7, own or "", own=own is not None, shared=shared)
    assert cw.apparmor_label(proc) == expected


def test_the_report_offers_the_fix_and_not_accept_which_would_not_clear_it(root, tmp_path, home):  # noqa: F811
    both(root)
    found, _ = clashes(root, tmp_path)
    keep("containers", found)
    finding = view(build(), "containers")["findings"][0]
    kinds = [c["choice"] for c in finding["choices"]]
    assert "expected" not in kinds and kinds.count("fix") == 1
    fix = next(c for c in finding["choices"] if c["choice"] == "fix")
    assert fix["command"].startswith("sudo snap stop --disable docker") and "docker.service" in fix["command"]
    assert finding["meaning"] == cw.RULES["DOCKER_PROFILE_CLASH"][2]
