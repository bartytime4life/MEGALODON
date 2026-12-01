"""Containers named from Docker's own record when the API does not list them: two Docker installs side by side
(one from the distribution, one from a snap) share one socket path, so the containers of the other are unknown to
the API that answers. Records are fed as files under a stand-in root."""
from __future__ import annotations

import json

import pytest

from megalodon import container_watch as cw

from test_container_watch import API, WEB, in_container, process, root  # noqa: F401  (the fixture)
from test_container_escape_watch import Trace, host, record  # noqa: F401  (the fixture)

GVM = "1a4ef0257ca656063d44390c7e09cf6c46b39e81df68e42c6cbd121447b82003"
APT, SNAP = "var/lib/docker/containers", "var/snap/docker/common/var-lib-docker/containers"


def write_record(base, folder, ident, *, name="/greenbone-gvmd-1", image="registry.community.greenbone.net/gvmd:stable",
                 **changes):
    path = base / folder / ident / "config.v2.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"ID": ident, "Name": name, "Config": {"Image": image}, "State": {}, **changes}))
    return path


def listed(base, manifest):
    return {row["container"]: row["image"] for row in cw.baseline(manifest, root=str(base), api=API)["containers"]}


@pytest.mark.parametrize("folder, install", [(APT, "system"), (SNAP, "snap")])
def test_a_container_the_api_does_not_list_is_named_from_its_record(root, tmp_path, folder, install):  # noqa: F811
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    assert listed(root, tmp_path / "before.json")["docker:1a4ef0257ca6"] == ""
    write_record(root, folder, GVM)
    assert listed(root, tmp_path / "after.json") == {
        "docker:web": "nginx:1.27", f"docker:greenbone-gvmd-1@{install}": "registry.community.greenbone.net/gvmd:stable"}


def test_what_the_api_lists_is_used_before_any_record(root, tmp_path):  # noqa: F811
    write_record(root, APT, WEB, name="/stale", image="old:1")
    assert listed(root, tmp_path / "m.json")["docker:web"] == "nginx:1.27"


@pytest.mark.parametrize("spoil", ["link", "other_id", "too_big", "not_json", "folder", "list", "odd_types"])
def test_a_record_that_cannot_be_trusted_names_nothing(root, tmp_path, monkeypatch, spoil):  # noqa: F811
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    path = root / APT / GVM / "config.v2.json"
    path.parent.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(json.dumps({"ID": GVM, "Name": "/linked", "Config": {"Image": "x"}}))
    if spoil == "link":
        path.symlink_to(elsewhere)
    elif spoil == "other_id":
        write_record(root, APT, GVM, ID="f" * 64)
    elif spoil == "too_big":
        monkeypatch.setattr(cw, "MAX_RECORD_BYTES", 64)
        write_record(root, APT, GVM)
    elif spoil == "not_json":
        path.write_text("{not json")
    elif spoil == "folder":
        path.mkdir()
    elif spoil == "list":
        path.write_text(json.dumps([GVM]))
    rows = listed(root, tmp_path / "m.json")
    if spoil == "odd_types":
        write_record(root, APT, GVM, name=["/x"], image={"a": 1})
        rows = listed(root, tmp_path / "m2.json")
        assert rows["docker:1a4ef0257ca6"] == "", "a record of the right container but odd fields names nothing"
        return
    assert rows["docker:1a4ef0257ca6"] == "" and "docker:linked" not in rows


def test_only_docker_containers_are_looked_up_in_dockers_records(root, tmp_path):  # noqa: F811
    process(root, 600, exe="/usr/bin/app", cgroup=f"0::/machine.slice/libpod-{GVM}.scope",
            ns=dict(mnt="mnt:[60]", pid="pid:[61]", net="net:[62]", user="user:[4]"))
    write_record(root, APT, GVM)
    assert "podman:1a4ef0257ca6" in listed(root, tmp_path / "m.json")


def test_a_found_record_is_kept_and_a_missing_one_is_looked_for_again(tmp_path):
    names = {}
    assert cw.name_of(names, str(tmp_path), GVM) == ("", "") and names == {}
    write_record(tmp_path, SNAP, GVM, name="/later")
    assert cw.name_of(names, str(tmp_path), GVM) == ("later", "registry.community.greenbone.net/gvmd:stable")
    (tmp_path / SNAP / GVM / "config.v2.json").unlink()
    assert cw.name_of(names, str(tmp_path), GVM)[0] == "later", "read once per watch"
    assert cw.name_of({}, str(tmp_path), "../" + GVM[3:]) == ("", ""), "only a container id makes a path"


def test_an_escape_from_a_container_started_after_the_watch_names_it(host):  # noqa: F811
    found = []
    w = cw.EscapeWatch(found.append, Trace(), root=str(host), api=None)
    cid = "c" * 64
    write_record(host, APT, cid, name="/scanner", image="greenbone/openvas:stable")
    w.handle(record("/usr/bin/cat"))
    assert "(scanner, greenbone/openvas:stable)" in found[0]["detail"]


def test_two_daemons_containers_of_the_same_name_stay_apart(root, tmp_path):  # noqa: F811
    """Docker names are unique within one daemon only: another daemon's `web`, named from its record, is its own
    container, reported and judged, not merged into the API's `web`."""
    other = "e" * 64
    manifest = tmp_path / "m.json"
    cw.baseline(manifest, root=str(root), api=API)
    process(root, 700, exe="/usr/sbin/nginx", seccomp="0", **in_container(other, 70))
    write_record(root, APT, other, name="/web", image="nginx:other")
    report = cw.check(manifest, api=API)
    assert report["added"] == ["docker:web@system"]
    assert ("CONTAINER_UNCONFINED", "container:docker:web@system:seccomp_off") in \
        [(f["rule_id"], f["subject"]) for f in report["findings"]]
    rows = {r["container"]: r["image"] for r in cw.baseline(tmp_path / "m2.json", root=str(root), api=API)["containers"]}
    assert rows == {"docker:web": "nginx:1.27", "docker:web@system": "nginx:other"}


def test_two_records_of_the_same_name_keep_their_installs(root, tmp_path):  # noqa: F811
    one, two = "1" * 64, "2" * 64
    for pid, ident in ((710, one), (711, two)):
        process(root, pid, exe="/usr/bin/app", **in_container(ident, pid))
        write_record(root, APT if ident == one else SNAP, ident, name="/app", image=f"app:{ident[0]}")
    rows = listed(root, tmp_path / "m.json")
    assert {k: v for k, v in rows.items() if k.startswith("docker:app")} == {
        "docker:app@system": "app:1", "docker:app@snap": "app:2"}


def test_a_record_named_container_keeps_its_key_when_its_namesake_stops(root, tmp_path):  # noqa: F811
    """Its key must not depend on which other containers run: when the API's `web` stops, the other daemon's `web`
    is still judged against its own baseline, not the stopped one's."""
    import shutil
    other = "e" * 64
    (root / "proc/300/status").write_text("Name:\tx\nCapEff:\t00000000a80425fb\nSeccomp:\t0\n")   # API web: unconfined
    process(root, 700, exe="/usr/sbin/nginx", **in_container(other, 70))                          # record web: confined
    write_record(root, APT, other, name="/web", image="nginx:other")
    manifest = tmp_path / "m.json"
    cw.baseline(manifest, root=str(root), api=API)
    shutil.rmtree(root / "proc/300")                                                              # API web stops
    (root / "proc/700/status").write_text("Name:\tx\nCapEff:\t00000000a80425fb\nSeccomp:\t0\n")   # record web unconfined
    report = cw.check(manifest, api=API)
    assert ("CONTAINER_UNCONFINED", "container:docker:web@system:seccomp_off") in \
        [(f["rule_id"], f["subject"]) for f in report["findings"]], report["findings"]
