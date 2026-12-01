"""A container running with the host's root that the Docker API answering its socket does not list: one `docker ps`
does not show. Processes are fed as files under a stand-in root, and the API as a stand-in or a real socket."""
from __future__ import annotations

import json
import socket
import threading

import pytest

from megalodon import container_watch as cw

from test_container_records import APT, GVM, write_record
from test_container_watch import API, HOST_NS, WEB, in_container, process, root, rules  # noqa: F401  (the fixture)

UNLISTED = ("CONTAINER_UNLISTED", "container:docker:1a4ef0257ca6:not_listed")


def risks(base, tmp_path, api=API, name="docker:1a4ef0257ca6"):
    return cw.snapshot(root=str(base), api=api, settle=lambda: None)["containers"][name]["risks"]


def test_a_container_the_answering_api_does_not_list_is_reported_once(root, tmp_path):  # noqa: F811
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    report = cw.check(manifest, api=API)
    assert rules(report) == [UNLISTED]
    (finding,) = report["findings"]
    assert finding["severity"] == "MEDIUM" and finding["detail"] == "docker:1a4ef0257ca6: not listed"
    assert "docker ps does not show it" in finding["summary"]
    cw.accept(manifest, api=API)
    assert cw.check(manifest, api=API)["findings"] == []


def test_listed_and_rootless_containers_are_not(root, tmp_path):  # noqa: F811
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    assert risks(root, tmp_path, api=lambda: API() + [dict(Id=GVM, Names=["/gvmd"], Image="")], name="docker:gvmd") == []
    # Its own user namespace: a rootless container, its user's own daemon's, which the system socket cannot see.
    (root / "proc/400/ns/user").unlink()
    (root / "proc/400/ns/user").symlink_to("user:[44]")
    assert risks(root, tmp_path) == []


@pytest.mark.parametrize("answer", [None, {"message": "page not found"}, "nonsense"])
def test_no_list_from_the_api_judges_nothing(root, tmp_path, answer):  # noqa: F811
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    assert risks(root, tmp_path, api=lambda: answer) == []


def test_no_socket_at_all_judges_nothing(root, tmp_path):  # noqa: F811
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    assert risks(root, tmp_path, api=None) == []


def test_other_runtimes_are_not_judged(root, tmp_path):  # noqa: F811
    process(root, 400, exe="/usr/bin/agent", cgroup=f"0::/kubepods.slice/cri-containerd-{GVM}.scope",
            ns=dict(mnt="mnt:[40]", pid="pid:[41]", net="net:[42]", user=HOST_NS["user"]))
    assert risks(root, tmp_path, name="containerd:1a4ef0257ca6") == []


def test_a_container_started_after_the_first_answer_is_listed_when_asked_again(root, tmp_path):  # noqa: F811
    asked = []
    # Asked again only when a container is missing.
    assert risks(root, tmp_path, name="docker:web", api=lambda: (asked.append(1), API())[1]) == [] and asked == [1]
    asked.clear()
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))

    def api():
        asked.append(1)
        return API() + ([dict(Id=GVM, Names=["/gvmd"], Image="")] if len(asked) > 1 else [])
    assert risks(root, tmp_path, api=api, name="docker:1a4ef0257ca6") == [] and len(asked) == 2


@pytest.mark.parametrize("second", [None, {"message": "page not found"}, "nonsense"])
def test_no_list_the_second_time_reports_nothing(root, tmp_path, second):  # noqa: F811
    """Absence is reported only when Docker's list says so twice: a second request that fails confirms nothing."""
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    answers = [API(), second]
    assert risks(root, tmp_path, api=lambda: answers.pop(0)) == [] and answers == []


def test_one_named_from_its_record_is_reported_too(root, tmp_path):  # noqa: F811
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    write_record(root, APT, GVM)
    assert risks(root, tmp_path, name="docker:greenbone-gvmd-1@system") == ["not_listed"]


def test_privileged_does_not_hide_it(root, tmp_path):  # noqa: F811
    process(root, 400, exe="/usr/sbin/gvmd", caps=(1 << 41) - 1, **in_container(GVM, 40))
    assert risks(root, tmp_path) == ["not_listed", "privileged"]


def serve(path, body, times):
    """A socket at ``path`` answering ``times`` requests with ``body``; the requests it was sent."""
    path.parent.mkdir(parents=True, exist_ok=True)
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen(times)
    server.settimeout(5)
    asked = []

    def answer():
        for _ in range(times):
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                asked.append(conn.recv(4096))
                conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + json.dumps(body).encode())
    thread = threading.Thread(target=answer)
    thread.start()
    return server, thread, asked


@pytest.mark.parametrize("where, judged", [("run/docker.sock", True), ("var/run/docker.sock", True),
                                           ("run/podman/podman.sock", False)])
def test_only_dockers_own_socket_is_judged_by(root, tmp_path, where, judged):  # noqa: F811
    process(root, 400, exe="/usr/sbin/gvmd", **in_container(GVM, 40))
    server, thread, asked = serve(root / where, [dict(Id=WEB, Names=["/web"], Image="nginx:1.27")], 2)
    try:
        state = cw.snapshot(root=str(root))
    finally:
        server.close()
        thread.join(10)
    assert state["containers"]["docker:1a4ef0257ca6"]["risks"] == (["not_listed"] if judged else [])
    assert state["containers"]["docker:web"]["risks"] == []
    # Docker's socket was asked twice (the second time for the missing one); podman's once, for names only.
    assert len(asked) == (2 if judged else 1) and all(a.startswith(b"GET /containers/json ") for a in asked)
