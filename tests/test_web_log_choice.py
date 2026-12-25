"""Which web access log is watched: the log of the server that is running, not the first log file that exists.

A log file outlives its server. A machine that had nginx and now runs Apache keeps both access logs, and only
Apache's is written: `respond init` used to write nginx's, the first that exists, and the engine then read an empty
file and reported nothing wrong.

A server in a container is not this host's: its process shows in the host's /proc under the same name, and it keeps
its log in the container. The machine this was found on has both: Apache serving port 80, and an nginx in a Docker
container.

Every /proc here is a made-up folder, and every log a file in the test's own folder.
"""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from megalodon import canary
from megalodon import response_engine as re_
from megalodon import security_report
from megalodon import web_review
from test_web_scan import ATTACKER, NOW, RULE, line, observed, only_web


DOCKER = "0::/system.slice/docker-" + "6a" * 32 + ".scope\n"            # cgroup v2, the systemd driver
OTHER_DOCKER = "0::/system.slice/docker-" + "7b" * 32 + ".scope\n"
SERVICE = "0::/system.slice/{}.service\n"


def processes(folder, *names, init="systemd", own=None):
    """A /proc with process 1 and one process for each of `names`: a name, or (name, its control group's text).
    `own` is the control group of the process looking (MEGALODON's)."""
    proc = folder / "proc"
    for pid, entry in enumerate((init, *names), start=1):
        name, cgroup = entry if isinstance(entry, tuple) else (entry, None)
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "comm").write_text(name + "\n")
        if cgroup is not None:
            (proc / str(pid) / "cgroup").write_text(cgroup)
    for other in ("net", "self", "sys"):
        (proc / other).mkdir()
    if own is not None:
        (proc / "self" / "cgroup").write_text(own)
    return str(proc)


@pytest.fixture
def logs(tmp_path, monkeypatch):
    """nginx's and Apache's access logs, both kept, both empty: as on a machine that changed from one to the other."""
    kept = {}
    for server in ("nginx", "apache2"):
        (tmp_path / "log" / server).mkdir(parents=True)
        kept[server] = tmp_path / "log" / server / "access.log"
        kept[server].write_text("")
    monkeypatch.setattr(web_review, "WEB_SERVERS", tuple((server, str(log)) for server, log in kept.items()))
    return kept


# ------------------------------------------------------------------ which servers are running

def test_a_server_is_running_when_a_process_has_its_name(tmp_path, logs):
    proc = processes(tmp_path, "bash", "apache2", "apache2", "sshd")
    assert web_review.running_servers(proc) == {"apache2"}
    assert web_review.running_servers(processes(tmp_path / "both", "nginx", "apache2")) == {"nginx", "apache2"}
    assert web_review.running_servers(processes(tmp_path / "none", "bash")) == frozenset()


@pytest.mark.parametrize("name", ["nginx-exporter", "apache2ctl", "xnginx", "NGINX", "nginx worker", ""])
def test_a_process_whose_name_only_resembles_a_servers_is_not_that_server(tmp_path, logs, name):
    assert web_review.running_servers(processes(tmp_path, name)) == frozenset()


def test_where_other_processes_cannot_be_seen_nothing_is_concluded(tmp_path, logs):
    assert web_review.running_servers(str(tmp_path / "no-proc")) is None, "not Linux: no /proc at all"
    # hidepid: this account sees only its own processes, and process 1 is not among them.
    hidden = tmp_path / "hidden" / "proc"
    (hidden / "4242").mkdir(parents=True)
    (hidden / "4242" / "comm").write_text("python3\n")
    assert web_review.running_servers(str(hidden)) is None
    # hidepid=1: the folder of process 1 is listed, and nothing in it can be read.
    (hidden / "1").mkdir()
    assert web_review.running_servers(str(hidden)) is None


def test_a_process_that_ended_while_being_listed_is_skipped(tmp_path, logs):
    proc = processes(tmp_path, "nginx")
    (Path(proc) / "77").mkdir()                 # listed, and its name is already gone
    assert web_review.running_servers(proc) == {"nginx"}


@pytest.mark.parametrize("cgroup", [
    DOCKER,
    "12:pids:/docker/" + "6a" * 32 + "\n",                              # cgroup v1
    "0::/machine.slice/libpod-" + "6a" * 32 + ".scope\n",               # podman
    "0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + "6a" * 32 + ".scope\n",
])
def test_a_server_in_a_container_is_not_this_hosts(tmp_path, logs, cgroup):
    # As found: Apache is the host's service, and an nginx runs in a container, with workers.
    proc = processes(tmp_path, ("apache2", SERVICE.format("apache2")), ("nginx", cgroup), ("nginx", cgroup),
                     own="0::/user.slice/user-1000.slice/session-2.scope\n")
    assert web_review.running_servers(proc) == {"apache2"}
    assert web_review.default_log(proc) == str(logs["apache2"])
    assert web_review.idle_log(str(logs["nginx"]), proc) == ("nginx", "apache2", str(logs["apache2"]))


def test_a_server_in_megalodons_own_container_is_running_here(tmp_path, logs):
    proc = processes(tmp_path, ("nginx", DOCKER), ("apache2", OTHER_DOCKER), own=DOCKER)
    assert web_review.running_servers(proc) == {"nginx"}, "the one beside it, not the one in another container"
    proc = processes(tmp_path / "host", ("nginx", SERVICE.format("nginx")), own=DOCKER)
    assert web_review.running_servers(proc) == frozenset(), "from inside a container, the host's server is elsewhere"


def test_a_server_whose_control_group_cannot_be_read_counts_as_this_hosts(tmp_path, logs):
    # Counted, so that a log is never reported idle on a guess.
    proc = processes(tmp_path, "nginx", own=SERVICE.format("megalodon-respond"))
    assert web_review.running_servers(proc) == {"nginx"}


# ------------------------------------------------------------------ the log `respond init` writes

@pytest.mark.parametrize("running, chosen", [
    (("apache2",), "apache2"),              # the machine this was found on: nginx's log is kept, Apache serves
    (("nginx",), "nginx"),
    (("nginx", "apache2"), "nginx"),        # both: nginx is usually the one in front
    ((), "nginx"),                          # neither is running now: the first kept, as before
])
def test_the_log_chosen_is_that_of_the_server_that_is_running(tmp_path, logs, running, chosen):
    assert web_review.default_log(processes(tmp_path, *running)) == str(logs[chosen])


def test_where_it_cannot_be_told_the_first_log_kept_is_chosen_as_before(tmp_path, logs):
    assert web_review.default_log(str(tmp_path / "no-proc")) == str(logs["nginx"])


def test_only_a_log_this_system_keeps_is_chosen(tmp_path, logs):
    proc = processes(tmp_path, "nginx")
    logs["nginx"].unlink()
    assert web_review.default_log(proc) == str(logs["apache2"]), "nginx runs, but keeps no log where it is looked for"
    logs["nginx"].mkdir()
    assert web_review.default_log(proc) == str(logs["apache2"]), "a folder is not a log"
    logs["apache2"].unlink()
    assert web_review.default_log(proc) == ""


def test_respond_init_writes_the_running_servers_log(tmp_path, logs, monkeypatch):
    monkeypatch.setattr(web_review, "running_servers", lambda proc="/proc": frozenset({"apache2"}))
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    assert re_.load_policy(policy).sources["web_log"] == str(logs["apache2"])
    assert f'web_log = "{logs["apache2"]}"' in policy.read_text()


def test_respond_init_writes_no_web_log_where_none_is_kept(tmp_path):
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    assert re_.load_policy(policy).sources["web_log"] == ""


# ------------------------------------------------------------------ a watched log that nothing writes

def test_a_log_whose_server_is_not_running_while_another_is_is_idle(tmp_path, logs):
    proc = processes(tmp_path, "apache2")
    assert web_review.idle_log(str(logs["nginx"]), proc) == ("nginx", "apache2", str(logs["apache2"]))
    assert web_review.idle_log(str(logs["apache2"]), proc) is None, "its own server is running"
    spelled = str(logs["nginx"]).replace("/log/", "/log/./") + "/"
    assert web_review.idle_log(spelled, proc) == ("nginx", "apache2", str(logs["apache2"])), "the same file"


def test_a_log_is_not_idle_when_no_other_server_is_running_or_it_cannot_be_told(tmp_path, logs):
    assert web_review.idle_log(str(logs["nginx"]), processes(tmp_path / "a", "bash")) is None, "a stopped server"
    assert web_review.idle_log(str(logs["nginx"]), processes(tmp_path / "b", "nginx", "apache2")) is None
    assert web_review.idle_log(str(logs["nginx"]), str(tmp_path / "no-proc")) is None
    proc = processes(tmp_path / "c", "apache2")
    logs["apache2"].unlink()
    assert web_review.idle_log(str(logs["nginx"]), proc) is None, "the running server keeps no log to point to"


def test_nothing_is_said_of_a_log_its_owner_chose(tmp_path, logs, monkeypatch):
    def unread(proc="/proc"):
        raise AssertionError("no process is looked at for a path that is no known server's log")
    monkeypatch.setattr(web_review, "running_servers", unread)
    assert web_review.idle_log(str(tmp_path / "site" / "access.log")) is None


# ------------------------------------------------------------------ the response engine says so

@pytest.fixture
def engine(tmp_path, logs):
    """A policy that watches nginx's log and nothing else, as one written while nginx was the server does."""
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    default = policy.read_text()

    def watching(log=logs["nginx"], **sources):
        policy.write_text(only_web(default, web_log=str(log), **sources))
        assert re_.load_policy(policy).sources["web_log"] == str(log)

    watching()
    return dict(policy=policy, ledger=tmp_path / "ledger.jsonl", state=tmp_path / "state.json", logs=logs,
                watching=watching)


def run(engine, root, now=NOW):
    return re_.run(policy_path=engine["policy"], ledger=engine["ledger"], state_path=engine["state"],
                   protected=set(), now=now, root=str(root))


def root_with(tmp_path, *names):
    return Path(processes(tmp_path / "root", *names)).parent


def test_the_engine_says_when_the_log_it_watches_is_of_a_server_that_is_not_running(engine, tmp_path):
    nginx, apache = engine["logs"]["nginx"], engine["logs"]["apache2"]
    result = run(engine, root_with(tmp_path, "apache2"))
    assert result["gaps"] == [
        f"web: {nginx} is the log of nginx, and no nginx is running here outside a container, while apache2 is: "
        f"requests to apache2 are not seen. If {apache} is the log it writes, set web_log to that in the response "
        "policy"]


def test_the_log_the_policy_names_is_still_the_one_read(engine, tmp_path):
    # A scan written to the log the policy names is found; one in the other log is not read for it.
    engine["logs"]["nginx"].write_text("".join(
        line(NOW - timedelta(minutes=5) + timedelta(seconds=n // 2), ATTACKER, f"/missing-{n:04d}", 404)
        for n in range(45)))
    engine["logs"]["apache2"].write_text("".join(
        line(NOW - timedelta(minutes=5) + timedelta(seconds=n // 2), "198.51.100.8", f"/missing-{n:04d}", 404)
        for n in range(45)))
    result = run(engine, root_with(tmp_path, "apache2"))
    assert [signal["entities"]["address"] for signal in observed(engine, RULE)] == [[ATTACKER]]
    assert len(result["gaps"]) == 1 and result["gaps"][0].startswith(f"web: {engine['logs']['nginx']} is the log of")


def test_the_engine_says_it_when_the_only_nginx_is_in_a_container(engine, tmp_path):
    root = Path(processes(tmp_path / "root", ("apache2", SERVICE.format("apache2")), ("nginx", DOCKER))).parent
    [gap] = run(engine, root)["gaps"]
    assert "no nginx is running here outside a container, while apache2 is" in gap


@pytest.mark.parametrize("names", [("nginx",), ("nginx", "apache2"), ("bash",)])
def test_the_engine_says_nothing_while_the_logs_own_server_runs_or_none_does(engine, tmp_path, names):
    assert run(engine, root_with(tmp_path, *names))["gaps"] == []


def test_the_engine_says_nothing_where_it_cannot_tell(engine, tmp_path):
    assert run(engine, tmp_path / "no-root")["gaps"] == []


def test_a_log_that_is_not_read_is_not_reported(engine, tmp_path):
    # No web_scan and no lure: the policy reads no web log, so no server's requests are expected to be seen.
    engine["watching"](web_scan=False)
    assert run(engine, root_with(tmp_path, "apache2"))["gaps"] == []


def test_a_log_its_owner_chose_is_not_reported(engine, tmp_path):
    own = tmp_path / "site-access.log"
    own.write_text("")
    engine["watching"](own)
    assert run(engine, root_with(tmp_path, "apache2"))["gaps"] == []


def test_an_unreadable_log_and_an_idle_one_are_both_said(engine, tmp_path):
    engine["logs"]["nginx"].unlink()
    gaps = run(engine, root_with(tmp_path, "apache2"))["gaps"]
    assert len(gaps) == 2 and all(gap.startswith("web: ") for gap in gaps)
    assert "is the log of nginx, and no nginx is running here" in gaps[1]


# ------------------------------------------------------------------ the security report says so too

def running(monkeypatch, *names):
    monkeypatch.setattr(web_review, "running_servers", lambda proc="/proc": frozenset(names))


@pytest.fixture
def reported(tmp_path, logs, monkeypatch):
    """The owner's response policy as `respond init` wrote it while nginx was the server; Apache is the server now."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    policy = tmp_path / "home/.config/megalodon/response-policy.toml"
    policy.parent.mkdir(parents=True)
    running(monkeypatch, "nginx")
    re_.write_default_policy(policy)
    assert re_.load_policy(policy).sources["web_log"] == str(logs["nginx"])
    running(monkeypatch, "apache2")
    return policy


def setup_rows():
    report = security_report.build(now=NOW, system=False)
    return {row["item"]: row for row in report["setup"]}, report


def test_the_report_says_the_engine_reads_a_log_no_running_server_writes(reported, logs):
    rows, report = setup_rows()
    assert rows["web_log"] == dict(item="web_log", ok=False, fix=None, text=(
        f"The response engine reads {logs['nginx']}: it is the log of nginx, and no nginx is running here outside a "
        f"container, while apache2 is: requests to apache2 are not seen. If {logs['apache2']} is the log apache2 "
        f"writes, set web_log to that under [response.sources] in {reported}"))
    # The policy itself is usable. No pass has run in this account, which the row says of the engine and not of the log.
    assert rows["response"]["text"].startswith("The response engine has a policy but has not run yet")
    assert f"[XX] The response engine reads {logs['nginx']}" in security_report.text(report)
    assert "requests to apache2 are not seen" in security_report.page(report)


def test_the_report_only_notes_a_wrong_log_that_nothing_reads_yet(reported, logs):
    reported.write_text(reported.read_text().replace("web_scan = true", "web_scan = false"))
    rows, report = setup_rows()
    assert rows["web_log"]["ok"] is None, "no scan is looked for and no lure names a page: nothing is unseen yet"
    assert rows["web_log"]["text"].startswith(
        f"The response policy names {logs['nginx']} as the web log, which nothing reads yet: it is the log of nginx")
    assert "are not seen" not in rows["web_log"]["text"]
    assert f"[--] The response policy names {logs['nginx']}" in security_report.text(report)


def test_a_wrong_log_read_for_a_lures_page_is_a_fault(reported, logs, tmp_path, monkeypatch):
    manifest = tmp_path / "canary.json"
    reported.write_text(reported.read_text().replace("web_scan = true", "web_scan = false")
                        .replace('canary_manifest = ""', f'canary_manifest = "{manifest}"'))
    monkeypatch.setattr(canary, "web_lures",
                        lambda path, kind="agent": {"/ops-placeholder": "/placeholder"} if kind == "plain" else {})
    assert setup_rows()[0]["web_log"]["ok"] is False

    def unreadable(path, kind="agent"):
        raise ValueError("placeholder")
    # A manifest that cannot be read names no page here: the canary check says what is wrong with it.
    monkeypatch.setattr(canary, "web_lures", unreadable)
    assert setup_rows()[0]["web_log"]["ok"] is None


@pytest.mark.parametrize("names", [("nginx",), ("nginx", "apache2"), ()])
def test_the_report_says_nothing_while_the_logs_own_server_runs_or_none_does(reported, monkeypatch, names):
    running(monkeypatch, *names)
    assert "web_log" not in setup_rows()[0]


def test_the_report_says_nothing_where_it_cannot_tell_or_of_a_log_its_owner_chose(reported, logs, tmp_path,
                                                                                 monkeypatch):
    monkeypatch.setattr(web_review, "running_servers", lambda proc="/proc": None)
    assert "web_log" not in setup_rows()[0]
    running(monkeypatch, "apache2")
    for value in ("", str(tmp_path / "site-access.log")):
        reported.write_text(re_.DEFAULT_POLICY_TEXT.replace('web_log = ""', f'web_log = "{value}"'))
        assert "web_log" not in setup_rows()[0], value


def test_without_a_usable_policy_the_response_row_speaks_and_this_one_does_not(reported):
    reported.write_text("[response]\nnot_a_setting = 1\n")
    rows, _ = setup_rows()
    assert rows["response"]["ok"] is False and "web_log" not in rows
    reported.unlink()
    rows, _ = setup_rows()
    assert rows["response"]["fix"] == "megalodon respond init" and "web_log" not in rows
