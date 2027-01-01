"""Build each firewall case for real, try to connect from two neighbours, and save the rules and what got through.

For a throwaway container only. It needs root, changes /etc/ufw, /etc/firewalld and /run there, and starts firewalld and
Docker. It refuses to run outside a container. tests/fixtures/firewall_view/README.md has the commands.

    python3 tools/firewall_lab.py --out FOLDER [--only WORDS] [--part 0/3]
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

CASES = Path(__file__).resolve().parents[1] / "tests/fixtures/firewall_view/cases.json"
HERE, NEAR = {"4": "10.9.0.1", "6": "fd00:9::1"}, {"4": ("10.9.0.5", "10.9.0.6"), "6": ("fd00:9::5", "fd00:9::6")}
WAIT = 2.0
SIX = Path("/proc/net/if_inet6").exists()          # without it only IPv4 is built and tried
FAMILY = {"4": socket.AF_INET, "6": socket.AF_INET6}


def sh(command, check=True, **options):
    return subprocess.run(command, shell=True, check=check, text=True, capture_output=True, **options)


def inside(name, command, check=True):
    return sh(shlex.join(["ip", "netns", "exec", name, "sh", "-c", command]), check)


def serve(ports):
    """Answer on the made-up computer's own addresses, each family by itself, until the process is ended."""
    for key, family in ((k, f) for k in ports for f in list(HERE)[:2 if SIX else 1]):
        kind, port = key.split(":")
        made = socket.socket(FAMILY[family], socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
        made.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == "6":
            made.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            made.bind((HERE[family], int(port)))
        except OSError:
            continue                # Docker's helper has it

        def answer(made=made, kind=kind):
            if kind == "tcp":
                made.listen(16)
                while True:
                    made.accept()[0].close()
            while True:
                data, who = made.recvfrom(64)
                made.sendto(data, who)
        threading.Thread(target=answer, daemon=True).start()
    print("ready", flush=True)
    time.sleep(600)


def connect(ports, wait=WAIT):
    """{port: {family: [addresses that got through]}}, tried at the same time."""
    found = {key: {"4": [], "6": []} for key in ports}

    def attempt(key, family, source):
        kind, port = key.split(":")
        with socket.socket(FAMILY[family], socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM) as made:
            made.settimeout(wait)
            try:
                made.bind((source, 0))
                made.connect((HERE[family], int(port)))
                if kind == "udp":
                    made.send(b"x")
                    made.recv(8)
            except OSError:
                return
            found[key][family].append(source)
    jobs = [threading.Thread(target=attempt, args=(k, f, s)) for k in ports for f in list(NEAR)[:2 if SIX else 1] for s in NEAR[f]]
    for job in jobs:
        job.start()
    for job in jobs:
        job.join()
    return {k: {f: sorted(v) for f, v in by.items()} for k, by in found.items()}


def network():
    for name in ("fw", "near"):
        sh(f"ip netns del {name}", check=False)
        sh(f"ip netns add {name}; ip -n {name} link set lo up")
        inside(name, "for n in all default; do echo 0 > /proc/sys/net/ipv6/conf/$n/disable_ipv6; done", False)
    sh("ip link add lan0 netns fw type veth peer name p0 netns near")
    for family, mask in (("4", 24), ("6", 64))[:2 if SIX else 1]:
        sh(f"ip -n fw addr add {HERE[family]}/{mask} dev lan0 {'nodad' if family == '6' else ''}")
        for near in NEAR[family]:
            sh(f"ip -n near addr add {near}/{mask} dev p0 {'nodad' if family == '6' else ''}")
    sh("ip -n fw link set lan0 up; ip -n near link set p0 up; ip -n fw route add default via 10.9.0.5")


def start(words, running):
    """Start firewalld or Docker in the made-up computer and wait for it."""
    name, _, extra = words.partition(" ")
    if name == "@firewalld":
        sh("mkdir -p /run/dbus; rm -f /run/dbus/pid; pgrep dbus-daemon || dbus-daemon --system --fork")
        running.append(subprocess.Popen(["ip", "netns", "exec", "fw", "firewalld", "--nofork"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        ready = "firewall-cmd --state"
    else:
        sh("rm -rf /var/lib/docker/* /run/docker* /run/containerd*")
        running.append(subprocess.Popen(["nsenter", "--net=/run/netns/fw", "dockerd", *extra.split()],
                                        stdout=open("/tmp/dockerd.log", "w"), stderr=subprocess.STDOUT))
        ready = "docker info"
    for _ in range(60):
        if sh(f"ip netns exec fw {ready}", check=False).returncode == 0:
            break
        time.sleep(0.5)
    else:
        raise SystemExit(f"{name} did not start")
    if name == "@docker":
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "bin").mkdir()
            shutil.copy("/bin/busybox", Path(folder, "bin/busybox"))
            sh(f"tar -C {folder} -c . | docker import -c 'CMD [\"/bin/busybox\",\"httpd\",\"-f\",\"-p\",\"80\"]' - web")


def facts():
    """What the check reads besides the rules, as it stands in the made-up computer."""
    names = ["proc/net/route", "proc/net/ipv6_route", "proc/net/fib_trie", "proc/net/if_inet6", "proc/net/dev",
             "proc/sys/net/ipv4/ip_forward"]
    return {name: inside("fw", f"cat /{name}", False).stdout for name in names} | {
        "bridges": inside("fw", "ls -d /sys/class/net/*/bridge /sys/class/net/*/brport 2>/dev/null", False).stdout}


def run(case, out):
    network()
    for name in ("ufw", "firewalld"):
        shutil.rmtree(f"/etc/{name}")
        shutil.copytree(f"/root/clean/{name}", f"/etc/{name}", symlinks=True)
    running = []
    try:
        for command in case["setup"]:
            if command.startswith("@"):
                start(command, running)
            else:
                done = inside("fw", command, False)
                if done.returncode and not SIX and ("IPv6" in done.stderr + done.stdout or "ip6" in command):
                    return print(f"{case['name']}: NOT RUN, this kernel has no IPv6", flush=True)
                if done.returncode:
                    raise SystemExit(f"{case['name']}: {command}\n{done.stdout}{done.stderr}")
        time.sleep(0.5)
        server = subprocess.Popen(["ip", "netns", "exec", "fw", sys.executable, __file__, "--serve", *case["expect"], *case.get("tried", [])],
                                  stdout=subprocess.PIPE, text=True)
        running.insert(0, server)
        server.stdout.readline()
        rules = inside("fw", "nft -j list ruleset").stdout
        reached = json.loads(sh(f"ip netns exec near {sys.executable} {__file__} --connect {' '.join([*case['expect'], *case.get('tried', [])])}").stdout)
        saved = dict(name=case["name"], reached=reached, nft=json.loads(rules), facts=facts(),
                     iptables=inside("fw", "iptables-nft-save").stdout, ip6tables=inside("fw", "ip6tables-nft-save").stdout)
    finally:
        sh("docker ps -q | xargs -r docker kill", check=False)
        for each in running:
            each.terminate()
            try:
                each.wait(15)
            except subprocess.TimeoutExpired:
                each.kill()
    slug = "-".join("".join(c if c.isalnum() else " " for c in case["name"].lower()).split())[:60]
    Path(out, slug + ".json").write_text(json.dumps(saved, separators=(",", ":"), sort_keys=True) + "\n")
    print(case["name"], {k: {f: [a[-1] for a in v] for f, v in by.items()} for k, by in reached.items()}, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out")
    parser.add_argument("--only", default="")
    parser.add_argument("--part", default="0/1", help="such as 1/3: only every third set-up, from the second")
    parser.add_argument("--serve", nargs="+")
    parser.add_argument("--connect", nargs="+")
    parser.add_argument("--wait", type=float, default=WAIT, help="seconds to wait for each answer")
    args = parser.parse_args()
    if args.serve:
        return serve(args.serve)
    if args.connect:
        return print(json.dumps(connect(args.connect, args.wait)))
    if os.geteuid() != 0 or not Path("/.dockerenv").exists():
        raise SystemExit("run this as root in a throwaway container")
    if not Path("/root/clean").exists():
        for name in ("ufw", "firewalld"):
            shutil.copytree(f"/etc/{name}", f"/root/clean/{name}", symlinks=True)
    Path(args.out).mkdir(parents=True, exist_ok=True)
    first, parts = map(int, args.part.split("/"))
    for case in json.loads(CASES.read_text())["cases"][first::parts]:
        if args.only in case["name"]:
            try:
                run(case, args.out)
            except (SystemExit, subprocess.CalledProcessError) as exc:
                print(f"{case['name']}: NOT RUN: {exc} {getattr(exc, 'stderr', '')}", flush=True)


if __name__ == "__main__":
    main()
