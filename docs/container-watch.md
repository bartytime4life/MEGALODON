# Container watch

A container shares the host's kernel. Several settings make it root on the
machine in all but name:
- running privileged;
- having the container runtime's socket mounted;
- having the host's root folder mounted;
- sharing the host's process table;
- holding a capability such as `SYS_ADMIN`.

From there, leaving the container takes one command (ATT&CK T1611, T1610).
`megalodon containers` records the running containers and the host's container
exposures, and reports what gets riskier.

```bash
sudo megalodon containers baseline
```

```bash
sudo megalodon containers check
```

```bash
sudo megalodon containers accept
```

* **`baseline`** records the following in
  `~/.config/megalodon/containers.json` (mode 600):
  - every running container, with what it shares with the host;
  - the kernel hooks that escapes overwrite;
  - the members of root-equivalent groups: those listed in `/etc/group`,
    and the accounts whose own (primary) group in `/etc/passwd` is one of
    them, which have its access without being listed. These are read as
    glibc gives an account its groups at login. A group's ID is the one
    the first line with its name gives. An account listed in any line
    with that ID is a member, whatever that line's name, even a line
    starting with `#`, because login reads every line by its ID. IDs are
    read as numbers (`0999` and `+999` are 999), white space before a
    line or a member is dropped, and a carriage return is part of a name;
  - who else can write a runtime socket, which is all it takes to control
    the runtime (see [who controls the runtime](#who-controls-the-runtime)).

  An escape, an open runtime API or socket, or a hook that already runs a
  program from outside the system folders is reported at once.
* **`check`** reports what got riskier, most severe first. It exits 1 on
  findings and 2 on an error. New containers are listed under `added` and
  stopped ones under `removed`. A new container is a finding only when it
  shares something risky.
* **`accept`** records the current containers after review, for example after
  deploying a monitoring agent that is meant to see the host.

With `--alert`, findings also go to the
[off-machine alerts](off-machine-alerts.md). The [scheduler](scheduling.md)
runs the check every 15 minutes as root, and the
[response engine](response-engine.md) reads it on every pass.

## How containers are found

Containers are found from their processes' control groups, so every runtime
is covered:
- Docker;
- Podman;
- containerd and Kubernetes;
- CRI-O;
- LXC;
- systemd-nspawn.

Each process's namespaces, capabilities, seccomp mode, AppArmor profile and
mount table are read from `/proc` and compared with the host's own, which are
those of process 1. The AppArmor profile is judged only where the kernel runs
AppArmor (`/sys/module/apparmor/parameters/enabled` is `Y`), from AppArmor's own
view `attr/apparmor/current` where several security modules are stacked, or
`attr/current` otherwise. A process with no profile (`unconfined`), or one only
complaining (it logs and blocks nothing), has AppArmor off. Docker confines
each container with `docker-default` where AppArmor runs, so this is a container
that left it off, as with `--security-opt apparmor=unconfined`. A privileged
container, which runs without either, is reported as privileged instead. A host mount is recognized by its device and its path within that
filesystem, so a bind mount is seen whatever path it is mounted at inside the
container, including on a Btrfs subvolume root mounted from `/@`. A mount
point holding a carriage return, form feed or other character that is not a
newline is read whole, as the kernel writes it.

A process in a container's control group that runs in the host's mount
namespace is an escape. There are two exceptions:
- **runtime helpers,** but only when the process runs the installed `runc`,
  `crun`, `conmon`, containerd shim, `systemd-nspawn` or similar file (the same
  file, by inode). Process names are the process's own to set, so they are not
  trusted;
- **processes gone a second later,** such as runc's own init step, which runs
  from an in-memory copy for a few milliseconds. Everything else is looked at
  again after a second and reported if it is still there, with the same start
  time.

When the Docker (or Podman) socket can be read, container names and images
are asked of it with a read-only `GET /containers/json`. A Docker container that
socket does not list is named from Docker's own record of it,
`config.v2.json`, in `/var/lib/docker/containers` or, for Docker from a snap,
`/var/snap/docker/common/var-lib-docker/containers`. This matters where two Docker
installs run side by side: they share the socket path `/run/docker.sock`, which
only one of them answers, so the other's containers are unknown to `docker ps`
and to that request. The record is read only, as a regular file (not a link),
up to 1 MiB, and only when it names the same container. Names are unique within
one daemon only, so a container named from its record is keyed with the install
it belongs to as well: `docker:name@system` for `/var/lib/docker`,
`docker:name@snap` for the snap. A container the API listed keeps `docker:name`.
A key never depends on which other containers run, so one container is never
judged against another's baseline when its namesake starts or stops. Otherwise
containers are named by their ID. Nothing is started, stopped, entered or changed.

A Docker container that runs with the host's root but that Docker's own API,
answering on `/run/docker.sock` or `/var/run/docker.sock`, does not list is
also reported as not listed: `docker ps` does not show it. That is how a second
Docker install's containers look, and also how a container started straight
through containerd or runc looks, out of sight of `docker ps`. Before it is
reported, the API is asked again, so a container started between the two looks
is not, and a second request that fails reports nothing. Nothing is judged when no Docker socket answers, or when only Podman's
does. A rootless container, in its own user namespace, belongs to its user's own
daemon, which the system socket cannot see by design, so it is not judged.

Naming a container that was named by its ID before changes its key: a baseline
taken before reports it as gone, and as added under its new key. The same happens
when the socket passes from one install to the other, after a restart for example,
since a container the API listed and one named from its record are keyed
differently. Run `containers baseline` again, or `containers accept`, once you have
checked them.

### Two Docker daemons and one AppArmor profile

Where the kernel runs AppArmor, each Docker daemon loads a profile named
`docker-default` for its containers. That profile lets only the daemon's own
AppArmor label (`unconfined` for Docker from a package, `snap.docker.dockerd`
for Docker from a snap) stop the containers. A daemon finds the profile
already loaded and keeps it, so two daemons under different labels share
whichever loaded first, at boot the one that started first. The other daemon's
`docker stop` is refused (`permission denied`; the kernel log shows
`apparmor="DENIED" operation="signal"`), and so is its restart or shutdown of
those containers.

`check` reports this on every run, accepted or not, as `DOCKER_PROFILE_CLASH`,
when root runs two or more `dockerd` processes on the host (in no
container's control group) whose labels differ. A daemon is a process named
`dockerd` that runs a program named `dockerd`. Its label is read as Docker
reads its own, up to the first space, so the mode (` (enforce)`) is not part
of it. A rootless daemon runs as its account and loads no profile, so it is
not counted. Where a daemon's label cannot be read, the check says so as a
gap.

The fix is to keep one Docker: move your containers to the one you keep, then
stop and disable the other (`sudo snap stop --disable docker`, or
`sudo systemctl disable --now docker.service docker.socket`). Until then, root can
still stop such a container's process directly (`sudo kill PID`): a root
shell runs unconfined, which the profile does not refuse.

## Escapes as they start: `containers watch`

```bash
sudo megalodon containers watch
```

`check` looks every 15 minutes, and an escape that is over within a second,
such as one command run in the host's namespace, is gone by then. `watch`
loads two small eBPF programs, the [exec trace](credential-watch.md#naming-readers-gone-at-once-watch---trace-execs),
and reports each program the kernel starts in the host's mount namespace
from a container's control group, as `CONTAINER_ESCAPE` (CRITICAL), one JSON
line each, however soon it exits. On this machine, a throwaway runc
container sharing the host's process table, with `SYS_ADMIN`, joined the
host's mount namespace and ran `/usr/bin/true` there. `check` missed it,
since it was gone within a second; `watch` reported it.

* **How.** At each exec, the kernel records the new program's mount
  namespace, its executable's device and inode, and its control groups'
  path names: the unified hierarchy's and the memory controller's, which
  holds containers on cgroup v1. Containers are named from those paths as
  `check` names them. The host's mount namespace is process 1's, or the
  watch's own where process 1's cannot be read.
* **Runtimes are told apart by their files, not their names.** An installed
  runtime helper (`runc`, `crun`, `conmon`, a containerd shim and the
  others `check` knows) is not an escape, by device and inode. Nor is the
  step where runc runs itself again to set a container up: an exec whose
  parent runs the installed runc, of a sealed copy with the same inode
  number, or, before runc 1.2, of its deleted in-memory copy
  (`runc_cloned`). With cgroup v2, `runc exec` starts that step inside the
  container's control group already. Anything else a runtime starts in the
  host's namespace is an escape: `nsenter` run by `docker exec` is too. The
  helper files are read again before an escape is reported, so an upgraded
  runtime is still known. A parent's program is the one the trace last saw it
  run, its own exec or its parent's at its fork, so a reused process ID does
  not keep runc's identity. Only a parent the trace never saw is read from
  `/proc`.
* **Once an hour.** The same program from the same container is reported
  once an hour; the statistics printed when the watch stops count the rest.
* **Records the kernel had no room for.** If programs start faster than the
  watch reads, the kernel drops records, and an escape among them is not
  reported. The programs count them: each time the count rises, the watch
  says so on standard error, and its statistics show it as `dropped`.
* **Response.** With `--respond`, each finding is decided at once by the
  **container-escape** playbook, as the pass would decide it, and the same
  process is decided only once. With `--alert`, findings also go to the
  off-machine alerts.
* **What it changes.** As with the exec trace, the programs only read; they
  are removed when the watch stops. It needs root, a kernel with BTF and
  BPF ring buffers (Linux 5.8 or later), on x86-64 or arm64. Where they
  cannot be loaded, the watch says so and exits 2: `check` still runs. The
  [scheduler](scheduling.md) runs it as root, as the `container-escapes`
  job, where the kernel has what it needs.

## Who controls the runtime

Anyone who can write the Docker, containerd, Podman or CRI-O socket can start
a privileged container with the host's root mounted, so they are as good as
root. Connecting to a Unix socket needs only write permission. Besides the
`docker`, `lxd`, `incus-admin` and `microk8s` groups, the check follows the
other ways an account gets that:

* **The socket's own group,** where it is not one of those, and its group
  bits let it write. `dockerd -G users`, `"group": "users"` in
  `/etc/docker/daemon.json` and `SocketGroup=users` in `docker.socket` make
  every member of `users` root. Its members are followed as those of
  `docker` are.
* **The socket's POSIX ACL.** `setfacl -m u:alice:rw /var/run/docker.sock`,
  a widely copied way to use Docker without the docker group, leaves the
  mode's other bits at 0, yet alice controls the runtime. Each account the
  ACL names with write is recorded, and each group it names is followed as
  `docker` is. An entry the ACL's mask cuts to reading only lets nothing in.
  Linux reads an account's own entry before any group's, so an account the
  ACL names for reading only (`u:alice:r`) does not get write through a
  group. If that entry is taken away, the account is reported.

The root account and root-equivalent groups are left out: they control the
runtime already. A socket that everyone can write to is
`RUNTIME_SOCKET_WORLD_WRITABLE`'s. An account or group with no name in
`/etc/passwd` or `/etc/group` is shown by number. There, too, IDs are read as
glibc reads them: a line whose ID it rejects, such as a superscript digit
(`²`) or an ID past 32 bits, names nobody. Where a socket's ACL cannot be read
or understood, the check says so under `gaps`.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `CONTAINER_ESCAPE` | CRITICAL | A process in a container's control group runs in the host's mount namespace: it has left its container. Reported on every check, even after `accept`. |
| `ESCAPE_HOOK_SET` | CRITICAL | `core_pattern`, `modprobe`, `uevent_helper` or a cgroup `release_agent` now runs a program outside the system folders, or one the host does not have. These are the hooks that container escapes overwrite. |
| `RUNTIME_API_EXPOSED` | CRITICAL | The runtime API listens on unencrypted TCP port 2375. Reported on every check. |
| `RUNTIME_SOCKET_WORLD_WRITABLE` | CRITICAL | A Docker, containerd, Podman or CRI-O socket can be written by every account. Reported on every check. |
| `CONTAINER_PRIVILEGED` | HIGH | A container runs with every capability |
| `CONTAINER_RUNTIME_SOCKET` | HIGH | A runtime socket is mounted into a container |
| `CONTAINER_HOST_PATH_MOUNTED` | HIGH | The host's `/`, `/etc`, `/root`, `/home`, `/boot`, `/usr`, `/var`, `/run`, `/proc`, `/dev`, runtime state folders, or files such as `/etc/shadow`, `/etc/sudoers` and `/etc/ssh`, are mounted into a container |
| `CONTAINER_DANGEROUS_CAPABILITY` | HIGH | A container holds `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_RAWIO`, `DAC_READ_SEARCH`, `MAC_ADMIN`, `MAC_OVERRIDE` or `BPF` |
| `CONTAINER_HOST_PID` | HIGH | A container shares the host's process namespace |
| `ESCAPE_HOOK_CHANGED` | HIGH | One of those hooks changed to another program in the system folders |
| `RUNTIME_GROUP_MEMBER_ADDED` | HIGH | An account now controls containers, which is as good as root. It joined `docker`, `lxd`, `incus-admin` or `microk8s`, or now has one as its own (primary) group. Or it joined a group that can write a runtime socket (the socket's own group, or one its ACL names), or is in one that now can. Or a runtime socket's ACL now names it with write. The finding names the `group`, where there is one, and the `sockets`. Against a baseline from before primary groups were read, or before the sockets' groups and ACLs were read, such an account is reported once, as first checked now. |
| `CONTAINER_HOST_NETWORK` | MEDIUM | A container shares the host's network namespace |
| `CONTAINER_UNCONFINED` | MEDIUM | A container runs with seccomp off, or with AppArmor off where the kernel runs AppArmor. A baseline from before AppArmor was read reports each container already running without it, once |
| `CONTAINER_UNLISTED` | MEDIUM | A Docker container runs with the host's root, but the Docker API answering its socket does not list it, so `docker ps` does not show it. A baseline from before this was read reports each such container once |
| `DOCKER_PROFILE_CLASH` | MEDIUM | Two Docker daemons run under different AppArmor labels and share the one profile named `docker-default`, so one of them cannot stop its own containers. Reported on every check, even after `accept`. See [two Docker daemons](#two-docker-daemons-and-one-apparmor-profile) |

Container findings are reported when a container gains a risk the baseline
did not record for it. That applies to a new container, or a known one
restarted with more.

A container in its own user namespace, such as rootless Podman, holds its
capabilities only inside that namespace. Its capabilities are therefore not
reported.

A hook's program is judged where the kernel finds it, with `..` and links
followed. `|/usr/bin/../../tmp/x` runs `/tmp/x`, and so does a link in
`/usr/bin` to it, so both count as programs outside the system folders.
The report shows the path as written, then where it leads. The program
must also be there by the path as written: the kernel cannot walk through
a folder that is missing, or through a file, to reach `..`, so
`/usr/absent/../bin/true` runs nothing the host has. The kernel splits
only a `core_pattern` pipe into words. It runs the whole of `modprobe`,
`uevent_helper` or `release_agent` as one path, spaces and all, and the
hook is judged by that path.

## Response

* **container-escape** covers the CRITICAL rules. It plans to collect
  evidence, suspend the escaped process by PID and start time, and notify you.
* **container-exposure** covers the HIGH rules. It plans to collect evidence
  and notify you. Monitoring agents and CI runners are set up this way on
  purpose.

## Limits

* **Root is needed** to read other processes' namespaces. Without it, the
  check reports how many container processes it could not inspect.
* **An escape that finishes within a second** (one command run in the
  host's namespace) may be gone before `check`'s second look; `watch`
  reports it as it starts. The hook, mount or socket it used is still
  reported. `watch` sees programs started: a process that joins the host's
  namespace and works there without starting another program is seen only
  by `check`, if it lasts.
* **An escape that stays in the container's mount namespace** but writes to
  the host through a mounted folder, a socket or a hook is not caught as an
  escape. The exposure that made it possible is reported instead.
* **Host agents that enter the host's namespaces from a container on purpose**
  (some Kubernetes node agents use `nsenter`) are reported as escapes on every
  check. Run them on the host instead.
* **Without the Docker socket,** containers are named by ID. A container
  recreated with a new ID is compared as a new container.
* **Two Docker daemons are seen only while both run.** A socket-activated
  daemon that has not started yet is not counted. The clash is reported once
  it starts.
* **Local accounts and groups only.** Members are read from `/etc/group` and
  `/etc/passwd`. Accounts and groups from a directory service (LDAP, SSSD)
  are not read.
* **The runtime sockets at their usual paths.** Who can write a socket is
  read for `/run/docker.sock`, `/var/run/docker.sock`,
  `/run/containerd/containerd.sock`, `/run/podman/podman.sock` and
  `/run/crio/crio.sock`. A socket elsewhere, such as rootless Docker's under
  `/run/user`, is not judged, and nor is a socket owned by an account other
  than root.
