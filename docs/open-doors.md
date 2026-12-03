# Open doors: services that let anyone in with no password

A listener is only as safe as the login in front of it. Some services run any
code they are given, and they are often started with no login at all:
* a Jupyter notebook server started with an empty token, for convenience;
* a container engine's API opened on a TCP port;
* a program started with its debugger on;
* a database or remote desktop with no password.

The [listener watch](listener-watch.md) reports a new listener once. After
that, its baseline treats the door as normal. `megalodon doors check` asks each
one, every hour, whether it still lets a stranger in.

```bash
sudo megalodon doors check
```

It exits 1 on findings and sends them to the
[off-machine alerts](off-machine-alerts.md) with `--alert`. The
[scheduler](scheduling.md) runs it hourly.

## What it reports

| Rule | Severity | What it means |
|---|---|---|
| `OPEN_CODE_RUNNER` | CRITICAL | A Jupyter server, a Docker Engine API, or a Node.js or Chrome debugger reachable from the network answers without a login. Anyone who reaches it runs code as the account it runs as, root for Docker. A libvirt port that says it takes no login, or whose settings say so, is reported the same way: libvirt runs virtual machines as root. |
| `OPEN_DATA_STORE` | HIGH | A Redis or Valkey server reachable from the network answers without a password. Its own commands read everything in it and can write files where its account can. |
| `OPEN_REMOTE_DESKTOP` | HIGH | A VNC server reachable from the network offers a session with no password. |
| `ROOT_CODE_RUNNER_LOCAL` | HIGH | A notebook server, container API or debugger run as root and reachable only from this machine answers without a login. Any program of any account here can use it to become root. |
| `OPEN_MODEL_SERVER` | MEDIUM | An Ollama server reachable from the network answers without a login. Anyone can use, add or delete its models. |
| `REMOTE_CONTROL_UNVERIFIED` | MEDIUM | A libvirt remote-control port is reachable from the network, and neither it nor its settings say whether it asks for a login. |

"Reachable from the network" means listening on any address other than
loopback: every address (`0.0.0.0` or `::`), the home network, or a
container bridge such as `172.17.0.1`. Containers can reach a bridge
address, so a door there is a way out of a container.

## How it asks

One port can hold separate doors, for example a guarded server on loopback and an open one on the network
address, or a guarded IPv4 server on `0.0.0.0` and an open IPv6-only one on `[::]`. So each endpoint of a port,
in each address family, is its own listener: every address, or one particular address. Each loopback address
is one too: a guarded server on `127.0.0.1` doesn't hide an open one on `127.0.0.2`. Each listener keeps only
the programs that hold its sockets, and is asked on its own address. One program open on both `0.0.0.0` and
`[::]` is still one finding, with both addresses. A finding for a door on every address, or on the usual
loopback (`127.0.0.1`, `::1`), is named `listener:tcp:PORT`; one on any other address is
`listener:tcp:ADDRESS:PORT`.

Each listener in this machine's network namespace is recognised by:
* its program's name (`dockerd`, `redis-server`, `ollama`, `Xvnc`,
  `libvirtd` ...);
* how it was started: a program named `jupyter-lab`, `jupyter-notebook` or
  `jupyter-server` among its first arguments, or a debugger flag
  (`--inspect`, `--remote-debugging-port`);
* failing those, its port: 8888-8899, 2375, 2376, 9222, 9229, 6379, 5900-5910,
  11434, 16509 or 16514.

Then the check asks one harmless question over this machine's own
connection, from where the network would reach it:
* A listener on every address is asked on one of this machine's own network
  addresses, read from its routing table. That matters for a service that
  trusts loopback: Redis in protected mode answers `PING` on loopback, but
  refuses everyone else. Without a network address, the check asks on
  `127.0.0.1` or `::1`, and its gaps say so.
* A listener bound to one address is asked there. An IPv6 link-local
  address (`fe80::…`) is reached only through its interface, which
  `/proc/net/tcp6` doesn't give, so it is asked through each interface that
  has that address (`fe80::1%2`). Each interface can hold its own service
  on the port, so every one is asked, and the door is open if any of them
  is. If no interface has the address any more, it is not asked, and the
  gaps say so.

| Service | The question | Open when |
|---|---|---|
| Jupyter | `GET <base_url>api/kernels`. A server on HTTPS doesn't take plain HTTP, so it is asked again over TLS, with no client certificate. | it returns its list of kernels. HTTPS alone is not a login; a server that demands a client certificate is closed. |
| Docker Engine API | `GET /version`. A daemon on TLS answers plain HTTP with 400 (or not at all), so it is asked again over TLS, with no client certificate. TLS 1.2 is tried first: there a demand for a client certificate is part of the handshake, so it can't be lost on a busy machine. OpenSSL refuses a missing client certificate with the same generic alert as TLS 1.2 ciphers that don't match, so after that alert TLS 1.3 is asked, which tells the two apart; if TLS 1.3 says nothing or isn't spoken, the refusal stands. | it returns its API version. TLS alone is not a login (`--tls`); a daemon that demands a client certificate (`--tlsverify`) is closed. |
| Node.js or Chrome debugger | `GET /json/version` | it returns its debugger version |
| Ollama | `GET /api/tags` | it returns its list of models |
| Redis, Valkey | `PING` | it answers `+PONG` |
| VNC | the start of the RFB handshake | it offers security type 1, no password; none is chosen and nothing more is sent |
| libvirt | libvirt's own question before any login, `REMOTE_PROC_AUTH_LIST`: which login the port takes. It opens no connection to a hypervisor and tries no login. Its TLS port (16514, or `tls_port`) is not asked, because the question in plain text would only break a TLS handshake there. When the port isn't asked or doesn't answer, the listening daemon's own settings are read: the file it was given (`-f`, `--config`); for a daemon from a snap, the snap's own (`/var/snap/NAME/common/etc/libvirt/libvirtd.conf`); otherwise the system's (`/etc/libvirt/libvirtd.conf` for `libvirtd`, `virtproxyd.conf` for `virtproxyd`). When the daemon isn't seen, such as a socket systemd holds, both of the system's files must agree. The port is placed by `tcp_port` (16509) or `tls_port` (16514); a port that is neither can't be judged. | it answers that it takes no login (`none`). From the settings, on the TCP port, `auth_tcp = "none"`. With no `auth_tcp`, libvirt's default is a SASL login where it is built with SASL, as distributions build it; a snap builds its own libvirt, sometimes without SASL, where the default is no login, so its default can't be judged. On the TLS port, `tls_no_verify_certificate = 1` and `auth_tls = "none"`: by default a client certificate is checked, which is a login. |

A door that refuses, redirects to a login page or asks for a password is
closed. It's listed under `closed`, not reported. A service that does not
answer as expected, or answers "not found", is neither: the check tries the
next candidate, if any. Nothing is changed, logged into or run. The answers
are not kept; only whether the door was open.

Every answer is treated as untrusted:
* at most 64 KiB is read;
* each request has 6 seconds of wall-clock time, however its answer trickles
  in; an answer still arriving then is cut off and counts as no answer;
* an answer that can't be read, such as JSON nested too deep to parse, is no
  answer;
* a question that fails in any other way is listed in the gaps, and the other
  doors are still asked;
* the questions of one check stop after 5 minutes, and the gaps name the
  ports left unasked.

Command lines are read only to recognise a service and find a notebook
server's `base_url`. They are never stored or printed.

From this machine only, a door matters only when it lets an account act as
another. So loopback listeners are asked only when the program runs as root
and is a code runner recognised by name or by how it was started, never by
port alone.

## A door you keep open on purpose

```bash
megalodon doors allow ollama:11434
```

This records `SERVICE:PORT` in `~/.config/megalodon/doors.json` (mode 600).
Later checks list it under `allowed`, not as a finding. The check refuses an
allow file that another account could change, and says so in its gaps.

## Closing a door

The [security report](security-report.md) offers each finding's fix. The fix
depends on the service:
* **Bind it to `127.0.0.1`:** Ollama with `OLLAMA_HOST=127.0.0.1`, Redis with
  `bind 127.0.0.1 ::1`.
* **Give it a login:** a Jupyter token or password, Redis `requirepass`,
  `vncpasswd`.
* **Stop it:** for example `sudo snap stop --disable <snap>` or
  `sudo systemctl disable --now <service>`.
* **libvirt:** set `auth_tcp = "sasl"`, keep TLS client certificates
  checked, or turn the port off with
  `sudo systemctl disable --now libvirtd-tcp.socket` (or `libvirtd-tls.socket`).
  A libvirt built without SASL, such as some snaps', can't take a SASL login:
  set `listen_tcp = 0` in its settings, or stop it
  (`sudo snap stop --disable NAME`).

## Limits

* Only this machine's own network namespace is asked. Ports a container
  publishes through `docker-proxy` are seen on the host. Listeners that exist
  only inside a container's namespace are not asked.
* Without root, other accounts' programs are hidden, so recognition falls
  back to the port. A notebook server with a `base_url` is then not found at
  its path; the gaps say so.
* On a machine with no network address, a listener on every address is
  asked on loopback. A service that trusts loopback may then be reported
  open, and a separate loopback listener on the same port answers in its
  place. The gaps say so.
* A service is asked only one question. One that answers it but guards other
  actions, or that sits behind a proxy that adds a login, may be reported
  closed or open accordingly.
* Services outside the list above are not recognised. Their listeners are
  still reported by the [listener watch](listener-watch.md).
