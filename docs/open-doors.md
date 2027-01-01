# Open doors: services that let anyone in with no password

A listener is only as safe as the login in front of it. Some services run any
code they are given, and they are often started with no login at all:
* a Jupyter notebook server started with an empty token, for convenience;
* a container engine's API opened on a TCP port;
* a program started with its debugger on;
* an Open WebUI with its login turned off, or not yet given its first account;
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
| `OPEN_CODE_RUNNER` | CRITICAL | A Jupyter server, a Docker Engine API, or a Node.js or Chrome debugger reachable from the network answers without a login. Anyone who reaches it runs code as the account it runs as, root for Docker. A libvirt port that says it takes no login, or whose settings say so, is reported the same way: libvirt runs virtual machines as root. So is an Open WebUI that makes whoever reaches it its admin (see [Open WebUI](#open-webui)): its admins add tools and functions, which are Python it runs. |
| `OPEN_DATA_STORE` | HIGH | A Redis or Valkey server reachable from the network answers without a password. Its own commands read everything in it and can write files where its account can. |
| `OPEN_REMOTE_DESKTOP` | HIGH | A VNC server reachable from the network offers a session with no password. |
| `ROOT_CODE_RUNNER_LOCAL` | HIGH | A notebook server, container API, debugger or Open WebUI run as root and reachable only from this machine answers without a login. Any program of any account here can use it to become root. |
| `OPEN_MODEL_SERVER` | MEDIUM | An Ollama server reachable from the network answers without a login. Anyone can use, add or delete its models. |
| `OPEN_DEV_SERVER` | MEDIUM | A Vite development server reachable from the network serves the project's files, with no login. It is made for this machine only: started with `--host`, or `server.host` set, it opens to every machine that can reach this one, and Vite's dev server has had flaws that let a stranger read any file its account can read. Only one reachable from the network is reported. |
| `REMOTE_CONTROL_UNVERIFIED` | MEDIUM | A libvirt remote-control port is reachable from the network, and neither it nor its settings say whether it asks for a login. |

"Reachable from the network" means listening on any address other than
loopback: every address (`0.0.0.0` or `::`), the home network, or a
container bridge such as `172.17.0.1`. Containers can reach a bridge
address, so a door there is a way out of a container.

Each finding also says whether this computer's own firewall lets your network reach the port. It never changes a severity. See [Is a firewall in front of it](firewall-view.md).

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
  TigerVNC's `x0vncserver` or `X0tigervnc`, `libvirtd` ...);
* how it was started: a program named `jupyter-lab`, `jupyter-notebook` or
  `jupyter-server` among its first arguments, a debugger flag
  (`--inspect`, `--remote-debugging-port`, in every spelling its program
  takes: node's `--inspect_brk`, Chromium's `-remote-debugging-port`), or
  Open WebUI's app
  (`uvicorn open_webui.main:app` in its image, `open-webui serve` from pip),
  or Vite (`node_modules/.bin/vite` or `vite/bin/vite.js`, as `npm run dev`
  starts it);
* failing those, its port: 8888-8899, 2375, 2376, 9222, 9229, 3000, 8080,
  6379, 5900-5910, 11434, 16509, 16514 or 5173-5199.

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
| Open WebUI | `GET /api/config`, the settings its sign-in page reads before any login. Asked again over TLS like Jupyter. | it says its login is off (`features.auth` false), that it has no account yet (`onboarding`), or that it takes the login from a header (`features.auth_trusted_header`). It is closed when it says none of these. |
| Ollama | `GET /api/tags` | it returns its list of models |
| Vite | `GET /@vite/client`, the script every page of its dev server loads. Asked again over TLS for `vite --https`. A built site has no such path. | it returns that script (it says `[vite]`) |
| Redis, Valkey | `PING` | it answers `+PONG` |
| VNC | the start of the RFB handshake, and VeNCrypt's own list (see below) | it offers no password (see below) |
| libvirt | libvirt's own question before any login, `REMOTE_PROC_AUTH_LIST`: which login the port takes. It opens no connection to a hypervisor and tries no login. Its TLS port (16514, or `tls_port`) is not asked, because the question in plain text would only break a TLS handshake there. When the port isn't asked or doesn't answer, the listening daemon's own settings are read: the file it was given (`-f`, `--config`); for a daemon from a snap, the snap's own (`/var/snap/NAME/common/etc/libvirt/libvirtd.conf`); otherwise the system's (`/etc/libvirt/libvirtd.conf` for `libvirtd`, `virtproxyd.conf` for `virtproxyd`). When the daemon isn't seen, such as a socket systemd holds, both of the system's files must agree. The port is placed by `tcp_port` (16509) or `tls_port` (16514); a port that is neither can't be judged. A file is read as libvirt reads it: the first time a setting is given is the one that counts, a `;` ends a setting as a line end does, and a string may be in `'...'`, `"..."` or `"""..."""`. A file libvirt would refuse, so no daemon starts with it, says nothing: one it can't parse, a login other than `none`, `sasl` or `polkit`, a port that isn't a string, or a `tls_no_verify_certificate` that isn't 0 or 1. | it answers that it takes no login (`none`). From the settings, on the TCP port, `auth_tcp = "none"`. With no `auth_tcp`, libvirt's default is a SASL login where it is built with SASL, as distributions build it; a snap builds its own libvirt, sometimes without SASL, where the default is no login, so its default can't be judged. On the TLS port, `tls_no_verify_certificate = 1` and `auth_tls = "none"`: by default a client certificate is checked, which is a login. |

A VNC server is open when it offers security type 1, no password. None is
chosen, and nothing more is sent, unless it offers VeNCrypt (19), which
lists logins of its own:

* That list is read. Its None (1) is open, and so is TLSNone (257):
  anonymous TLS, with no certificate and no password.
* X509None (260) is TLS with the server's certificate and no password. It
  is a login only where the server also demands a certificate of the
  client. So, where the server speaks RFB 3.8, it is chosen and TLS is
  spoken with no client certificate. Only the server's verdict on that
  step is read: it is open when the verdict is success.
* Anything else in the list asks for a password: closed. So is a VeNCrypt
  other than version 0.2, whose list this doesn't read.

A door that refuses, redirects to a login page or asks for a password is
closed. It's listed under `closed`, not reported. A service that does not
answer as expected, or answers "not found", is neither: the check tries the
next candidate, if any. Nothing is changed, logged into or run. The answers
are not kept; only whether the door was open.

Redis is closed only when it asks for a password (`-NOAUTH`, or
`-ERR operation not permitted` from older versions) or protected mode refuses
(`-DENIED`). Its other errors say nothing of a login, so they are no answer:
`-ERR max number of clients reached` from a full server, or
`-ERR unknown command` where `PING` was renamed.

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

## Open WebUI

Open WebUI is a web front end for Ollama and other model servers. Its admins
can add tools and functions, which are Python the server runs, so a stranger
who becomes its admin runs code as its account. Its sign-in code
(`routers/auths.py`) makes a visitor its admin in three ways, and its public
settings (`GET /api/config`) say which apply:
* **Login off** (`WEBUI_AUTH=False`): every visitor is signed in as
  `admin@localhost`, whose password is `admin`.
* **No account yet:** the first to sign up becomes its admin. A fresh install
  reachable from the network is open until its owner signs up. With its
  sign-in form off, the first account can be made only where
  `ENABLE_INITIAL_ADMIN_SIGNUP` allows it, which it doesn't show, or by single
  sign-on, whose provider decides who; that door isn't judged. A login from a
  header is still judged then: sign-in takes it whatever the form.
* **Login from a header** (`WEBUI_AUTH_TRUSTED_EMAIL_HEADER`): it signs in
  whoever the header names, so it is safe only behind a proxy that sets the
  header. Anyone who reaches its own port directly can name any account,
  its admin too.

To close it: start it again without `WEBUI_AUTH=False`, and without the
header setting unless a proxy in front of it sets the header. Make the admin
account now, or, where the login was off, sign in as `admin@localhost` and
change its password `admin`. Publish it on `127.0.0.1` only (`HOST=127.0.0.1`
with host networking, or `-p 127.0.0.1:3000:8080`).

Run in its image, Open WebUI runs as root inside its container. A loopback
door there is reported as `ROOT_CODE_RUNNER_LOCAL`, though its Python runs as
the container's root, not the machine's.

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
  `vncpasswd` (for TigerVNC, a `SecurityTypes` without `None`, `TLSNone`
  or `X509None`).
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
