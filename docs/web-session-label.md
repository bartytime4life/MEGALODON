# Web session label: spot a signed-in session used from two places

An access log tells you which address made each request, but not which signed-in
session was behind it. If one session is used from two far-apart networks at the
same time, that can be a stolen session cookie being replayed while the real
person is still signed in. MEGALODON can spot that **only if you first set your web
server to write an opaque label for each session at the end of every log line**,
and never the cookie itself. This page shows how, and what the check does and does
not prove.

It is **off by default**. The response policy's `web_session_label` turns it on,
and it does nothing until your log actually carries a label.

## What the check reports

With the label in place, the web log review raises **`WEB_SESSION_TRAVELED`
(MEDIUM)** when one session label is seen from two networks far enough apart to be
two places — a different `/16` of IPv4 or `/32` of IPv6 — **and back again within a
few minutes** (`180 s` by default). A return is the point: a session used at A,
then B, then A within minutes was in use from both at once, which an ordinary move
between networks never does.

It is a **lead, not a verdict**. The finding says in its own words that it cannot
tell apart one device on two networks at once, a load balancer's own two egress
addresses, a session you deliberately share, or a genuinely stolen session. Look
before you act; nothing is blocked on this finding alone.

## Set the label safely

The label must be **opaque and per session**, never the cookie and never a user
id. The recommended way is to hash the session cookie with a salt your server
holds, so the log carries a stable but meaningless token. The raw cookie never
reaches the log.

### nginx

```nginx
# A salt only your server knows. Keep it out of version control.
map $cookie_session $session_label {
    ""      "-";
    default "${session_salt}$cookie_session";
}

# A log format that appends the hashed label as the LAST field.
log_format with_session '$remote_addr - $remote_user [$time_local] '
                        '"$request" $status $body_bytes_sent '
                        '"$http_referer" "$http_user_agent" '
                        '$session_label_hashed';

# Hash the mapped value so the raw cookie never lands in the log. With the
# standard build, compute the digest in a small auth/JS step or with the
# perl/njs module; with OpenResty, set $session_label_hashed in a
# `set_by_lua_block` as `ngx.encode_base16(ngx.hmac_sha1(salt, cookie))`.
access_log /var/log/nginx/access.log with_session;
```

The label MEGALODON reads is a run of **16 to 64 lowercase hex characters** at the
end of the line (an HMAC-SHA256 or similar, truncated is fine). A `-` or any other
shape is treated as "no label on this line" and is never tracked, so static-asset
requests and requests before sign-in cost nothing.

### Apache

```apache
# Append a hashed session label as the last field. Compute the hash in your app
# (e.g. an mod_headers/SetEnvIf step that sets SESSION_LABEL), never the raw cookie.
LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\" %{SESSION_LABEL}e" with_session
CustomLog /var/log/apache2/access.log with_session
```

## Turn it on

In the response policy (`megalodon respond init` writes a commented copy):

```toml
[response.sources]
web_log = "/var/log/nginx/access.log"
web_session_label = true
```

`megalodon respond missing` tells owners of older policies that this new playbook
(`web-session-traveled`, notify only) and setting exist, so they can add them.

## What it cannot do

* **Without the label, sessions are not checked at all.** The report says so; that
  is never a sign that no session travelled.
* A **one-way move** — home wifi to cellular, a VPN that dropped — never returns,
  so it does not fire.
* **IPv6 privacy addresses rotating within one `/64`** are one network, so they do
  not fire.
* Two egress addresses in the **same `/16`** (an office, a load balancer) are
  treated as one place.
* The label groups requests. **If one label covered two people, the check would
  tie them together wrongly**, so the label must be unguessable and per session.
* A label is read only at the end of a line in nginx's or Apache's combined, common or
  vhost_combined format. The review also reads [other formats](host-tripwires.md#other-web-server-formats),
  such as Caddy, Traefik, HAProxy and IIS, but finds no label in them. The address is
  whatever the server logged; behind a proxy, set `real_ip` / `mod_remoteip` so the
  client's address is logged, or every visitor looks like the proxy.

## See also

* [How the web log review works](host-tripwires.md)
* [The response engine and its playbooks](response-engine.md)
