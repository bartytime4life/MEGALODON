# Review: text an attacker writes into the evidence

Reviewed on 2026-12-20 against `main` at 7bb7ddcd.

Many log lines MEGALODON reads hold text that a remote client or a local user
chose: the name typed at a login prompt, the page and user agent a browser
sent, the name in a Basic `Authorization` header, a DNS name. That text is
fine as evidence of *what was sent*. It must never be able to change the
fields that the service itself wrote, such as the client address, the
terminal or the status code. Otherwise whoever sends the text decides which
rule fires, against whom, and whether anything fires at all. ARTEX's review
of target-authored claims (#1810) asks the same question of a scanned
target's replies. Only that question was taken, not its code.

## What was checked

| Source | Text the sender chooses | How the trusted fields are found | Result |
| --- | --- | --- | --- |
| sshd (`auth_review`) | The account name asked for, spaces included | Each message is matched from its start, and the client is the last `from ADDRESS port N` that sshd writes | Already safe |
| pam_unix (`auth_review`) | `user=` (the name typed at the login screen, written last), `ruser=` (set by the calling program) | Before: `name=value` pairs were collected, and a later pair replaced an earlier one. Typing `x rhost=203.0.113.9` at the console turned a local failure into a remote one, and three wrong passwords there went unreported. Typing `x rhost=` hid a remote host | **Fixed**: `user` is everything after the first ` user=`; `rhost` is the last one before it, so text in `ruser` cannot hide it; `tty` and `ruser` are the first written |
| nginx and Apache access logs (`web_review`) | Basic auth name, request target, user agent | The name runs only up to the bracketed time. Quotes inside the request are escaped by the server (`\"` or `\x22`), and the regular expression keeps escaped quotes inside the request | Already safe |
| nginx and Apache error logs (`web_crash_review`) | The request and `Host` | No field is taken from them | Already safe |
| Packet capture (`threat_detector`) | DNS names, TLS SNI, HTTP fields | They are values, never parsed for other fields. They are validated (`parse_dns_name`) before any rule reads them | Already safe |
| Local model packets (`ai_interface`, `role_uses`, `qwen_advisory`) | Every value above | The packet is introduced as untrusted JSON. Replies are checked for over-broad negation claims (`negation_claims`) and for ids not in the packet | Already safe |
| HUD | Every value above | Set with `textContent`, never parsed as markup | Already safe |

## Rule for new parsers

When a line mixes a service's own fields with text a sender chose, find the
service's fields by their position: the start of the message, the last
occurrence of the trailing field, or a fixed order. Do not find them by
searching the whole line, and do not let a later `name=value` replace an
earlier one. Add a test whose sender text contains the trusted field's own
syntax, as `tests/test_auth_review.py` now does.
