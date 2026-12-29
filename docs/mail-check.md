# Mail check: one saved message read offline for phishing marks

A message saved to disk as a `.eml` file often carries the first move of an
attack: a sender that is not who it claims, a link dressed as your bank, a
program disguised as an invoice. `megalodon mail check` reads one such file
and reports what it finds. It never opens a link, loads a picture, runs an
attachment or sends the message anywhere.

```bash
megalodon mail check ~/Downloads/suspicious.eml   # exit 1 for findings, 2 for unreadable input or gaps alone, 0 otherwise
megalodon mail check m.eml --trusted-results mx.google.com   # believe sender checks only from this provider
megalodon mail check m.eml --config ~/.config/megalodon/settings.toml   # use the look-alike list in your settings
```

## What it reads

* **The sender and reply addresses.** A display name that names a domain other
  than the sending address (`"Service paypal.com" <alerts@grabber.test>`) is
  reported as `MAIL_FROM_NAME_MISMATCH`. A `Reply-To` on a different registrable
  domain from the `From` is `MAIL_REPLY_ELSEWHERE`. The envelope
  bounce address in `Return-Path` does not redirect replies. The fallback
  considers raw address hosts for look-alikes. Only a parsed display name
  can trigger the name mismatch.
* **The `Authentication-Results` header.** This header records whether SPF,
  DKIM and DMARC passed, but *a sender can write their own*, so it is believed
  only when it was added by a provider you name with `--trusted-results`. From
  a named provider, a `fail`,
  `softfail` or `permerror` is `MAIL_SENDER_CHECK_FAILED` (HIGH). From anyone
  else, or when the header is absent, the result is `MAIL_SENDER_CHECK_UNVERIFIED`
  (LOW): the check could not be confirmed. The command never reports that the
  sender passed.
* **The links in an HTML part.** A link whose visible text names one domain
  while its target points at another (`<a href="http://evil.test">bank.example</a>`)
  is `MAIL_LINK_MISMATCH`. Queries and fragments are excluded from hostname parsing. Only registrable domains are reported, never the link text.
* **Look-alike domains.** Each parsed sender, reply and link target domain is
  compared against your protected domains (`lookalike_domains` under `[threat_detection]` in the settings file you name with `--config`)
  using the same `megalodon lookalike` check used elsewhere. A near-miss
  (`paypa1.com` for `paypal.com`) is `MAIL_LOOKALIKE_DOMAIN`. With no protected
  domains set, look-alikes cannot be judged and none is reported; the `checked`
  list says so. The check uses full normalized sender and link hosts internally for subdomain matching. It includes ordinary link labels and image-only
  anchors with a target host.
* **The attachments.** A file whose extension can run code or carry a macro
  (`.exe`, `.scr`, `.js`, `.lnk`, `.docm`, `.iso` and the like) is
  `MAIL_RISKY_ATTACHMENT`, HIGH for a program, MEDIUM for a macro document or
  disk image. A `.zip` is opened by its central directory only — never
  decompressed past a small budget — so a risky name *inside* the archive is
  reported too (`inside_archive: true`), without running a zip bomb.

## What it never does and never says

The message text, subject and the local parts of addresses are never stored or
printed: a finding carries domains, extensions, severities and reasons only.
The command does not open links, fetch remote pictures, execute attachments or
transmit anything. It never concludes that a message is safe; it reports what
was checked and what it found, and the `gaps` list names anything it could not
read (a part too large, a malformed header, an archive past its caps).

## Caps

The file is capped at 32 MiB, parts at 2000, HTML at 8 MiB and links at 5000
across all HTML parts per message. Extra links and nested decompression failures are recorded as gaps without discarding earlier findings. The outer archive starts at depth zero. Up to two nested levels and
10000 entries per ZIP can be read within
a 64 MiB expansion budget. Anything beyond a cap becomes a gap, not a crash.
The parser is exercised by the `mail-file` fuzz target in `tools/fuzz_targets.py`.
