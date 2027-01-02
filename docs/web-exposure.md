# Your site as a passive attack tool sees it

**Status: offline review of a file you supply, December 16, 2026.** No request
is sent and nothing is stored. Leads are what a recording shows, not confirmed
vulnerabilities.

Tools such as ARTEX read the web traffic they have already recorded before
they send a probe. From that traffic they list leads to try first. `megalodon
web-exposure` looks for the same seven classes in a recording of your own site,
plus two about routes hidden in your pages and traps that give themselves away,
so you can close them before someone else's tool finds them. It is written from
ARTEX's published behaviour; no ARTEX code is used. A second recording, made
signed out, can also be checked for [private data given to
strangers](#doors-left-open---signed-out).

```bash
megalodon web-exposure site.har --site www.example.com --site example.com
```

It exits 1 when there is a high lead, 0 otherwise, and 2 when the file cannot
be read.

## Record the file

1. Open your site in a desktop browser and open the developer tools (F12).
2. On the **Network** tab, turn on **Preserve log**. Then sign in and use the
   pages you want reviewed: account pages, search, checkout, admin.
3. Export: Chrome and Edge **Export HAR (with sensitive data)**, Firefox
   **Save All As HAR**. Bodies are needed for secrets, error pages, reflected
   parameters and source-map comments. A HAR without them is reviewed for
   headers and cookies only, and the report says so.

**A HAR file holds your cookies and anything you typed, passwords included.**
Keep it on your own machine, review it, then delete it. MEGALODON reads it once
and keeps no value from it.

## What it looks for

Only entries for the hosts named with `--site` are read. A recording also
holds requests to fonts, analytics and other people's servers, and those are
not yours to review.

| Lead | Severity | What it means |
| --- | --- | --- |
| `secret_leak` | high | A response holds a fixed-format secret: a private key, an AWS access key ID, or a Google, GitHub, Slack, Stripe, OpenAI or Anthropic key. Only the format's name is shown |
| `open_door` | high or medium | Only with `--signed-out`: the site gave a stranger a copy of a database or several people's details. See [below](#doors-left-open---signed-out) |
| `cors_misconfig` | high with credentials, low without | The site echoes another site's `Origin` or allows `null`, so another page can read the answer |
| `weak_jwt` | high or low | An unsigned (`alg=none`) token. High when the site issues one, or when it is accepted on a route that refuses other requests. Low and "unverified" when the route may simply be public |
| `cookie_flags` | medium for session-like cookies, low otherwise | A cookie set without `Secure` (on HTTPS), `HttpOnly` or `SameSite` |
| `error_disclosure` | medium, or info for a version header | A stack trace, PHP or SQL error, or debug page in a response; or a header such as `X-Powered-By: PHP/8.1.2` |
| `reflected_param` | medium when markup comes back, low otherwise | A query value of six or more characters returned verbatim in an HTML page. Only the parameter's name is shown |
| `sourcemap_exposed` | medium when a `.map` file is served, low when a script names one | Your original script source is published |
| `decoy_tell` | low | A route named only in hidden markup answers 200 without the headers most of your site sends (the name lists them). Since ARTEX #1859 a scanner takes such a route for a trap and skips it |
| `hidden_route` | info | A route of your site named only where a browser shows nothing: an HTML comment, a hidden or `display:none` element, a `<template>`, or a prefetch-style `<link>`. A tool reads it as surely as a visible link |

A route is shown with identifiers collapsed, such as `/api/orders/{id}`. The
report never contains a cookie, token, parameter or secret value, nor a hash
of one.

## Doors left open (`--signed-out`)

Much of what is stolen from web sites is not broken out of them. An address
hands it to whoever asks, because it never asks who is asking. To look for that:

1. Open a **private window**, and do not sign in.
2. Record your site as above. Also open the addresses your app calls for lists,
   such as `/api/customers`, straight in the address bar.
3. Run the review with the flag:

```bash
megalodon web-exposure stranger.har --site www.example.com --signed-out
```

The flag is your word that nobody was signed in. A browser can export a HAR
without its cookies, so the file cannot show it. Without the flag nothing is
reported here, and the report's `open_doors` field says that it was not checked.
(The separate command `megalodon doors` looks at services on your computer, not
at your web site.)

| `open_door` name | Severity | What the site gave |
| --- | --- | --- |
| `database copy` | high | An SQL dump that holds rows, an SQLite file, or an archive named like a backup. Medium when only the address looks like one, because the recording does not hold the contents |
| `records of people` | high | One JSON, JSON lines or CSV answer with details of three or more different people: a mail address with a name, address, order or the like, or a telephone number with a name or date of birth |
| `mail addresses` | medium | One such answer with three or more people's mail addresses and nothing beside them |

The report shows the route, which kinds of detail were there and a rounded
count, such as "about 40 people". It never shows a record.

Left out, because they are there for everybody: mail addresses of the site's own
domain, shared ones such as `info@`, `example.com` and other placeholders, shops,
offices and other places (known by the list's name, or by fields such as opening
hours or a website), translation files, package names such as `vue@3.4.21`,
and web pages and scripts.

What it can miss or get wrong:

* Field names are read in English. In another language, records with mail
  addresses are still reported, as `mail addresses`.
* A list of your own staff on your own domain is taken for contact addresses.
* One record per request (`/api/orders/1`, then `/2`) is not judged.
* A list you publish on purpose, such as club officers or a business directory
  the review does not recognize as one, is reported. The tool
  cannot know what you meant.
* When the recording holds a request that looks like a sign-in, or the answer
  was to a request with an `Authorization` header, the report says so.

The idea is from [Cantic Maze](https://github.com/vzdr/cantic-maze/tree/b6e4d889c84b38127032b99cd16e9be1a2813a06)
(Apache-2.0), which looks at a site's answers before they go out. No code of
Cantic's is used.

## Hidden routes and traps

ARTEX #1859 (December 2026) sorts the routes it has seen by where each was
named. A link a person can see or follow counts as rendered. A route found only
in a comment, a hidden element, a template or a prefetch link is "unrendered
only", and so is one found only inside the answer of such a route. It then
compares answers: when at least five ordinary answers from your site share
headers such as `Server`, `Set-Cookie`, `X-Request-Id` or
`Content-Security-Policy`, an unrendered-only route that answers 200 without
half of them, or with another `Server` or `X-Powered-By`, is taken for a decoy
served by a front proxy, and skipped.

That cuts two ways for you:

* A forgotten admin or staging link left in a comment is a `hidden_route`.
  Remove it, or protect what it points to.
* A trap you planted on purpose and linked from hidden markup is a
  `decoy_tell` when it answers like a stand-in. Serve it from the same
  application, with the same headers as your other pages, or the tools you
  most want to catch will step around it. MEGALODON's own lure page
  (`canary plant --lure`) is linked from nowhere, so this reading never sees
  it, but the same advice holds for anything you build around it. For a trap
  nothing links to, see [the next section](#does-your-own-trap-look-fake---trap).

Only answers in the recording are compared, and only HTML bodies are read for
links, after any `<base href>`; a route named in a script or JSON is not
judged. Hidden routes start from those named where a browser shows nothing and
take in whatever their answers name. A route leaves that set when a redirect
leads to it or a page outside the set links to it where a browser shows the
link, so ordinary pages that link to each other are never hidden, and hidden
pages that link to each other, or to themselves, stay hidden. A `<base href>`
inside a `<template>` is ignored, as browsers do. A `Server` or `X-Powered-By` value is compared only when most ordinary
answers share it.

## Does your own trap look fake? (`--trap`)

Since version 0.7.3 (December 30, 2026) ARTEX also judges a page it only
**guessed**, such as `/.env`. Your recording cannot show which addresses are
traps, so name them. While you record, open at least five ordinary answers from
two pages of your site, then each trap once.

```bash
megalodon web-exposure site.har --site www.example.com --trap /.env --trap /old-admin/ --trail ~/.config/megalodon/trap-example.json
```

`--trail` takes the private manifest of a [trap trail](trap-trail.md) and judges
its two pages, on the site the trail was made for (with or without `www.`). Their
addresses are not repeated in the result. A `--trap` is looked for on every `--site`.
Opening a trap yourself also shows up in `web-review`; that one was you.

| Answer | What it means |
| --- | --- |
| `looks_fake` | It answers 200 and lacks at least half of the headers the rest of your site shares, and one of two more things: it lacks two thirds of them and names another server, or its text is the same as in another folder. `why` names the headers or the other trap |
| `no_giveaway` | None of that was seen. This is not "convincing": another tool may judge otherwise. `why` says when an answer was not compared at all, such as a 403 |
| `cannot_tell` | The trap is not in the recording, or there is too little to compare it with |

To put a trap right, serve it from the site itself, with the same headers as
your other pages, and give each trap a text of its own. The pages of a trap
trail answer 403 on purpose, and only an answer of 200 is compared.

Not called fake: a file with a file's own headers (`ETag`, `Last-Modified`), a
second server that also answers "not found" here, a page that is the same as one
of your ordinary pages, and a page your site shows a link to. A link shown only
on another trap does not count. Addresses that end like a picture, script or
`.json` file are not compared.

A trap page that speaks to AI agents gets a note. ARTEX takes that as one of three signs
of a site written by an AI, and it needs two. For a web page, the
[plain note](host-tripwires.md#plain-lures-for-agents-that-take-what-they-read-as-data)
is the better one. The other two signs, slow answers that grow with their length and
answers that contradict each other, are not checked here.

**The first touch is the alarm.** A tool has to ask for a trap before it can
judge it, so `web-review` has already told you. This check only keeps the trap
useful after that. The exit code does not change for a trap that looks fake.

ARTEX's behaviour was read in its [published code at 0.7.3](https://github.com/BaaRai/ARTEX/tree/v0.7.3/traffic)
on January 1, 2027. No ARTEX code is used, and ARTEX was not run against a trap.

## Limits

* It sees only what the recording holds. Pages you did not visit are not
  reviewed, and a lead absent from the report is not proof the site is safe.
* A reflected value is a lead, not a cross-site scripting finding. Check
  whether the page escapes it.
* It reads at most 5,000 entries, 128 KiB of each body and a 64 MiB file, and
  says when it stopped early. For `open_door` it reads the whole body.
* For requests other people make to your site, read the server's access log
  with [`web-review`](host-tripwires.md#web-log-review-web-review).

See also [ARTEX defense on a home network](artex-home-network-defense.md).
