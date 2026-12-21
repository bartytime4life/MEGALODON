# Your site as a passive attack tool sees it

**Status: offline review of a file you supply, December 16, 2026.** No request
is sent and nothing is stored. Leads are what a recording shows, not confirmed
vulnerabilities.

Tools such as ARTEX read the web traffic they have already recorded before
they send a probe. From that traffic they list leads to try first. `megalodon
web-exposure` looks for the same seven classes in a recording of your own site,
plus two about routes hidden in your pages and traps that give themselves away,
so you can close them before someone else's tool finds them. It is written from
ARTEX's published behaviour; no ARTEX code is used.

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
  it, but the same advice holds for anything you build around it.

Only answers in the recording are compared, and only HTML bodies are read for
links, after any `<base href>`; a route named in a script or JSON is not
judged. Hidden routes start from those named where a browser shows nothing and
take in whatever their answers name. A route leaves that set when a redirect
leads to it or a page outside the set links to it where a browser shows the
link, so ordinary pages that link to each other are never hidden, and hidden
pages that link to each other, or to themselves, stay hidden. A `<base href>`
inside a `<template>` is ignored, as browsers do. A `Server` or `X-Powered-By` value is compared only when most ordinary
answers share it.

## Limits

* It sees only what the recording holds. Pages you did not visit are not
  reviewed, and a lead absent from the report is not proof the site is safe.
* A reflected value is a lead, not a cross-site scripting finding. Check
  whether the page escapes it.
* It reads at most 5,000 entries, 128 KiB of each body and a 64 MiB file, and
  says when it stopped early.
* For requests other people make to your site, read the server's access log
  with [`web-review`](host-tripwires.md#web-log-review-web-review).

See also [ARTEX defense on a home network](artex-home-network-defense.md).
