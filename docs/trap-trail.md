# Trap trail for a web site

A trail tells you that somebody read a trap on your site **and used what it says**. One page that nobody should open
catches scanners that guess. A trail goes on: a hidden link leads to an error page, and the error page seems to give
away a second address and a token. Only somebody who reads the page can go further.

It only tells you. It blocks nobody, sends nothing back, and does nothing to the computer of whoever follows it.

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/trap-trail-narrow.svg">
  <img src="../assets/docs/features/trap-trail.svg" alt="Four things that can happen on a trap trail. Opening the page or sending the token back is only counted. Asking for the second address or forging the token makes a HIGH finding." width="1200">
</picture>

*Drawn from the stages in the code at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc).*

| Stage | What happened | What you get |
| --- | --- | --- |
| `opened` | The first page was asked for. A stray link, a browser that loads pages early or a scanner can do that. | A count |
| `replayed` | The token came back as the page gave it. | A count |
| `followed` | The second address was asked for. Only the first page gives it. | `TRAP_TRAIL_FOLLOWED`, HIGH |
| `forged` | The token came back changed, and signed again with its weak key or with the signature taken off. | `TRAP_TRAIL_FOLLOWED`, HIGH |

One visitor and one trail make one finding an hour. It names how far they got and how many seconds after opening the
first page. If they go further within the hour, `megalodon web-review` adds that to the same finding.

## What it does not tell you

* **Not who it was.** A tool can follow the trail, and so can a curious person. The finding says what was done and how
  fast, and nothing more.
* **Not that the site is safe.** No finding means that nobody was seen touching the trap.
* **Not always the visitor's address.** An address can be shared by many people, or belong to another victim. Behind a
  proxy, the log may show the proxy's address for everybody.

## Make one

```bash
megalodon trap new --site example.com --out ~/trap-example --manifest ~/.config/megalodon/trap-example.json
```

The folder that holds the manifest must exist already. The command contacts nothing and changes no site. It writes:

* a **private manifest**, by which MEGALODON knows the trail. It must be outside the site's folder;
* a **folder for the site**: the hidden link, two lines for `robots.txt`, the two pages, `site.json` for the site's own
  code, and a `README.md` that says where each one goes.

All of it can be read by your account only. Every address, the token and its key are picked at random for each trail,
so two sites never share one. The token is made up and opens nothing. Its key is a common word on purpose: whoever
tries to forge the token should be able to.

A trail that is there is not overwritten without `--replace`. A replaced trail is no longer recognized, so put the new
files on the site as well. Never commit the folder to a public repository.

Ordinary search engines read `robots.txt` and stay out. People do not see the link, and a screen reader and the Tab
key skip it. A kit made before January 2, 2027 hides the link by its style alone. A site whose
`Content-Security-Policy` refuses inline styles shows that link to everybody: add the word `hidden` to it.

To check that the pages do not give themselves away, record your site and run
[`web-exposure --trail`](web-exposure.md#does-your-own-trap-look-fake---trap).

## Look for visitors

```bash
megalodon web-review --input /var/log/nginx/access.log --trail ~/.config/megalodon/trap-example.json
```

`--trail` can be given more than once. The `trails` part of the report has the counts. The command ends with 1 when
there is a HIGH finding.

An access log shows `opened` and `followed`. It never shows a token, so `replayed` and `forged` need the site's own
code to print a record. Add your [known lists](host-tripwires.md#who-is-looking-and-who-is-only-a-visitor) with
`--known`: a scanner you ordered is then LOW, and the finding says that it is on your list.

For the [response engine](response-engine.md), name the manifests in the policy:

```toml
[response.sources]
web_trails = ["/home/you/.config/megalodon/trap-example.json"]
```

The `trap-trail-followed` playbook only notifies. The finding tells you the address but does not hand it to any action,
so it cannot start a block, add to an [automated campaign](automated-campaigns.md) or back up another finding that
could. You are told once: a later step in the same hour is in `web-review`'s report and sends no second alert.
A policy written before this release needs the setting and the playbook; `megalodon respond missing` lists the playbook.

## Read GoDaddy's log

GoDaddy's Node.js Hosting keeps no list of visits. Its log holds only what your site's own program prints, so the site
has to print [records](#the-record). Save the log, then let MEGALODON read the file:

```bash
megalodon trap read saved-log.json --trail ~/.config/megalodon/trap-example.json
```

It reads GoDaddy's [documented JSON](https://developer.godaddy.com/docs/references/rest/nodejs-hosting/logs), and plain
lines that have a time in front. MEGALODON does not sign in to GoDaddy. Only the trap records are used. The rest is
counted, and its text is never kept or repeated. The command ends with 1 when there is a HIGH finding, and with 2 when a
file could not be read as such a log.

* **Save it at least once a week.** One request goes back seven days at most, and one day if you name no start. GoDaddy
  does not say how long it keeps a log.
* **Save the live site's log.** GoDaddy gives the preview's unless you ask for `PUBLISH`, and the file does not say
  which one it is.
* **Give every page, and last week's file too.** What stands in two of them counts once. `gaps` names pages you did not
  give, days with no entry, and records that came through damaged.

The JSON is read as GoDaddy documents it. No real log has been tried yet, and how its log page shows a line is a guess.

## At home

For your own network, a bait note can name a [decoy address](host-tripwires.md#a-note-that-names-a-decoy-address)
where nothing listens. It works with files and captured traffic, and needs no web site.

## The record

A record is one line that starts with `MEGALODON-TRAP ` and has these five fields and no others:

```text
MEGALODON-TRAP {"v":"megalodon-trap-v1","at":"2026-01-31T12:00:00Z","ip":"203.0.113.9","trail":"...","stage":"followed"}
```

* `trail` is the private id from `site.json`. No visitor is ever shown it, so a visitor whose words end up in the same
  log cannot write a record that counts.
* An unknown field, a field that stands twice, another stage, a bad time or address, or a line over 256 characters is
  refused. The report counts what was refused, and the records of trails you did not name.
* Never add what was typed, a token, a cookie, a request body, or a hash of one.

## What is tested

`tests/test_trap_trail.py` walks the whole trail once on a small server on the test computer's own loopback address:
hidden link, first page, second address, token guessed and forged. It also checks what must stay silent: a search
engine that reads `robots.txt`, a visitor or a browser that opens the first page, an address close to the real one, and
the token returned unchanged. All of it is made up. `tests/test_trap_log.py` does the same for saved logs. No real site has carried a trail yet, so how often one is followed,
and by whom, is not known.
