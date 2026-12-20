# Web-root watch

A deployment can replace hundreds of files. Start by comparing the reported paths against the deployment manifest. Give unexpected changes outside the release special attention, including changes to directory settings.

`megalodon webroot` records supported scripts and settings under the selected roots and checks for patterns associated with web shells (ATT&CK T1505.003). A pattern match alone cannot establish whether the server executed a file. If a root is missing, record the gap before interpreting a quiet check.

**Choose one command.** Review changes before accepting a new baseline.

```bash
megalodon webroot baseline
```

```bash
megalodon webroot check
```

```bash
megalodon webroot watch
```

```bash
megalodon webroot accept
```

* **`baseline`** records every server-side script under the web roots in
  `~/.config/megalodon/webroot.json` (mode 600). The default roots are
  `/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html` and Tomcat
  `webapps` folders. Pass `--root` (repeatable) for this server's own
  document roots; one that is not a folder is refused, and a root the
  baseline kept that is gone by a later `check` is a gap. A web shell already present would otherwise be recorded
  as normal, so `baseline` reports any it finds and exits 1.
* **`check`** reports new and changed scripts, most severe first. It exits 1
  on findings and 2 on an error. Removed scripts are listed under `removed`
  and are not findings.
* **`watch`** (Linux) looks at each file as it is written, moved in or
  hard-linked in, through inotify, instead of every 15 minutes. A link
  brings a file in with no write to wait for, so it is looked at as it
  appears; a new file its writer has not closed by the next poll is looked
  at then, and again only if its contents change. It compares each one with
  the baseline as `check` does and prints each finding once as a JSON line,
  with `--alert` as well. A script that appeared while it watched and is
  deleted, or moved out of the web roots, within an hour is reported as
  `WEB_SCRIPT_DROPPED_AND_REMOVED`, with the hash it had: a web shell
  dropped, used and removed between two checks. That includes a script in a
  folder moved out of the web roots, and a rename within them keeps the
  time the script first appeared. A folder moved out is no longer watched,
  and gives up its place under the folder limit; one moved back before
  the watch reads the moves stays watched. A file put there by a hard
  link (`ln`),
  which is never written in its new place, is looked at when it appears. It looks at every file once when it
  starts and every 15 minutes; when the kernel drops file events under
  load, it watches every folder again and looks at every file. An `accept` made while it runs is
  picked up.
* **`accept`** records the current scripts once you have reviewed them, for
  example after a deployment or a CMS update.

Run it as root or as the account that owns the site, so every script can be
read. With `--alert`, a summary also goes to the
[off-machine alerts](off-machine-alerts.md). The
[response engine](response-engine.md) reads `check` on every pass.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `CODE_IN_NON_SCRIPT_FILE` | CRITICAL | A file that should only be served (an image, text, CSS, font, archive) contains server-side code (`<?php`, `<%`, `<script runat="server">`) |
| `SCRIPT_IN_UPLOAD_FOLDER` | CRITICAL | A new script in a folder meant for uploads or static files: `uploads`, `images`, `media`, `files`, `cache`, `tmp`, `static`, `assets` and similar |
| `WEB_SHELL_PATTERN` | HIGH | The file contains a known web-shell shape (see below) |
| `WEB_SCRIPT_REPLACED_BY_LINK` | HIGH | A recorded script is now a symbolic link, so the web server serves another file in its place |
| `WEB_SCRIPT_ADDED` | HIGH | A new script elsewhere under a web root |
| `WEB_SCRIPT_CHANGED` | MEDIUM | A script's contents changed |
| `WEB_LINK_ADDED` | MEDIUM | A new symbolic link under a web root |
| `WEB_LINK_CHANGED` | MEDIUM | A link now leads elsewhere, or the file it leads to changed |
| `WEB_SCRIPT_DROPPED_AND_REMOVED` | HIGH | `watch`: a script that appeared while watching was deleted, or moved out of the web roots, within an hour (also T1070.004) |

Symbolic links are recorded with their targets. A link to a file has that
file's contents hashed and checked for web-shell shapes, wherever it is. A
link to a folder is recorded but not followed, since it may lead out of the
web root or loop, and the report lists it under `gaps`.

A script is a file with a server-side extension (`.php` and its variants,
`.phtml`, `.phar`, `.jsp`, `.asp`, `.aspx`, `.ashx`, `.cfm`, `.cgi`, `.pl`,
`.py`, `.sh` and others), or any file whose first or last 4 KiB open
server-side code. PHP runs code wherever `<?php` opens it, so code is hidden
in an image's metadata near its start, or added to its end
(`cat shell.php >> photo.jpg`), and the image still shows. Code only in the
middle of a large file is not looked for. `.git`, `node_modules` and other
version-control folders are skipped.

A `.js`, `.mjs` or `.cjs` file is recorded as a script only when it is
Node.js server code that can run commands or code: its first or last 4 KiB
name `child_process` or `vm`, or read `req.query`, `req.body` or
`req.params`. Browser JavaScript is only served, so it is not recorded. An
Express app already under a web root is therefore reported once as new
scripts after this check is updated; `accept` records them.

The per-folder settings files `.htaccess` (Apache) and `.user.ini` (PHP
under CGI and FastCGI, such as PHP-FPM) are recorded as scripts too. They
decide what runs:
- `AddType application/x-httpd-php .jpg` makes uploaded images run;
- `auto_prepend_file=/tmp/x.php` (`php_value auto_prepend_file` in
  `.htaccess`) runs a file from outside the web root before every page.

A new one in an upload folder is reported as `SCRIPT_IN_UPLOAD_FOLDER`.

### Web-shell shapes

* a command or `eval` call fed straight from request input
  (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`...);
* `eval` of decoded or decompressed text (`base64_decode`, `gzinflate`,
  `str_rot13`...);
* `preg_replace` with the code-running `/e` flag;
* `create_function` or backticks built from request input;
* Java `Runtime.getRuntime().exec(request.getParameter(...))`;
* ASP `eval(Request...)`, `Execute(Request...)` or `Process.Start(...Request...)`
  (a bare call: `cursor.execute(request...)` is a method, not ASP);
* Python `exec`, `eval`, `os.system`, `os.popen`, `pty.spawn` or `subprocess`
  fed on the same line from Flask, Django or CGI request input
  (`request.args`, `request.form`, `request.GET`, `cgi.FieldStorage`...);
* Python `exec` or `eval` of `base64`, `zlib`, `marshal` or `codecs` output;
* Node.js `child_process` calls (`exec`, `execSync`, `spawn`...), `eval`,
  `new Function` or `vm.run...` fed in the same statement from Express or Koa
  request input (`req.query`, `req.body`, `req.params`, `ctx.request.body`...);
* Node.js `eval`, `new Function` or `vm.run...` of `Buffer.from(..., 'base64')`,
  `atob` or `unescape` output.

The Python and Node.js shapes follow the code-running places that ARTEX's
source review looks for; only the behaviour was taken, not its code.

These are looked for in each new, changed or baselined file, in its first
2 MiB. A longer file records how many bytes were not searched
(`indicators_unread_bytes`), and the check lists a gap naming how many files
were searched only in part, so padding a script past 2 MiB is not reported as
a clean file.

## Response

The `web-shell-file` playbook covers `SCRIPT_IN_UPLOAD_FOLDER`,
`CODE_IN_NON_SCRIPT_FILE` and `WEB_SHELL_PATTERN`. It plans to collect
evidence, quarantine the file and notify you. `/var/www/` is among the
default `quarantine_roots` for that reason. New and changed scripts
elsewhere are left to you, since deployments add and change them.

## Limits

* **Shapes, not proof.** An attacker can write a web shell that matches none
  of the shapes; it is still reported as new or changed. Some legitimate
  tools also match.
* **Between checks.** `check` does not see a script dropped and deleted
  between two runs; `watch` does. `watch` keeps the hash and the shapes it
  found, not a copy of the file. It also looks at every file every 15
  minutes, as `check` from a timer would, so a link's target outside the
  web roots, whose changes make no event, and folders past its limit of
  65,536 watched at once (a deleted folder's watch is freed for the next)
  are still covered. A shell's commands are also seen, if a
  service runs them, by the [process ancestry watch](process-ancestry.md).
* **Code in a database** (stored templates, plugin code kept in SQL) is not
  read.
* **Files over 16 MiB** and unreadable scripts are compared by size and
  modification time instead of their contents.
