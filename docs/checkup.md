# One checkup, one page to send

`megalodon checkup` runs the read-only checks once and writes one page that you can send to whoever helps you. The page has no account names, computer names, addresses, folders, sites or key details in it.

```bash
megalodon checkup --with-administrator
```

Linux only. It usually takes under a minute, and longer on a computer with many programs. If you installed before January 2, [update](updating.md) first.

## What you get

The page is printed on the screen, so you can read all of it before you copy it. Both files are also in a new folder in your home folder, named `megalodon-checkup-` and the time. Only your account can open it.

| File | For whom | What is in it |
| --- | --- | --- |
| `to-send.txt` | To send | Names of checks and rules that MEGALODON ships with, counts, how long each check took, versions, and why a check could not look everywhere |
| `full.json` | Only you | Everything the checks printed, **with** names, addresses and folders |

The page is built by adding things from a fixed list. Nothing is copied from a check and then cleaned. What a check says that is not on the list is counted as "text left out", so you can see that there is more in your own file.

## What it runs

| Check | The command it runs | Needs root |
| --- | --- | --- |
| Password guessing in the sign-in log | `auth-review` | On most computers |
| Programs against their packages | `binaries verify` | No |
| Security updates waiting | `vulns check` | To see every program |
| Whether the clock can be trusted | `clock check` | No |
| AI assistants steered from elsewhere | `assistants check` | To see every account |
| Services with no password | `doors check` | To see every program and the firewall |
| Who can become root | `access check` | Yes |
| SSH keys that can sign in | `keys check` | Yes |
| Folders where Discord, Telegram and Thunderbird keep sign-ins | Folder names only, no file is opened | No |
| What is watching, and what is off | `defense status` | Runs once for you and once for root |

Checks that need a baseline you take first are named at the end of the page and not run.

## The part that needs administrator rights

The app on your desktop must never run with `sudo`, because programs running as you could change it. So `--with-administrator` asks `sudo` to run **root's own copy** in `/usr/local/bin`, which [INSTALL.md](../INSTALL.md) sets up, and runs the rest from your copy. That is why one line covers both. It takes only the lines for the page from root's copy, and checks them against the same list again. Root's full answers stay in root's home folder.

Before it asks `sudo`, it checks that only root can change that copy, the Python that runs it and everything that Python loads. If root's copy is missing, not set up as INSTALL.md says, or can be changed by another account, `sudo` is not asked. Then, or if that copy is too old, the page says so, and your own checks still run. Leave the option out and nothing asks for a password.

## What it never does

It takes no baseline, turns nothing on, records no traffic, downloads nothing, sends nothing and changes no setting. What counts as new "since you last looked" stays as it was. The checks still save their latest result for `megalodon report`, as they always do. `doors check` talks to services on this computer, as it does by itself.

## How to read the page

| Words | Meaning |
| --- | --- |
| found something | At least one rule matched. It is a reason to look, not proof of an attack |
| could not look everywhere | Part of it could not be read. It comes first on the page |
| found nothing | Nothing matched in what was read. It does not prove that the computer is safe |
| failed, not run | No answer, with the reason |
| counted | A list where nothing counts as a finding |

A check that crashes or takes too long is stopped and named, and the others still run. The command ends with 0 once both files are written, also when something was found.

## How it was tested

On [made-up answers](../tests/fixtures/checkup/README.md) written down first, and with made-up names, addresses, folders and key comments planted in every answer. None reached the page. It also ran in the cloud as an ordinary account with a root copy. It has not run on a real person's computer.
