# Keys that open this computer

An SSH key somebody added years ago opens the door as well today as it did then. `megalodon keys` lists every key that can sign in to this computer, for each account, and when it was last used.

```bash
sudo megalodon keys check
```

Run it as root. Another account can read only its own key files. It changes nothing, and it tries no key.

## What it lists

For each key: the account, the name written beside it, its fingerprint, the file and line, and its limits. Limits are the addresses it may come from (`from=`), the one command it may run (`command=`) and the day it ends (`expiry-time=`). A command that holds a password or token is shown by its program only.

| Last use | What it means |
| --- | --- |
| `last_used` | The last sign-in with this key, for this account, in the logs |
| `not_seen_since` | No sign-in with it in the logs, which go back to this date without a break |
| both empty | Not known. The logs are missing, cannot be read, or leave sign-ins out |

It never says a key is unused. Ubuntu keeps about four weeks of sign-in logs, so a key used twice a year looks the same as one nobody uses. The results say so when the logs are that short.

`gaps` is what could not be read this time. `coverage_scope` is what it cannot know here however often it runs, such as what came before the oldest log. The report shows both. Only `gaps` keeps an earlier finding open.

## What it raises

| Finding | Severity | What to do |
| --- | --- | --- |
| A key opens root directly | Medium, or low with `from=` or `command=` | Sign in as yourself and use `sudo`, then take the line out of the file |
| One key opens several accounts | Medium | Give each account or person its own key |
| A private key here has no passphrase | Medium, or high if it opens another account on this computer | `ssh-keygen -p -f FILE` gives it one |

For a private key it says where the file is, never what is in it. A key held in a security key, such as a YubiKey, is not raised, because the file is no use without it.

Some of these are meant to be there, such as the key of a backup job. Mark one with the `allow_as` shown beside it:

```bash
sudo megalodon keys allow private:/root/.ssh/backup
```

It stays quiet from then on, and is raised again only if it changes, in any of its options. A new password inside its command does not count: nothing made from a password is kept. The marks are in `~/.config/megalodon/login-keys.json`. Each account has its own, so use `sudo` for both commands.

Once root's schedule is installed again, the check runs every hour. Its results are in the [security report](security-report.md).

## What it does not see

- **Logs kept only in the journal.** It reads `/var/log/auth.log` or `/var/log/secure` and their older copies, as the [login watch](login-watch.md) does.
- **Keys from a program** (`AuthorizedKeysCommand`) and the accounts a signing key opens. Both are named, not listed.
- **Who sshd lets in by name.** `AllowUsers` and the like are pointed out, not applied. Inside a `Match` block, settings such as `PermitRootLogin` are not judged, and the key is then counted as open.
- **A second sshd.** When one is started with its own settings file, its keys are listed. Which of them it turns away is not judged, so they are counted as open.
- **Sign-ins that do not name the key.** With `FingerprintHash md5`, an old sshd, or more than one step (`AuthenticationMethods`), when a key was last used is not known. The same goes where a `Match` block asks for more steps or changes what is logged, and where part of sshd's settings cannot be read. The results say so.
- **File permissions.** sshd ignores a key file that others can change. Such a key is still listed.
- **Which key an older private key file is.** Where the file does not say, the `.pub` beside it counts only if the private key holds that same public key. Otherwise the accounts it opens are not known, and the finding says so.
- **Private keys outside `~/.ssh`.** [Exposed secrets](exposed-secrets.md) finds those that others can read.
- **Other SSH servers**, such as dropbear.

## How it was tested

On 34 made-up computers, whose right answers were [written down first](../tests/fixtures/login_keys/README.md), four of them after a review found mistakes in the first version. Then 31 key lines were tried on a real OpenSSH 10.2 server on Ubuntu 26.04, one sign-in each. That found two mistakes, now fixed: a comma at the end of the options is fine by sshd, and an option given twice is not. Three are listed as open although the sign-in there failed: one limited to another address with `from=`, one with a `permitopen=` sshd cannot read, and a signing key, which opens accounts only through what it signs. 18 private keys made by `ssh-keygen`, half with a passphrase, were all told apart. A second review found four more mistakes, now fixed, each with a test that failed first. For one of them, 16 older-form keys made by `ssh-keygen` 9.6 were tried: the 8 without a passphrase were matched to their own `.pub` and never to another key's.

These describe those cases. They are not a measure of accuracy on your computer.
