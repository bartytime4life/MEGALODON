# From your network to root

One picture shows how somebody on your network could become root on this computer. It goes from left to right: network, firewall, port, program, account, root. The worst is at the top.

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/hud-ways-in-narrow.jpg">
  <img src="../assets/docs/features/hud-ways-in.jpg" alt="A made-up map from network to root. An open notebook on port 8888 leads to root at once and is marked to close first. A key for sam also leads to root. Bob needs a password, and the firewall blocks Redis." width="1200">
</picture>

*The real panel with made-up results. On a phone the table takes the picture's place. [How it was made](../assets/docs/README.md#root-access-and-password-theft-pictures).*

It is in the HUD under **Findings**, and on the web page of the report:

```bash
sudo megalodon report --format html --output report.html
```

Where root runs the checks, only root can read their results. The HUD then says so and gives this command, because showing root's results in the HUD would let any program running as you read the way to root.

## Where it comes from

It is drawn from what three checks last saved. Nothing is opened, tried or changed to draw it.

| Check | What it gives |
| --- | --- |
| [`megalodon doors check`](open-doors.md) | Each open TCP port, the program behind it, the account it runs as, whether it asks for a password, and what this computer's [own firewall](listener-watch.md) does in front of it |
| [`megalodon keys check`](login-keys.md) | Which SSH keys sign in, and as whom |
| [`megalodon access check`](root-access.md) | What each account gets of root |

## How to read it

| Word | What it means |
| --- | --- |
| Close first | Your network gets straight to root: a service with no password whose account is as good as root, or a key that signs in as root |
| Look at this | A service with no password, or a key for an account that becomes root with no password. Also a way to root that the firewall opens to some addresses only, or a root key with limits |
| Not known | A step could not be read, is missing or is old |
| No open way seen | Nothing above was seen on this way. It is not proof that it is safe |
| Stopped | The firewall here refuses your network |

A thick line is a way to close first. A dashed box or line is not known. The table under the picture has the same facts in words, and replaces it on a phone.

A result older than three hours is a gap with its age. The checks run every hour. What you marked as intended is still drawn, because the picture shows ways and not faults.

## What it does not show

- **Signing in with a password**, over SSH or in a program that asks for one.
- **Flaws in the programs.** A web server run by root is drawn as such, but whether it can be broken into is not known here. [`megalodon vulns check`](known-vulnerable-software.md) lists known ones.
- **UDP ports**, and what your router lets in from the internet.
- **Which accounts a program lets in.** When sshd also gets keys from a program (`AuthorizedKeysCommand`), that is drawn as not known, never as no key.
- **What is inside a container.** A port sent on to one is drawn, and then it is not known.
- **More than 10 ports or 12 accounts.** The worst are kept, and the rest are counted.

## How it was tested

On 29 made-up sets of results, whose right answers were [written down first](../tests/fixtures/ways_in/README.md), and in a real browser at desktop and phone width and by keyboard. A review then found five mistakes, now fixed, each with a test that failed first. They describe those cases. They are not a measure of accuracy on your computer.
