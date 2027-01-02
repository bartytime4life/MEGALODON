# If you think someone broke in

[Help center](help-center.md) · [Incident timeline](incident-timeline.md) · [Evidence](evidence-collection.md)

Work through these in order. MEGALODON shows the same steps under a HIGH or
CRITICAL incident (`megalodon timeline show`). It gathers and lists. It does not
remove anything, change a password or sign anybody out for you.

If an attack run by a program is thrown out, it can be back within minutes from
another address. So look for every way in first, and close them together.

## 1. Save the evidence

```bash
sudo megalodon evidence collect
```

It takes under a minute. Write the `manifest_sha256` it prints on another device:
with it you can show later that the evidence was not changed. **If damage is
still being done, such as files being encrypted, do step 2 first.**

## 2. Cut the computer off from the network

Pull the cable or turn off Wi-Fi. Leave the computer on, because programs that
live only in memory are lost when it is turned off. Do not rely on blocking one
address. For a rented server, close the network in the provider's own console, or
you may lock yourself out.

## 3. Look for every way back in

Look at all of them before you remove any. These only read:

```bash
sudo megalodon webroot check
```

```bash
sudo megalodon persistence scan
```

```bash
sudo megalodon persistence check
```

```bash
sudo megalodon access check
```

```bash
sudo megalodon keys check
```

```bash
sudo megalodon timeline names
```

They look for planted web pages, startup entries, accounts and ways to root, and
SSH keys. The last one lists [names seen in real break-ins](incident-timeline.md#names-published-from-real-break-ins),
which are clues and not proof. `webroot check` and `persistence check` compare with
a baseline recorded earlier. Without one they say so: then read the web folders
yourself, and do not record a baseline until the computer is clean.

## 4. Remove them together

Remove what you found in one go, then close the hole they came through: update the
program, or take it off the internet. **If someone had full control (root), do not
clean up. Reinstall, and bring back only data, from a backup made before it
started.** Nothing on that computer can be trusted to tell you it is clean.

## 5. Replace the secrets

Use another, clean computer to make the new ones.

```bash
sudo megalodon secrets reach --incident 3f9a1c
```

Use your incident's ID, or `--account www-data`. It lists
[what to replace and in which order](exposed-secrets.md#after-a-break-in-what-to-replace).
Changing a key is not always enough: end the sessions and temporary access made
with the old one too.

## 6. Watch for 30 days

Connect it again, keep the [scheduled checks](scheduling.md) on, and look at the
incidents:

```bash
megalodon timeline list --hours 720
```

An incident says when it [may be the same attacker coming back](incident-timeline.md#did-it-come-back).

## What MEGALODON cannot help with

It does not read the records of cloud services. Check those yourself, and do it
early, because some keep them for only days or weeks:

| Where | Look for |
| --- | --- |
| Microsoft 365 and Entra | Sign-in log and audit log: new apps, mail rules and administrators |
| AWS | CloudTrail: new access keys, users and roles |
| Azure | Activity log: new role assignments and keys |
| Google Cloud | Cloud Audit Logs: new service account keys |
| GitHub and GitLab | Security or audit log: new tokens, deploy keys and workflow changes |
| Your router | New port forwards, administrators and DNS servers |

If people's personal data may have been taken, or you run this for others, ask for
professional help before you remove anything. There can be a duty to report it.

## Rehearse it

```bash
megalodon drill --stories
```

The story `thrown-out-and-back` plays a break-in in a temporary folder: a planted
page, six startup entries, a readable made-up key, a block, and the same page back
two hours later. It passes when the return is linked to the first incident, the six
entries are told as one group, and the key is on the list to replace. The block is
only written in a made-up journal. Nothing real is read, blocked or changed, and a
passing rehearsal does not prove how it does in a real attack.
