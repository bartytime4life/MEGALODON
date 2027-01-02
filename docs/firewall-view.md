# Is a firewall in front of it

`megalodon listeners`, `doors` and `exposure rank` name the programs that other computers could connect to. Beside each port they now say what this computer's own firewall does in front of it.

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/firewall-answers-narrow.svg">
  <img src="../assets/docs/features/firewall-answers.svg" alt="Five answers: blocked, some, allowed, no firewall and not known. Docker can keep a port open although ufw says deny. Your router's own rules cannot be seen from here." width="1200">
</picture>

| Answer | What it means |
| --- | --- |
| `blocked` | Every way through the rules ends in a drop or a refusal |
| `allowed` | The firewall lets your network reach it. If only IPv4 or only IPv6 is let in, it says which |
| `some` | Only some addresses get in, or only through one network card. It lists them |
| `no_firewall` | No rule on this computer could stop anything on the way in |
| `not_known` | The rules could not be read, or were too complicated to be sure about. It says why |

Run the checks as root. Only root can read the firewall's rules:

```bash
sudo megalodon listeners check
```

```bash
sudo megalodon doors check
```

The answers are in the results under `firewall`, with one entry for each port. `published` lists the ports that a rule sends on to a container, also where no program here listens on them.

## What it changes

- A finding keeps its place on the list and its severity, whatever the firewall does. Rules change, and a program that lets anyone in is still open to whatever gets past them.
- `exposure rank` puts a blocked service lower **among the others**, and says why. It uses the answer from the last `doors check`.
- Nothing is sent, and no rule is added or changed.

## Your network, not the internet

It says "your network" on purpose. Your home router has rules of its own, and they cannot be seen from this computer. A port that is `allowed` here may still be closed to the internet, and one that is `blocked` here is blocked for both.

## Docker and `ufw`

Docker sends a published port to its container before `ufw`'s rules are reached. So `ufw status` can say "deny" while the port is open. The check follows Docker's own path and answers `allowed`. To keep a published port on this computer only, publish it as `127.0.0.1:8080:80`.

## How it decides

It reads the live rules with `nft -j list ruleset`, and with `iptables-save` where iptables wrote a rule that nft cannot spell out. That covers `ufw`, `firewalld`, Docker and rules written by hand. It then follows a first packet through them in the kernel's order, for every sender address at once. Where a rule depends on something it does not judge, it follows both ways. It answers only if both end the same. A wrong "blocked" would be the worst mistake here, so anything else is `not_known`.

It does not judge:

- rules about the sender's port, hardware address or owner, the time of day, packet contents, or marks;
- address lists kept in `ipset`, and modules it does not know;
- rules on a network card (`ingress`) or on a bridge;
- filters outside these rules, such as eBPF programs and a cloud provider's firewall;
- a container's own rules, and rules about what this computer sends back.

A rate limit counts as `allowed`, and so does a ban list on an otherwise open port. The answer is for the moment of the check. A network card that is off then is not covered.

## How it was tested

On real firewalls in a small virtual machine: no firewall, `ufw`, `firewalld`, Docker with and without its helper program, rules for one address, a hole for IPv6 only, and rule sets too complicated to judge. The 25 set-ups and their right answers were [written down first](../tests/fixtures/firewall_view/README.md). In each one, two neighbours tried to connect, and the answer was compared with what got through.

Random rules were tried as well. `tools/firewall_random.py` makes up a rule set, loads it into a real kernel and lets both neighbours connect to four ports. Earlier rounds found wrong answers, and each was fixed. The final version had none in 579 rule sets over IPv4, with two different starting numbers. It said `not_known` for about one port in six of these, which are far stranger than most real rules. IPv6 was tried only in the 25 set-ups.

These describe those set-ups. They are not a measure of accuracy on your computer.
