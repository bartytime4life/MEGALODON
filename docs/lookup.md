# One lookup across your local records

Type an address, a program, a package or a CVE, and see every record of it this machine keeps, on one page.

```bash
megalodon lookup 203.0.113.7
megalodon lookup /usr/sbin/sshd
megalodon lookup openssl
megalodon lookup CVE-2024-3094
```

In the HUD, open **Evidence → Look up**. Every room's shortcut row also has **Look up**, and the address and CVE
views have a button that carries their selection there. Each record names what to look up next, so a CVE leads to the
package it is in, the package to the program that listens with it, and the program to the attacks on it.

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/hud-lookup-narrow.jpg">
  <img src="../assets/docs/features/hud-lookup.jpg" alt="The HUD looks up a made-up address. One of six places has four records of recorded traffic. The other five say that nothing is kept there." width="1200">
</picture>

*Made-up data. The real page at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc), with a yellow strip added to the picture. The answer comes from a store of made-up traffic.*

It reads only what is already kept. It runs no check, opens no connection, resolves no name, asks no model and
changes nothing.

## What it asks

| Looked up | Places asked |
|---|---|
| Address | incidents and responses, blocks in force, check results, threat lists, recorded traffic, what is normal here |
| Program or package | incidents and responses, blocks in force, fixes on this machine, check results, the installed package, what is normal here, program starts, Ubuntu security notices; for a name, threat lists too |
| CVE | fixes on this machine, incidents and responses, known exploited flaws, check results, Ubuntu security notices, likelihood of attack, the CVE record |

An attack seldom names a CVE. An incident is listed for a CVE or a package when the service it attacked runs that
code, as the last `megalodon vulns check` recorded it, and the page says that this is the link.

A package or program name is matched as a name or at the end of a path, never as a word in a sentence.

## What an empty answer means

Every place asked is listed, also when it has no record. It then says which of these it was:

| Shown | Meaning |
|---|---|
| Read in full: no record of it | The place was read to its end |
| No record of it in what could be read | Part was not read, or was never recorded; the note says which |
| Nothing is kept here | That part of MEGALODON never ran or keeps nothing for this account |
| Could not be read | The record is damaged or not this account's; the other places still answer |

None of them says the value is harmless.

## Limits

- At most 12 records are shown for each place. The rest are counted.
- Recorded traffic is read newest first for at most four seconds. What there was no time for is said. Incidents
  cover everything the response engine still keeps.
- Traffic an installed HUD recorded in about the last hour is in a file only that HUD reads. Use its Look up panel;
  the terminal command reads the finished files and says that the newest one was left out.
- Command lines are never shown, because they can hold private arguments. The page counts starts and gives the
  `megalodon commands show` command.
- Packet capture files, saved case files, Nmap and osquery inventories, sensor databases given by hand, AI receipts
  and other accounts' records are not looked through. The page says so each time.
- Where root runs the checks, root keeps the results. The page then gives the `sudo … lookup` command.
- The HUD answers a lookup only for the local account that runs it, never as root, one at a time.

`--format json` prints the `megalodon-lookup-v1` record, which has no authority to act (`action_authority` is
`none`). The command ends with 0 when it could look, whatever it found, and 2 when the value or settings are refused.

Tests use synthetic records and documentation addresses. How fast and how complete a lookup is on a long-used PC has
not been measured.
