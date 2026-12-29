# The app suite

[Project home](https://github.com/bartytime4life/MEGALODON/blob/main/README.md) · [Install MEGALODON](install.md) · [How it works](how-it-works.md) · [Download details](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md) · [Help center](help-center.md)

MEGALODON works on its own. It can also use well-known security tools you may already run. This page says what each one adds, who makes it, what its license asks of you, and how to add or remove it.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/app-suite-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/app-suite.svg" alt="Companion apps grouped by job: read the network, check this PC, act with approval, explain on hold, look things up and pass it on." width="1200">
</picture>

Every app here is made by someone else, and none is bundled with MEGALODON. A name on this page does not mean its maker endorses this project.

## Which ones do I need?

| I want to… | Start with |
| --- | --- |
| Look around with sample data | Nothing. The core is enough |
| See live connections on this PC | Nothing extra. Add **TShark** for packet fields |
| Keep a history of who talked to whom | **Zeek** |
| Get alerts for known attacks | **Suricata** |
| Scan downloads for malware | **ClamAV** |
| Check how well this PC is locked down | **Lynis** and **AIDE** |
| Open a capture and read it by hand | **Wireshark** |
| Block an address for a while (Linux) | **nftables** |

## Add an app

**Linux.** Open **Setup → Apps**, search for the app and expand its card. **Install** asks for your approval first. **osquery** opens a guide. On Ubuntu, see [Zeek setup](https://github.com/bartytime4life/MEGALODON/blob/main/docs/zeek-hud.md) for the HUD sampler.

If you installed revision `0a23b800` from the README, the Zeek card opens a guide. [Update MEGALODON](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#linux-application-only) before following the HUD installation steps.

**Windows.** Open **Setup → Apps** in the MEGALODON window. It offers Suricata, Npcap, Git, Ollama, Wireshark, Nmap, ClamAV and osquery.

**Mac.** Follow [Mac apps by feature](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md#which-apps-do-i-need).

Then choose **Check presence**. An app that is present still needs data to read. If its view stays empty, use [the readiness steps](https://github.com/bartytime4life/MEGALODON/blob/main/docs/companion-setup.md#readiness-ladder).

> [!IMPORTANT]
> Some packages start a service or a timer when you install them, on their own terms. Suricata may start listening, and Lynis may schedule an audit. The card tells you before you install.

## Read the network

| App | What it adds | Get it | License |
| --- | --- | --- | --- |
| **Zeek** | A clear log of every connection, which MEGALODON imports. On supported Ubuntu versions, [Setup can install it for the HUD](https://github.com/bartytime4life/MEGALODON/blob/main/docs/zeek-hud.md). Or [build the offline version yourself](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-manual.md#3-build-zeek-as-a-private-non-service-producer) | [zeek.org](https://zeek.org/get-zeek/) | BSD-style |
| **Suricata** | Alerts when traffic matches a known attack. [Set it up](https://github.com/bartytime4life/MEGALODON/blob/main/docs/installing-suricata.md) | [suricata.io](https://suricata.io/download/) | GPL-2.0 |
| **TShark** | Packet fields for the live view, without contents. [Capture settings](https://github.com/bartytime4life/MEGALODON/blob/main/docs/support-configuration.md) | [wireshark.org](https://www.wireshark.org/download.html) | GPL-2.0 |
| **Wireshark** | A window for reading a capture by hand. Captures hold packet contents, so keep them private | [wireshark.org](https://www.wireshark.org/download.html) | GPL-2.0 |
| **Scapy** | A second way to read packets, inside Python | [scapy.readthedocs.io](https://scapy.readthedocs.io/en/latest/installation.html) | GPL-2.0 |
| **Npcap** (Windows) | Lets Suricata and Wireshark see packets on Windows | [npcap.com](https://npcap.com/) | [Its own license](#using-the-suite-at-work) |

## Check this computer

| App | What it adds | Get it | License |
| --- | --- | --- | --- |
| **ClamAV** | Finds known malware in folders you choose. [Malware check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/malware-check.md) | [clamav.net](https://www.clamav.net/downloads) | GPL-2.0 |
| **ClamTk** | A simple window for ClamAV on Linux | [Project page](https://github.com/dave-theunsub/clamtk) | GPL or Artistic |
| **Lynis** | A security audit with suggestions. [Host security](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-security.md) | [cisofy.com](https://cisofy.com/lynis/) | GPL-3.0 |
| **AIDE** | A snapshot of important files, and what changed since | [aide.github.io](https://aide.github.io/) | GPL-2.0 |
| **osquery** | Asks the computer questions, such as which programs start by themselves | [osquery.io](https://osquery.io/downloads/official) | Apache-2.0 or GPL-2.0 |
| **Nmap** | Lists devices on a private network you own | [nmap.org](https://nmap.org/download) | [Its own license](#using-the-suite-at-work) |

## Act, explain and pass it on

| App or service | What it adds | Get it |
| --- | --- | --- |
| **nftables** (Linux) | Blocks an address for a limited time, if you allow it. [Enforcement](https://github.com/bartytime4life/MEGALODON/blob/main/docs/enforcement.md) | [netfilter.org](https://netfilter.org/projects/nftables/index.html) |
| **Ollama** with a Qwen model | Tests a local model. General AI analysis stays **UNBOUND**, so it cannot explain live findings. MIT license; each model has its own. [Local AI](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-integrations.md) | [ollama.com](https://ollama.com/download) |
| **Slack, Discord, ntfy, syslog or your own webhook** | Sends an alert to the place you choose. [Set up alerts](https://github.com/bartytime4life/MEGALODON/blob/main/docs/off-machine-alerts.md) | Your own account or server |
| **MISP** | Writes a file you can import into MISP. It sends nothing. [MISP export](https://github.com/bartytime4life/MEGALODON/blob/main/docs/misp-export.md) | [misp-project.org](https://www.misp-project.org/) |
| **A security log tool (SIEM)**, such as Elastic | Writes your findings to a file in a common format, ECS or OCSF. You load the file yourself. [SIEM export](https://github.com/bartytime4life/MEGALODON/blob/main/docs/siem-export.md) | Your own tool |

SIEM export and the web server logs below are newer than the [setup version](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#get-megalodon). [Update](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) first.

## Read your web server's log

If you run a web site, MEGALODON can read the log your web server already writes and look for scans, password guessing and floods. It installs nothing on the server.

| Web server | What to know |
| --- | --- |
| **nginx**, **Apache** | The usual log formats work |
| **Caddy**, **Traefik** | Their JSON logs work |
| **HAProxy** | Needs `option httplog` |
| **IIS** (Windows) | Tested only on lines made from Microsoft's description, not on a real server |

If it cannot read most of a log, it should say so. [What works, what reports a gap and what is wrong today](https://github.com/bartytime4life/MEGALODON/blob/main/docs/supported-systems.md#web-server-logs) · [Set it up](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-tripwires.md#web-log-review-web-review)

## Look things up

| Source | What it answers | Terms to know |
| --- | --- | --- |
| [MITRE ATT&CK](https://attack.mitre.org/) | What is this technique called? | MITRE's terms of use, with attribution |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Is this flaw being attacked now? | CC0 |
| [CVE records](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cve-records.md) | What does this flaw affect? | CVE terms of use |
| [FIRST EPSS](https://github.com/bartytime4life/MEGALODON/blob/main/docs/epss.md) | How likely is an attack soon? | Credit FIRST |
| [ransomware.live](https://www.ransomware.live/) | Which groups are active? | **Non-commercial use only**, with credit |
| [DB-IP City Lite](https://db-ip.com/db/download/ip-to-city-lite) | Roughly where is this address? | CC BY 4.0, with credit |

[Every source and its license](https://github.com/bartytime4life/MEGALODON/blob/main/docs/security-knowledge.md)

## Remove an app

Removing MEGALODON never removes these, because other programs may use them. Remove one only if nothing else needs it.

| App | Ubuntu command |
| --- | --- |
| TShark | `sudo apt-get remove --no-install-recommends tshark` |
| Suricata | `sudo apt-get remove --no-install-recommends suricata` |
| ClamAV | `sudo apt-get remove --no-install-recommends clamav` |
| Nmap | `sudo apt-get remove --no-install-recommends nmap` |
| Lynis | `sudo apt-get remove --no-install-recommends lynis` |
| AIDE | `sudo apt-get remove --no-install-recommends aide` |
| Wireshark | `sudo apt-get remove --no-install-recommends wireshark` |
| ClamTk | `sudo apt-get remove --no-install-recommends clamtk` |
| Qwen model only | `OLLAMA_HOST=127.0.0.1:11434 ollama rm qwen2.5:7b` |

- **Scapy** lives inside MEGALODON's own Python environment. Copy the exact command from its card in **Setup → Apps**. Uninstalling MEGALODON also removes it.
- **nftables** may hold your firewall. MEGALODON gives no removal command for it on purpose. [Clear MEGALODON's own blocks](https://github.com/bartytime4life/MEGALODON/blob/main/docs/enforcement.md) instead.
- **Zeek** built for the HUD sits in `~/.local/zeek-8.0.12`. The offline build uses the private folder you chose. Delete that folder after checking its path.
- **osquery** and **Ollama** follow their publisher's removal steps.
- **Windows.** Open **Settings → Apps → Installed apps** and choose the app.

`apt-get remove` keeps an app's settings files. Your scan reports, captures and AIDE baseline stay too.

## Using the suite at work

MEGALODON itself is [Apache-2.0](https://github.com/bartytime4life/MEGALODON/blob/main/LICENSE), so you can use it commercially. The apps have their own rules. Three matter most to a business:

- **Npcap** is not open source. Its free license covers use on [up to five computers, with a few exceptions](https://npcap.com/oem/). More computers, or shipping it inside a product, needs a paid license.
- **Nmap** has [its own public source license](https://nmap.org/npsl/). Building it into a commercial product needs [an OEM license](https://nmap.org/oem/).
- **ransomware.live** data is for non-commercial use. Leave the Incident atlas's ransomware.live source off for client work unless you have their permission.

Licenses for Wireshark, Suricata, Scapy, AIDE, ClamAV, ClamTk, Zeek, osquery, Lynis, Ollama, Npcap and Nmap were read from their publishers on December 23, 2026. For nftables and any AI model, check the publisher. This is a summary, not legal advice.

---

*This page is made from [`docs/app-suite.md`](https://github.com/bartytime4life/MEGALODON/blob/main/docs/app-suite.md). Change it there.*
