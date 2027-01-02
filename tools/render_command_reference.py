"""Write docs/command-reference.md from the command-line parser itself.

    PYTHONPATH=. python tools/render_command_reference.py          # write
    PYTHONPATH=. python tools/render_command_reference.py --check  # compare

Names and one-line descriptions come from `megalodon.cli`. Only the grouping
and the guide links are kept here. A command missing from FAMILIES is an error,
so a new command cannot be left out quietly.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
TARGET = "docs/command-reference.md"

# family: (what it is for, {command: guide or None})
FAMILIES = {
    "Start and look around": ("Open the workspace, check this copy and try it safely.", {
        "hud": "gui-quick-start.md", "dashboard": "dashboard-operations.md", "run": "reference-manual.md#event-input",
        "drill": "self-test-drill.md", "report": "security-report.md", "checkup": "checkup.md", "review": "security-report.md",
        "lookup": "lookup.md", "timeline": "incident-timeline.md", "defense": "attack-stages.md", "readiness": "tool-readiness.md", "capabilities": "platform-baseline.md",
        "posture": "local-posture.md", "detectors": "threat-detection.md", "stage0-status": "current-state.md",
        "hub-plan": "integration-hub.md", "automation-preview": "automation-contract.md"}),
    "Watch the network": ("Who is listening, what connects out and what keeps a rhythm.", {
        "listeners": "listener-watch.md", "egress": "egress-watch.md", "doors": "open-doors.md",
        "exposure": "exposure-rank.md",
        "assistants": "ai-assistants.md", "pressure": "pressure-check.md",
        "rhythm": "rhythm-check.md", "watchlist": "threat-detection.md", "feeds": "threat-feeds.md",
        "sigma": "sigma-rules.md", "web-exposure": "web-exposure.md", "web-review": "host-tripwires.md",
        "web-crashes": "host-tripwires.md"}),
    "Watch this computer": ("Changes to startup, programs, logs, devices and settings.", {
        "persistence": "persistence-watch.md", "extensions": "extensions-check.md",
        "logwatch": "log-integrity.md", "binaries": "binary-integrity.md",
        "rootkit": "rootkit-check.md", "ebpf": "ebpf-watch.md", "ancestry": "process-ancestry.md",
        "exec-graph": "exec-graph.md", "commands": "command-log.md", "devices": "device-watch.md",
        "webroot": "webroot-watch.md", "containers": "container-watch.md", "hardening": "hardening-drift.md",
        "boot": "boot-integrity.md", "tpm": "measured-boot.md", "clock": "clock-quality.md"}),
    "Protect accounts and secrets": ("Sign-ins, credentials, certificates and keys.", {
        "access": "root-access.md", "keys": "login-keys.md", "logins": "login-watch.md", "auth-review": "host-tripwires.md", "credentials": "credential-watch.md",
        "secrets": "exposed-secrets.md", "trust": "trust-store.md", "crypto": "crypto-inventory.md",
        "canary": "host-tripwires.md", "trap": "trap-trail.md"}),
    "Check files and software": ("Malware, ransomware, packages and known flaws.", {
        "malware": "malware-check.md", "yara": "file-inspection.md", "ransomware": "ransomware-watch.md",
        "memory": "memory-capture.md", "vulns": "known-vulnerable-software.md", "packages": "package-sources.md",
        "apk": "apk-review.md", "firmware": "firmware-keys.md", "mail": "mail-check.md"}),
    "Look things up": ("Reference data kept on this computer.", {
        "cve": "cve-records.md", "epss": "epss.md", "attack": "security-knowledge.md",
        "misp": "misp-export.md", "siem": "siem-export.md", "intel": "reference-manual.md#commands"}),
    "Respond, with your approval": ("Decide, act and undo. Acting is off until you turn it on.", {
        "respond": "response-engine.md", "enforce": "enforcement.md", "guardian": "guardian.md",
        "alerts": "off-machine-alerts.md", "evidence": "evidence-collection.md", "firewall-plan": "reference-manual.md#linux-firewall-boundary",
        "firewall-install": "reference-manual.md#linux-firewall-boundary",
        "block": "reference-manual.md#linux-firewall-boundary"}),
    "Run it every day": ("Schedules, several machines and proof that the watch is still on.", {
        "schedule": "scheduling.md", "fleet": "fleet.md", "heartbeat": "tamper-detection.md",
        "tamper": "tamper-detection.md", "assets": "fleet.md", "recovery": "host-backup-evidence.md"}),
    "Look after saved data": ("Back up, restore and move the evidence database.", {
        "database-backup": "sqlite-recovery-contract.md", "database-restore": "sqlite-recovery-contract.md",
        "database-migrate": "reference-manual.md#local-dashboard-and-storage", "database-reconcile": "ingestion-integrity.md",
        "database-reconciliation-status": "ingestion-integrity.md"}),
    "Local AI, on hold": ("Checks and preparation only. General AI analysis stays UNBOUND.", {
        "ai": "local-ai-integrations.md"}),
}


# The parser gives these no one-line help.
WITHOUT_HELP = {"hud": "Open the local workspace in your browser"}


def choices(parser):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            words = {item.dest: item.help or "" for item in action._choices_actions}
            return {name: (words.get(name, ""), child) for name, child in action.choices.items()}
    return {}


def commands():
    from megalodon.cli import build_parser
    found = choices(build_parser())
    listed = [name for _, group in FAMILIES.values() for name in group]
    if sorted(listed) != sorted(found):
        raise SystemExit("Update FAMILIES in tools/render_command_reference.py: "
                         f"{sorted(set(found) ^ set(listed)) or 'a command is listed twice'}")
    return found


def sentence(text):
    text = " ".join(text.split()).replace("|", "\\|").replace("<", "&lt;")
    return text[:1].upper() + text[1:]


def anchor(title):
    return title.lower().replace(",", "").replace(" ", "-")


def render():
    found = commands()
    subs = sum(len(choices(child)) for _, child in found.values())
    out = [
        "# Command reference", "",
        "[Help center](help-center.md) · [How it works](how-it-works.md) · [Install](../INSTALL.md) · [App suite](app-suite.md)", "",
        f"MEGALODON has **{len(found)} commands** with {subs} actions between them. You need none of them to use the "
        "HUD. This page is written from the program's own command list, so the names match the source it ships with.", "",
        "<picture>", '  <source media="(max-width: 600px)" srcset="../assets/docs/client/commands-narrow.svg">',
        '  <img src="../assets/docs/client/commands.svg" alt="All commands, grouped into ten families by purpose." width="1200">',
        "</picture>", "",
        "## Before you type one", "",
        "```bash", "megalodon --version", "megalodon report --help", "```", "",
        "- **`megalodon: command not found`?** [Add the terminal command](../INSTALL.md#run-megalodon-commands-in-a-terminal).",
        "- **Add `--help` to anything.** It prints the options for that command and changes nothing.",
        "- **`baseline`, then `check`, then `accept`.** Most watches learn what is normal, report what changed, and wait "
        "for you to accept a change you recognize.",
        "- **`sudo` needs its own copy.** Never run the desktop copy as root. "
        "[Set up the root-owned copy](../INSTALL.md#commands-that-start-with-sudo).",
        "- **An exit code of 1 often means \"something to look at\"**, not a crash. The command's guide says which.", "",
        "## Five to try first", "",
        "| Command | What you get | Changes anything? |", "| --- | --- | --- |",
        "| `megalodon drill --fixtures-only` | A self-test on made-up data in temporary folders | No |",
        "| `megalodon report` | One plain-language summary of every check you have run | No |",
        "| `megalodon doors check` | Services on this computer that let anyone in | No. It asks each local service one question |",
        "| `megalodon vulns check` | Security fixes waiting to be installed | No |",
        "| `megalodon schedule plan` | What a daily schedule would run, and what it still needs | No. `install --yes` is separate |", "",
        "## Find a command", "",
        " · ".join(f"[{title}](#{anchor(title)})" for title in FAMILIES), ""]
    for title, (purpose, group) in FAMILIES.items():
        out += [f"## {title}", "", purpose, "", "| Command | What it does | Actions |", "| --- | --- | --- |"]
        for name, guide in group.items():
            help_text, child = found[name]
            help_text = help_text or WITHOUT_HELP[name]
            actions = ", ".join(f"`{item}`" for item in choices(child)) or "—"
            out.append(f"| [`{name}`]({guide}) | {sentence(help_text)} | {actions} |")
        out.append("")
    out += ["## Keep this page current", "", "```bash",
            "PYTHONPATH=. python tools/render_command_reference.py", "```", "",
            "Run it from a checkout after adding or renaming a command.", ""]
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    text, path = render(), ROOT / TARGET
    if args.check:
        same = path.is_file() and path.read_text(encoding="utf-8") == text
        print("current" if same else f"{TARGET} is out of date; run this tool without --check")
        return 0 if same else 1
    path.write_text(text, encoding="utf-8")
    print(f"wrote {TARGET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
