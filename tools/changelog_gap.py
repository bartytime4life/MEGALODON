"""List merges on main that CHANGELOG.md does not cover yet. Read-only, and only a report.

    python tools/changelog_gap.py                 # compare with this copy's origin/main
    python tools/changelog_gap.py --branch HEAD

It reads the cutoff commit the changelog states and asks the local Git history what came
after it. It contacts nothing, so run `git fetch origin main` first. A gap is not a failure:
the exit code is 0 for "up to date", for "behind" and for "cannot tell".
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CUTOFF = re.compile(r"^Covers `main` through commit `([0-9a-f]{40})`\.$", re.MULTILINE)


def git(root, *words):
    """Return Git's answer, or None when it has none."""
    done = subprocess.run(("git", "-C", str(root), *words), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    return done.stdout.strip() if done.returncode == 0 else None


def report(root, changelog, branch):
    """Say which first-parent commits the changelog has not reached, or why that is unknown."""
    stated = CUTOFF.findall(changelog)
    if len(stated) != 1:
        return {"status": "UNKNOWN", "reason": "The changelog must state exactly one cutoff commit."}
    cutoff = stated[0]
    result = {"cutoff": cutoff, "branch": branch}
    tip = git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", branch + "^{commit}")
    if not tip:
        return {**result, "status": "UNKNOWN", "reason": "This copy has no such branch."}
    result["tip"] = tip
    # A shallow clone, as CI uses, may lack the cutoff. That is not the same as "nothing is missing".
    if git(root, "cat-file", "-e", cutoff + "^{commit}") is None:
        return {**result, "status": "UNKNOWN",
                "reason": "This copy does not hold the cutoff commit. Run: git fetch --unshallow origin main"}
    if git(root, "merge-base", "--is-ancestor", cutoff, tip) is None:
        return {**result, "status": "UNKNOWN", "reason": "The cutoff commit is not part of this branch's history."}
    log = git(root, "log", "--first-parent", "--format=%h%x09%cs%x09%s", f"{cutoff}..{tip}")
    if log is None:
        return {**result, "status": "UNKNOWN", "reason": "Git could not list the history."}
    missing = [dict(zip(("commit", "date", "subject"), line.split("\t", 2), strict=True))
               for line in log.splitlines()]
    return {**result, "status": "BEHIND" if missing else "UP_TO_DATE", "missing": missing}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--branch", default="origin/main", help="the branch to compare with (default origin/main)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    options = parser.parse_args()
    found = report(ROOT, (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), options.branch)
    if options.json:
        print(json.dumps(found, indent=2))
    elif found["status"] == "UNKNOWN":
        print("Cannot tell what is missing. " + found["reason"])
    elif found["status"] == "UP_TO_DATE":
        print(f"The changelog covers {options.branch} ({found['tip'][:8]}).")
    else:
        print(f"{len(found['missing'])} newer on {options.branch} than the changelog's cutoff {found['cutoff'][:8]}:")
        for item in found["missing"]:
            print(f"  {item['date']}  {item['commit']}  {item['subject']}")


if __name__ == "__main__":
    main()
