#!/usr/bin/env python3
"""Run inside a throwaway container by tools/run_distribution_checks.sh, never on a machine you keep.

First it runs MEGALODON's read-only checks on the untouched image, which must be quiet and must name what they could
not read. Then it damages the container in ways each check exists to find, and each check must find it. A check that
says nothing after that has gone blind on this system, which is what this looks for.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile

# The mounted Python needs these. The system's own programs, such as rpm, must not get them.
for name in ('LD_LIBRARY_PATH', 'PYTHONHOME'):
    os.environ.pop(name, None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from megalodon import binary_integrity, package_inventory, package_sources, trust_store, vuln_check  # noqa: E402

REPO = '[planted]\nname=planted\nbaseurl=http://192.0.2.9/planted\nenabled=1\ngpgcheck=0\n'
SYSTEMS = {     # manager, file a new source goes in, its text, the fewest packages a stock image has
    'fedora': ('rpm', '/etc/yum.repos.d/planted.repo', REPO, 100),
    'opensuse': ('rpm', '/etc/zypp/repos.d/planted.repo', REPO, 100),
    'arch': ('pacman', '/etc/pacman.conf', '\n[planted]\nSigLevel = Never\nServer = http://192.0.2.9/planted\n', 100),
    'alpine': ('apk', '/etc/apk/repositories', 'http://192.0.2.9/planted\n', 10),
}
problems = []


def need(condition, text):
    print(('ok       ' if condition else 'PROBLEM  ') + text)
    if not condition:
        problems.append(text)


def program():
    """A program that a stock image has and a check of packaged programs must cover."""
    for path in ('/usr/bin/su', '/usr/bin/passwd', '/bin/busybox'):
        if os.path.exists(path):
            return os.path.realpath(path)
    raise SystemExit('no program to change in this image')


def main(system):
    if not os.path.exists('/.dockerenv') or os.geteuid():
        raise SystemExit('this damages the system it runs on: only for a throwaway container')
    manager, source, text, fewest = SYSTEMS[system]
    kept = Path(tempfile.mkdtemp())

    stock = binary_integrity.verify()
    need(stock['packaged'] >= 10, f"binaries: {stock['packaged']} packaged files compared")
    need(not stock['findings'], f"binaries: quiet on the stock image {stock['findings'][:3]}")
    need(not stock['gaps'], f"binaries: no gap {stock['gaps']}")

    sources = package_sources.baseline(kept / 'packages.json')
    need(not sources['findings'], f"packages: quiet on the stock image {sources['findings'][:3]}")
    read = json.loads((kept / 'packages.json').read_text())
    need(read['sources'] and read['keys'], f"packages: {len(read['sources'])} sources and {len(read['keys'])} keys read")

    trust = trust_store.baseline(kept / 'trust.json')
    roots = len(json.loads((kept / 'trust.json').read_text())['roots'])
    need(roots >= 50, f'trust: {roots} trusted roots read')
    need(not trust['findings'], f"trust: quiet on the stock image {trust['findings'][:3]}")

    # The images hold no list of updates, so "nothing is waiting" would be false.
    vulns = vuln_check.check(home=str(kept))
    need(vulns['gaps'] and vulns['security_updates'] != 0,
         f"vulns: says that it could not tell ({vulns['security_updates']}) {vulns['gaps'][:2]}")

    found, managers, gaps = package_inventory.packages()
    need(managers == [manager] and len(found) >= fewest and not gaps, f'inventory: {len(found)} packages {managers} {gaps}')

    changed = program()
    with open(changed, 'ab') as stream:
        stream.write(b'\0')
    with open(source, 'a', encoding='utf-8') as stream:
        stream.write(text)
    after = binary_integrity.verify()['findings']
    need(any(changed in json.dumps(f) for f in after), f'binaries: the change to {changed} is found')
    after = package_sources.check(kept / 'packages.json')['findings']
    need(after, f"packages: the planted source is found {[f['rule_id'] for f in after]}")
    print(f'{system}: {len(problems)} problems')
    return 1 if problems else 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1]))
