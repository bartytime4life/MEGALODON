"""Write the Wiki editions of the client guides from the repository guides.

    python tools/render_client_wiki.py          # write docs/wiki/<page>.md
    python tools/render_client_wiki.py --check  # compare

The guide is the source. Links are rewritten for the Wiki, and pictures are
pinned to ART_COMMIT, the commit that holds assets/docs/client/ and
assets/docs/features/.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import posixpath
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "bartytime4life/MEGALODON"
ART_COMMIT = "6b3cc1d61e5c3457624c88850c89d9045396c686"
PAGES = {
    "docs/client-brief.md": "for-evaluators", "docs/how-it-works.md": "how-it-works", "docs/app-suite.md": "app-suite",
    "INSTALL.md": "install", "UNINSTALL.md": "uninstall", "docs/help-center.md": "help-center",
    "docs/command-reference.md": "commands",
}


def target(link, source):
    if re.match(r"[a-z]+:", link) or link.startswith("#"):
        return link
    path, mark, anchor = link.partition("#")
    path = posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
    if path.startswith("assets/"):
        return f"https://raw.githubusercontent.com/{REPOSITORY}/{ART_COMMIT}/{path}"
    if path in PAGES:
        return PAGES[path] + ".md" + mark + anchor
    if path.startswith("docs/wiki/") and path != "docs/wiki/README.md":
        return path.removeprefix("docs/wiki/") + mark + anchor
    kind = "blob" if Path(path).suffix or path == "LICENSE" else "tree"
    return f"https://github.com/{REPOSITORY}/{kind}/main/{path}{mark}{anchor}"


def render(source):
    text = (ROOT / source).read_text(encoding="utf-8")
    text = re.sub(r"(\]\()([^)\s]+)(\))", lambda m: m[1] + target(m[2], source) + m[3], text)
    text = re.sub(r'((?:src|srcset|href)=")([^"]+)(")', lambda m: m[1] + target(m[2], source) + m[3], text)
    link = f"https://github.com/{REPOSITORY}/blob/main/{source}"
    return text.rstrip() + f"\n\n---\n\n*This page is made from [`{source}`]({link}). Change it there.*\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    stale = []
    for source, page in PAGES.items():
        path, text = ROOT / "docs/wiki" / f"{page}.md", render(source)
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != text:
                stale.append(page)
        else:
            path.write_text(text, encoding="utf-8")
    if stale:
        print("out of date: " + ", ".join(stale))
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
