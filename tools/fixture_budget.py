"""Read-only size projection for committed Stage 0 fixture inputs."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import stage0_fixture_parity as parity


def project(raw, additions=()):
    files, runtime, seen, repeated = [], 0, set(), 0
    if not raw.endswith(b"\0") or any(n < 0 for n in additions):
        raise ValueError("missing record terminator or negative size")
    for entry in raw[:-1].split(b"\0"):
        meta, name = entry.decode().split("\t", 1)
        mode, kind, oid, size = meta.split()
        if kind != "blob" or mode not in ("100644", "100755") or not size.isdecimal():
            raise ValueError("unsupported Git entry")
        if name.startswith("megalodon/"):
            runtime += int(size)
            continue
        files.append((int(size), name))
        if oid in seen:
            repeated += int(size)
        seen.add(oid)
    used = sum(size for size, _ in files)
    remaining = parity.MAX_INPUT_BYTES - used - sum(additions)
    slots = parity.MAX_INPUT_FILES - len(files) - len(additions)
    largest = sorted(files, reverse=True)[:10]
    peak = max([0, *additions, *(size for size, _ in largest)])
    return dict(fixture_bytes=used, fixture_files=len(files), runtime_bytes=runtime,
                repeated_blob_bytes=repeated, largest=largest, proposed_bytes=sum(additions),
                proposed_files=len(additions), free_bytes=remaining, free_files=slots,
                file_limit=parity.package.MAX_FILE,
                fits=remaining >= 0 and slots >= 0 and peak <= parity.package.MAX_FILE)


def inspect_tree(ref, additions=()):
    if not re.fullmatch(r"HEAD|[a-f0-9]{40}", ref):
        raise ValueError("use HEAD or a full commit or tree ID")
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT)
    tree = git("rev-parse", "--verify", ref + "^{tree}").decode().strip()
    return dict(tree=tree, **project(git("ls-tree", "-rlz", "--full-tree", tree), additions))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--base")
    parser.add_argument("--add-bytes", type=int, action="append", default=[],
                        help="One extra fixture file per occurrence")
    args = parser.parse_args()
    try:
        result = inspect_tree(args.ref, args.add_bytes)
        if args.base:
            base = inspect_tree(args.base)
            result.update(base_tree=base["tree"],
                          delta_bytes=result["fixture_bytes"] - base["fixture_bytes"])
    except (ValueError, subprocess.CalledProcessError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    return 0 if result["fits"] else 2


if __name__ == "__main__":
    sys.exit(main())
