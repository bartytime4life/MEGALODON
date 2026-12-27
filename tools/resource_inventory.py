"""List source references for resource review, without running the application."""
import json
from pathlib import Path
import re
import subprocess

RULES = {
    "worker": r"\b(?:Thread|ThreadPoolExecutor|ProcessPoolExecutor|Timer|create_task|start_new_thread)\s*\(",
    "timer": r"\b(?:setTimeout|setInterval|requestAnimationFrame|after|call_later)\s*\(",
    "delay": r"\b(?:sleep|wait)\s*\(|\bStart-Sleep\b",
    "child": r"\b(?:subprocess\.(?:run|Popen|check_output)|Start-Process|multiprocessing\.Process)\b",
    "schedule": r"\b(?:Register-ScheduledTask|New-ScheduledTaskTrigger|OnBootSec|OnUnitActiveSec|OnCalendar)\b",
    "storage": r"\b(?:sqlite3\.connect|executemany|commit|wal_checkpoint)\b|\b(?:INSERT INTO|DELETE FROM)\b",
    "request": r"\b(?:fetch|urlopen|HTTPConnection|HTTPSConnection)\s*\(",
    "log": r"\b(?:RotatingFileHandler|FileHandler|basicConfig)\s*\(",
}
PATTERNS = {name: re.compile(pattern, re.I) for name, pattern in RULES.items()}


def references(source):
    hits = {}
    for index, line in enumerate(source.splitlines(), 1):
        for name, pattern in PATTERNS.items():
            if pattern.search(line):
                hits.setdefault(name, []).append(index)
    return hits


def inventory(root):
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "megalodon", "windows", "tools", "packaging"],
        cwd=root).decode().split("\0")
    records = {}
    total = 0
    for name in sorted(tracked):
        path = root/name
        if (path.suffix.lower() not in {".py", ".js", ".ps1", ".sh", ".service", ".timer", ".command"}
                or "tests" in Path(name).parts or path.is_symlink()):
            continue
        total += 1
        hits = references(path.read_text(encoding="utf-8-sig"))
        if hits:
            records[name] = hits
    return dict(schema="megalodon-source-references-v1", files_examined=total,
                interpretation="Source matches only. Activation, cost, identity and overlap are unknown.",
                references=records)


if __name__ == "__main__":
    print(json.dumps(inventory(Path(__file__).resolve().parents[1]), indent=2))
