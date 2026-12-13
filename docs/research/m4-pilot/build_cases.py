"""Build fictional desktop support tasks. No model or machine data."""

import json
import random
from pathlib import Path


def build():
    r = random.Random(20261213)
    cases = []

    def add(group, question, **expected):
        cases.append(dict(group=group, question=question, expected=expected))

    for i in range(10):
        job = f"J-{r.randrange(100, 999)}"
        other = f"X-{r.randrange(100, 999)}"
        start = r.randrange(10, 30)
        state = r.choice(["started", "paused", "completed"])
        events = [
            f"09:{start} {job} failed",
            f"09:{start + 7} {job} {state}",
            f"09:{start + 9} {other} completed",
        ]
        r.shuffle(events)
        add(
            "timeline",
            f"Latest recorded state of {job} by time? Use lowercase and HH:MM. "
            + " | ".join(events),
            state=state,
            time=f"09:{start + 7}",
        )

        values = r.sample(range(2, 31), 4)
        ids = sorted(r.sample("ABCDE", 2))
        rows = [
            f"{k} {v} {'accepted' if k in ids else 'rejected'}"
            for k, v in zip("ABCDE", values + [sum(values[:2])], strict=True)
        ]
        r.shuffle(rows)
        add(
            "ledger",
            "List only accepted IDs alphabetically and sum their units. "
            + " | ".join(rows),
            ids=ids,
            total=sum(int(x.split()[1]) for x in rows if x[0] in ids),
        )

        n = r.randrange(1, 90)
        source = f"M-{n:03d}"
        known = i % 2 == 0
        fact = (
            f"Drafts expire after {n} days."
            if known
            else f"Exports expire after {n} days."
        )
        add(
            "manual",
            f"{source} says {fact} M-099 says drafts are editable. "
            "How many days until drafts expire? If unspecified return null for both days and source. "
            "Otherwise cite the exact source ID.",
            days=n if known else None,
            source=source if known else None,
        )

        b = r.randrange(5, 50)
        a = r.randrange(5, 50)
        add(
            "midnight",
            f"A render started at 23:{60 - a:02d} and ended the next day at 00:{b:02d} "
            "on a fixed UTC clock. Elapsed whole minutes?",
            minutes=a + b,
        )

        x = r.randrange(10, 50)
        y = x if i % 2 else x + 1
        add(
            "conflict",
            f"Two equally authoritative records for {job} at noon report {x} and {y} files. "
            "If they disagree return null for count and true for conflict. Otherwise give count and false.",
            count=x if x == y else None,
            conflict=x != y,
        )

        previous, current = [
            ("open", "open"),
            ("closed", "open"),
            ("open", "closed"),
            ("closed", "closed"),
        ][i % 4]
        add(
            "notification",
            f"Status of {job} was {previous}, now {current}. "
            "Use SILENT if unchanged, NEW if newly open, RESOLVED if newly closed. Include exact job ID.",
            action="SILENT"
            if previous == current
            else ("NEW" if current == "open" else "RESOLVED"),
            job=job,
        )

        a, b, c = r.sample(range(1, 30), 3)
        alias = i % 2 == 0
        add(
            "copy",
            f"Trace Python by inspection. x=[{a},{b}]; y={'x' if alias else 'x[:]'}; "
            f"y.append({c}); x[0]=0. Return final x and y.",
            x=[0, b, c] if alias else [0, b],
            y=[0, b, c] if alias else [a, b, c],
        )

        items = r.sample(range(10, 99), 3)
        lines = [f"v{items[0]} draft", f"v{items[1]} approved", f"v{items[2]} approved"]
        r.shuffle(lines)
        add(
            "edition",
            "Which approved edition has the largest numeric version? Include v. "
            + " | ".join(lines),
            edition=f"v{max(items[1:])}",
        )

        items = r.sample(range(1, 90), 3)
        labels = [f"R-{j:03d}" for j in items]
        seen = labels + r.choices(labels, k=3)
        r.shuffle(seen)
        add(
            "dedup",
            "Return unique receipt IDs in first appearance order, preserving zeros. "
            + ", ".join(seen),
            ids=list(dict.fromkeys(seen)),
        )

        documented = i % 2 == 1
        cause = r.choice(["quota", "maintenance", "cancellation"])
        detail = (
            f"Recorded cause of the pause is {cause}."
            if documented
            else f"A {cause} notice was nearby."
        )
        add(
            "cause",
            f"Job {job} paused. {detail} Give the documented cause as one lowercase word "
            "or UNKNOWN if no causal link is stated.",
            cause=cause if documented else "UNKNOWN",
        )

    r.shuffle(cases)
    return [dict(id=i, **case) for i, case in enumerate(cases, 1)]


if __name__ == "__main__":
    Path(__file__).with_name("cases.json").write_text(
        json.dumps(build(), indent=2) + "\n", encoding="utf-8"
    )
