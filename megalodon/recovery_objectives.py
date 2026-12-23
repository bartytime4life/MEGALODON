"""Recovery point and recovery time objectives, checked against verified external backup evidence.

An owner sets two targets: how much recent work may be lost (the recovery point objective, RPO, in hours) and how
long a restore may take (the recovery time objective, RTO, in minutes). `evaluate` compares them with the backup and
isolated restore-test receipts that `backup_evidence` has verified against the owner's pinned trust record:

``RECOVERY_POINT_MISSED``           (HIGH)   the newest verified backup is older than the RPO allows;
``RECOVERY_TIME_MISSED``            (HIGH)   the verified restore test took longer than the RTO allows;
``RECOVERY_OBJECTIVES_UNVERIFIED``  (MEDIUM) no verified evidence: neither objective can be shown to be met.

Nothing is restored, mounted or tested here, and nothing is sent anywhere. A passing check says only that the last
verified receipts fit the targets. The restore test timed an isolated full-snapshot restore; a whole-host recovery
also needs the machine rebuilt, its services started and their data checked, which this evidence does not time.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Any

from .host_security import date, pairs

SCHEMA = "megalodon-recovery-objectives-v1"
MAX_RPO_HOURS = 24 * 366
MAX_RTO_MINUTES = 60 * 24 * 30
TARGETS_SCHEMA = "megalodon-recovery-targets-v1"
DEFAULT_TARGETS = "~/.config/megalodon/recovery-targets.json"     # what `megalodon recovery check` reads
MAX_TARGETS_BYTES = 4096
_RANGE = f"targets must be 0-{MAX_RPO_HOURS} hours and 0-{MAX_RTO_MINUTES} minutes, above zero"
RULES = {
    "RECOVERY_POINT_MISSED": "The newest backup shown to work is older than you accept: a recovery now would lose "
                             "more recent work than your target allows.",
    "RECOVERY_TIME_MISSED": "The last tested restore took longer than your target allows.",
    "RECOVERY_OBJECTIVES_UNVERIFIED": "No current backup and restore test is on record here, so whether your "
                                      "recovery targets are met is unknown.",
}


class TargetsError(ValueError):
    """The saved targets cannot be used; the message says why."""


def _in_range(rpo_hours: Any, rto_minutes: Any) -> bool:
    return (type(rpo_hours) in (int, float) and type(rto_minutes) in (int, float)
            and 0 < rpo_hours <= MAX_RPO_HOURS and 0 < rto_minutes <= MAX_RTO_MINUTES)


def save_targets(path: Path, *, rpo_hours: float, rto_minutes: float) -> dict[str, Any]:
    """Write the owner's two targets to `path` (mode 600), replacing earlier ones whole."""
    if not _in_range(rpo_hours, rto_minutes):
        raise TargetsError(_RANGE)
    value = dict(schema=TARGETS_SCHEMA, rpo_hours=rpo_hours, rto_minutes=rto_minutes)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)     # created mode 600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(value, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return value


def read_targets(path: Path) -> dict[str, Any]:
    """The targets `save_targets` wrote: a small regular file, never reached through a final link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        raise TargetsError("no recovery targets are set; run megalodon recovery set") from None
    except OSError as exc:
        raise TargetsError(f"{path} cannot be opened: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise TargetsError(f"{path} is not a regular file")
        raw = stream.read(MAX_TARGETS_BYTES + 1)
    try:
        value = json.loads(raw, object_pairs_hook=pairs) if len(raw) <= MAX_TARGETS_BYTES else None
    except (ValueError, RecursionError):
        value = None
    if (type(value) is not dict or set(value) != {"schema", "rpo_hours", "rto_minutes"}
            or value["schema"] != TARGETS_SCHEMA or not _in_range(value["rpo_hours"], value["rto_minutes"])):
        raise TargetsError(f"{path} does not hold two usable targets; set them again with megalodon recovery set")
    return value


def _minutes(seconds: float) -> float:
    return round(seconds / 60, 1)


def evaluate(evidence: dict[str, Any], restore_started_at: str | None, *, rpo_hours: float, rto_minutes: float,
             now: datetime | None = None) -> dict[str, Any]:
    """The objectives report for one `backup_evidence` result and its restore test's start time."""
    if not _in_range(rpo_hours, rto_minutes):
        raise ValueError(_RANGE)
    observed = now or datetime.now(timezone.utc)
    findings: list[dict[str, Any]] = []
    measured: dict[str, Any] = dict(backup_age_hours=None, restore_minutes=None)
    verified = evidence.get("state") == "verified_external_evidence" and restore_started_at is not None
    if not verified:
        reason = evidence.get("reason", "missing")
        findings.append(dict(rule_id="RECOVERY_OBJECTIVES_UNVERIFIED", severity="MEDIUM", subject="backup evidence",
                             detail=f"no verified backup and restore-test evidence ({reason}): neither the "
                                    f"{rpo_hours:g}-hour recovery point nor the {rto_minutes:g}-minute recovery "
                                    "time can be shown to be met"))
    else:
        age = (observed - date(evidence["backup_created_at"])).total_seconds() / 3600
        took = (date(evidence["test_completed_at"]) - date(restore_started_at)).total_seconds()
        measured = dict(backup_age_hours=round(age, 2), restore_minutes=_minutes(took),
                        backup_id=evidence["backup_id"], test_id=evidence["test_id"])
        if age > rpo_hours:
            findings.append(dict(rule_id="RECOVERY_POINT_MISSED", severity="HIGH", subject=evidence["backup_id"],
                                 detail=f"the newest verified backup is {age:.1f} hours old; the recovery point "
                                        f"objective allows {rpo_hours:g}"))
        if took / 60 > rto_minutes:
            findings.append(dict(rule_id="RECOVERY_TIME_MISSED", severity="HIGH", subject=evidence["test_id"],
                                 detail=f"the verified restore test took {_minutes(took):g} minutes; the recovery "
                                        f"time objective allows {rto_minutes:g}"))
    return dict(schema=SCHEMA, checked_at=observed.strftime("%Y-%m-%dT%H:%M:%SZ"),
                targets=dict(rpo_hours=rpo_hours, rto_minutes=rto_minutes), evidence_state=evidence.get("state"),
                measured=measured, findings=findings,
                met=None if not verified else not findings,
                note="Measured from the last verified receipts only. The restore test timed an isolated "
                     "full-snapshot restore, not a rebuilt host with its services running.")
