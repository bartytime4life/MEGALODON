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
from typing import Any

from .host_security import date

SCHEMA = "megalodon-recovery-objectives-v1"
MAX_RPO_HOURS = 24 * 366
MAX_RTO_MINUTES = 60 * 24 * 30


def _minutes(seconds: float) -> float:
    return round(seconds / 60, 1)


def evaluate(evidence: dict[str, Any], restore_started_at: str | None, *, rpo_hours: float, rto_minutes: float,
             now: datetime | None = None) -> dict[str, Any]:
    """The objectives report for one `backup_evidence` result and its restore test's start time."""
    if not 0 < rpo_hours <= MAX_RPO_HOURS or not 0 < rto_minutes <= MAX_RTO_MINUTES:
        raise ValueError(f"targets must be 0-{MAX_RPO_HOURS} hours and 0-{MAX_RTO_MINUTES} minutes, above zero")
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
