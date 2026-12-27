"""Composition root connecting capture, detection, storage, and policy."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
from threading import RLock

from .alerts import AlertConfigError, dispatcher_for
from .config import Settings
from .detector import Detector
from .firewall import FirewallError, NftablesFirewall
from .models import ActionRecord, DetectionResult, PacketEvent
from .rule_catalog import BY_ID
from .storage import Store
from .threat_detector import ThreatDetector
from .validation import ValidationError
from .watchlist import load_watchlist


class _Disabled:
    enabled = False


_NO_ALERTS = _Disabled()


class MegalodonService:
    def __init__(self, settings: Settings, store: Store, firewall: NftablesFirewall | None = None):
        self.settings = settings
        self.store = store
        self.detector = Detector(settings.detection, settings.blocking.allowlist)
        threat = settings.threat
        watchlist = None
        if threat.enabled and threat.watchlist_path:
            # A configured watchlist that cannot be read refuses startup instead
            # of silently running without the indicators the operator expects.
            watchlist = load_watchlist(
                Path(threat.watchlist_path).expanduser(),
                severity=threat.watchlist_severity,
            )
        self.threat_detector = ThreatDetector(
            threat, settings.blocking.allowlist, watchlist,
            fast_scan=(settings.detection.port_scan_window_seconds,
                       settings.detection.port_scan_distinct_ports),
        )
        self._relearn_lateral_history()
        self.firewall = firewall or NftablesFirewall(
            allowlist=settings.blocking.allowlist,
            public_only=settings.blocking.public_only,
            timeout_seconds=settings.blocking.timeout_seconds,
            dry_run=settings.blocking.dry_run,
            internal_networks=settings.threat.internal_networks,
        )
        self.logger = logging.getLogger("megalodon.service")
        self._process_lock = RLock()
        try:
            # Configured destinations whose secret files are missing or unsafe
            # refuse startup rather than silently sending nothing.
            self.alerts = dispatcher_for(getattr(settings, "alerts", None) or _NO_ALERTS)
        except AlertConfigError as exc:
            raise ValidationError(str(exc)) from None

    def _relearn_lateral_history(self) -> None:
        """Restore LATERAL_NEW_EDGE's learned pairs and clock from stored events, so a restart forgets nothing."""
        threat = self.settings.threat
        if not threat.enabled or not threat.lateral_history_days or not hasattr(self.store, "lateral_history"):
            return
        since = datetime.now(timezone.utc) - timedelta(days=threat.lateral_history_days)
        earliest, edges = self.store.lateral_history(threat.lateral_ports, since, threat.max_tracked_keys)
        learned = self.threat_detector.learn_lateral_history(earliest, edges)
        if earliest is not None:
            logging.getLogger("megalodon.service").info(
                "relearned %d internal admin-port pair(s) from events since %s", learned, earliest.isoformat()
            )

    def process(
        self, event: PacketEvent, *, run_id: int | None = None
    ) -> list[DetectionResult]:
        with self._process_lock:
            return self._process_one(event, run_id=run_id)

    def _process_one(
        self, event: PacketEvent, *, run_id: int | None = None
    ) -> list[DetectionResult]:
        # Evaluation is staged so failed persistence never consumes detector
        # windows, source high-water marks, or alert cooldowns.
        # Both layers stage behind undo journals; neither commits unless the
        # event's complete audit bundle does.
        pending_before = self.detector._pending_token
        # A re-entrant call must never unwind the outer call's preparation.
        threat_pending_before = self.threat_detector._pending
        prepared = None
        threat_prepared = None
        try:
            prepared = self.detector.prepare(event)
            threat_prepared = self.threat_detector.prepare(event)
            detections = list(prepared.results) + list(threat_prepared.results)
            actions = [self._action_for_detection(item) for item in detections]
            self.store.record_event_bundle(
                event, detections, actions, run_id=run_id
            )
        except BaseException:
            if threat_prepared is not None:
                threat_prepared.rollback()
            elif threat_pending_before is None:
                self.threat_detector.rollback_pending()
            if prepared is not None:
                prepared.rollback()
            elif pending_before is None:
                self.detector.rollback_pending()
            raise
        prepared.commit()
        threat_prepared.commit()
        if self.alerts is not None and detections:
            # Only after the audit bundle is saved; queued, never blocking.
            self.alerts.submit(detections)
        for detection, action in zip(detections, actions, strict=True):
            if action.status == "failed":
                self.logger.error("firewall action refused: %s", action.reason)
            self.logger.info(
                "%s %s from %s: %s",
                detection.severity,
                detection.rule_id,
                detection.src_ip,
                detection.message,
            )
        return detections

    @staticmethod
    def _response_target(detection: DetectionResult) -> str:
        """The remote party a block plan would name; never an unrelated address."""
        target = detection.evidence.get("response_target")
        if target in {detection.src_ip, detection.dst_ip}:
            return target
        return detection.src_ip

    def _action_for_detection(self, detection: DetectionResult) -> ActionRecord:
        target = self._response_target(detection)
        if detection.suppressed_reason:
            return self._action(
                action="block",
                target=target,
                status="suppressed",
                reason=detection.suppressed_reason,
            )

        rule = BY_ID.get(detection.rule_id)
        if rule is not None and rule.response_party == "none":
            return self._action(
                action="block",
                target=target,
                status="not_attempted",
                reason="this finding names no address to block: its senders are many or can be forged, and "
                       "the address given is the one attacked",
            )

        minimum = self.settings.blocking.auto_block_min_severity
        should_plan = (
            self.settings.blocking.enabled
            and self.settings.blocking.auto_block
            and self._severity_rank(detection.severity) >= self._severity_rank(minimum)
        )
        if not should_plan:
            return self._action(
                action="block",
                target=target,
                status="not_attempted",
                reason="automatic block planning disabled by policy",
            )

        try:
            # A detection is evidence, not operator authorization.  This path may
            # prepare an auditable plan; the evaluation candidate cannot apply it.
            operation = self.firewall.plan_block(
                target,
                f"{detection.rule_id}: {detection.message}",
            )
            return self._action(
                action="block",
                target=target,
                status=operation.status,
                reason=operation.reason,
                expires_at=operation.expires_at,
                details=operation.to_dict(),
            )
        except FirewallError as exc:
            return self._action(
                action="block",
                target=target,
                status="failed",
                reason=str(exc),
            )

    @staticmethod
    def _action(
        *,
        action: str,
        target: str,
        status: str,
        reason: str,
        expires_at: datetime | None = None,
        details: dict[str, object] | None = None,
    ) -> ActionRecord:
        return ActionRecord(
            created_at=datetime.now(timezone.utc),
            action=action,
            target=target,
            status=status,
            reason=reason,
            expires_at=expires_at,
            details=details or {},
        )

    @staticmethod
    def _severity_rank(value: str) -> int:
        return {"LOW": 10, "MEDIUM": 20, "HIGH": 30, "CRITICAL": 40}.get(value.upper(), 0)
