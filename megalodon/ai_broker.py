"""Fixed MEGALODON AI tools. Model text never becomes OS authority."""

from __future__ import annotations

from .rule_catalog import ALL_RULE_IDS

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from typing import Any, Protocol
from uuid import uuid4

from .config import AISettings, BlockingSettings
from .execution_boundary import require_effects_allowed
from .firewall import FirewallError, NftablesFirewall
from .hub import integration_plan
from .storage import (
    StorageSchemaError, _absolute_database_path, _connect_verified_sqlite,
    _open_private_database, _open_private_directory, _resolve_top_level_system_alias,
    _validate_connection_path, _validate_sqlite_sidecars, _writable_sqlite_connection_path,
)
from .validation import parse_timestamp


MAX_REQUEST_BYTES = 2048
MAX_RESULT_BYTES = 8192
MAX_LEDGER_BYTES = 16 * 1024 * 1024
_MISSING_STORE = frozenset({"DASHBOARD_STORE:NO_DIRECTORY", "DASHBOARD_STORE:NO_DATABASE"})
STATES = frozenset({"not_attempted", "suppressed", "planned", "awaiting_confirmation",
                    "approved", "observed", "applied", "failed", "expired"})


@dataclass(frozen=True)
class Tool:
    name: str
    level: int
    timeout_seconds: int
    purpose: str


TOOLS = {
    tool.name: tool for tool in (
        Tool("megalodon.status", 0, 2, "Bounded stored counts"),
        Tool("megalodon.telemetry.summary", 0, 2, "Qualified recent metadata summary"),
        Tool("megalodon.alerts.query", 0, 2, "Qualified recent detector findings"),
        Tool("megalodon.integrations.status", 0, 2, "Static integration catalog"),
        Tool("megalodon.model.status", 0, 20, "Explicit local model health"),
        Tool("megalodon.action.status", 0, 2, "One AI action receipt"),
        Tool("megalodon.knowledge.search", 0, 2, "Local source-qualified security references; context only"),
        Tool("megalodon.patterns.status", 0, 2, "Measured local patterns and baseline coverage; no actions"),
        Tool("megalodon.report.generate", 1, 2, "Bounded in-ledger report snapshot"),
        Tool("megalodon.firewall.block.plan", 2, 2, "Time-limited firewall proposal only"),
    )
}


class AIReader(Protocol):
    def summary(self) -> dict[str, Any]: ...
    def traffic(self) -> dict[str, Any]: ...


class BrokerError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def _text(value: object, maximum: int) -> str:
    if type(value) is not str or not 1 <= len(value) <= maximum or not value.isprintable():
        raise BrokerError("INVALID_ARGUMENTS")
    return value


def _integer(value: object, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise BrokerError("INVALID_ARGUMENTS")
    return value


def _keys(value: object, allowed: set[str], required: set[str] = frozenset()) -> dict[str, Any]:
    if type(value) is not dict or not required <= set(value) or set(value) - allowed:
        raise BrokerError("INVALID_ARGUMENTS")
    return value


def _arguments(tool: str, value: object) -> dict[str, Any]:
    if tool == 'megalodon.knowledge.search':
        args=_keys(value,{'query'},{'query'})
        return {'query':_text(args['query'],160)}
    if tool == 'megalodon.patterns.status':
        return _keys(value,set())
    if tool in {"megalodon.status", "megalodon.integrations.status", "megalodon.model.status"}:
        return _keys(value, set())
    if tool in {"megalodon.telemetry.summary", "megalodon.alerts.query"}:
        allowed = {"window_minutes", "limit"} if tool == "megalodon.alerts.query" else {"window_minutes"}
        args = _keys(value, allowed)
        result = {"window_minutes": _integer(args.get("window_minutes", 60), 1, 1440)}
        if tool == "megalodon.alerts.query":
            result["limit"] = _integer(args.get("limit", 8), 1, 8)
        return result
    if tool == "megalodon.report.generate":
        args = _keys(value, {"report_type", "window_minutes"}, {"report_type"})
        if (type(args["report_type"]) is not str
                or args["report_type"] not in {"security_summary", "ingestion_summary"}):
            raise BrokerError("INVALID_ARGUMENTS")
        return {"report_type": args["report_type"],
                "window_minutes": _integer(args.get("window_minutes", 60), 1, 1440)}
    if tool == "megalodon.firewall.block.plan":
        args = _keys(value, {"target", "duration_seconds"}, {"target", "duration_seconds"})
        target = _text(args["target"], 45)
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            raise BrokerError("INVALID_TARGET") from None
        if not address.is_global or address.is_multicast or address.is_unspecified:
            raise BrokerError("INVALID_TARGET")
        return {"target": str(address),
                "duration_seconds": _integer(args["duration_seconds"], 60, 3600)}
    if tool == "megalodon.action.status":
        args = _keys(value, {"receipt_id"}, {"receipt_id"})
        identifier = _text(args["receipt_id"], 36)
        if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", identifier) is None:
            raise BrokerError("INVALID_ARGUMENTS")
        return {"receipt_id": identifier}
    raise BrokerError("UNKNOWN_TOOL")


def validate_request(value: object) -> tuple[str, dict[str, Any], str, str]:
    """Closed model request; command/path/URL/permission fields are refused."""
    if type(value) is not dict or len(_json(value).encode("utf-8")) > MAX_REQUEST_BYTES:
        raise BrokerError("INVALID_REQUEST")
    request = _keys(value, {"tool", "arguments", "reason"}, {"tool", "arguments", "reason"})
    tool = _text(request["tool"], 96)
    if tool not in TOOLS:
        raise BrokerError("UNKNOWN_TOOL")
    reason = _text(request["reason"], 200)
    return tool, _arguments(tool, request["arguments"]), reason, sha256(_json(value).encode()).hexdigest()


class ReceiptStore:
    """Private append-only state events with a local SHA-256 chain.

    The chain detects accidental changes against a trusted head; it is not a
    signature or protection against an owner who can rewrite the database.
    """

    def __init__(self, path: str | Path):
        require_effects_allowed()
        self.path = _resolve_top_level_system_alias(_absolute_database_path(path, "AI_RECEIPT"))
        self._directory = _open_private_directory(self.path.parent, create=True, prefix="AI_RECEIPT")
        self._descriptor = None
        self.connection = None
        try:
            self._descriptor, _ = _open_private_database(
                self.path, self._directory, writable=True, create=True, prefix="AI_RECEIPT"
            )
            _validate_sqlite_sidecars(self.path, self._directory, writable=True, prefix="AI_RECEIPT")
            # Darwin cannot create the rollback journal through /dev/fd/N, so
            # use the same writable path choice as Store. SQLite resolves the
            # chosen pathname and reopens it, so prove the connection opened
            # the admitted file.
            sqlite_path, anchor = _writable_sqlite_connection_path(
                self._descriptor, self.path, "AI_RECEIPT"
            )
            self.connection = _connect_verified_sqlite(
                f"{sqlite_path.as_uri()}?mode=rw&cache=private", self.path,
                self._descriptor, self._directory, "AI_RECEIPT", timeout=2,
                check_same_thread=False,
            )
            _validate_connection_path(self.connection, self.path, "AI_RECEIPT", anchor=anchor)
            self.connection.execute("PRAGMA journal_mode=WAL")
            self.connection.execute("""CREATE TABLE IF NOT EXISTS ai_receipt_events (
                sequence INTEGER PRIMARY KEY, receipt_id TEXT NOT NULL,
                timestamp TEXT NOT NULL, payload_json TEXT NOT NULL,
                previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL)""")
            self.connection.execute("CREATE INDEX IF NOT EXISTS ai_receipt_by_id ON ai_receipt_events(receipt_id, sequence)")
            self.connection.commit()
            _validate_sqlite_sidecars(self.path, self._directory, writable=True, prefix="AI_RECEIPT")
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        require_effects_allowed()
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self._descriptor is not None:
            os.close(self._descriptor)
            self._descriptor = None
        if self._directory is not None:
            os.close(self._directory)
            self._directory = None

    def __enter__(self) -> "ReceiptStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _occupied_bytes(self) -> int:
        if self._descriptor is None or self.connection is None:
            raise BrokerError("AUDIT_UNAVAILABLE")
        try:
            occupied = os.fstat(self._descriptor).st_size
            for suffix in ("-wal", "-shm"):
                sidecar = self.path.name + suffix
                try:
                    info = (os.stat(sidecar, dir_fd=self._directory, follow_symlinks=False)
                            if self._directory is not None else self.path.with_name(sidecar).lstat())
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise BrokerError("AUDIT_UNAVAILABLE")
                occupied += info.st_size
        except OSError:
            raise BrokerError("AUDIT_UNAVAILABLE") from None
        return occupied

    def append(self, receipt_id: str, payload: dict[str, object]) -> dict[str, object]:
        require_effects_allowed()
        state = payload.get("state")
        if (type(state) is not str or state not in STATES
                or {"receipt_id", "timestamp", "previous_hash", "event_hash"} & payload.keys()):
            raise BrokerError("INVALID_RECEIPT_STATE")
        encoded = _json(payload)
        if len(encoded.encode()) > MAX_RESULT_BYTES:
            raise BrokerError("RESULT_TOO_LARGE")
        occupied = self._occupied_bytes()
        if occupied > MAX_LEDGER_BYTES:
            raise BrokerError("AUDIT_UNAVAILABLE")
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            last = self.connection.execute("SELECT event_hash FROM ai_receipt_events ORDER BY sequence DESC LIMIT 1").fetchone()
            previous = last[0] if last else "0" * 64
            event_hash = sha256((previous + receipt_id + now + encoded).encode()).hexdigest()
            self.connection.execute(
                "INSERT INTO ai_receipt_events(receipt_id,timestamp,payload_json,previous_hash,event_hash) VALUES(?,?,?,?,?)",
                (receipt_id, now, encoded, previous, event_hash),
            )
            self.connection.commit()
        except sqlite3.Error:
            self.connection.rollback()
            raise BrokerError("AUDIT_UNAVAILABLE") from None
        return {"receipt_id": receipt_id, "timestamp": now, "event_hash": event_hash,
                "previous_hash": previous, **payload}

    def verify_chain(self, *, expected_head: str | None = None) -> dict[str, object]:
        """Check the bounded local chain; an external head detects full rewrites."""
        if self.connection is None:
            raise BrokerError("AUDIT_UNAVAILABLE")
        if expected_head is not None and (
            type(expected_head) is not str
            or re.fullmatch(r"[0-9a-f]{64}", expected_head) is None
        ):
            raise BrokerError("AUDIT_INTEGRITY")
        if self._occupied_bytes() > MAX_LEDGER_BYTES:
            raise BrokerError("AUDIT_UNAVAILABLE")
        previous = "0" * 64
        sequence = 0
        total_bytes = 0
        states: dict[str, str] = {}
        cursor = None
        try:
            cursor = self.connection.execute(
                "SELECT sequence,receipt_id,timestamp,payload_json,previous_hash,event_hash "
                "FROM ai_receipt_events ORDER BY sequence"
            )
            for row in cursor:
                number, identifier, stamp, encoded, linked, event_hash = row
                if (
                    type(number) is not int or number != sequence + 1
                    or any(type(value) is not str for value in (identifier, stamp, encoded, linked, event_hash))
                ):
                    raise BrokerError("AUDIT_INTEGRITY")
                total_bytes += sum(len(value.encode("utf-8")) for value in (identifier, stamp, encoded, linked, event_hash))
                if total_bytes > MAX_LEDGER_BYTES or len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
                    raise BrokerError("AUDIT_INTEGRITY")
                try:
                    payload = json.loads(encoded, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
                    canonical = _json(payload)
                except (ValueError, TypeError, RecursionError):
                    raise BrokerError("AUDIT_INTEGRITY") from None
                state = payload.get("state") if type(payload) is dict else None
                prior_state = states.get(identifier)
                if (
                    canonical != encoded or type(state) is not str or state not in STATES
                    or {"receipt_id", "timestamp", "previous_hash", "event_hash"} & payload.keys()
                    or linked != previous
                    or re.fullmatch(r"[0-9a-f]{64}", event_hash) is None
                    or sha256((linked + identifier + stamp + encoded).encode()).hexdigest() != event_hash
                    or (prior_state is None and state not in {"not_attempted", "observed"})
                    or (prior_state is None and state == "observed" and payload.get("tool") != "megalodon.ai.doctor")
                    or (prior_state is not None and (prior_state != "not_attempted" or state not in {"observed", "applied", "failed", "awaiting_confirmation"}))
                ):
                    raise BrokerError("AUDIT_INTEGRITY")
                states[identifier] = state
                sequence = number
                previous = event_hash
        except sqlite3.Error:
            raise BrokerError("AUDIT_UNAVAILABLE") from None
        finally:
            if cursor is not None:
                cursor.close()
        if expected_head is not None and previous != expected_head:
            raise BrokerError("AUDIT_INTEGRITY")
        return {"sequence": sequence, "head": previous, "incomplete_count": sum(
            state == "not_attempted" for state in states.values()
        )}

    def latest(self, receipt_id: str) -> dict[str, object] | None:
        if self.connection is None:
            raise BrokerError("AUDIT_UNAVAILABLE")
        try:
            self.connection.execute("BEGIN")
            self.verify_chain()
            row = self.connection.execute(
                "SELECT timestamp,payload_json,previous_hash,event_hash FROM ai_receipt_events "
                "WHERE receipt_id=? ORDER BY sequence DESC LIMIT 1", (receipt_id,),
            ).fetchone()
            self.connection.commit()
        except BrokerError:
            self.connection.rollback()
            raise
        except sqlite3.Error:
            self.connection.rollback()
            raise BrokerError("AUDIT_UNAVAILABLE") from None
        if row is None:
            return None
        return {"receipt_id": receipt_id, "timestamp": row[0], "previous_hash": row[2],
                "event_hash": row[3], **json.loads(row[1])}


def _recorded_measurement(rule: str, value: object) -> dict | None:
    if value is None:
        return None
    from .rule_catalog import MEASUREMENT_UNITS as units, UNWINDOWED_RULES
    if (type(value) is not dict or set(value) != {'value', 'threshold', 'window_seconds', 'unit'}
            or value.get('unit') != units.get(rule)):
        raise BrokerError('EVIDENCE_INVALID')
    count = value['value']
    threshold, window = value['threshold'], value['window_seconds']
    if (type(count) is not int or not 1 <= count <= 65536
            or (threshold is not None and (type(threshold) is not int or not 1 <= threshold <= count))
            or (window is not None and (type(window) is not int or not 1 <= window <= 3600))
            or (rule in UNWINDOWED_RULES and window is not None)):
        raise BrokerError('EVIDENCE_INVALID')
    return dict(value)


def _qualified(reader: AIReader, window_minutes: int, limit: int) -> dict[str, object]:
    traffic = reader.traffic()
    if type(traffic) is not dict or traffic.get("schema") != "dashboard-traffic-v1":
        raise BrokerError("EVIDENCE_UNAVAILABLE")
    if traffic.get("quality") not in {"unknown", "degraded"} or type(traffic.get("truncated")) is not bool:
        raise BrokerError("EVIDENCE_INVALID")
    if type(traffic.get("findings")) is not list or len(traffic["findings"]) > 200:
        raise BrokerError("EVIDENCE_INVALID")
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=window_minutes)
    findings = []
    for item in traffic.get("findings", [])[:200]:
        if type(item) is not dict or set(item) - {"id", "event_id", "detected_at", "rule_id", "severity", "detector_version", "measurement"}:
            raise BrokerError("EVIDENCE_INVALID")
        if item.get("rule_id") not in ALL_RULE_IDS or item.get("severity") not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise BrokerError("EVIDENCE_INVALID")
        measurement = _recorded_measurement(item["rule_id"], item.get("measurement"))
        try:
            when = parse_timestamp(item["detected_at"])
        except (KeyError, ValueError, TypeError):
            raise BrokerError("EVIDENCE_INVALID") from None
        if when > now + timedelta(minutes=1):
            raise BrokerError("EVIDENCE_INVALID")
        if when >= cutoff:
            identifier = _text(item["id"], 20)
            if re.fullmatch(r"[1-9][0-9]{0,15}", identifier) is None:
                raise BrokerError("EVIDENCE_INVALID")
            findings.append({"id": identifier, "detected_at": item["detected_at"],
                             "rule_id": item["rule_id"], "severity": item["severity"], "measurement": measurement})
    return {"window_minutes": window_minutes, "qualified_findings": findings[:limit],
            "returned_count": len(findings[:limit]), "truncated": bool(traffic.get("truncated")) or len(findings) > limit,
            "source_quality": traffic.get("quality"),
            "scope": "bounded qualified stored metadata; capture coverage and authenticity unproved"}


class Broker:
    def __init__(self, reader: AIReader, receipts: ReceiptStore, ai: AISettings,
                 blocking: BlockingSettings, *, knowledge=None, intelligence=None, internal_networks=()):
        self.reader, self.receipts, self.ai, self.blocking = reader, receipts, ai, blocking
        self.internal_networks = internal_networks   # the owner's own networks: never a block target
        self.knowledge,self.intelligence=knowledge,intelligence

    def dispatch(self, request: object, *, authorization_source: str = "model_request") -> dict[str, object]:
        receipt_id = str(uuid4())
        raw_tool = request.get("tool") if type(request) is dict else None
        tool_name = raw_tool if type(raw_tool) is str and len(raw_tool) <= 96 else "invalid"
        base: dict[str, object] = {"model": self.ai.model, "model_request": "unvalidated",
                                   "tool": tool_name, "validated_arguments": {}, "authority_level": 3,
                                   "authorization_source": authorization_source, "result": None,
                                   "error_code": None, "duration_ms": 0, "evidence_references": []}
        started = time.monotonic()
        self.receipts.append(receipt_id, {**base, "state": "not_attempted"})
        try:
            tool, arguments, reason, request_digest = validate_request(request)
            spec = TOOLS[tool]
            base.update(tool=tool, validated_arguments=arguments, authority_level=spec.level,
                        model_request=request_digest, reason=reason)
            if spec.level == 2:
                result = self._plan(tool, arguments, reason)
                state = "awaiting_confirmation"
            else:
                result = self._execute(tool, arguments)
                state = "observed" if spec.level == 0 else "applied"
            if len(_json(result).encode()) > MAX_RESULT_BYTES:
                raise BrokerError("RESULT_TOO_LARGE")
            references = ["finding:" + item["id"] for item in result.get("qualified_findings", [])] if type(result) is dict else []
            # The terminal receipt, not only the result, must fit the ledger;
            # otherwise the final append fails and leaves `not_attempted`.
            final = {**base, "result": result, "evidence_references": references[:8],
                     "error_code": None, "duration_ms": 60_000, "state": state}
            if len(_json(final).encode()) > MAX_RESULT_BYTES:
                raise BrokerError("RESULT_TOO_LARGE")
            base.update(result=result, evidence_references=references[:8])
        except BrokerError as exc:
            if exc.code in {"AUDIT_INTEGRITY", "AUDIT_UNAVAILABLE"}:
                raise
            state = "failed"
            base["error_code"] = exc.code
        except StorageSchemaError as exc:
            # Only an absent store means "nothing captured yet"; incompatible,
            # unsafe or unreadable stores remain tool failures.
            state = "failed"
            base["error_code"] = ("EVIDENCE_UNAVAILABLE" if str(exc) in _MISSING_STORE
                                  else "TOOL_UNAVAILABLE")
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError):
            state = "failed"
            base["error_code"] = "TOOL_UNAVAILABLE"
        base["duration_ms"] = min(60_000, int((time.monotonic() - started) * 1000))
        return self.receipts.append(receipt_id, {**base, "state": state})

    def _execute(self, tool: str, args: dict[str, Any]) -> dict[str, object]:
        if tool=='megalodon.knowledge.search':
            if self.knowledge is None:raise BrokerError('TOOL_UNAVAILABLE')
            return {'references':self.knowledge.search(args['query'],3),'context_only':True}
        if tool=='megalodon.patterns.status':
            if self.intelligence is None:raise BrokerError('TOOL_UNAVAILABLE')
            value=self.intelligence.snapshot()
            # Broker responses enter the action ledger. Keep references here;
            # source-expiring measurements remain in the managed review store.
            return {'review_references':[r['id'] for r in value['reviews'][:4]],
                    'details_location':'Findings: Review activity; select a device for a cited explanation.',
                    'returned_limit':4,'action_status':'not_attempted'}
        if tool == "megalodon.status":
            summary = self.reader.summary()
            if type(summary) is not dict:
                raise BrokerError("EVIDENCE_INVALID")
            return {key: _integer(summary[key], 0, 2**53 - 1) for key in
                    ("events", "detections", "actions", "high_or_critical")}
        if tool == "megalodon.telemetry.summary":
            result = _qualified(self.reader, args["window_minutes"], 8)
            return {key: value for key, value in result.items() if key != "qualified_findings"} | {
                "finding_count_in_returned_window": result["returned_count"]}
        if tool == "megalodon.alerts.query":
            return _qualified(self.reader, args["window_minutes"], args["limit"])
        if tool == "megalodon.integrations.status":
            catalog = integration_plan("linux")
            return {"catalog": "static; installed and running state unverified",
                    "workflow_ids": [item["id"] for item in catalog["workflows"]][:20]}
        if tool == "megalodon.model.status":
            from .ai_provider import status
            return status(self.ai, probe=True)
        if tool == "megalodon.action.status":
            receipt = self.receipts.latest(args["receipt_id"])
            if receipt is None:
                raise BrokerError("RECEIPT_NOT_FOUND")
            return {"receipt_id": receipt["receipt_id"], "state": receipt["state"],
                    "tool": receipt["tool"], "event_hash": receipt["event_hash"]}
        if tool == "megalodon.report.generate":
            return {"schema": "megalodon-ai-report-v1", "type": args["report_type"],
                    "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "summary": self._execute("megalodon.status", {}),
                    "alerts": _qualified(self.reader, args["window_minutes"], 8),
                    "scope": "stored qualified metadata only; no packet payload, coverage proof, or host action"}
        raise BrokerError("UNKNOWN_TOOL")

    def _plan(self, tool: str, args: dict[str, Any], reason: str) -> dict[str, object]:
        if tool != "megalodon.firewall.block.plan":
            raise BrokerError("UNKNOWN_TOOL")
        firewall = NftablesFirewall(allowlist=self.blocking.allowlist,
                                    public_only=True, timeout_seconds=args["duration_seconds"],
                                    internal_networks=self.internal_networks)
        try:
            operation = firewall.plan_block(args["target"], reason)
        except FirewallError:
            raise BrokerError("INVALID_TARGET") from None
        return {"action": "proposed time-limited firewall block", "target": operation.target,
                "reason": reason, "expected_effect": "would drop matching traffic if separately applied",
                "risk": "could interrupt legitimate connectivity", "rollback": "remove the exact set element",
                "exact_parameters": {"target": operation.target, "duration_seconds": args["duration_seconds"]},
                "expires_at": operation.expires_at.isoformat() if operation.expires_at else None,
                "approval_required": True, "application_supported": False}
