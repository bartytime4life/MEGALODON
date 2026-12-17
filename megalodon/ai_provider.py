"""Explicit, bounded Ollama checks and text generation for the AI control plane.

No URL, model, prompt, tool, or destination comes from Ollama. The existing
Qwen advisory transport supplies the literal socket, framing budget and lock.
"""

from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import http.client
import json
import math
import os
import re
import socket
import threading
import time
from typing import Any

from .config import AISettings, runtime_port, valid_model_name
from .provider_containment import qwen_provider_posture
from . import local_model_runtime
from . import local_runtime_adapter
from . import qwen_advisory as transport


_observations: OrderedDict = OrderedDict()
_observation_lock = threading.Lock()
_generation_lock = threading.Lock()
_active_cancel = threading.Event()
_request_context = threading.local()
_priority_lock = threading.Lock()
_active_priority = None
_active_owner = None
_active_operator_event = None
_manual_waiters = 0
OPERATOR_OWNER = 'hud-operator'
_operator_events: dict[threading.Event, str | None] = {}
_operator_lock = threading.Lock()
_OPERATOR_ID_BUDGET = 128
_OPERATOR_CANCEL_GRACE_SECONDS = 60
_operator_ids: OrderedDict[str, tuple[str, float]] = OrderedDict()
_TOOL_CHOICE = re.compile(r'megalodon(?:\.[a-z_]{1,32}){1,4}')


def cancel_current(owner=None) -> None:
    """Interrupt only this process's active model request; no Ollama service kill."""
    with _priority_lock:
        if owner is None or owner == _active_owner:
            _active_cancel.set()


@contextmanager
def operator_request(*, request_id: str | None = None):
    """Mark one HUD operation; an optional ID scopes browser cancellation."""
    _operator_request_id(request_id)
    event = threading.Event()
    with _operator_lock:
        _prune_operator_ids()
        if len(_operator_events) >= _OPERATOR_ID_BUDGET:
            raise AIProviderError('POLICY_REJECTION')
        if request_id is not None:
            previous_id = _operator_ids.get(request_id)
            if previous_id is not None and previous_id[0] != 'cancelled':
                raise AIProviderError('POLICY_REJECTION')
            if previous_id is None and len(_operator_ids) >= _OPERATOR_ID_BUDGET:
                raise AIProviderError('POLICY_REJECTION')
            if previous_id is not None:
                event.set()
            _operator_ids[request_id] = ('active', time.monotonic())
        _operator_events[event] = request_id
    previous = getattr(_request_context, 'operator', None)
    _request_context.operator = event
    try:
        yield event
    finally:
        _request_context.operator = previous
        with _operator_lock:
            _operator_events.pop(event, None)
            if request_id is not None:
                _operator_ids[request_id] = ('finished', time.monotonic())


def _operator_request_id(value):
    if value is not None and (type(value) is not str or re.fullmatch(r'[a-f0-9]{32}', value) is None):
        raise AIProviderError('POLICY_REJECTION')


def _prune_operator_ids():
    cutoff = time.monotonic() - _OPERATOR_CANCEL_GRACE_SECONDS
    for identifier, (state, at) in list(_operator_ids.items()):
        if state != 'active' and at <= cutoff:
            del _operator_ids[identifier]


def cancel_operator(*, request_id: str | None = None) -> bool:
    """Flag matching active HUD requests; omitted IDs retain legacy broad cancel.

    A missing/finished exact ID never targets another operation. One bounded
    128-ID registry retains pre-cancel and completed IDs for 60 seconds, without
    evicting unexpired entries. The boolean acknowledges active matches only,
    never proof inference ended or arbitrarily delayed work is absent.
    """
    _operator_request_id(request_id)
    with _operator_lock:
        _prune_operator_ids()
        if (request_id is not None and request_id not in _operator_ids
                and len(_operator_ids) < _OPERATOR_ID_BUDGET):
            _operator_ids[request_id] = ('cancelled', time.monotonic())
        events = [event for event, identifier in _operator_events.items()
                  if request_id is None or identifier == request_id]
        for event in events:
            event.set()
        # Match the active event under the generation lock's state lock. A
        # completed request must not interrupt a newer HUD operator's call.
        with _priority_lock:
            if _active_operator_event in events:
                _active_cancel.set()
    return bool(events)


def last_observation(settings: AISettings) -> dict:
    """Process-local response observations, qualified by exact model identity."""
    with _observation_lock:
        return dict(_observations.get((settings.model, settings.model_digest, settings.compute_mode), {}))


def reject_response(settings: AISettings) -> None:
    """A completed transport reply may still fail the caller's response contract."""
    with _observation_lock:
        entry = _observations.get((settings.model, settings.model_digest, settings.compute_mode))
        if entry is not None:
            entry['error_code'] = 'INVALID_RESPONSE'
            entry['last_response_at'] = entry.pop('previous_response_at', None)


class AIProviderError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _require_enabled(settings: AISettings) -> None:
    """Deny before provider I/O, queue ownership, cancellation or observations."""
    if settings.enabled is not True:
        raise AIProviderError("DISABLED")
    _require_binding()


# Plain operator wording for the release hold, for places that would otherwise say only "unavailable" or point at
# Setup, where nothing can lift it. Kept here, not in the hash-pinned fence module.
RELEASE_HOLD_MESSAGE = ("Local AI is off in this release: no local model has been approved (model binding UNBOUND, "
                        "OWNER_MODEL_BINDING_NOT_RECORDED). Settings and Setup cannot turn it on; see "
                        "docs/qwen-runtime-unbound.md.")


def release_hold_message() -> str | None:
    """RELEASE_HOLD_MESSAGE while the fence holds, else None. A wording helper only: it lifts nothing."""
    return RELEASE_HOLD_MESSAGE if local_model_runtime.binding_failure() is not None else None


def _require_binding() -> None:
    failure = local_model_runtime.binding_failure()
    if failure is not None:
        raise AIProviderError(failure)


class _ModelMetadataResponse(transport._BoundedHTTPResponse):
    """Model metadata includes tensor names and licenses; generated text does not."""

    body_limit = 256 * 1024


def _strict_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


MODEL_TEST_PROMPT = "Reply with exactly READY and nothing else. Do not add punctuation."
MODEL_TEST_OWNER = 'hud-model-test'
MODEL_TEST_MAX_SECONDS = 300


@dataclass(frozen=True)
class _ModelTest:
    model: str
    digest: str
    compute: str

    def payload(self):
        return dict(model=self.model,prompt=MODEL_TEST_PROMPT,stream=False,think=False,raw=False,
                    keep_alive=60,options=dict(temperature=0,num_ctx=512,num_batch=32,
                    num_gpu=0 if self.compute=='cpu' else -1,num_predict=32))


def _encoded(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')


def _test_request_allowed(test, path, method, body, timeout):
    # An explicit fixed probe is not general generation admission. The exact
    # three request shapes cannot carry telemetry, a caller prompt or tools.
    if (type(path) is not str or type(method) is not str or (body is not None and type(body) is not bytes)
            or type(test) is not _ModelTest or not valid_model_name(test.model)
            or type(test.digest) is not str or re.fullmatch(r'[a-f0-9]{64}',test.digest) is None
            or test.compute not in ('cpu','auto') or type(timeout) not in (int,float)
            or not math.isfinite(timeout) or not 0<timeout<=MODEL_TEST_MAX_SECONDS):
        return False
    allowed = {
        ('/api/tags','GET'):None,
        ('/api/show','POST'):_encoded(dict(model=test.model)),
        ('/api/generate','POST'):_encoded(test.payload()),
    }
    return (path,method) in allowed and body==allowed[(path,method)] and (
        path=='/api/generate' or timeout<=3)


@dataclass(slots=True)
class GenerationObservation:
    """One call's generation POST only. No prompt, reply, identifiers or shared state."""
    request_sent: bool | None = None
    communication_confirmed: bool | None = None
    response_received: bool | None = None


def _request(path: str, method: str, body: bytes | None, timeout: float,
             *, deadline: float | None = None, catalog_read: bool = False,
             model_test: _ModelTest | None = None,
             runtime: local_runtime_adapter.RuntimeCall | None = None,
             observation: GenerationObservation | None = None) -> bytes:
    """Exactly one request on the compiled literal-loopback transport."""
    from .execution_boundary import require_effects_allowed
    require_effects_allowed()
    if runtime is not None:
        # A non-Ollama runtime may send only its model list and the fixed READY chat. Neither is admission.
        if (type(runtime) is not local_runtime_adapter.RuntimeCall or catalog_read is not False
                or model_test is not None or not runtime.allowed(path, method, body, timeout)):
            raise AIProviderError('POLICY_REJECTION')
    elif model_test is not None:
        if catalog_read is not False or not _test_request_allowed(model_test,path,method,body,timeout):
            raise AIProviderError('POLICY_REJECTION')
    elif catalog_read is not False:
        # An explicit Setup refresh may list local names before model acceptance.
        # This exception cannot send a prompt, inspect a model, load, or mutate it.
        if (catalog_read is not True or (path, method, body) != ('/api/tags', 'GET', None)
                or type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= 3):
            raise AIProviderError('POLICY_REJECTION')
    else:
        _require_binding()
    if runtime is None and (path,method) not in {("/api/tags","GET"),("/api/ps","GET"),("/api/show","POST"),
                                                 ("/api/generate","POST")}:
        raise AIProviderError("POLICY_REJECTION")
    if body is not None and len(body) > transport.MAX_PROVIDER_REQUEST_BYTES:
        raise AIProviderError("REQUEST_TOO_LARGE")
    request_deadline = time.monotonic() + timeout
    if deadline is not None:
        request_deadline = min(request_deadline, deadline)
    if request_deadline <= time.monotonic():
        raise AIProviderError("REQUEST_TIMEOUT")
    # Metadata reads hold this in-process slot only briefly, so wait a bounded
    # moment rather than failing a manual request behind a telemetry refresh.
    lock_wait = max(0.0, min(1.0, request_deadline - time.monotonic()))
    if not transport._INVOCATION_LOCK.acquire(timeout=lock_wait):
        raise AIProviderError("CONCURRENCY_LIMIT_REACHED")
    process_lock: int | None = None
    connection: transport._LiteralLoopbackHTTPConnection | None = None
    guard: transport._InvocationGuard | None = None
    try:
        try:
            process_lock = transport._acquire_process_invocation_lock()
        except transport._ProviderConcurrencyBusy:
            raise AIProviderError("CONCURRENCY_LIMIT_REACHED") from None
        except transport._ProviderConcurrencyUnavailable:
            raise AIProviderError("CONCURRENCY_CONTROL_UNAVAILABLE") from None
        remaining = request_deadline - time.monotonic()
        if remaining <= 0:
            raise AIProviderError("REQUEST_TIMEOUT")
        connection = (runtime.connection(remaining) if runtime is not None else
                      transport._LiteralLoopbackHTTPConnection(
                          transport.LOOPBACK_HOST, transport.LOOPBACK_PORT, timeout=remaining))
        if (runtime.metadata(path) if runtime is not None else path != '/api/generate'):
            connection.response_class = _ModelMetadataResponse
        guard = transport._InvocationGuard(connection, getattr(_request_context,"cancel",None), request_deadline)
        guard.start()
        headers = {"Accept": "application/json", "Connection": "close"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if observation is not None:
            # An interrupted write may have sent some bytes. Do not claim zero.
            observation.request_sent = None
            observation.communication_confirmed = None
            observation.response_received = None
        connection.request(method, path, body=body, headers=headers)
        if observation is not None:
            observation.request_sent = True
        response = connection.getresponse()
        if observation is not None:
            # Response headers establish contact, even for an error status.
            observation.communication_confirmed = True
            observation.response_received = False
        if response.status != 200:
            raise AIProviderError("MODEL_MISSING" if response.status == 404 else "PROVIDER_ERROR")
        if response.getheader("Content-Encoding") not in (None, "identity"):
            raise AIProviderError("INVALID_RESPONSE")
        content_type = response.getheader("Content-Type", "")
        if not content_type.lower().startswith("application/json"):
            raise AIProviderError("INVALID_RESPONSE")
        data = transport._read_provider_body(response, connection, request_deadline, getattr(_request_context,"cancel",None))
        if observation is not None:
            observation.response_received = True
        reason = guard.finish()
        if reason is not None:
            raise AIProviderError("REQUEST_CANCELLED" if reason == 'CANCELLED_DURING_RESPONSE' else "REQUEST_TIMEOUT")
        return data
    except AIProviderError:
        raise
    except (TimeoutError, socket.timeout):
        raise AIProviderError("REQUEST_TIMEOUT") from None
    except (OSError, http.client.HTTPException):
        if getattr(_request_context,"cancel",None) is not None and _request_context.cancel.is_set():
            raise AIProviderError('REQUEST_CANCELLED') from None
        if guard is not None and guard.finish() == 'PROVIDER_TIMEOUT':
            raise AIProviderError('REQUEST_TIMEOUT') from None
        raise AIProviderError("OLLAMA_UNAVAILABLE") from None
    except (ValueError, transport._ProviderResponseInvalid):
        if getattr(_request_context,"cancel",None) is not None and _request_context.cancel.is_set():
            raise AIProviderError('REQUEST_CANCELLED') from None
        # A deadline abort mid-body surfaces as a short read, not a bad reply.
        if guard is not None and guard.finish() == 'PROVIDER_TIMEOUT':
            raise AIProviderError('REQUEST_TIMEOUT') from None
        raise AIProviderError("INVALID_RESPONSE") from None
    finally:
        if guard is not None:
            guard.finish()
        if connection is not None:
            connection.close()
        if process_lock is not None:
            os.close(process_lock)
        transport._INVOCATION_LOCK.release()


def _json(data: bytes) -> object:
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_strict_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError, RecursionError):
        raise AIProviderError("INVALID_RESPONSE") from None


def _listener_admitted(deadline: float | None = None, port: int | None = None) -> None:
    """One listener-posture verdict shared by admission and model metadata reads."""
    try:
        posture = (qwen_provider_posture(deadline=deadline) if port is None
                   else qwen_provider_posture(port=port, deadline=deadline))
    except (OSError, ValueError):
        raise AIProviderError("POLICY_REJECTION") from None
    # A scan cut short by the caller's deadline is a timeout, not a posture finding.
    if deadline is not None and time.monotonic() >= deadline:
        raise AIProviderError("REQUEST_TIMEOUT")
    if posture["listening"] == "no":
        raise AIProviderError("OLLAMA_UNAVAILABLE")
    if posture["loopback_only"] is not True:
        raise AIProviderError("POLICY_REJECTION")


def _admitted(settings: AISettings, deadline: float | None = None) -> dict[str, Any]:
    _require_enabled(settings)
    _validate_settings(settings)
    if deadline is not None and time.monotonic() >= deadline:
        raise AIProviderError("REQUEST_TIMEOUT")
    _listener_admitted(deadline)
    remaining = 3 if deadline is None else min(3, deadline - time.monotonic())
    if remaining <= 0:
        raise AIProviderError("REQUEST_TIMEOUT")
    tags = _json(_request("/api/tags", "GET", None, remaining, deadline=deadline))
    _match_tag(tags,settings.model,settings.model_digest)
    remaining=3 if deadline is None else min(3,deadline-time.monotonic())
    if remaining<=0:raise AIProviderError('REQUEST_TIMEOUT')
    details=_json(_request('/api/show','POST',json.dumps({'model':settings.model}).encode(),remaining,
                           deadline=deadline))
    _local_completion(details)
    return {"model": settings.model, "digest": settings.model_digest, "loopback_only": True}


def _validate_settings(settings):
    if (settings.provider != "ollama" or settings.endpoint != "http://127.0.0.1:11434"
            or type(settings.model) is not str
            or not valid_model_name(settings.model)
            or type(settings.model_digest) is not str
            or re.fullmatch(r"[a-f0-9]{64}", settings.model_digest) is None
            or type(settings.timeout_seconds) is not int or not 1 <= settings.timeout_seconds <= 1800
            or settings.compute_mode not in ("cpu", "auto") or type(settings.keep_warm) is not bool
            or type(settings.max_context) is not int or not 256 <= settings.max_context <= 4096):
        raise AIProviderError("POLICY_REJECTION")


def _match_tag(tags, model, expected_digest):
    if type(tags) is not dict or type(tags.get("models")) is not list or len(tags["models"]) > 256:
        raise AIProviderError("INVALID_RESPONSE")
    matches = [item for item in tags["models"] if type(item) is dict and item.get("name") == model]
    if len(matches) != 1:
        raise AIProviderError("MODEL_MISSING")
    digest = matches[0].get("digest")
    if type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
        raise AIProviderError("INVALID_RESPONSE")
    if digest != expected_digest:
        raise AIProviderError("MODEL_MISMATCH")
    if matches[0].get('remote_host') or matches[0].get('remote_model'):
        raise AIProviderError('MODEL_NOT_LOCAL')


def _local_completion(details):
    # A loopback daemon may proxy cloud models. Never send evidence to those.
    if (type(details) is not dict or details.get('remote_host') or details.get('remote_model')
            or type(details.get('details')) is not dict or details['details'].get('format')!='gguf'
            or type(details.get('capabilities')) is not list or 'completion' not in details['capabilities']):
        raise AIProviderError('MODEL_NOT_LOCAL')


def test_selected_model(settings: AISettings, *, cancel_event: threading.Event | None = None) -> None:
    """One operator-requested fixed READY probe; never records runtime acceptance.

    Caller has already saved a freshly matched model preference. Admission is
    repeated here before inference and after the reply. No response text or
    operational readiness observation is retained. All ordinary generation,
    preparation, broker and Airlock paths keep their release fence.
    """
    if settings.enabled is not True:
        raise AIProviderError('DISABLED')
    adapter = local_runtime_adapter.is_adapter(settings)
    if adapter:
        port = _adapter_port(settings)
    else:
        _validate_settings(settings)
    if cancel_event is not None and type(cancel_event) is not threading.Event:
        raise AIProviderError('POLICY_REJECTION')
    if cancel_event is not None and cancel_event.is_set():
        raise AIProviderError('REQUEST_CANCELLED')
    deadline=time.monotonic()+min(settings.timeout_seconds,MODEL_TEST_MAX_SECONDS)
    test=_ModelTest(settings.model,settings.model_digest,settings.compute_mode)
    if not _generation_lock.acquire(blocking=False):
        raise AIProviderError('CONCURRENCY_LIMIT_REACHED')
    global _active_priority, _active_owner
    with _priority_lock:
        _active_priority='manual';_active_owner=MODEL_TEST_OWNER;_active_cancel.clear()
    class Cancellation:
        def is_set(self):
            return _active_cancel.is_set() or (cancel_event is not None and cancel_event.is_set())
    cancellation=Cancellation()
    previous=getattr(_request_context,'cancel',None)
    _request_context.cancel=cancellation
    def call(path,method,body=None):
        if cancellation.is_set():raise AIProviderError('REQUEST_CANCELLED')
        remaining=deadline-time.monotonic()
        if remaining<=0:raise AIProviderError('REQUEST_TIMEOUT')
        timeout=min(3,remaining) if path!='/api/generate' else remaining
        return _request(path,method,body,timeout,deadline=deadline,model_test=test)
    try:
        if cancellation.is_set():raise AIProviderError('REQUEST_CANCELLED')
        if adapter:
            _adapter_ready_check(settings, port, deadline, cancellation)
            return
        _listener_admitted(deadline)
        _match_tag(_json(call('/api/tags','GET')),test.model,test.digest)
        _local_completion(_json(call('/api/show','POST',_encoded(dict(model=test.model)))))
        # Close the metadata-read race before submitting even the fixed prompt.
        _match_tag(_json(call('/api/tags','GET')),test.model,test.digest)
        _listener_admitted(deadline)
        data=call('/api/generate','POST',_encoded(test.payload()))
        try:
            reply,_=transport._parse_provider_output(data,test.model)
        except (ValueError,transport._ProviderResponseInvalid):
            raise AIProviderError('INVALID_RESPONSE') from None
        if reply.strip()!='READY':raise AIProviderError('INVALID_RESPONSE')
        _match_tag(_json(call('/api/tags','GET')),test.model,test.digest)
        if cancellation.is_set():raise AIProviderError('REQUEST_CANCELLED')
        if time.monotonic()>=deadline:raise AIProviderError('REQUEST_TIMEOUT')
    finally:
        _request_context.cancel=previous
        with _priority_lock:
            _active_priority=None;_active_owner=None
        _generation_lock.release()


def _adapter_port(settings) -> int:
    try:
        return local_runtime_adapter.validate(settings)
    except local_runtime_adapter.AdapterError as exc:
        raise AIProviderError(exc.code) from None


def _adapter_rows(call: local_runtime_adapter.RuntimeCall, deadline: float) -> list[dict]:
    remaining = min(3, deadline - time.monotonic())
    if remaining <= 0:
        raise AIProviderError('REQUEST_TIMEOUT')
    data = _request(local_runtime_adapter.MODELS_PATH, 'GET', None, remaining, deadline=deadline, runtime=call)
    try:
        return local_runtime_adapter.catalog_rows(call.provider, _json(data))
    except local_runtime_adapter.AdapterError as exc:
        raise AIProviderError(exc.code) from None


def _adapter_ready_check(settings, port, deadline, cancellation) -> None:
    """The fixed READY probe for a llama-cpp or openai-local runtime. Same order of checks as Ollama's."""
    call = local_runtime_adapter.RuntimeCall(settings.provider, port, settings.model)

    def confirm():
        if cancellation.is_set():
            raise AIProviderError('REQUEST_CANCELLED')
        try:
            local_runtime_adapter.match(_adapter_rows(call, deadline), settings.model, settings.model_digest)
        except local_runtime_adapter.AdapterError as exc:
            raise AIProviderError(exc.code) from None

    _listener_admitted(deadline, port)
    confirm()
    # Close the list-read race before submitting even the fixed prompt.
    _listener_admitted(deadline, port)
    if cancellation.is_set():
        raise AIProviderError('REQUEST_CANCELLED')
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AIProviderError('REQUEST_TIMEOUT')
    data = _request(local_runtime_adapter.CHAT_PATH, 'POST', call.chat_body(), remaining, deadline=deadline,
                    runtime=call)
    try:
        reply = local_runtime_adapter.ready_reply(_json(data), settings.model)
    except local_runtime_adapter.AdapterError as exc:
        raise AIProviderError(exc.code) from None
    if reply.strip() != 'READY':
        raise AIProviderError('INVALID_RESPONSE')
    confirm()
    if cancellation.is_set():
        raise AIProviderError('REQUEST_CANCELLED')
    if time.monotonic() >= deadline:
        raise AIProviderError('REQUEST_TIMEOUT')


def model_catalog() -> list[dict]:
    """Read installed artifacts only after release binding admission."""
    _require_binding()
    _listener_admitted()
    return _catalog_rows(_json(_request('/api/tags','GET',None,3)))


def model_choices(settings: AISettings | None = None) -> list[dict]:
    """One explicit, loopback-only list read; this grants no inference authority.

    Without settings, or with Ollama settings, this reads Ollama's tags. For another runtime it reads that
    runtime's model list on its own loopback port.
    """
    from .execution_boundary import require_effects_allowed
    require_effects_allowed()
    deadline=time.monotonic()+3
    if settings is not None and local_runtime_adapter.is_adapter(settings):
        try:
            port = runtime_port(settings.provider, settings.endpoint)
        except ValueError:
            raise AIProviderError('POLICY_REJECTION') from None
        _listener_admitted(deadline, port)
        return _adapter_rows(local_runtime_adapter.RuntimeCall(settings.provider, port), deadline)
    _listener_admitted(deadline)
    return _catalog_rows(_json(_request('/api/tags','GET',None,3,deadline=deadline,catalog_read=True)))


def _catalog_rows(value) -> list[dict]:
    if type(value) is not dict or type(value.get('models')) is not list or len(value['models'])>256:
        raise AIProviderError('INVALID_RESPONSE')
    rows=[];seen=set()
    for row in value['models']:
        if type(row) is not dict:raise AIProviderError('INVALID_RESPONSE')
        name=row.get('name');digest=row.get('digest');size=row.get('size');details=row.get('details')
        if (not valid_model_name(name) or type(digest) is not str or re.fullmatch(r'[a-f0-9]{64}',digest) is None
                or type(size) is not int or not 0<size<=2**50 or type(details) is not dict):continue
        if name in seen:raise AIProviderError('INVALID_RESPONSE')
        seen.add(name)
        if row.get('remote_host') or row.get('remote_model') or details.get('format')!='gguf':continue
        rows.append(dict(name=name,digest=digest,size_bytes=size))
    return sorted(rows,key=lambda r:r['name'])


def inventory(settings: AISettings) -> dict[str, object]:
    """Read the fixed tag list only when enabled and listener-admitted; never infer."""
    try:
        _require_enabled(settings)
        _listener_admitted()
        tags = _json(_request("/api/tags", "GET", None, settings.timeout_seconds))
        if type(tags) is not dict or type(tags.get("models")) is not list or len(tags["models"]) > 256:
            raise AIProviderError("INVALID_RESPONSE")
        matches = [item for item in tags["models"] if type(item) is dict and item.get("name") == settings.model]
        if len(matches) > 1:
            raise AIProviderError("INVALID_RESPONSE")
        digest = matches[0].get("digest") if matches else None
        if digest is not None and (type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}", digest) is None):
            raise AIProviderError("INVALID_RESPONSE")
        return {"model_present": bool(matches), "digest_matches": digest == settings.model_digest,
                "observed_digest": digest}
    except AIProviderError as exc:
        return {"model_present": False, "digest_matches": False, "error_code": exc.code}


MAX_PROMPT_BYTES = 4096


def _generate(settings: AISettings, prompt: str, *, max_tokens: int = 256, response_format: str = 'text',
              choices: tuple[str, ...] = (), deadline: float | None = None,
              observation: GenerationObservation | None = None) -> str:
    """One deterministic request after live listener and manifest admission."""
    if type(settings.timeout_seconds) is not int or not 1 <= settings.timeout_seconds <= 1800:
        raise AIProviderError("POLICY_REJECTION")
    if deadline is None:
        deadline = time.monotonic() + settings.timeout_seconds
    if deadline <= time.monotonic():
        raise AIProviderError("REQUEST_TIMEOUT")
    # Refuse an oversized prompt before admission contacts the provider.
    if type(prompt) is not str or not 1 <= len(prompt.encode("utf-8")) <= MAX_PROMPT_BYTES:
        raise AIProviderError("REQUEST_TOO_LARGE")
    _admitted(settings, deadline)
    if type(max_tokens) is not int or not 1 <= max_tokens <= 256:
        raise AIProviderError("POLICY_REJECTION")
    if response_format not in ('text','defense','intelligence','selection'):
        raise AIProviderError('POLICY_REJECTION')
    if (type(choices) is not tuple or (response_format == 'selection') != bool(choices) or len(choices) > 16
            or any(type(c) is not str or _TOOL_CHOICE.fullmatch(c) is None for c in choices)):
        raise AIProviderError('POLICY_REJECTION')
    payload = {
        "model": settings.model, "prompt": prompt, "stream": False,
        "think": False, "raw": False, "keep_alive": 300 if settings.keep_warm else 0,
        # Short background advice runs on CPU, leaving GPU memory available to
        # interactive models and avoiding automatic GPU allocation failures.
        "options": {"temperature": 0, "num_ctx": settings.max_context, "num_batch": 64, "num_gpu": 0 if settings.compute_mode=="cpu" else -1,
                    "num_predict": max_tokens},
    }
    if response_format == 'defense':
        payload['format'] = {'type':'object','additionalProperties':False,
            'properties':{'explanation':{'type':'string','minLength':1,'maxLength':240},
                          'proposal':{'type':'string','enum':['observe','refresh_inventory','scan_files','contain']}},
            'required':['explanation','proposal']}
    if response_format == 'intelligence':
        payload['format'] = {'type':'object','additionalProperties':False,
            'properties':{'explanation':{'type':'string','minLength':1,'maxLength':240},
                          'alternative':{'type':'string','minLength':1,'maxLength':160},
                          'missing':{'type':'string','minLength':1,'maxLength':160},
                          'citations':{'type':'array','minItems':1,'maxItems':4,'items':{'type':'string','enum':['E1','K1','K2','K3']}},
                          'workflow':{'type':'string','enum':['evidence_summary','device_changes','ai_readiness','refresh_inventory','scan_files','contain']}},
            'required':['explanation','alternative','missing','citations','workflow']}
    if response_format == 'selection':
        # Constrained decoding keeps small local models to one closed tool
        # request; the broker still validates every field independently.
        payload['format'] = {'type':'object','additionalProperties':False,
            'properties':{'tool':{'type':'string','enum':list(choices)},
                          'arguments':{'type':'object','additionalProperties':False,'properties':{
                              'window_minutes':{'type':'integer','minimum':1,'maximum':1440},
                              'limit':{'type':'integer','minimum':1,'maximum':8},
                              'report_type':{'type':'string','enum':['security_summary']},
                              'query':{'type':'string','minLength':1,'maxLength':160}}},
                          'reason':{'type':'string','minLength':1,'maxLength':200}},
            'required':['tool','arguments','reason']}
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AIProviderError("REQUEST_TIMEOUT")
    observed = {"observation": observation} if observation is not None else {}
    data = _request("/api/generate", "POST", body, remaining, deadline=deadline, **observed)
    try:
        output, _ = transport._parse_provider_output(data, settings.model)
        summary = transport._plain_summary(output)
        if not summary:
            raise AIProviderError("INVALID_RESPONSE")
        if time.monotonic() >= deadline:
            raise AIProviderError("REQUEST_TIMEOUT")
        return summary
    except (ValueError, transport._ProviderResponseInvalid):
        raise AIProviderError("INVALID_RESPONSE") from None



def _prepare(settings: AISettings, deadline: float | None = None) -> str:
    """Load only the admitted pinned model, without submitting evidence or a prompt."""
    if type(settings.timeout_seconds) is not int or not 1 <= settings.timeout_seconds <= 1800:
        raise AIProviderError('POLICY_REJECTION')
    deadline = time.monotonic() + settings.timeout_seconds if deadline is None else deadline
    _admitted(settings, deadline)
    payload = dict(model=settings.model, prompt='', stream=False, keep_alive=300,
                   options=dict(num_ctx=settings.max_context, num_batch=64,
                                num_gpu=0 if settings.compute_mode == 'cpu' else -1))
    data = _json(_request('/api/generate', 'POST', json.dumps(payload).encode('ascii'),
                         max(0, deadline - time.monotonic()), deadline=deadline))
    if (type(data) is not dict or data.get('model') != settings.model or data.get('done') is not True
            or data.get('response') != '' or data.get('thinking') not in (None, '')
            or time.monotonic() >= deadline):
        raise AIProviderError('INVALID_RESPONSE')
    return ''


def prepare_model(settings: AISettings) -> None:
    """Share generation admission, cancellation and manual-request priority for a load."""
    generate(settings, '', priority='background', owner='hud-model-ready', load_only=True)


def generate(settings: AISettings, prompt: str, *, max_tokens: int = 256, response_format: str = 'text',
             priority: str = 'manual', owner=None, choices: tuple[str, ...] = (),
             deadline: float | None = None, load_only: bool = False,
             observation: GenerationObservation | None = None) -> str:
    """Generate once and retain truthful readiness observations without disk writes."""
    _require_enabled(settings)
    if observation is not None:
        observation.request_sent = False
        observation.communication_confirmed = False
        observation.response_received = False
    key=(settings.model,settings.model_digest,settings.compute_mode);start=time.monotonic()
    def record(**fields):
        with _observation_lock:
            entry=_observations.setdefault(key,{})
            if fields.get('last_response_at'):
                entry['previous_response_at'] = entry.get('last_response_at')
            entry.update(fields);_observations.move_to_end(key)
            while len(_observations)>16:_observations.popitem(last=False)
    stamp=lambda:datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
    global _active_priority, _active_owner, _active_operator_event, _manual_waiters
    if priority not in {'manual','background'}:raise AIProviderError('POLICY_REJECTION')
    if type(load_only) is not bool or (load_only and (priority != 'background' or owner != 'hud-model-ready')):
        raise AIProviderError('POLICY_REJECTION')
    if deadline is not None and (type(deadline) not in (int, float) or not math.isfinite(deadline)):
        raise AIProviderError('POLICY_REJECTION')
    if deadline is not None and time.monotonic() >= deadline:
        raise AIProviderError('REQUEST_TIMEOUT')
    operator = getattr(_request_context, 'operator', None)
    if operator is not None and owner is None:
        owner = OPERATOR_OWNER
    with _priority_lock:
        wait = priority=='manual' and _active_priority=='background'
        if priority=='background' and _manual_waiters:
            raise AIProviderError('CONCURRENCY_LIMIT_REACHED')
        if wait:
            _manual_waiters+=1
            _active_cancel.set()
    wait_seconds = 5 if deadline is None else min(5, max(0, deadline - time.monotonic()))
    acquired = _generation_lock.acquire(timeout=wait_seconds) if wait else _generation_lock.acquire(blocking=False)
    with _priority_lock:
        if wait:_manual_waiters-=1
        if acquired:
            _active_priority=priority;_active_owner=owner;_active_operator_event=operator
            _active_cancel.clear()
            # Checked under the same lock cancel_operator() uses, so a cancel
            # between two calls of one operator request cannot be lost.
            if operator is not None and operator.is_set():
                _active_cancel.set()
    if not acquired:
        if deadline is not None and time.monotonic() >= deadline:
            raise AIProviderError('REQUEST_TIMEOUT')
        raise AIProviderError('CONCURRENCY_LIMIT_REACHED')
    _request_context.cancel=_active_cancel
    if not load_only:
        record(running=True,started_at=stamp(),timeout_seconds=settings.timeout_seconds)
    try:
        if _active_cancel.is_set():
            raise AIProviderError('REQUEST_CANCELLED')
        if deadline is not None and time.monotonic() >= deadline:
            raise AIProviderError('REQUEST_TIMEOUT')
        result=(_prepare(settings,deadline) if load_only else
                _generate(settings,prompt,max_tokens=max_tokens,response_format=response_format,
                          choices=choices,deadline=deadline,observation=observation))
    except AIProviderError as exc:
        # A competing request must not erase the result of an active invocation.
        if not load_only and exc.code!='CONCURRENCY_LIMIT_REACHED':
            record(last_attempt_at=stamp(),error_code=exc.code,duration_ms=round((time.monotonic()-start)*1000))
        raise
    finally:
        if not load_only:
            record(running=False)
        _request_context.cancel=None
        with _priority_lock:
            _active_priority=None;_active_owner=None;_active_operator_event=None
        _generation_lock.release()
    if not load_only:
        record(last_attempt_at=stamp(),last_response_at=stamp(),error_code=None,duration_ms=round((time.monotonic()-start)*1000))
    return result


def loaded_model(settings: AISettings) -> dict:
    """Read bounded runtime allocation after the caller verifies model admission."""
    _require_enabled(settings)
    value=_json(_request('/api/ps','GET',None,3))
    if type(value) is not dict or type(value.get('models')) is not list or len(value['models'])>256:
        raise AIProviderError('INVALID_RESPONSE')
    matches=[row for row in value['models'] if type(row) is dict and row.get('name')==settings.model and row.get('digest')==settings.model_digest]
    if len(matches)>1:raise AIProviderError('INVALID_RESPONSE')
    if not matches:return dict(loaded=False,memory_bytes=None,vram_bytes=None)
    row=matches[0]
    if any(type(row.get(k)) is not int or not 0<=row[k]<=2**50 for k in ('size','size_vram')):
        raise AIProviderError('INVALID_RESPONSE')
    return dict(loaded=True,memory_bytes=row['size'],vram_bytes=row['size_vram'])


def status(settings: AISettings, *, probe: bool = True) -> dict[str, object]:
    """Never report ready from a listener or tag alone."""
    base: dict[str, object] = {"schema": "megalodon-ai-status-v1", "provider": "ollama",
                               "model": settings.model, "state": "disabled",
                               "inference_verified": False, "ollama_available": None,
                               "loopback_only": None, "timeout_seconds": settings.timeout_seconds}
    if settings.enabled is not True:
        return {**base, "error_code": "DISABLED"}
    failure = local_model_runtime.binding_failure()
    if failure is not None:
        return {**base, "state": "unbound", "binding_status": "UNBOUND",
                "error_code": failure, "message": local_model_runtime.MESSAGE}
    try:
        base["loopback_only"] = qwen_provider_posture()["loopback_only"]
    except (OSError, ValueError):
        pass
    try:
        if probe:
            challenge = generate(settings, "Reply with exactly READY and nothing else. Do not add punctuation.", max_tokens=32)
            if challenge != "READY":
                reject_response(settings)
                raise AIProviderError("INVALID_RESPONSE")
            base["state"] = "model_ready"
            base["inference_verified"] = True
            identity = {"digest": settings.model_digest}
        else:
            identity = _admitted(settings)
            base["state"] = "model_available"
        base["loopback_only"] = True
        base["ollama_available"] = True
        base["model_digest"] = identity["digest"]
    except AIProviderError as exc:
        base["state"] = {
            "DISABLED": "disabled", "OLLAMA_UNAVAILABLE": "ollama_unavailable",
            "MODEL_MISSING": "model_missing", "MODEL_MISMATCH": "policy_rejection",
            "POLICY_REJECTION": "policy_rejection", "MODEL_NOT_LOCAL": "model_not_local", "REQUEST_TIMEOUT": "request_timeout",
            "REQUEST_CANCELLED": "cancelled", "INVALID_RESPONSE": "invalid_response", "CONCURRENCY_LIMIT_REACHED": "model_loading",
            "CONCURRENCY_CONTROL_UNAVAILABLE": "concurrency_unavailable", "PROVIDER_ERROR": "provider_error",
        }.get(exc.code, "invalid_response")
        base["error_code"] = exc.code
        if exc.code == "OLLAMA_UNAVAILABLE":
            base["ollama_available"] = False
        if exc.code in {"MODEL_MISSING", "MODEL_MISMATCH"}:
            base["ollama_available"] = True
    return base
