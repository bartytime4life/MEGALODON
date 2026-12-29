"""Scoped application fences, never native containment or model acceptance."""

from hashlib import sha256
from datetime import datetime, timezone
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace
import json
import os
from pathlib import Path, PurePosixPath
import sqlite3
from threading import RLock
from unittest.mock import Mock
import pytest

from megalodon import ai_broker, ai_provider, cli, companion_automation, dashboard
from megalodon import background_monitor, evidence_storage, live_geography, storage
from megalodon import live_connections, schedule
from megalodon.config import AISettings, Settings
from megalodon import execution_boundary as boundary
from megalodon import local_model_runtime, model_library, model_lifecycle, model_telemetry, support_config
from megalodon import support_apps, support_sensors, support_startup
from megalodon.models import PacketEvent
from megalodon.offline import tshark, zeek
from megalodon.offline import suricata_eve
from megalodon.offline.__main__ import main as offline_main
from test_offline import conn, field_row
from test_qwen_zero_effect import no_effects, observe_no_effects
from test_stage0_ci_receipt import receipt as ci_receipt
from test_storage_schema import _create_v1
from test_suricata_raw_eve import _minimal


@pytest.fixture(autouse=True)
def isolated_mode(monkeypatch):
    # Test-only restoration; production has no reset or mode-lifting API.
    monkeypatch.setattr(boundary, "_stage0_selected", False)
    monkeypatch.setattr(boundary, "_effects_entered", False)


@pytest.fixture(autouse=True)
def retain_boundary_tripwires(request, record_property):
    identity = ('tests.test_stage0_boundary', request.node.name)
    if identity not in ci_receipt.BOUNDARY_TRIPWIRE_CASES:
        yield
        return
    with observe_no_effects() as scopes:
        yield
    ordinary = [scope for scope in scopes if not scope['control']]
    controls = [scope for scope in scopes if scope['control']]
    # Skipped/failed setup must stay skipped/failed, without a teardown error.
    # A zero-scope property cannot qualify the required Linux receipt.
    symbols = set(ordinary[0]['calls']) if ordinary else set()
    assert all(set(scope['calls']) == symbols for scope in scopes)
    record_property(ci_receipt.BOUNDARY_TRIPWIRE_PROPERTY, json.dumps({
        'scope': ci_receipt.BOUNDARY_SCOPE,
        'guard_scopes': len(ordinary),
        'guarded_call_attempts': {symbol: sum(scope['calls'][symbol] for scope in ordinary)
                                 for symbol in sorted(symbols)},
        'control_scopes': len(controls),
        'control_call_attempts': {symbol: sum(scope['calls'][symbol] for scope in controls)
                                 for symbol in sorted(symbols)
                                 if any(scope['calls'][symbol] for scope in controls)},
    }, sort_keys=True, separators=(',', ':')))


def assert_denied(call):
    with pytest.raises(boundary.Stage0Denied, match=r"^STAGE0_OFFLINE_EFFECT_DENIED$"):
        call()


def _model_transport(patch, stop_at=None, outcome=None):
    trace = []
    def callback(name, result=None):
        def call(*_args, **_kwargs):
            trace.append(name)
            if name.endswith('-close') and outcome in ('nested', 'error'):
                raise OSError('inert cleanup failure')
            if name == stop_at:
                if outcome == 'nested':
                    raise boundary.Stage0Denied()
                if outcome != 'ordinary-error':
                    assert_denied(boundary.select_stage0)
                if outcome in ('error', 'ordinary-error'):
                    raise OSError('inert transport failure')
            return result
        return call
    raw = SimpleNamespace(close=callback('raw-close'))
    secure = SimpleNamespace(close=callback('tls-close'))
    raw.settimeout = callback('timeout')
    raw.connect = callback('connect')
    connection = object.__new__(model_library._PinnedHTTPS)
    connection.host = 'huggingface.co'
    connection.sock = None
    connection._context = SimpleNamespace(wrap_socket=callback('tls', secure))
    patch.setattr(model_library, 'socket', SimpleNamespace(SOCK_STREAM=1,
        getaddrinfo=callback('resolve', [(2, 1, 6, '', ('93.184.215.14', 443))]),
        socket=callback('socket', raw)))
    return connection, secure, trace


def test_model_transport_refuses_before_dns(monkeypatch, subtests):
    for mode in (True, None, 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            connection, _secure, trace = _model_transport(patch)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            else:
                patch.setattr(boundary, '_stage0_selected', mode)
            with no_effects(patch):
                assert_denied(connection.connect)
            assert trace == [] and connection.sock is None


def test_model_transport_rechecks_callbacks_and_cleans_owned_socket(monkeypatch, subtests):
    phases = ('resolve', 'socket', 'timeout', 'connect', 'tls')
    for phase in phases:
        for outcome in ('nested', 'returned', 'error'):
            with subtests.test(phase=phase, outcome=outcome), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', False)
                patch.setattr(boundary, '_effects_entered', False)
                connection, _secure, trace = _model_transport(patch, phase, outcome)
                with no_effects(patch):
                    assert_denied(connection.connect)
                expected = list(phases[:phases.index(phase) + 1])
                if phase == 'tls' and outcome == 'returned':
                    expected.append('tls-close')
                elif phase in ('timeout', 'connect', 'tls') or (phase == 'socket' and outcome == 'returned'):
                    expected.append('raw-close')
                assert trace == expected
                assert connection.sock is None


def test_model_transport_preserves_ordinary_success_and_failure(monkeypatch, subtests):
    phases = ('resolve', 'socket', 'timeout', 'connect', 'tls')
    for phase in (None, *phases):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            connection, secure, trace = _model_transport(patch, phase, 'ordinary-error')
            with no_effects(patch):
                if phase is None:
                    connection.connect()
                    assert connection.sock is secure and trace == list(phases)
                else:
                    with pytest.raises(OSError, match='inert transport failure'):
                        connection.connect()
                    expected = list(phases[:phases.index(phase) + 1])
                    if phase in ('timeout', 'connect', 'tls'):
                        expected.append('raw-close')
                    assert trace == expected and connection.sock is None
                assert_denied(boundary.select_stage0)


def test_model_response_rechecks_before_request_and_readback(monkeypatch, subtests):
    phases = ('context', 'construct', 'request', 'response')
    for phase in phases:
        for outcome in ('nested', 'returned', 'error'):
            with subtests.test(phase=phase, outcome=outcome), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', False)
                patch.setattr(boundary, '_effects_entered', False)
                trace = []
                def callback(name, result=None):
                    def call(*_args, **_kwargs):
                        trace.append(name)
                        if name.endswith('-close') and outcome in ('nested', 'error'):
                            raise OSError('inert cleanup failure')
                        if name == phase:
                            if outcome == 'nested':
                                raise boundary.Stage0Denied()
                            assert_denied(boundary.select_stage0)
                            if outcome == 'error':
                                raise OSError('inert request failure')
                        return result
                    return call
                response = SimpleNamespace(close=callback('response-close'))
                connection = SimpleNamespace(request=callback('request'),
                    getresponse=callback('response', response), close=callback('connection-close'))
                patch.setattr(model_library, 'ssl', SimpleNamespace(create_default_context=callback('context')))
                patch.setattr(model_library, '_PinnedHTTPS', callback('construct', connection))
                patch.setattr(model_library, 'time', SimpleNamespace(monotonic=lambda: 1))
                def consume():
                    with model_library._response(model_library.CATALOG[0], SimpleNamespace(is_set=lambda: False), 2):
                        pytest.fail('response body reached after refusal')
                with no_effects(patch):
                    assert_denied(consume)
                expected = list(phases[:phases.index(phase) + 1])
                if phase == 'response' and outcome == 'returned':
                    expected.append('response-close')
                if phase in ('request', 'response') or (phase == 'construct' and outcome == 'returned'):
                    expected.append('connection-close')
                assert trace == expected


def _retained_model_library(patch):
    library = model_library.ModelLibrary('/synthetic-owner')
    store = Mock()
    store.connection = Mock()
    store.connection.__enter__ = Mock(return_value=store.connection)
    store.connection.__exit__ = Mock(return_value=False)
    store.connection.execute.return_value.fetchone.return_value = (0,)
    store.__enter__ = Mock(return_value=store)
    store.__exit__ = Mock(return_value=False)
    factory = Mock(return_value=store)
    patch.setattr(model_library, '_Store', factory)
    patch.setattr(model_library.secrets, 'token_hex', lambda _n: 'a' * 32)
    library._reconcile = Mock()
    library._readback = Mock()
    return library, store, factory


def test_model_library_reuse_preserves_refusal_without_followup(monkeypatch, subtests):
    for outcome in ('nested', 'returned', 'value-error', 'os-error'):
        with subtests.test(outcome=outcome), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            library, store, _factory = _retained_model_library(patch)
            stopped = []
            def observe(*_args, **_kwargs):
                stopped.append((library.snapshot(), store.connection.execute.call_count,
                                library._readback.call_count))
                if outcome == 'nested':
                    raise boundary.Stage0Denied()
                assert_denied(boundary.select_stage0)
                if outcome == 'value-error':
                    raise ValueError('inert verifier failure')
                if outcome == 'os-error':
                    raise OSError('inert verifier failure')
                return {'provider': {'executable_sha256': 'b' * 64}, 'total_bytes_read': 17}
            patch.setattr(model_library.model_artifact, 'observe_artifact', observe)
            with no_effects(patch):
                assert_denied(lambda: library.reuse('user', 'qwen:0.5b', 'a' * 64, '/inert-provider'))
            assert stopped == [(library.snapshot(), store.connection.execute.call_count,
                                library._readback.call_count)]
            store.__exit__.assert_called_once()
            assert library._operation.acquire(blocking=False)
            library._operation.release()


def test_model_library_execute_refusal_skips_readback_and_releases(monkeypatch, subtests):
    for identifier in (None, model_library.CATALOG[0].id):
        with subtests.test(identifier=identifier), monkeypatch.context() as patch:
            library, store, _factory = _retained_model_library(patch)
            library._existing = Mock(side_effect=boundary.Stage0Denied())
            with no_effects(patch):
                assert_denied(lambda: library.execute(identifier))
            library._readback.assert_not_called()
            store.__exit__.assert_called_once()
            assert library._operation.acquire(blocking=False)
            library._operation.release()


def test_model_library_preflight_refusal_releases_operation(monkeypatch, subtests):
    for phase in ('clock', 'token'):
        for outcome in ('nested', 'returned'):
            with subtests.test(phase=phase, outcome=outcome), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', False)
                patch.setattr(boundary, '_effects_entered', False)
                library, _store, factory = _retained_model_library(patch)
                def refuse(*_args):
                    if outcome == 'nested':
                        raise boundary.Stage0Denied()
                    assert_denied(boundary.select_stage0)
                    return 1 if phase == 'clock' else 'a' * 32
                clock = Mock(side_effect=refuse) if phase == 'clock' else Mock(return_value=1)
                token = Mock(side_effect=refuse) if phase == 'token' else Mock(return_value='a' * 32)
                patch.setattr(model_library, 'time', SimpleNamespace(monotonic=clock))
                patch.setattr(model_library.secrets, 'token_hex', token)
                with no_effects(patch):
                    assert_denied(library.execute)
                factory.assert_not_called()
                if phase == 'clock':
                    token.assert_not_called()
                assert library._operation.acquire(blocking=False)
                library._operation.release()


def test_model_library_projection_refuses_before_reads_or_publication(monkeypatch, subtests):
    for mode in (True, None, 'missing'):
        for phase in ('update', 'readback'):
            with subtests.test(mode=mode, phase=phase), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', False)
                library, store, _factory = _retained_model_library(patch)
                before = library.snapshot()
                if mode == 'missing':
                    patch.delattr(boundary, '_stage0_selected')
                else:
                    patch.setattr(boundary, '_stage0_selected', mode)
                with no_effects(patch):
                    assert_denied(lambda: library._update(state='changed') if phase == 'update'
                                  else model_library.ModelLibrary._readback(library, store))
                assert library.snapshot() == before
                store.connection.execute.assert_not_called()


def _finite_model_worker():
    worker = object.__new__(model_lifecycle.ModelLifecycle)
    worker._stop = SimpleNamespace(is_set=Mock(side_effect=[False, True]))
    worker._wake = SimpleNamespace(wait=Mock(return_value=False), clear=Mock())
    worker._publish = Mock()
    worker.clock = lambda: 100
    worker.poll_seconds = 15
    worker._next_attempt = 17
    return worker


def test_model_worker_denial_stops_without_retry_or_publication(monkeypatch, subtests):
    for mode in ('selected', 'unavailable', 'missing', 'nested'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            worker = _finite_model_worker()
            patch.setattr(boundary, '_stage0_selected', {'selected': True, 'nested': False}.get(mode))
            if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
            if mode == 'nested': worker._step = Mock(side_effect=boundary.Stage0Denied())
            with no_effects(patch): worker._run()
            assert worker._next_attempt == 17
            worker._publish.assert_not_called()
            worker._wake.wait.assert_not_called()
            worker._wake.clear.assert_not_called()


def test_model_worker_ordinary_failure_keeps_bounded_retry(monkeypatch, subtests):
    for failure in (None, ValueError('ordinary')):
        with subtests.test(failure=failure):
            worker = _finite_model_worker()
            worker._step = Mock(side_effect=failure)
            with no_effects(monkeypatch): worker._run()
            worker._step.assert_called_once_with(force=False)
            worker._wake.wait.assert_called_once_with(15)
            worker._wake.clear.assert_called_once_with()
            if failure:
                assert worker._next_attempt == 220
                worker._publish.assert_called_once_with('error', 'Model readiness check failed; retrying automatically.', 'LOCAL_ERROR')
            else:
                assert worker._next_attempt == 17
                worker._publish.assert_not_called()


def _retained_model_lifecycle(patch):
    settings = replace(AISettings(), enabled=True, keep_warm=True, model='synthetic', model_digest='0' * 64)
    patch.setattr(local_model_runtime, 'binding_failure', Mock(return_value=None))
    worker = model_lifecycle.ModelLifecycle(Mock(return_value=settings),
        inspect=Mock(return_value={'state': 'model_available'}),
        loaded=Mock(return_value={'loaded': True}), prepare=Mock(),
        clock=Mock(return_value=100), on_change=Mock())
    worker._identity = model_lifecycle._key(settings)
    worker._value = dict(state='retained', message='Retained state.', error_code=None, updated_at=None)
    worker._wake = SimpleNamespace(set=Mock(), wait=Mock(return_value=False), clear=Mock())
    return worker, settings


def _lifecycle_state(worker):
    return deepcopy((worker._identity, worker._next_attempt, worker._renewed,
                     worker._failures, worker._value))


def test_model_lifecycle_step_stops_at_lost_admission(monkeypatch, subtests):
    phases = ('binding', 'settings', 'clock', 'inspect', 'loaded', 'loading',
              'prepare', 'post_settings', 'post_loaded', 'ready', 'provider_error', 'busy_error')
    for phase in phases:
        with subtests.test(after=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            worker, settings = _retained_model_lifecycle(patch)
            calls, stopped = [], []
            def callback(name, value=None, error=None):
                def call(*_args, **_kwargs):
                    assert not stopped, 'callback continued after admission was lost'
                    calls.append(name)
                    if name == phase:
                        assert_denied(boundary.select_stage0)
                        stopped.append(_lifecycle_state(worker))
                    if error:
                        raise ai_provider.AIProviderError(error)
                    return value
                return call
            patch.setattr(local_model_runtime, 'binding_failure', callback('binding'))
            settings_calls = iter((callback('settings', settings), callback('post_settings', settings)))
            worker.settings = lambda: next(settings_calls)()
            loaded_calls = iter((callback('loaded', {'loaded': True}), callback('post_loaded', {'loaded': True})))
            worker.loaded = lambda _settings: next(loaded_calls)()
            worker.clock = callback('clock', 100)
            worker.inspect = callback('inspect', {'state': 'model_available'})
            worker.prepare = callback('prepare')
            worker.on_change = lambda: callback(worker._value['state'])()
            if phase in ('provider_error', 'busy_error'):
                code = 'PROVIDER_ERROR' if phase == 'provider_error' else 'CONCURRENCY_LIMIT_REACHED'
                worker.inspect = callback(phase, error=code)
            with no_effects(patch): assert_denied(worker._step)
            assert stopped and _lifecycle_state(worker) == stopped[0]
            assert calls[-1] == phase
            worker._wake.set.assert_not_called()


def test_model_lifecycle_request_and_start_recheck_admission(monkeypatch, subtests):
    for entry, phase in (('request', 'binding'), ('request', 'cancel'), ('request', 'settings'),
                         ('request', 'publish'), ('start', 'binding'), ('start', 'construct')):
        with subtests.test(entry=entry, after=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            worker, settings = _retained_model_lifecycle(patch)
            stopped, calls = [], []
            thread = SimpleNamespace(start=Mock())
            def callback(name, value=None):
                def call(*_args, **_kwargs):
                    assert not stopped, 'callback continued after admission was lost'
                    calls.append(name)
                    if name == phase:
                        assert_denied(boundary.select_stage0)
                        stopped.append(_lifecycle_state(worker))
                    return value
                return call
            patch.setattr(local_model_runtime, 'binding_failure', callback('binding'))
            patch.setattr(ai_provider, 'cancel_current', callback('cancel'))
            worker.settings = callback('settings', settings)
            worker.on_change = callback('publish')
            with no_effects(patch):
                # An inert constructor avoids starting even the unchanged worker.
                patch.setattr(model_lifecycle, 'Thread', callback('construct', thread))
                assert_denied(getattr(worker, entry))
            assert stopped and _lifecycle_state(worker) == stopped[0]
            assert calls[-1] == phase and worker._thread is None
            worker._wake.set.assert_not_called()
            thread.start.assert_not_called()


def test_model_lifecycle_publication_refuses_before_retained_state(monkeypatch, subtests):
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
            worker = object.__new__(model_lifecycle.ModelLifecycle)
            with no_effects(patch): assert_denied(lambda: worker._publish('ready', 'Ready.'))


def test_model_worker_rechecks_after_step_clock_and_wait(monkeypatch, subtests):
    for phase in ('step', 'clock', 'wait', 'error'):
        with subtests.test(after=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            worker = _finite_model_worker()
            def invalidate(value=None, error=False):
                boundary.require_effects_allowed()
                assert_denied(boundary.select_stage0)
                if error: raise ValueError('ordinary failure after loss of admission')
                return value
            worker._step = Mock(side_effect=(lambda **_: invalidate(error=phase == 'error')) if phase in ('step', 'error') else None)
            if phase == 'clock': worker.clock = lambda: invalidate(100)
            if phase == 'wait': worker._wake.wait = Mock(side_effect=lambda _delay: invalidate(False))
            with no_effects(patch): worker._run()
            assert worker._next_attempt == 17
            worker._publish.assert_not_called()
            assert worker._wake.wait.call_count == int(phase == 'wait')
            worker._wake.clear.assert_not_called()


def test_model_lifecycle_close_finishes_cleanup_after_denial(monkeypatch):
    worker, _settings = _retained_model_lifecycle(monkeypatch)
    worker._stop = SimpleNamespace(set=Mock())
    worker._thread = SimpleNamespace(join=Mock())
    assert_denied(boundary.select_stage0)
    with no_effects(monkeypatch): assert_denied(worker.close)
    worker._stop.set.assert_called_once_with()
    worker._wake.set.assert_called_once_with()
    worker._thread.join.assert_called_once_with(3)


def _retained_model_telemetry(patch, *, bound=True, enabled=True):
    settings = replace(AISettings(), enabled=enabled, model='synthetic', model_digest='0' * 64)
    patch.setattr(local_model_runtime, 'binding_failure', lambda: None if bound else 'OWNER_MODEL_BINDING_NOT_RECORDED')
    telemetry = model_telemetry.ModelTelemetry(lambda: settings,
        catalog=Mock(return_value=[]), choices=Mock(return_value=[]),
        inspect=Mock(return_value={'state': 'model_available'}),
        loaded=Mock(return_value={'loaded': True, 'memory_bytes': 1, 'vram_bytes': 0}))
    telemetry._key = (settings.enabled, settings.model, settings.model_digest, settings.compute_mode)
    telemetry._value = {'state': 'retained'}
    telemetry._at, telemetry._pending = 17, True
    telemetry._choices = {'options': [{'name': 'prior'}], 'truncated': False,
                          'checked_at': '2026-01-01T00:00:00Z', 'error_code': None}
    return telemetry, settings


def _telemetry_cache(telemetry):
    return deepcopy((telemetry._key, telemetry._value, telemetry._at,
                     telemetry._pending, telemetry._choices))


def test_model_telemetry_refresh_preserves_nested_denial(monkeypatch, subtests):
    for phase in ('settings', 'catalog', 'inspect', 'loaded'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            telemetry, settings = _retained_model_telemetry(patch)
            before = _telemetry_cache(telemetry)
            patch.setattr(telemetry, phase, Mock(side_effect=boundary.Stage0Denied()))
            with no_effects(patch):
                assert_denied(lambda: telemetry._refresh(settings, telemetry._key))
            assert _telemetry_cache(telemetry) == before


def test_model_telemetry_refresh_rechecks_between_callbacks(monkeypatch, subtests):
    phases = ('settings', 'catalog', 'inspect', 'loaded')
    for phase in phases:
        with subtests.test(after=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            telemetry, settings = _retained_model_telemetry(patch)
            before, calls = _telemetry_cache(telemetry), []
            values = {'settings': settings, 'catalog': [], 'inspect': {'state': 'model_available'},
                      'loaded': {'loaded': True}}
            for name in phases:
                def callback(*_args, name=name):
                    calls.append(name)
                    if name == phase: patch.setattr(boundary, '_stage0_selected', None)
                    return values[name]
                patch.setattr(telemetry, name, callback)
            with no_effects(patch):
                assert_denied(lambda: telemetry._refresh(settings, telemetry._key))
            assert calls == list(phases[:phases.index(phase) + 1])
            assert _telemetry_cache(telemetry) == before


def test_model_telemetry_explicit_refresh_rechecks_before_publication(monkeypatch, subtests):
    for bound, phase, failure in ((False, 'settings', None), (False, 'choices', None),
                                  (False, 'choices', ai_provider.AIProviderError),
                                  (True, 'catalog', None)):
        with subtests.test(bound=bound, after=phase, failure=failure), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            telemetry, settings = _retained_model_telemetry(patch, bound=bound, enabled=False)
            before = _telemetry_cache(telemetry)
            def callback(*_args):
                patch.setattr(boundary, '_stage0_selected', None)
                if failure: raise failure('OLLAMA_UNAVAILABLE')
                return settings if phase == 'settings' else []
            patch.setattr(telemetry, phase, callback)
            with no_effects(patch): assert_denied(telemetry.refresh_installed_models)
            assert _telemetry_cache(telemetry) == before


def test_model_telemetry_snapshot_rechecks_before_worker_and_projection(monkeypatch, subtests):
    for phase in ('settings', 'binding', 'worker', 'observation'):
        with subtests.test(after=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            telemetry, settings = _retained_model_telemetry(patch)
            telemetry._pending = False
            telemetry._value = None
            worker = SimpleNamespace(start=Mock())
            observation = Mock(return_value={})
            def callback(value):
                patch.setattr(boundary, '_stage0_selected', None)
                return value
            if phase == 'settings': patch.setattr(telemetry, 'settings', lambda: callback(settings))
            if phase == 'binding': patch.setattr(local_model_runtime, 'binding_failure', lambda: callback(None))
            factory = Mock(side_effect=lambda **_kwargs: callback(worker) if phase == 'worker' else worker)
            patch.setattr(model_telemetry, 'Thread', factory)
            if phase == 'observation':
                telemetry._pending = True
                observation.side_effect = lambda _settings: callback({})
            patch.setattr(ai_provider, 'last_observation', observation)
            with no_effects(patch): assert_denied(telemetry.snapshot)
            worker.start.assert_not_called()
            if phase != 'worker': factory.assert_not_called()
            if phase != 'observation': observation.assert_not_called()


def test_model_telemetry_explicit_refresh_preserves_nested_denial(monkeypatch, subtests):
    for bound, phase in ((False, 'settings'), (False, 'choices'), (True, 'catalog')):
        with subtests.test(bound=bound, phase=phase), monkeypatch.context() as patch:
            telemetry, _settings = _retained_model_telemetry(patch, bound=bound, enabled=False)
            before = _telemetry_cache(telemetry)
            patch.setattr(telemetry, phase, Mock(side_effect=boundary.Stage0Denied()))
            with no_effects(patch): assert_denied(telemetry.refresh_installed_models)
            assert _telemetry_cache(telemetry) == before


def test_model_telemetry_ordinary_refresh_and_failure_controls(monkeypatch, subtests):
    for phase in ('success', 'settings', 'catalog', 'loaded'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            telemetry, settings = _retained_model_telemetry(patch)
            if phase == 'settings': patch.setattr(telemetry, phase, Mock(side_effect=ValueError('ordinary')))
            if phase in ('catalog', 'loaded'):
                patch.setattr(telemetry, phase, Mock(side_effect=ai_provider.AIProviderError('OLLAMA_UNAVAILABLE')))
            with no_effects(patch): telemetry._refresh(settings, telemetry._key)
            assert telemetry._value['state'] == {'settings': 'disabled', 'catalog': 'ollama_unavailable'}.get(phase, 'model_available')
            assert telemetry._pending is False
            if phase == 'loaded': assert telemetry._value['loaded'] is None
    for bound in (False, True):
        with subtests.test(explicit_bound=bound), monkeypatch.context() as patch:
            telemetry, _settings = _retained_model_telemetry(patch, bound=bound, enabled=False)
            with no_effects(patch): telemetry.refresh_installed_models()
            if bound: assert telemetry._value['state'] == 'disabled' and telemetry._value['options'] == []
            else: assert telemetry._choices['options'] == [] and telemetry._choices['checked_at']
    telemetry, _settings = _retained_model_telemetry(monkeypatch, bound=False)
    telemetry.choices.side_effect = ai_provider.AIProviderError('OLLAMA_UNAVAILABLE')
    with no_effects(monkeypatch), pytest.raises(ai_provider.AIProviderError): telemetry.refresh_installed_models()
    assert telemetry._choices == {'options': [], 'truncated': False, 'checked_at': None,
                                  'error_code': 'OLLAMA_UNAVAILABLE'}
    for failure in (OSError, ValueError, TypeError):
        with subtests.test(ordinary_choices_failure=failure), monkeypatch.context() as patch:
            telemetry, _settings = _retained_model_telemetry(patch, bound=False)
            telemetry.choices.side_effect = failure('ordinary')
            with no_effects(patch), pytest.raises(failure): telemetry.refresh_installed_models()
            assert telemetry._choices == {'options': [], 'truncated': False, 'checked_at': None,
                                          'error_code': None}


def test_live_address_discovery_refuses_before_preflight(monkeypatch, subtests):
    validate = Mock(side_effect=AssertionError('interface preflight reached'))
    run = Mock(side_effect=AssertionError('address command reached'))
    monkeypatch.setattr(support_config, 'valid_interface', validate)
    monkeypatch.setattr(live_connections, '_run_fixed', run)
    for mode in ('selected', 'unavailable', 'missing'):
        for interface in ('synthetic0', object()):
            with subtests.test(mode=mode, valid_text=isinstance(interface, str)), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
                with no_effects(patch):
                    assert_denied(lambda: live_connections.interface_addresses(interface))
    validate.assert_not_called()
    run.assert_not_called()


def test_live_capture_begin_refuses_before_retained_state(monkeypatch, subtests):
    discover = Mock(side_effect=AssertionError('interface discovery reached'))
    monkeypatch.setattr(live_connections, 'interface_addresses', discover)
    cache = object.__new__(live_connections.LiveConnections)
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch): assert_denied(lambda: cache.begin('synthetic0'))
    discover.assert_not_called()


def test_live_address_discovery_rechecks_after_validation_and_probe(monkeypatch, subtests):
    for phase in ('validation', 'successful_probe', 'failed_probe'):
        with subtests.test(after=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            calls = []
            def validate(interface):
                calls.append('validation')
                if phase == 'validation': patch.setattr(boundary, '_stage0_selected', None)
                return interface
            def run(*_args):
                calls.append('probe')
                patch.setattr(boundary, '_stage0_selected', None)
                return b'[]', int(phase == 'failed_probe')
            patch.setattr(support_config, 'valid_interface', validate)
            patch.setattr(live_connections, '_run_fixed', run)
            with no_effects(patch):
                assert_denied(lambda: live_connections.interface_addresses('synthetic0'))
            assert calls == (['validation'] if phase == 'validation' else ['validation', 'probe'])


def _retained_connection_cache():
    geo = SimpleNamespace(snapshot=lambda: {'anchor': None}, lookup=lambda _address: None)
    cache = live_connections.LiveConnections(geo, clock=lambda: 0)
    cache._interface, cache._local = 'prior0', {'192.0.2.1'}
    cache._flows = {'retained': {'counter': 3}}
    cache._timeline = {0: {'packets': 3}}
    cache._summary_counts, cache._flow_source = {'prior': (1, 2, 3)}, 'prior-sensor'
    cache._packets, cache._bytes, cache._evicted = 3, 512, 1
    return cache


def _connection_state(cache):
    return deepcopy({key: value for key, value in vars(cache).items()
                     if key not in ('geography', 'clock', '_lock')})


def test_live_capture_begin_preserves_nested_denial(monkeypatch):
    cache = _retained_connection_cache()
    before = _connection_state(cache)
    discover = Mock(side_effect=boundary.Stage0Denied())
    monkeypatch.setattr(live_connections, 'interface_addresses', discover)
    with no_effects(monkeypatch): assert_denied(lambda: cache.begin('synthetic0'))
    assert _connection_state(cache) == before
    discover.assert_called_once_with('synthetic0')


def test_live_capture_begin_rechecks_before_publishing(monkeypatch, subtests):
    for failure in (None, OSError, ValueError, TypeError):
        with subtests.test(discovery=failure), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            cache = _retained_connection_cache()
            before = _connection_state(cache)
            def discover(_interface):
                patch.setattr(boundary, '_stage0_selected', None)
                if failure: raise failure('synthetic discovery failure')
                return {'198.51.100.2'}
            patch.setattr(live_connections, 'interface_addresses', discover)
            with no_effects(patch): assert_denied(lambda: cache.begin('synthetic0'))
            assert _connection_state(cache) == before


def test_live_capture_begin_ordinary_controls_and_cached_reads(monkeypatch, subtests):
    cache = _retained_connection_cache()
    monkeypatch.setattr(support_config, 'valid_interface', lambda value: value)
    raw = json.dumps([{'ifname': 'synthetic0', 'addr_info': [
        {'local': '192.0.2.3'}, {'local': '2001:db8::3'}, {'local': '127.0.0.1'},
        {'local': 'fe80::1'}, {'local': 'invalid'}]}]).encode()
    run = Mock(return_value=(raw, 0))
    monkeypatch.setattr(live_connections, '_run_fixed', run)
    with no_effects(monkeypatch):
        cache.begin('synthetic0')
        assert cache._local == {'192.0.2.3', '2001:db8::3'}
        assert cache._interface == 'synthetic0' and cache._flows == cache._timeline == {}
        assert cache._summary_counts == {} and cache._flow_source is None
        assert cache._packets == cache._bytes == cache._evicted == 0
        run.assert_called_once_with(['/usr/sbin/ip', '-j', 'address', 'show', 'dev', 'synthetic0'], 65536, 3)
    for failure in (OSError, ValueError, TypeError):
        with subtests.test(ordinary_failure=failure), monkeypatch.context() as patch:
            patch.setattr(live_connections, 'interface_addresses', Mock(side_effect=failure('synthetic')))
            with no_effects(patch):
                cache.begin('synthetic0')
                assert cache._local == set()
    with no_effects(monkeypatch):
        assert_denied(boundary.select_stage0)
        cache.observe(PacketEvent(datetime(2026, 1, 1, tzinfo=timezone.utc),
                                  '192.0.2.1', '198.51.100.2', 'TCP'))
        assert cache.snapshot({'state': 'stopped'}, {})['totals']['packets'] == 1
        fresh = live_connections.LiveConnections(cache.geography)
        assert fresh.snapshot({'state': 'stopped'}, {})['connections'] == []


def _schedule_adapters(patch, poison=None):
    """Inert scheduling adapters; the shared guard's real attributes stay installed."""
    calls = []
    def record(name):
        calls.append(name)
        if poison == name:
            patch.setattr(boundary, '_stage0_selected', None)
        return SimpleNamespace(returncode=0, stderr='')
    class FakePath(PurePosixPath):
        def exists(self): return self.name == 'megalodon-watch.timer'
        def is_dir(self): return True
        def expanduser(self): return self
        def glob(self, _pattern):
            return [self / 'megalodon-one.service', self / 'megalodon-two.timer']
        def read_text(self, **_kwargs): return schedule.MARKER
        def mkdir(self, **_kwargs): record('mkdir')
        def write_text(self, *_args, **_kwargs): record('write:' + self.name)
        def unlink(self): record('unlink:' + self.name)
    jobs = [schedule.Job('probe', 'probe', ('probe', 'check'), '*:*',
                         manifest='/baseline/probe', baseline=('probe', 'baseline')),
            schedule.Job('persistence', 'persistence', ('persistence', 'check'), '*:*',
                         manifest='/baseline/persistence', baseline=('persistence', 'baseline')),
            schedule.Job('watch', 'watch', ('watch', 'watch'))]
    patch.setattr(schedule, 'Path', FakePath)
    patch.setattr(schedule, '_system_mode', lambda _system: False)
    patch.setattr(schedule, '_selected', lambda *_args: jobs)
    patch.setattr(schedule, 'alerts_missing', lambda _jobs: None)
    patch.setattr(schedule, 'subprocess', SimpleNamespace(
        run=lambda argv, **_kwargs: record('baseline:' + argv[1])))
    patch.setattr(schedule, 'os', SimpleNamespace(
        chmod=lambda path, _mode: record('chmod:' + path.name),
        replace=lambda _source, target: record('replace:' + target.name)))
    def runner(_system, *args): return record('runner:' + args[0])
    def install():
        return schedule.install(system=False, directory='/synthetic', launcher=['m'],
                                runner=runner, take_baselines=True)
    def remove(): return schedule.remove(system=False, directory='/synthetic', runner=runner)
    return calls, install, remove


def test_schedule_entries_refuse_before_preflight(monkeypatch, subtests):
    preflight = Mock(side_effect=AssertionError('schedule preflight reached'))
    run = Mock(side_effect=AssertionError('service command reached'))
    monkeypatch.setattr(schedule, '_system_mode', preflight)
    monkeypatch.setattr(schedule, 'subprocess', SimpleNamespace(run=run))
    entries = (schedule.plan, schedule.install, schedule.remove,
               lambda: schedule._systemctl(None, 'daemon-reload'))
    for mode in ('selected', 'unavailable', 'missing'):
        for index, call in enumerate(entries):
            with subtests.test(mode=mode, entry=index), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
                with no_effects(patch): assert_denied(call)
    preflight.assert_not_called()
    run.assert_not_called()


def test_schedule_admission_survives_preflight_failure(monkeypatch, subtests):
    for call in (schedule.plan, schedule.install, schedule.remove):
        with subtests.test(entry=call.__name__), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            patch.setattr(schedule, '_system_mode', Mock(side_effect=RuntimeError('synthetic preflight')))
            with no_effects(patch):
                with pytest.raises(RuntimeError, match='synthetic preflight'): call()
                assert_denied(boundary.select_stage0)
                assert boundary.status()['mode'] == 'unavailable'


def test_schedule_install_rechecks_between_effects(monkeypatch, subtests):
    expected = ['baseline:probe', 'mkdir',
                'write:.megalodon-probe.service.tmp', 'chmod:.megalodon-probe.service.tmp',
                'replace:megalodon-probe.service',
                'write:.megalodon-probe.timer.tmp', 'chmod:.megalodon-probe.timer.tmp',
                'replace:megalodon-probe.timer',
                'write:.megalodon-persistence.service.tmp', 'chmod:.megalodon-persistence.service.tmp',
                'replace:megalodon-persistence.service',
                'write:.megalodon-persistence.timer.tmp', 'chmod:.megalodon-persistence.timer.tmp',
                'replace:megalodon-persistence.timer',
                'write:.megalodon-watch.service.tmp', 'chmod:.megalodon-watch.service.tmp',
                'replace:megalodon-watch.service',
                'runner:disable', 'unlink:megalodon-watch.timer', 'runner:daemon-reload',
                'runner:enable', 'baseline:persistence', 'runner:start', 'runner:restart']
    for index, phase in enumerate(expected):
        with subtests.test(after=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            calls, install, _remove = _schedule_adapters(patch, poison=phase)
            with no_effects(patch): assert_denied(install)
            assert calls == expected[:index + 1]


def test_schedule_remove_rechecks_between_effects(monkeypatch, subtests):
    expected = ['runner:disable', 'unlink:megalodon-one.service',
                'unlink:megalodon-two.timer', 'runner:daemon-reload']
    for index, phase in enumerate(expected):
        with subtests.test(after=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            calls, _install, remove = _schedule_adapters(patch, poison=phase)
            with no_effects(patch): assert_denied(remove)
            assert calls == expected[:index + 1]


def test_schedule_denial_before_first_effect_preserves_adapters(monkeypatch, subtests):
    for entry in ('install', 'remove'):
        with subtests.test(entry=entry), monkeypatch.context() as patch:
            calls, install, remove = _schedule_adapters(patch)
            def preflight(_system):
                patch.setattr(boundary, '_stage0_selected', None)
                return False
            patch.setattr(schedule, '_system_mode', preflight)
            with no_effects(patch): assert_denied(install if entry == 'install' else remove)
            assert calls == []


def test_schedule_plan_and_systemctl_preserve_late_denial(monkeypatch, subtests):
    for entry in ('plan', 'systemctl'):
        with subtests.test(entry=entry), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            _calls, _install, _remove = _schedule_adapters(patch)
            patch.setattr(schedule, 'JOBS', ())
            patch.setattr(schedule, '_selected', lambda *_args: [])
            def poison(*_args, **_kwargs):
                patch.setattr(boundary, '_stage0_selected', None)
                return SimpleNamespace(returncode=0, stderr='')
            patch.setattr(schedule, 'has_systemd', poison)
            patch.setattr(schedule, 'subprocess', SimpleNamespace(run=poison))
            call = (lambda: schedule.plan(system=False, directory='/synthetic', launcher=['m'])
                    if entry == 'plan' else schedule._systemctl(False, 'daemon-reload'))
            with no_effects(patch): assert_denied(call)


def test_schedule_ordinary_controls_and_pure_templates(monkeypatch):
    calls, install, remove = _schedule_adapters(monkeypatch)
    with no_effects(monkeypatch):
        installed = install()
        removed = remove()
        assert installed['ok'] and removed['ok']
        assert installed['baselines_taken'] == ['probe', 'persistence']
        assert installed['retired'] == ['/synthetic/megalodon-watch.timer']
        assert len(installed['written']) == 5 and len(removed['removed']) == 2
        assert calls.count('runner:disable') == 2 and calls.count('runner:daemon-reload') == 2
        assert_denied(boundary.select_stage0)
        job = schedule.Job('probe', 'probe', ('probe', 'check'), '*:*')
        templates = schedule.units(job, ['m'], False)
        assert 'ExecStart=m probe check' in templates['megalodon-probe.service']
        assert 'OnCalendar=*:*' in templates['megalodon-probe.timer']


def test_geography_construction_refuses_before_preflight(monkeypatch, subtests):
    path = Mock(side_effect=AssertionError('geography path inspected'))
    lock = Mock(side_effect=AssertionError('geography lock constructed'))
    event = Mock(side_effect=AssertionError('geography event constructed'))
    monkeypatch.setattr(live_geography, 'Path', path)
    monkeypatch.setattr(live_geography, 'Lock', lock)
    monkeypatch.setattr(live_geography, 'Event', event)
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch): assert_denied(lambda: live_geography.Geography(None))
    path.assert_not_called()
    lock.assert_not_called()
    event.assert_not_called()


def test_geography_entries_refuse_before_retained_state(monkeypatch, subtests):
    geo = object.__new__(live_geography.Geography)
    entries = (('refresh', geo.refresh), ('download', lambda: geo._download(None)),
               ('load', lambda: geo._load(None)))
    for mode in ('selected', 'unavailable', 'missing'):
        for name, action in entries:
            with subtests.test(mode=mode, entry=name), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
                with no_effects(patch): assert_denied(action)


def test_geography_admission_survives_constructor_failure(monkeypatch):
    lock = Mock(side_effect=RuntimeError('synthetic geography setup failure'))
    monkeypatch.setattr(live_geography, 'Lock', lock)
    with no_effects(monkeypatch):
        with pytest.raises(RuntimeError, match='synthetic geography setup failure'):
            live_geography.Geography('/synthetic-home')
        assert_denied(boundary.select_stage0)
        assert boundary.status()['mode'] == 'unavailable'
    lock.assert_called_once()


def _retained_geography(monkeypatch):
    with monkeypatch.context() as setup:
        setup.setattr(Path, 'exists', lambda _path: False)
        geo = live_geography.Geography('/synthetic-home')
    geo._source_month = datetime.now(timezone.utc).strftime('%Y-%m')
    geo._state.update(status='ready', anchor={'latitude':1, 'longitude':2})
    geo._reader = SimpleNamespace(close=Mock(), detail=Mock(return_value={'latitude':1, 'longitude':2}))
    return geo


def test_geography_refresh_rechecks_between_phases(monkeypatch, subtests):
    phases = ('download', 'download_error', 'constructor', 'request', 'response', 'read', 'lookup', 'clock', 'error')
    for phase in phases:
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            geo = _retained_geography(patch)
            calls, denied_state, cleanup = [], [], []
            def visit(name):
                calls.append(name)
                if name == phase or (name == 'read' and phase == 'error'):
                    assert_denied(boundary.select_stage0)
                    denied_state.append(deepcopy(geo._state))
                    if phase in ('error', 'download_error'): raise RuntimeError('synthetic refresh error')
            def download(_month): visit(phase)
            def read(size):
                assert size == 513
                visit('read')
                return b'{"ip":"8.8.8.8"}'
            class Connection:
                def __init__(self, *_args, **_kwargs): visit('constructor')
                def request(self, *_args, **_kwargs): visit('request')
                def getresponse(self):
                    visit('response')
                    return SimpleNamespace(status=200, read=read)
                def close(self): cleanup.append('connection')
            patch.setattr(live_geography, 'HTTPSConnection', Connection)
            patch.setattr(live_geography, 'now', lambda: (visit('clock'), '2026-12-04T00:00:00Z')[1])
            patch.setattr(geo, 'lookup', lambda _address: (visit('lookup'), {'latitude':3, 'longitude':4})[1])
            if phase in ('download', 'download_error'):
                geo._source_month = None
                patch.setattr(geo, '_download', download)
            boundary.require_effects_allowed()
            with no_effects(patch): geo.refresh()
            expected = [phase] if phase in ('download', 'download_error') else ['constructor', 'request', 'response', 'read', 'lookup', 'clock']
            stop = 'read' if phase == 'error' else phase
            assert calls == expected[:expected.index(stop)+1]
            assert denied_state and geo._state == denied_state[0], 'denial cannot publish a new anchor or ordinary failure'
            assert cleanup == ([] if phase in ('download', 'download_error') else ['connection'])
            assert geo._refresh_lock.acquire(blocking=False), 'denial releases the admitted refresh lock'
            geo._refresh_lock.release()


def test_geography_download_rechecks_between_phases(monkeypatch, subtests):
    phases = ('directory', 'constructor', 'request', 'response', 'header', 'temporary', 'archive',
              'read', 'write', 'flush', 'fsync', 'open', 'metadata', 'replace', 'clock', 'receipt')
    plan = ['directory', 'constructor', 'request', 'response', 'header', 'temporary', 'archive',
            'read', 'write', 'read', 'flush', 'fsync', 'open', 'metadata', 'replace', 'clock', 'receipt', 'load']
    stamp = datetime.now(timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    for phase in phases:
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            geo = _retained_geography(patch)
            calls, cleanup = [], []
            def visit(name):
                calls.append(name)
                if name == phase: assert_denied(boundary.select_stage0)
            class Connection:
                def __init__(self, *_args, **_kwargs): visit('constructor')
                def request(self, *_args, **_kwargs): visit('request')
                def getresponse(self):
                    visit('response')
                    return SimpleNamespace(status=200, getheader=lambda *_args: (visit('header'), '10')[1])
                def close(self): cleanup.append('connection')
            class Output:
                def __enter__(self): return self
                def __exit__(self, *_args): cleanup.append('output')
                def write(self, chunk):
                    assert chunk == b'synthetic database'
                    visit('write')
                def flush(self): visit('flush')
                def fileno(self): return 97
            class Archive:
                def __init__(self, **_kwargs):
                    visit('archive')
                    self.chunks = iter((b'synthetic database', b''))
                def __enter__(self): return self
                def __exit__(self, *_args): cleanup.append('archive')
                def read(self, size):
                    assert size == 65536
                    visit('read')
                    return next(self.chunks)
            reader = SimpleNamespace(
                metadata=lambda: (visit('metadata'), SimpleNamespace(database_type='DBIP-City-Lite', build_epoch=stamp.timestamp()))[1],
                close=lambda: cleanup.append('reader'))
            # Inert module adapters leave all real Python guard attributes installed.
            patch.setattr(live_geography, '_owned_directory', lambda *_args, **_kwargs: visit('directory'))
            patch.setattr(live_geography, 'HTTPSConnection', Connection)
            patch.setattr(live_geography, 'tempfile', SimpleNamespace(mkstemp=lambda **_kwargs: (visit('temporary'), (97, '/synthetic-temporary'))[1]))
            patch.setattr(live_geography, 'gzip', SimpleNamespace(GzipFile=Archive))
            patch.setattr(live_geography, 'os', SimpleNamespace(
                fdopen=lambda *_args: Output(), fsync=lambda _fd: visit('fsync'),
                replace=lambda *_args: visit('replace')))
            patch.setattr(live_geography, 'time', SimpleNamespace(monotonic=lambda: 0))
            patch.setattr(live_geography, 'Path', lambda _path: SimpleNamespace(unlink=lambda **_kwargs: cleanup.append('temporary')))
            patch.setattr(live_geography.OfflineLocations, 'open', lambda _path: (visit('open'), reader)[1])
            patch.setattr(live_geography, 'now', lambda: (visit('clock'), '2026-12-04T00:00:00Z')[1])
            patch.setattr(live_geography, '_atomic_write', lambda *_args: visit('receipt'))
            patch.setattr(geo, '_load', lambda _receipt: visit('load'))
            before = deepcopy(geo._state)
            boundary.require_effects_allowed()
            with no_effects(patch): assert_denied(lambda: geo._download(stamp.strftime('%Y-%m')))
            stop = plan.index(phase)
            assert calls == plan[:stop+1]
            assert geo._state == before and geo._reader is not reader
            assert cleanup.count('connection') == (phase != 'directory')
            assert cleanup.count('output') == (stop >= plan.index('temporary'))
            assert cleanup.count('reader') == (stop >= plan.index('open'))
            assert cleanup.count('temporary') == (plan.index('temporary') <= stop < plan.index('replace'))


def test_geography_load_rechecks_before_retained_publication(monkeypatch, subtests):
    for phase in ('open', 'metadata'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            geo = _retained_geography(patch)
            old = geo._reader
            before = deepcopy(geo._state)
            calls = []
            def visit(name):
                calls.append(name)
                if name == phase: assert_denied(boundary.select_stage0)
            candidate = SimpleNamespace(close=Mock(), metadata=lambda: (visit('metadata'), SimpleNamespace(
                database_type='DBIP-City-Lite', build_epoch=0))[1])
            patch.setattr(live_geography.OfflineLocations, 'open', lambda _path: (visit('open'), candidate)[1])
            boundary.require_effects_allowed()
            with no_effects(patch):
                assert_denied(lambda: geo._load({'source':'DB-IP City Lite', 'downloaded_at':'2026-12-04T00:00:00+00:00'}))
            assert calls == (['open'] if phase == 'open' else ['open', 'metadata'])
            candidate.close.assert_called_once()
            old.close.assert_not_called()
            assert geo._reader is old and geo._state == before


def test_geography_constructor_preserves_denial_from_saved_load(monkeypatch):
    monkeypatch.setattr(Path, 'exists', lambda _path: True)
    def receipt(*_args, **_kwargs):
        assert_denied(boundary.select_stage0)
        return b'{"source":"DB-IP City Lite","downloaded_at":"2026-12-04T00:00:00+00:00"}'
    monkeypatch.setattr(live_geography, '_regular_owned_file', receipt)
    opened = Mock(side_effect=AssertionError('denied reader opened'))
    monkeypatch.setattr(live_geography.OfflineLocations, 'open', opened)
    boundary.require_effects_allowed()
    with no_effects(monkeypatch): assert_denied(lambda: live_geography.Geography('/synthetic-home'))
    opened.assert_not_called()


def test_geography_cached_lookup_and_cleanup_remain_available(monkeypatch):
    geo = _retained_geography(monkeypatch)
    reader = geo._reader
    before = geo.snapshot()
    with no_effects(monkeypatch):
        assert_denied(boundary.select_stage0)
        assert geo.snapshot() == before
        assert geo.lookup('8.8.8.8') == geo.lookup('8.8.8.8') == {'latitude':1, 'longitude':2}
        reader.detail.assert_called_once_with('8.8.8.8')
        assert geo.lookup('192.168.1.1') is None
        geo.close()
        geo.close()
        assert geo.lookup('8.8.8.8') is None
        reader.close.assert_called_once()


def test_background_monitor_construction_refuses_before_synchronization(monkeypatch, subtests):
    lock = Mock(side_effect=AssertionError('monitor lock constructed'))
    event = Mock(side_effect=AssertionError('monitor event constructed'))
    monkeypatch.setattr(background_monitor, 'Lock', lock)
    monkeypatch.setattr(background_monitor, 'Event', event)
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                assert_denied(lambda: background_monitor.BackgroundMonitor(None, None))
    lock.assert_not_called()
    event.assert_not_called()


def test_background_monitor_entries_refuse_before_retained_state(monkeypatch, subtests):
    monitor = object.__new__(background_monitor.BackgroundMonitor)
    for mode in ('selected', 'unavailable', 'missing'):
        for name, action in (('start', lambda: monitor.start(None)), ('geography', monitor.refresh_geography)):
            with subtests.test(mode=mode, entry=name), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
                with no_effects(patch): assert_denied(action)


def test_background_monitor_admission_survives_constructor_failure(monkeypatch):
    lock = Mock(side_effect=RuntimeError('synthetic monitor setup failure'))
    monkeypatch.setattr(background_monitor, 'Lock', lock)
    with no_effects(monkeypatch):
        with pytest.raises(RuntimeError, match='synthetic monitor setup failure'):
            background_monitor.BackgroundMonitor(None, None)
        assert_denied(boundary.select_stage0)
        assert boundary.status()['mode'] == 'unavailable'
    lock.assert_called_once()


def test_background_monitor_queued_workers_refuse_before_callbacks(monkeypatch, subtests):
    for mode in ('selected', 'unavailable', 'missing'):
        for kind in ('capture', 'geography'):
            with subtests.test(mode=mode, worker=kind), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', False)
                capture = SimpleNamespace(snapshot=Mock(return_value={'state':'idle'}), start=Mock())
                geography = SimpleNamespace(refresh=Mock())
                monitor = background_monitor.BackgroundMonitor(capture, geography, Mock(return_value=False))
                monitor._stop = SimpleNamespace(clear=Mock(), is_set=Mock(side_effect=[False, True]), wait=Mock(return_value=False))
                factory = Mock(return_value=SimpleNamespace(start=Mock()))
                patch.setattr(background_monitor, 'Thread', factory)
                if kind == 'capture': monitor.start('synthetic-interface')
                else: monitor.refresh_geography()
                queued = factory.call_args.kwargs
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing': patch.delattr(boundary, '_stage0_selected')
                with no_effects(patch):
                    queued['target'](*queued.get('args', ()))
                monitor._stop.is_set.assert_not_called()
                monitor.geography_enabled.assert_not_called()
                capture.snapshot.assert_not_called()
                capture.start.assert_not_called()
                geography.refresh.assert_not_called()
                assert monitor._state['session_count'] == 0


def test_background_monitor_rechecks_between_capture_phases(monkeypatch, subtests):
    phases = ('policy', 'geography', 'snapshot', 'warmup', 'capture', 'busy', 'error')
    for phase in phases:
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            calls = []
            def visit(name):
                calls.append(name)
                if phase == name or (name == 'capture' and phase in ('busy', 'error')):
                    assert_denied(boundary.select_stage0)
            def policy():
                visit('policy')
                return phase in ('policy', 'geography')
            def snapshot():
                visit('snapshot')
                return {'state':'idle'}
            def wait(delay):
                visit('warmup' if delay == 1 else 'later-wait')
                return False
            def start(_interface):
                visit('capture')
                if phase == 'busy': raise support_config.ConfigBusy('synthetic busy')
                if phase == 'error': raise ValueError('synthetic capture error')
            capture = SimpleNamespace(snapshot=snapshot, start=start)
            monitor = background_monitor.BackgroundMonitor(capture, None, policy)
            monitor.refresh_geography = lambda: visit('geography')
            monitor._stop = SimpleNamespace(is_set=Mock(side_effect=[False, True]), wait=wait)
            before = dict(monitor._state)
            boundary.require_effects_allowed()
            with no_effects(patch): monitor._run('synthetic-interface')
            expected = ['policy', 'geography'] if phase == 'geography' else ['policy', 'snapshot', 'warmup', 'capture']
            stop = 'capture' if phase in ('busy', 'error') else phase
            assert calls == expected[:expected.index(stop)+1]
            assert monitor._state == before, 'denied continuation cannot publish a session or ordinary failure'
            assert boundary.status()['mode'] == 'unavailable'


def test_background_monitor_rechecks_before_starting_constructed_workers(monkeypatch, subtests):
    for kind in ('capture', 'geography'):
        with subtests.test(worker=kind), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            monitor = background_monitor.BackgroundMonitor(None, None)
            worker = SimpleNamespace(start=Mock())
            def factory(**_kwargs):
                assert_denied(boundary.select_stage0)
                return worker
            patch.setattr(background_monitor, 'Thread', factory)
            boundary.require_effects_allowed()
            with no_effects(patch):
                assert_denied(lambda: monitor.start(None) if kind == 'capture' else monitor.refresh_geography())
            worker.start.assert_not_called()
            assert monitor._thread is monitor._geo_thread is None, 'unstarted workers do not become shutdown join targets'


def test_background_monitor_ordinary_cycle_and_admitted_cleanup_remain_available(monkeypatch):
    capture = SimpleNamespace(snapshot=Mock(return_value={'state':'idle'}), start=Mock(), stop=Mock())
    geography = SimpleNamespace(refresh=Mock())
    monitor = background_monitor.BackgroundMonitor(capture, geography)
    monitor._stop = SimpleNamespace(clear=Mock(), set=Mock(), is_set=Mock(side_effect=[False, True]), wait=Mock(return_value=False))
    queued = []
    def factory(**kwargs):
        worker = SimpleNamespace(start=Mock(), join=Mock(), is_alive=Mock(return_value=False), **kwargs)
        queued.append(worker)
        return worker
    monkeypatch.setattr(background_monitor, 'Thread', factory)
    with no_effects(monkeypatch):
        monitor.start('synthetic-interface')
        monitor.refresh_geography()
        for worker in queued:
            worker.start.assert_called_once()
            worker.target(*getattr(worker, 'args', ()))
        assert monitor.snapshot()['session_count'] == 1
        capture.start.assert_called_once_with('synthetic-interface')
        geography.refresh.assert_called_once()
        assert_denied(boundary.select_stage0)
        assert monitor.snapshot()['session_count'] == 1
        monitor.stop()
        capture.stop.assert_called_once()
        queued[0].join.assert_called_once_with(5)
        assert monitor.snapshot()['state'] == 'stopped' and monitor.snapshot()['enabled'] is False


def test_direct_support_construction_refuses_before_locks_or_tokens(monkeypatch, subtests):
    lock = Mock(side_effect=AssertionError('support lock constructed'))
    token = Mock(side_effect=AssertionError('support token created'))
    monkeypatch.setattr(support_apps, 'Lock', lock)
    monkeypatch.setattr(support_startup, 'Lock', lock)
    monkeypatch.setattr(support_startup.secrets, 'token_urlsafe', token)
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                assert_denied(support_apps.SupportAppLauncher)
                assert_denied(support_startup.SupportApps)
    lock.assert_not_called()
    token.assert_not_called()


def test_direct_support_entries_refuse_before_retained_state(monkeypatch, subtests):
    launcher = object.__new__(support_apps.SupportAppLauncher)
    startup = object.__new__(support_startup.SupportApps)
    entries = {'catalog': launcher.catalog, 'launch': lambda: launcher.launch(None),
               'start': startup.start, 'command': lambda: startup._command(None),
               'active': lambda: startup._active(None), 'services': startup._services,
               'terminal': lambda: support_startup.main([])}
    for mode in ('selected', 'unavailable', 'missing'):
        for name, action in entries.items():
            with subtests.test(mode=mode, entry=name), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing':
                    patch.delattr(boundary, '_stage0_selected')
                with no_effects(patch):
                    assert_denied(action)


def test_direct_support_preflight_failure_marks_admission(monkeypatch, subtests):
    for kind in ('desktop', 'startup'):
        with subtests.test(entry=kind), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            failure = Mock(side_effect=ValueError('synthetic preflight failure'))
            if kind == 'desktop':
                target = object.__new__(support_apps.SupportAppLauncher)
                patch.setattr(support_apps, '_desktop_reason', failure)
                action = lambda: target.launch('wireshark')
            else:
                target = object.__new__(support_startup.SupportApps)
                target._lock, target._job, target._last_start = RLock(), {'state': 'idle'}, -float('inf')
                target.installer = Mock()
                target.installer.status = failure
                action = target.start
            with no_effects(patch):
                with pytest.raises(ValueError, match=r'^synthetic preflight failure$'):
                    action()
                assert_denied(boundary.select_stage0)
                assert_denied(action)
            failure.assert_called_once()


def test_direct_support_dispatch_preserves_defaults_and_cached_refusal(monkeypatch):
    lookup = Mock(side_effect=lambda name: '/synthetic/' + name)
    runner, worker = Mock(), Mock()
    factory = Mock(return_value=worker)
    launcher = support_apps.SupportAppLauncher(which=lookup, runner=runner)
    startup = support_startup.SupportApps()
    monkeypatch.setattr(support_apps, '_desktop_reason', lambda: None)
    monkeypatch.setattr(support_startup, 'Thread', factory)
    with no_effects(monkeypatch):
        assert all(row['available'] for row in launcher.catalog()['apps'])
        assert launcher.launch('wireshark') == {
            'app': 'wireshark', 'state': 'launch_requested', 'window_verified': False}
        with pytest.raises(support_apps.SupportAppBusy):
            launcher.launch('wireshark')
        assert startup.start()['state'] == 'running'
        with pytest.raises(support_startup.SupportBusy):
            startup.start()
        before = startup.snapshot(include_token=True)
        assert_denied(boundary.select_stage0)
        assert_denied(launcher.catalog)
        assert_denied(lambda: launcher.launch('wireshark'))
        assert_denied(startup.start)
        assert startup.snapshot(include_token=True) == before
        copy = startup.snapshot()
        copy['items'].append({'state': 'changed copy'})
        assert startup.snapshot()['items'] == []
    runner.assert_called_once_with(
        ['/synthetic/wireshark'], stdin=support_apps.subprocess.DEVNULL,
        stdout=support_apps.subprocess.DEVNULL, stderr=support_apps.subprocess.DEVNULL,
        close_fds=True, start_new_session=True)
    factory.assert_called_once_with(target=startup._work, name='megalodon-support-start', daemon=True)
    worker.start.assert_called_once_with()


def test_direct_support_rechecks_after_preflight(monkeypatch, subtests):
    for kind in ('launch', 'catalog', 'startup'):
        with subtests.test(entry=kind), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            runner, worker = Mock(), Mock()
            factory = Mock(return_value=worker)
            patch.setattr(support_apps, '_desktop_reason', lambda: None)
            patch.setattr(support_startup, 'Thread', factory)

            def preflight(*args):
                assert_denied(boundary.select_stage0)
                return {'state': 'idle'} if kind == 'startup' else '/synthetic/wireshark'

            probe = Mock(side_effect=preflight)
            if kind == 'startup':
                target = support_startup.SupportApps(installer=Mock(status=probe))
                before = target.snapshot()
                action = target.start
            else:
                target = support_apps.SupportAppLauncher(which=probe, runner=runner)
                action = (lambda: target.launch('wireshark')) if kind == 'launch' else target.catalog
            with no_effects(patch):
                assert_denied(action)
            probe.assert_called_once()
            runner.assert_not_called()
            factory.assert_not_called()
            if kind == 'startup':
                assert target.snapshot() == before
            else:
                assert target._last_launch == {}


def test_support_start_worker_refuses_before_state_or_completion(monkeypatch, subtests):
    retained = object.__new__(support_startup.SupportApps)
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                assert retained._work() is None


def test_support_start_worker_rechecks_between_phases(monkeypatch, subtests):
    for phase in ('collection', 'configuration', 'services'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            completion = Mock()
            startup = support_startup.SupportApps(on_finish=completion)
            startup.companions = Mock()
            startup.companions.request_collection.return_value = {}
            startup.configuration = Mock()
            startup.configuration.start_background_tools.return_value = {'state': 'running'}
            services = Mock()
            patch.setattr(startup, '_services', services)
            snapshots = []

            def revoked():
                assert_denied(boundary.select_stage0)
                snapshots.append(startup.snapshot())
                return {'state': 'running'} if phase == 'configuration' else {}

            selected = {'collection': startup.companions.request_collection,
                        'configuration': startup.configuration.start_background_tools,
                        'services': services}[phase]
            selected.side_effect = revoked
            with no_effects(patch):
                assert startup._work() is None
            selected.assert_called_once()
            assert startup.snapshot() == snapshots[0]
            completion.assert_not_called()
            startup.configuration.background.snapshot.assert_not_called()
            startup.configuration.sensors.snapshot.assert_not_called()
            if phase != 'services':
                services.assert_not_called()
            if phase == 'collection':
                startup.configuration.start_background_tools.assert_not_called()


def test_support_start_worker_preserves_ordinary_completion(monkeypatch, subtests):
    for outcome in ('normal', 'busy', 'failure'):
        with subtests.test(outcome=outcome), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            completion = Mock()
            startup = support_startup.SupportApps(on_finish=completion)
            services = Mock()
            patch.setattr(startup, '_services', services)
            if outcome == 'busy':
                startup.configuration = Mock()
                startup.configuration.start_background_tools.side_effect = support_config.ConfigBusy
            elif outcome == 'failure':
                startup.companions = Mock()
                startup.companions.request_collection.side_effect = ValueError('synthetic collection failure')
            with no_effects(patch):
                assert startup._work() is None
            state = startup.snapshot()
            assert state['state'] == 'finished' and state['finished_at'] is not None
            completion.assert_called_once_with()
            assert services.call_count == (1 if outcome == 'normal' else 0)
            if outcome == 'failure':
                assert state['items'][-1]['id'] == 'launcher'
                assert state['items'][-1]['state'] == 'failed'


def test_support_terminal_rechecks_before_transport_fallback_or_post(monkeypatch, capsys, subtests):
    from megalodon import config

    for phase in ('configuration', 'fallback', 'post'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            patch.setattr(support_startup.sys, 'platform', 'linux')
            patch.setattr(support_startup.os, 'getuid', lambda: 1000, raising=False)
            patch.setattr(support_startup.os, 'geteuid', lambda: 1000, raising=False)
            patch.setattr(Path, 'home', lambda: Path('/synthetic'))
            patch.setattr(Path, 'exists', lambda _: False)
            settings = Settings()

            def load(_):
                if phase == 'configuration':
                    assert_denied(boundary.select_stage0)
                return settings

            patch.setattr(config, 'load_settings', load)
            connection = Mock()
            transport = Mock(return_value=connection)
            patch.setattr(support_startup, 'HTTPConnection', transport)
            lookup = Mock(side_effect=AssertionError('fallback executable lookup reached'))
            patch.setattr(support_startup.shutil, 'which', lookup)

            def request(*args, **kwargs):
                if phase == 'fallback':
                    assert_denied(boundary.select_stage0)
                    raise OSError('synthetic disconnected HUD')

            def read(_):
                assert_denied(boundary.select_stage0)
                return json.dumps({'schema': support_startup.SCHEMA, 'items': [], 'token': 'synthetic'}).encode()

            connection.request.side_effect = request
            response = connection.getresponse.return_value
            response.status, response.read.side_effect = 200, read
            # Re-entered helpers must respect denial after an earlier admission.
            boundary.require_effects_allowed()
            with no_effects(patch):
                assert support_startup.main([]) == 2
            assert boundary.DENIAL in capsys.readouterr().err
            assert transport.call_count == (0 if phase == 'configuration' else 1)
            assert connection.request.call_count == (0 if phase == 'configuration' else 1)
            assert connection.close.call_count == (0 if phase == 'configuration' else 1)
            lookup.assert_not_called()


def test_support_sensor_start_refuses_before_preflight(monkeypatch, subtests):
    retained = object.__new__(support_sensors.SupportSensors)
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                assert_denied(lambda: retained.start(None))


def test_support_sensor_start_marks_admission_before_validation(monkeypatch):
    retained = object.__new__(support_sensors.SupportSensors)
    retained._threads = []
    validation = Mock(side_effect=ValueError('synthetic invalid interface'))
    monkeypatch.setattr(support_config, 'valid_interface', validation)
    with no_effects(monkeypatch):
        with pytest.raises(ValueError, match=r'^synthetic invalid interface$'):
            retained.start('fixture0')
        assert_denied(boundary.select_stage0)
        assert_denied(lambda: retained.start('fixture0'))
    validation.assert_called_once_with('fixture0')


def test_support_sensor_start_preserves_admitted_dispatch_and_cached_denial(monkeypatch, tmp_path):
    from megalodon import local_install
    sampler = support_sensors.SupportSensors(tmp_path)
    worker = Mock()
    worker.is_alive.return_value = True
    factory = Mock(return_value=worker)
    directory, validation = Mock(), Mock()
    monkeypatch.setattr(support_sensors, 'Thread', factory)
    monkeypatch.setattr(local_install, '_owned_directory', directory)
    monkeypatch.setattr(support_config, 'valid_interface', validation)
    with no_effects(monkeypatch):
        sampler.start('fixture0')
        sampler.start('fixture0')
        assert_denied(boundary.select_stage0)
        # A cached running worker must not bypass refusal.
        assert_denied(lambda: sampler.start('fixture0'))
    validation.assert_called_once_with('fixture0')
    directory.assert_called_once_with(sampler.root, private=True)
    assert factory.call_count == worker.start.call_count == 2
    queued = [call.kwargs for call in factory.call_args_list]
    assert [call['target'] for call in queued] == [sampler._zeek, sampler._suricata]
    assert [call['name'] for call in queued] == ['megalodon-zeek-sampler', 'megalodon-suricata-summary']
    assert all(call['daemon'] is True for call in queued)
    assert queued[0]['args'] == ('fixture0',)


def test_support_sensor_workers_refuse_before_state_or_preflight(monkeypatch, subtests):
    retained = object.__new__(support_sensors.SupportSensors)
    binary, reader = Mock(), Mock()
    monkeypatch.setattr(support_sensors, 'zeek_binary', binary)
    monkeypatch.setattr(support_sensors, 'read_eve', reader)
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                assert retained._zeek(None) is None
                assert retained._suricata() is None
    binary.assert_not_called()
    reader.assert_not_called()


def test_support_sensor_zeek_rechecks_after_capture_before_decoder(monkeypatch, tmp_path):
    sampler = support_sensors.SupportSensors(tmp_path)
    snapshots = []
    binary = Mock(return_value='/synthetic/zeek')
    monkeypatch.setattr(support_sensors, 'zeek_binary', binary)

    def capture(*args):
        # The real capture boundary also marks admission. The stand-in uses
        # fabricated bytes and makes late selection fail after capture returns.
        boundary.require_effects_allowed()
        assert_denied(boundary.select_stage0)
        snapshots.append(sampler.snapshot())
        return b'synthetic-pcap-header-24-bytes', 0

    capture_call = Mock(side_effect=capture)
    monkeypatch.setattr(support_sensors, '_run_fixed', capture_call)
    with no_effects(monkeypatch):
        assert sampler._zeek('fixture0') is None
    assert sampler.snapshot() == snapshots[0]
    assert sampler._decoder is None and not sampler.root.exists()
    binary.assert_called_once_with(tmp_path)
    assert capture_call.call_count == 1


def test_support_sensor_workers_recheck_after_wait(monkeypatch, tmp_path, subtests):
    for kind in ('zeek', 'suricata'):
        with subtests.test(worker=kind), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            sampler = support_sensors.SupportSensors(tmp_path / kind)
            sampler.root.mkdir(parents=True)
            captures = Mock(side_effect=[(b'synthetic-pcap-header-24-bytes', 0),
                                        AssertionError('capture repeated after denial')])
            reader = Mock(side_effect=[('2026-01-01T00:00:00Z', []),
                                      AssertionError('EVE read repeated after denial')])
            patch.setattr(support_sensors, '_run_fixed', captures)
            patch.setattr(support_sensors, 'read_eve', reader)
            patch.setattr(support_sensors, 'zeek_binary', Mock(return_value='/synthetic/zeek'))

            class Process:
                returncode = 0

                def __init__(self, argv, **kwargs):
                    self.directory = Path(kwargs['cwd'])

                def communicate(self, **kwargs):
                    (self.directory / 'conn.log').write_bytes(b'{"ts":1,"proto":"tcp"}\n')

                def poll(self):
                    return 0

                def wait(self):
                    return 0

            process = Mock(side_effect=Process)
            patch.setattr(support_sensors.subprocess, 'Popen', process)
            snapshots = []

            def wait(seconds):
                boundary.require_effects_allowed()
                assert_denied(boundary.select_stage0)
                snapshots.append(sampler.snapshot())
                return False

            pause = Mock(side_effect=wait)
            patch.setattr(sampler._stop, 'wait', pause)
            if kind == 'zeek':
                sampler._zeek('fixture0')
            else:
                sampler._suricata()
            assert sampler.snapshot() == snapshots[0]
            assert sampler._decoder is None and list(sampler.root.iterdir()) == []
            pause.assert_called_once_with(50 if kind == 'zeek' else 5)
            assert captures.call_count == process.call_count == (1 if kind == 'zeek' else 0)
            assert reader.call_count == (1 if kind == 'suricata' else 0)


def test_support_snapshot_refuses_before_host_or_worker_preflight(monkeypatch):
    manager = object.__new__(support_config.SupportConfiguration)
    review = Mock(side_effect=RuntimeError("host review reached"))
    thread = Mock(side_effect=RuntimeError("review thread constructed"))
    monkeypatch.setattr(support_config.backup_evidence, "snapshot", review)
    monkeypatch.setattr(support_config, "Thread", thread)
    for state in ("selected", "unavailable", "missing"):
        with monkeypatch.context() as mode:
            mode.setattr(boundary, "_stage0_selected", True if state == "selected" else None)
            if state == "missing":
                mode.delattr(boundary, "_stage0_selected")
            with no_effects(mode):
                assert_denied(manager.snapshot)
    review.assert_not_called()
    thread.assert_not_called()


def test_support_snapshot_admission_survives_preflight_failure(monkeypatch):
    manager = object.__new__(support_config.SupportConfiguration)
    manager.home = object()
    review = Mock(side_effect=RuntimeError("synthetic review failure"))
    monkeypatch.setattr(support_config.backup_evidence, "snapshot", review)
    with no_effects(monkeypatch):
        with pytest.raises(RuntimeError, match=r"^synthetic review failure$"):
            manager.snapshot()
        assert_denied(boundary.select_stage0)
        assert_denied(manager.snapshot)
    review.assert_called_once_with(manager.home)


def test_support_snapshot_preserves_projection_and_refuses_queued_reviews(monkeypatch):
    manager = object.__new__(support_config.SupportConfiguration)
    manager.home, manager._lock = object(), RLock()
    manager._review_locks = {name: RLock() for name in ("persistence", "process", "tripwires")}
    manager._reviews, manager._refreshing, manager._generations = {}, {}, {}
    manager._hardening_snapshot = Mock(return_value={"state": "synthetic"})
    manager._gateway_snapshot = Mock(return_value={"state": "synthetic"})
    manager._review_persistence = Mock(return_value={"state": "synthetic"})
    process, tripwires = Mock(), Mock()
    monkeypatch.setattr(support_config.process_network, "review", process)
    monkeypatch.setattr(support_config.host_tripwires, "review", tripwires)
    backup = Mock(return_value={"state": "synthetic"})
    monkeypatch.setattr(support_config.backup_evidence, "snapshot", backup)
    monkeypatch.setattr(support_config, "load_directories", Mock(return_value={}))
    monkeypatch.setattr(support_config, "interfaces", Mock(return_value=[]))
    monkeypatch.setattr(support_config.recovery_readiness, "review", Mock(return_value={"state": "synthetic"}))
    for name in ("capture", "zeek_session", "background", "model_telemetry", "model_library", "startup_policy",
                 "notifications", "suricata_rules", "host_security", "model_lifecycle", "model_test"):
        component = Mock()
        component.snapshot.return_value = {"state": "synthetic"}
        setattr(manager, name, component)
    manager._settings, manager._job = {"interface": "fixture0"}, {"state": "idle"}
    manager._configured, manager._tools = {"nmap"}, {}
    manager._geography_enabled = manager._model_keep_ready = False
    manager._model_selection_state, manager.token = "unbound", "synthetic-token"
    manager._model_roles, manager._model_roles_state = {}, "none"
    manager._scanner_check = {"state": "unavailable"}
    thread = Mock()
    factory = Mock(return_value=thread)
    monkeypatch.setattr(support_config, "Thread", factory)
    with no_effects(monkeypatch):
        result = manager.snapshot(include_token=True)
        assert result["schema"] == support_config.SCHEMA
        assert result["settings"] == {"interface": "fixture0"}
        assert result["configured_collectors"] == ["nmap"]
        assert result["token"] == "synthetic-token"
        assert result["backup_evidence"] == {"state": "synthetic"}
        assert result["zeek_session"] == {"state": "synthetic"}
        assert result["model"]["selection_state"] == "unbound"
        for name in ("persistence", "process_network", "host_tripwires"):
            assert result[name]["state"] == "pending"
        assert factory.call_count == thread.start.call_count == 3
        queued = [call.kwargs for call in factory.call_args_list]
        assert {call["name"] for call in queued} == {
            "megalodon-persistence-review", "megalodon-process-review", "megalodon-tripwires-review"}
        cached = deepcopy((manager._reviews, manager._refreshing))
        assert_denied(boundary.select_stage0)
        assert_denied(manager.snapshot)
        for call in queued:
            assert call["target"](*call["args"]) is None
        assert (manager._reviews, manager._refreshing) == cached
        # This separate API only copies already-held state and stays readable.
        scanner = manager.scanner_check_status()
        scanner["state"] = "changed copy"
        assert manager.scanner_check_status() == {"state": "unavailable"}
    backup.assert_called_once_with(manager.home)
    assert factory.call_count == thread.start.call_count == 3
    manager._review_persistence.assert_not_called()
    process.assert_not_called()
    tripwires.assert_not_called()


def test_queued_support_review_refuses_before_state_or_compute(monkeypatch):
    manager = object.__new__(support_config.SupportConfiguration)
    compute = Mock(side_effect=RuntimeError("queued host review reached"))
    for state in ("selected", "unavailable", "missing"):
        with monkeypatch.context() as mode:
            mode.setattr(boundary, "_stage0_selected", True if state == "selected" else None)
            if state == "missing":
                mode.delattr(boundary, "_stage0_selected")
            with no_effects(mode):
                assert manager._refresh(None, compute, None, None) is None
    compute.assert_not_called()


def test_admitted_support_review_preserves_generation_and_failure_behavior(monkeypatch):
    manager = object.__new__(support_config.SupportConfiguration)
    manager._review_locks = {"review": RLock()}
    manager._reviews, manager._refreshing, manager._generations = {}, {"review": True}, {"review": 7}
    monkeypatch.setattr(support_config.time, "monotonic", lambda: 42.)
    ready = Mock(return_value={"state": "ready", "source": "synthetic"})
    stale = Mock(return_value={"state": "stale", "source": "synthetic"})
    failed = Mock(side_effect=OSError("synthetic observation failure"))
    with no_effects(monkeypatch):
        manager._refresh("review", ready, "synthetic-review-v1", 7)
        first = deepcopy(manager._reviews)
        assert first == {"review": ({"state": "ready", "source": "synthetic"}, 42.)}
        assert manager._refreshing == {"review": False}
        manager._refreshing["review"] = True
        manager._refresh("review", stale, "synthetic-review-v1", 6)
        assert manager._reviews == first and manager._refreshing == {"review": False}
        manager._refresh("review", failed, "synthetic-review-v1", 7)
        assert manager._reviews["review"] == ({"schema": "synthetic-review-v1",
                                               "state": "unavailable", "action_authority": "none"}, 42.)
        assert_denied(boundary.select_stage0)
        before = deepcopy((manager._reviews, manager._refreshing))
        assert manager._refresh(None, ready, None, None) is None
        assert (manager._reviews, manager._refreshing) == before
    ready.assert_called_once_with()
    stale.assert_called_once_with()
    failed.assert_called_once_with()


def test_direct_model_inventory_refuses_before_connection_or_retry(monkeypatch):
    factory = Mock(side_effect=RuntimeError("inventory connection reached"))
    sleep = Mock(side_effect=RuntimeError("inventory retry reached"))
    monkeypatch.setattr(support_config, "HTTPConnection", factory)
    monkeypatch.setattr(support_config.time, "sleep", sleep)
    for state in ("selected", "unavailable", "missing"):
        with monkeypatch.context() as mode:
            mode.setattr(boundary, "_stage0_selected", True if state == "selected" else None)
            if state == "missing":
                mode.delattr(boundary, "_stage0_selected")
            with no_effects(mode):
                assert_denied(support_config.local_qwen_models)
    factory.assert_not_called()
    sleep.assert_not_called()


def test_direct_model_inventory_admission_prevents_late_selection(monkeypatch):
    response = Mock(status=200)
    response.read.return_value = b'{"models":[{"name":"synthetic-fixture-only"}]}'
    connection = Mock()
    connection.getresponse.return_value = response
    factory = Mock(return_value=connection)
    monkeypatch.setattr(support_config, "HTTPConnection", factory)
    with no_effects(monkeypatch):
        assert support_config.local_qwen_models() == [{"name": "synthetic-fixture-only"}]
        assert_denied(boundary.select_stage0)
        assert boundary.status()["mode"] == "unavailable"
        assert_denied(support_config.local_qwen_models)
    factory.assert_called_once_with("127.0.0.1", 11434, timeout=2)
    connection.request.assert_called_once_with("GET", "/api/tags")
    response.read.assert_called_once_with(32769)
    connection.close.assert_called_once_with()


def test_model_inventory_retry_rechecks_admission_after_wait(monkeypatch):
    connection = Mock()
    connection.request.side_effect = OSError("synthetic unavailable socket")
    factory = Mock(return_value=connection)

    def select_after_wait(seconds):
        assert seconds == .5
        assert_denied(boundary.select_stage0)

    sleep = Mock(side_effect=select_after_wait)
    monkeypatch.setattr(support_config, "HTTPConnection", factory)
    monkeypatch.setattr(support_config.time, "sleep", sleep)
    with no_effects(monkeypatch):
        assert_denied(support_config.local_qwen_models)
        assert boundary.status()["mode"] == "unavailable"
    factory.assert_called_once_with("127.0.0.1", 11434, timeout=2)
    connection.request.assert_called_once_with("GET", "/api/tags")
    connection.close.assert_called_once_with()
    sleep.assert_called_once_with(.5)


def test_retained_collector_configuration_refuses_before_preflight(monkeypatch):
    collector = object.__new__(companion_automation.CompanionAutomation)
    before_apply = Mock(side_effect=RuntimeError("persistence callback reached"))
    for state in ("selected", "unavailable", "missing"):
        with monkeypatch.context() as mode:
            mode.setattr(boundary, "_stage0_selected", True if state == "selected" else None)
            if state == "missing":
                mode.delattr(boundary, "_stage0_selected")
            with no_effects(mode):
                assert_denied(lambda: collector.configure(None, before_apply=before_apply))
    before_apply.assert_not_called()


def test_retained_collector_configuration_denial_preserves_settings_and_callback(monkeypatch):
    collector = object.__new__(companion_automation.CompanionAutomation)
    collector._lock, collector._active = RLock(), set()
    collector.config = companion_automation.CompanionConfig(
        3600, None, (), False, None, None, None, None, False)
    original = collector.config
    persisted = []
    failed_persistence = Mock(side_effect=ValueError("synthetic persistence failure"))
    with no_effects(monkeypatch):
        collector.configure({"osquery_enabled": True},
                            before_apply=lambda: persisted.append(collector.config))
        assert persisted == [original]
        admitted = collector.config
        assert admitted.osquery_enabled is True
        with pytest.raises(ValueError, match=r"^synthetic persistence failure$"):
            collector.configure({"osquery_enabled": False}, before_apply=failed_persistence)
        assert collector.config is admitted
        assert_denied(boundary.select_stage0)
    failed_persistence.assert_called_once_with()
    before_apply = Mock(side_effect=RuntimeError("denied persistence callback reached"))
    for state in ("selected", "unavailable", "missing"):
        with monkeypatch.context() as mode:
            mode.setattr(boundary, "_stage0_selected", True if state == "selected" else None)
            if state == "missing":
                mode.delattr(boundary, "_stage0_selected")
            with no_effects(mode):
                assert_denied(lambda: collector.configure({"osquery_enabled": False},
                                                         before_apply=before_apply))
                assert collector.config is admitted
    before_apply.assert_not_called()


def test_latch_is_one_way_and_ignores_ambient_authority(monkeypatch):
    monkeypatch.setenv("MEGALODON_RUNTIME_MODE", "installed_runtime")
    monkeypatch.setenv("MEGALODON_STAGE0_OFFLINE", "false")
    with no_effects(monkeypatch):
        assert boundary.status()["mode"] == "installed_runtime"
        assert not boundary.effects_denied()
        boundary.select_stage0()
        boundary.select_stage0()
        first = boundary.status()
        first["mode"] = "installed_runtime"
        assert boundary.status()["mode"] == "stage0_offline"
        assert boundary.status()["acceptance_authority"] is False
        assert_denied(boundary.require_effects_allowed)
        assert local_model_runtime.binding_failure() == "OWNER_MODEL_BINDING_NOT_RECORDED"


def test_late_selection_cannot_certify_an_initialized_installed_workflow(monkeypatch):
    with no_effects(monkeypatch):
        boundary.require_effects_allowed()
        assert_denied(boundary.select_stage0)
        assert boundary.status()["mode"] == "unavailable"
        assert_denied(boundary.require_effects_allowed)
        assert_denied(boundary.select_stage0)


def test_late_cli_selection_has_fixed_output_without_traceback(monkeypatch, capsys):
    boundary.require_effects_allowed()
    with no_effects(monkeypatch):
        with pytest.raises(SystemExit) as result:
            cli.main(["--stage0-offline", "stage0-status"])
    assert result.value.code == 2
    assert capsys.readouterr() == ("", boundary.DENIAL + "\n")
    assert boundary.status()["mode"] == "unavailable"


@pytest.mark.parametrize("state", [None, 0, 1, "stage0_offline", "installed_runtime", [], {}])
def test_invalid_mode_never_recovers_into_permission(monkeypatch, state):
    monkeypatch.setattr(boundary, "_stage0_selected", state)
    with no_effects(monkeypatch):
        assert boundary.status()["mode"] == "unavailable"
        assert_denied(boundary.select_stage0)
        assert_denied(boundary.require_effects_allowed)


def test_missing_mode_refuses(monkeypatch):
    monkeypatch.delattr(boundary, "_stage0_selected")
    with no_effects(monkeypatch):
        assert_denied(boundary.select_stage0)
        assert_denied(boundary.require_effects_allowed)


@pytest.mark.parametrize("arguments", [
    [], ["hud"], ["dashboard"], ["run"], ["ai", "ask"], ["firewall-install"],
    ["block", "--ip", "192.0.2.1", "--apply"], ["readiness"], ["database-migrate"],
    ["stage0-status", "--config", "/private/not-read"], ["--help"],
    ["--stage0-offline", "stage0-status"], ["STAGE0-STATUS"], ["unknown\nprivate"],
    ["mail"], ["mail", "check"], ["auth-review"], ["web-review"],
])
def test_stage0_cli_refuses_before_parse_or_dispatch(monkeypatch, capsys, arguments):
    monkeypatch.setattr(cli, "build_parser", lambda: pytest.fail("ordinary parser reached"))
    with no_effects(monkeypatch):
        with pytest.raises(SystemExit) as result:
            cli.main(["--stage0-offline", *arguments])
    assert result.value.code == 2
    assert capsys.readouterr() == ("", boundary.DENIAL + "\n")
    assert boundary.effects_denied()


def test_status_and_second_cli_call_cannot_lift_latch(monkeypatch, capsys):
    with no_effects(monkeypatch):
        with pytest.raises(SystemExit) as result:
            cli.main(["--stage0-offline", "stage0-status"])
        assert result.value.code == 0
    value = json.loads(capsys.readouterr().out)
    assert value == boundary.status()
    with no_effects(monkeypatch):
        with pytest.raises(SystemExit) as result:
            cli.main(["capabilities"])
    assert result.value.code == 2
    assert capsys.readouterr() == ("", boundary.DENIAL + "\n")


@pytest.mark.parametrize("selector", ["--stage0", "--stage0-off"])
def test_abbreviated_selector_cannot_dispatch_installed_runtime(monkeypatch, capsys, selector):
    monkeypatch.setattr(cli, "_dashboard", lambda *_: pytest.fail("HUD dispatched"))
    with no_effects(monkeypatch):
        with pytest.raises(SystemExit) as result:
            cli.main([selector, "hud"])
    assert result.value.code == 2
    assert capsys.readouterr() == ("", boundary.DENIAL + "\n")
    assert boundary.effects_denied()


def test_misplaced_exact_selector_still_latches_and_refuses(monkeypatch, capsys):
    with no_effects(monkeypatch):
        with pytest.raises(SystemExit) as result:
            cli.main(["hud", "--stage0-offline"])
    assert result.value.code == 2
    assert boundary.effects_denied()
    assert capsys.readouterr() == ("", boundary.DENIAL + "\n")


@pytest.mark.parametrize("constructor", [
    lambda: support_config.SupportConfiguration(None),
    lambda: model_library.ModelLibrary(None),
    lambda: companion_automation.CompanionAutomation(None, None),
    lambda: model_lifecycle.ModelLifecycle(None),
    lambda: model_telemetry.ModelTelemetry(None),
    lambda: dashboard.serve(None, None, None),
])
def test_construction_refuses_before_locks_settings_paths_or_threads(monkeypatch, constructor):
    boundary.select_stage0()
    def forbidden(*args, **kwargs):
        pytest.fail("synchronization object constructed")
    for module in (support_config, model_library, companion_automation, model_lifecycle, model_telemetry):
        for name in ("Lock", "RLock", "Event", "Thread"):
            if hasattr(module, name):
                monkeypatch.setattr(module, name, forbidden)
    with no_effects(monkeypatch):
        assert_denied(constructor)


@pytest.fixture
def writable_stores():
    # Capture actual constructors before no_effects replaces the broker's
    # public ReceiptStore name with its separate effect tripwire.
    return [
        (storage.Store, storage, '_absolute_database_path', {}),
        (ai_broker.ReceiptStore, ai_broker, '_absolute_database_path', {}),
        (evidence_storage.EvidenceStorage, evidence_storage, 'RLock',
         {'home': '/not-accessed-stage0-fixture'}),
    ]


def test_writable_storage_constructors_refuse_before_preflight(monkeypatch, writable_stores):
    for mode in ('selected', 'unavailable', 'missing'):
        for constructor, module, name, kwargs in writable_stores:
            preflight = Mock(side_effect=RuntimeError('synthetic storage preflight reached'))
            with monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing':
                    patch.delattr(boundary, '_stage0_selected')
                patch.setattr(module, name, preflight)
                with no_effects(patch):
                    assert_denied(lambda cls=constructor, options=kwargs: cls(None, **options))
                preflight.assert_not_called()


def test_writable_storage_admission_prevents_late_stage0_selection(monkeypatch, writable_stores):
    for constructor, module, name, kwargs in writable_stores:
        preflight = Mock(side_effect=RuntimeError('synthetic storage preflight reached'))
        with monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            patch.setattr(boundary, '_effects_entered', False)
            patch.setattr(module, name, preflight)
            with no_effects(patch):
                # Installed mode still reaches preflight. Admission is recorded
                # even when that preflight fails; later selection cannot certify it.
                with pytest.raises(RuntimeError, match='synthetic storage preflight reached'):
                    constructor(None, **kwargs)
                preflight.assert_called_once()
                assert_denied(boundary.select_stage0)
                assert boundary.status()['mode'] == 'unavailable'


def test_database_migration_refuses_before_preflight(monkeypatch):
    for mode in ('selected', 'unavailable', 'missing'):
        preflight = Mock(side_effect=RuntimeError('synthetic migration preflight reached'))
        with monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            patch.setattr(storage, '_absolute_database_path', preflight)
            with no_effects(patch):
                assert_denied(lambda: storage.migrate_database(None))
            preflight.assert_not_called()


def test_database_migration_admission_prevents_late_stage0_selection(monkeypatch):
    preflight = Mock(side_effect=RuntimeError('synthetic migration preflight reached'))
    monkeypatch.setattr(storage, '_absolute_database_path', preflight)
    with no_effects(monkeypatch):
        with pytest.raises(RuntimeError, match='synthetic migration preflight reached'):
            storage.migrate_database(None)
        preflight.assert_called_once()
        assert_denied(boundary.select_stage0)
        assert boundary.status()['mode'] == 'unavailable'


def test_database_migration_denial_preserves_legacy_bytes_and_backup_absence(monkeypatch, tmp_path):
    # This is a disposable real SQLite fixture, never an owner database.
    # No filesystem identity, migration or SQLite behavior is substituted.
    path = tmp_path / 'synthetic.db'
    backup = path.with_name(path.name + storage.MIGRATION_BACKUP_SUFFIX)
    _create_v1(path)
    before = path.read_bytes()
    for mode in ('selected', 'unavailable', 'missing'):
        with monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            assert_denied(lambda: storage.migrate_database(path))
            assert path.read_bytes() == before
            assert not backup.exists()
            assert list(tmp_path.iterdir()) == [path]

    # Ordinary admission still performs the real migration and preserves rows
    # in the source and its legacy backup. It cannot later be certified Stage 0.
    assert storage.migrate_database(path) == {
        'status': 'migrated', 'from_version': 1,
        'to_version': storage.SCHEMA_VERSION, 'backup': 'created',
    }
    for database, version in ((path, storage.SCHEMA_VERSION), (backup, 1)):
        connection = sqlite3.connect(database.as_uri() + '?mode=ro&immutable=1', uri=True)
        try:
            assert connection.execute('PRAGMA user_version').fetchone()[0] == version
            assert connection.execute('SELECT reason FROM actions').fetchall() == [('legacy',)]
        finally:
            connection.close()
    assert_denied(boundary.select_stage0)
    assert boundary.status()['mode'] == 'unavailable'


def test_retained_storage_writer_entries_refuse_before_preflight(monkeypatch):
    writer = object.__new__(storage.Store)
    ledger = object.__new__(ai_broker.ReceiptStore)
    entries = [
        (writer.start_ingestion_run, (None,), {}),
        (writer.finish_ingestion_run, (None, None), {}),
        (writer.mark_ingestion_run_reconciliation_required, (None,), {'expected_started_at': None}),
        (writer.record_event_bundle, (None, None, None), {}),
        (writer.record_event_bundles, (None,), {}),
        (writer.record_event, (None,), {}),
        (writer.record_detection, (None, None), {}),
        (writer.record_action, (None,), {}),
        (writer.preview_purge, (None,), {}),
        (writer.purge_before, (None,), {}),
        (ledger.append, (None, None), {}),
    ]
    for mode in ('selected', 'unavailable', 'missing'):
        with monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                for entry, args, kwargs in entries:
                    # These retained objects have no locks, paths or connection.
                    # Invalid arguments must not replace the fixed denial.
                    assert_denied(lambda call=entry, a=args, k=kwargs: call(*a, **k))


def test_retained_store_write_refuses_after_late_selection(monkeypatch):
    connection = sqlite3.connect(':memory:')
    connection.row_factory = sqlite3.Row
    writer = object.__new__(storage.Store)
    writer.connection = connection
    writer._lock = RLock()
    writer._write_poisoned = False
    # Exercise production writes against real SQLite, substituting only the
    # filesystem identity and capacity preflight absent from this memory fixture.
    identity = Mock()
    capacity = Mock()
    monkeypatch.setattr(writer, '_assert_path_identity', identity)
    monkeypatch.setattr(writer, '_ensure_capacity', capacity)
    event = PacketEvent(datetime(2026, 1, 1, tzinfo=timezone.utc),
                        '192.0.2.1', '198.51.100.2', 'TCP')
    try:
        for statement in storage.SCHEMA_V1_STATEMENTS:
            connection.execute(statement)
        connection.commit()
        boundary.require_effects_allowed()  # The constructor's prior admission.
        assert writer.record_event(event) == 1
        before = writer.summary()
        assert before['events'] == 1
        changes = connection.total_changes
        assert_denied(boundary.select_stage0)
        assert boundary.status()['mode'] == 'unavailable'
        identity.reset_mock()
        capacity.reset_mock()
        queries = []
        connection.set_trace_callback(queries.append)
        with no_effects(monkeypatch):
            assert_denied(lambda: writer.record_event(event))
        assert queries == []
        identity.assert_not_called()
        capacity.assert_not_called()
        assert connection.total_changes == changes
        assert writer.summary() == before
    finally:
        connection.close()


def test_retained_receipt_append_refuses_after_late_selection(monkeypatch):
    connection = sqlite3.connect(':memory:')
    ledger = object.__new__(ai_broker.ReceiptStore)
    ledger.connection = connection
    occupancy = Mock(return_value=0)
    monkeypatch.setattr(ledger, '_occupied_bytes', occupancy)
    try:
        connection.execute('''CREATE TABLE ai_receipt_events (
            sequence INTEGER PRIMARY KEY, receipt_id TEXT NOT NULL,
            timestamp TEXT NOT NULL, payload_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL)''')
        boundary.require_effects_allowed()  # The constructor's prior admission.
        ledger.append('synthetic-receipt', {'state': 'not_attempted'})
        before = ledger.verify_chain()
        assert before['sequence'] == 1
        changes = connection.total_changes
        assert_denied(boundary.select_stage0)
        assert boundary.status()['mode'] == 'unavailable'
        occupancy.reset_mock()
        queries = []
        connection.set_trace_callback(queries.append)
        with no_effects(monkeypatch):
            assert_denied(lambda: ledger.append('synthetic-receipt', {'state': 'observed'}))
        assert queries == []
        occupancy.assert_not_called()
        assert connection.total_changes == changes
        assert ledger.verify_chain() == before
    finally:
        connection.close()


def test_managed_storage_entries_refuse_before_preflight(monkeypatch):
    manager = object.__new__(evidence_storage.EvidenceStorage)
    writer = object.__new__(evidence_storage.SegmentedPacketWriter)
    entries = [
        lambda: manager.working_reservation(None).__enter__(),
        lambda: manager.append_records(None, None),
        lambda: manager.preview(None),
        lambda: manager.apply(None),
        lambda: manager.checkpoint(None, {}),
        lambda: manager.save_case(None),
        manager.start, manager.compact_step, manager.packet_writer,
        lambda: evidence_storage.SegmentedPacketWriter(None),
        lambda: writer.start_ingestion_run(None),
        writer.rotate,
        lambda: writer.record_event_bundle(None, None, None),
        lambda: writer.record_event_bundles(None),
        lambda: writer.finish_ingestion_run(None, None),
    ]
    for mode in ('selected', 'unavailable', 'missing'):
        with monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                for entry in entries:
                    assert_denied(entry)


def test_evidence_notification_refuses_before_retained_state(monkeypatch, subtests):
    retained = object.__new__(evidence_storage.EvidenceStorage)
    for mode in ('selected', 'unavailable', 'missing'):
        with subtests.test(mode=mode), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                assert_denied(lambda: retained._notify_findings(None, None, None))


def test_evidence_notification_preserves_nested_denial(monkeypatch, subtests):
    for phase in ('clock', 'observer'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            retained = object.__new__(evidence_storage.EvidenceStorage)
            retained.clock = Mock(return_value=1000)
            retained.finding_observer = Mock()
            getattr(retained, 'clock' if phase == 'clock' else 'finding_observer').side_effect = boundary.Stage0Denied()
            with no_effects(patch):
                assert_denied(lambda: retained._notify_findings('synthetic', 1, [(1000,)]))
            assert retained.clock.call_count == 1
            assert retained.finding_observer.call_count == (phase == 'observer')


def test_evidence_notification_rechecks_between_callbacks(monkeypatch, subtests):
    for phase in ('clock', 'observer'):
        for raises in (False, True):
            with subtests.test(phase=phase, raises=raises), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', False)
                boundary.require_effects_allowed()
                retained = object.__new__(evidence_storage.EvidenceStorage)
                retained.clock = Mock(return_value=1000)
                retained.finding_observer = Mock()

                def invalidate():
                    assert_denied(boundary.select_stage0)
                    if raises:
                        raise OSError('Synthetic callback failure')
                    return 1000

                callback = retained.clock if phase == 'clock' else retained.finding_observer
                callback.side_effect = lambda *args, **kwargs: invalidate()
                with no_effects(patch):
                    assert_denied(lambda: retained._notify_findings('synthetic', 1, [(1000,)]))
                assert retained.clock.call_count == 1
                assert retained.finding_observer.call_count == (phase == 'observer')


def test_evidence_notification_preserves_ordinary_controls(monkeypatch, subtests):
    for phase in ('fresh', 'old', 'future', 'empty', 'disabled', 'clock_error', 'observer_error'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            retained = object.__new__(evidence_storage.EvidenceStorage)
            retained.clock = Mock(return_value=1000)
            observer = Mock()
            retained.finding_observer = None if phase == 'disabled' else observer
            observations = [] if phase == 'empty' else [(879 if phase == 'old' else 1061 if phase == 'future' else 1000,)]
            if phase == 'clock_error':
                retained.clock.side_effect = OSError('Synthetic clock failure')
            if phase == 'observer_error':
                observer.side_effect = OSError('Synthetic observer failure')
            with no_effects(patch):
                assert retained._notify_findings('synthetic', 1, observations) is None
            assert retained.clock.call_count == (phase not in {'empty', 'disabled'})
            if phase in {'fresh', 'observer_error'}:
                observer.assert_called_once_with('synthetic', 1, count=1)
            else:
                observer.assert_not_called()


def test_storage_close_refuses_before_preflight(monkeypatch, subtests):
    for constructor in (storage.Store, ai_broker.ReceiptStore,
                        evidence_storage.EvidenceStorage, evidence_storage.SegmentedPacketWriter):
        retained = object.__new__(constructor)
        for mode in ('selected', 'unavailable', 'missing'):
            with subtests.test(store=constructor.__name__, mode=mode), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing':
                    patch.delattr(boundary, '_stage0_selected')
                with no_effects(patch):
                    assert_denied(retained.close)


def _storage_file_bytes(root):
    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob('*') if path.is_file()}


def test_retained_sqlite_close_denial_preserves_bytes(monkeypatch, private_tmp_path, subtests):
    if os.name != 'posix':
        pytest.skip('Descriptor-anchored writable SQLite fixtures require POSIX')
    for kind, constructor in (('events', storage.Store), ('receipts', ai_broker.ReceiptStore)):
        with subtests.test(store=kind):
            root = private_tmp_path / kind
            root.mkdir(mode=0o700)
            retained = constructor(root / 'synthetic.db')
            connection = retained.connection
            try:
                if kind == 'events':
                    event = PacketEvent(datetime(2026, 1, 1, tzinfo=timezone.utc),
                                        '192.0.2.1', '198.51.100.2', 'TCP')
                    retained.record_event(event)
                    table = 'events'
                else:
                    retained.append('synthetic-receipt', {'state': 'not_attempted'})
                    table = 'ai_receipt_events'
                assert connection.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0] == 1
                before = _storage_file_bytes(root)
                changes = connection.total_changes
                with monkeypatch.context() as denied:
                    # Only the test restores mode for resource cleanup below.
                    denied.setattr(boundary, '_stage0_selected', False)
                    assert_denied(boundary.select_stage0)
                    assert boundary.status()['mode'] == 'unavailable'
                    with no_effects(denied):
                        assert_denied(retained.close)
                    assert _storage_file_bytes(root) == before
                    assert retained.connection is connection
                    assert connection.total_changes == changes
                # Ordinary close still checkpoints/releases the real SQLite
                # connection; repeated close is safe in admitted mode.
                retained.close()
                retained.close()
                with pytest.raises(sqlite3.ProgrammingError):
                    connection.execute('SELECT 1')
                assert _storage_file_bytes(root) != before
                with monkeypatch.context() as denied:
                    denied.setattr(boundary, '_stage0_selected', False)
                    assert_denied(boundary.select_stage0)
                    with no_effects(denied):
                        assert_denied(retained.close)
            finally:
                retained.close()


def test_managed_close_denial_preserves_catalog_and_segments(monkeypatch, private_tmp_path, subtests):
    if evidence_storage.fcntl is None:
        pytest.skip('Managed evidence uses a local POSIX owner lease')
    now = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    for kind in ('manager', 'packet_writer'):
        with subtests.test(entry=kind):
            root = private_tmp_path / kind
            root.mkdir(mode=0o700)
            manager = evidence_storage.EvidenceStorage(
                Settings(db_path=root / 'legacy.db'), home=root,
                clock=lambda: now, monotonic=lambda: now)
            try:
                preview = manager.preview(dict(profile='home', retention_days=14,
                                               cap_bytes=evidence_storage.GIB))
                manager.apply(preview['preview_id'])
                if kind == 'manager':
                    manager.append_records('network', [dict(observed_at=evidence_storage.utc(now),
                        source='synthetic', data={'bytes': 1})])
                    close = manager.close
                else:
                    writer = manager.packet_writer()
                    run = writer.start_ingestion_run('jsonl')
                    event = PacketEvent(datetime.fromtimestamp(now, timezone.utc),
                                        '192.0.2.1', '198.51.100.2', 'TCP')
                    writer.record_event_bundle(event, [], [], run_id=run)
                    close = writer.close
                before = _storage_file_bytes(manager.root)
                catalog = deepcopy(manager._catalog)
                lease = manager._lease_fd
                writers = set(manager._writers)
                with monkeypatch.context() as denied:
                    denied.setattr(boundary, '_stage0_selected', False)
                    assert_denied(boundary.select_stage0)
                    assert boundary.status()['mode'] == 'unavailable'
                    with no_effects(denied):
                        assert_denied(close)
                    assert _storage_file_bytes(manager.root) == before
                    assert manager._catalog == catalog
                    assert manager._lease_fd == lease
                    assert manager._writers == writers
                    assert not manager._stop.is_set()
                # Real finalization remains available in admitted mode: a
                # generic segment closes, an unfinished packet run needs review.
                close()
                close()
                expected = 'closed' if kind == 'manager' else 'needs_review'
                saved = json.loads(manager.catalog_path.read_text())
                assert [entry['state'] for entry in saved['entries']] == [expected]
                assert _storage_file_bytes(manager.root) != before
                with monkeypatch.context() as denied:
                    denied.setattr(boundary, '_stage0_selected', False)
                    assert_denied(boundary.select_stage0)
                    with no_effects(denied):
                        assert_denied(close)
            finally:
                manager.close()


def test_managed_checkpoint_write_denies_and_read_remains_available(monkeypatch):
    manager = object.__new__(evidence_storage.EvidenceStorage)
    manager.lock = RLock()
    manager._catalog = {'checkpoint_generation': 0, 'checkpoints': {}}
    save = Mock()
    monkeypatch.setattr(manager, '_save', save)
    boundary.require_effects_allowed()  # The constructor's prior admission.
    assert manager.checkpoint('cursor', {'offset': 1}) == {'offset': 1, 'generation': 1}
    save.assert_called_once_with()
    before = deepcopy(manager._catalog)
    assert_denied(boundary.select_stage0)
    assert boundary.status()['mode'] == 'unavailable'
    save.reset_mock()
    with no_effects(monkeypatch):
        assert_denied(lambda: manager.checkpoint('cursor', {'offset': 2}))
        value = manager.checkpoint('cursor')
    save.assert_not_called()
    assert value == before['checkpoints']['cursor']
    value['offset'] = 99
    assert manager._catalog == before


def test_managed_storage_start_refuses_after_late_selection(monkeypatch):
    control = object.__new__(evidence_storage.EvidenceStorage)
    queued = object.__new__(evidence_storage.EvidenceStorage)
    for manager in (control, queued):
        manager._thread = None
        manager._compaction_thread = None
    threads = []
    def inert_thread(**_kwargs):
        thread = Mock()
        threads.append(thread)
        return thread
    factory = Mock(side_effect=inert_thread)
    monkeypatch.setattr(evidence_storage, 'Thread', factory)
    boundary.require_effects_allowed()
    control.start()
    assert factory.call_count == 2
    for thread in threads:
        thread.start.assert_called_once_with()
    assert_denied(boundary.select_stage0)
    factory.reset_mock()
    with no_effects(monkeypatch):
        assert_denied(queued.start)
        assert_denied(control.start)  # Cached worker state cannot hide denial.
    factory.assert_not_called()
    assert queued._thread is queued._compaction_thread is None


def test_managed_storage_workers_return_before_denied_state_access(monkeypatch):
    manager = object.__new__(evidence_storage.EvidenceStorage)
    for mode in ('selected', 'unavailable', 'missing'):
        with monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
            if mode == 'missing':
                patch.delattr(boundary, '_stage0_selected')
            with no_effects(patch):
                assert manager._run() is None
                assert manager._run_compaction() is None


def test_managed_storage_maintenance_rechecks_after_wait(monkeypatch):
    manager = object.__new__(evidence_storage.EvidenceStorage)
    manager._stop = Mock()
    def denied_while_waiting(_timeout):
        assert_denied(boundary.select_stage0)
        return False
    manager._stop.wait.side_effect = denied_while_waiting
    boundary.require_effects_allowed()
    with no_effects(monkeypatch):
        assert manager._run() is None
    manager._stop.wait.assert_called_once_with(30)
    assert boundary.status()['mode'] == 'unavailable'


def test_managed_storage_compaction_stops_on_denial(monkeypatch):
    manager = object.__new__(evidence_storage.EvidenceStorage)
    manager._stop = Mock()
    manager._stop.is_set.return_value = False
    def denied_before_compaction():
        assert_denied(boundary.select_stage0)
        raise boundary.Stage0Denied()
    compact = Mock(side_effect=denied_before_compaction)
    monkeypatch.setattr(manager, 'compact_step', compact)
    boundary.require_effects_allowed()
    with no_effects(monkeypatch):
        assert manager._run_compaction() is None
    compact.assert_called_once_with()
    manager._stop.wait.assert_not_called()
    assert boundary.status()['mode'] == 'unavailable'


@pytest.mark.parametrize("action", list(support_config.ACTION_FIELDS) + [
    None, "MODEL_STAGE_DOWNLOAD", "model%5fstage%5fdownload", "unknown", "model_test\n",
])
@pytest.mark.parametrize("entry", ["start", "_work"])
def test_entire_support_action_matrix_refuses_without_object_state(monkeypatch, action, entry):
    boundary.select_stage0()
    # No paths, settings, locks or workers exist on this object.
    manager = object.__new__(support_config.SupportConfiguration)
    with no_effects(monkeypatch):
        assert_denied(lambda: getattr(manager, entry)({"action": action}))


def test_support_action_matrix_measures_denials_and_guarded_calls(monkeypatch, record_property):
    actions = sorted(support_config.ACTION_FIELDS)
    assert actions == list(ci_receipt.SUPPORT_ACTIONS)
    adversarial = {"null": None, "uppercase": "MODEL_STAGE_DOWNLOAD",
                   "percent_encoded": "model%5fstage%5fdownload", "unknown": "unknown",
                   "trailing_newline": "model_test\n"}
    assert list(adversarial) == list(ci_receipt.SUPPORT_ADVERSARIAL_INPUTS)
    # An invalid descriptor makes the positive sentinel control inert even if a guard is absent.
    with pytest.raises(AssertionError, match=r"^forbidden effect: write$"):
        with no_effects(monkeypatch, control=True) as control:
            os.write(-1, b"")
    assert control == ["write"]
    manager = object.__new__(support_config.SupportConfiguration)
    entries = {}
    for entry in ("start", "_work"):
        modes = entries[entry] = {}
        for state in ("selected", "unavailable", "missing"):
            invocations = denials = 0
            with monkeypatch.context() as mode:
                mode.setattr(boundary, "_stage0_selected", True if state == "selected" else None)
                if state == "missing":
                    mode.delattr(boundary, "_stage0_selected")
                with no_effects(mode) as attempts:
                    for action in [*actions, *adversarial.values()]:
                        invocations += 1
                        assert_denied(lambda action=action, entry=entry: getattr(manager, entry)({"action": action}))
                        denials += 1
            modes[state] = {"invocations": invocations, "denials": denials,
                            "guarded_call_attempts": len(attempts)}
    record_property(ci_receipt.SUPPORT_MATRIX_PROPERTY, json.dumps({
        "scope": "support_manager_action_entries", "actions": actions,
        "adversarial_inputs": list(adversarial), "denial_code": boundary.DENIAL,
        "entries": entries, "control_guarded_call_attempts": len(control),
    }, sort_keys=True, separators=(",", ":")))


def test_http_support_action_refuses_before_body_or_auth_state(monkeypatch):
    boundary.select_stage0()
    handler = object.__new__(dashboard.DashboardHandler)
    sent = []
    handler._send_json = lambda value, **kwargs: sent.append((value, kwargs))
    # No socket, headers, request body or manager exists.
    with no_effects(monkeypatch):
        handler._support_config_action()
    assert sent == [({"state": "denied", "error_code": boundary.DENIAL}, {"status": 403})]


@pytest.mark.parametrize("entry", ["do_GET", "do_POST", "_dispatch_POST"])
@pytest.mark.parametrize("mode", ["stage0", "unavailable"])
def test_dashboard_http_denies_before_request_access(monkeypatch, entry, mode):
    if mode == "stage0":
        boundary.select_stage0()
    else:
        monkeypatch.setattr(boundary, "_stage0_selected", None)
    respond = Mock()

    class UnreadableRequest:
        _send_json = respond

        def __getattr__(self, name):
            pytest.fail(f"request state reached: {name}")

    with no_effects(monkeypatch):
        getattr(dashboard.DashboardHandler, entry)(UnreadableRequest())

    respond.assert_called_once_with({"state": "denied", "error_code": boundary.DENIAL}, status=403)


def test_installed_dashboard_health_retains_its_response(monkeypatch):
    handler = object.__new__(dashboard.DashboardHandler)
    handler.path = "/healthz"
    handler._has_expected_host = Mock(return_value=True)
    handler._send_json = Mock()
    with no_effects(monkeypatch):
        handler.do_GET()
    handler._has_expected_host.assert_called_once_with()
    handler._send_json.assert_called_once_with({"status": "ready", "package_sha256": dashboard.PACKAGE_DIGEST})


def test_support_post_refuses_before_dispatch_preflight(monkeypatch, record_property):
    boundary.select_stage0()
    handler = object.__new__(dashboard.DashboardHandler)
    handler.path = "/api/support-config"
    handler._send_json = Mock()
    host_check = handler._has_expected_host = Mock(side_effect=AssertionError("host validation reached"))
    auth_check = handler._has_operator_http_auth = Mock(side_effect=AssertionError("operator authentication reached"))
    action = handler._support_config_action = Mock(side_effect=AssertionError("support action reached"))

    with no_effects(monkeypatch) as attempts:
        handler.do_POST()

    handler._send_json.assert_called_once_with({"state": "denied", "error_code": boundary.DENIAL}, status=403)
    preflight_calls = sum(item.call_count for item in (host_check, auth_check, action))
    assert preflight_calls == 0
    response = handler._send_json.call_args
    record_property("stage0_support_route_probe", json.dumps({
        "path": handler.path, "http_status": response.kwargs["status"],
        "denial_code": response.args[0]["error_code"], "preflight_calls": preflight_calls,
        "guarded_call_attempts": len(attempts),
    }, sort_keys=True, separators=(",", ":")))


@pytest.mark.parametrize(("valid_host", "authorized"), [(False, False), (True, False), (True, True)])
def test_installed_support_post_keeps_host_and_operator_checks(monkeypatch, valid_host, authorized):
    handler = object.__new__(dashboard.DashboardHandler)
    handler.path = "/api/support-config"
    handler._operator_authenticated = False
    handler._send_json = Mock()
    handler._has_expected_host = Mock(return_value=valid_host)
    handler._has_operator_http_auth = Mock(return_value=authorized)
    handler._support_config_action = Mock()

    with no_effects(monkeypatch):
        handler.do_POST()

    handler._has_expected_host.assert_called_once_with()
    assert handler._has_operator_http_auth.call_count == int(valid_host)
    assert handler._support_config_action.call_count == int(valid_host and authorized)
    if not valid_host:
        handler._send_json.assert_called_once_with({"error": "invalid request host"}, status=400)


@pytest.mark.parametrize("owner,method,args", [
    (support_config.SupportConfiguration, "resume", ()),
    (support_config.SupportConfiguration, "start_background_tools", ()),
    (model_library.ModelLibrary, "prepare", ()),
    (model_library.ModelLibrary, "execute", ()),
    (model_library.ModelLibrary, "reuse", (None, None, None, None)),
    (model_library.ModelLibrary, "cancel", ()),
    (companion_automation.CompanionAutomation, "start", ()),
    (companion_automation.CompanionAutomation, "request_collection", ()),
    (model_lifecycle.ModelLifecycle, "start", ()),
    (model_lifecycle.ModelLifecycle, "request", ()),
    (model_lifecycle.ModelLifecycle, "_step", ()),
    (model_telemetry.ModelTelemetry, "refresh_installed_models", ()),
    (model_telemetry.ModelTelemetry, "_refresh", (None, None)),
    (model_telemetry.ModelTelemetry, "snapshot", ()),
])
def test_retained_or_queued_entry_refuses_before_using_old_state(monkeypatch, owner, method, args):
    boundary.select_stage0()
    instance = object.__new__(owner)
    with no_effects(monkeypatch):
        assert_denied(lambda: getattr(instance, method)(*args))


def test_direct_provider_collector_and_report_entries_refuse(monkeypatch):
    boundary.select_stage0()
    raw_request = ai_provider._request
    with no_effects(monkeypatch):
        for entry in (
            ai_provider.model_choices,
            lambda: raw_request("/api/tags", "GET", None, 3, catalog_read=True),
            lambda: companion_automation._run_fixed([], 0, 0),
            lambda: tshark._bounded_process((), env={}, cwd="", limits=None),
            lambda: offline_main([]),
        ):
            assert_denied(entry)


def test_repeated_invalid_analyzer_rows_refuse_without_mutation(monkeypatch):
    boundary.select_stage0()
    packet = field_row() + "\textra"
    flow = conn(unexpected=True)
    alert = _minimal(event_type="flow")
    original = deepcopy((flow, alert))
    with no_effects(monkeypatch) as attempts:
        for _ in range(2):
            with pytest.raises(tshark.OfflineError, match=r"^AMBIGUOUS_FIELD_ROW$"):
                tshark.parse_fields(packet)
            with pytest.raises(zeek.OfflineError, match=r"^ZEEK_SCHEMA_MISMATCH$"):
                zeek.parse_flow(flow)
            with pytest.raises(suricata_eve.RawEveError, match=r"^SURICATA_RAW_EVE_V1:MIXED_EVENT_TYPE$"):
                suricata_eve._normalize_raw(alert, source_identity={}, source_record_index=1)
    assert not attempts
    assert (flow, alert) == original


def test_pure_packet_and_flow_normalizers_remain_available(monkeypatch, record_property):
    packet_row, flow_row, alert_row = field_row(), conn(), _minimal()
    source = {"sensor_id": "sensor-a", "run_id": "run-a", "ruleset_id": "ruleset-a",
              "engine": "suricata", "adapter_profile": "suricata-eve-alert-v1",
              "declared_version": "8.0.7", "version_basis": "operator_declared",
              "ruleset_basis": "operator_declared"}
    alert_context = {"source_identity": source, "source_record_index": 1}
    inputs = {"tshark": packet_row, "zeek": flow_row,
              "suricata": {"record": alert_row, **alert_context}}
    digests = {
        reader: sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                  allow_nan=False).encode("utf-8")).hexdigest()
        for reader, value in inputs.items()
    }
    boundary.select_stage0()
    # An invalid descriptor keeps this control inert even if the guard is absent.
    with pytest.raises(AssertionError, match=r"^forbidden effect: write$"):
        with no_effects(monkeypatch, control=True) as control:
            os.write(-1, b"")
    assert control == ["write"]

    with no_effects(monkeypatch) as packet_attempts:
        packet = tshark.parse_fields(packet_row)
    with no_effects(monkeypatch) as flow_attempts:
        flow = zeek.parse_flow(flow_row)
    with no_effects(monkeypatch) as alert_attempts:
        alert = suricata_eve._normalize_raw(alert_row, **alert_context)
    assert packet.src_ip == flow.src_ip == "192.0.2.10"
    assert packet.dst_ip == flow.dst_ip == "198.51.100.20"
    assert alert["src_ip"] == "192.0.2.10"
    assert alert["dst_ip"] == "198.51.100.20"
    results = {
        reader: {"input_sha256": digests[reader], "guarded_call_attempts": len(attempts)}
        for reader, attempts in (("tshark", packet_attempts), ("zeek", flow_attempts),
                                 ("suricata", alert_attempts))
    }
    record_property("stage0_reader_fixture_probe", json.dumps({
        "readers": results, "control_guarded_call_attempts": len(control),
    }, sort_keys=True, separators=(",", ":")))


def test_default_cli_keeps_ordinary_dispatch(monkeypatch):
    called = []
    monkeypatch.setattr(cli, "_capabilities", lambda args: called.append(args.command) or 0)
    with pytest.raises(SystemExit) as result:
        cli.main(["capabilities"])
    assert result.value.code == 0 and called == ["capabilities"]
    assert boundary.status()["mode"] == "installed_runtime"


def _boundary_companion(**updates):
    config = companion_automation.CompanionConfig(300, None, (), False, None, None, None, None, False)
    return companion_automation.CompanionAutomation(replace(config, **updates), AISettings())


def test_companion_entries_refuse_before_retained_state(monkeypatch, subtests):
    worker = object.__new__(companion_automation.CompanionAutomation)
    entries = {'tick': worker.tick, 'watch': worker._watch, 'due': worker._collect_due,
               'collect': lambda: worker._collect({'osquery'}),
               'publish': lambda: worker._publish('osquery', {}, 'synthetic'),
               'explain': lambda: worker._explain('osquery', {})}
    for mode in ('selected', 'unavailable', 'missing'):
        for entry, action in entries.items():
            with subtests.test(mode=mode, entry=entry), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing':
                    patch.delattr(boundary, '_stage0_selected')
                with no_effects(patch):
                    assert_denied(action)


def test_companion_publish_rechecks_before_cache_and_advice(monkeypatch):
    worker = _boundary_companion(qwen_advisory=True)
    before = worker.snapshot()
    def append(*_args, **_kwargs):
        monkeypatch.setattr(boundary, '_stage0_selected', None)
    saved = Mock(side_effect=append)
    worker.evidence = SimpleNamespace(enabled=True, append_records=saved)
    with no_effects(monkeypatch):
        assert_denied(lambda: worker._publish('osquery', {'package_rows': 7}, 'synthetic'))
    saved.assert_called_once()
    assert worker.snapshot() == before
    assert worker._advice_jobs == {} and not worker._advice_wake.is_set()


def test_companion_watch_rechecks_before_parse_or_publish(monkeypatch, subtests):
    report = SimpleNamespace(stat=lambda: SimpleNamespace(st_ino=1, st_mtime_ns=2, st_size=23))
    for phase in ('read', 'read_error', 'parse', 'publish'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            worker = _boundary_companion(watch_osquery_json=report)
            before = worker.snapshot()
            def result(at, value):
                def call(*_args, **_kwargs):
                    if phase == at or (phase == 'read_error' and at == 'read'):
                        patch.setattr(boundary, '_stage0_selected', None)
                    if phase == 'read_error' and at == 'read':
                        raise OSError('synthetic unavailable input')
                    return value
                return call
            read = Mock(side_effect=result('read', b'[]'))
            parse = Mock(side_effect=result('parse', {'package_rows': 7}))
            publish = Mock(side_effect=result('publish', None))
            patch.setattr(companion_automation, '_read_bounded', read)
            patch.setattr(companion_automation, 'osquery_summary', parse)
            patch.setattr(worker, '_publish', publish)
            with no_effects(patch):
                assert_denied(worker._watch)
            read.assert_called_once()
            assert parse.call_count == int(phase in ('parse', 'publish'))
            assert publish.call_count == int(phase == 'publish')
            assert worker.snapshot() == before and worker._seen == {}

    with subtests.test(phase='clamav_exit'), monkeypatch.context() as patch:
        patch.setattr(boundary, '_stage0_selected', False)
        worker = _boundary_companion(watch_clamscan_text=report, watch_clamscan_exit=report)
        reads = []
        def read(*_args):
            reads.append(True)
            if len(reads) == 2:
                patch.setattr(boundary, '_stage0_selected', None)
            return b'0'
        parse = Mock(return_value={})
        patch.setattr(companion_automation, '_read_bounded', read)
        patch.setattr(companion_automation, 'clamav_summary', parse)
        with no_effects(patch):
            assert_denied(worker._watch)
        assert len(reads) == 2
        parse.assert_not_called()
        assert worker._results == {} and worker._seen == {}


def test_companion_collection_rechecks_between_job_phases(monkeypatch, subtests):
    for phase in ('run', 'run_error', 'parse', 'publish'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            worker = _boundary_companion(osquery_enabled=True, nmap_target='127.0.0.1/32')
            before_nmap = worker._status['nmap']
            def result(at, value):
                def call(*_args, **_kwargs):
                    if phase == at or (phase == 'run_error' and at == 'run'):
                        patch.setattr(boundary, '_stage0_selected', None)
                    if phase == 'run_error' and at == 'run':
                        raise ValueError('synthetic collector failure')
                    return value
                return call
            run = Mock(side_effect=result('run', (b'[]', 0)))
            parse = Mock(side_effect=result('parse', {'package_rows': 7}))
            publish = Mock(side_effect=result('publish', None))
            fail = Mock()
            patch.setattr(companion_automation, '_run_fixed', run)
            patch.setattr(companion_automation, 'osquery_summary', parse)
            patch.setattr(worker, '_publish', publish)
            patch.setattr(worker, '_fail', fail)
            with no_effects(patch):
                assert_denied(lambda: worker._collect({'osquery', 'nmap'}))
            run.assert_called_once()
            assert parse.call_count == int(phase in ('parse', 'publish'))
            assert publish.call_count == int(phase == 'publish')
            fail.assert_not_called()
            assert worker._status['nmap'] == before_nmap


def test_companion_advice_rechecks_before_history_or_cache(monkeypatch, subtests):
    for phase in ('generate', 'generate_error', 'history', 'history_error'):
        with subtests.test(phase=phase), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            worker = _boundary_companion(qwen_advisory=True)
            def generate(*_args, **_kwargs):
                if phase.startswith('generate'):
                    patch.setattr(boundary, '_stage0_selected', None)
                if phase == 'generate_error':
                    raise ai_provider.AIProviderError('PROVIDER_ERROR')
                return 'Synthetic aggregate explanation.'
            def append(*_args, **_kwargs):
                patch.setattr(boundary, '_stage0_selected', None)
                if phase == 'history_error':
                    raise ValueError('synthetic history failure')
            saved = Mock(side_effect=append)
            worker.evidence = SimpleNamespace(enabled=True, append_records=saved)
            patch.setattr(ai_provider, 'generate', Mock(side_effect=generate))
            with no_effects(patch):
                assert_denied(lambda: worker._explain('osquery', {'package_rows': 7}))
            assert saved.call_count == int(phase.startswith('history'))
            assert worker._advisory == {}


def test_companion_workers_stop_before_state_and_after_wait(monkeypatch, subtests):
    methods = ('_collection_loop', '_watch_loop', '_advice_loop')
    for mode in ('selected', 'unavailable', 'missing'):
        for method in methods:
            with subtests.test(mode=mode, method=method), monkeypatch.context() as patch:
                patch.setattr(boundary, '_stage0_selected', True if mode == 'selected' else None)
                if mode == 'missing':
                    patch.delattr(boundary, '_stage0_selected')
                bare = object.__new__(companion_automation.CompanionAutomation)
                with no_effects(patch):
                    assert getattr(bare, method)() is None
    for method in methods:
        with subtests.test(after_wait=method), monkeypatch.context() as patch:
            patch.setattr(boundary, '_stage0_selected', False)
            worker = _boundary_companion()
            stop_checks = []
            def is_set():
                stop_checks.append(True)
                return len(stop_checks) > 2  # Bound the unchanged implementation too.
            def wait(*_args):
                patch.setattr(boundary, '_stage0_selected', None)
                return False
            worker._stop = SimpleNamespace(is_set=is_set, wait=wait)
            worker._wake = SimpleNamespace(clear=Mock(), wait=wait)
            worker._advice_wake = SimpleNamespace(clear=Mock(), wait=wait)
            worker._advice_jobs = {'osquery': {'package_rows': 7}}
            worker._collect_due, worker._watch, worker._explain = Mock(), Mock(), Mock()
            with no_effects(patch):
                assert getattr(worker, method)() is None
            assert len(stop_checks) == 1
            assert worker._collect_due.call_count == int(method == '_collection_loop')
            assert worker._watch.call_count == int(method == '_watch_loop')
            worker._explain.assert_not_called()
            assert worker._advice_jobs == {'osquery': {'package_rows': 7}}
            worker._advice_wake.clear.assert_not_called()
