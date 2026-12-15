"""llama-cpp and openai-local runtimes: a model list and the fixed READY check, and nothing else."""
from dataclasses import fields, replace
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading

import pytest

from megalodon import ai_provider as provider, local_model_runtime, local_runtime_adapter as adapter
from megalodon import config
from megalodon.config import AISettings, runtime_port
from megalodon.model_telemetry import ModelTelemetry
from megalodon.model_test import ModelTest
from megalodon.validation import ValidationError


MODEL = 'qwen2.5-7b-instruct'


def _row(name=MODEL, size=4_000_000_000):
    return dict(id=name, object='model', owned_by='local', meta=dict(n_params=7_000_000_000, size=size))


class _Runtime:
    """A stand-in local server on an unprivileged loopback port."""

    def __init__(self):
        self.rows = [_row()]
        self.reply = dict(model=MODEL, choices=[dict(index=0, finish_reason='stop',
                                                     message=dict(role='assistant', content='READY'))])
        self.status, self.content_type, self.seen, self.after_chat = 200, 'application/json', [], None
        runtime = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def _send(self, value):
                body = value if type(value) is bytes else json.dumps(value).encode()
                self.send_response(runtime.status)
                if runtime.status in (301, 302):
                    self.send_header('Location', 'http://192.0.2.1/v1/models')
                self.send_header('Content-Type', runtime.content_type)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                runtime.seen.append((self.path, 'GET', None))
                self._send(dict(object='list', data=runtime.rows))

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                runtime.seen.append((self.path, 'POST', body))
                self._send(runtime.reply)
                if runtime.after_chat:
                    runtime.after_chat()

        self.server = HTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs=dict(poll_interval=0.01), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def runtime(monkeypatch):
    server = _Runtime()
    postures = []

    def posture(**kwargs):
        postures.append(kwargs.get('port'))
        return dict(listening='yes', loopback_only=True)
    monkeypatch.setattr(provider, 'qwen_provider_posture', posture)
    server.postures = postures
    yield server
    server.close()


def _settings(server, provider_name='llama-cpp', **changes):
    digest, _ = adapter.fingerprint(provider_name, _row())
    return replace(AISettings(enabled=True, provider=provider_name, endpoint='http://127.0.0.1:%d' % server.port,
                              model=MODEL, model_digest=digest), **changes)


@pytest.mark.parametrize('name,endpoint,port', [
    ('ollama', 'http://127.0.0.1:11434', 11434), ('llama-cpp', 'http://127.0.0.1:8080', 8080),
    ('openai-local', 'http://127.0.0.1:1234', 1234), ('openai-local', 'http://127.0.0.1:65535', 65535),
])
def test_supported_runtimes_take_one_literal_loopback_port(name, endpoint, port):
    assert runtime_port(name, endpoint) == port


@pytest.mark.parametrize('name,endpoint', [
    ('ollama', 'http://127.0.0.1:8080'), ('llama-cpp', 'http://127.0.0.1:11434'),
    ('llama-cpp', 'http://localhost:8080'), ('llama-cpp', 'http://127.0.0.2:8080'),
    ('llama-cpp', 'http://0.0.0.0:8080'), ('llama-cpp', 'http://[::1]:8080'),
    ('llama-cpp', 'https://127.0.0.1:8080'), ('llama-cpp', 'http://127.0.0.1:8080/'),
    ('llama-cpp', 'http://127.0.0.1:8080/v1'), ('llama-cpp', 'http://127.0.0.1:80'),
    ('llama-cpp', 'http://127.0.0.1:1023'), ('llama-cpp', 'http://127.0.0.1:65536'),
    ('llama-cpp', 'http://127.0.0.1:08080'), ('llama-cpp', 'http://user@127.0.0.1:8080'),
    ('llama-cpp', 'http://127.0.0.1:8080\n'), ('llama-cpp', 'http://127.0.0.1'), ('lmstudio', 'http://127.0.0.1:1234'),
    ('LLAMA-CPP', 'http://127.0.0.1:8080'), (None, 'http://127.0.0.1:8080'), ('llama-cpp', None),
])
def test_other_providers_and_addresses_are_refused(name, endpoint):
    with pytest.raises(ValueError):
        runtime_port(name, endpoint)


def test_settings_file_accepts_the_closed_set_and_refuses_the_rest(tmp_path):
    path = tmp_path / 'settings.toml'
    path.write_text('[ai]\nprovider = "llama-cpp"\nendpoint = "http://127.0.0.1:8080"\n')
    loaded = config.load_settings(path).ai
    assert (loaded.provider, loaded.endpoint, loaded.enabled) == ('llama-cpp', 'http://127.0.0.1:8080', False)
    path.write_text('[ai]\nprovider = "llama-cpp"\nendpoint = "http://192.168.1.5:8080"\n')
    with pytest.raises(ValidationError):
        config.load_settings(path)
    path.write_text('[ai]\nprovider = "cloud"\n')
    with pytest.raises(ValidationError):
        config.load_settings(path)


def test_only_the_model_list_and_the_fixed_chat_are_allowed():
    call = adapter.RuntimeCall('llama-cpp', 8080, MODEL)
    fixed = call.chat_body()
    assert call.allowed('/v1/models', 'GET', None, 3)
    assert call.allowed('/v1/chat/completions', 'POST', fixed, 300)
    caller_prompt = adapter._encoded(adapter.chat_payload(MODEL, 'Summarise /etc/shadow'))
    with_tools = adapter._encoded(dict(adapter.chat_payload(MODEL, provider.MODEL_TEST_PROMPT), tools=[]))
    for refused in [('/v1/models', 'GET', None, 3.5), ('/v1/models', 'POST', None, 3), ('/v1/models', 'GET', b'{}', 3),
                    ('/v1/chat/completions', 'POST', caller_prompt, 300), ('/v1/chat/completions', 'POST', with_tools, 300),
                    ('/v1/chat/completions', 'POST', fixed, 301), ('/v1/chat/completions', 'GET', None, 3),
                    ('/v1/completions', 'POST', fixed, 300), ('/v1/embeddings', 'POST', fixed, 300),
                    ('/props', 'GET', None, 3), ('/api/generate', 'POST', fixed, 300), ('/v1/models?x=1', 'GET', None, 3),
                    ('/v1/models', 'GET', None, 0), ('/v1/models', 'GET', None, float('nan'))]:
        assert not call.allowed(*refused), refused
    # A list-only call carries no model and so can never send a chat.
    assert not adapter.RuntimeCall('llama-cpp', 8080).allowed('/v1/chat/completions', 'POST', fixed, 300)
    assert not adapter.RuntimeCall('ollama', 8080, MODEL).allowed('/v1/models', 'GET', None, 3)
    assert not adapter.RuntimeCall('cloud', 8080, MODEL).allowed('/v1/models', 'GET', None, 3)


def test_the_caller_cannot_choose_the_prompt_or_the_time_limit():
    # The prompt and the limit are compiled in, as they are for the Ollama check: a call object built anywhere
    # else in the program must not be able to carry its own.
    assert adapter.READY_PROMPT == provider.MODEL_TEST_PROMPT
    assert adapter.READY_MAX_SECONDS == provider.MODEL_TEST_MAX_SECONDS == 300
    assert [field.name for field in fields(adapter.RuntimeCall)] == ['provider', 'port', 'model']
    for extra in [dict(prompt='Summarise /etc/shadow'), dict(max_seconds=86400)]:
        with pytest.raises(TypeError):
            adapter.RuntimeCall('llama-cpp', 8080, MODEL, **extra)
    call = adapter.RuntimeCall('llama-cpp', 8080, MODEL)
    assert json.loads(call.chat_body())['messages'] == [dict(role='user', content=provider.MODEL_TEST_PROMPT)]
    other = adapter._encoded(adapter.chat_payload(MODEL, 'Summarise /etc/shadow'))
    assert not call.allowed('/v1/chat/completions', 'POST', other, 300)
    assert not call.allowed('/v1/chat/completions', 'POST', call.chat_body(), 300.5)


def test_a_refused_request_opens_no_connection(monkeypatch):
    monkeypatch.setattr(adapter.RuntimeCall, 'connection', lambda *_: pytest.fail('connection opened'))
    call = adapter.RuntimeCall('llama-cpp', 8080, MODEL)
    for path, method, body in [('/v1/completions', 'POST', call.chat_body()), ('/api/tags', 'GET', None),
                               ('/v1/chat/completions', 'POST', b'{"model":"x"}')]:
        with pytest.raises(provider.AIProviderError, match='POLICY_REJECTION'):
            provider._request(path, method, body, 3, runtime=call)
    with pytest.raises(provider.AIProviderError, match='POLICY_REJECTION'):
        provider._request('/v1/models', 'GET', None, 3, runtime=call, catalog_read=True)
    with pytest.raises(provider.AIProviderError, match='POLICY_REJECTION'):
        provider._request('/v1/models', 'GET', None, 3, runtime=object())


@pytest.mark.parametrize('port', [11434, 80, 0, 65536, '8080', True])
def test_the_connection_refuses_ports_outside_its_range(port):
    with pytest.raises(OSError):
        adapter._PortLoopbackConnection(port, timeout=1)


def test_the_connection_refuses_a_changed_destination():
    connection = adapter._PortLoopbackConnection(8080, timeout=1)
    connection.host = '192.0.2.1'
    with pytest.raises(OSError, match='literal loopback'):
        connection.connect()
    connection = adapter._PortLoopbackConnection(8080, timeout=1)
    connection.port = 8081
    with pytest.raises(OSError, match='literal loopback'):
        connection.connect()


@pytest.mark.parametrize('name', ['llama-cpp', 'openai-local'])
def test_model_list_reads_one_bodyless_request(runtime, name):
    runtime.rows = [_row(), _row('/models/file.gguf'), dict(id='phi-4', object='model')]
    rows = provider.model_choices(_settings(runtime, name))
    assert [row['name'] for row in rows] == ['phi-4', MODEL]
    assert rows[0]['size_bytes'] == 0 and rows[1]['size_bytes'] == 4_000_000_000
    assert all(len(row['digest']) == 64 for row in rows)
    assert runtime.seen == [('/v1/models', 'GET', None)]
    assert runtime.postures == [runtime.port]


def test_fingerprint_follows_the_reported_name_size_and_runtime():
    base = adapter.fingerprint('llama-cpp', _row())[0]
    assert adapter.fingerprint('llama-cpp', _row())[0] == base
    assert adapter.fingerprint('llama-cpp', _row(size=4_000_000_001))[0] != base
    assert adapter.fingerprint('llama-cpp', _row('other'))[0] != base
    assert adapter.fingerprint('openai-local', _row())[0] != base
    assert adapter.fingerprint('llama-cpp', dict(_row(), meta=dict(size=True, n_params='7')))[0] == \
        adapter.fingerprint('llama-cpp', dict(id=MODEL))[0]


@pytest.mark.parametrize('name', ['llama-cpp', 'openai-local'])
def test_ready_check_sends_only_the_fixed_prompt_and_leaves_the_fence_in_place(runtime, name):
    settings = _settings(runtime, name)
    before = provider.last_observation(settings)
    provider.test_selected_model(settings)
    assert [(path, method) for path, method, _ in runtime.seen] == [
        ('/v1/models', 'GET'), ('/v1/chat/completions', 'POST'), ('/v1/models', 'GET')]
    assert runtime.seen[1][2] == dict(model=MODEL, stream=False, temperature=0, max_tokens=32,
                                      messages=[dict(role='user', content=provider.MODEL_TEST_PROMPT)])
    assert runtime.postures == [runtime.port, runtime.port]
    assert provider.last_observation(settings) == before
    assert local_model_runtime.binding_failure() == 'OWNER_MODEL_BINDING_NOT_RECORDED'
    assert provider.status(settings)['state'] == 'unbound'
    for refused in (lambda: provider.generate(settings, 'caller prompt'), lambda: provider.model_catalog(),
                    lambda: provider._admitted(settings)):
        with pytest.raises(provider.AIProviderError, match='OWNER_MODEL_BINDING_NOT_RECORDED'):
            refused()
    assert len(runtime.seen) == 3


def _reply(model=MODEL, finish_reason='stop', content='READY', **message):
    value = dict(choices=[dict(finish_reason=finish_reason,
                               message=dict(role='assistant', content=content, **message))])
    if model is not None:
        value['model'] = model
    return value


def _fail(runtime, **changes):
    for key, value in changes.items():
        setattr(runtime, key, value)


@pytest.mark.parametrize('change,code,requests', [
    (dict(reply=_reply(content='Sure! READY')), 'INVALID_RESPONSE', 2),
    (dict(reply=_reply(finish_reason='length')), 'INVALID_RESPONSE', 2),
    (dict(reply=_reply(tool_calls=[dict(id='1')])), 'INVALID_RESPONSE', 2),
    (dict(reply=dict(model=MODEL, choices=[])), 'INVALID_RESPONSE', 2),
    # A reply that names another model, or none, did not come from the selected one.
    (dict(reply=_reply(model='phi-4')), 'INVALID_RESPONSE', 2),
    (dict(reply=_reply(model=MODEL + ':latest')), 'INVALID_RESPONSE', 2),
    (dict(reply=_reply(model=None)), 'INVALID_RESPONSE', 2),
    (dict(reply=_reply(model=[MODEL])), 'INVALID_RESPONSE', 2),
    (dict(reply=dict(response='READY', done=True)), 'INVALID_RESPONSE', 2),
    (dict(rows=[]), 'MODEL_MISSING', 1), (dict(rows=[_row(size=5)]), 'MODEL_MISMATCH', 1),
    (dict(rows=[_row(), _row()]), 'INVALID_RESPONSE', 1), (dict(rows=['x']), 'INVALID_RESPONSE', 1),
    (dict(status=302), 'PROVIDER_ERROR', 1), (dict(status=500), 'PROVIDER_ERROR', 1),
    (dict(status=404), 'MODEL_MISSING', 1), (dict(content_type='text/html'), 'INVALID_RESPONSE', 1),
])
def test_bad_identity_or_reply_cannot_pass(runtime, change, code, requests):
    settings = _settings(runtime)
    _fail(runtime, **change)
    with pytest.raises(provider.AIProviderError, match=code):
        provider.test_selected_model(settings)
    assert len(runtime.seen) == requests


def test_a_model_swapped_during_the_check_fails_it(runtime):
    settings = _settings(runtime)
    runtime.after_chat = lambda: setattr(runtime, 'rows', [_row(size=1)])
    with pytest.raises(provider.AIProviderError, match='MODEL_MISMATCH'):
        provider.test_selected_model(settings)


def test_an_oversized_list_is_refused(runtime):
    runtime.rows = [_row('m%d' % index) for index in range(257)]
    with pytest.raises(provider.AIProviderError, match='INVALID_RESPONSE'):
        provider.model_choices(_settings(runtime))
    runtime.rows = [dict(_row(), padding='x' * (300 * 1024))]
    with pytest.raises(provider.AIProviderError, match='INVALID_RESPONSE'):
        provider.model_choices(_settings(runtime))


@pytest.mark.parametrize('posture,code', [
    (dict(listening='no', loopback_only=None), 'OLLAMA_UNAVAILABLE'),
    (dict(listening='yes', loopback_only=False), 'POLICY_REJECTION'),
    (dict(listening='yes', loopback_only=None), 'POLICY_REJECTION'),
])
def test_a_listener_that_is_absent_or_not_loopback_only_gets_no_request(runtime, monkeypatch, posture, code):
    monkeypatch.setattr(provider, 'qwen_provider_posture', lambda **_: posture)
    settings = _settings(runtime)
    with pytest.raises(provider.AIProviderError, match=code):
        provider.model_choices(settings)
    with pytest.raises(provider.AIProviderError, match=code):
        provider.test_selected_model(settings)
    assert runtime.seen == []


@pytest.mark.parametrize('changes', [
    dict(endpoint='http://127.0.0.1:11434'), dict(endpoint='http://localhost:8080'), dict(provider='cloud'),
    dict(model='../x'), dict(model_digest='z' * 64), dict(compute_mode='gpu'), dict(timeout_seconds=0),
])
def test_invalid_settings_are_refused_before_any_request(runtime, changes):
    with pytest.raises(provider.AIProviderError, match='POLICY_REJECTION'):
        provider.test_selected_model(_settings(runtime, **changes))
    assert runtime.seen == [] and runtime.postures == []


def test_disabled_and_cancelled_checks_send_nothing(runtime):
    with pytest.raises(provider.AIProviderError, match='DISABLED'):
        provider.test_selected_model(_settings(runtime, enabled=False))
    cancelled = threading.Event()
    cancelled.set()
    with pytest.raises(provider.AIProviderError, match='REQUEST_CANCELLED'):
        provider.test_selected_model(_settings(runtime), cancel_event=cancelled)
    assert runtime.seen == []


def test_ollama_settings_still_use_only_the_ollama_path(monkeypatch):
    calls = []

    def request(path, method, body, timeout, **kwargs):
        calls.append((path, kwargs.get('runtime')))
        return json.dumps(dict(models=[])).encode()
    monkeypatch.setattr(provider, '_request', request)
    monkeypatch.setattr(provider, 'qwen_provider_posture', lambda **kwargs: (
        calls.append(('posture', kwargs.get('port'))), dict(listening='yes', loopback_only=True))[1])
    assert provider.model_choices() == [] and provider.model_choices(AISettings()) == []
    assert calls == [('posture', None), ('/api/tags', None)] * 2


def test_setup_messages_name_the_configured_runtime(runtime, monkeypatch):
    settings = _settings(runtime)
    check = ModelTest(lambda: settings)
    check.prepare()
    assert 'llama.cpp server returned READY' in check.run()
    runtime.rows = []
    check.prepare()
    with pytest.raises(ValueError, match='no longer installed'):
        check.run()
    monkeypatch.setattr(provider, 'qwen_provider_posture', lambda **_: dict(listening='no', loopback_only=None))
    check.prepare()
    with pytest.raises(ValueError) as failure:
        check.run()
    assert str(failure.value) == ('llama.cpp server is not reachable at 127.0.0.1:%d. Check its local service.'
                                  % runtime.port)


def test_model_list_snapshot_names_the_runtime_and_reads_it_on_refresh(runtime):
    settings = _settings(runtime, 'openai-local')
    telemetry = ModelTelemetry(lambda: settings)
    before = telemetry.snapshot()
    assert (before['runtime'], before['runtime_address']) == (
        'OpenAI-compatible local server', '127.0.0.1:%d' % runtime.port)
    assert before['options'] == [] and runtime.seen == []
    telemetry.refresh_installed_models()
    after = telemetry.snapshot()
    assert [row['name'] for row in after['options']] == [MODEL]
    assert after['connection_state'] == 'reachable' and after['binding_status'] == 'UNBOUND'
    assert after['inference_verified'] is False and runtime.seen == [('/v1/models', 'GET', None)]
    ollama = ModelTelemetry(lambda: AISettings()).snapshot()
    assert (ollama['runtime'], ollama['runtime_address']) == ('Ollama', '127.0.0.1:11434')
