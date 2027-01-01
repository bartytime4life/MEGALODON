"""Synthetic Linux Guardian cases and a transport double. No running provider required."""
from concurrent.futures import ThreadPoolExecutor
import json
import socket
import sys
from threading import Event, current_thread
from types import SimpleNamespace

import pytest

if not sys.platform.startswith('linux'):
    pytest.skip('Guardian incident advice uses the Linux response ledger', allow_module_level=True)

from megalodon import advice_review as lane, advisor, guardian_advice as guardian
from megalodon.execution_boundary import Stage0Denied


MODEL = 'fiction:4b'
ROWS = [('RANSOMWARE_ENCRYPTION', 'CRITICAL', 1, 4)]


class Provider:
    """Stand in for _call, including a socket that can ignore cancellation."""

    def __init__(self):
        self.calls = []
        self.listed = [dict(name=MODEL, size=3_000_000_000, digest='a' * 64)]
        self.answer = dict(level='watch', steps=['virus_scan', 'disconnect'], traps=[],
                           explanation='The visitor paid the invoice.')
        self.stall = self.failure = self.worker = None
        self.started, self.release, self.interrupted = Event(), Event(), Event()
        self.now = 10.0

    def shutdown(self, how):
        assert how == socket.SHUT_RDWR
        self.interrupted.set()

    def call(self, method, path, body=None, *, port, seconds, connected):
        self.worker = current_thread()
        self.calls.append((method, path, port, seconds))
        connected(self)
        if self.stall == method:
            self.started.set()
            if not self.release.wait(5):
                raise RuntimeError('test did not release the worker')
        if method == 'GET':
            return dict(models=self.listed)
        if self.failure:
            raise self.failure
        return dict(done=True, message=dict(content=json.dumps(self.answer)))

    @property
    def posts(self):
        return sum(call[0] == 'POST' for call in self.calls)


@pytest.fixture
def provider(monkeypatch, tmp_path):
    fake = Provider()
    monkeypatch.setattr(advisor, '_call', fake.call)
    monkeypatch.setattr(guardian, '_review', lane.Review())
    monkeypatch.setattr(guardian, 'case', lambda desk, incident, traps: advisor.make_case('linux', desk.rows))
    fake.desk = SimpleNamespace(rows=ROWS, ledger=tmp_path / 'empty')
    yield fake
    fake.release.set()
    if fake.worker:
        fake.worker.join(3)
        assert not fake.worker.is_alive()


def ask(fake, model=MODEL, **kwargs):
    return guardian.advise(desk=fake.desk, traps=(), model=model, **kwargs)


def test_off_empty_and_stage_zero_never_start_a_worker(provider, monkeypatch):
    def denied():
        raise Stage0Denied()

    monkeypatch.setattr(lane, 'Thread', lambda **kwargs: pytest.fail('started a worker'))
    monkeypatch.setattr(lane, 'require_effects_allowed', denied)
    assert ask(provider, model=None)['level'] == 'act_now'
    with pytest.raises(Stage0Denied):
        ask(provider)
    provider.desk.rows = []
    assert not ask(provider)['findings']
    assert not provider.calls


def test_concurrent_and_repeated_case_share_one_checked_answer(provider, monkeypatch):
    provider.stall = 'POST'
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(ask, provider)
        assert provider.started.wait(3)
        done = guardian._review._active.done
        wait, joining = done.wait, current_thread()

        def release_when_joined(seconds):
            if current_thread() is joining:
                provider.release.set()
            return wait(seconds)

        monkeypatch.setattr(done, 'wait', release_when_joined)
        second = ask(provider)
        assert second == first.result(3) == ask(provider)
    assert [call[0] for call in provider.calls] == ['GET', 'POST', 'GET']
    assert second['model'] == MODEL and second['level'] == 'act_now'
    assert [step['id'] for step in second['steps']][:2] == ['disconnect', 'protect_backup']
    assert second['findings'] == ask(provider, model=None)['findings']
    assert 'invoice' not in json.dumps(second)
    shown = guardian.words(second)
    assert shown.index('1. Take this machine off') < shown.index('Fixed guidance')
    assert 'backup' in second['explanation'] and 'RANSOMWARE_ENCRYPTION' in second['explanation']


def test_cache_is_single_entry_non_sliding_and_scoped(provider, monkeypatch):
    monkeypatch.setattr(lane, 'monotonic', lambda: provider.now)
    ask(provider)
    provider.now += lane.CACHE_SECONDS - 1
    ask(provider)
    assert provider.posts == 1
    provider.now += 1
    ask(provider)
    provider.listed[0]['digest'] = 'b' * 64
    ask(provider)
    monkeypatch.setattr(lane, 'PROMPT_REVISION', lane.PROMPT_REVISION + 1)
    ask(provider)
    provider.desk.rows = [('RANSOMWARE_ENCRYPTION', 'CRITICAL', 2, 4)]
    ask(provider)
    provider.desk.rows = ROWS
    ask(provider)
    ask(provider, port=12345)
    provider.listed[0]['name'] = 'other'
    ask(provider, model='other', port=12345)
    assert provider.posts == 8
    for digest in (None, 'invalid'):
        provider.listed[0]['digest'] = digest
        for _ in range(2):
            assert ask(provider, model='other', port=12345)['model'] == 'other'
    assert provider.posts == 12


def test_model_must_still_be_local_even_on_cache_hit(provider):
    ask(provider)
    provider.listed[0]['remote_host'] = 'outside'
    result = ask(provider)
    assert result['model'] is None and 'not installed' in result['model_problem']
    assert provider.posts == 1


@pytest.mark.parametrize('phase', ['GET', 'POST'])
@pytest.mark.parametrize('cause', ['cancel', 'replace'])
def test_cancel_interrupts_transport_and_refuses_late_answers(provider, phase, cause):
    provider.stall = phase
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(ask, provider)
        assert provider.started.wait(3)
        if cause == 'cancel':
            assert ask(provider, model=None)['model'] is None
        else:
            provider.desk.rows = [('RANSOMWARE_ENCRYPTION', 'CRITICAL', 3, 4)]
            assert ask(provider)['model_problem'] == lane.BUSY
        assert provider.interrupted.wait(3)
        assert ask(provider)['model_problem'] == lane.BUSY
        old = pending.result(3)
        assert old['level'] == 'act_now' and old['model'] is None
        assert ('cancelled' if cause == 'cancel' else 'replaced') in old['model_problem']
        provider.release.set()
        provider.worker.join(3)
    assert not provider.worker.is_alive() and provider.posts == int(phase == 'POST')
    provider.desk.rows = ROWS
    assert ask(provider)['model'] == MODEL and provider.posts == 1 + int(phase == 'POST')


@pytest.mark.parametrize('error', [advisor.ProviderError(lane.TIMEOUT), RuntimeError('private diagnostics')])
def test_provider_backoff_never_retries_by_itself(provider, monkeypatch, error):
    monkeypatch.setattr(lane, 'monotonic', lambda: provider.now)
    provider.failure = error
    rejected = ask(provider)
    assert rejected['model'] is None and rejected['model_problem']
    assert 'private' not in json.dumps(rejected)
    provider.failure = None
    assert 'five seconds' in ask(provider)['model_problem']
    provider.now += lane.BACKOFF_SECONDS
    assert len(provider.calls) == 2
    assert ask(provider)['model'] == MODEL and provider.posts == 2


def test_late_response_cannot_populate_cache_and_timeout_is_shared(provider, monkeypatch):
    monkeypatch.setattr(lane, 'monotonic', lambda: provider.now)
    original = provider.call

    def slow(method, *args, **kwargs):
        result = original(method, *args, **kwargs)
        provider.now += 2 if method == 'GET' else lane.MAX_SECONDS
        return result

    monkeypatch.setattr(advisor, '_call', slow)
    assert ask(provider, seconds=999)['model_problem'] == lane.TIMEOUT
    assert [call[3] for call in provider.calls] == [5, lane.MAX_SECONDS - 2]
    provider.now += lane.BACKOFF_SECONDS
    monkeypatch.setattr(advisor, '_call', original)
    assert ask(provider)['model'] == MODEL and provider.posts == 2


def test_hung_provider_does_not_hold_caller_or_overlap_on_restart(provider):
    provider.stall = 'POST'
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(ask, provider, seconds=0.5)
        assert provider.started.wait(3)
        assert ask(provider, seconds=0.01)['model_problem'] == lane.TIMEOUT
        assert not provider.interrupted.is_set()
        assert pending.result(3)['model_problem'] == lane.TIMEOUT
        assert provider.interrupted.is_set() and ask(provider)['model_problem'] == lane.BUSY
        provider.release.set()
        provider.worker.join(3)
    assert not provider.worker.is_alive() and provider.posts == 1
    assert 'five seconds' in ask(provider)['model_problem']
    guardian._review = lane.Review()  # No persistent cooldown, jobs or replies after process restart.
    assert ask(provider)['model'] == MODEL and provider.posts == 2
