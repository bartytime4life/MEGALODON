"""One explicitly requested Linux Guardian review at a time, scoped to this process.

Only a closed case from guardian_advice enters the worker. No queue, disk cache,
autonomous retries, model discovery while idle or general model-role bindings.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import socket
from threading import Event, Lock, Thread
from time import monotonic

from . import advisor
from .analyst import NOTES
from .execution_boundary import require_effects_allowed

PROMPT_REVISION = 1  # Bump when changing the question, analyst lessons or reply contract.
MAX_SECONDS = 180
CACHE_SECONDS = 30
BACKOFF_SECONDS = 5
TIMEOUT = 'The local AI took too long. A smaller model answers faster.'
CANCELLED = 'The local AI review was cancelled.'
BUSY = 'The previous local AI review is stopping. Ask again when it has finished.'


@dataclass
class _Flight:
    key: tuple
    deadline: float
    done: Event = field(default_factory=Event)
    connection: socket.socket | None = None
    reply: dict | None = None
    problem: str = ''

    def remaining(self):
        if self.done.is_set():
            raise advisor.AdviceError(CANCELLED)
        left = self.deadline - monotonic()
        if left <= 0:
            raise advisor.ProviderError(TIMEOUT)
        return left

    def connected(self, sock):
        # Publish before checking cancellation so a stop during connect
        # either interrupts the socket or prevents the request from starting.
        self.connection = sock
        self.remaining()

    def stop(self, problem):
        self.problem = problem
        self.done.set()
        if self.connection is not None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # Already closed. The worker owns close().


def _grounded(case, reply):
    """A listed choice can point to a fixed lesson. Never publish or cache generated claims."""
    for step in reply['steps']:
        for finding in case['findings']:
            area = advisor.SIGNS[finding['rule']][0]
            if step in advisor.ADVICE[area] and area in NOTES:
                note = f'Fixed guidance for {finding["rule"]}. {NOTES[area]}'
                return dict(reply, explanation=note, left_out='')
    return dict(reply, explanation='', left_out='there was no matching step to explain')


class Review:
    """Share a checked reply among callers reviewing the same closed case."""

    def __init__(self):
        self._lock = Lock()
        self._active = self._cache = None
        self._retry_at = 0

    def cancel(self):
        with self._lock:
            self._cache = None
            if self._active and not self._active.done.is_set():
                self._active.stop(CANCELLED)

    def ask(self, case, model, *, seconds, port):
        require_effects_allowed()  # Guard before even creating the worker.
        if type(model) is not str or not advisor._NAME.fullmatch(model) or not case['findings']:
            raise advisor.AdviceError('Choose a listed local model and an open finding.')
        if type(seconds) not in (float, int) or not seconds > 0:
            raise advisor.AdviceError(TIMEOUT)
        deadline = monotonic() + min(seconds, MAX_SECONDS)
        key = (deepcopy(case), PROMPT_REVISION, model, port)
        with self._lock:
            flight = self._active
            if flight:
                if flight.done.is_set():
                    raise advisor.AdviceError(BUSY)
                if flight.key != key:
                    flight.stop('A newer review replaced this local AI question.')
                    self._cache = None
                    raise advisor.AdviceError(BUSY)
            else:
                if monotonic() < self._retry_at:
                    raise advisor.AdviceError('The previous local AI request failed. Try again in five seconds.')
                flight = self._active = _Flight(key, deadline)
                try:
                    Thread(target=self._work, args=(flight,), name='guardian-advice', daemon=True).start()
                except RuntimeError:
                    self._active = None
                    raise advisor.AdviceError('The local AI worker could not start.') from None
        try:
            finished = flight.done.wait(max(0, min(deadline, flight.deadline) - monotonic()))
        except KeyboardInterrupt:
            with self._lock:
                if not flight.done.is_set():
                    self._cache = None
                    flight.stop(CANCELLED)
            raise
        if not finished:
            with self._lock:
                # A caller with a shorter budget may leave without cancelling its peers.
                if deadline >= flight.deadline and not flight.done.is_set():
                    self._cache = None
                    flight.stop(TIMEOUT)
                    self._retry_at = monotonic() + BACKOFF_SECONDS
            raise advisor.AdviceError(TIMEOUT)
        if flight.problem:
            raise advisor.AdviceError(flight.problem)
        return deepcopy(flight.reply)

    def _work(self, flight):
        case, _, model, port = flight.key
        problem, retry, reply, cache = '', False, None, None
        try:
            listed = advisor._models(seconds=min(5, flight.remaining()), port=port, connected=flight.connected)
            chosen = next((m for m in listed if m['name'] == model), None)
            if chosen is None:
                raise advisor.AdviceError('That model is not installed on this machine.')
            # Recheck identity on every reuse. A mutable name alone is insufficient.
            key = (flight.key, chosen['digest'])
            with self._lock:
                if self._cache and self._cache[0] == key and monotonic() < self._cache[1]:
                    cache = self._cache
                    reply = cache[2]
            if reply is None:
                checked = advisor._ask_listed(case, chosen, seconds=flight.remaining(),
                                              port=port, connected=flight.connected)
                reply = _grounded(case, checked)
                if chosen['digest']:
                    cache = (key, monotonic() + CACHE_SECONDS, reply)
        except advisor.AdviceError as exc:
            problem, retry = str(exc), isinstance(exc, advisor.ProviderError)
        except Exception:
            # Never render provider diagnostics or strand a waiter.
            problem, retry = 'The local AI review could not finish.', True
        with self._lock:
            self._active = None
            if flight.done.is_set():
                return  # The cancelled worker kept its slot until transport drained.
            if monotonic() >= flight.deadline:
                problem, retry, reply, cache = TIMEOUT, True, None, None
            if retry:
                self._retry_at = monotonic() + BACKOFF_SECONDS
            self._cache = cache
            flight.reply, flight.problem = reply, problem
            flight.done.set()
