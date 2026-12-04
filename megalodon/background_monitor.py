"""Saved opt-in monitoring built from finite, individually receipted sessions."""
from threading import Event, Lock, Thread
import time

from . import execution_boundary


class BackgroundMonitor:
    def __init__(self, capture, geography, geography_enabled=lambda: False):
        execution_boundary.require_effects_allowed()
        self.capture, self.geography = capture, geography
        self.geography_enabled = geography_enabled
        self._lock, self._stop = Lock(), Event()
        self._thread = self._geo_thread = None
        self._state = dict(enabled=False,state='stopped',message='Background monitoring is stopped.',session_count=0)

    def snapshot(self):
        with self._lock:
            return dict(self._state)

    def start(self, interface):
        execution_boundary.require_effects_allowed()
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            execution_boundary.require_effects_allowed()
            self._stop.clear()
            self._state.update(enabled=True,state='starting',message='Starting automatic traffic collection.',session_count=0)
            worker = Thread(target=self._run,args=(interface,),daemon=True,name='megalodon-background-monitor')
            execution_boundary.require_effects_allowed()
            self._thread = worker
            worker.start()

    def refresh_geography(self):
        execution_boundary.require_effects_allowed()
        with self._lock:
            if self._geo_thread and self._geo_thread.is_alive():
                return
            execution_boundary.require_effects_allowed()
            worker = Thread(target=self._refresh_geography,daemon=True,name='megalodon-geography')
            execution_boundary.require_effects_allowed()
            self._geo_thread = worker
            worker.start()

    def _refresh_geography(self):
        try:
            execution_boundary.require_effects_allowed()
            self.geography.refresh()
        except execution_boundary.Stage0Denied:
            return

    def _run(self, interface):
        next_geo = 0
        try:
            execution_boundary.require_effects_allowed()
            while not execution_boundary.effects_denied() and not self._stop.is_set():
                geography_enabled = self.geography_enabled()
                execution_boundary.require_effects_allowed()
                if geography_enabled and time.monotonic() >= next_geo:
                    self.refresh_geography()
                    execution_boundary.require_effects_allowed()
                    next_geo = time.monotonic()+600
                status = self.capture.snapshot()
                execution_boundary.require_effects_allowed()
                if status['state']=='failed' and self._state['session_count']:
                    with self._lock:
                        self._state.update(state='failed',message='Capture stopped after an error. Check permissions, interface and storage, then enable monitoring again.')
                    return
                if status['state'] in {'idle','stopped','failed'}:
                    # Finite sessions and a brief visible gap keep receipts bounded.
                    if self._stop.wait(1):
                        break
                    execution_boundary.require_effects_allowed()
                    from .support_config import ConfigBusy
                    try:
                        self.capture.start(interface)
                    except ConfigBusy:
                        # The preceding session can publish its final state just
                        # before its worker thread has completely returned.
                        execution_boundary.require_effects_allowed()
                        self._stop.wait(.5)
                        continue
                    execution_boundary.require_effects_allowed()
                    with self._lock:
                        self._state['session_count'] += 1
                with self._lock:
                    self._state.update(state='running' if status['state']=='running' else 'starting',
                                       message='Background traffic collection is enabled; finite sessions restart automatically while this HUD runs.')
                self._stop.wait(.5)
        except execution_boundary.Stage0Denied:
            return
        except Exception:
            if execution_boundary.effects_denied():
                return
            with self._lock:
                self._state.update(state='failed',message='Automatic collection could not start. Review the selected interface and capture access.')

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(5)
        try:
            self.capture.stop()
        finally:
            # The restart loop has ended even when the current session is still
            # finishing; the caller still sees that shutdown error.
            with self._lock:
                self._state.update(enabled=False,state='stopped',message='Background monitoring stopped. Stored metadata is retained.')
