"""Test fixtures for paths that must pass owner-only ancestry checks."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import threading

import pytest

# Longest wait for one leftover daemon thread; measured joins stay under 0.2 s.
STRAY_THREAD_JOIN_SECONDS = 10


@pytest.fixture(autouse=True)
def _quiesce_background_threads():
    """Let each test's leftover MEGALODON daemon threads finish before the next test.

    Support-configuration snapshots start short daemon review threads
    (``megalodon-persistence-review``, ``megalodon-process-review``) that a test
    does not wait for. Left running, they reach later tests that require a
    single-threaded process, such as the CLI ``--max-seconds`` gate, and fail
    them depending on scheduling. Joining here keeps the suite order-independent
    without changing product code. A thread that outlives the bound is left
    alone rather than failing an unrelated test.
    """
    yield
    main = threading.main_thread()
    for thread in threading.enumerate():
        if thread is not main and thread.name.startswith('megalodon-'):
            thread.join(STRAY_THREAD_JOIN_SECONDS)


@pytest.fixture(autouse=True)
def _reference_umask():
    """Run every test under the 022 umask that the hosted runners use.

    Ubuntu desktops with user private groups default to umask 0002. Directories
    a test creates would then inherit group-write, and the owner-only ancestry
    checks in storage and local_install correctly refuse them. Subprocesses
    inherit the pinned value. Tests that need another umask set and restore
    their own inside this window.
    """
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)


@pytest.fixture(autouse=True)
def _home_of_its_own(tmp_path_factory):
    """Every test gets an empty home of its own, so nothing reads this machine's `~/.config/megalodon`.

    The response policy `respond init` writes names each check's baseline under `~`, and the engine runs those that
    exist. On a desktop with MEGALODON's own baselines, the tests ran the real tamper, persistence and process-allow
    checks against the machine, and failed on what they found. The home is made inside the real one, which keeps
    owner-only ancestry for the tests that need it (`/tmp` is world-writable); where that cannot be written, below
    pytest's temporary folder. Not through `monkeypatch`, for the reason given in `_results_kept_aside`."""
    before = os.environ.get('HOME')
    try:
        holder = TemporaryDirectory(prefix='megalodon-test-home-', dir=before or Path.home())
    except OSError:
        holder = None
    home = holder.name if holder else str(tmp_path_factory.mktemp('home'))
    os.environ['HOME'] = home
    try:
        yield
    finally:
        if before is None:
            os.environ.pop('HOME', None)
        else:
            os.environ['HOME'] = before
        if holder:
            holder.cleanup()


@pytest.fixture
def private_tmp_path():
    # pytest's usual tmp_path lives below /tmp, which is world-writable.
    with TemporaryDirectory(prefix='megalodon-test-', dir=Path.home()) as root:
        yield Path(root)


@pytest.fixture
def synthetic_runtime_binding(monkeypatch):
    """Exercise dormant lower layers with fakes; never evidence of acceptance.

    Opt-in only: production has no switch that lifts its UNBOUND release fence.
    Runtime gate tests must not request this fixture.
    """
    from megalodon import local_model_runtime
    monkeypatch.setattr(local_model_runtime, "binding_failure", lambda: None)


@pytest.fixture(autouse=True)
def _results_kept_aside(tmp_path_factory):
    """`megalodon CHECK check` keeps its latest result for `megalodon report`; in tests, never in the real home.

    Not through `monkeypatch`: an autouse fixture that requests it would undo every test's patches only after
    the test's own fixtures are torn down, so a fixture's teardown would run with the test's patches in place."""
    from megalodon import results
    before = results.DEFAULT_FOLDER
    results.DEFAULT_FOLDER = str(tmp_path_factory.mktemp("results"))
    yield
    results.DEFAULT_FOLDER = before


@pytest.fixture(autouse=True)
def _no_journald():
    """`respond init` reads the systemd journal where journald runs and no auth log file is kept. In tests it never
    does, unless a test says journald runs, so no test reads this machine's journal."""
    from megalodon import response_engine
    before = response_engine.JOURNALD_RUNNING
    response_engine.JOURNALD_RUNNING = "/nonexistent/megalodon-test/journald"
    yield
    response_engine.JOURNALD_RUNNING = before


@pytest.fixture(autouse=True)
def _no_auth_log_files():
    """`respond init` writes the auth log file this machine keeps (/var/log/auth.log, /var/log/secure). In tests it
    keeps none, so no test reads this machine's logins, unless it gives a log."""
    from megalodon import response_engine
    before = response_engine.AUTH_LOGS
    response_engine.AUTH_LOGS = ()
    yield
    response_engine.AUTH_LOGS = before


@pytest.fixture(autouse=True)
def _no_managed_evidence(tmp_path_factory):
    """`respond init` writes `audit_db = "managed"` where a HUD keeps evidence for this account, and the engine then
    reads it. In tests no HUD does, so no test reads this machine's evidence, unless it gives a home of its own."""
    from megalodon import managed_detections
    before = managed_detections.HOME
    managed_detections.HOME = str(tmp_path_factory.getbasetemp() / "no-hud-here")
    yield
    managed_detections.HOME = before


@pytest.fixture(autouse=True)
def _no_web_server_logs():
    """`respond init` writes the web server's access log this machine keeps. In tests it keeps none, so no test reads
    this machine's web logs, unless it gives one; and with no server known, none of this machine's processes is
    taken for one."""
    from megalodon import web_review
    before = web_review.WEB_SERVERS
    web_review.WEB_SERVERS = ()
    yield
    web_review.WEB_SERVERS = before


@pytest.fixture(autouse=True)
def _no_host_system_units(tmp_path_factory):
    """Give root's systemd unit folder an empty stand-in.

    The security report reads root's MEGALODON units to tell an account whose
    checks root runs where its results are. On a machine with that schedule
    installed, the real ``/etc/systemd/system`` would change every report a test
    builds. Tests that need units set ``schedule.unit_dir`` themselves. A patch of its own, not the
    ``monkeypatch`` fixture: requested here, that fixture would be set up before a test module's own fixtures
    and so undo a test's patches only after their teardown has run.
    """
    from megalodon import schedule
    empty = tmp_path_factory.mktemp('system-units')
    user = schedule.unit_dir
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(schedule, 'unit_dir', lambda system: empty if system else user(False))
        yield
