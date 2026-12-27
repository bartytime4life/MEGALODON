"""Test fixtures for paths that must pass owner-only ancestry checks."""
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import threading

import pytest

# Longest wait for one leftover daemon thread; measured joins stay under 0.2 s.
STRAY_THREAD_JOIN_SECONDS = 10


def pytest_addoption(parser):
    parser.addoption(
        '--synthetic-installer-ancestry', action='store_true', default=False,
        help='Exercise marked synthetic installer fixtures when the test host maps trusted temporary ancestors to foreign UIDs; not native acceptance.',
    )


def pytest_report_header(config):
    if config.getoption('--synthetic-installer-ancestry'):
        return 'Installer fixture ancestry: SYNTHETIC (not native installation evidence)'


def pytest_terminal_summary(terminalreporter, config):
    if config.getoption('--synthetic-installer-ancestry'):
        terminalreporter.write_line('Installer fixture ancestry: SYNTHETIC; native ownership qualification not performed.')


class _FixtureAncestorStat:
    """Change only the owner observation; preserve all remaining stat metadata."""

    def __init__(self, actual):
        self._actual = actual

    @property
    def st_uid(self):
        return 0

    def __getattr__(self, name):
        return getattr(self._actual, name)


@pytest.fixture(scope='session', autouse=True)
def alert_outcomes_stay_out_of_the_home_folder(tmp_path_factory):
    """Alerts sent to test receivers say nothing about the destinations of whoever runs the tests."""
    from megalodon import alert_delivery
    kept, alert_delivery.DEFAULT_PATH = alert_delivery.DEFAULT_PATH, str(
        tmp_path_factory.mktemp('alert-delivery') / 'alert-delivery.json')
    yield
    alert_delivery.DEFAULT_PATH = kept


@pytest.fixture
def installer_fixture_ancestry(request):
    """Opt-in, test-only ownership simulation for the pytest temp root above each fixture.

    Never patch MEGALODON's validators. Only the observed UID of an exact,
    pre-existing external ancestor may be simulated, and only while the same
    inode/device/actual owner is observed. Fixture contents, symlinks, sticky
    bits, modes, and live OS metadata remain unchanged.
    """
    if not request.config.getoption('--synthetic-installer-ancestry'):
        yield
        return
    if os.name != 'posix' or not hasattr(os, 'geteuid'):
        pytest.fail('synthetic installer ancestry requires a POSIX fixture host')
    fixture = request.getfixturevalue('tmp_path')
    real_lstat = Path.lstat
    uid = os.geteuid()
    info = real_lstat(fixture)
    if (uid == 0 or fixture.resolve(strict=True) != fixture or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o077):
        pytest.fail('synthetic ancestry requires an ordinary-user-owned private pytest fixture directory')
    ancestors = {}
    for parent in fixture.parents:
        if parent == parent.parent:
            continue
        info = real_lstat(parent)
        if stat.S_ISDIR(info.st_mode) and info.st_uid not in {0, uid}:
            ancestors[parent] = (info.st_dev, info.st_ino, info.st_uid)

    def observe(path, *args, **kwargs):
        actual = real_lstat(path, *args, **kwargs)
        identity = (actual.st_dev, actual.st_ino, actual.st_uid)
        if ancestors.get(path) == identity and stat.S_ISDIR(actual.st_mode):
            return _FixtureAncestorStat(actual)
        return actual

    with pytest.MonkeyPatch.context() as patch:
        if ancestors:
            patch.setattr(Path, 'lstat', observe)
        yield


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
    before = response_engine.AUTH_LOGS, response_engine.MAIL_LOGS
    response_engine.AUTH_LOGS = response_engine.MAIL_LOGS = ()
    yield
    response_engine.AUTH_LOGS, response_engine.MAIL_LOGS = before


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


@pytest.fixture(scope="session")
def json_past_limit():
    """`[...]` nested deep enough that json.loads raises RecursionError, not ValueError, on this Python: 20,000
    levels where its limit is about 10,000 (3.12 and 3.13; 3.11 takes even less), more on 3.14, which measures the
    C stack instead."""
    for depth in (20_000, 200_000):
        text = "[" * depth + "]" * depth
        try:
            json.loads(text)
        except RecursionError:
            return text
    pytest.skip("json.loads reads [...] nested 200,000 deep on this Python")


@pytest.fixture
def tester_storage_ancestry(request, installer_fixture_ancestry):
    """Extend the opt-in installer fixture to the tester's descriptor walk from /."""
    if not request.config.getoption('--synthetic-installer-ancestry'):
        yield
        return

    # The installer fixture has already checked the private pytest leaf.
    # Use real OS metadata here, independent of its Path.lstat simulation.
    fixture = request.getfixturevalue('tmp_path')
    ancestors = set()
    for parent in fixture.parents:
        info = os.stat(parent, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode) and info.st_uid not in {0, os.geteuid()}:
            ancestors.add((info.st_dev, info.st_ino, info.st_uid))

    real_fstat = os.fstat

    def observe(fd):
        actual = real_fstat(fd)
        if (stat.S_ISDIR(actual.st_mode)
                and (actual.st_dev, actual.st_ino, actual.st_uid) in ancestors):
            return _FixtureAncestorStat(actual)
        return actual

    with pytest.MonkeyPatch.context() as patch:
        if ancestors:
            patch.setattr(os, 'fstat', observe)
        yield
