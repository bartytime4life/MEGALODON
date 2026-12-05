"""scripts/update-megalodon.sh: brings a PC's MEGALODON copies up to GitHub main and restarts what runs them. Run
against a stand-in GitHub (a bare repository), outdated checkouts, and a stand-in Python and sudo that record what
they are asked to do."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux' or os.geteuid() == 0 or not shutil.which('git'),
                                reason='run as an ordinary account on Linux, with git')
SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'update-megalodon.sh'
MARKER = '# Managed by megalodon schedule. `megalodon schedule remove --yes` deletes it.'
GIT = dict(GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@t', GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@t',
           GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1')


def git(*args, cwd=None):
    return subprocess.run(['git', *args], cwd=cwd, env=dict(os.environ, **GIT), check=True, capture_output=True,
                          text=True).stdout.strip()


class PC:
    """A stand-in GitHub one commit ahead of two checkouts: the user's own, and the one root's schedule runs."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.hub = tmp / 'hub.git'
        git('init', '-q', '--bare', '-b', 'main', str(self.hub))
        seed = tmp / 'seed'
        git('clone', '-q', str(self.hub), str(seed))
        git('checkout', '-q', '-b', 'main', cwd=seed)
        (seed / 'scripts').mkdir()
        installer = seed / 'scripts' / 'install-local.sh'
        installer.write_text('#!/bin/sh\necho "installer $*" >> "$TEST_CALLS"\nexit "${TEST_INSTALLER_EXIT:-0}"\n')
        installer.chmod(0o755)
        (seed / 'pyproject.toml').write_text('name = "megalodon"\n')
        git('add', '-A', cwd=seed)
        git('commit', '-qm', 'one', cwd=seed)
        git('push', '-q', 'origin', 'main', cwd=seed)
        # Root's copy is named as the docs name it (/opt/megalodon): its PYTHONPATH= ends in megalodon too.
        self.mine, self.opt = tmp / 'mine', tmp / 'opt' / 'megalodon'
        for copy in (self.mine, self.opt):
            git('clone', '-q', str(self.hub), str(copy))
        self.old = git('rev-parse', 'HEAD', cwd=self.mine)
        (seed / 'new.txt').write_text('two\n')
        git('add', '-A', cwd=seed)
        git('commit', '-qm', 'two', cwd=seed)
        git('push', '-q', 'origin', 'main', cwd=seed)
        self.latest = git('rev-parse', 'HEAD', cwd=seed)

        self.home = tmp / 'home'
        manage = self.home / '.local' / 'bin' / 'megalodon-manage'
        manage.parent.mkdir(parents=True)
        manage.write_text('#!/bin/sh\necho "Installed release: r1"\n')
        manage.chmod(0o755)
        self.bin = tmp / 'bin'
        self.bin.mkdir()
        self.calls = tmp / 'calls'
        self.calls.touch()
        sudo = self.bin / 'sudo'
        sudo.write_text('#!/bin/sh\necho "sudo $*" >> "$TEST_CALLS"\nexec "$@"\n')
        python = self.bin / 'python3'
        python.write_text('#!/bin/sh\nshift 4\necho "megalodon $*" >> "$TEST_CALLS"\n'      # past -s -P -m megalodon
                          'case "$*" in\n'
                          '  "tamper check") exit "${TEST_TAMPER:-0}";;\n'
                          '  "persistence check") exit "${TEST_PERSISTENCE:-0}";;\n'
                          '  "schedule install"*) [ -n "$TEST_INSTALL_FAILS" ] && { echo "megalodon: set up first: x" >&2; exit 2; };'
                          ' echo \'{"ok": true}\';;\n'
                          'esac\n')
        for stub in (sudo, python):
            stub.chmod(0o755)
        self.system_units, self.user_units = tmp / 'system', tmp / 'user'
        self.system_units.mkdir()
        self.user_units.mkdir()

    def schedule(self, units, code, jobs=('ebpf', 'listeners', 'persistence', 'tamper')):
        """Units as `megalodon schedule install` writes them, run from ``code`` (None: an installed package)."""
        launcher = (f'/usr/bin/env PYTHONPATH={code} {self.bin}/python3 -s -P -m megalodon' if code
                    else f'{self.bin}/python3 -s -P -m megalodon')
        for job in jobs:
            (units / f'megalodon-{job}.service').write_text(
                f'{MARKER}\n[Unit]\nDescription=x\n\n[Service]\nExecStart={launcher} {job} check --alert\n')
        (units / 'other.service').write_text('[Service]\nExecStart=/usr/bin/megalodon tamper check\n')

    def run(self, *args, **env):
        environment = dict(os.environ, **GIT, HOME=str(self.home), PATH=f'{self.bin}:{os.environ["PATH"]}',
                           MEGALODON_REPO=str(self.hub), MEGALODON_DIR=str(self.mine),
                           MEGALODON_SYSTEM_UNITS=str(self.system_units), MEGALODON_USER_UNITS=str(self.user_units),
                           TEST_CALLS=str(self.calls), **{k: str(v) for k, v in env.items()})
        self.calls.write_text('')
        result = subprocess.run(['bash', str(SCRIPT), *args], env=environment, cwd=self.tmp, capture_output=True,
                                text=True, timeout=60)
        return result, self.calls.read_text().splitlines()

    def head(self, copy):
        return git('rev-parse', 'HEAD', cwd=copy)


@pytest.fixture
def pc(tmp_path):
    return PC(tmp_path)


BEFORE = ['megalodon tamper check', 'megalodon persistence check']
INSTALL = ['megalodon schedule install --system --yes --only ebpf --only listeners --only persistence --only tamper']
ACCEPT = ['megalodon persistence accept', 'megalodon tamper accept']


def without_sudo(calls):
    """The calls the stand-in Python saw; each of root's comes after the stand-in sudo's own line."""
    sudo = [c for c in calls if c.startswith('sudo ')]
    rest = [c for c in calls if not c.startswith('sudo ')]
    assert len(sudo) == len([c for c in rest if c.startswith('megalodon')]), calls
    assert all(' PYTHONPATH=' in c and c.endswith(rest_c) for c, rest_c in
               zip(sudo, [c[len('megalodon '):] for c in rest if c.startswith('megalodon')], strict=True)), calls
    return rest


def test_check_says_what_is_behind_and_changes_nothing(pc):
    pc.schedule(pc.system_units, pc.opt)
    result, calls = pc.run('--check')
    assert result.returncode == 0, result.stderr
    assert result.stdout.count(f'behind: {pc.old[:8]}, GitHub has {pc.latest[:8]}') == 2
    assert "root's scheduled checks run it" in result.stdout and 'Nothing was changed.' in result.stdout
    assert calls == [] and pc.head(pc.mine) == pc.head(pc.opt) == pc.old


def test_an_update_checks_tamper_first_then_restarts_root_s_jobs_and_records_the_update(pc):
    pc.schedule(pc.system_units, pc.opt)
    result, calls = pc.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert pc.head(pc.mine) == pc.head(pc.opt) == pc.latest
    assert without_sudo(calls) == [*BEFORE, *INSTALL, *ACCEPT, 'installer install']
    assert f'Done: every copy found is on {pc.latest[:8]}.' in result.stdout
    assert 'ebpf accept' in result.stdout, 'the eBPF accept is named, not run: the watches load their tracers later'
    named = result.stdout[result.stdout.index('ebpf accept'):]
    assert 'tamper accept' in named, 'after the eBPF accept: the tamper check keeps its baseline'
    result, calls = pc.run()
    assert result.returncode == 0 and calls == [], 'nothing to do once every copy is current'
    assert result.stdout.count('up to date') == 2


def test_a_tamper_finding_leaves_the_copy_alone(pc):
    pc.schedule(pc.system_units, pc.opt)
    result, calls = pc.run(TEST_TAMPER=1)
    assert result.returncode == 1
    assert pc.head(pc.opt) == pc.old and pc.head(pc.mine) == pc.latest, 'only the copy the checks run is held back'
    assert without_sudo(calls) == ['megalodon tamper check', 'installer install']
    assert 'record it only if' in result.stdout and 'sudo /usr/bin/env PYTHONPATH=' in result.stdout
    result, _ = pc.run(TEST_TAMPER=2)
    assert result.returncode == 1 and 'could not run (exit 2)' in result.stdout and pc.head(pc.opt) == pc.old


def test_persistence_findings_from_before_are_not_recorded_with_the_update(pc):
    pc.schedule(pc.system_units, pc.opt)
    result, calls = pc.run(TEST_PERSISTENCE=1)
    assert result.returncode == 0
    calls = without_sudo(calls)
    assert 'megalodon persistence accept' not in calls and 'megalodon tamper accept' in calls
    assert 'had findings before the update' in result.stdout


def test_a_failed_restart_records_nothing_and_says_what_to_run(pc):
    pc.schedule(pc.system_units, pc.opt)
    result, calls = pc.run(TEST_INSTALL_FAILS=1)
    assert result.returncode == 1 and pc.head(pc.opt) == pc.latest
    assert not [c for c in calls if 'accept' in c]
    assert 'megalodon: set up first: x' in result.stdout
    assert 'schedule install --system --yes --only ebpf' in result.stdout and 'tamper accept' in result.stdout


@pytest.mark.parametrize('spoil', ['uncommitted', 'branch'])
def test_a_checkout_with_work_in_it_is_left_alone(pc, spoil):
    pc.schedule(pc.system_units, pc.opt)
    if spoil == 'uncommitted':
        (pc.opt / 'pyproject.toml').write_text('changed\n')
    else:
        git('checkout', '-q', '-b', 'side', cwd=pc.opt)
    result, calls = pc.run()
    assert result.returncode == 1 and pc.head(pc.opt) == pc.old
    assert ('uncommitted changes' if spoil == 'uncommitted' else 'on side, not main') in result.stdout
    assert not [c for c in calls if c.startswith(('megalodon', 'sudo'))], 'nothing is checked or restarted'


def test_a_user_schedule_run_from_your_own_checkout_is_restarted_without_sudo(pc):
    pc.schedule(pc.user_units, pc.mine, jobs=('persistence', 'tamper'))
    result, calls = pc.run()
    assert result.returncode == 0, result.stdout
    assert calls == ['megalodon tamper check', 'megalodon persistence check',
                     'megalodon schedule install --user --yes --only persistence --only tamper',
                     'megalodon persistence accept', 'megalodon tamper accept', 'installer install']
    assert 'your own scheduled checks run it' in result.stdout and pc.head(pc.opt) == pc.old, 'unused copies are left'


def test_a_schedule_run_from_an_installed_package_is_named_not_guessed(pc):
    pc.schedule(pc.system_units, None)
    result, calls = pc.run()
    assert result.returncode == 0 and 'run an installed package' in result.stdout and 'with pip' in result.stdout
    assert not [c for c in calls if c.startswith(('megalodon', 'sudo'))]


def test_the_desktop_app_is_reinstalled_only_when_asked_or_its_checkout_changed(pc):
    git('pull', '-q', '--ff-only', 'origin', 'main', cwd=pc.mine)
    result, calls = pc.run()
    assert calls == [] and 'was not reinstalled' in result.stdout
    result, calls = pc.run('--desktop')
    assert calls == ['installer install'] and result.returncode == 0
    result, calls = pc.run('--desktop', TEST_INSTALLER_EXIT=1)
    assert result.returncode == 1 and 'The previous app is kept.' in result.stdout


@pytest.mark.parametrize('spoil', ['uncommitted', 'branch'])
def test_the_desktop_app_is_never_reinstalled_from_work_on_github_s_commit(pc, spoil):
    """The installer copies the working tree: edits, or another branch at the same commit, would be installed as main."""
    git('pull', '-q', '--ff-only', 'origin', 'main', cwd=pc.mine)
    if spoil == 'uncommitted':
        (pc.mine / 'new.txt').write_text('edited\n')
    else:
        git('checkout', '-q', '-b', 'side', cwd=pc.mine)
    result, calls = pc.run('--desktop')
    assert result.returncode == 1 and calls == [] and 'not reinstalled' in result.stdout


def test_it_refuses_root_an_unknown_option_and_an_unreachable_github(pc):
    fake_id = pc.bin / 'id'
    fake_id.write_text('#!/bin/sh\necho 0\n')
    fake_id.chmod(0o755)
    result, _ = pc.run()
    assert result.returncode == 2 and 'not with sudo' in result.stderr
    fake_id.unlink()
    result, _ = pc.run('--nope')
    assert result.returncode == 2 and '--check' in result.stdout and 'update-megalodon.sh' in result.stdout
    pc.hub.rename(pc.tmp / 'gone.git')
    result, calls = pc.run()
    assert result.returncode == 1 and 'could not be reached' in result.stderr and calls == []


def test_each_copy_is_pulled_from_github_not_from_its_own_origin(pc, tmp_path):
    """Root's copy cloned from another (a stale mirror here; the user's checkout on a PC) still gets GitHub main."""
    mirror = tmp_path / 'mirror.git'
    git('clone', '-q', '--bare', str(pc.hub), str(mirror))
    git('update-ref', 'refs/heads/main', pc.old, cwd=mirror)
    git('remote', 'set-url', 'origin', str(mirror), cwd=pc.opt)
    pc.schedule(pc.system_units, pc.opt)
    result, _ = pc.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert pc.head(pc.opt) == pc.latest
    assert git('rev-parse', 'main', cwd=mirror) == pc.old, 'the mirror itself is not touched'
