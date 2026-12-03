"""Inert source/installed evidence comparisons; no model, service or install."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from xml.etree import ElementTree
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


parity = load('stage0_fixture_parity', ROOT / 'tools/stage0_fixture_parity.py')
receipt_fixtures = load('receipt_test_fixtures', ROOT / 'tests/test_stage0_ci_receipt.py')


class Stage0FixtureParityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.checkout = self.root / 'source'
        self.checkout.mkdir()
        self.production = {'__init__.py': b'__version__ = "0.0.0"\n', 'worker.py': b'# inert fixture\n'}
        for name, content in self.production.items():
            path = self.checkout / 'megalodon' / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(content)
        for name in parity.MODULES:
            path = self.checkout / name
            path.parent.mkdir(exist_ok=True)
            path.write_text('# synthetic test input\n')
        lock = self.checkout / 'constraints/test-linux-cp311.txt'
        lock.parent.mkdir()
        lock.write_bytes((ROOT / lock.relative_to(self.checkout)).read_bytes())
        self.git('init', '--quiet')
        self.commit_inputs()
        self.wheel = self.root / 'megalodon_defense-0.0.0-py3-none-any.whl'
        self.write_wheel()
        self.bundle = self.root / 'fixtures'
        self.manifest = parity.prepare(self.checkout, self.commit, self.tree, self.wheel, self.bundle)
        self.source_output, self.installed_output = self.root / 'source-output', self.root / 'installed-output'
        self.source_output.mkdir()
        self.installed_output.mkdir()
        fixture = receipt_fixtures.Stage0CIReceiptTests('test_valid_receipt_is_deterministic_and_grants_no_authority')
        fixture.setUp()
        self.binding, self.readiness, self.boundary = fixture.binding, fixture.readiness, fixture.boundary
        self.junit = fixture.tripwire_junit()
        suite = self.junit.find('testsuite')
        case = ElementTree.SubElement(suite, 'testcase', classname='tests.test_extra', name='ordinary_case')
        props = ElementTree.SubElement(case, 'properties')
        ElementTree.SubElement(props, 'property', name='measured', value='0')
        skipped = ElementTree.SubElement(suite, 'testcase', classname='tests.test_extra', name='known_skip')
        ElementTree.SubElement(skipped, 'skipped', message='synthetic unavailable case')
        self.write_lane(self.source_output, self.junit)
        installed_junit = deepcopy(self.junit)
        installed_junit.find('testsuite').set('timestamp', 'different observation time')
        installed_junit.find('.//testcase').set('time', '9.9')
        self.write_lane(self.installed_output, installed_junit)
        self.environment = {
            'runtime': self.manifest['runtime'], 'dependency_versions': parity.dependency_lock(self.bundle),
            'dependency_origins': 'inside_isolated_venv', 'system_site_packages': False,
            'user_site_enabled': False, 'project_install': 'local_wheel', 'project_version': '0.0.0',
        }
        self.origins = {'environment': self.environment, 'package': self.manifest['package'],
                        'modules': {'megalodon': '__init__.py', 'megalodon.worker': 'worker.py'}}
        self.write_origins()

    def git(self, *arguments):
        return subprocess.check_output(['git', '-c', 'core.hooksPath=/dev/null',
            '-c', 'commit.gpgsign=false', '-c', 'user.name=Fixture',
            '-c', 'user.email=fixture@example.invalid', '-C', str(self.checkout), *arguments],
            stderr=subprocess.DEVNULL,
            env={key: value for key, value in os.environ.items() if not key.startswith('GIT_')}).decode().strip()

    def commit_inputs(self):
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'Synthetic fixture inputs')
        self.commit, self.tree = self.git('rev-parse', 'HEAD'), self.git('rev-parse', 'HEAD^{tree}')

    def write_wheel(self):
        with zipfile.ZipFile(self.wheel, 'w') as archive:
            for name, content in self.production.items():
                archive.writestr('megalodon/' + name, content)

    def write_lane(self, directory, junit):
        for name, value in (('binding', self.binding), ('readiness', self.readiness), ('boundary', self.boundary)):
            (directory / parity.INPUT_NAMES[name]).write_bytes(parity.package.canonical(value) + b'\n')
        (directory / parity.INPUT_NAMES['junit']).write_bytes(ElementTree.tostring(junit))
        receipt, _ = parity.validated_receipt(directory, self.manifest['source'])
        (directory / 'stage0-ci-receipt.json').write_bytes(parity.package.canonical(receipt) + b'\n')

    def write_origins(self):
        for suffix, value in (('before', self.origins), ('after', {**self.origins, 'pytest_exit_code': 0})):
            (self.installed_output / f'installed-origin-{suffix}.json').write_text(json.dumps(value))

    def compare(self):
        return parity.compare(self.checkout, self.bundle, self.wheel, self.source_output, self.installed_output)

    def test_prepare_copies_exact_inputs_without_application_code(self):
        self.assertEqual(parity.verify_bundle(self.bundle), self.manifest)
        self.assertFalse((self.bundle / 'megalodon').exists())
        self.assertEqual(set(self.manifest['files']), set(parity.MODULES) | {'constraints/test-linux-cp311.txt'})
        for name in self.manifest['files']:
            self.assertEqual((self.checkout / name).read_bytes(), (self.bundle / name).read_bytes())

    def test_equivalent_receipts_allow_timing_changes_but_retain_both_hashes(self):
        result = self.compare()
        self.assertEqual(result['schema'], 'megalodon-stage0-fixture-parity-v3')
        self.assertEqual(result['status'], 'scoped_source_installed_equivalence')
        self.assertEqual(result['selection']['testcases']['passed'], len(parity.ci.REQUIRED_CASES) + 4)
        self.assertEqual(result['comparison']['v5_receipt_fields_except_junit_digest'], 'equal')
        self.assertEqual(result['selection']['testcases']['skipped'], 1)
        self.assertNotEqual(result['input_sha256']['source']['junit'], result['input_sha256']['installed']['junit'])
        self.assertEqual(result['individual_receipt_source_package_parity'], 'NOT_RUN')
        self.assertIsNone(result['tripwire_counts'])
        self.assertTrue(all(value is False for value in result['authority'].values()))
        self.assertTrue(all(value == 'NOT_RUN' for value in result['native_lanes'].values()))
        self.assertNotIn(str(self.root), json.dumps(result))

    def test_each_lane_requires_boundary_measurements_even_when_both_omit_them(self):
        root = deepcopy(self.junit)
        prop_name = parity.ci.BOUNDARY_TRIPWIRE_PROPERTY
        case = root.find(f".//testcase[@name='{parity.ci.READER_CASE[1]}']")
        properties = case.find('properties')
        properties.remove(properties.find(f"property[@name='{prop_name}']"))
        for lane in (self.source_output, self.installed_output):
            (lane / parity.INPUT_NAMES['junit']).write_bytes(ElementTree.tostring(root))
        with self.assertRaises(ValueError):
            self.compare()

    def test_different_guard_scope_counts_refuse_even_when_both_lanes_are_zero(self):
        changed = deepcopy(self.junit)
        prop = changed.find(f".//property[@name='{parity.ci.BOUNDARY_TRIPWIRE_PROPERTY}']")
        value = json.loads(prop.get('value'))
        value['guard_scopes'] += 1
        prop.set('value', json.dumps(value))
        self.write_lane(self.installed_output, changed)
        with self.assertRaises(ValueError):
            self.compare()

    def test_each_lane_requires_the_measured_support_matrix(self):
        for lane in (self.source_output, self.installed_output):
            for fault in ('missing', 'skipped', 'nonzero'):
                junit = deepcopy(self.junit)
                case = junit.find(f".//testcase[@name='{parity.ci.SUPPORT_MATRIX_CASE[1]}']")
                if fault == 'missing':
                    junit.find('testsuite').remove(case)
                elif fault == 'skipped':
                    ElementTree.SubElement(case, 'skipped')
                else:
                    prop = case.find('./properties/property')
                    value = json.loads(prop.get('value'))
                    value['entries']['start']['selected']['guarded_call_attempts'] = 1
                    prop.set('value', json.dumps(value))
                (lane / parity.INPUT_NAMES['junit']).write_bytes(ElementTree.tostring(junit))
                with self.subTest(lane=lane.name, fault=fault), self.assertRaises(ValueError):
                    self.compare()
                self.write_lane(lane, self.junit)

    def test_nonrequired_identity_property_and_skip_reason_mismatches_refuse(self):
        for fault in ('identity', 'property', 'skip_reason', 'missing'):
            junit = deepcopy(self.junit)
            ordinary = junit.find(".//testcase[@name='ordinary_case']")
            if fault == 'identity':
                ordinary.set('name', 'different_case')
            elif fault == 'property':
                ordinary.find('./properties/property').set('value', '1')
            elif fault == 'skip_reason':
                junit.find('.//skipped').set('message', 'different missing dependency')
            else:
                junit.find('testsuite').remove(ordinary)
            self.write_lane(self.installed_output, junit)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.compare()

    def test_verified_fixture_root_difference_preserves_skip_file_line_and_reason(self):
        source = deepcopy(self.junit)
        source.find('.//skipped').text = str(self.checkout / parity.MODULES[0]) + ':7: synthetic unavailable case'
        self.write_lane(self.source_output, source)
        installed = deepcopy(source)
        installed.find('.//skipped').text = str(self.bundle / parity.MODULES[0]) + ':7: synthetic unavailable case'
        self.write_lane(self.installed_output, installed)
        self.assertEqual(self.compare()['status'], 'scoped_source_installed_equivalence')
        for suffix in (parity.MODULES[1] + ':7: synthetic unavailable case',
                       parity.MODULES[0] + ':8: synthetic unavailable case',
                       parity.MODULES[0] + ':7: another reason',
                       '../outside.py:7: synthetic unavailable case'):
            changed = deepcopy(installed)
            changed.find('.//skipped').text = str(self.bundle) + '/' + suffix
            self.write_lane(self.installed_output, changed)
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                self.compare()

    def test_failed_or_duplicate_nonrequired_cases_cannot_compare_as_success(self):
        for fault in ('failure', 'error', 'duplicate'):
            junit = deepcopy(self.junit)
            ordinary = junit.find(".//testcase[@name='ordinary_case']")
            if fault == 'duplicate':
                junit.find('testsuite').append(deepcopy(ordinary))
            else:
                ElementTree.SubElement(ordinary, fault)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                parity.outcomes(ElementTree.tostring(junit))

    def test_forged_or_missing_receipt_and_changed_authority_refuse(self):
        path = self.installed_output / 'stage0-ci-receipt.json'
        original = path.read_bytes()
        for fault in ('missing', 'count', 'authority', 'source'):
            value = json.loads(original)
            if fault == 'missing':
                path.unlink()
            else:
                if fault == 'count':
                    value['junit_testcases']['passed'] += 1
                elif fault == 'authority':
                    value['authority']['release'] = True
                else:
                    value['commit'] = 'f' * 40
                path.write_text(json.dumps(value))
            with self.subTest(fault=fault), self.assertRaises((OSError, ValueError)):
                self.compare()
            path.write_bytes(original)

    def test_source_input_or_wheel_changes_refuse(self):
        for path in (self.checkout / parity.MODULES[0], self.wheel):
            before = path.read_bytes()
            path.write_bytes(before + b'changed')
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                self.compare()
            path.write_bytes(before)

    def test_bundle_missing_changed_extra_and_symlinked_files_refuse(self):
        path = self.bundle / parity.MODULES[0]
        before = path.read_bytes()
        for fault in ('missing', 'changed', 'extra', 'symlink'):
            if fault == 'missing':
                path.unlink()
            elif fault == 'changed':
                path.write_bytes(b'changed')
            elif fault == 'extra':
                (self.bundle / 'extra.py').write_bytes(b'extra')
            else:
                path.unlink()
                path.symlink_to(self.checkout / parity.MODULES[0])
            with self.subTest(fault=fault), self.assertRaises((OSError, ValueError)):
                parity.verify_bundle(self.bundle)
            if path.is_symlink():
                path.unlink()
            path.write_bytes(before)
            (self.bundle / 'extra.py').unlink(missing_ok=True)

    def test_manifest_paths_and_declared_import_shadows_refuse(self):
        for name in ('../outside', '/absolute', 'tests//alias.py', 'tools/megalodon.py', 'sitecustomize.py'):
            value = deepcopy(self.manifest)
            if name in ('tools/megalodon.py', 'sitecustomize.py'):
                path = self.bundle / name
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b'# forbidden import shadow\n')
                value['files'][name] = parity.file_record(path)
            else:
                value['files'][name] = next(iter(value['files'].values()))
            (self.bundle / parity.MANIFEST).write_text(json.dumps(value))
            with self.subTest(name=name), self.assertRaises(ValueError):
                parity.verify_bundle(self.bundle)
            if name in ('tools/megalodon.py', 'sitecustomize.py'):
                path.unlink()
        (self.bundle / parity.MANIFEST).write_text(json.dumps(self.manifest))

    def test_ignored_application_files_cannot_inherit_source_identity(self):
        (self.checkout / '.gitignore').write_text('megalodon/extra.py\n')
        self.commit_inputs()
        self.production['extra.py'] = b'# untracked application code\n'
        (self.checkout / 'megalodon/extra.py').write_bytes(self.production['extra.py'])
        self.write_wheel()
        destination = self.root / 'refused'
        with self.assertRaises(ValueError):
            parity.prepare(self.checkout, self.commit, self.tree, self.wheel, destination)
        self.assertFalse(destination.exists())

    def test_dirty_checkout_or_existing_destination_refuses_before_copy(self):
        with self.assertRaises(ValueError):
            parity.prepare(self.checkout, self.commit, self.tree, self.wheel, self.bundle)
        (self.checkout / parity.MODULES[0]).write_text('# changed\n')
        destination = self.root / 'refused'
        with self.assertRaises(ValueError):
            parity.prepare(self.checkout, self.commit, self.tree, self.wheel, destination)
        self.assertFalse(destination.exists())

    def test_missing_escaped_or_nonzero_origin_evidence_refuses(self):
        path = self.installed_output / 'installed-origin-after.json'
        original = path.read_bytes()
        for fault in ('empty_modules', 'escaped', 'wrong_dependency', 'system_site', 'editable', 'failed', 'boolean'):
            value = json.loads(original)
            if fault == 'empty_modules':
                value['modules'] = {}
            elif fault == 'escaped':
                value['modules']['megalodon.worker'] = '../source/worker.py'
            elif fault == 'wrong_dependency':
                value['environment']['dependency_versions']['pytest'] = 'unlocked'
            elif fault == 'system_site':
                value['environment']['system_site_packages'] = True
            elif fault == 'editable':
                value['environment']['project_install'] = 'editable_source'
            else:
                value['pytest_exit_code'] = 1 if fault == 'failed' else False
            path.write_text(json.dumps(value))
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.compare()
        path.write_bytes(original)

    def test_installed_environment_requires_locked_in_venv_distributions(self):
        prefix = self.root / 'venv'
        prefix.mkdir()
        (prefix / 'pyvenv.cfg').write_text('include-system-site-packages = false\n')
        expected = parity.dependency_lock(self.bundle)
        direct = {'archive_info': {'hashes': {'sha256': self.manifest['wheel_sha256']}}}
        def distributions():
            return [SimpleNamespace(metadata={'Name': name}, version=version,
                    locate_file=lambda _: prefix / 'lib', read_text=lambda _: json.dumps(direct))
                    for name, version in {**expected, 'megalodon-defense': '0.0.0'}.items()]
        fake_sys = SimpleNamespace(prefix=str(prefix), base_prefix='/synthetic/base', platform='linux',
            flags=SimpleNamespace(isolated=1, optimize=0), dont_write_bytecode=True,
            version_info=(3, 11, 99), implementation=SimpleNamespace(name='cpython'))
        with patch.object(parity, 'sys', fake_sys), patch.object(parity.site, 'ENABLE_USER_SITE', False), \
                patch.object(parity.os, 'geteuid', return_value=1000), \
                patch.object(parity.metadata, 'distributions', side_effect=distributions):
            self.assertEqual(parity.installed_environment(self.bundle, self.manifest['wheel_sha256'])['dependency_versions'], expected)
            for fault in ('editable', 'wrong_wheel', 'system_site', 'missing', 'external'):
                direct.clear()
                direct.update({'archive_info': {'hashes': {'sha256': self.manifest['wheel_sha256']}}})
                (prefix / 'pyvenv.cfg').write_text('include-system-site-packages = false\n')
                records = distributions()
                if fault == 'editable':
                    direct['dir_info'] = {'editable': True}
                elif fault == 'wrong_wheel':
                    direct['archive_info']['hashes']['sha256'] = '0' * 64
                elif fault == 'system_site':
                    (prefix / 'pyvenv.cfg').write_text('include-system-site-packages = true\n')
                elif fault == 'missing':
                    records.pop(0)
                else:
                    records[0].locate_file = lambda _: self.root / 'outside'
                with self.subTest(fault=fault), patch.object(parity.metadata, 'distributions', return_value=records), \
                        self.assertRaises(ValueError):
                    parity.installed_environment(self.bundle, self.manifest['wheel_sha256'])

    def test_cli_failure_is_fixed_and_path_free(self):
        arguments = ['prepare', '--checkout', str(self.checkout), '--commit', self.commit,
                     '--tree', self.tree, '--wheel', str(self.wheel), '--destination', str(self.root / 'new')]
        with patch.object(parity, 'prepare', side_effect=ValueError('private path')), \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(parity.main(arguments), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), parity.DENIAL + '\n')


class Stage0FixtureParityWorkflowTests(unittest.TestCase):
    def test_both_lanes_select_the_same_modules(self):
        raw = (ROOT / '.github/workflows/qwen-zero-effect.yml').read_text()
        source_modules = re.findall(r'^\s+(tests/\S+\.py)(?:\s*\\)?$', raw, re.M)
        self.assertEqual(source_modules, list(parity.MODULES))

    def test_installed_lane_has_isolated_locked_setup_and_required_comparison(self):
        raw = (ROOT / '.github/workflows/qwen-zero-effect.yml').read_text()
        setup = raw.split('      - name: Prepare the same fixtures with an isolated installed wheel\n')[1]
        setup, execution = setup.split('      - name: Run installed fixtures and compare both receipts\n')
        execution, retention = execution.split('      - name: Upload bounded exact-head evidence\n')
        for required in ('--without-pip', '--no-build-isolation', '--no-index', '--require-hashes',
                         '--find-links "$RUNNER_TEMP/qwen-zero-effect-wheelhouse"',
                         '-r constraints/test-linux-cp311.txt', '--no-compile',
                         '--python "$RUNNER_TEMP/stage0-fixture-installed/bin/python"',
                         'test ! -e "$RUNNER_TEMP/stage0-fixture-installed"',
                         'tools/stage0_fixture_parity.py prepare'):
            self.assertIn(required, setup)
        for required in ('set -euo pipefail', 'cd "$RUNNER_TEMP/stage0-fixture-inputs"',
                         '"$RUNNER_TEMP/stage0-fixture-installed/bin/python" -I -B',
                         'run-installed --bundle', 'tools/stage0_fixture_parity.py compare',
                         '--source-output "$RUNNER_TEMP"',
                         '--installed-output "$RUNNER_TEMP/stage0-installed-evidence"',
                         '| tee "$RUNNER_TEMP/stage0-fixture-parity.json"'):
            self.assertIn(required, execution)
        for required in ('if: ${{ always() }}', 'stage0-fixture-inputs/stage0-fixture-inputs.json',
                         'stage0-installed-evidence/', 'stage0-installed-tests.log', 'stage0-fixture-parity.json'):
            self.assertIn(required, retention)
        for prohibited in ('--system-site-packages', '--editable', 'sudo ', 'curl ', 'wget '):
            self.assertNotIn(prohibited, setup + execution)


if __name__ == '__main__':
    unittest.main(verbosity=2)
