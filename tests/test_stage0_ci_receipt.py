"""Synthetic CI input validation; no provider, native tool or install runs."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('stage0_ci_receipt', ROOT / 'tools/stage0_ci_receipt.py')
receipt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(receipt)


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


def inputs():
    binding = {'status': 'validated', 'binding': json.loads(
        (ROOT / 'config/model-bindings/qwen.unbound.json').read_text())}
    readiness = {
        'state': 'UNBOUND', 'binding_status': 'UNBOUND',
        'tools_used_or_authorized': False,
        'gate_failures': ['OWNER_MODEL_BINDING_NOT_RECORDED'],
        'authority': {key: False for key in (
            'contacts_provider', 'starts_provider', 'pulls_model', 'changes_host',
            'attests_loaded_bytes', 'accepts_model', 'grants_detector_authority',
            'grants_action_authority', 'authorizes_release', 'authorizes_deployment')},
    }
    boundary = {'schema': 'megalodon-execution-boundary-v1', 'mode': 'stage0_offline',
                'effectful_entries_denied': True, 'denial_code': 'STAGE0_OFFLINE_EFFECT_DENIED',
                'scope': 'application_entry_fences_and_kernel_syscall_filter', 'acceptance_authority': False,
                'os_confinement': dict(receipt.CONFINEMENT)}
    root = ElementTree.Element('testsuites')
    suite = ElementTree.SubElement(root, 'testsuite')
    for cls, name in sorted(receipt.REQUIRED_CASES):
        ElementTree.SubElement(suite, 'testcase', classname=cls, name=name)
    return binding, readiness, boundary, ElementTree.tostring(root)


class Stage0CIReceiptTests(unittest.TestCase):
    def setUp(self):
        self.binding, self.readiness, self.boundary, self.junit = inputs()

    def build(self, **changes):
        values = dict(commit='a' * 40, tree='b' * 40,
                      binding_raw=encode(self.binding), readiness_raw=encode(self.readiness),
                      boundary_raw=encode(self.boundary), junit_raw=self.junit)
        values.update(changes)
        return receipt.build_receipt(**values)

    def test_valid_receipt_is_deterministic_and_grants_no_authority(self):
        value = self.build()
        self.assertEqual(value, self.build())
        self.assertEqual(value['junit_testcases']['passed'], len(receipt.REQUIRED_CASES))
        self.assertEqual(value['binding_state'], 'UNBOUND')
        self.assertEqual(value['os_confinement'], 'seccomp_applied')
        self.assertTrue(all(v is False for v in value['authority'].values()))
        self.assertIsNone(value['tripwire_counts'])
        self.assertEqual(value['source_package_parity'], 'NOT_RUN')
        self.assertTrue(all(v == 'NOT_RUN' for v in value['native_lanes'].values()))
        self.assertEqual(value['schema'], 'megalodon-stage0-ci-receipt-v1')
        self.assertNotIn('reader_fixture_probe', value)

    def measured_junit(self):
        root = ElementTree.fromstring(self.junit)
        cls, name = receipt.READER_CASE
        case = ElementTree.SubElement(root.find('testsuite'), 'testcase', classname=cls, name=name)
        properties = ElementTree.SubElement(case, 'properties')
        probe = {
            'readers': {reader: {'input_sha256': 'c' * 64, 'guarded_call_attempts': 0}
                        for reader in ('tshark', 'zeek', 'suricata')},
            'control_guarded_call_attempts': 1,
        }
        prop = ElementTree.SubElement(properties, 'property', name=receipt.READER_PROPERTY,
                                     value=encode(probe).decode())
        return root, case, prop, probe

    def test_measured_probe_retains_scoped_observations_only(self):
        root, _, _, probe = self.measured_junit()
        value = self.build(junit_raw=ElementTree.tostring(root), require_reader_probe=True)
        self.assertEqual(value['schema'], 'megalodon-stage0-ci-receipt-v2')
        self.assertEqual(value['reader_fixture_probe'], probe)
        self.assertIsNone(value['tripwire_counts'])
        self.assertTrue(all(v == 'NOT_RUN' for v in value['native_lanes'].values()))
        self.assertTrue(all(v is False for v in value['authority'].values()))

    def support_junit(self):
        root, _, _, reader_probe = self.measured_junit()
        cls, name = receipt.SUPPORT_ROUTE_CASE
        case = ElementTree.SubElement(root.find('testsuite'), 'testcase', classname=cls, name=name)
        properties = ElementTree.SubElement(case, 'properties')
        support_probe = {
            'path': '/api/support-config', 'http_status': 403, 'denial_code': receipt.STAGE0_DENIAL,
            'preflight_calls': 0, 'guarded_call_attempts': 0,
        }
        prop = ElementTree.SubElement(properties, 'property', name=receipt.SUPPORT_ROUTE_PROPERTY,
                                     value=encode(support_probe).decode())
        return root, prop, support_probe, reader_probe

    def test_v3_receipt_requires_both_probes_and_keeps_authority_closed(self):
        root, _, support_probe, reader_probe = self.support_junit()
        value = self.build(junit_raw=ElementTree.tostring(root), require_support_route_probe=True)
        self.assertEqual(value['schema'], 'megalodon-stage0-ci-receipt-v3')
        self.assertEqual(value['reader_fixture_probe'], reader_probe)
        self.assertEqual(value['support_route_probe'], support_probe)
        self.assertIsNone(value['tripwire_counts'])
        self.assertTrue(all(v is False for v in value['authority'].values()))
        missing_support, *_ = self.measured_junit()
        with self.assertRaises(ValueError):
            self.build(junit_raw=ElementTree.tostring(missing_support), require_support_route_probe=True)
        suite = root.find('testsuite')
        suite.remove(suite.find(f"testcase[@name='{receipt.READER_CASE[1]}']"))
        with self.assertRaises(ValueError):
            self.build(junit_raw=ElementTree.tostring(root), require_support_route_probe=True)

    def matrix_junit(self):
        root, *_ = self.support_junit()
        cls, name = receipt.SUPPORT_MATRIX_CASE
        case = ElementTree.SubElement(root.find('testsuite'), 'testcase', classname=cls, name=name)
        properties = ElementTree.SubElement(case, 'properties')
        invocations = len(receipt.SUPPORT_ACTIONS) + len(receipt.SUPPORT_ADVERSARIAL_INPUTS)
        probe = {
            'scope': 'support_manager_action_entries', 'actions': list(receipt.SUPPORT_ACTIONS),
            'adversarial_inputs': list(receipt.SUPPORT_ADVERSARIAL_INPUTS),
            'denial_code': receipt.STAGE0_DENIAL, 'control_guarded_call_attempts': 1,
            'entries': {entry: {mode: {'invocations': invocations, 'denials': invocations, 'guarded_call_attempts': 0}
                               for mode in ('selected', 'unavailable', 'missing')}
                        for entry in ('start', '_work')},
        }
        prop = ElementTree.SubElement(properties, 'property', name=receipt.SUPPORT_MATRIX_PROPERTY,
                                     value=encode(probe).decode())
        return root, case, prop, probe

    def tripwire_junit(self):
        root, *_ = self.matrix_junit()
        for cls, name in sorted(receipt.BOUNDARY_TRIPWIRE_CASES):
            case = root.find(f".//testcase[@name='{name}']")
            assert case is not None
            properties = case.find('properties')
            if properties is None:
                properties = ElementTree.SubElement(case, 'properties')
            control = int((cls, name) in receipt.BOUNDARY_CONTROL_CASES)
            probe = {'scope': receipt.BOUNDARY_SCOPE, 'guard_scopes': 3,
                     'guarded_call_attempts': dict.fromkeys(sorted(receipt.BOUNDARY_GUARDS), 0),
                     'control_scopes': control, 'control_call_attempts': {'os.write': 1} if control else {}}
            ElementTree.SubElement(properties, 'property', name=receipt.BOUNDARY_TRIPWIRE_PROPERTY,
                                   value=encode(probe).decode())
        return root

    def test_boundary_counts_keep_intentional_controls_and_global_holds_separate(self):
        value = self.build(junit_raw=ElementTree.tostring(self.tripwire_junit()),
                           require_boundary_tripwires=True)
        self.assertEqual(value['schema'], 'megalodon-stage0-ci-receipt-v5')
        probe = value['boundary_tripwire_probe']
        self.assertEqual(probe['guard_scopes'], 3 * len(receipt.BOUNDARY_TRIPWIRE_CASES))
        self.assertEqual(probe['guarded_call_attempts'], dict.fromkeys(receipt.BOUNDARY_GUARDS, 0))
        self.assertEqual(probe['control_scopes'], 2)
        self.assertEqual(probe['control_call_attempts'], {'os.write': 2})
        self.assertEqual(len(probe['cases']), len(receipt.BOUNDARY_TRIPWIRE_CASES))
        self.assertIsNone(value['tripwire_counts'])
        self.assertEqual(value['source_package_parity'], 'NOT_RUN')
        self.assertTrue(all(v is False for v in value['authority'].values()))
        self.assertTrue(all(v == 'NOT_RUN' for v in value['native_lanes'].values()))
        self.assertEqual(value['independent_review'], 'NOT_RECORDED')
        self.assertEqual(value['owner_acceptance'], 'NOT_RECORDED')

    def test_each_boundary_measurement_is_required_and_unambiguous(self):
        for _, name in sorted(receipt.BOUNDARY_TRIPWIRE_CASES):
            for fault in ('missing', 'skipped', 'duplicate_case', 'duplicate_property'):
                root = self.tripwire_junit()
                case = root.find(f".//testcase[@name='{name}']")
                props = case.find('properties')
                prop = props.find(f"property[@name='{receipt.BOUNDARY_TRIPWIRE_PROPERTY}']")
                if fault == 'missing':
                    props.remove(prop)
                elif fault == 'skipped':
                    ElementTree.SubElement(case, 'skipped')
                elif fault == 'duplicate_case':
                    root.find('testsuite').append(deepcopy(case))
                else:
                    props.append(deepcopy(prop))
                with self.subTest(case=name, fault=fault), self.assertRaises(ValueError):
                    self.build(junit_raw=ElementTree.tostring(root), require_boundary_tripwires=True)

    def test_boundary_measurements_reject_partial_nonzero_or_relabelled_counts(self):
        for fault in ('no_scopes', 'boolean_scopes', 'huge_scopes', 'missing_guard', 'extra_guard',
                      'nonzero', 'boolean_zero', 'float_zero', 'control_missing', 'control_wrong_api',
                      'control_boolean', 'extra_control', 'extra_field', 'wrong_scope', 'duplicate_key'):
            root = self.tripwire_junit()
            case = root.find(f".//testcase[@name='{receipt.READER_CASE[1]}']")
            prop = case.find(f"./properties/property[@name='{receipt.BOUNDARY_TRIPWIRE_PROPERTY}']")
            probe = json.loads(prop.get('value'))
            if fault in ('no_scopes', 'boolean_scopes', 'huge_scopes'):
                probe['guard_scopes'] = {'no_scopes': 0, 'boolean_scopes': True, 'huge_scopes': 10001}[fault]
            elif fault == 'missing_guard':
                del probe['guarded_call_attempts']['os.write']
            elif fault == 'extra_guard':
                probe['guarded_call_attempts']['unmeasured.api'] = 0
            elif fault in ('nonzero', 'boolean_zero', 'float_zero'):
                probe['guarded_call_attempts']['os.write'] = {'nonzero': 1, 'boolean_zero': False,
                                                            'float_zero': 0.0}[fault]
            elif fault == 'control_missing':
                probe['control_call_attempts'] = {}
            elif fault == 'control_wrong_api':
                probe['control_call_attempts'] = {'os.open': 1}
            elif fault == 'control_boolean':
                probe['control_call_attempts']['os.write'] = True
            elif fault == 'extra_control':
                probe['control_scopes'] = 2
            elif fault == 'extra_field':
                probe['accepted'] = True
            elif fault == 'wrong_scope':
                probe['scope'] = 'whole_program'
            raw = encode(probe).decode()
            if fault == 'duplicate_key':
                raw = raw[:-1] + ',"guard_scopes":3}'
            prop.set('value', raw)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(root), require_boundary_tripwires=True)

    def test_boundary_cli_refuses_old_or_failed_evidence_with_finite_output(self):
        root = self.tripwire_junit()
        with tempfile.TemporaryDirectory() as directory:
            argv = ['--commit', 'a' * 40, '--tree', 'b' * 40, '--require-boundary-tripwires']
            for key, raw in zip(('binding', 'readiness', 'boundary', 'junit'),
                                (encode(self.binding), encode(self.readiness), encode(self.boundary),
                                 ElementTree.tostring(root)), strict=True):
                path = Path(directory) / key
                path.write_bytes(raw)
                argv += ['--' + key, str(path)]
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(receipt.main(argv), 0)
            self.assertEqual(json.loads(out.getvalue())['schema'], 'megalodon-stage0-ci-receipt-v5')
            old, *_ = self.matrix_junit()
            (Path(directory) / 'junit').write_bytes(ElementTree.tostring(old))
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(receipt.main(argv), 2)
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), receipt.DENIAL + '\n')

    def test_v4_requires_measured_matrix_and_keeps_global_holds(self):
        root, _, _, probe = self.matrix_junit()
        value = self.build(junit_raw=ElementTree.tostring(root), require_support_matrix_probe=True)
        self.assertEqual(value['schema'], 'megalodon-stage0-ci-receipt-v4')
        self.assertEqual(value['support_action_matrix_probe'], probe)
        self.assertEqual(len(probe['actions']), 46)
        self.assertEqual(sum(row['denials'] for modes in probe['entries'].values()
                             for row in modes.values()), 306)
        self.assertEqual(len(value['required_cases']), len(receipt.REQUIRED_CASES) + 1)
        self.assertIn('reader_fixture_probe', value)
        self.assertIn('support_route_probe', value)
        self.assertIsNone(value['tripwire_counts'])
        self.assertEqual(value['source_package_parity'], 'NOT_RUN')
        self.assertTrue(all(v is False for v in value['authority'].values()))
        self.assertTrue(all(v == 'NOT_RUN' for v in value['native_lanes'].values()))
        for identity in (receipt.READER_CASE, receipt.SUPPORT_ROUTE_CASE):
            missing = deepcopy(root)
            suite = missing.find('testsuite')
            suite.remove(suite.find(f"testcase[@name='{identity[1]}']"))
            with self.subTest(missing=identity), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(missing), require_support_matrix_probe=True)

    def test_matrix_evidence_cannot_be_missing_skipped_or_ambiguous(self):
        for fault in ('missing_case', 'skipped', 'wrong_class', 'no_property',
                      'duplicate_case', 'duplicate_property', 'wrong_property'):
            root, case, prop, _ = self.matrix_junit()
            if fault == 'missing_case':
                root.find('testsuite').remove(case)
            elif fault == 'skipped':
                ElementTree.SubElement(case, 'skipped')
            elif fault == 'wrong_class':
                case.set('classname', 'other.test_stage0_boundary')
            elif fault == 'no_property':
                case.find('properties').remove(prop)
            elif fault == 'duplicate_case':
                root.find('testsuite').append(deepcopy(case))
            elif fault == 'duplicate_property':
                case.find('properties').append(deepcopy(prop))
            else:
                prop.set('name', 'unrelated_probe')
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, '^' + receipt.DENIAL + '$'):
                self.build(junit_raw=ElementTree.tostring(root), require_support_matrix_probe=True)

    def test_matrix_inventory_and_control_cannot_be_partial_or_relabelled(self):
        for field, bad in (
            ('actions', list(receipt.SUPPORT_ACTIONS[:-1])),
            ('actions', [*receipt.SUPPORT_ACTIONS, receipt.SUPPORT_ACTIONS[0]]),
            ('actions', list(reversed(receipt.SUPPORT_ACTIONS))),
            ('adversarial_inputs', list(receipt.SUPPORT_ADVERSARIAL_INPUTS[:-1])),
            ('adversarial_inputs', ['unmeasured']), ('scope', 'complete_application'),
            ('denial_code', 'unclassified'), ('control_guarded_call_attempts', 0),
            ('control_guarded_call_attempts', True), ('control_guarded_call_attempts', 1.0),
            ('entries', {}), ('entries', []), ('extra', True),
        ):
            root, _, prop, probe = self.matrix_junit()
            probe[field] = bad
            prop.set('value', encode(probe).decode())
            with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(root), require_support_matrix_probe=True)

    def test_each_matrix_mode_requires_all_denials_and_integer_zero_attempts(self):
        for entry in ('start', '_work'):
            for mode in ('selected', 'unavailable', 'missing'):
                for fault in ('missing', 'non_object', 'extra', 'invocations', 'denials',
                              'guarded_call_attempts', 'boolean_zero', 'float_zero'):
                    root, _, prop, probe = self.matrix_junit()
                    rows = probe['entries'][entry]
                    if fault == 'missing':
                        del rows[mode]
                    elif fault == 'non_object':
                        rows[mode] = None
                    elif fault == 'boolean_zero':
                        rows[mode]['guarded_call_attempts'] = False
                    elif fault == 'float_zero':
                        rows[mode]['guarded_call_attempts'] = 0.0
                    else:
                        rows[mode][fault] = 1
                    prop.set('value', encode(probe).decode())
                    with self.subTest(entry=entry, mode=mode, fault=fault), self.assertRaises(ValueError):
                        self.build(junit_raw=ElementTree.tostring(root), require_support_matrix_probe=True)

    def test_matrix_cli_retains_finite_denial_and_historical_modes(self):
        root, _, prop, probe = self.matrix_junit()
        with tempfile.TemporaryDirectory() as directory:
            argv = ['--commit', 'a' * 40, '--tree', 'b' * 40, '--require-support-matrix-probe']
            for key, raw in zip(('binding', 'readiness', 'boundary', 'junit'),
                                (encode(self.binding), encode(self.readiness), encode(self.boundary),
                                 ElementTree.tostring(root)), strict=True):
                path = Path(directory) / key
                path.write_bytes(raw)
                argv += ['--' + key, str(path)]
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(receipt.main(argv), 0)
            self.assertEqual(json.loads(out.getvalue())['schema'], 'megalodon-stage0-ci-receipt-v4')
            probe['entries']['_work']['missing']['guarded_call_attempts'] = 1
            prop.set('value', encode(probe).decode())
            (Path(directory) / 'junit').write_bytes(ElementTree.tostring(root))
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(receipt.main(argv), 2)
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), receipt.DENIAL + '\n')
        old, *_ = self.support_junit()
        value = self.build(junit_raw=ElementTree.tostring(old), require_support_route_probe=True)
        self.assertEqual(value['schema'], 'megalodon-stage0-ci-receipt-v3')
        self.assertNotIn('support_action_matrix_probe', value)

    def test_support_route_probe_refuses_incorrect_denials_or_counts(self):
        for field, value in (
            ('path', '/api/other'), ('http_status', 401), ('http_status', 403.0),
            ('denial_code', 'unclassified'), ('preflight_calls', 1),
            ('guarded_call_attempts', False), ('guarded_call_attempts', 1), ('extra', True),
        ):
            root, prop, probe, _ = self.support_junit()
            probe[field] = value
            prop.set('value', encode(probe).decode())
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(root), require_support_route_probe=True)

    def test_measured_probe_refuses_missing_skipped_or_ambiguous_evidence(self):
        with self.assertRaises(ValueError):
            self.build(require_reader_probe=True)
        for fault in ('skipped', 'other_class', 'no_property', 'duplicate_case', 'duplicate_property'):
            root, case, prop, _ = self.measured_junit()
            if fault == 'skipped':
                ElementTree.SubElement(case, 'skipped')
            elif fault == 'other_class':
                case.set('classname', 'other.test_stage0_boundary')
            elif fault == 'no_property':
                case.find('properties').remove(prop)
            elif fault == 'duplicate_case':
                root.find('testsuite').append(deepcopy(case))
            else:
                case.find('properties').append(deepcopy(prop))
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(root), require_reader_probe=True)

    def test_measured_probe_refuses_unbound_digests_and_counts(self):
        for field, bad in (
            ('input_sha256', 'C' * 64), ('input_sha256', 'c' * 63),
            ('guarded_call_attempts', False), ('guarded_call_attempts', 1),
            ('control_guarded_call_attempts', True), ('control_guarded_call_attempts', 0),
            ('readers', {}), ('extra', 'not projected'),
        ):
            root, _, prop, probe = self.measured_junit()
            if field in ('input_sha256', 'guarded_call_attempts'):
                probe['readers']['tshark'][field] = bad
            else:
                probe[field] = bad
            prop.set('value', encode(probe).decode())
            with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(root), require_reader_probe=True)

    def test_identity_must_be_exact_canonical_git_sha(self):
        for value in ('', 'a' * 39, 'A' * 40, 'private/path', None):
            for field in ('commit', 'tree'):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.build(**{field: value})

    def test_bound_models_or_non_boolean_authority_are_refused(self):
        damaged = deepcopy(self.binding)
        damaged['binding']['status'] = 'BOUND'
        with self.assertRaises(ValueError):
            self.build(binding_raw=encode(damaged))
        for invalid in (True, None, 0, 'false'):
            damaged = deepcopy(self.readiness)
            damaged['authority']['changes_host'] = invalid
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                self.build(readiness_raw=encode(damaged))
        damaged = deepcopy(self.readiness)
        damaged['authority'] = {}
        with self.assertRaises(ValueError):
            self.build(readiness_raw=encode(damaged))

    def test_wrong_boundary_or_missing_holds_are_refused(self):
        for key, invalid in (('mode', 'installed_runtime'), ('acceptance_authority', 0),
                             ('effectful_entries_denied', 1), ('denial_code', 'OTHER'),
                             ('scope', 'application_entry_fences_not_os_containment'),
                             ('os_confinement', {'mechanism': 'seccomp', 'state': 'not_applied'}),
                             ('os_confinement', {**receipt.CONFINEMENT, 'state': 'failed'}),
                             ('os_confinement', {**receipt.CONFINEMENT, 'denies': ['network']})):
            damaged = {**self.boundary, key: invalid}
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.build(boundary_raw=encode(damaged))
        damaged = {**self.readiness, 'gate_failures': []}
        with self.assertRaises(ValueError):
            self.build(readiness_raw=encode(damaged))

    def test_missing_skipped_failed_or_error_required_case_refuses(self):
        for outcome in ('missing', 'skipped', 'failure', 'error'):
            root = ElementTree.fromstring(self.junit)
            case = root.find('.//testcase')
            if outcome == 'missing':
                root.find('testsuite').remove(case)
            else:
                ElementTree.SubElement(case, outcome)
            with self.subTest(outcome=outcome), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(root))

    def test_required_cases_reject_wrong_module_and_duplicate_results(self):
        for fault in ('wrong_module', 'duplicate_pass', 'pass_and_skip'):
            root = ElementTree.fromstring(self.junit)
            suite = root.find('testsuite')
            case = suite.find('testcase')
            if fault == 'wrong_module':
                case.set('classname', 'unrelated.' + case.get('classname').rsplit('.', 1)[-1])
            else:
                duplicate = deepcopy(case)
                if fault == 'pass_and_skip':
                    ElementTree.SubElement(duplicate, 'skipped')
                suite.append(duplicate)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(root))

    def test_storage_boundary_proofs_cannot_be_missing_or_skipped(self):
        for name in ('test_database_migration_refuses_before_preflight',
                     'test_database_migration_admission_prevents_late_stage0_selection',
                     'test_database_migration_denial_preserves_legacy_bytes_and_backup_absence',
                     'test_writable_storage_constructors_refuse_before_preflight',
                     'test_writable_storage_admission_prevents_late_stage0_selection',
                     'test_retained_storage_writer_entries_refuse_before_preflight',
                     'test_retained_store_write_refuses_after_late_selection',
                     'test_retained_receipt_append_refuses_after_late_selection',
                     'test_managed_storage_entries_refuse_before_preflight',
                     'test_storage_close_refuses_before_preflight',
                     'test_retained_sqlite_close_denial_preserves_bytes',
                     'test_managed_close_denial_preserves_catalog_and_segments',
                     'test_managed_checkpoint_write_denies_and_read_remains_available',
                     'test_managed_storage_start_refuses_after_late_selection',
                     'test_managed_storage_workers_return_before_denied_state_access',
                     'test_managed_storage_maintenance_rechecks_after_wait',
                     'test_managed_storage_compaction_stops_on_denial'):
            for outcome in ('missing', 'skipped'):
                root = ElementTree.fromstring(self.junit)
                suite = root.find('testsuite')
                case = next((c for c in suite.findall('testcase') if
                             c.get('classname') == 'tests.test_stage0_boundary' and
                             c.get('name') == name), None)
                if case is not None:
                    if outcome == 'missing':
                        suite.remove(case)
                    else:
                        ElementTree.SubElement(case, 'skipped')
                with self.subTest(name=name, outcome=outcome), self.assertRaises(ValueError):
                    self.build(junit_raw=ElementTree.tostring(root))

    def test_inventory_and_collector_proofs_cannot_be_missing_or_skipped(self):
        for name in ('test_direct_model_inventory_refuses_before_connection_or_retry',
                     'test_direct_model_inventory_admission_prevents_late_selection',
                     'test_model_inventory_retry_rechecks_admission_after_wait',
                     'test_retained_collector_configuration_refuses_before_preflight',
                     'test_retained_collector_configuration_denial_preserves_settings_and_callback'):
            for outcome in ('missing', 'skipped'):
                root = ElementTree.fromstring(self.junit)
                suite = root.find('testsuite')
                case = next((c for c in suite.findall('testcase') if
                             c.get('classname') == 'tests.test_stage0_boundary' and
                             c.get('name') == name), None)
                if case is not None:
                    if outcome == 'missing':
                        suite.remove(case)
                    else:
                        ElementTree.SubElement(case, 'skipped')
                with self.subTest(name=name, outcome=outcome), self.assertRaises(ValueError):
                    self.build(junit_raw=ElementTree.tostring(root))

    def test_direct_support_proofs_cannot_be_missing_or_skipped(self):
        for name in ('test_direct_support_construction_refuses_before_locks_or_tokens',
                     'test_direct_support_entries_refuse_before_retained_state',
                     'test_direct_support_preflight_failure_marks_admission',
                     'test_direct_support_dispatch_preserves_defaults_and_cached_refusal',
                     'test_direct_support_rechecks_after_preflight',
                     'test_support_start_worker_refuses_before_state_or_completion',
                     'test_support_start_worker_rechecks_between_phases',
                     'test_support_start_worker_preserves_ordinary_completion',
                     'test_support_terminal_rechecks_before_transport_fallback_or_post'):
            for outcome in ('missing', 'skipped'):
                root = ElementTree.fromstring(self.junit)
                suite = root.find('testsuite')
                case = next(c for c in suite.findall('testcase') if c.get('name') == name)
                if outcome == 'missing':
                    suite.remove(case)
                else:
                    ElementTree.SubElement(case, 'skipped')
                with self.subTest(case=name, outcome=outcome), self.assertRaises(ValueError):
                    self.build(junit_raw=ElementTree.tostring(root))

    def test_support_sensor_proofs_cannot_be_missing_or_skipped(self):
        for name in ('test_support_sensor_start_refuses_before_preflight',
                     'test_support_sensor_start_marks_admission_before_validation',
                     'test_support_sensor_start_preserves_admitted_dispatch_and_cached_denial',
                     'test_support_sensor_workers_refuse_before_state_or_preflight',
                     'test_support_sensor_zeek_rechecks_after_capture_before_decoder',
                     'test_support_sensor_workers_recheck_after_wait'):
            for outcome in ('missing', 'skipped'):
                root = ElementTree.fromstring(self.junit)
                suite = root.find('testsuite')
                case = next(c for c in suite.findall('testcase') if c.get('name') == name)
                if outcome == 'missing':
                    suite.remove(case)
                else:
                    ElementTree.SubElement(case, 'skipped')
                with self.subTest(case=name, outcome=outcome), self.assertRaises(ValueError):
                    self.build(junit_raw=ElementTree.tostring(root))

    def test_support_snapshot_proofs_cannot_be_missing_or_skipped(self):
        for name in ('test_support_snapshot_refuses_before_host_or_worker_preflight',
                     'test_support_snapshot_admission_survives_preflight_failure',
                     'test_support_snapshot_preserves_projection_and_refuses_queued_reviews',
                     'test_queued_support_review_refuses_before_state_or_compute',
                     'test_admitted_support_review_preserves_generation_and_failure_behavior'):
            for outcome in ('missing', 'skipped'):
                root = ElementTree.fromstring(self.junit)
                suite = root.find('testsuite')
                case = next((c for c in suite.findall('testcase') if
                             c.get('classname') == 'tests.test_stage0_boundary' and
                             c.get('name') == name), None)
                if case is not None:
                    if outcome == 'missing':
                        suite.remove(case)
                    else:
                        ElementTree.SubElement(case, 'skipped')
                with self.subTest(name=name, outcome=outcome), self.assertRaises(ValueError):
                    self.build(junit_raw=ElementTree.tostring(root))

    def test_duplicate_json_oversize_and_xml_entities_refuse(self):
        for raw in (b'{"status":"validated","status":"validated"}', b'NaN', b'[' * 5000):
            with self.subTest(raw=raw[:30]), self.assertRaises((ValueError, RecursionError)):
                self.build(binding_raw=raw)
        with self.assertRaises(ValueError):
            self.build(junit_raw=b'x' * (receipt.MAX_BYTES + 1))
        raw = b'<!DOCTYPE testsuites [<!ENTITY x "unsafe">]>' + self.junit
        with self.assertRaises(ValueError):
            self.build(junit_raw=raw)

    def test_suite_level_errors_do_not_become_a_passing_receipt(self):
        for kind in ('error', 'errors', 'failures'):
            root = ElementTree.fromstring(self.junit)
            suite = root.find('testsuite')
            if kind == 'error':
                ElementTree.SubElement(suite, 'error')
            else:
                suite.set(kind, '1')
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.build(junit_raw=ElementTree.tostring(root))

    def test_cli_reads_inputs_and_outputs_only_bounded_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            argv = ['--commit', 'a' * 40, '--tree', 'b' * 40]
            for key, raw in zip(('binding', 'readiness', 'boundary', 'junit'),
                                (encode(self.binding), encode(self.readiness), encode(self.boundary), self.junit), strict=True):
                path = Path(directory) / key
                path.write_bytes(raw)
                argv += ['--' + key, str(path)]
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(receipt.main(argv), 0)
            self.assertEqual(json.loads(out.getvalue()), self.build())
            self.assertNotIn(directory, out.getvalue())
            (Path(directory) / 'binding').write_text('{"private":"not disclosed"}')
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(receipt.main(argv), 2)
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), receipt.DENIAL + '\n')


if __name__ == '__main__':
    unittest.main(verbosity=2)
