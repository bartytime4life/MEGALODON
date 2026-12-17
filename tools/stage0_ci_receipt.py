#!/usr/bin/env python3
"""Summarize bounded CI evidence; never grant acceptance or host authority."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from xml.etree import ElementTree

DENIAL = 'STAGE0_CI_RECEIPT_INVALID'
STAGE0_DENIAL = 'STAGE0_OFFLINE_EFFECT_DENIED'
MAX_BYTES = 2 * 1024 * 1024
EFFECTS = {'network_access_performed', 'model_pulled', 'model_installed',
           'model_started', 'alias_created', 'host_configuration_changed',
           'detector_authority_granted', 'action_authority_granted'}
AUTHORITY = {'contacts_provider', 'starts_provider', 'pulls_model', 'changes_host',
             'attests_loaded_bytes', 'accepts_model', 'grants_detector_authority',
             'grants_action_authority', 'authorizes_release', 'authorizes_deployment'}
REQUIRED_CASES = {
    ('tests.test_stage0_boundary', 'test_model_transport_refuses_before_dns'),
    ('tests.test_stage0_boundary', 'test_model_transport_rechecks_callbacks_and_cleans_owned_socket'),
    ('tests.test_stage0_boundary', 'test_model_transport_preserves_ordinary_success_and_failure'),
    ('tests.test_stage0_boundary', 'test_model_response_rechecks_before_request_and_readback'),
    ('tests.test_stage0_boundary', 'test_evidence_notification_refuses_before_retained_state'),
    ('tests.test_stage0_boundary', 'test_evidence_notification_preserves_nested_denial'),
    ('tests.test_stage0_boundary', 'test_evidence_notification_rechecks_between_callbacks'),
    ('tests.test_stage0_boundary', 'test_evidence_notification_preserves_ordinary_controls'),
    ('tests.test_stage0_boundary', 'test_model_library_reuse_preserves_refusal_without_followup'),
    ('tests.test_stage0_boundary', 'test_model_library_execute_refusal_skips_readback_and_releases'),
    ('tests.test_stage0_boundary', 'test_model_library_preflight_refusal_releases_operation'),
    ('tests.test_stage0_boundary', 'test_model_library_projection_refuses_before_reads_or_publication'),
    ('tests.test_stage0_boundary', 'test_model_worker_denial_stops_without_retry_or_publication'),
    ('tests.test_stage0_boundary', 'test_model_worker_ordinary_failure_keeps_bounded_retry'),
    ('tests.test_stage0_boundary', 'test_model_lifecycle_step_stops_at_lost_admission'),
    ('tests.test_stage0_boundary', 'test_model_lifecycle_request_and_start_recheck_admission'),
    ('tests.test_stage0_boundary', 'test_model_lifecycle_publication_refuses_before_retained_state'),
    ('tests.test_stage0_boundary', 'test_model_worker_rechecks_after_step_clock_and_wait'),
    ('tests.test_stage0_boundary', 'test_model_lifecycle_close_finishes_cleanup_after_denial'),
    ('tests.test_stage0_boundary', 'test_model_telemetry_refresh_preserves_nested_denial'),
    ('tests.test_stage0_boundary', 'test_model_telemetry_refresh_rechecks_between_callbacks'),
    ('tests.test_stage0_boundary', 'test_model_telemetry_explicit_refresh_rechecks_before_publication'),
    ('tests.test_stage0_boundary', 'test_model_telemetry_snapshot_rechecks_before_worker_and_projection'),
    ('tests.test_stage0_boundary', 'test_model_telemetry_explicit_refresh_preserves_nested_denial'),
    ('tests.test_stage0_boundary', 'test_model_telemetry_ordinary_refresh_and_failure_controls'),
    ('tests.test_stage0_boundary', 'test_live_address_discovery_refuses_before_preflight'),
    ('tests.test_stage0_boundary', 'test_live_capture_begin_refuses_before_retained_state'),
    ('tests.test_stage0_boundary', 'test_live_address_discovery_rechecks_after_validation_and_probe'),
    ('tests.test_stage0_boundary', 'test_live_capture_begin_preserves_nested_denial'),
    ('tests.test_stage0_boundary', 'test_live_capture_begin_rechecks_before_publishing'),
    ('tests.test_stage0_boundary', 'test_live_capture_begin_ordinary_controls_and_cached_reads'),
    ('tests.test_stage0_boundary', 'test_schedule_entries_refuse_before_preflight'),
    ('tests.test_stage0_boundary', 'test_schedule_admission_survives_preflight_failure'),
    ('tests.test_stage0_boundary', 'test_schedule_install_rechecks_between_effects'),
    ('tests.test_stage0_boundary', 'test_schedule_remove_rechecks_between_effects'),
    ('tests.test_stage0_boundary', 'test_schedule_denial_before_first_effect_preserves_adapters'),
    ('tests.test_stage0_boundary', 'test_schedule_plan_and_systemctl_preserve_late_denial'),
    ('tests.test_stage0_boundary', 'test_schedule_ordinary_controls_and_pure_templates'),
    ('tests.test_stage0_boundary', 'test_geography_construction_refuses_before_preflight'),
    ('tests.test_stage0_boundary', 'test_geography_entries_refuse_before_retained_state'),
    ('tests.test_stage0_boundary', 'test_geography_admission_survives_constructor_failure'),
    ('tests.test_stage0_boundary', 'test_geography_refresh_rechecks_between_phases'),
    ('tests.test_stage0_boundary', 'test_geography_download_rechecks_between_phases'),
    ('tests.test_stage0_boundary', 'test_geography_load_rechecks_before_retained_publication'),
    ('tests.test_stage0_boundary', 'test_geography_constructor_preserves_denial_from_saved_load'),
    ('tests.test_stage0_boundary', 'test_geography_cached_lookup_and_cleanup_remain_available'),
    ('tests.test_stage0_boundary', 'test_background_monitor_construction_refuses_before_synchronization'),
    ('tests.test_stage0_boundary', 'test_background_monitor_entries_refuse_before_retained_state'),
    ('tests.test_stage0_boundary', 'test_background_monitor_admission_survives_constructor_failure'),
    ('tests.test_stage0_boundary', 'test_background_monitor_queued_workers_refuse_before_callbacks'),
    ('tests.test_stage0_boundary', 'test_background_monitor_rechecks_between_capture_phases'),
    ('tests.test_stage0_boundary', 'test_background_monitor_rechecks_before_starting_constructed_workers'),
    ('tests.test_stage0_boundary', 'test_background_monitor_ordinary_cycle_and_admitted_cleanup_remain_available'),
    ('tests.test_stage0_boundary', 'test_companion_entries_refuse_before_retained_state'),
    ('tests.test_stage0_boundary', 'test_companion_publish_rechecks_before_cache_and_advice'),
    ('tests.test_stage0_boundary', 'test_companion_watch_rechecks_before_parse_or_publish'),
    ('tests.test_stage0_boundary', 'test_companion_collection_rechecks_between_job_phases'),
    ('tests.test_stage0_boundary', 'test_companion_advice_rechecks_before_history_or_cache'),
    ('tests.test_stage0_boundary', 'test_companion_workers_stop_before_state_and_after_wait'),
    ('tests.test_stage0_boundary', 'test_direct_support_construction_refuses_before_locks_or_tokens'),
    ('tests.test_stage0_boundary', 'test_direct_support_entries_refuse_before_retained_state'),
    ('tests.test_stage0_boundary', 'test_direct_support_preflight_failure_marks_admission'),
    ('tests.test_stage0_boundary', 'test_direct_support_dispatch_preserves_defaults_and_cached_refusal'),
    ('tests.test_stage0_boundary', 'test_direct_support_rechecks_after_preflight'),
    ('tests.test_stage0_boundary', 'test_support_start_worker_refuses_before_state_or_completion'),
    ('tests.test_stage0_boundary', 'test_support_start_worker_rechecks_between_phases'),
    ('tests.test_stage0_boundary', 'test_support_start_worker_preserves_ordinary_completion'),
    ('tests.test_stage0_boundary', 'test_support_terminal_rechecks_before_transport_fallback_or_post'),
    ('tests.test_stage0_boundary', 'test_support_sensor_start_refuses_before_preflight'),
    ('tests.test_stage0_boundary', 'test_support_sensor_start_marks_admission_before_validation'),
    ('tests.test_stage0_boundary', 'test_support_sensor_start_preserves_admitted_dispatch_and_cached_denial'),
    ('tests.test_stage0_boundary', 'test_support_sensor_workers_refuse_before_state_or_preflight'),
    ('tests.test_stage0_boundary', 'test_support_sensor_zeek_rechecks_after_capture_before_decoder'),
    ('tests.test_stage0_boundary', 'test_support_sensor_workers_recheck_after_wait'),
    ('tests.test_stage0_boundary', 'test_support_snapshot_refuses_before_host_or_worker_preflight'),
    ('tests.test_stage0_boundary', 'test_support_snapshot_admission_survives_preflight_failure'),
    ('tests.test_stage0_boundary', 'test_support_snapshot_preserves_projection_and_refuses_queued_reviews'),
    ('tests.test_stage0_boundary', 'test_queued_support_review_refuses_before_state_or_compute'),
    ('tests.test_stage0_boundary', 'test_admitted_support_review_preserves_generation_and_failure_behavior'),
    ('tests.test_stage0_boundary', 'test_direct_model_inventory_refuses_before_connection_or_retry'),
    ('tests.test_stage0_boundary', 'test_direct_model_inventory_admission_prevents_late_selection'),
    ('tests.test_stage0_boundary', 'test_model_inventory_retry_rechecks_admission_after_wait'),
    ('tests.test_stage0_boundary', 'test_retained_collector_configuration_refuses_before_preflight'),
    ('tests.test_stage0_boundary', 'test_retained_collector_configuration_denial_preserves_settings_and_callback'),
    ('tests.test_stage0_boundary', 'test_database_migration_refuses_before_preflight'),
    ('tests.test_stage0_boundary', 'test_database_migration_admission_prevents_late_stage0_selection'),
    ('tests.test_stage0_boundary', 'test_database_migration_denial_preserves_legacy_bytes_and_backup_absence'),
    ('tests.test_stage0_boundary', 'test_writable_storage_constructors_refuse_before_preflight'),
    ('tests.test_stage0_boundary', 'test_writable_storage_admission_prevents_late_stage0_selection'),
    ('tests.test_stage0_boundary', 'test_retained_storage_writer_entries_refuse_before_preflight'),
    ('tests.test_stage0_boundary', 'test_retained_store_write_refuses_after_late_selection'),
    ('tests.test_stage0_boundary', 'test_retained_receipt_append_refuses_after_late_selection'),
    ('tests.test_stage0_boundary', 'test_managed_storage_entries_refuse_before_preflight'),
    ('tests.test_stage0_boundary', 'test_storage_close_refuses_before_preflight'),
    ('tests.test_stage0_boundary', 'test_retained_sqlite_close_denial_preserves_bytes'),
    ('tests.test_stage0_boundary', 'test_managed_close_denial_preserves_catalog_and_segments'),
    ('tests.test_stage0_boundary', 'test_managed_checkpoint_write_denies_and_read_remains_available'),
    ('tests.test_stage0_boundary', 'test_managed_storage_start_refuses_after_late_selection'),
    ('tests.test_stage0_boundary', 'test_managed_storage_workers_return_before_denied_state_access'),
    ('tests.test_stage0_boundary', 'test_managed_storage_maintenance_rechecks_after_wait'),
    ('tests.test_stage0_boundary', 'test_managed_storage_compaction_stops_on_denial'),
    ('tests.test_stage0_serialization.Stage0SerializationTests', 'test_admission_wins_and_late_selection_refuses'),
    ('tests.test_stage0_serialization.Stage0SerializationTests', 'test_selection_wins_and_entry_refuses'),
    ('tests.test_stage0_serialization.Stage0SerializationTests', 'test_status_fields_share_one_observation'),
    ('tests.test_stage0_serialization.Stage0SerializationTests', 'test_cli_rechecks_admission_after_stale_query'),
    ('tests.test_stage0_installer.Stage0InstallerTests', 'test_selected_public_apis_deny_before_preflight'),
    ('tests.test_stage0_installer.Stage0InstallerTests', 'test_cli_denies_before_parser_dispatch_or_password_prompt'),
    ('tests.test_stage0_hud_maintenance.Stage0HUDMaintenanceTests', 'test_selected_entries_refuse_before_preflight'),
    ('tests.test_stage0_hud_maintenance.Stage0HUDMaintenanceTests', 'test_cli_denies_before_parser_arguments_or_settings'),
    ('tests.test_stage0_host_maintenance.Stage0HostMaintenanceTests', 'test_selected_entries_refuse_before_preflight'),
    ('tests.test_stage0_host_maintenance.Stage0HostMaintenanceTests', 'test_cli_denies_before_parser_or_arguments'),
    ('tests.test_tshark_stage0_entry.TSharkStage0EntryTests', 'test_selected_replay_refuses_before_any_preflight'),
    ('tests.test_stage0_confinement', 'test_confined_the_kernel_refuses_every_effect_and_reads_still_work'),
    ('tests.test_stage0_confinement', 'test_the_command_confines_itself_and_says_so'),
}
READER_CASE = ('tests.test_stage0_boundary', 'test_pure_packet_and_flow_normalizers_remain_available')
READER_PROPERTY = 'stage0_reader_fixture_probe'
READERS = {'tshark', 'zeek', 'suricata'}
SUPPORT_ROUTE_CASE = ('tests.test_stage0_boundary', 'test_support_post_refuses_before_dispatch_preflight')
SUPPORT_ROUTE_PROPERTY = 'stage0_support_route_probe'
SUPPORT_MATRIX_CASE = ('tests.test_stage0_boundary', 'test_support_action_matrix_measures_denials_and_guarded_calls')
SUPPORT_MATRIX_PROPERTY = 'stage0_support_action_matrix_probe'
SUPPORT_ACTIONS = tuple(sorted((
    'background_start', 'background_stop', 'capture_permissions', 'capture_start', 'capture_stop',
    'clamav_configure', 'clamav_self_check', 'desktop_notifications', 'geography_disable', 'geography_refresh',
    'model_cancel', 'model_library_check', 'model_library_reuse', 'model_load', 'model_policy', 'model_refresh',
    'model_role_clear', 'model_role_set', 'model_select', 'model_stage_cancel', 'model_stage_download', 'model_test', 'model_test_cancel',
    'nmap_configure', 'osquery_configure', 'persistence_baseline', 'qwen_check', 'qwen_configure',
    'security_audit', 'security_baseline', 'security_check', 'security_refresh', 'signature_update',
    'startup_check', 'startup_disable', 'startup_enable', 'startup_services', 'suricata_check',
    'suricata_configure', 'suricata_rules_activate', 'suricata_rules_check', 'suricata_rules_rollback',
    'suricata_rules_stage', 'tool_directory_set', 'wireshark_inspect', 'wireshark_open',
    'wireshark_stop', 'zeek_check', 'zeek_start', 'zeek_stop',
)))
SUPPORT_ADVERSARIAL_INPUTS = ('null', 'uppercase', 'percent_encoded', 'unknown', 'trailing_newline')
SUPPORT_MATRIX_ENTRIES = ('start', '_work')
SUPPORT_MATRIX_MODES = ('selected', 'unavailable', 'missing')
# This inventory covers the shared Python guard in named, non-parametrized
# boundary proofs. The two required proofs below use different controls.
BOUNDARY_TRIPWIRE_PROPERTY = 'stage0_boundary_tripwire_probe'
BOUNDARY_TRIPWIRE_CASES = {case for case in REQUIRED_CASES
                          if case[0] == 'tests.test_stage0_boundary'} - {
    ('tests.test_stage0_boundary', 'test_support_sensor_workers_recheck_after_wait'),
    ('tests.test_stage0_boundary', 'test_database_migration_denial_preserves_legacy_bytes_and_backup_absence'),
} | {READER_CASE, SUPPORT_ROUTE_CASE, SUPPORT_MATRIX_CASE}
BOUNDARY_CONTROL_CASES = {READER_CASE, SUPPORT_MATRIX_CASE}
BOUNDARY_GUARDS = frozenset((
    'builtins.open', 'io.open', 'pathlib.Path.open',
    *('os.' + name for name in (
        'open', 'write', 'mkdir', 'makedirs', 'unlink', 'remove', 'rmdir', 'rename',
        'replace', 'chmod', 'chown', 'fchmod', 'fchown', 'link', 'symlink', 'utime',
        'truncate', 'ftruncate', 'system', 'fork', 'posix_spawn', 'posix_spawnp',
        'execv', 'execve', 'execvp', 'execvpe', 'spawnv', 'spawnve', 'spawnvp', 'spawnvpe')),
    *('socket.' + name for name in (
        'socket', 'create_connection', 'getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr')),
    *('subprocess.' + name for name in ('Popen', 'run', 'call', 'check_call', 'check_output')),
    'sqlite3.connect', 'threading.Thread.start',
    *('megalodon.firewall.NftablesFirewall.' + name for name in ('available', 'install', 'plan_block', 'block')),
    'megalodon.ai_broker.ReceiptStore', 'megalodon.ai_provider._request',
    'megalodon.qwen_advisory._LiteralLoopbackHTTPConnection',
    'megalodon.qwen_advisory._acquire_process_invocation_lock',
))
BOUNDARY_SCOPE = 'named_python_attributes_during_required_boundary_guard_scopes'

# What the command reports once the kernel holds it: the seccomp filter it installed on itself.
CONFINEMENT = {'mechanism': 'seccomp', 'state': 'applied',
               'denies': ['network', 'program_execution', 'new_processes_and_threads', 'file_writes_and_changes',
                          'other_processes', 'kernel_mount_and_namespace_changes']}


def _require(condition):
    if not condition:
        raise ValueError(DENIAL)


def _pairs(items):
    result = {}
    for key, value in items:
        _require(key not in result)
        result[key] = value
    return result


def _json(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES)
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
                       parse_constant=lambda _: _require(False))
    _require(type(value) is dict)
    return value


def _all_false(value, keys):
    return type(value) is dict and set(value) == keys and all(
        item is False for item in value.values())


def _probe_property(cases, identity, property_name):
    matches = [case for case in cases if (case.get('classname'), case.get('name')) == identity]
    _require(len(matches) == 1 and matches[0].find('skipped') is None)
    properties = [item for item in matches[0].findall('./properties/property')
                  if item.get('name') == property_name]
    _require(len(properties) == 1)
    raw = properties[0].get('value', '').encode('utf-8')
    _require(0 < len(raw) <= 4096)
    return _json(raw)


def _reader_probe(cases):
    probe = _probe_property(cases, READER_CASE, READER_PROPERTY)
    _require(set(probe) == {'readers', 'control_guarded_call_attempts'})
    control = probe['control_guarded_call_attempts']
    _require(type(control) is int and control == 1)
    readers = probe['readers']
    _require(type(readers) is dict and set(readers) == READERS)
    for result in readers.values():
        _require(type(result) is dict and set(result) == {'input_sha256', 'guarded_call_attempts'})
        digest, count = result['input_sha256'], result['guarded_call_attempts']
        _require(type(digest) is str and re.fullmatch('[0-9a-f]{64}', digest))
        _require(type(count) is int and count == 0)
    return probe


def _support_route_probe(cases):
    probe = _probe_property(cases, SUPPORT_ROUTE_CASE, SUPPORT_ROUTE_PROPERTY)
    _require(set(probe) == {'path', 'http_status', 'denial_code', 'preflight_calls', 'guarded_call_attempts'})
    _require(probe['path'] == '/api/support-config' and probe['denial_code'] == STAGE0_DENIAL)
    for key, expected in (('http_status', 403), ('preflight_calls', 0), ('guarded_call_attempts', 0)):
        value = probe[key]
        _require(type(value) is int and value == expected)
    return probe


def _support_matrix_probe(cases):
    probe = _probe_property(cases, SUPPORT_MATRIX_CASE, SUPPORT_MATRIX_PROPERTY)
    _require(set(probe) == {'scope', 'actions', 'adversarial_inputs', 'denial_code',
                            'entries', 'control_guarded_call_attempts'})
    _require(probe['scope'] == 'support_manager_action_entries')
    _require(probe['actions'] == list(SUPPORT_ACTIONS))
    _require(probe['adversarial_inputs'] == list(SUPPORT_ADVERSARIAL_INPUTS))
    _require(probe['denial_code'] == STAGE0_DENIAL)
    control = probe['control_guarded_call_attempts']
    _require(type(control) is int and control == 1)
    entries = probe['entries']
    _require(type(entries) is dict and set(entries) == set(SUPPORT_MATRIX_ENTRIES))
    expected = len(SUPPORT_ACTIONS) + len(SUPPORT_ADVERSARIAL_INPUTS)
    for modes in entries.values():
        _require(type(modes) is dict and set(modes) == set(SUPPORT_MATRIX_MODES))
        for row in modes.values():
            _require(type(row) is dict and set(row) == {'invocations', 'denials', 'guarded_call_attempts'})
            for key, value in (('invocations', expected), ('denials', expected), ('guarded_call_attempts', 0)):
                _require(type(row[key]) is int and row[key] == value)
    return probe


def _boundary_tripwire_probe(cases):
    rows = []
    totals = {symbol: 0 for symbol in sorted(BOUNDARY_GUARDS)}
    controls = {'os.write': 0}
    for identity in sorted(BOUNDARY_TRIPWIRE_CASES):
        probe = _probe_property(cases, identity, BOUNDARY_TRIPWIRE_PROPERTY)
        _require(set(probe) == {'scope', 'guard_scopes', 'guarded_call_attempts',
                               'control_scopes', 'control_call_attempts'})
        _require(probe['scope'] == BOUNDARY_SCOPE)
        count = probe['guard_scopes']
        _require(type(count) is int and 1 <= count <= 10000)
        calls = probe['guarded_call_attempts']
        _require(type(calls) is dict and set(calls) == BOUNDARY_GUARDS)
        for symbol, attempts in calls.items():
            _require(type(attempts) is int and attempts == 0)
            totals[symbol] += attempts
        expected_controls = int(identity in BOUNDARY_CONTROL_CASES)
        _require(type(probe['control_scopes']) is int and probe['control_scopes'] == expected_controls)
        control_calls = probe['control_call_attempts']
        _require(type(control_calls) is dict and
                 set(control_calls) == ({'os.write'} if expected_controls else set()))
        if expected_controls:
            _require(type(control_calls['os.write']) is int and control_calls['os.write'] == 1)
            controls['os.write'] += control_calls['os.write']
        rows.append(dict(classname=identity[0], name=identity[1],
                         guard_scopes=count, control_scopes=expected_controls))
    return {'scope': BOUNDARY_SCOPE, 'cases': rows,
            'guard_scopes': sum(row['guard_scopes'] for row in rows),
            'guarded_call_attempts': totals,
            'control_scopes': sum(row['control_scopes'] for row in rows),
            'control_call_attempts': controls,
            'outside_scope': ['imports_and_fixture_setup', 'unguarded_test_phases',
                              'other_test_cases', 'previously_captured_aliases',
                              'native_code_and_whole_process_effects']}


def build_receipt(commit, tree, binding_raw, readiness_raw, boundary_raw, junit_raw, *,
                  require_reader_probe=False, require_support_route_probe=False,
                  require_support_matrix_probe=False, require_boundary_tripwires=False):
    """Identity is supplied by the workflow's exact-checkout gate, not attested here."""
    for identity in (commit, tree):
        _require(type(identity) is str and re.fullmatch('[0-9a-f]{40}', identity))
    binding = _json(binding_raw)
    readiness = _json(readiness_raw)
    boundary = _json(boundary_raw)
    _require(binding.get('status') == 'validated')
    record = binding['binding']
    _require(record['status'] == 'UNBOUND')
    _require(record['operator_decision']['status'] == 'NOT_RECORDED')
    _require(_all_false(record['effects'], EFFECTS))
    _require(readiness.get('state') == readiness.get('binding_status') == 'UNBOUND')
    _require(readiness.get('tools_used_or_authorized') is False)
    _require(readiness.get('gate_failures') == ['OWNER_MODEL_BINDING_NOT_RECORDED'])
    _require(_all_false(readiness.get('authority'), AUTHORITY))
    _require(boundary.get('schema') == 'megalodon-execution-boundary-v1')
    _require(boundary.get('mode') == 'stage0_offline')
    _require(boundary.get('effectful_entries_denied') is True)
    _require(boundary.get('denial_code') == STAGE0_DENIAL)
    _require(boundary.get('acceptance_authority') is False)
    _require(boundary.get('scope') == 'application_entry_fences_and_kernel_syscall_filter')
    _require(boundary.get('os_confinement') == CONFINEMENT)

    _require(type(junit_raw) is bytes and 0 < len(junit_raw) <= MAX_BYTES)
    # Only UTF-8, declaration-free JUnit is accepted; no entity expansion.
    junit_text = junit_raw.decode('utf-8')
    _require('<!DOCTYPE' not in junit_text and '<!ENTITY' not in junit_text)
    root = ElementTree.fromstring(junit_text)
    _require(root.tag in {'testsuites', 'testsuite'})
    # Collection/setup failures can be represented outside a testcase.
    _require(next(root.iter('error'), None) is None and
             next(root.iter('failure'), None) is None)
    for suite in root.iter('testsuite'):
        for field in ('errors', 'failures'):
            _require(suite.get(field, '0') == '0')
    cases = list(root.iter('testcase'))
    _require(0 < len(cases) <= 20000)
    counts = {'passed': 0, 'failed': 0, 'errors': 0, 'skipped': 0}
    passed = set()
    identities = set()
    for case in cases:
        identity = (case.get('classname', ''), case.get('name'))
        if identity in REQUIRED_CASES:
            # A retry or conflicting duplicate cannot substitute for one result.
            _require(identity not in identities)
            identities.add(identity)
        outcome = ('errors' if case.find('error') is not None else
                   'failed' if case.find('failure') is not None else
                   'skipped' if case.find('skipped') is not None else 'passed')
        counts[outcome] += 1
        if outcome == 'passed':
            passed.add(identity)
    _require(counts['failed'] == counts['errors'] == 0)
    _require(REQUIRED_CASES <= passed)

    result = {
        'schema': 'megalodon-stage0-ci-receipt-v1',
        'evidence_level': 'synthetic',
        'commit': commit, 'tree': tree,
        'identity_source': 'workflow_exact_checkout_gate',
        'input_sha256': {name: sha256(raw).hexdigest() for name, raw in (
            ('binding', binding_raw), ('readiness', readiness_raw),
            ('boundary', boundary_raw), ('junit', junit_raw))},
        'junit_testcases': counts,
        'required_cases': [dict(classname=c, name=n) for c, n in sorted(REQUIRED_CASES)],
        'binding_state': 'UNBOUND',
        'denial_code': boundary['denial_code'],
        'os_confinement': 'seccomp_applied',
        'tripwire_counts': None,
        'tripwire_measurement': 'not_aggregated_from_test_report',
        'source_package_parity': 'NOT_RUN',
        'native_lanes': {name: 'NOT_RUN' for name in ('tshark', 'zeek', 'suricata', 'qwen')},
        'independent_review': 'NOT_RECORDED',
        'owner_acceptance': 'NOT_RECORDED',
        'authority': {name: False for name in ('release', 'deployment', 'installation',
                      'model_execution', 'detector', 'response', 'host_control')},
    }
    require_support_matrix_probe = require_support_matrix_probe or require_boundary_tripwires
    if require_reader_probe or require_support_route_probe or require_support_matrix_probe:
        result['reader_fixture_probe'] = _reader_probe(cases)
        result['schema'] = 'megalodon-stage0-ci-receipt-v2'
    if require_support_route_probe or require_support_matrix_probe:
        result['support_route_probe'] = _support_route_probe(cases)
        result['schema'] = 'megalodon-stage0-ci-receipt-v3'
    if require_support_matrix_probe:
        result['support_action_matrix_probe'] = _support_matrix_probe(cases)
        result['required_cases'] = [dict(classname=c, name=n)
                                    for c, n in sorted(REQUIRED_CASES | {SUPPORT_MATRIX_CASE})]
        result['schema'] = 'megalodon-stage0-ci-receipt-v4'
    if require_boundary_tripwires:
        result['boundary_tripwire_probe'] = _boundary_tripwire_probe(cases)
        result['required_cases'] = [dict(classname=c, name=n)
                                    for c, n in sorted(REQUIRED_CASES | BOUNDARY_TRIPWIRE_CASES)]
        result['schema'] = 'megalodon-stage0-ci-receipt-v5'
    return result


def _read(path):
    with path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    _require(0 < len(raw) <= MAX_BYTES)
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--tree', required=True)
    for name in ('binding', 'readiness', 'boundary', 'junit'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--require-reader-probe', action='store_true',
                        help='Require scoped measured reader evidence and emit a v2 receipt.')
    parser.add_argument('--require-support-route-probe', action='store_true',
                        help='Require reader and support-route probe evidence and emit a v3 receipt.')
    parser.add_argument('--require-support-matrix-probe', action='store_true',
                        help='Require reader, route and support-action matrix evidence and emit a v4 receipt.')
    parser.add_argument('--require-boundary-tripwires', action='store_true',
                        help='Require prior probes plus scoped boundary guard counts and emit a v5 receipt.')
    args = parser.parse_args(argv)
    try:
        value = build_receipt(
            args.commit, args.tree, *(_read(getattr(args, name))
                                     for name in ('binding', 'readiness', 'boundary', 'junit')),
            require_reader_probe=args.require_reader_probe,
            require_support_route_probe=args.require_support_route_probe,
            require_support_matrix_probe=args.require_support_matrix_probe,
            require_boundary_tripwires=args.require_boundary_tripwires)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, ElementTree.ParseError):
        print(DENIAL, file=sys.stderr)
        return 2
    print(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
