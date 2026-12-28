"""Findings selection, source binding and explicit response confirmation contracts."""
from collections import Counter
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import re
import shutil
import subprocess
import pytest
from megalodon.control_room_assets import ROOM_JS
from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS, DASHBOARD_CSS
from megalodon.dashboard_findings import FINDINGS_HTML, FINDINGS_JS, FINDINGS_CSS, CAUTION_JS
from megalodon.dashboard_operations import OPERATIONS_JS
from megalodon.dashboard_packet_inspector import PACKET_INSPECTOR_JS


def findings_fixture():
    at=datetime.now(timezone.utc)
    stamp=lambda d:d.isoformat().replace('+00:00','Z')
    a=dict(id='detector:'+'a'*32+':7',kind='detector',source='Fixed detector',source_role='Recorded fixed rule',title='Port scan threshold',severity='medium',severity_basis='Recorded fixed severity',observed_at=stamp(at-timedelta(minutes=5)),subject='1.1.1.1',summary='<script> is evidence, not markup',review_state='unreviewed',evidence_refs=['a'*32+':23'])
    b={**a,'id':'pattern:'+'b'*32,'kind':'pattern','title':'Unusual volume candidate','severity':'unknown','severity_basis':'No recorded rule severity','subject':'192.168.1.40'}
    detail=dict(finding=a,context_sha256='c'*64,facts=dict(rule='PORT_SCAN',distinct_ports=30,window_seconds=10,missing=None),evidence_refs=a['evidence_refs'],gaps=['One event is not complete window coverage.'],analysis=dict(state='not_requested',explanation=None,alternative=None,missing=None,citations=[],references=[],model=None,model_digest=None,context_sha256='c'*64,message='Ask about the exact selected facts.'),impact=dict(effect='Drop one IP on this PC.',duration_seconds=300,preview_seconds=60,caution=['Shared services may disconnect.'],unknowns=['Complete dependencies are unknown.'],targets=[dict(ip='1.1.1.1',eligible=True,reason='Current public peer passes guards.',observed_ports=[dict(protocol='TCP',port=443,hint='HTTPS')],observed_services=[],observed_peers=[])]))
    defense=dict(schema='megalodon-defense-v1',token='d'*32,audit_ready=True,job=dict(state='idle',message='Ready.',request_id=None,action=None,result=None),plans=[],recent=[],active=[],scope=dict(nmap_target='127.0.0.1/32',scan_folders=['Downloads']))
    return dict(schema='megalodon-findings-v1',generated_at=stamp(at),state='available',token='f'*32,model=dict(name='Synthetic selected model',digest='b'*64,settings_sha256='b'*64,review_block=None,release_hold=False),scope=dict(start=stamp(at-timedelta(days=1)),end=stamp(at),source='all',severity='all'),items=[a,b],page=dict(limit=25,returned=2,next_cursor='next-page',candidate_count=3,truncated=True),gaps=[],selected=detail,selection_message=None,job=dict(id=None,state='idle',finding_id=None,message='Select evidence.'),defense=defense)


def conversation_fixture(anchor):
    stamp = datetime.fromisoformat(anchor['observed_at'].replace('Z', '+00:00'))

    def shifted(seconds):
        return (stamp+timedelta(seconds=seconds)).isoformat().replace('+00:00', 'Z')

    return dict(interface='eth0', start=shifted(-15), end=shifted(15), truncated=False,
                records=[dict(id='24', observed_at=shifted(1), byte_count='60',
                              direction='reverse', tcp_flags=['ACK', 'SYN'])])


def run_harness(name,**values):
    node=shutil.which('node')
    if not node:pytest.skip('Node unavailable')
    if name == 'findings_browser.cjs':
        catalog = ROOM_JS[ROOM_JS.index('const roomCatalog ='):ROOM_JS.index('const roomRules =')]
        if catalog not in values['code']:
            values['code'] = catalog + values['code']
    result=subprocess.run([node,str(Path(__file__).with_name(name))],input=json.dumps(values),capture_output=True,text=True,timeout=15)
    assert result.returncode==0,result.stderr
    return result.stdout


def test_findings_scope_queue_ai_feedback_and_bound_containment_interactions():
    run_harness('findings_browser.cjs',code=FINDINGS_JS,html=FINDINGS_HTML,fixture=findings_fixture())


@pytest.mark.parametrize("initial_handoff,investigation,case_file", [
    (False, False, False), (True, False, False), (False, True, False), (False, False, True),
])
def test_linked_packet_inspection_uses_exact_reference_and_revokes_stale_detail(initial_handoff, investigation, case_file):
    fixture = findings_fixture()
    fixture['selected']['linked_packet'] = dict(
        id='23', observed_at=fixture['items'][0]['observed_at'],
        src_ip='192.0.2.10', dst_ip='198.51.100.20', src_port=40000, dst_port=443,
        protocol='TCP', tcp_flags=['SYN'], byte_count='54', run_id='2', source='jsonl',
        run_status='completed', termination_reason='source_exhausted',
    )
    fixture['selected']['conversation'] = conversation_fixture(fixture['selected']['linked_packet'])
    validator = ROOM_JS[ROOM_JS.index('const roomEventFields'):ROOM_JS.index('function validateTraffic')]
    endpoint = ROOM_JS[ROOM_JS.index('function roomEndpoint'):ROOM_JS.index('function roomMeta')]
    fields = PACKET_INSPECTOR_JS[PACKET_INSPECTOR_JS.index('function renderRoomPacketFields'):
                                 PACKET_INSPECTOR_JS.index('function showRetainedPacketReferences')]
    time_key = PACKET_INSPECTOR_JS[PACKET_INSPECTOR_JS.index('function roomPacketTimeKey'):
                                   PACKET_INSPECTOR_JS.index('function renderRoomActivity')]
    exact_keys = DASHBOARD_JS[DASHBOARD_JS.index('function referenceExactKeys('):
                              DASHBOARD_JS.index('function validatedReferenceSources(')]
    run_harness('findings_browser.cjs', code=exact_keys+validator+endpoint+fields+time_key+FINDINGS_JS,
                html=FINDINGS_HTML, fixture=fixture, linked=True, initialHandoff=initial_handoff, investigation=investigation, caseFile=case_file)


def test_unbound_selected_review_shows_explicit_hold_and_keeps_recorded_facts():
    fixture = findings_fixture()
    fixture['model'].update(review_block='OWNER_MODEL_BINDING_NOT_RECORDED', release_hold=True)
    fixture['selected']['analysis'].update(state='failed', message='The selected local AI could not complete a verified review.')
    run_harness('findings_browser.cjs', code=FINDINGS_JS, html=FINDINGS_HTML,
                fixture=fixture, aiBlocked=True)


def test_read_only_evidence_assistant_works_without_model_and_clears_stale_context():
    fixture = findings_fixture()
    fixture['model'].update(review_block='OWNER_MODEL_BINDING_NOT_RECORDED', release_hold=True)
    run_harness('findings_browser.cjs', code=FINDINGS_JS, html=FINDINGS_HTML,
                fixture=fixture, evidenceAssistant=True)
    assert 'READ-ONLY · RULES-BASED' in FINDINGS_HTML
    assert 'No AI inference, new collection or action.' in FINDINGS_HTML


def test_sensor_counts_explain_alerts_without_claiming_blocks_or_incident_identity():
    fixture = findings_fixture()
    for i in range(4):
        fixture['items'].append(dict(fixture['items'][0], id='sensor:'+'c'*32+':'+str(i+1),
                                     kind='sensor', source='Synthetic', title='Retry',
                                     subject='192.0.2.4' if i < 2 else None))
    fixture['page'].update(returned=6, candidate_count=7)
    run_harness('findings_browser.cjs', code=FINDINGS_JS, html=FINDINGS_HTML,
                fixture=fixture, sensorCounts=True)
    assert 'Why can alerts outnumber blocks?' in FINDINGS_HTML
    assert 'matching action receipt' in FINDINGS_HTML
    assert '557 alerts and zero recorded blocks' in FINDINGS_HTML
    assert 'Check the expiry and current status' in FINDINGS_HTML
    guide = FINDINGS_HTML.split('id="fw-count-guide"', 1)[1].split('</details>', 1)[0]
    for state in ('Not attempted', 'Suppressed', 'Planned', 'Applied', 'Failed'):
        assert f'<strong>{state}</strong>' in guide
    assert 'Without a receipt, the outcome is unknown' in guide


def test_page_brief_prioritizes_recorded_labels_without_changing_an_open_case():
    fixture = findings_fixture()
    fixture['model'].update(review_block='OWNER_MODEL_BINDING_NOT_RECORDED', release_hold=True)
    a, b = fixture['items']
    a.update(severity='critical', review_state='expected')
    b.update(severity='high')
    fixture['items'].extend([
        dict(b, id='pattern:'+'c'*32, severity='critical', review_state='incorrect'),
        dict(b, id='pattern:'+'d'*32, title='Second high label'),
        dict(b, id='pattern:'+'e'*32, severity='unknown'),
    ])
    fixture['page'].update(returned=5, candidate_count=6)
    run_harness('findings_browser.cjs', code=FINDINGS_JS, html=FINDINGS_HTML,
                fixture=fixture, priorityBrief=True)


def test_findings_distinguishes_filtered_partial_unavailable_and_stale_pages():
    fixture = findings_fixture()
    fixture['model'].update(review_block='OWNER_MODEL_BINDING_NOT_RECORDED', release_hold=True)
    fixture['selected']['gaps'] = []
    run_harness('findings_browser.cjs', code=FINDINGS_JS, html=FINDINGS_HTML,
                fixture=fixture, pageEvidence=True)
    assert 'id="fw-clear-page-filters"' in FINDINGS_HTML


def test_review_history_filters_returned_assessments_without_changing_or_copying_evidence():
    fixture = findings_fixture()
    fixture['items'][1]['review_state'] = 'expected'
    fixture['items'] += [
        dict(fixture['items'][1], id='pattern:'+'c'*32, title='Previously reviewed for investigation', review_state='investigate'),
        dict(fixture['items'][1], id='pattern:'+'d'*32, title='Previously reviewed incorrect match', review_state='incorrect'),
    ]
    fixture['page'].update(returned=4, candidate_count=5)
    run_harness('findings_browser.cjs', code=FINDINGS_JS, html=FINDINGS_HTML,
                fixture=fixture, reviewHistory=True)


def test_evidence_context_distinguishes_recorded_facts_knowledge_and_authority():
    exact_keys = DASHBOARD_JS[DASHBOARD_JS.index('function referenceExactKeys('):
                              DASHBOARD_JS.index('function validatedReferenceSources(')]
    run_harness('findings_browser.cjs', code=exact_keys+FINDINGS_JS, html=FINDINGS_HTML,
                fixture=findings_fixture(), contextPanel=True)
    assert 'Not established by this evidence' in FINDINGS_HTML
    assert 'not proof of authorization, identity or malicious intent' in FINDINGS_HTML


def test_dense_same_time_edge_bursts_and_long_review_remain_explorable():
    run_harness('findings_browser.cjs',code=FINDINGS_JS,html=FINDINGS_HTML,fixture=findings_fixture(),stress=True)


def test_long_source_summary_and_ai_excerpts_preserve_exact_complete_text():
    run_harness('findings_browser.cjs',code=FINDINGS_JS,html=FINDINGS_HTML,fixture=findings_fixture(),longText=True)
    assert FINDINGS_HTML.index('id="fw-story"') < FINDINGS_HTML.index('id="fw-metrics"') < FINDINGS_HTML.index('id="fw-source-summary"')


def test_caution_dialog_requires_fresh_acknowledgment_and_cancel_never_confirms():
    run_harness('findings_caution_browser.cjs',code=CAUTION_JS)


def test_findings_composition_preserves_unique_handlers_and_single_active_owner():
    ids=re.findall(r'\bid="([^"]+)"',INDEX_HTML)
    assert len(ids)==len(set(ids)),Counter(ids)
    for element in ['workspace-findings','room-findings-title','room-findings-table','room-evidence-title','pattern-reviews','ki-reviews','knowledge-setup','ki-device-review','ops-apply','containment-caution']:
        assert f'id="{element}"' in INDEX_HTML
    assert 'data-findings-owned="true"' in INDEX_HTML
    assert 'body:has(#workspace-findings:not([hidden])) .room-chrome{display:none}' in FINDINGS_CSS
    assert '<div class="fw-legacy" inert>' in INDEX_HTML
    assert FINDINGS_JS in DASHBOARD_JS and CAUTION_JS in DASHBOARD_JS and FINDINGS_CSS in DASHBOARD_CSS
    assert "getAttribute?.('data-findings-owned')==='true'" in DASHBOARD_JS
    assert "getAttribute?.('data-findings-owned')!=='true'" in DASHBOARD_JS
    assert 'href="#room-findings-title">Review activity' in INDEX_HTML


def test_operations_apply_uses_same_caution_without_changing_defense_payload():
    assert "owner:'operations'" in OPERATIONS_JS
    assert 'window.MegalodonCaution.open(' in OPERATIONS_JS
    assert "if(confirmed&&valid())action('apply_containment',{plan_id:plan.id})" in OPERATIONS_JS
    assert 'acknowledge_disruption' not in OPERATIONS_JS
    assert "acknowledge_disruption:true" in FINDINGS_JS
    assert "S.planRequest.id" in FINDINGS_JS and "S.feed?.model.settings_sha256" in FINDINGS_JS
    assert 'innerHTML' not in FINDINGS_JS+CAUTION_JS


def test_cadence_explains_actual_tolerance_and_missing_evidence_without_actions():
    run_harness('findings_browser.cjs',code=FINDINGS_JS,html=FINDINGS_HTML,fixture=findings_fixture(),cadence=True)


def test_rule_trust_line_follows_the_returned_posterior():
    fixture = findings_fixture()
    fixture['selected']['rule_trust'] = dict(reviewed=1, expected=0, investigate=0, incorrect=1,
                                             incorrect_share=0.6667, credible_interval=[0.2236, 0.9747])
    run_harness('findings_browser.cjs', code=FINDINGS_JS, html=FINDINGS_HTML, fixture=fixture, ruleTrust=True)


def test_findings_suspends_polling_and_resumes_once_after_visibility_changes():
    run_harness('findings_browser.cjs', code=FINDINGS_JS, html=FINDINGS_HTML,
                fixture=findings_fixture(), pollVisibility=True)
