"""Native active-Findings journey; synthetic same-origin evidence and no host actions."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from megalodon.dashboard_traffic import unavailable
from test_dashboard_findings_ui import conversation_fixture, findings_fixture


async def exercise_findings_workbench(browser, port, password, passed):
    from playwright.async_api import expect

    origin = f'http://127.0.0.1:{port}'
    base = findings_fixture()
    base['items'][1].update(review_state='expected', source='zeek-conn',
                            evidence_refs=['b'*32+':'+str(i) for i in range(1, 6)])
    base['selected']['facts'].update(src_ip='192.0.2.10', dst_ip='1.1.1.1',
        protocol='TCP', recorded_evidence=dict(count=100, window_seconds=10))
    base['selected']['linked_packet'] = dict(id='23', observed_at=base['items'][0]['observed_at'],
        src_ip='192.0.2.10', dst_ip='1.1.1.1', src_port=40000, dst_port=443, protocol='TCP',
        tcp_flags=['SYN'], byte_count='54', run_id='2', source='jsonl',
        run_status='completed', termination_reason='source_exhausted')
    base['selected']['conversation'] = conversation_fixture(base['selected']['linked_packet'])
    base['selected']['capture'] = dict(producer='tshark', segment='a'*32, run_id='2', interface='eth0',
                                      interface_received=12, dropped=2, skipped=1)
    base['selected']['reference_context'] = dict(state='available', reference=dict(
        id='d3fend@synthetic:reference', source='d3fend', edition='synthetic', identifier='reference',
        title='Synthetic defensive reference', url='https://example.invalid/reference', context_only=True))
    scenario = dict(mode='available', signed_in=False, analyzed=False, capture_finished=False, bridge=True, review_block=None)
    traffic = unavailable()
    anchor = dict(base['selected']['linked_packet'], run_status='running', termination_reason=None)
    receipt = dict(base['selected']['capture'], interface_received=None, dropped=None, skipped=None)
    traffic.update(status='available', reason='Synthetic bounded metadata for the linked-review journey.',
                   quality='degraded', excluded_event_candidates=0,
                   window=dict(start=anchor['observed_at'], end=anchor['observed_at']),
                   events=[anchor], capture=receipt,
                   findings=[dict(id='7', event_id=anchor['id'], detected_at=anchor['observed_at'],
                                  rule_id='PORT_SCAN', severity='MEDIUM',
                                  detector_version='unknown; not stored on historical finding', measurement=None)])
    context = await browser.new_context(viewport=dict(width=1440, height=1000),
        reduced_motion='reduce', service_workers='block')
    requests, violations, errors, captures = [], [], [], []
    output = Path(__file__).resolve().parents[1] / 'artifacts/finding-inspector'

    async def local_only(route):
        target, method = urlsplit(route.request.url), route.request.method
        if target.scheme != 'http' or target.netloc != f'127.0.0.1:{port}':
            violations.append('nonlocal Findings request');await route.abort();return
        if method not in ('GET', 'HEAD'):
            if target.path == '/sign-in' and method == 'POST' and not scenario['signed_in']:
                scenario['signed_in'] = True;await route.continue_();return
            if target.path == '/api/findings' and method == 'POST':
                body = route.request.post_data_json
                requests.append((target.path, method, body.get('action')))
                if body.get('action') == 'analyze':
                    assert body['finding_id'] == base['items'][0]['id']
                    assert body['context_sha256'] == base['selected']['context_sha256']
                    scenario['analyzed'] = True
                    await route.fulfill(status=202, content_type='application/json',
                        body=json.dumps(dict(schema='megalodon-findings-action-v1', defense=base['defense'])));return
            violations.append('unexpected Findings host action');await route.abort();return
        requests.append((target.path, method, None))
        if target.path == '/api/traffic' and scenario['bridge']:
            traffic['generated_at'] = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
            await route.fulfill(status=200, content_type='application/json', body=json.dumps(traffic));return
        if target.path != '/api/findings':
            await route.continue_();return
        if scenario['mode'] == 'failed':
            await route.fulfill(status=503, content_type='application/json', body='{}');return
        value, query = deepcopy(base), parse_qs(target.query)
        value['model']['review_block'] = scenario['review_block']
        value['model']['release_hold'] = scenario['review_block'] == 'OWNER_MODEL_BINDING_NOT_RECORDED'
        value['generated_at'] = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
        for key in ('start', 'end', 'source', 'severity'):
            if key in query:value['scope'][key] = query[key][0]
        if scenario['mode'] in ('empty', 'partial', 'unavailable'):
            partial = scenario['mode'] == 'partial'
            value.update(state=scenario['mode'], items=[], selected=None,
                         gaps=['Synthetic source gap.'] if partial else [])
            value['page'].update(returned=0, next_cursor=None, candidate_count=0, truncated=partial)
        elif query.get('selected'):
            selected = next((row for row in value['items'] if row['id'] == query['selected'][0]), None)
            value['selected']['finding'] = selected
            if selected and selected['kind']=='pattern':
                value['selected']['evidence_refs'] = selected['evidence_refs']
                value['selected'].pop('linked_packet', None)
                value['selected'].pop('conversation', None)
                value['selected'].pop('capture', None)
                value['selected']['reference_context'] = dict(state='not_mapped', reference=None)
                value['selected']['facts'] = dict(rule='REGULAR_INTERVAL',recorded_evidence=dict(
                    port=443, protocol='TCP', unique_observations=5, median_interval_us=3000000))
                value['selected']['cadence_connection'] = dict(destination='192.0.2.55', checked=5,
                    programs={'example-app':4} if scenario['mode']!='no_program' else {})
            elif selected and not scenario['capture_finished']:
                detail = value['selected']
                detail['linked_packet'].update(run_status='running', termination_reason=None)
                detail['capture'].update(interface_received=None, dropped=None, skipped=None)
                detail['context_sha256'] = detail['analysis']['context_sha256'] = 'd'*64
            if scenario['analyzed']:
                value['selected']['analysis'].update(state='ready',
                    explanation='The recorded observation contains 100 TCP packets; intent is unknown.',
                    alternative='Ordinary connection retries could produce similar observations.',
                    missing='The complete detector evaluation context is unavailable.',
                    citations=['E1'], model=value['model']['name'], model_digest=value['model']['digest'])
        else:value['selected'] = None
        await route.fulfill(status=200, content_type='application/json', body=json.dumps(value))

    await context.route('**/*', local_only)
    page = await context.new_page();page.set_default_timeout(10000)
    page.on('pageerror', lambda _: errors.append('uncaught Findings page error'))

    async def refresh(mode):
        scenario['mode'] = mode
        # Public user navigation restarts a read without inventing a test-only API.
        await page.locator('#workspace-tab-live').click()
        await page.locator('#workspace-tab-findings').click()

    try:
        await page.goto(origin+'/')
        await page.locator('#password').fill(password)
        await page.locator('#submit').click()
        await page.locator('#workspace-tab-live').click()
        await page.locator('#guide-details > summary').click()
        await page.get_by_role('link', name='Inspect packets').press('Enter')
        await page.locator('#room-activity-table tbody button').first.press('Enter')
        await expect(page.locator('#workspace-analysis')).to_be_visible()
        await expect(page.locator('#room-packet-details-title')).to_be_focused()
        direct = page.get_by_role('button', name='Open exact finding '+base['items'][0]['id'])
        await expect(direct).to_be_visible()
        await direct.press('Enter')
        await expect(page.locator('#fw-packet-handoff-status')).to_contain_text('Exact packet and finding matched')
        await expect(page.locator('#fw-case-title')).to_have_text(base['items'][0]['title'])
        await expect(page.locator('#fw-case-title')).to_be_focused()
        passed('native exact packet-to-finding handoff selects the matching case with keyboard focus')
        await page.get_by_role('button', name='Return to saved packet').press('Enter')
        await expect(page.locator('#room-packet-details')).to_be_visible()
        await expect(page.locator('#workspace-analysis')).to_be_visible()
        await expect(page.locator('#room-packet-details-title')).to_be_focused()
        await expect(page.locator('#room-packet-selection-status')).to_contain_text('Returned to the exact saved packet')
        await direct.press('Enter')
        await expect(page.locator('#fw-packet-handoff-status')).to_contain_text('Exact packet and finding matched')
        passed('native exact packet and finding round trip restores packet inspection and focus')
        scenario['mode'] = 'empty'
        await expect(page.locator('#fw-packet-handoff-status')).to_contain_text('No other case was selected')
        await expect(page.locator('#fw-linked-packet')).to_be_hidden()
        await expect(page.locator('#fw-evidence-context')).to_be_hidden()
        await expect(page.locator('#fw-investigation')).to_be_hidden()
        await expect(page.locator('#fw-investigation-events')).to_be_empty()
        await expect(page.locator('#fw-analyze')).to_be_disabled()
        scenario['mode'] = 'available'
        await expect(page.locator('#fw-packet-handoff-status')).to_contain_text('Exact packet and finding matched')
        passed('native exact handoff refuses disappeared evidence without selecting another case')
        scenario['bridge'] = False
        rows = page.locator('#fw-list button')
        await expect(rows).to_have_count(2)
        await expect(page.locator('#room-findings-table')).to_be_hidden()
        await rows.first.focus();await page.keyboard.press('Enter')
        await expect(page.locator('#fw-packet-handoff-status')).to_be_empty()
        await expect(page.locator('#fw-case-title')).to_have_text(base['items'][0]['title'])
        await expect(page.locator('#fw-story')).to_contain_text('192.0.2.10')
        await expect(page.locator('#fw-story')).to_contain_text('1.1.1.1')
        await expect(page.locator('#fw-metrics')).to_contain_text('100')
        await page.locator('.fw-trace > summary').click()
        await expect(page.locator('#fw-refs')).to_contain_text(base['selected']['evidence_refs'][0])
        passed('native active Findings selects retained facts and qualified references with keyboard input')
        history_filter = page.locator('#fw-review-filter')
        await expect(page.locator('#fw-review-history-note')).to_contain_text('1 of 2 returned observations have an assessment')
        await history_filter.select_option('reviewed')
        await expect(rows).to_have_count(1)
        await expect(rows.first).to_contain_text('Expected activity')
        await expect(page.locator('#fw-review-selection-note')).to_be_visible()
        history_panel = page.locator('.fw-history-filter')
        passed('native desktop review filter fits its feed',
               await history_panel.evaluate('n => n.scrollWidth <= n.clientWidth + 1'))
        output.mkdir(parents=True, exist_ok=True)
        history_path = output/'review-history-1440.png'
        await history_panel.screenshot(path=str(history_path), animations='disabled')
        captures.append(dict(file=history_path.name, sha256=hashlib.sha256(history_path.read_bytes()).hexdigest(), viewport=1440))
        await expect(page.locator('#fw-case-title')).to_have_text(base['items'][0]['title'])
        await history_filter.select_option('all')
        await expect(rows).to_have_count(2)
        passed('native review history filters only returned assessments without changing selection')
        evidence_context = page.locator('#fw-evidence-context')
        await expect(evidence_context).to_be_visible()
        await expect(evidence_context).to_contain_text('Fixed detector · medium recorded severity')
        await expect(evidence_context).to_contain_text('Synthetic defensive reference')
        await expect(evidence_context).to_contain_text('Relevance to this event is unverified')
        await expect(evidence_context).to_contain_text('Not established by this evidence')
        await expect(page.locator('#fw-desk-title a.help-context')).to_have_attribute('href', '#help-review')
        await expect(page.locator('#fw-case-title a')).to_have_count(0)
        await expect(evidence_context.locator('a')).to_have_count(1)
        await expect(evidence_context.locator('a')).to_have_attribute('href', '#knowledge-setup')
        passed('native evidence context separates recorded facts, local knowledge and unknown authority')
        investigation = page.locator('#fw-investigation')
        await expect(investigation).to_be_visible()
        await page.locator('#fw-desk-evidence').press('Enter')
        await expect(page.locator('#fw-evidence-context-title')).to_be_focused()
        await page.locator('#fw-desk-time').press('Enter')
        await expect(page.locator('#fw-investigation-title')).to_be_focused()
        await page.locator('#fw-file > summary').press('Enter')
        await page.locator('#fw-file-add').click()
        await page.locator('#fw-file-choice').select_option('investigate')
        async with page.expect_download() as pending_report:
            await page.locator('#fw-file-report').click()
        report = await pending_report.value
        assert report.suggested_filename == 'MEGALODON-case.html'
        markup = (await report.path()).read_text(encoding='utf-8')
        assert base['items'][0]['id'] in markup and 'Investigate further' in markup
        assert base['token'] not in markup and '192.0.2.10' not in markup and '<script' not in markup
        await page.locator('#fw-file > summary').press('Enter')
        passed('native case report contains the selected reference without packet addresses or tokens')
        milestones = investigation.locator('#fw-investigation-events > li')
        await expect(milestones).to_have_count(3)
        await expect(milestones.nth(0)).to_have_attribute('data-kind', 'finding')
        await expect(milestones.nth(1)).to_have_attribute('data-kind', 'linked')
        await expect(milestones.nth(2)).to_contain_text('Latest returned packet')
        await expect(investigation).to_contain_text('Equal timestamps do not establish order')
        await expect(investigation).to_contain_text('2 returned packets')
        await expect(page.locator('#fw-investigation-coverage')).to_contain_text('Recording is still running')
        linked = page.locator('#fw-linked-packet')
        await expect(linked).to_be_visible()
        await page.locator('#fw-investigation-packet').press('Enter')
        await expect(page.locator('#fw-linked-packet-summary')).to_be_focused()
        await expect(page.locator('#fw-linked-packet-fields')).to_contain_text('1.1.1.1:443')
        await expect(page.locator('#fw-linked-packet-fields')).to_contain_text('SYN')
        await expect(page.locator('#fw-linked-packet-fields')).to_contain_text('TShark · managed HUD capture')
        await expect(page.locator('#fw-linked-packet-fields')).to_contain_text('2 · running')
        passed('native Findings opens the exact linked packet without a host action')
        conversation = page.locator('#fw-conversation')
        await page.locator('#fw-investigation-conversation').press('Enter')
        await expect(page.locator('#fw-conversation-summary')).to_be_focused()
        passed('native investigation milestones open the existing exact packet and conversation with keyboard focus')
        await expect(conversation.locator('[data-anchor="true"]')).to_be_visible()
        await expect(page.locator('#fw-conversation-packets')).to_contain_text('Destination to source')
        await expect(page.locator('#fw-conversation-source')).to_have_text('192.0.2.10:40000')
        await expect(page.locator('#fw-conversation-destination')).to_have_text('1.1.1.1:443')
        await expect(page.locator('#fw-conversation-total')).to_have_text('2')
        await expect(page.locator('#fw-conversation-forward')).to_have_text('1')
        await expect(page.locator('#fw-conversation-reverse')).to_have_text('1')
        await expect(conversation.locator('[data-anchor="true"]')).to_contain_text('0 µs')
        await expect(conversation.locator('[data-direction="reverse"]')).to_contain_text('+1.000000 s')
        passed('native visual conversation shows exact endpoints, directions, counts and offsets')
        await expect(page.locator('#fw-conversation-coverage')).to_contain_text('recording is still running')
        # Keep the keyboard on the existing conversation summary across
        # receipt completion. The synthetic timeline case separately checks
        # preservation when the timeline button itself has focus.
        await expect(conversation.locator('summary')).to_be_focused()
        scenario['capture_finished'] = True
        await expect(page.locator('#fw-investigation-coverage')).to_contain_text('Completed · source exhausted')
        await expect(page.locator('#fw-investigation-coverage')).to_contain_text('Full capture coverage remains unverified')
        await expect(conversation.locator('summary')).to_be_focused()
        await expect(milestones).to_have_count(3)
        passed('native investigation timeline survives receipt completion without changing milestones or keyboard focus')
        await expect(page.get_by_text('2 dropped · 12 received', exact=True)).to_be_visible()
        await expect(page.locator('#fw-conversation-coverage')).to_contain_text('The capture session reported drops')
        await expect(page.locator('#fw-conversation-coverage')).to_contain_text('MEGALODON skipped 1 metadata row.')
        await expect(page.locator('#fw-conversation-coverage')).to_contain_text('Full capture coverage remains unverified.')
        await expect(page.locator('#fw-linked-packet-fields')).to_contain_text('Completed · source exhausted')
        await expect(conversation.locator('[data-anchor="true"]')).to_be_visible()
        await expect(conversation.locator('summary')).to_be_focused()
        passed('native Findings opens the source-bound conversation timeline with keyboard input')
        passed('native capture completion updates counts and keeps the packet and conversation open')

        await page.locator('#fw-search').fill(base['items'][0]['id'])
        await expect(rows).to_have_count(1)
        await expect(rows.first).to_have_attribute('data-finding', base['items'][0]['id'])
        await expect(page.locator('#fw-case-title')).to_have_text(base['items'][0]['title'])
        await page.locator('#fw-search').fill('detector:'+'c'*32+':7')
        await expect(rows).to_have_count(0)
        await page.locator('#fw-search').fill('no-synthetic-match')
        await expect(rows).to_have_count(0)
        page_note = page.locator('#fw-page-note')
        clear = page.get_by_role('button', name='Clear page filters', exact=True)
        await expect(page_note).to_contain_text('Search hides 2 observations')
        await history_filter.select_option('expected')
        await expect(page_note).to_contain_text('Search and review history hide')
        await clear.press('Enter')
        await expect(page.locator('#fw-search')).to_be_focused()
        await expect(page.locator('#fw-search')).to_have_value('')
        await expect(history_filter).to_have_value('all')
        await expect(page_note).to_be_hidden()
        await expect(rows).to_have_count(2)
        await expect(page.locator('#fw-case-title')).to_have_text(base['items'][0]['title'])
        passed('native Findings search preserves the selected case and changes no evidence')

        scenario['review_block'] = 'OWNER_MODEL_BINDING_NOT_RECORDED'
        await expect(page.locator('#fw-ai-state')).to_have_text('Analysis paused')
        await expect(page.locator('#fw-ai-message')).to_contain_text('OWNER_MODEL_BINDING_NOT_RECORDED')
        await expect(page.locator('#fw-analyze')).to_be_disabled()
        await expect(page.locator('#fw-ai-setup')).to_be_visible()
        await expect(page.locator('#fw-case-title')).to_have_text(base['items'][0]['title'])
        assert not any(method == 'POST' for _, method, _ in requests)
        passed('native Findings release hold states the reason before any AI request')
        scenario['review_block'] = None
        await expect(page.locator('#fw-analyze')).to_be_enabled()
        await page.locator('#fw-analyze').click()
        await expect(page.locator('#fw-ai-result')).to_contain_text('100 TCP packets')
        await expect(page.locator('#fw-ai-result')).to_contain_text('Ordinary connection retries')
        await expect(page.locator('#fw-action-status')).to_be_empty()
        passed('native selected-fact AI result stays in its own status lane')

        for width in (1440, 390, 375):
            await page.set_viewport_size(dict(width=width, height=1000))
            await page.locator('#fw-case-title').scroll_into_view_if_needed()
            fits = await page.locator('#findings-workbench').evaluate('''n =>
                n.scrollWidth<=n.clientWidth+1 && document.documentElement.scrollWidth<=innerWidth+1''')
            passed('native active Findings reflow '+str(width), fits)
            geometry = await page.locator('#fw-timeline').evaluate('''n => {
                const a=[...n.querySelectorAll('button')].map(x=>x.getBoundingClientRect());
                return a.every((r,i)=>a.slice(i+1).every(s=>r.right<=s.left+1||s.right<=r.left+1||r.bottom<=s.top+1||s.bottom<=r.top+1));
            }''')
            passed('native activity groups do not overlap '+str(width), geometry)
            output.mkdir(parents=True, exist_ok=True)
            path = output/f'active-findings-{width}.png'
            await page.screenshot(path=str(path), full_page=False, animations='disabled')
            captures.append(dict(file=path.name, sha256=hashlib.sha256(path.read_bytes()).hexdigest(), viewport=width))
            await expect(conversation.locator('[data-anchor="true"]')).to_be_visible()
            conversation_fits = await conversation.evaluate('''n =>
                n.scrollWidth<=n.clientWidth+1 && document.documentElement.scrollWidth<=innerWidth+1''')
            passed('native conversation sequence fits viewport '+str(width), conversation_fits)
            desk = page.locator('#fw-desk')
            passed('investigation shortcuts fit viewport '+str(width),
                   await desk.evaluate('n => n.scrollWidth<=n.clientWidth+1'))
            timeline_fits = await investigation.evaluate('''n =>
                n.scrollWidth<=n.clientWidth+1 && [...n.querySelectorAll('li,button')].every(d=>d.scrollWidth<=d.clientWidth+1)''')
            passed('native investigation timeline fits viewport '+str(width), timeline_fits)
            timeline_path = output/f'investigation-timeline-{width}.png'
            await investigation.screenshot(path=str(timeline_path), animations='disabled')
            captures.append(dict(file=timeline_path.name, sha256=hashlib.sha256(timeline_path.read_bytes()).hexdigest(), viewport=width))
            context_fits = await evidence_context.evaluate('''n =>
                n.scrollWidth<=n.clientWidth+1 && [...n.querySelectorAll('dd')].every(d=>d.scrollWidth<=d.clientWidth+1)''')
            passed('native evidence context fits viewport '+str(width), context_fits)
            evidence_path = output/f'evidence-context-{width}.png'
            await evidence_context.screenshot(path=str(evidence_path), animations='disabled')
            captures.append(dict(file=evidence_path.name, sha256=hashlib.sha256(evidence_path.read_bytes()).hexdigest(), viewport=width))
            path = output/f'conversation-sequence-{width}.png'
            await conversation.screenshot(path=str(path), animations='disabled')
            captures.append(dict(file=path.name, sha256=hashlib.sha256(path.read_bytes()).hexdigest(), viewport=width))

        await page.evaluate('''() => {window.__findingCaution=window.MegalodonCaution.open({
            owner:'synthetic-native-check',ip:'198.51.100.10',planId:'a'.repeat(32),
            expiresAt:new Date(Date.now()+60000).toISOString(),validate:()=>true});}''')
        await expect(page.locator('#containment-caution')).to_be_visible()
        await expect(page.locator('#caution-title')).to_be_focused()
        await expect(page.locator('#caution-ack')).not_to_be_checked()
        await expect(page.locator('#caution-confirm')).to_be_disabled()
        await page.keyboard.press('Escape')
        assert await page.evaluate('window.__findingCaution') is False
        passed('native phone caution begins at its heading unchecked and Escape never confirms')

        await refresh('failed')
        await expect(evidence_context).to_be_hidden()
        await expect(investigation).to_be_hidden()
        await expect(milestones).to_have_count(0)
        await expect(page.locator('#fw-status')).to_have_attribute('data-state', 'unavailable')
        await expect(page.locator('#fw-analyze')).to_be_disabled()
        await expect(page_note).to_contain_text('Current results unknown')
        await refresh('unavailable')
        await expect(page_note).to_contain_text('Evidence unavailable')
        await expect(page.locator('#fw-chart-count')).to_have_text('Observation count unknown')
        await refresh('partial')
        await expect(page_note).to_contain_text('Partial coverage')
        await refresh('empty')
        await expect(page_note).to_contain_text('No matching records returned')
        await expect(clear).to_be_hidden()
        await expect(rows).to_have_count(0)
        await expect(page.locator('#fw-analyze')).to_be_disabled()
        await refresh('available')
        # The observation feed is intentionally collapsed at phone widths.
        if await page.locator('#fw-feed').get_attribute('open') is None:
            await page.locator('#fw-feed > summary').click()
        await expect(rows).to_have_count(2)
        passed('native failed and empty Findings stay explicit and recover through navigation')
        await page.locator('#fw-search').fill('no-synthetic-match')
        await page.locator('#fw-feed > summary').click()
        await expect(clear).to_be_visible()
        passed('native phone page explanation fits outside the collapsed list',
               await page_note.evaluate('n => n.scrollWidth <= n.clientWidth + 1'))
        await clear.press('Enter')
        await expect(page.locator('#fw-search')).to_be_focused()
        await expect(rows).to_have_count(2)
        passed('native phone page filters recover without losing keyboard focus')
        await history_filter.select_option('expected')
        await expect(rows).to_have_count(1)
        passed('native phone review filter fits its feed',
               await history_panel.evaluate('n => n.scrollWidth <= n.clientWidth + 1'))
        history_path = output/'review-history-375.png'
        await history_panel.screenshot(path=str(history_path), animations='disabled')
        captures.append(dict(file=history_path.name, sha256=hashlib.sha256(history_path.read_bytes()).hexdigest(), viewport=375))
        await rows.first.press('Enter')
        await expect(page.locator('#fw-case-title')).to_have_text(base['items'][1]['title'])
        await expect(page.locator('#fw-case-title')).to_be_focused()
        await expect(page.locator('#fw-evidence-context-assessment')).to_contain_text('Expected activity')
        passed('native review history reopens the selected retained assessment with keyboard focus')
        await history_filter.select_option('all')
        await expect(rows).to_have_count(2)
        await expect(linked).to_be_hidden()
        await expect(evidence_context).to_contain_text('no supported rule-to-reference mapping')
        await expect(investigation).to_contain_text('no linked packet projection')
        await expect(milestones).to_have_count(1)
        await expect(page.locator('#fw-investigation-packet')).to_be_hidden()
        await expect(page.locator('#fw-investigation-conversation')).to_be_hidden()
        await expect(page.locator('#fw-evidence-context-reference')).to_be_empty()
        await expect(page.locator('#fw-linked-packet-fields')).to_be_empty()
        await expect(page.locator('#fw-conversation-packets')).to_be_empty()
        card = investigation.locator('#fw-cadence')
        await expect(card).to_contain_text('example-app')
        await expect(card).to_contain_text('4 of 5')
        await expect(card).to_contain_text('Program unknown for 1')
        await expect(card).to_contain_text('192.0.2.55')
        await expect(card).to_contain_text('typically 3 seconds apart')
        await refresh('no_program')
        await rows.nth(1).click()
        await expect(card.locator('strong')).to_have_text('Program unknown')
        await expect(card).not_to_contain_text('example-app')
        await rows.first.click()
        await expect(card).to_be_hidden()
        passed('native Findings shows recorded program coverage, destination and timing and clears stale names')
        passed('native Findings has no uncaught error or unintended host/network action',
            not errors and not violations and all(method != 'POST' or action == 'analyze' for _, method, action in requests))
        (output/'manifest.json').write_text(json.dumps(dict(schema='active-findings-browser-v1',
            status='passed', fixture='synthetic-documentation-addresses', captures=captures,
            scope='Native candidate UI with synthetic local responses; no real containment or installed-host acceptance'), indent=2)+'\n')
    finally:
        await context.close()
