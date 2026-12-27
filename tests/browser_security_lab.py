"""Exercise the assembled HUD's offline lab with synthetic unavailable APIs.

No live service, capture, model, reference download or firewall action is used.
"""
import asyncio
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from megalodon.dashboard_assets import DASHBOARD_CSS, DASHBOARD_JS, INDEX_HTML


async def main(destination):
    from playwright.async_api import async_playwright, expect
    destination.mkdir(parents=True, exist_ok=True)
    checks, errors, actions = [], [], []
    origin = 'http://127.0.0.1:18791'
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path='/usr/bin/google-chrome', headless=True, chromium_sandbox=True)
        context = await browser.new_context(viewport={'width':1440,'height':1000}, locale='en-US', reduced_motion='reduce', service_workers='block')
        async def route(request):
            url = request.request.url
            assert url.startswith(origin+'/'), 'unexpected external request'
            assert request.request.method == 'GET', 'the learning journey must never start an action'
            if '/api/' in url:
                actions.append(url)
                await request.fulfill(status=503, json={'error':'Synthetic unavailable API'})
            elif url.endswith('/assets/dashboard.js'):
                await request.fulfill(content_type='application/javascript; charset=utf-8', body=DASHBOARD_JS)
            elif url.endswith('/assets/dashboard.css'):
                await request.fulfill(content_type='text/css; charset=utf-8', body=DASHBOARD_CSS)
            else:
                await request.fulfill(content_type='text/html; charset=utf-8', body=INDEX_HTML)
        await context.route('**/*', route)
        page = await context.new_page()
        page.on('pageerror', lambda error: errors.append(str(error)))
        await page.goto(origin+'/#defense-matrix')
        await expect(page.locator('#workspace-tab-analysis')).to_have_attribute('aria-selected','true')
        await expect(page.locator('#defense-matrix')).to_be_visible()
        scores = page.locator('.dm-scores')
        await expect(scores.locator('section')).to_have_count(3)
        await expect(scores.locator('section').filter(has_text='PORT_SCAN')).to_contain_text('3/4 · 75% (30–95%)')
        await expect(scores.locator('section').filter(has_text='SYN_FLOOD')).to_contain_text('1/3 · 33% (6–79%)')
        await expect(scores.locator('section').filter(has_text='DNS_TUNNELING')).to_contain_text('1/15 · 7% (1–30%)')
        await page.locator('.dm-accuracy summary').click()
        for width in (1440, 390, 320):
            await page.set_viewport_size({'width':width,'height':844})
            assert await page.locator('.dm-accuracy').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
        await page.set_viewport_size({'width':1440,'height':1000})
        checks.append('synthetic rates show denominators and provenance fits desktop and mobile')
        from hashlib import sha256
        from megalodon.dashboard_defense_matrix import CASES
        from tools.matrix_ledger import encode, SCHEMA

        result = dict(schema=SCHEMA, revision='a'*40, scope='synthetic examples only',
                      independent_review='unassessed', all_examples_passed=True,
                      rows=[dict(rule=k, case='tests/test_'+v, result='passed')
                            for k,v in sorted(CASES.items())])
        history = page.locator('.dm-history')
        await expect(history.locator('summary')).to_contain_text('synthetic examples passed')
        await history.locator('summary').click()
        await expect(history).to_contain_text('Historical evidence only')
        await expect(history.locator('samp')).to_have_count(2)
        panel = page.locator('.dm-ledger')
        await panel.locator('summary').click()
        revision, digest, ledger = [page.locator('#dm-'+k) for k in ('revision','digest','ledger')]
        verdict = page.locator('#dm-verdict')
        badges = page.locator('.dm-result:not([hidden])')
        await revision.fill(result['revision'])

        async def present(raw):
            await digest.fill(sha256(raw).hexdigest())
            await ledger.fill(raw.decode('ascii').rstrip('\n'))

        await present(encode(result))
        await expect(badges).to_have_count(len(CASES))
        await page.set_viewport_size({'width':320,'height':844})
        assert await panel.evaluate('e=>e.scrollWidth<=e.clientWidth+1')
        await page.set_viewport_size({'width':1440,'height':1000})
        await expect(verdict).to_contain_text('Unsigned synthetic')
        await revision.fill('b'*40)
        await expect(verdict).to_contain_text('Stale')
        await expect(badges).to_have_count(0)
        await revision.fill(result['revision'])
        await digest.fill('0'*64)
        await expect(verdict).to_contain_text('Digest mismatch')
        await expect(badges).to_have_count(0)
        for raw in (encode(dict(result, independent_review='approved')),
                    encode(result).replace(b'"result":"passed"',b'"result":"failed"',1),
                    encode(result).replace(b'"rule":', b'"rule":"extra","rule":',1)):
            await present(raw)
            await expect(verdict).to_contain_text('Cannot verify')
            await expect(badges).to_have_count(0)
        result['all_examples_passed']=False
        for row,status in zip(result['rows'][:3],('failed','missing','incomplete'),strict=True):
            row['result']=status
        await present(encode(result))
        await expect(verdict).to_contain_text('Run did not qualify')
        await expect(scores).to_contain_text('3/4 · 75% (30–95%)')
        for status in ('failed','missing','incomplete'):
            await expect(page.locator('.dm-result[data-outcome="'+status+'"]')).to_have_count(1)
        await expect(page.locator('.dm dl')).to_contain_text('Unassessed')
        await panel.locator('summary').click()
        await expect(badges).to_have_count(0)
        await expect(ledger).to_have_value('')
        checks.append('ledger comparison checks revision, digest, case outcomes and unsigned scope')
        await page.locator('#dm-query').fill('port_scan')
        cards = page.locator('.dm-grid details:visible')
        await expect(cards).to_have_count(2)        # PORT_SCAN and SHARED_PORT_SCAN
        card = cards.filter(has=page.get_by_text('PORT_SCAN', exact=True))
        await expect(card).to_have_count(1)
        await card.locator('summary').focus()
        await page.keyboard.press('Enter')
        await expect(card.locator('ul')).to_contain_text('T1046')
        await expect(card.locator('samp')).to_have_text(
            'tests/test_detector.py::DetectorTests::test_port_scan_counts_distinct_ports')
        await expect(card.locator('samp')).to_be_visible()
        await expect(page.locator('.dm dl')).to_contain_text('Unassessed')
        for width in (390, 320):
            await page.set_viewport_size({'width':width,'height':844})
            assert await card.evaluate('e=>e.scrollWidth<=e.clientWidth+1')
        checks.append('the synthetic case is readable on mobile and validation stays unassessed')
        await page.locator('#dm-filter').select_option('gap')
        await expect(cards).to_have_count(0)
        await page.locator('#dm-filter').select_option('')
        await page.locator('#dm-query').fill('T1046')
        await expect(cards.first).to_be_visible()
        await page.set_viewport_size({'width':390,'height':844})
        assert await page.locator('.dm').evaluate('(e)=>e.scrollWidth<=e.clientWidth+1')
        await page.set_viewport_size({'width':1440,'height':1000})
        checks.append('Defense Matrix opens offline, filters by rule and ID, and reflows on mobile')
        await page.goto(origin+'/#security-lab-title')
        await expect(page.locator('#workspace-tab-analysis')).to_have_attribute('aria-selected','true')
        await expect(page.locator('#security-lab-precision')).to_have_text('8.26%')
        checks.append('cold fragment opens Help; mathematics works independently of unavailable APIs')
        await page.get_by_role('button',name='More common condition',exact=True).focus()
        await page.keyboard.press('Enter')
        await expect(page.locator('#security-lab-precision')).to_have_text('90.91%')
        await expect(page.locator('#security-lab-recall')).to_have_text('90.00%')
        await expect(page.locator('#security-lab-fpr')).to_have_text('1.00%')
        await expect(page.locator('#security-lab-status')).to_contain_text('90.91%')
        checks.append('keyboard preset changes base rate while preserving recall and false-positive rate; status announces results')
        await page.get_by_role('button',name='Only one alert',exact=True).click()
        await expect(page.locator('#security-lab-interval')).to_contain_text('20.65% to 100.00%')
        checks.append('one observed success retains a wide hypothetical Wilson interval')
        await page.locator('#security-lab-tp').fill('')
        await expect(page.locator('#security-lab-results')).to_be_hidden()
        await expect(page.locator('#security-lab-tp')).to_have_attribute('aria-invalid','true')
        for key in ('tp','fp','fn','tn'):
            await page.locator('#security-lab-'+key).fill('0')
        await expect(page.locator('#security-lab-precision')).to_contain_text('Undefined')
        await expect(page.locator('#security-lab-accuracy')).to_contain_text('Undefined')
        checks.append('invalid input hides stale results; zero denominators stay undefined')
        await page.get_by_role('button',name='Rare condition',exact=True).click()
        await page.locator('.security-lab').screenshot(path=str(destination/'security-lab-desktop.png'))
        for width in (390,320):
            await page.set_viewport_size({'width':width,'height':900})
            assert await page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
            assert await page.locator('.security-lab').evaluate('n=>n.scrollWidth<=n.clientWidth+1')
            await expect(page.locator('#security-lab-tp')).to_be_visible()
            checks.append('assembled HUD lab reflows without horizontal clipping at '+str(width))
        await page.locator('.security-lab').screenshot(path=str(destination/'security-lab-phone.png'))
        await page.get_by_text('Recognize attack patterns and choose the evidence to inspect',exact=True).click()
        await page.get_by_role('link',name='Review incoming access',exact=True).click()
        await expect(page.locator('#workspace-tab-live')).to_have_attribute('aria-selected','true')
        await expect(page.locator('#host-protection-title')).to_be_focused()
        checks.append('defensive lesson navigates to and focuses existing host controls without applying policy')
        assert errors == [], errors
        checks.append('no browser JavaScript errors or action requests')
        report=dict(passed=len(checks),checks=checks,browser=browser.version,
                    scope='Assembled HUD, hypothetical lab counts and synthetic unavailable APIs; no host actions')
        (destination/'security-lab-browser.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report,indent=2))
        await context.close()
        await browser.close()


if __name__ == '__main__':
    asyncio.run(main(Path(sys.argv[1])))
