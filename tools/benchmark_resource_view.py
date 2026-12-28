"""Replay the standalone resource panel without a HUD, live data or network.

Run from a trusted source checkout with PYTHONPATH=. and the project's test
dependencies plus Playwright Chromium. Results describe this panel only.
"""
from __future__ import annotations

from datetime import datetime, timedelta
import hashlib
import json
import math
from pathlib import Path
import runpy
import statistics

from megalodon.dashboard_host_telemetry import (
    HOST_TELEMETRY_CSS, HOST_TELEMETRY_HTML, HOST_TELEMETRY_JS,
)

# No real timers or HTTP. Capture the next refresh callback and count created rows.
SETUP = """
x => {
  window.localHudLaunch = {};
  window.fixture = x;
  Date.now = () => Date.parse(x.observed_at);
  window.requests = 0;
  window.rows = 0;
  window.draws = 0;
  const add = document.createElementNS.bind(document);
  document.createElementNS = (ns, tag) => {
    if (tag === 'svg') draws++;
    return add(ns, tag);
  };
  window.poll = null;
  window.setTimeout = (fn, ms) => { if (ms === 2000) window.poll = fn; return 1; };
  window.fetch = async path => {
    if (path !== '/api/host-telemetry') throw Error('Unexpected request');
    requests++;
    return {ok:true, text:async () => JSON.stringify(fixture)};
  };
  const create = document.createElement.bind(document);
  document.createElement = tag => { if (tag === 'tr') rows++; return create(tag); };
}
"""

REPLAY = """
async ({change, advance, stale}) => {
  const durations = [];
  let mutations = 0;
  const observer = new MutationObserver(batch => mutations += batch.length);
  observer.observe(document.body, {subtree:true, childList:true, attributes:true, characterData:true});
  requests = 0;
  draws = 0;
  rows = 0;
  for (let i = 0; i < 81; i++) {
    if (change) fixture.apps[0].read_bps = 1024 * (1 + i % 2);
    if (advance) {
      fixture.observed_at = new Date(Date.parse(fixture.observed_at)+2000).toISOString();
      fixture.history.shift();
      fixture.history.push({...fixture.history.at(-1), observed_at:fixture.observed_at, system_cpu_percent:18+i%3});
      fixture.sockets.tcp = i%4;
      fixture.sockets.remote_peers[0].connections = 2+i%3;
      fixture.notes = i%7===0 ? ['Sample note'] : [];
    }
    const callback = poll;
    poll = null;
    const start = performance.now();
    await callback();
    const height = document.body.offsetHeight;
    const elapsed = performance.now() - start;
    if (!height || document.querySelector('#pc-status').textContent !== (stale ? 'Stale' : 'Live') || !poll)
      throw Error('Panel unavailable');
    if (i >= 6) durations.push(elapsed);
  }
  if (requests !== 81) throw Error('Unexpected poll count');
  observer.disconnect();
  return {durations, requests, rows, draws, mutations, markup:document.body.innerHTML,
          table:document.querySelector('#pc-apps-body').innerText};
}
"""


def reading():
    source = Path(__file__).resolve().parents[1] / 'tests' / 'test_dashboard_host_telemetry_ui.py'
    data = runpy.run_path(str(source))['fixture']()
    end = datetime.fromisoformat(data['observed_at'].replace('Z', '+00:00'))
    data['history'] = [
        dict(data['history'][-1], system_cpu_percent=round(16 + 6 * math.sin(i / 5), 1),
             suite_cpu_percent=round(3 + 1.5 * math.sin(i / 3), 1),
             observed_at=(end - timedelta(seconds=2 * (59-i))).isoformat().replace('+00:00', 'Z'))
        for i in range(60)
    ]
    for i, app in enumerate(data['apps']):
        app.update(process_count=int(i < 3), rss_bytes=(96, 48, 32)[i] * 1048576 if i < 3 else 0,
                   cpu_percent=(1.2, 0.8, 0.4)[i] if i < 3 else 0,
                   read_bps=1024 if i < 3 else 0, write_bps=4096 if i == 0 else 0)
    data['suite'].update(process_count=3, cpu_percent=2.4, memory_percent=.14, rss_bytes=176 * 1048576)
    return data


def replay(browser, *, advance=False, stale=False):
    page = browser.new_page(viewport={'width': 1160, 'height': 1100})
    page.route('**/*', lambda route: route.abort())
    try:
        page.set_content('<style>body{background:#051321;color:white;font:16px Arial}'
                         '*{box-sizing:border-box}' + HOST_TELEMETRY_CSS +
                         '</style><details open class="ops-resource-detail">'
                         '<summary>Local resources · synthetic example</summary>' +
                         HOST_TELEMETRY_HTML + '</details>')
        page.evaluate(SETUP, reading())
        if stale:
            page.evaluate("Date.now = () => Date.parse(fixture.observed_at) + 15000")
        page.add_script_tag(content=HOST_TELEMETRY_JS)
        page.wait_for_function('window.poll !== null', timeout=5000)
        page.set_viewport_size({'width': 390, 'height': 844})
        result = {'browser': browser.version, 'width_at_390': page.evaluate('document.documentElement.scrollWidth')}
        page.set_viewport_size({'width': 1160, 'height': 1100})
        for name, change in [('stable', False), ('one_rate', True)]:
            run = page.evaluate(REPLAY, dict(change=change, advance=advance, stale=stale))
            run['dom_sha256'] = hashlib.sha256(run.pop('markup').encode()).hexdigest()
            samples = run['durations']
            result[name] = dict(run, median_ms=statistics.median(samples),
                                p95_ms=sorted(samples)[math.ceil(.95 * len(samples))-1])
        return result
    finally:
        page.close()


if __name__ == '__main__':
    import argparse
    from playwright.sync_api import sync_playwright

    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--stale', action='store_true', help='Replay fifteen-second-old snapshots')
    modes.add_argument('--advance', action='store_true', help='Advance time, chart points and socket counts')
    args = parser.parse_args()

    with sync_playwright() as driver:
        with driver.chromium.launch() as browser:
            print(json.dumps(replay(browser, advance=args.advance, stale=args.stale), allow_nan=False))
