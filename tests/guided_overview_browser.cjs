const assert = require('node:assert/strict'), vm = require('node:vm');
let input = '';
process.stdin.on('data', value => input += value).on('end', async () => {
  const {code, fixture} = JSON.parse(input), nodes = new Map(), timers = new Map(), requests = [];
  let payload = structuredClone(fixture), failure = false, serial = 0, now = Date.parse(fixture.observed_at), release;
  let held = new Promise(resolve => release = resolve);
  function element(tag = '') {
    return {tag, textContent: '', children: [], attributes: {}, dataset: {}, style: {}, events: {}, hidden: false,
      disabled: false, value: '', setAttribute(key, value) {this.attributes[key] = String(value);},
      append(...values) {this.children.push(...values);}, replaceChildren(...values) {this.children = values;},
      addEventListener(key, callback) {this.events[key] = callback;}, focus() {document.activeElement = this;}};
  }
  function get(id) {if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id);}
  const document = {hidden: false, activeElement: null, getElementById: get, createElement: element,
    createElementNS: (_, tag) => element(tag), addEventListener(key, fn) {this[key]=fn;}};
  class Clock extends Date {static now() {return now;}}
  const context = {localHudLaunch: {}, window: {}, document, Date: Clock, TextEncoder, TextDecoder, Uint8Array,
    AbortController, setTimeout(callback, ms) {const id = ++serial; timers.set(id, {callback, ms}); return id;},
    clearTimeout: id => timers.delete(id), fetch: async (path, options) => {
      requests.push({path, options}); if (held) await held;
      if (path !== '/api/operations' || failure) throw Error('Unavailable synthetic status');
      return {ok: true, headers: {get: () => null}, text: async () => JSON.stringify(payload)};
    }};
  const settle = async () => {await new Promise(resolve => setImmediate(resolve)); await new Promise(resolve => setImmediate(resolve));};
  const click = async id => {get(id).events.click(); await settle();};
  const poll = async () => {
    const item = [...timers].find(([, value]) => value.ms === 2000);
    assert.ok(item, 'existing operations refresh remains scheduled');
    timers.delete(item[0]); await item[1].callback(); await settle();
  };
  const expect = (state, title, target) => {
    assert.equal(get('ops-guide').dataset.state, state);
    assert.equal(get('ops-guide-title').textContent, title);
    assert.equal(get('ops-guide-next').attributes.href, target);
  };
  vm.runInNewContext(code, context);
  expect('unavailable', 'Reading local observations', '#room-findings-title');
  assert.equal(get('ops-guide-refresh').attributes['aria-disabled'], 'true');
  assert.equal(get('ops-guide-refresh').disabled, false, 'loading keeps the control focusable');
  release(); held = null; await settle();
  expect('observed', 'Explore observed connections', '#ops-lens-title');
  assert.equal(get('defense-entry-network').textContent, 'Packet capture running');
  assert.match(get('ops-guide-message').textContent, /No sensor alert labels returned/);
  assert.equal(get('ops-assistant-notices').hidden, false);
  assert.match(get('ops-assistant-status').textContent, /1 area merits review/);
  assert.match(get('ops-assistant-coverage').textContent, /not established/);
  assert.match(get('ops-assistant-findings').textContent, /not an all-clear/);
  assert.match(get('ops-assistant-storage').textContent, /below 90%/);
  // A current budget warning is about the configured evidence budget, not a full disk.
  payload={...fixture,storage:{status:'ready',used_bytes:90,limit_bytes:100,percent:0}};
  await poll(); assert.match(get('ops-assistant-storage').textContent, /at least 90%/i);
  assert.match(get('ops-assistant-status').textContent, /2 areas merit review/);
  payload={...fixture,storage:{status:'ready',used_bytes:100,limit_bytes:100}};
  await poll(); assert.match(get('ops-assistant-storage').textContent, /at or over.*does not establish a full disk/);
  payload={...fixture,storage:{status:'ready',used_bytes:10,limit_bytes:0}};
  await poll(); assert.match(get('ops-assistant-storage').textContent, /unavailable/);
  payload=structuredClone(fixture); await poll();

  const coverage = id => get('ops-sensor-'+id).textContent;
  assert.match(coverage('status'), /No intake report/);
  assert.equal(coverage('suricata_flows'), 'Unknown');
  const times = {suricata_flows:fixture.observed_at, suricata_alerts:null,
    zeek_flows:'2026-09-30T22:57:00.000000Z', zeek_samples:null};
  const intake = {source:'suricata',source_detail:'file',state:'connected',gaps:0,sampling_gaps:0,rejected:0,
    backlog_bytes:0,updated_at:fixture.observed_at,last_admitted_at:times,
    suricata_intake:{state:'checked',checked_at:fixture.observed_at}};
  payload={...fixture,recording_mode:'connection_summaries',sensor_ingestion:intake};
  await poll();
  assert.match(coverage('mode'), /Suricata/);
  assert.match(coverage('suricata_flows'), /2026-09-30 23:00:00 UTC/);
  assert.match(coverage('zeek_flows'), /Over 2 min/);
  assert.match(coverage('suricata_alerts'), /No import this session/);
  assert.match(coverage('alerts'), /checked/i);
  assert.match(coverage('status'), /Recent import/);
  assert.match(get('ops-assistant-coverage').textContent, /recent import was recorded/i);
  assert.match(get('ops-assistant-status').textContent, /No additional review flags/);
  payload.sensor_ingestion={...intake,source:'zeek'};
  await poll();
  assert.match(coverage('status'), /Review gaps/,'recent secondary activity cannot refresh the primary');
  assert.match(get('ops-assistant-coverage').textContent, /gaps or uncertain coverage/);
  payload.sensor_ingestion={...intake,source:'zeek',source_detail:'sample',gaps:2,sampling_gaps:3,rejected:4,
    backlog_bytes:10,suricata_intake:{state:'unavailable',checked_at:fixture.observed_at}};
  await poll();
  assert.match(coverage('status'), /Review gaps/);
  assert.match(coverage('mode'), /Zeek samples/);
  assert.match(coverage('alerts'), /unavailable/i);
  assert.match(coverage('limits'), /2 input gaps.*3 sampling gaps.*4 rejected.*10 B/);
  assert.match(coverage('zeek_samples'), /No import this session/);
  payload.sensor_ingestion={...intake,state:'stale',last_admitted_at:{...times,
    suricata_alerts:'2026-09-30T23:05:00Z',zeek_flows:'2026-02-31T23:00:00Z',zeek_samples:'<invalid>'}};
  await poll();
  assert.match(coverage('mode'), /stale/i);
  for(const id of ['suricata_alerts','zeek_flows','zeek_samples']) assert.equal(coverage(id),'Unknown');
  payload.sensor_ingestion={...intake,source:'<invalid>',source_detail:'file',gaps:-1};
  await poll();
  assert.doesNotMatch(coverage('mode'), /invalid|Suricata|Zeek/);
  assert.match(coverage('limits'), /unknown/i);
  payload=structuredClone(fixture);await poll();
  assert.equal(coverage('suricata_flows'),'Unknown','missing fields must clear old admission times');
  const next = get('ops-guide-next'); next.focus(); await poll();
  assert.equal(get('ops-guide-next'), next); assert.equal(document.activeElement, next, 'polling preserves the focused link');
  const refresh = get('ops-guide-refresh'); refresh.focus();
  held = new Promise(resolve => release = resolve);
  const background = poll(); await settle();
  assert.equal(refresh.textContent, 'Refresh observations', 'automatic reads never churn the label');
  assert.equal(refresh.attributes['aria-disabled'], 'true');
  assert.equal(refresh.disabled, false, 'native focus is preserved during a slow automatic read');
  assert.equal(document.activeElement, refresh);
  const waiting = requests.length; await click('ops-guide-refresh');
  assert.equal(requests.length, waiting, 'pending guard prevents a duplicate request');
  release(); held = null; await background;
  assert.equal(document.activeElement, refresh); assert.equal(refresh.attributes['aria-disabled'], 'false');
  const before = requests.length;
  await click('ops-guide-refresh');
  assert.equal(requests.length, before + 1, 'explicit refresh reuses only the existing operations read');
  assert.equal(requests.at(-1).path, '/api/operations');
  for (const state of ['stopped', 'idle', 'unconfigured', 'failed']) {
    payload = {...fixture, capture: {state}}; await poll();
    expect('capture', 'Choose what to observe', '#support-capture-title');
  }
  payload = {...fixture, capture: {state: 'failed', failure_reason: 'permission_required'}}; await poll();
  expect('capture', 'Review capture access', '#support-capture-title');
  assert.equal(get('defense-entry-network').textContent, 'Capture needs permission');
  payload = {...fixture, endpoints: [], timeline: [], protocols: [], summary: Object.fromEntries(Object.keys(fixture.summary).map(key => [key, 0]))};
  await poll(); expect('waiting', 'Waiting for observations', '#support-capture-title');
  assert.match(get('ops-guide-message').textContent, /no observed metadata/);
  payload = structuredClone(fixture); payload.endpoints[1].findings = [{source: 'Synthetic fixture', signature: 'Review this observation', severity: 'medium', observed_at: fixture.observed_at}];
  await poll(); expect('sensor', 'Review sensor observations', '#ops-lens-title');
  assert.match(get('ops-guide-message').textContent, /1 returned sensor observation/);
  assert.match(get('ops-guide-message').textContent, /separate from saved Findings/);
  const shared = {observed_at: fixture.observed_at, severity: 'medium'};
  payload.endpoints[1].findings = [{...shared, source: 'a|b', signature: 'c'}, {...shared, source: 'a', signature: 'b|c'}];
  payload.endpoints[0].findings = [{...shared, source: 'a|b', signature: 'c'}];
  await poll(); assert.match(get('ops-guide-message').textContent, /2 returned sensor observations/);
  assert.equal(get('ops-findings').textContent, '2', 'distinct tuples survive delimiters and duplicate endpoint labels count once');
  assert.equal(get('brief-findings-value').textContent,'2 labels');
  assert.match(get('ops-assistant-findings').textContent, /not confirmed attacks/);
  assert.doesNotMatch(get('ops-assistant-findings').textContent, /a\|b|Synthetic fixture/,'raw sensor labels and source strings are not echoed by the briefing');
  for (const state of ['idle', 'stopped', 'failed']) {
    payload = {...structuredClone(fixture), recording_mode: 'connection_summaries', capture: {state}};
    await poll(); expect('observed', 'Your network view may be incomplete', '#ops-sensor-coverage');
    assert.equal(get('defense-entry-network').textContent, 'Sensor summary view');
    assert.doesNotMatch(get('ops-guide-message').textContent, /capture settings/);
    payload.endpoints[1].findings = [{...shared, source: 'Synthetic sensor context', signature: 'Observe'}];
    await poll(); expect('sensor', 'Review sensor observations', '#ops-lens-title');
  }
  payload = {...payload, endpoints: [], timeline: [], protocols: [], summary: Object.fromEntries(Object.keys(fixture.summary).map(key => [key, 0]))};
  await poll(); expect('waiting', 'Waiting for sensor observations', '#integrations-title');
  payload = {...structuredClone(fixture), recording_mode: 'packet_metadata',sensor_ingestion:intake}; await poll();
  assert.match(coverage('mode'), /Packet metadata/);
  await click('ops-pause'); expect('unavailable', 'Resume current observations', '#ops-lens-title');
  assert.match(coverage('status'), /Paused/);
  assert.equal(coverage('suricata_flows'),'Unknown');
  assert.equal(get('ops-assistant-notices').hidden,true);
  assert.equal(get('ops-assistant-findings').textContent,'');
  assert.match(get('ops-assistant-status').textContent,/paused/i);
  assert.equal(get('ops-guide-refresh').textContent, 'Resume view');
  assert.equal(get('defense-entry-network').textContent, 'View paused');
  const paused = requests.length; await click('ops-guide-refresh');
  assert.equal(requests.length, paused + 1, 'resume changes display refresh only');
  expect('observed', 'Explore observed connections', '#ops-lens-title');
  now += 11000; await poll(); expect('unavailable', 'Refresh current observations', '#room-findings-title');
  assert.match(coverage('status'), /Stale/);
  assert.equal(coverage('suricata_flows'),'Unknown');
  assert.match(get('ops-guide-message').textContent, /no longer current/);
  assert.equal(get('ops-assistant-notices').hidden,true);
  assert.equal(get('ops-assistant-storage').textContent,'');
  assert.match(get('ops-assistant-status').textContent,/expired/);
  failure = true; await poll(); expect('unavailable', 'Refresh current observations', '#room-findings-title');
  assert.match(coverage('status'), /Refresh failed/);
  assert.equal(coverage('suricata_flows'),'Unknown');
  assert.equal(get('defense-entry-network').textContent, 'Current status unavailable');
  assert.match(get('ops-guide-message').textContent, /could not be checked/);
  assert.match(get('ops-assistant-status').textContent,/unavailable/);
  assert.equal(get('ops-assistant-notices').hidden,true);
  failure = false; now = Date.parse(fixture.observed_at); payload = structuredClone(fixture);
  await click('ops-guide-refresh'); expect('observed', 'Explore observed connections', '#ops-lens-title');
  payload={...fixture,observed_at:new Date(now+6000).toISOString()}; await poll();
  assert.equal(get('ops-assistant-notices').hidden,true,'future snapshot outside allowed clock tolerance cannot supply a current briefing');
  assert.equal(get('ops-assistant-coverage').textContent,'');
  payload={...fixture,summary:null}; await poll();
  assert.equal(get('ops-assistant-notices').hidden,true,'rejected refresh cannot re-use previous briefing');
  assert.match(get('ops-assistant-status').textContent,/unavailable/);
  payload=structuredClone(fixture); await poll();
  assert.equal(get('ops-assistant-notices').hidden,false,'a valid refresh recovers the briefing');
  const tick=async()=>{now+=2000;payload.observed_at=new Date(now).toISOString();await poll();};
  const entries=()=>get('brief-entries').children;
  const announcement=()=>get('brief-announce').textContent;
  assert.equal(entries().length,0,'first observation is a baseline, not a change');
  await tick();assert.equal(entries().length,0);
  payload.storage={status:'ready',used_bytes:92,limit_bytes:100};await tick();
  assert.equal(get('ops-guide-next').attributes.href,'#storage-history-title');
  assert.equal(get('brief-meter').value,92);assert.equal(entries().length,1);
  const firstAnnouncement=announcement();assert.match(firstAnnouncement,/90/);
  const stable=entries()[0];payload.storage.used_bytes=95;await tick();await poll();
  assert.equal(entries()[0],stable,'small fluctuations and repeat snapshots do not append entries');
  assert.equal(get('brief-meter').value,95);
  payload.storage.used_bytes=101;payload.endpoints[1].findings=[{...shared,source:'private source',signature:'private label'}];
  await tick();
  assert.equal(get('brief-meter').value,100);
  assert.equal(get('ops-guide-next').attributes.href,'#ops-lens-title','labels lead but storage stays visible');
  assert.equal(entries().length,2);assert.match(get('brief-latest').textContent,/labels appeared.*reached/);
  assert.doesNotMatch(get('brief-latest').textContent,/private/);
  assert.equal(announcement(),firstAnnouncement,'cooldown does not suppress visible updates');
  payload.endpoints[1].findings.push({...shared,source:'x',signature:'y'});await tick();
  assert.equal(entries().length,2,'a count change within one category is not a new alert');
  assert.equal(get('brief-findings-value').textContent,'2 labels');
  payload.endpoints[1].findings=[];await tick();
  assert.match(get('brief-latest').textContent,/no longer shows/);
  assert.equal(get('ops-guide-title').textContent,'Your evidence budget has been reached');
  for(let i=0;i<12;i++){payload.storage.used_bytes=i%2?94:40;await tick();}
  assert.equal(entries().length,5);assert.notEqual(announcement(),firstAnnouncement);
  document.hidden=true;document.visibilitychange();await settle();
  assert.equal(get('ops-assistant-notices').hidden,true);
  assert.equal(entries().length,0);assert.equal(announcement(),'');
  held=new Promise(resolve=>release=resolve);
  document.hidden=false;document.visibilitychange();await settle();
  assert.equal(get('ops-assistant-notices').hidden,true,'resume awaits a fresh read');
  release();held=null;await settle();
  assert.equal(entries().length,0);assert.equal(get('ops-assistant-notices').hidden,false);
  payload.storage.used_bytes=95;await tick();assert.equal(entries().length,0);
  payload.storage.used_bytes=100;await tick();assert.equal(entries().length,1);
  await click('ops-pause');assert.equal(entries().length,0);
  assert.equal(get('brief-meter').hidden,true);assert.equal(get('brief-meter').value,0);
  assert.ok(requests.every(request => request.options.method === 'GET'), 'guidance never posts or starts a protected action');
  assert.ok(requests.every(request => ['/api/operations', '/api/defense'].includes(request.path)), 'no new endpoint or background read');
  assert.equal(next.events.click, undefined, 'next step remains a native read-only fragment link');
  console.log('guided overview states, retry, focus, and read-only boundaries passed');
}).on('error', error => {console.error(error); process.exitCode = 1;});
process.on('unhandledRejection', error => {console.error(error); process.exitCode = 1;});
