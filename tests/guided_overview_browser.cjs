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
  const trail=(area='storage')=>get('trail-'+area).children.map(bar=>bar.dataset.level).filter(Boolean);
  const updateMode=()=>get('ops-guide').dataset.update;
  const usage=()=>get('guide-usage').textContent;
  vm.runInNewContext(code, context);
  assert.equal(updateMode(),'waiting');
  const line=id=>get('brief-'+id).textContent;
  const noExecutive=()=>{
    assert.equal(get('brief-executive').hidden,true);
    for(const id of ['latest','other','limit','history-count'])assert.equal(line(id),'',id);
  };
  noExecutive();
  expect('unavailable', 'Reading local observations', '#room-findings-title');
  assert.equal(get('ops-guide-refresh').attributes['aria-disabled'], 'true');
  assert.equal(get('ops-guide-refresh').disabled, false, 'loading keeps the control focusable');
  release(); held = null; await settle();
  assert.equal(updateMode(),'auto');
  assert.deepEqual(trail(),['0']);
  assert.deepEqual(trail('coverage'),['unknown']);
  assert.deepEqual(trail('findings'),['0']);
  assert.equal(get('guide-key').hidden,false);
  expect('observed', 'Explore observed connections', '#ops-lens-title');
  assert.equal(get('defense-entry-network').textContent, 'Packet capture running');
  assert.equal(get('capture-status').textContent, 'Packet capture running');
  assert.match(get('ops-guide-message').textContent, /No sensor alert labels returned/);
  assert.equal(get('ops-assistant-notices').hidden, false);
  assert.match(get('ops-assistant-status').textContent, /1 area merits review/);
  assert.match(get('ops-assistant-coverage').textContent, /not established/);
  assert.match(get('ops-assistant-findings').textContent, /not an all-clear/);
  assert.match(get('ops-assistant-storage').textContent, /below 90%/);
  assert.equal(get('brief-executive').hidden,false);
  assert.match(line('latest'),/first reading/);
  assert.match(line('other'),/intake not verified/);
  assert.match(line('limit'),/every connection/);
  // A current budget warning is about the configured evidence budget, not a full disk.
  payload={...fixture,storage:{status:'ready',used_bytes:90,limit_bytes:100,percent:0}};
  await poll(); assert.match(get('ops-assistant-storage').textContent, /at least 90%/i);
  assert.equal(usage(),'90% used');
  assert.equal(get('guide-symbol').textContent,'90%');
  assert.match(get('guide-mark').style.backgroundImage,/90%/);
  assert.deepEqual(trail(),[],'same-time disagreement clears this strip');
  assert.deepEqual(trail('findings'),['0'],'a redraw is not another reading');
  assert.match(get('ops-assistant-status').textContent, /2 areas merit review/);
  payload={...fixture,storage:{status:'ready',used_bytes:100,limit_bytes:100}};
  await poll(); assert.match(get('ops-assistant-storage').textContent, /at or over.*does not establish a full disk/);
  payload={...fixture,storage:{status:'ready',used_bytes:10,limit_bytes:0}};
  await poll(); assert.match(get('ops-assistant-storage').textContent, /unavailable/);
  assert.equal(usage(),'Not measured');
  expect('observed','Evidence usage is unavailable','#storage-history-title');
  assert.match(line('limit'),/budget is in use/);
  await click('brief-proof');
  assert.match(line('answer'),/does not provide a usable reading/);
  assert.doesNotMatch(line('answer'),/0 B|No room|remains in/);
  assert.equal(get('brief-source').attributes.href,'#storage-history-title');
  await click('brief-proof');
  payload=structuredClone(fixture); await poll();

  const coverage = id => get('ops-sensor-'+id).textContent;
  assert.match(coverage('status'), /No intake report/);
  const matrix=(recording,intake)=>{
    assert.equal(get('dm-recording').textContent,recording);
    assert.equal(get('dm-intake').textContent,intake);
  };
  matrix('Packet capture running','No intake report');
  assert.equal(coverage('suricata_flows'), 'Unknown');
  const totals=()=>['recent','older','none','unknown'].map(age=>coverage('total-'+age));
  assert.deepEqual(totals(),['0','0','0','4']);
  const badge=key=>get('ops-sensor-state-'+key);
  assert.equal(badge('suricata_flows').dataset.age,'unknown');
  const times = {suricata_flows:fixture.observed_at, suricata_alerts:null,
    zeek_flows:'2026-09-30T22:57:00.000000Z', zeek_samples:null};
  const intake = {source:'suricata',source_detail:'file',state:'connected',gaps:0,sampling_gaps:0,rejected:0,
    backlog_bytes:0,updated_at:fixture.observed_at,last_admitted_at:times,
    suricata_intake:{state:'checked',checked_at:fixture.observed_at}};
  payload={...fixture,recording_mode:'connection_summaries',sensor_ingestion:intake};
  await poll();
  assert.deepEqual(totals(),['1','1','2','0']);
  assert.match(coverage('mode'), /Suricata/);
  assert.match(coverage('suricata_flows'), /2026-09-30 23:00:00 UTC/);
  assert.match(coverage('zeek_flows'), /Over 2 min/);
  assert.match(coverage('suricata_alerts'), /No import this session/);
  assert.match(coverage('alerts'), /checked/i);
  assert.match(coverage('status'), /Recent import/);
  assert.equal(badge('suricata_flows').dataset.age,'recent');
  assert.equal(badge('zeek_flows').dataset.age,'older');
  assert.equal(badge('suricata_alerts').dataset.age,'none');
  assert.match(coverage('reason'),/zero new records/);
  matrix('Sensor summary view','Recent import recorded');
  assert.match(get('dm-observation').textContent,/2026-09-30 23:00:00 UTC/);
  const expiry=[...timers].find(([,timer])=>timer.ms===10000);
  assert.ok(expiry);
  assert.equal(get('capture-status').textContent,'Sensor summary view');
  const beforeExpiry=requests.length;
  timers.delete(expiry[0]);expiry[1].callback();
  matrix('Unknown','Unknown');
  assert.match(get('dm-observation').textContent,/expired/);
  assert.equal(get('capture-status').textContent,'Capture health unknown');
  assert.equal(requests.length,beforeExpiry);
  assert.match(get('ops-assistant-coverage').textContent, /recent import was recorded/i);
  assert.match(get('ops-assistant-status').textContent, /No additional review flags/);
  assert.equal(get('brief-other-row').hidden,true);
  assert.equal(line('other'),'');
  for(const [age,state] of [[120000,'recent'],[120001,'older']]){
    payload.sensor_ingestion={...intake,last_admitted_at:{...times,
      suricata_flows:new Date(now-age).toISOString()}};
    await poll();
    assert.equal(badge('suricata_flows').dataset.age,state);
    assert.equal(coverage('status'),state==='older'?'Review gaps':'Recent import recorded');
  }
  payload.sensor_ingestion={...intake,source:'zeek'};
  await poll();
  matrix('Sensor summary view','Review gaps');
  assert.match(coverage('reason'), /Zeek connection log last imported/);
  assert.match(coverage('status'), /Review gaps/,'recent secondary activity cannot refresh the primary');
  assert.match(get('ops-assistant-coverage').textContent, /gaps or uncertain coverage/);
  payload.sensor_ingestion={...intake,source:'zeek',source_detail:'sample',gaps:2,sampling_gaps:3,rejected:4,
    backlog_bytes:10,suricata_intake:{state:'unavailable',checked_at:fixture.observed_at}};
  await poll();
  assert.match(coverage('status'), /Review gaps/);
  assert.match(coverage('reason'),/Samples cover short intervals.*alert check: unavailable.*Session gaps.*Records rejected.*backlog/);
  assert.match(coverage('mode'), /Zeek samples/);
  assert.match(coverage('alerts'), /unavailable/i);
  assert.match(coverage('limits'), /2 input gaps.*3 sampling gaps.*4 rejected.*10 B/);
  assert.match(coverage('zeek_samples'), /No import this session/);
  payload.sensor_ingestion={...intake,state:'stale',last_admitted_at:{...times,
    suricata_alerts:'2026-09-30T23:05:00Z',zeek_flows:'2026-02-31T23:00:00Z',zeek_samples:'<invalid>'}};
  await poll();
  assert.match(coverage('mode'), /stale/i);
  for(const id of ['suricata_alerts','zeek_flows','zeek_samples']){
    assert.equal(coverage(id),'Unknown');
    assert.equal(badge(id).dataset.age,'unknown');
  }
  assert.match(coverage('reason'),/Missing or invalid import time/);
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
    assert.equal(get('capture-status').textContent, get('defense-entry-network').textContent);
  }
  payload = {...fixture, capture: {state: 'failed', failure_reason: 'permission_required'}}; await poll();
  expect('capture', 'Review capture access', '#support-capture-title');
  assert.equal(get('defense-entry-network').textContent, 'Capture needs permission');
  assert.equal(get('capture-status').textContent, 'Capture needs permission');
  payload = {...fixture, endpoints: [], timeline: [], protocols: [], summary: Object.fromEntries(Object.keys(fixture.summary).map(key => [key, 0]))};
  await poll(); expect('waiting', 'Waiting for observations', '#support-capture-title');
  assert.match(get('ops-guide-message').textContent, /no observed metadata/);
  payload = structuredClone(fixture); payload.endpoints[1].findings = [{source: 'Synthetic fixture', signature: 'Review this observation', severity: 'medium', observed_at: fixture.observed_at}];
  await poll(); expect('sensor', 'Review sensor observations', '#ops-lens-title');
  assert.match(get('ops-guide-message').textContent, /shows 1 sensor label[.]/);
  assert.match(get('ops-guide-message').textContent, /separate from saved Findings/);
  const shared = {observed_at: fixture.observed_at, severity: 'medium'};
  payload.endpoints[1].findings = [{...shared, source: 'a|b', signature: 'c'}, {...shared, source: 'a', signature: 'b|c'}];
  payload.endpoints[0].findings = [{...shared, source: 'a|b', signature: 'c'}];
  await poll(); assert.match(get('ops-guide-message').textContent, /shows 2 sensor labels[.]/);
  assert.equal(get('ops-findings').textContent, '2', 'distinct tuples survive delimiters and duplicate endpoint labels count once');
  assert.equal(get('brief-findings-value').textContent,'2 labels');
  assert.match(get('ops-assistant-findings').textContent, /not confirmed attacks/);
  assert.doesNotMatch(get('ops-assistant-findings').textContent, /a\|b|Synthetic fixture/,'raw sensor labels and source strings are not echoed by the briefing');
  for (const state of ['idle', 'stopped', 'failed']) {
    payload = {...structuredClone(fixture), recording_mode: 'connection_summaries', capture: {state}};
    await poll(); expect('observed', 'Your network view may be incomplete', '#ops-sensor-coverage');
    assert.equal(get('defense-entry-network').textContent, 'Sensor summary view');
    assert.equal(get('capture-status').textContent, 'Sensor summary view');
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
  matrix('Unknown','Unknown');
  assert.equal(coverage('suricata_flows'),'Unknown');
  assert.equal(badge('suricata_flows').dataset.age,'unknown');
  assert.match(coverage('reason'),/No current intake evidence/);
  assert.equal(get('ops-assistant-notices').hidden,true);
  assert.equal(get('ops-assistant-findings').textContent,'');
  assert.match(get('ops-assistant-status').textContent,/paused/i);
  noExecutive();
  assert.equal(get('ops-guide-refresh').textContent, 'Resume view');
  assert.equal(updateMode(),'paused');
  assert.equal(usage(),'');
  assert.deepEqual(trail(),[]);
  assert.equal(get('guide-key').hidden,true);
  assert.equal(get('defense-entry-network').textContent, 'View paused');
  assert.equal(get('capture-status').textContent, 'View paused');
  const paused = requests.length; await click('ops-guide-refresh');
  assert.equal(requests.length, paused + 1, 'resume changes display refresh only');
  expect('observed', 'Explore observed connections', '#ops-lens-title');
  now += 11000; await poll(); expect('unavailable', 'Waiting for current observations', '#room-findings-title');
  assert.match(coverage('status'), /Stale/);
  matrix('Unknown','Unknown');
  assert.equal(coverage('suricata_flows'),'Unknown');
  assert.equal(badge('suricata_flows').dataset.age,'unknown');
  assert.match(coverage('reason'),/No current intake evidence/);
  assert.match(get('ops-guide-message').textContent, /no longer current/);
  assert.equal(get('ops-assistant-notices').hidden,true);
  assert.equal(get('ops-assistant-storage').textContent,'');
  assert.match(get('ops-assistant-status').textContent,/expired/);
  noExecutive();
  failure = true; await poll(); expect('unavailable', 'Waiting for current observations', '#room-findings-title');
  assert.match(coverage('status'), /Refresh failed/);
  matrix('Unknown','Unknown');
  assert.equal(updateMode(),'retry');
  assert.equal(get('guide-evidence').hidden,true);
  assert.equal(coverage('suricata_flows'),'Unknown');
  assert.equal(badge('suricata_flows').dataset.age,'unknown');
  assert.match(coverage('reason'),/No current intake evidence/);
  assert.equal(get('defense-entry-network').textContent, 'Current status unavailable');
  assert.equal(get('capture-status').textContent, 'Status unavailable');
  assert.match(get('ops-guide-message').textContent, /could not be checked/);
  noExecutive();
  assert.match(get('ops-assistant-status').textContent,/unavailable/);
  assert.equal(get('ops-assistant-notices').hidden,true);
  failure = false; now = Date.parse(fixture.observed_at); payload = structuredClone(fixture);
  await click('ops-guide-refresh'); expect('observed', 'Explore observed connections', '#ops-lens-title');
  // Replay a continuous view independently of the five-entry history.
  {
    const start=now;
    const panel=get('brief-session'),headline=()=>get('brief-pattern').textContent;
    const review=()=>get('session-review').attributes.href;
    const trend=area=>get('session-'+area+'-text').textContent;
    const checks=()=>get('check-count').textContent;
    const note=area=>get('check-'+area+'-note').textContent;
    const reviewed=area=>get('check-'+area+'-toggle').attributes['aria-pressed']==='true';
    const toggle=area=>click('check-'+area+'-toggle');
    const sample=async(ms=2000)=>{now+=ms;payload.observed_at=new Date(now).toISOString();await poll();};
    const budget=async used=>{payload.storage={status:'ready',used_bytes:used,limit_bytes:100};await sample();};
    const cleared=()=>{
      assert.equal(panel.hidden,true);
      assert.equal(headline(),'');
      assert.equal(get('session-review').textContent,'');
      assert.equal(review(),'#ops-lens-title');
      for(const area of ['capture','findings','storage','coverage'])assert.equal(trend(area),'');
    };
    cleared();
    await budget(90);
    assert.equal(panel.hidden,false);
    assert.match(trend('storage'),/90% reminder/);
    assert.match(headline(),/90%.*disk space/);
    assert.equal(review(),'#storage-history-title');
    const since=get('brief-since').textContent;
    const first=headline();
    await poll();await budget(95);
    assert.equal(headline(),first,'cached observations and fluctuations are not returns');
    const firstNotice=get('brief-announce').textContent;
    const firstHistory=get('brief-entries').children[0];
    assert.equal(checks(),'1 to review');
    assert.equal(get('check-count').attributes.title,'Budget warnings');
    const originalNote=note('storage'),beforeReview=requests.length;
    assert.match(originalNote,/Warning observed at .* UTC.*at least 90%/);
    await toggle('storage');
    assert.equal(requests.length,beforeReview);
    assert.equal(checks(),'All reviewed · 1');
    assert.equal(get('brief-storage').dataset.attention,'true');
    assert.equal(firstHistory.children[2].attributes['aria-pressed'],'false','review is not seen');
    await toggle('storage');assert.equal(reviewed('storage'),false);
    await toggle('storage');
    for(let n=0;n<13;n++)await sample();
    assert.equal(headline(),first,'no persistence milestone at 28 seconds');
    await sample();
    assert.match(headline(),/every reading for at least 30 seconds/i);
    assert.equal(get('brief-entries').children[0],firstHistory);
    assert.equal(get('brief-announce').textContent,firstNotice);
    assert.equal(note('storage'),originalNote);
    assert.deepEqual(trail(),Array(12).fill('1'));
    assert.equal(get('trail-storage').children.length,12);
    assert.equal(reviewed('storage'),true,'persistence alone does not reopen a check');
    await poll();assert.doesNotMatch(headline(),/returned/);
    await budget(100);assert.match(trend('storage'),/reached the evidence budget/);
    assert.equal(reviewed('storage'),false);
    assert.match(note('storage'),/^Budget reached/);
    await toggle('storage');
    assert.equal(get('guide-symbol').textContent,'100%');
    await budget(98);assert.match(trend('storage'),/back under budget.*90%/);
    assert.equal(reviewed('storage'),true,'lower level is not an escalation');
    await budget(101);assert.doesNotMatch(headline(),/returned/,'remaining above 90% is one warning');
    assert.equal(get('guide-symbol').textContent,'100%+');
    assert.equal(usage(),'Over budget');
    await budget(50);assert.match(headline(),/fell below/);
    assert.equal(reviewed('storage'),false);
    assert.match(note('storage'),/^Budget reached.*now below 90%/);
    assert.equal(usage(),'50% used');
    assert.equal(get('guide-mark').style.backgroundImage,'');
    assert.deepEqual(trail().slice(-4),['2','1','2','0']);
    assert.match(get('trail-storage').attributes['aria-label'],/budget reached, review, budget reached, no flag$/);
    await toggle('storage');
    assert.doesNotMatch(headline(),/every reading/i);
    await budget(90);assert.match(headline(),/returned once/);
    get('brief-entries').children[0].children[2].events.click();
    assert.match(headline(),/returned once/,'seen is not recovery');
    assert.match(note('storage'),/^Warning returned/);
    assert.equal(reviewed('storage'),false,'seen is not reviewed');
    await budget(80);await budget(99);
    assert.equal(get('brief-entries').children.length,5);
    assert.match(trend('storage'),/returned 2 times/);
    assert.match(headline(),/reached the evidence budget earlier.*returned twice.*below the budget/);
    assert.equal(get('brief-since').textContent,since);
    await toggle('storage');
    payload.storage={status:'unavailable',used_bytes:null,limit_bytes:null};
    await sample();assert.match(trend('storage'),/unknown/);
    assert.match(note('storage'),/Reading lost.*unknown/);
    assert.equal(trail().at(-1),'unknown');
    assert.equal(reviewed('storage'),false);
    await toggle('storage');
    assert.match(headline(),/unreadable value is not zero/i);
    assert.doesNotMatch(headline(),/earlier|returned|below/);
    await budget(10);assert.doesNotMatch(trend('storage'),/fell|back under/);
    assert.match(headline(),/cannot compare.*gap.*below 90%/);
    assert.doesNotMatch(headline(),/fell|returned|earlier/);
    await budget(100);assert.match(trend('storage'),/returned 2 times/,'unknown broke the comparison');
    assert.match(note('storage'),/^Warning observed/);
    assert.equal(reviewed('storage'),false);
    await toggle('storage');

    const label={...shared,source:'private source',signature:'private label'};
    payload.endpoints[1].findings=[label];await sample();
    payload.endpoints[1].findings.push({...label,signature:'private second'});await sample();
    assert.doesNotMatch(trend('findings'),/returned|private/);
    assert.equal(checks(),'1 to review');
    assert.equal(get('check-count').attributes.title,'Sensor labels');
    assert.doesNotMatch(note('findings'),/private/);
    payload.endpoints[1].findings=[];await sample();
    assert.match(trend('findings'),/does not show the issue was resolved/);
    assert.match(note('findings'),/left the window.*does not prove a fix/);
    await toggle('findings');
    payload.endpoints[1].findings=[label];await sample();
    assert.match(headline(),/Sensor labels returned once.*budget is also at its limit/);
    assert.equal(review(),'#ops-lens-title');
    assert.doesNotMatch(headline(),/private|fixture/);
    payload.capture={state:'failed'};await sample();
    payload.capture={state:'running'};await sample();
    assert.match(trend('capture'),/Earlier gaps may remain/);
    payload.capture={state:'failed'};await sample();
    assert.match(headline(),/Recording failures returned once.*labels also need review/);
    assert.equal(checks(),'2 to review');
    assert.equal(get('check-count').attributes.title,'Recording failures, Sensor labels');
    assert.match(note('capture'),/^Warning returned/);
    assert.equal(reviewed('storage'),true,'other areas and history eviction cannot reopen this check');
    assert.equal(review(),'#support-capture-title');
    assert.doesNotMatch(headline(),/private|fixture/);
    payload.recording_mode='connection_summaries';await sample();cleared();
    assert.equal(note('capture'),'');
    assert.deepEqual(trail(),['2'],'mode change draws a new baseline');
    assert.equal(reviewed('storage'),false,'new mode starts with a fresh baseline');
    assert.equal(checks(),'2 to review');
    assert.equal(get('check-count').attributes.title,'Sensor labels, Budget warnings');
    payload.endpoints[1].findings=[];payload.storage.used_bytes=50;
    payload.sensor_ingestion=structuredClone(intake);
    payload.sensor_ingestion.last_admitted_at.suricata_flows=new Date(now).toISOString();
    payload.sensor_ingestion.suricata_intake.checked_at=new Date(now).toISOString();
    payload.sensor_ingestion.gaps=1;await sample();
    payload.sensor_ingestion.gaps=0;await sample();
    assert.match(trend('coverage'),/does not prove continuous coverage/);
    payload.sensor_ingestion.gaps=1;await sample();
    assert.match(trend('coverage'),/returned once/);
    assert.match(note('coverage'),/^Warning returned/);
    await toggle('coverage');
    assert.match(headline(),/Coverage warnings returned once.*cannot tell/);
    assert.equal(review(),'#ops-sensor-coverage');
    await sample(11000);cleared();
    assert.equal(checks(),'1 to review');
    assert.equal(get('check-count').attributes.title,'Coverage warnings');
    await toggle('coverage');
    await budget(100);assert.equal(panel.hidden,false);
    await sample(-1000);cleared();
    assert.equal(reviewed('coverage'),false,'rewind resets all checks');
    await toggle('coverage');
    await budget(99);assert.doesNotMatch(headline(),/returned/);
    payload.storage.used_bytes=50;await poll();cleared();
    assert.equal(note('storage'),'','conflicting timestamp drops only this comparison');
    assert.equal(reviewed('coverage'),true);
    assert.equal(checks(),'All reviewed · 1');
    await sample();cleared();
    await budget(92);assert.doesNotMatch(headline(),/returned|earlier/);
    payload.storage={status:'unavailable',used_bytes:null,limit_bytes:null};await sample();
    await toggle('storage');await budget(99);
    assert.equal(reviewed('storage'),false);
    assert.match(note('storage'),/^Warning after an unknown reading/);
    assert.doesNotMatch(note('storage'),/returned/);
    // A single return count saturates rather than growing with every cycle.
    payload.sensor_ingestion.gaps=0;
    for(let i=0;i<101;i++){await budget(70);await budget(92);}
    assert.match(headline(),/returned at least 100 times/);
    assert.match(trend('storage'),/100[+] times/);
    assert.ok(headline().split(/\s+/).length<=60);
    assert.equal(get('brief-entries').children.length,5);
    failure=true;await poll();cleared();assert.equal(get('brief-since').textContent,'');
    assert.deepEqual(trail(),[]);
    assert.equal(usage(),'');
    assert.equal(get('trail-coverage').attributes['aria-label'],'No readings');
    assert.equal(get('brief-checks').hidden,true);
    assert.equal(checks(),'');
    await toggle('storage');assert.equal(note('storage'),'');
    failure=false;now=start;payload=structuredClone(fixture);await poll();cleared();
  }
  payload={...fixture,observed_at:new Date(now+6000).toISOString()}; await poll();
  assert.equal(get('ops-assistant-notices').hidden,true,'future snapshot outside allowed clock tolerance cannot supply a current briefing');
  noExecutive();
  assert.equal(get('ops-assistant-coverage').textContent,'');
  payload={...fixture,summary:null}; await poll();
  assert.equal(get('ops-assistant-notices').hidden,true,'rejected refresh cannot re-use previous briefing');
  noExecutive();
  assert.match(get('ops-assistant-status').textContent,/unavailable/);
  payload=structuredClone(fixture); await poll();
  assert.equal(get('ops-assistant-notices').hidden,false,'a valid refresh recovers the briefing');
  const tick=async()=>{now+=2000;payload.observed_at=new Date(now).toISOString();await poll();};
  const entries=()=>get('brief-entries').children;
  const announcement=()=>get('brief-announce').textContent;
  const answer=()=>get('brief-answer').textContent,source=()=>get('brief-source').attributes.href;
  const seenButton=row=>row.children[2];
  const originalRequests=requests.length;
  await click('brief-why');assert.match(answer(),/without assuming/i);
  assert.equal(get('brief-why').attributes['aria-pressed'],'true');
  await click('brief-proof');assert.match(answer(),/2 endpoints/);
  assert.equal(get('brief-why').attributes['aria-pressed'],'false');
  assert.equal(requests.length,originalRequests,'follow-up questions never fetch data');
  assert.equal(source(),'#ops-lens-title');
  assert.equal(entries().length,0,'first observation is a baseline, not a change');
  assert.match(line('latest'),/first reading/);
  await tick();assert.equal(entries().length,0);
  payload.storage={status:'ready',used_bytes:92,limit_bytes:100};await tick();
  assert.equal(get('ops-guide-next').attributes.href,'#storage-history-title');
  assert.equal(get('brief-meter').value,92);assert.equal(entries().length,1);
  assert.match(get('ops-guide-message').textContent,/92 B used against a 100 B/);
  assert.match(line('latest'),/UTC .*near the limit/);
  assert.match(line('limit'),/space is free/);
  assert.doesNotMatch(line('other'),/budget/);
  const lastChange=line('latest');
  assert.equal(source(),'#storage-history-title');assert.match(answer(),/8 B remains/);
  const initialToggle=seenButton(entries()[0]),beforeSeen=requests.length;
  initialToggle.events.click();assert.equal(initialToggle.attributes['aria-pressed'],'true');
  assert.match(get('brief-history-count').textContent,/All seen/);
  assert.equal(get('brief-storage').dataset.attention,'true','seen does not hide an active issue');
  assert.equal(requests.length,beforeSeen);
  initialToggle.events.click();assert.match(get('brief-history-count').textContent,/1 unseen/);
  initialToggle.events.click();
  const firstAnnouncement=announcement();assert.match(firstAnnouncement,/90/);
  const stable=entries()[0];payload.storage.used_bytes=95;await tick();await poll();
  assert.equal(entries()[0],stable,'small fluctuations and repeat snapshots do not append entries');
  assert.equal(get('brief-meter').value,95);
  assert.equal(line('latest'),lastChange,'acknowledging or polling does not rewrite the change');
  assert.match(answer(),/5 B remains/);
  assert.equal(seenButton(entries()[0]),initialToggle);
  assert.equal(initialToggle.attributes['aria-pressed'],'true');
  payload.storage.used_bytes=101;payload.endpoints[1].findings=[{...shared,source:'private source',signature:'private label'}];
  await tick();
  assert.equal(get('brief-meter').value,100);
  assert.equal(get('ops-guide-next').attributes.href,'#ops-lens-title','labels lead but storage stays visible');
  assert.equal(entries().length,2);assert.match(get('brief-latest').textContent,/labels appeared.*reached/);
  assert.equal(seenButton(entries()[0]).attributes['aria-pressed'],'false');
  assert.equal(seenButton(entries()[1]).attributes['aria-pressed'],'true');
  assert.match(get('brief-history-count').textContent,/1 unseen/);
  assert.equal(source(),'#ops-lens-title');assert.match(answer(),/1 distinct label/);
  assert.doesNotMatch(answer(),/private/);
  await click('brief-unknown');assert.match(answer(),/whether the activity was harmful/);
  await click('brief-unknown');assert.equal(answer(),'');assert.equal(get('brief-response').hidden,true);
  await click('brief-proof');
  assert.doesNotMatch(get('brief-latest').textContent,/private/);
  assert.match(line('other'),/budget reached.*intake not verified/);
  assert.match(line('limit'),/harmful/);
  assert.doesNotMatch(line('other')+line('limit'),/private/);
  assert.equal(announcement(),firstAnnouncement,'cooldown does not suppress visible updates');
  payload.endpoints[1].findings.push({...shared,source:'x',signature:'y'});await tick();
  assert.equal(entries().length,2,'a count change within one category is not a new alert');
  assert.equal(get('brief-findings-value').textContent,'2 labels');
  payload.endpoints[1].findings=[];await tick();
  assert.match(get('brief-latest').textContent,/no longer shows/);
  assert.equal(get('ops-guide-title').textContent,'Your evidence budget has been reached');
  assert.doesNotMatch(line('other'),/label|budget/);
  assert.match(line('limit'),/space is free/);
  for(let i=0;i<12;i++){payload.storage.used_bytes=i%2?94:40;await tick();}
  assert.equal(entries().length,5);assert.notEqual(announcement(),firstAnnouncement);
  const freshSummary=get('brief-latest').textContent;initialToggle.events.click();
  assert.equal(get('brief-latest').textContent,freshSummary,'evicted change cannot affect current history');
  assert.ok(entries().every(row=>seenButton(row).attributes['aria-pressed']==='false'),'recurrence is unseen');
  document.hidden=true;document.visibilitychange();await settle();
  matrix('Unknown','Unknown');
  assert.equal(updateMode(),'paused');
  assert.deepEqual(trail(),[]);
  assert.equal(get('ops-assistant-notices').hidden,true);
  assert.equal(entries().length,0);assert.equal(announcement(),'');
  noExecutive();
  assert.equal(answer(),'');assert.equal(get('brief-follow').hidden,true);
  assert.equal(get('brief-session').hidden,true);assert.equal(get('brief-pattern').textContent,'');
  assert.equal(get('brief-checks').hidden,true);
  assert.equal(get('check-storage-note').textContent,'');
  assert.equal(get('brief-proof').attributes['aria-pressed'],'false');
  held=new Promise(resolve=>release=resolve);
  document.hidden=false;document.visibilitychange();await settle();
  assert.equal(get('ops-assistant-notices').hidden,true,'resume awaits a fresh read');
  noExecutive();
  release();held=null;await settle();
  assert.equal(entries().length,0);assert.equal(get('ops-assistant-notices').hidden,false);
  payload.storage.used_bytes=95;await tick();assert.equal(entries().length,0);
  payload.storage.used_bytes=100;await tick();assert.equal(entries().length,1);
  assert.equal(get('brief-response').hidden,true);
  await click('brief-proof');assert.match(answer(),/No room remains/);
  payload.storage.used_bytes=10;payload.recording_mode='connection_summaries';await tick();
  assert.equal(source(),'#ops-sensor-coverage');assert.match(answer(),/recent import/);
  payload.capture={state:'failed',failure_reason:'permission_required'};payload.recording_mode='packet_metadata';await tick();
  assert.equal(source(),'#support-capture-title');assert.match(answer(),/permission is required/);
  payload.endpoints[1].findings=[{...shared,source:'private',signature:'private'}];
  payload.storage={status:'unavailable',used_bytes:null,limit_bytes:null};await tick();
  assert.equal(source(),'#support-capture-title');
  assert.match(line('other'),/1 sensor label.*budget usage unavailable.*intake not verified/);
  assert.doesNotMatch(line('other'),/private/);
  assert.match(line('limit'),/went unrecorded/);
  seenButton(entries()[0]).events.click();
  assert.match(line('other'),/1 sensor label.*budget usage unavailable/);
  now+=11000;await click('brief-why');
  assert.equal(answer(),'','a stale snapshot cannot answer even before the next poll');
  assert.equal(get('brief-follow').hidden,true);assert.equal(entries().length,0);
  await click('ops-pause');assert.equal(entries().length,0);
  assert.equal(get('brief-meter').hidden,true);assert.equal(get('brief-meter').value,0);
  // Each script starts in a new view. Steps and expected live-region
  // updates are in seconds. Numbers in steps are percentages of the budget.
  await click('ops-pause');
  const timelines = [
    ['Capture access changes', {2:'permission', 6:'running', 8:'permission'}, [2,32], 36],
    ['Storage reminder followed by a persistent limit', {2:90,4:100}, [2,32], 64],
    ['Short-lived increase', {2:90,4:100,8:70}, [2], 36],
    ['Budget falls below its limit but stays near it', {2:100,34:93}, [2], 38],
    ['Multiple changes, labels leave before the deadline', {2:90,4:'permission',6:'labels',10:'clear',12:100}, [2,32], 38],
    ['Refresh lost with a pending update', {2:91,4:101,8:'fail',10:'fresh'}, [2], 42],
    ['Idle baseline', {}, [], 36],
    ['One change, then stable', {2:92,4:94,6:95}, [2], 40],
    ['Reported usage unavailable', {2:'unknown',6:60}, [2], 36],
    ['Permission failure while using summaries', {2:'summary'}, [], 36],
    ['Two labels become three, then disappear', {2:'labels',4:'more',8:'clear'}, [2], 36],
    ['New view after a long gap', {2:92,4:101,8:'jump'}, [2], 42]
  ];

  for(const [title,steps,expected,duration] of timelines){
    payload=structuredClone(fixture);
    payload.storage={status:'ready',used_bytes:40,limit_bytes:100};
    payload.recording_mode='packet_metadata';
    failure=true;await poll();failure=false;
    assert.equal(announcement(),'');
    let previous='';
    const updates=[];
    for(let sec=0;sec<=duration;sec+=2){
      const action=steps[sec];
      if(typeof action==='number')payload.storage={status:'ready',used_bytes:action,limit_bytes:100};
      if(action==='summary')payload.recording_mode='connection_summaries';
      if(action==='permission'||action==='summary')payload.capture={state:'failed',failure_reason:'permission_required'};
      if(action==='running')payload.capture={state:'running'};
      if(action==='labels'||action==='more'){
        payload.endpoints[1].findings=Array.from({length:action==='labels'?2:3},
          (_,i)=>({...shared,source:'fixture',signature:'private '+i}));
      }
      if(action==='clear')payload.endpoints[1].findings=[];
      if(action==='unknown')payload.storage={status:'unavailable',limit_bytes:null,used_bytes:null};
      if(action==='jump')now+=11000;
      failure=action==='fail';
      const lastRow=entries()[0];
      await tick();
      assert.ok(entries().length<=5);
      const live=announcement();
      if(live&&live!==previous){
        updates.push(sec);
        assert.doesNotMatch(live,/private|fixture/);
        if(!action)assert.equal(entries()[0],lastRow,'delivery alone never appends a change');
      }
      previous=live;
      if(action==='permission'){
        assert.match(get('brief-latest').textContent,/needs permission.*may be missing/);
        assert.equal(get('ops-guide-next').attributes.href,'#support-capture-title');
      }
      if(action==='running')assert.match(get('brief-latest').textContent,/Earlier gaps may remain/);
      if(action==='labels'&&sec===2)assert.match(live,/do not prove harm/);
      if(action===93)assert.equal(get('brief-storage').dataset.attention,'true');
      if(sec===30&&steps[4]===100){
        // The clock reaches the deadline, but this read still has the old
        // observation timestamp. The next fresh tick must decide what to say.
        now+=2000;await poll();now-=2000;
        assert.equal(announcement(),previous,'cached read cannot deliver a pending notice');
      }
      if(sec===32&&steps[12]===100){
        assert.match(live,/permission.*budget.*does not mean the disk is full/);
        assert.doesNotMatch(live,/label|90%/);
      }
    }
    assert.deepEqual(updates,expected,title);
  }
  assert.ok(requests.every(request => request.options.method === 'GET'), 'guidance never posts or starts a protected action');
  assert.ok(requests.every(request => ['/api/operations', '/api/defense'].includes(request.path)), 'no new endpoint or background read');
  assert.equal(next.events.click, undefined, 'next step remains a native read-only fragment link');
  console.log('guided overview states, retry, focus, and read-only boundaries passed');
}).on('error', error => {console.error(error); process.exitCode = 1;});
process.on('unhandledRejection', error => {console.error(error); process.exitCode = 1;});
