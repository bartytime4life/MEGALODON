const assert = require('node:assert/strict'), vm = require('node:vm');
let input = '';
process.stdin.on('data', value => input += value);
process.stdin.on('end', async () => {
  const {code, scenario} = JSON.parse(input), nodes = new Map(), timers = new Map(), reads = [], listeners = new Map();
  let serial = 0, enabled = scenario !== 'paused', explaining = false, statusFailed = false, statusMalformed=null, holdStatus=false, statusReads=0;
  const heldStatus=[];
  const writes = [];
  function node(tag = '') {
    return {tag, ownText: '', children: [], events: {}, attributes: {}, value: '', hidden: false,
      get textContent() { return this.ownText + this.children.map(child => child.textContent).join(' '); },
      set textContent(value) { this.ownText = String(value); this.children = []; },
      append(...values) { this.children.push(...values); },
      replaceChildren(...values) { this.ownText = ''; this.children = values; },
      setAttribute(key, value) { this.attributes[key] = value; },
      getAttribute(key) { return this.attributes[key] || null; },
      addEventListener(key, listener) { this.events[key] = listener; }, contains() { return false; }};
  }
  const get = id => { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); };
  get('knowledge-setup').attributes['aria-labelledby'] = 'knowledge-title';
  get('findings-workbench').attributes['data-findings-owned'] = 'true';
  const knowledge = {schema:'megalodon-knowledge-v1',state: 'ready', entries: 0, used_bytes: 0, sources: {}, generation: 'synthetic',
    rollback_available: false, last_check: null, enabled: false, token: 'a'.repeat(32)};
  const patterns = () => ({schema:'megalodon-intelligence-v1',token:'b'.repeat(32),enabled, automatic: false, baseline: {ready_groups: 2, largest_group_hours: 24},
    unresolved: 0, reviews: [], gaps: [], truncated: false, job: {state: explaining ? 'running' : 'idle', message: 'Synthetic only.'}});
  const result = title => ({results: [{title, identifier: 'reference', edition: 'synthetic', url: 'https://example.test/', excerpt: title} ]});
  const response = (value, ok = true) => ({ok, text: async () => JSON.stringify(value)});
  const context = {document: {hidden: false, activeElement: null, getElementById: get,
    createElement: node, addEventListener(type, listener) { listeners.set(type, listener); }}, URL, AbortController,
    setTimeout(fn, delay) { const id = ++serial; timers.set(id, {fn, delay}); return id; },
    clearTimeout(id) { timers.delete(id); },
    fetch(path, options) {
      if(options?.method==='POST')writes.push({path, options});
      if (path.startsWith('/api/knowledge/search?') || path.startsWith('/api/intelligence?device=')) return new Promise((resolve, reject) => reads.push({path, resolve, reject}));
      statusReads++;
      if(holdStatus)return new Promise(resolve=>heldStatus.push({path,resolve}));
      if(statusFailed)return Promise.resolve(response({error:'Synthetic refresh failure'},false));
      if(path===statusMalformed){
        const malformed=scenario.endsWith('-null')?null:scenario.endsWith('-boolean')?true:scenario.endsWith('-token')?{...knowledge,token:'invalid'}:scenario.endsWith('-count')?{...knowledge,entries:'0'}:scenario.endsWith('-setting')?{...patterns(),enabled:'false'}:{};
        return Promise.resolve(response(malformed));
      }
      return Promise.resolve(response(path === '/api/knowledge' ? knowledge : patterns()));
    }};
  vm.runInNewContext(code, context);
  const settle = () => new Promise(resolve => setImmediate(resolve));
  const poll = async () => { const entry = [...timers].find(([,timer]) => timer.delay === 750 || timer.delay === 15000);
    assert.ok(entry); timers.delete(entry[0]); await entry[1].fn(); };
  const edit = value => { get('ki-search').value = value; get('ki-search').events.input?.(); };
  const submit = () => get('ki-search-form').events.submit({preventDefault() {}});
  if (scenario === 'supplier') {
    const file=get('ki-usn-file'), list=get('ki-usn-list'), status=get('ki-usn-status');
    const read=(data,size=100,text=async()=>JSON.stringify(data))=>{
      file.files=[{size,text}];
      return file.events.change();
    };
    const entry={name:'demo',version:'1:2.0-1ubuntu0.1',is_source:true};
    const notice={id:'USN-1234-1',type:'USN',is_hidden:false,published:'2026-12-14T12:30:00.123456',
      release_packages:{noble:[entry]},url:'https://example.invalid/'};
    const good={notices:[notice]};
    await read(good);
    assert.match(list.textContent,/noble · demo · 1:2.0-1ubuntu0.1/);
    assert.equal(list.children[0].children[0].href,'https://ubuntu.com/security/notices/USN-1234-1');
    assert.match(status.textContent,/Local status unknown/);
    const filter=get('ki-usn-filter');
    assert.match(list.textContent,/First selection/);
    const view=get('ki-usn-view'), summary=get('ki-usn-summary');
    assert.equal(view.disabled,true);
    const second={...notice,id:'USN-1234-2',published:'2026-12-14T12:30:00.2Z'};
    const third={...second,id:'USN-1234-3'};
    await read({notices:[notice,third,second]});
    assert.deepEqual(list.children.map(card=>card.children[0].textContent.split(' ')[0]),
      [second.id,third.id,notice.id]);
    await read({notices:[notice,{...second,release_packages:{noble:[{...entry,version:'3'}]}},
      {...third,id:'USN-1234-4'}]});
    assert.match(summary.textContent,/Changed 1 · Current only 1 · Unchanged 1 · Previous only 1/);
    assert.equal(view.disabled,false);
    for(const [mode,id] of [['added','USN-1234-4'],['same',notice.id],['changed',second.id]]){
      view.value=mode;
      view.events.change();
      assert.equal(list.children.length,1);
      assert.ok(list.textContent.includes(id));
    }
    filter.value=notice.id;
    filter.events.input();
    assert.equal(list.children.length,0);
    await read(null);
    assert.equal(summary.textContent,'');
    assert.equal(view.disabled,true);
    assert.equal(view.value,'all');
    await read(good);
    const other={...entry,name:'sample'};
    const page=items=>({notices:[{...notice,release_packages:{noble:items}}]});
    await read(page([entry,other]));
    assert.match(list.textContent,/Package rows changed/);
    assert.match(list.textContent,/Previous selection/);
    await read(page([other,entry]));
    assert.match(list.textContent,/Same package rows/);
    assert.doesNotMatch(list.textContent,/Previous selection/);
    await read(page([{...entry,version:'9.1'}]));
    assert.match(list.textContent,/9\.1/);
    assert.match(list.textContent,/sample/);
    filter.value='sample';
    filter.events.input();
    assert.equal(list.children.length,0); // prior rows cannot match the current selection
    filter.value='NOBLE';
    filter.events.input();
    assert.equal(list.children.length,1);
    await read({notices:[{...notice,id:'USN-1234-2'}]});
    assert.match(list.textContent,/Only in this selection/);
    assert.doesNotMatch(list.textContent,/9\.1/);
    assert.equal(filter.value,'');
    await read(null);
    assert.equal(filter.disabled,true);
    await read(good);
    assert.match(list.textContent,/First selection/);
    get('ki-usn-clear').events.click();
    await read(good);
    assert.match(list.textContent,/First selection/);
    for (const bad of [null,{}, {notices:[]},{notices:[notice,notice]},
      ...[{id:'../bad'},{is_hidden:true},{published:'2026-02-31T00:00:00'},
          {release_packages:{noble:[{...entry,name:'<b>'}]}},{release_packages:{}}]
          .map(change=>({notices:[{...notice,...change}]}))]) {
      await read(bad);
      assert.match(status.textContent,/Cannot preview/);
      assert.equal(list.children.length,0);
    }
    let called=false;
    await read(good,2097153,async()=>{called=true;});
    assert.equal(called,false);
    let finish;
    const late=read(good,50,()=>new Promise(resolve=>{finish=resolve;}));
    get('ki-usn-clear').events.click();
    finish(JSON.stringify(good));
    await late;
    assert.equal(list.children.length,0);
    assert.equal(status.textContent,'No file selected.');
    assert.equal(writes.length+reads.length+statusReads,0);
    return;
  }
  if (scenario === 'before-status') {
    edit('T1046');
    const early = submit();
    await settle();
    await poll();
    reads[0].resolve(response(result('unconfirmed result')));
    await early;
    assert.match(get('ki-search-results').textContent, /Search again/);
    assert.equal(get('ki-search-results').attributes['aria-busy'], 'false');
    assert.equal(reads.length, 1);
    assert.equal(writes.length, 0);
    return;
  }
  await poll();
  if (scenario.startsWith('library-')) {
    const output = get('ki-search-results');
    edit('T1046');
    const oldSearch = submit();
    await settle();
    const late = scenario === 'library-late' || scenario === 'library-error';
    if (!late) {
      reads[0].resolve(response(scenario === 'library-empty' ? {results: []} : result('previous edition')));
      await oldSearch;
      assert.match(output.textContent, scenario === 'library-empty' ? /No matching/ : /previous edition/);
    }
    const unchanged = output.textContent;
    await poll();
    assert.equal(output.textContent, unchanged, 'a routine poll preserves the search');
    knowledge.generation = 'replacement';
    await poll();
    assert.equal(get('ki-search').value, 'T1046');
    assert.equal(output.attributes['aria-busy'], 'false');
    assert.match(output.textContent, /library changed/i);
    assert.doesNotMatch(output.textContent, /previous edition|No matching/);
    knowledge.generation = 'synthetic'; // Rollback to the first name must not revive the first request.
    await poll();
    assert.equal(reads.length, 1, 'changing libraries does not run a new search');
    const retry = submit();
    await settle();
    if (late) {
      reads[0].resolve(scenario === 'library-error' ? response({error: 'obsolete error'}, false)
        : response(result('obsolete result')));
      await oldSearch;
      assert.match(output.textContent, /Searching/);
      assert.equal(output.attributes['aria-busy'], 'true');
    }
    reads[1].resolve(response(result('current edition')));
    await retry;
    assert.match(output.textContent, /current edition/);
    assert.equal(output.attributes['aria-busy'], 'false');
    assert.equal(writes.length, 0);
  } else if (scenario === 'status-overlap') {
    holdStatus=true;const before=statusReads;const loading=poll();await settle();
    assert.equal(get('ki-save').disabled,true,'refresh admission is visibly disabled');
    listeners.get('visibilitychange')();listeners.get('visibilitychange')();await settle();
    assert.equal(statusReads,before+2,'visibility changes cannot overlap the active status pair');
    assert.equal(heldStatus.length,2);
    for(const item of heldStatus)item.resolve(response(item.path==='/api/knowledge'?knowledge:patterns()));
    await loading;assert.equal(get('ki-save').disabled,false);
    assert.equal(writes.length,0);
  } else if (scenario === 'status-failure' || scenario.startsWith('status-malformed-')) {
    assert.equal(get('ki-save').disabled,false);
    edit('old search');const oldSearch=submit();await settle();
    statusFailed=scenario==='status-failure';statusMalformed=scenario.startsWith('status-malformed-')?(scenario.endsWith('-patterns')||scenario.endsWith('-setting')?'/api/intelligence':'/api/knowledge'):null;await poll();
    for(const id of ['ki-save','ki-update','ki-rollback','ki-cancel'])assert.equal(get(id).disabled,true,id);
    assert.match(get('ki-library-state').textContent,/unavailable/);
    assert.match(get('ki-learning').textContent,/unavailable/);
    assert.equal(get('ki-sources').children.length,0);
    reads[0].resolve(response(result('obsolete reference')));await oldSearch;
    assert.doesNotMatch(get('ki-search-results').textContent,/obsolete reference/);
    await get('ki-update').events.click();assert.equal(writes.length,0,'stale tokens cannot start maintenance');
    statusFailed=false;statusMalformed=null;await poll();
    assert.equal(get('ki-save').disabled,false);assert.equal(get('ki-update').disabled,false);
    assert.doesNotMatch(get('ki-setup-status').textContent,/failure|unavailable/);
    assert.match(get('ki-learning').textContent,/24 of 24/);
  } else if (scenario.startsWith('device-')) {
    const choose = address => listeners.get('megalodon:endpoint-selected')({detail: address});
    const review = label => ({reviews: [{id: label, device: '192.0.2.1', label, interface: 'synthetic', measurement: 'metadata',
      what_happened: label + ' source facts', why_it_matters: 'Synthetic comparison.', what_you_can_do: 'Read the saved evidence.',
      sensor: 'Synthetic source', start: '2026-11-11T12:00:00Z', end: '2026-11-11T13:00:00Z',
      required_measurements: 'Source-qualified metadata', facts: {label}, analysis: {state: 'not_requested'}}]});
    choose('192.0.2.1'); await settle(); assert.equal(reads.length, 1);
    if (scenario === 'device-deselected') {
      choose(null); reads[0].resolve(response(review('old A'))); await settle();
      assert.match(get('ki-device-review').textContent, /Select a device/);
      assert.doesNotMatch(get('ki-device-review').textContent, /old A/);
    } else {
      choose('192.0.2.2'); choose('192.0.2.1'); await settle(); assert.equal(reads.length, 3);
      reads[2].resolve(response(review('fresh A'))); await settle();
      assert.match(get('ki-device-review').textContent, /192\.0\.2\.1.*fresh A/);
      if (scenario === 'device-failure') reads[0].resolve(response({error: 'obsolete A failure'}, false));
      else reads[0].resolve(response(review('obsolete A')));
      reads[1].resolve(response({reviews: []})); await settle();
      assert.match(get('ki-device-review').textContent, /fresh A source facts/);
      assert.doesNotMatch(get('ki-device-review').textContent, /obsolete|could not be read/);
      choose('192.0.2.1'); assert.equal(reads.length, 3, 'unchanged selection does not issue a duplicate read');
    }
  } else if (scenario === 'paused') {
    assert.match(get('ki-hud-status').textContent, /learning paused/i);
    assert.doesNotMatch(get('ki-hud-status').textContent, /watching|learning usual/i);
    assert.match(get('ki-learning').textContent, /2 source\/device groups/);
    assert.match(get('ki-learning').textContent, /24 of 24/);
    assert.match(get('ki-learning').textContent, /paused/i);
    explaining = true; await poll();
    assert.match(get('ki-hud-status').textContent, /paused.*explaining/i, 'a saved explanation is distinct from ongoing learning');
    enabled = true; explaining = false; await poll();
    assert.match(get('ki-hud-status').textContent, /watching for changes/);
  } else {
    edit('first'); const first = submit();
    await settle(); assert.equal(reads.length, 1);
    if (scenario === 'edited') {
      edit('second'); reads[0].resolve(response(result('first result'))); await first;
      assert.doesNotMatch(get('ki-search-results').textContent, /first result/);
    } else {
      edit('second'); const second = submit(); await settle(); assert.equal(reads.length, 2);
      if (scenario === 'repeated') { edit('first'); const third = submit(); await settle();
        reads[2].resolve(response(result('current first result'))); await third;
        reads[1].resolve(response(result('second result'))); await second;
      } else { reads[1].resolve(response(result('second result'))); await second; }
      if (scenario === 'failure') reads[0].resolve(response({error: 'obsolete failure'}, false));
      else reads[0].resolve(response(result('obsolete first result')));
      await first;
      assert.match(get('ki-search-results').textContent, scenario === 'repeated' ? /current first result/ : /second result/);
      assert.doesNotMatch(get('ki-search-results').textContent, /obsolete/);
      assert.equal(get('ki-search-results').attributes['aria-busy'], 'false');
    }
  }
  console.log('intelligence status/search scenario passed: ' + scenario);
});
process.on('unhandledRejection', error => { console.error(error); process.exitCode = 1; });
