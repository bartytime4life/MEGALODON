const assert = require('node:assert/strict'), vm = require('node:vm');
let input = '';
process.stdin.on('data', value => input += value);
process.stdin.on('end', async () => {
  const {code, scenario} = JSON.parse(input), nodes = new Map(), timers = new Map(), reads = [], listeners = new Map();
  let serial = 0, enabled = scenario !== 'paused', explaining = false, statusFailed = false, statusMalformed=null, holdStatus=false, statusReads=0;
  const heldStatus=[];
  const writes = [];
  let cveRefusals = 0;
  function node(tag = '') {
    return {tag, ownText: '', children: [], events: {}, attributes: {}, value: '', hidden: false,
      get textContent() { return this.ownText + this.children.map(child => child.textContent).join(' '); },
      set textContent(value) { this.ownText = String(value); this.children = []; },
      focus() { this.focused = true; },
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
      if(options?.method==='POST'&&cveRefusals>0&&JSON.parse(options.body).action==='cve-fetch'){cveRefusals--;return Promise.resolve(response({busy:true,accepted:false}));}
      if(path==='/api/knowledge?view=kev')return new Promise(resolve=>reads.push({path,options,resolve}));
      if(path.startsWith('/api/knowledge?view=epss&ids='))return new Promise(resolve=>reads.push({path,options,resolve}));
      if(path.startsWith('/api/knowledge?view=cve&ids='))return new Promise(resolve=>reads.push({path,options,resolve}));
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
  if (scenario === 'supplier-patch') {
    get('story-grid').tagName='DIV';
    get('workspace-intel').hidden=true;
    context.MutationObserver=class { observe() {} };
  }
  vm.runInNewContext(code, context);
  const settle = () => new Promise(resolve => setImmediate(resolve));
  const poll = async () => { const entry = [...timers].find(([,timer]) => timer.delay === 750 || timer.delay === 15000);
    assert.ok(entry); timers.delete(entry[0]); await entry[1].fn(); };
  const edit = value => { get('ki-search').value = value; get('ki-search').events.input?.(); };
  const submit = () => get('ki-search-form').events.submit({preventDefault() {}});
  if (scenario === 'supplier-patch') {
    const file=get('ki-usn-file'),names=get('story-packages'),metrics=get('ki-patch-metrics');
    const queue=get('ki-patch-queue'),review=get('ki-patch-review'),dates=get('ki-patch-dates');
    const read=data=>{file.files=[{size:100,text:async()=>JSON.stringify(data)}];return file.events.change();};
    const paste=value=>{names.value=value;names.events.input();};
    const entry={name:'demo',version:'1.0',is_source:true};
    const base={type:'USN',is_hidden:false,published:'2026-12-14T12:30:00',release_packages:{noble:[entry]}};
    const a='CVE-2026-0001',b='CVE-2026-0002';
    const page={notices:[
      {...base,id:'USN-1-1',cves_ids:[a,b],release_packages:{noble:[{...entry,name:'demo-other'}]}},
      {...base,id:'USN-2-1',cves_ids:[a],release_packages:{noble:[entry],jammy:[entry]}},
      {...base,id:'USN-3-1',cves_ids:[]}
    ]};
    await read(page);
    const m=key=>get('maint-'+key),add=()=>m('add').events.click();
    assert.equal(m('target').children.length,0);
    m('platform').value='windows';m('platform').events.change();
    assert.ok(m('ubuntu').hidden&&!m('entry').hidden);
    m('device').value='Lab';m('kb').value='invalid';add();
    assert.equal(m('history').children.length,0);
    m('kb').value='kb1234567';m('after').value='12345.bad';add();
    assert.equal(m('history').children.length,0);
    m('after').value='12345.678';m('report').value='USER_REPORTED_INSTALLED';add();
    assert.match(m('history').textContent,/Windows Update.*KB1234567.*USER REPORTED INSTALLED.*12345.678.*Supersedence/);
    assert.doesNotMatch(m('history').textContent,/Ubuntu|VERIFIED|Published/);
    for(const [kind,title] of [['defender','Microsoft Defender'],['store','Microsoft Store'],
                               ['driver','Manufacturer driver'],['firmware','BIOS and firmware']]){
      m('channel').value=kind;m('channel').events.change();
      assert.ok(m('os').hidden&&!m(kind).hidden);
      assert.equal(m('kb').value+m('after').value+m('component').value,'');
      m('device').value='Lab';m('after').value='2.0.1';
      if(kind!=='defender'){
        const count=m('history').children.length;
        m('component').value='private/path';add();
        assert.equal(m('history').children.length,count);
        m('component').value='Example';
      }
      add();
      assert.ok(m('history').children[0].textContent.includes(title));
      assert.doesNotMatch(m('history').children[0].textContent,/KB1234567|Supersedence|VERIFIED/);
    }
    assert.match(m('count').textContent,/5 current reviews/);
    m('clear').events.click();
    m('platform').value='ubuntu';m('platform').events.change();
    assert.ok(m('windows').hidden&&m('entry').hidden);
    get('maint').open=true;get('maint').events.toggle();
    assert.equal(m('target').children.length,5);
    m('target').value='1';m('target').events.change();
    assert.match(m('source').textContent,/USN-2-1.*jammy.*freshness unknown/);
    m('device').value='private/path';add();
    assert.equal(m('history').children.length,0);
    m('device').value='Lab';m('report').value='VERIFIED';add();
    assert.equal(m('history').children.length,0);
    m('report').value='USER_REPORTED_INSTALLED';
    m('before').value='0.8+backport';m('after').value='1.0';add();
    assert.match(m('history').textContent,/USER REPORTED INSTALLED.*Reported text matches.*Unverified/);
    m('device').value='Lab';m('restart').value='Pending';add();
    assert.match(m('count').textContent,/1 current reviews · 1 restart/);
    m('device').value='Desk';m('report').value='FAILED';add();
    assert.match(m('history').textContent,/FAILED.*Review recovery/);
    m('filter').value='Lab';m('filter').events.change();
    assert.doesNotMatch(m('history').textContent,/Desk/);
    assert.match(m('history').textContent,/RESTART PENDING/);
    for(let i=0;i<30;i++){m('device').value='Desk';add();}
    assert.equal(m('history').children.length,32);
    assert.match(m('status').textContent,/32 observations reached/);
    assert.match(metrics.textContent,/name matches Unknown/);
    assert.match(metrics.textContent,/Notices with CVE IDs 2 \/ 3/);
    assert.match(metrics.textContent,/Published CVE records Unknown/);
    get('ki-patch-names').events.click();
    assert.ok(get('story-inventory').open&&names.focused);
    paste('dem');
    assert.match(metrics.textContent,/name matches 0 \/ 3/);
    paste('demo\ndemo');
    assert.match(metrics.textContent,/name matches 2 \/ 3/);
    assert.match(queue.children[0].textContent,/USN-2-1 .*Matched names · demo ·/);
    assert.match(queue.children[1].textContent,/USN-3-1 .*No comparable CVE IDs/);
    assert.match(queue.children[2].textContent,/USN-1-1 .*No exact name match/);
    const exact=get('ki-usn-exact'),filter=get('ki-usn-filter'),list=get('ki-usn-list');
    exact.value=b;exact.events.change();filter.value='demo-other';filter.events.input();
    assert.equal(list.children.length,1);
    assert.equal(queue.children.length,3);
    queue.children[0].children[0].events.click();
    assert.equal(exact.value,'');assert.equal(filter.value,'');
    assert.equal(list.children.length,3);assert.ok(list.children[1].focused);
    for(const invalid of ['demo bad/name','demo '.repeat(5001), 'demo'+' '.repeat(131072)]){
      paste(invalid);
      assert.match(metrics.textContent,/name matches Unknown/);
      assert.match(get('ki-patch-status').textContent,/List withheld/);
      assert.doesNotMatch(queue.textContent,/Matched names/);
    }
    paste('demo');get('story-clear').events.click();
    assert.match(metrics.textContent,/name matches Unknown/);
    assert.equal(writes.length+reads.length+statusReads,0);
    await poll();
    const lookup=()=>get('ki-usn-cve').events.click();
    const record={cve:a,state:'PUBLISHED',kept_at:'2025-12-14T12:30:00Z',suppliers:[{supplier:'Example',status:'mixed'}]};
    const rejected={cve:b,state:'REJECTED',kept_at:'2999-12-14',suppliers:[{supplier:'Other',status:'affected'}]};
    const complete=records=>reads.at(-1).resolve(response({records,missing:[],busy:false}));
    let pending=lookup();complete([record,rejected]);await pending;
    assert.match(metrics.textContent,/Published CVE records 1 \/ 2 .*1 rejected · 0 unavailable/);
    assert.match(metrics.textContent,/Supplier statements 1 0 affected · 0 not affected · 1 mixed/);
    assert.match(dates.textContent,/Oldest local copy 2025-12-14 · 1 of 2/);
    assert.match(queue.children[0].textContent,/1 of 2 IDs published/);
    pending=lookup();
    assert.doesNotMatch(dates.textContent,/2025-12-14/);
    complete([record,record]);await pending;
    assert.match(metrics.textContent,/Published CVE records Unknown Records unavailable/);
    assert.doesNotMatch(metrics.textContent,/1 mixed/);
    pending=lookup();await read({});complete([record,rejected]);await pending;
    assert.ok(m('log').hidden&&m('target').disabled);
    assert.equal(m('history').textContent+m('source').textContent,'');
    assert.ok(review.hidden);
    assert.equal(metrics.textContent+dates.textContent+queue.textContent,'');
    paste('demo');await read(page);
    assert.match(metrics.textContent,/name matches 2 \/ 3/);
    assert.match(metrics.textContent,/Published CVE records Unknown/);
    get('ki-usn-clear').events.click();
    assert.ok(review.hidden);assert.equal(queue.children.length,0);
    assert.equal(writes.length,0);
    return;
  }
  if (scenario === 'supplier-epss') {
    const file=get('ki-usn-file'),list=get('ki-usn-list'),rank=get('ki-usn-epss'),coverage=get('ki-usn-epss-coverage');
    const read=data=>{file.files=[{size:100,text:async()=>JSON.stringify(data)}];return file.events.change();};
    const entry={name:'demo',version:'1:2.0-1ubuntu0.1',is_source:true};
    const base={type:'USN',is_hidden:false,published:'2026-12-14T12:30:00',release_packages:{noble:[entry]}};
    const a='CVE-2026-0001',b='CVE-2026-0002',c='CVE-2026-12345678';
    const page={notices:[{...base,id:'USN-1-1',cves_ids:[a,b]},{...base,id:'USN-2-1',cves_ids:[c]},{...base,id:'USN-3-1',cves_ids:[]}]};
    const edition={model_version:'v2026.06.15',score_date:'2026-12-16',rows:3,sha256:'a'.repeat(64),attribution:'EPSS scores from FIRST (https://www.first.org/epss/)'};
    const order=()=>list.children.map(card=>card.children[0].textContent.slice(0,7));
    const answer=(ids,rows,extra={})=>({edition,scores:ids.map(id=>rows[id]||{cve:id,epss:null,percentile:null}),gaps:[],...extra});
    const rows={[a]:{cve:a,epss:0.012,percentile:0.81},[c]:{cve:c,epss:0.9,percentile:0.995}};
    const click=async value=>{
      const pending=rank.events.click();
      const request=reads.at(-1);
      assert.equal(request.options.headers['X-Megalodon-Check'],'1');
      assert.equal(request.options.body,undefined);
      const ids=request.path.split('ids=')[1].split(',');
      request.resolve(typeof value==='function'?value(ids):value);
      await pending;
    };
    assert.equal(rank.disabled,undefined);
    await read(page);
    assert.equal(rank.disabled,false);
    await click(ids=>response(answer(ids,rows)));
    assert.deepEqual(list.children.map(card=>card.children[0].textContent.slice(0,7)),['USN-2-1','USN-1-1','USN-3-1']);
    assert.match(list.children[0].textContent,/EPSS highest · CVE-2026-12345678 90% \(percentile 99\)/);
    assert.match(list.children[1].textContent,/EPSS highest · CVE-2026-0001 1\.2% \(percentile 81\)/);
    assert.match(coverage.textContent,/ranked by their highest EPSS score · 2 of 3 distinct CVE IDs scored · EPSS 2026-12-16 · model v2026\.06\.15 · EPSS scores from FIRST.*Local exposure unknown/);
    // KEV comparison must not wipe the ranking; a new file must.
    await click(ids=>response(answer(ids,rows,{gaps:['the kept scores are from 2026-12-01, 16 days ago: scores change daily']})));
    assert.match(coverage.textContent,/16 days ago/);
    assert.deepEqual(order(),['USN-2-1','USN-1-1','USN-3-1']);
    await click(()=>response({error:'No verified local EPSS edition. Run megalodon epss update or megalodon epss import FILE.'},false));
    assert.match(coverage.textContent,/No verified local EPSS edition\. Run megalodon epss update/);
    // A failed rerank leaves no earlier score or ranked order behind.
    assert.doesNotMatch(list.textContent,/EPSS highest/);
    assert.deepEqual(order(),['USN-1-1','USN-2-1','USN-3-1']);
    for(const bad of [ids=>answer(ids,{...rows,[a]:{cve:a,epss:1.5,percentile:0.5}}),ids=>answer(ids.slice(1),rows),
                      ids=>({...answer(ids,rows),edition:{...edition,score_date:'yesterday'}}),ids=>({...answer(ids,rows),edition:{...edition,sha256:'x'}}),ids=>answer(ids,{[a]:{cve:'CVE-2026-9999',epss:0.1,percentile:0.1}})]){
      await click(ids=>response(bad(ids)));
      assert.match(coverage.textContent,/could not be verified/);
    }
    // A reply that arrives after the file was replaced is ignored.
    const late=rank.events.click();
    const stale=reads.at(-1);
    await read(page);
    stale.resolve(response(answer(stale.path.split('ids=')[1].split(','),rows)));
    await late;
    assert.equal(coverage.textContent,'');
    assert.doesNotMatch(list.textContent,/EPSS highest/);
    // More than 50 distinct IDs are asked for in batches of 50, all from the same edition.
    const many=Array.from({length:60},(_,i)=>'CVE-2026-'+String(1000+i));
    await read({notices:[{...base,id:'USN-9-1',cves_ids:many}]});
    const batches=rank.events.click();
    reads.at(-1).resolve(response(answer(reads.at(-1).path.split('ids=')[1].split(','),{})));
    await settle();await settle();
    const second=reads.at(-1);
    assert.equal(second.path.split('ids=')[1].split(',').length,10);
    second.resolve(response(answer(second.path.split('ids=')[1].split(','),{})));
    await batches;
    assert.match(coverage.textContent,/0 of 60 distinct CVE IDs scored/);
    assert.match(list.textContent,/No CVE ID in this notice is scored/);
    // A different import between batches, even with the same date and model, refuses the whole ranking.
    const swapped=rank.events.click();
    reads.at(-1).resolve(response(answer(reads.at(-1).path.split('ids=')[1].split(','),{})));
    await settle();await settle();
    const other=reads.at(-1);
    other.resolve(response({...answer(other.path.split('ids=')[1].split(','),{}),edition:{...edition,sha256:'b'.repeat(64)}}));
    await swapped;
    assert.match(coverage.textContent,/could not be verified/);
    assert.doesNotMatch(list.textContent,/EPSS highest|No CVE ID in this notice is scored/);
    return;
  }
  if (scenario === 'supplier-cve') {
    const file=get('ki-usn-file'),list=get('ki-usn-list'),show=get('ki-usn-cve'),coverage=get('ki-usn-cve-coverage');
    const exact=get('ki-usn-exact'),trace=get('ki-usn-trace');
    const events=get('ki-usn-events'),history=get('ki-usn-history');
    const days=()=>events.children.map(item=>item.children[0].textContent);
    const select=id=>{exact.value=id;exact.events.change();};
    const read=data=>{file.files=[{size:100,text:async()=>JSON.stringify(data)}];return file.events.change();};
    const entry={name:'demo',version:'1:2.0-1ubuntu0.1',is_source:true};
    const base={type:'USN',is_hidden:false,published:'2026-12-14T12:30:00',release_packages:{noble:[entry]}};
    const a='CVE-2026-0001',b='CVE-2026-0002',c='CVE-2026-12345678';
    const page={notices:[{...base,id:'USN-1-1',cves_ids:[a,b]},{...base,id:'USN-2-1',cves_ids:[c]},{...base,id:'USN-3-1',cves_ids:[]}]};
    const record=(cve,extra={})=>({schema:'megalodon-cve-summary-v1',cve,state:'PUBLISHED',cwe:['CWE-77'],ssvc:null,kev_date_added:null,
      cvss:[{version:'3.1',score:5.3,severity:'MEDIUM',source:'cna'}],...extra});
    const kept={[a]:record(a,{ssvc:{exploitation:'active',automatable:'yes',technical_impact:'total'},kev_date_added:'2026-12-01',
      published:'2026-11-30T23:59:59.900Z',updated:'2026-12-18',kept_at:'2026-12-19T00:12:34Z',
      suppliers:[{supplier:'Example',status:'mixed',updated:'2026-12-15T05:00:00Z'},
        {supplier:'Undated',status:'unknown',updated:'2026-02-30'},
        {supplier:'Third',status:'affected',updated:'2026-12-15'}],
      cvss:[{version:'3.1',score:9.8,severity:'CRITICAL',source:'cna'}]})};
    const answer=(ids,rows,busy=false)=>({records:ids.filter(id=>rows[id]).map(id=>rows[id]),missing:ids.filter(id=>!rows[id]),busy});
    const idsOf=request=>request.path.split('ids=')[1].split(',');
    await read(page);
    show.events.click();
    assert.match(coverage.textContent,/still loading/);
    await poll();
    assert.equal(show.disabled,false);
    const pending=show.events.click();
    let request=reads.at(-1);
    assert.equal(request.options.headers['X-Megalodon-Check'],'1');
    request.resolve(response(answer(idsOf(request),kept)));
    await settle();await settle();await settle();
    // Records not kept are asked for once, with the intelligence token, then read back after the fetch.
    const fetchCall=writes.at(-1);
    assert.equal(fetchCall.path,'/api/knowledge');
    assert.deepEqual(JSON.parse(fetchCall.options.body),{action:'cve-fetch',ids:[b,c]});
    assert.equal(fetchCall.options.headers['X-Megalodon-Intelligence-Token'],'a'.repeat(32));
    assert.match(list.children[1].textContent,/Fetching CVE records/);
    const timer=[...timers].find(([,t])=>t.delay===1500);
    assert.ok(timer);timers.delete(timer[0]);timer[1].fn();
    await settle();
    request=reads.at(-1);
    assert.deepEqual(idsOf(request),[b,c]);
    request.resolve(response(answer(idsOf(request),{[c]:record(c,{suppliers:[{supplier:'redhat',status:'not affected',severity:'Low',products:[],vex:[]}]})})));
    await pending;
    assert.match(list.children[0].textContent,/CVE records · CVE-2026-0001 · SSVC exploitation active, automatable yes, impact total · KEV since 2026-12-01 · CVSS 3\.1 9\.8 CRITICAL · CWE-77/);
    assert.match(list.children[1].textContent,/CVE-2026-12345678 · CVSS 3\.1 5\.3 MEDIUM · CWE-77 · redhat says not affected \(Low\)/);
    assert.match(coverage.textContent,/CVE records for 2 of 3 distinct CVE IDs · 1 marked exploited in the wild by CISA SSVC\. 1 have no record yet.*Local exposure unknown/);
    select(a);
    assert.match(trace.textContent,/CVE-2026-0001/);
    assert.match(trace.textContent,/PUBLISHED/);
    assert.deepEqual(days(),['2026-11-30','2026-12-01','2026-12-14','2026-12-15','2026-12-15','2026-12-18','2026-12-19','Date unknown']);
    assert.match(events.textContent,/Record published.*Added to KEV.*USN-1-1.*noble · demo · 1:2.0-1ubuntu0.1.*Example.*mixed.*Third.*affected.*Record updated.*Local copy saved.*Undated/);
    assert.doesNotMatch(events.textContent,/2026-02-30|redhat/);
    select(c);
    assert.deepEqual(days(),['2026-12-14','Date unknown']);
    assert.match(events.textContent,/USN-2-1.*redhat.*not affected/);
    select(b);
    assert.deepEqual(days(),['2026-12-14']);
    assert.match(trace.textContent,/Record unavailable/);
    assert.doesNotMatch(trace.textContent,/PUBLISHED/);
    // A batch refused while another tab's fetch runs is kept, and asked for again once that fetch ends.
    const cveFetches=()=>writes.filter(w=>w.path==='/api/knowledge'&&JSON.parse(w.options.body).action==='cve-fetch');
    const before=cveFetches().length;
    cveRefusals=1;
    const retry=show.events.click();
    request=reads.at(-1);
    request.resolve(response(answer(idsOf(request),{...kept,[c]:record(c)})));
    await settle();await settle();await settle();
    assert.deepEqual(JSON.parse(cveFetches().at(-1).options.body),{action:'cve-fetch',ids:[b]});
    let tick=[...timers].find(([,t])=>t.delay===1500);timers.delete(tick[0]);tick[1].fn();
    await settle();
    request=reads.at(-1);
    assert.deepEqual(idsOf(request),[b]);
    request.resolve(response(answer([b],{},false)));
    await settle();await settle();await settle();
    assert.equal(cveFetches().length,before+2,'the refused batch is sent again');
    assert.deepEqual(JSON.parse(cveFetches().at(-1).options.body),{action:'cve-fetch',ids:[b]});
    tick=[...timers].find(([,t])=>t.delay===1500);timers.delete(tick[0]);tick[1].fn();
    await settle();
    request=reads.at(-1);
    request.resolve(response(answer([b],{[b]:record(b,{...kept[a],cve:b,state:'REJECTED'})})));
    await retry;
    assert.match(coverage.textContent,/CVE records for 3 of 3 distinct CVE IDs · 1 marked exploited/);
    assert.doesNotMatch(coverage.textContent,/have no record yet/);
    assert.match(trace.textContent,/REJECTED/);
    assert.deepEqual(days(),['2026-12-14','2026-12-18','2026-12-19']);
    assert.doesNotMatch(events.textContent,/Added to KEV|Supplier product status|Record published/);
    // Each ID must occur exactly once across records and missing, even when the total count fits.
    for(const bad of [
      {records:[record(a),record(b,{cvss:[{version:'3.1',score:11}]}),record(c)],missing:[]},
      {records:[record(a),record(b),record(b)],missing:[]},
      {records:[record(a),record(b,{suppliers:Array(9).fill({supplier:'Overflow',status:'mixed'})}),record(c)],missing:[]},
      {records:[record(a),record(b,{suppliers:[{supplier:'x'.repeat(41),status:'mixed'}]}),record(c)],missing:[]},
      {records:[record(a),record(b,{suppliers:[{supplier:'Bad\u202eName',status:'mixed'}]}),record(c)],missing:[]},
      {records:[record(a),record(b)],missing:[b]},
      {records:[record(a)],missing:[b,b]}
    ]){
      const prior=writes.length,again=show.events.click();
      reads.at(-1).resolve(response({...bad,busy:false}));
      await settle();
      assert.equal(writes.length,prior,'an ambiguous answer must not start a fetch');
      await again;
      assert.match(coverage.textContent,/could not be read or verified/);
      assert.doesNotMatch(list.textContent,/CVE records ·/);
      assert.doesNotMatch(trace.textContent,/REJECTED|PUBLISHED/);
      assert.deepEqual(days(),['2026-12-14']);
    }
    // Replacing a file invalidates a pending answer even if the same ID is selected again.
    const many=Array.from({length:51},(_,i)=>'CVE-2026-'+(1000+i));
    await read({notices:[{...base,id:'USN-4-1',cves_ids:[b,...many]}]});
    select(b);
    const late=show.events.click(),stale=reads.at(-1);
    await read(page);
    assert.equal(exact.value,'');
    select(b);
    stale.resolve(response(answer(idsOf(stale),{[b]:record(b,{updated:'2026-12-18'})})));
    await settle();
    assert.equal(reads.at(-1),stale,'no further batch from the prior file');
    await late;
    assert.equal(coverage.textContent,'');
    assert.match(trace.textContent,/Record not checked/);
    assert.deepEqual(days(),['2026-12-14']);
    assert.doesNotMatch(trace.textContent,/REJECTED|PUBLISHED/);
    // An ID outside the card's three-record summary still has its own record state.
    const four=many.slice(0,4);
    await read({notices:[{...base,id:'USN-5-1',cves_ids:four}]});
    const details=show.events.click();
    reads.at(-1).resolve(response({records:four.map(id=>record(id,{updated:'2026-12-11T25:00:00Z',
      kev_date_added:'2026-02-30',kept_at:'2026-12-19T12:04:50.250Z'})),missing:[],busy:false}));
    await details;
    select(four[3]);
    assert.ok(trace.textContent.includes(four[3]));
    assert.deepEqual(days(),['2026-12-14','2026-12-19']);
    assert.doesNotMatch(list.textContent,/KEV since/);
    assert.match(trace.textContent,/PUBLISHED/);
    assert.ok(!list.children[0].children.find(n=>n.className==='ki-cve-result').textContent.includes(four[3]));
    // The local index covers the maximum file even when record lookup has a smaller limit.
    const calls=reads.length+writes.length;
    await read({notices:Array.from({length:10},(_,i)=>({...base,id:'USN-4-'+(i+1),
      cves_ids:Array.from({length:128},(_,j)=>'CVE-2026-'+(1000+128*i+j))}))});
    assert.equal(exact.children.length,1281);
    select('CVE-2026-2279');
    assert.equal(list.children.length,1);
    assert.match(trace.textContent,/USN-4-10/);
    await show.events.click();
    assert.match(coverage.textContent,/More than 500 distinct CVE IDs/);
    assert.equal(reads.length+writes.length,calls);
    // Selection order can run backwards. Only compare rows that name this exact ID in both files.
    const snapshot=(day,version,cves_ids)=>({notices:[{...base,id:'USN-8-1',published:day+'T00:00:00Z',
      release_packages:{noble:[{...entry,version}]},cves_ids}]});
    await read(snapshot('2026-12-18','9.0',[a]));
    await read(snapshot('2026-12-11','8.0',[a,b]));
    select(a);
    assert.equal(history.hidden,false);
    assert.deepEqual(days(),['2026-12-11','2026-12-18']);
    assert.match(events.textContent,/8\.0.*Previous file.*9\.0/);
    select(b);
    assert.doesNotMatch(events.textContent,/Previous file|9\.0/);
    await read(snapshot('2026-12-11','8.0',[a,b]));
    select(a);
    assert.deepEqual(days(),['2026-12-11']);
    select('');
    assert.equal(history.hidden,true);
    assert.equal(events.children.length,0);
    select(a);
    await read({notices:[]});
    assert.equal(events.children.length,0);
    assert.equal(reads.length+writes.length,calls);
    return;
  }
  if (scenario === 'supplier' || scenario === 'supplier-kev') {
    const file=get('ki-usn-file'), list=get('ki-usn-list'), status=get('ki-usn-status');
    const read=(data,size=100,text=async()=>JSON.stringify(data))=>{
      file.files=[{size,text}];
      return file.events.change();
    };
    const entry={name:'demo',version:'1:2.0-1ubuntu0.1',is_source:true};
    const notice={id:'USN-1234-1',type:'USN',is_hidden:false,published:'2026-12-14T12:30:00.123456',
      release_packages:{noble:[entry]},url:'https://example.invalid/'};
    const good={notices:[notice]};
    if(scenario==='supplier-kev'){
      const compare=get('ki-usn-compare'),coverage=get('ki-usn-coverage'),filter=get('ki-usn-filter');
      const index=get('ki-usn-index'),counts=get('ki-usn-counts'),exact=get('ki-usn-exact'),trace=get('ki-usn-trace');
      const a='CVE-2026-0001',b='CVE-2026-0002',c='CVE-2026-12345678';
      const source={edition:'2026.10.01',entries:2,coverage:'Offline starter subset: 2 of 8 supported published records',
                    retrieved_at:'2026-10-02T00:00:00Z'};
      const data={generation:knowledge.generation,edition:source.edition,coverage:source.coverage,
                  retrieved_at:source.retrieved_at,identifiers:[a,c]};
      const page=(...rows)=>({notices:rows.map((row,i)=>({...notice,id:'USN-1234-'+(i+1),...row}))});
      const first={cves_ids:[a,b],cves:[{id:b},{id:a}]};
      const match=page(first,{cves:[{id:a}]},{cves_ids:[b]},{cves:[],cves_ids:[]});
      const check=async(value=data)=>{
        const pending=compare.events.click();
        const request=reads.at(-1);
        assert.equal(request.path,'/api/knowledge?view=kev');
        assert.equal(request.options.body,undefined);
        assert.equal(request.options.headers['X-Megalodon-Check'],'1');
        request.resolve(response(value));
        await pending;
      };
      // Only structured, exact IDs count. A longer ID sharing a prefix is a different record.
      await read(page({cves_ids:[a,b+'0']},{cves:[{id:b}]},{cves_ids:[b],published:'2026-12-15T12:30:00'}));
      assert.equal(index.hidden,false);
      assert.equal(exact.disabled,false);
      assert.deepEqual(exact.children.map(option=>option.value),['',b,a,b+'0']);
      exact.value=b;exact.events.change();
      assert.equal(list.children.length,2);
      assert.doesNotMatch(list.textContent,/USN-1234-1/);
      filter.value='USN-1234-3';filter.events.input();
      assert.equal(list.children.length,1);
      assert.match(list.textContent,/USN-1234-3/);
      for(const term of [b,'USN-1234-2','2026-12-14','USN-1234-3','2026-12-15','Record not checked']){
        assert.ok(trace.textContent.includes(term),term);
      }
      assert.doesNotMatch(trace.textContent,/USN-1234-1/);
      assert.match(get('ki-usn-events').textContent,/USN-1234-2.*USN-1234-3/);
      assert.doesNotMatch(get('ki-usn-events').textContent,/USN-1234-1/);
      get('ki-usn-clear').events.click();
      assert.equal(get('ki-usn-events').children.length,0);
      assert.equal(index.hidden,true);
      assert.equal(counts.textContent,'');
      assert.equal(trace.textContent,'');
      assert.equal(exact.value,'');
      assert.equal(exact.disabled,true);
      await read(match);
      assert.match(counts.textContent,/Whole file.*4 references.*2 distinct IDs.*2 shared IDs.*1 empty list.*0 unverified lists/);
      assert.deepEqual(exact.children.map(option=>option.value),['',a,b]);
      assert.equal(compare.disabled,true);
      assert.equal(reads.length+statusReads+writes.length,0);
      knowledge.sources.kev=source;
      await poll();
      assert.equal(compare.disabled,false);
      await check();
      assert.match(coverage.textContent,/1 of 2 distinct CVE IDs listed · 3 of 4 notices compared/);
      assert.match(coverage.textContent,/2026.10.01.*starter subset.*Retrieved.*Local impact unknown/);
      assert.match(list.children[0].textContent,/Listed in this KEV edition · CVE-2026-0001/);
      assert.match(list.children[2].textContent,/No matching ID in this local copy/);
      assert.match(list.children[3].textContent,/No structured CVE IDs/);
      filter.value=b.toLowerCase();filter.events.input();
      assert.equal(list.children.length,2);
      await poll();
      assert.match(coverage.textContent,/Whole file · 1 of 2/);
      knowledge.generation='new';
      await poll();
      filter.value='';filter.events.input();
      assert.doesNotMatch(list.textContent,/Listed in|No matching ID/);
      assert.doesNotMatch(coverage.textContent,/1 of 2/);
      knowledge.generation=data.generation;await poll();
      await read(page({cves_ids:[b,a]}));
      assert.doesNotMatch(list.textContent,/References changed/);
      await read(page({cves_ids:[a,c]}));
      assert.match(list.textContent,/Same package rows.*References changed · \+1 \/ −1/);
      filter.value=b;filter.events.input();
      assert.equal(list.children.length,0,'removed IDs must not match current search');
      await read(page({summary:a},{cves:[]},{cves_ids:[a],cves:[{id:b}]},{cves_ids:[a,a]},
                      {cves_ids:[a+'<b>']},{cves_ids:new Array(129).fill(a)},{cves_ids:null,cves:[{id:a}]}));
      assert.match(list.textContent,/CVE fields absent.*No structured CVE IDs.*Conflicting CVE lists.*duplicate CVE IDs.*More than 128/);
      assert.doesNotMatch(list.textContent,/CVE-2026/);
      assert.equal(exact.disabled,true);
      assert.doesNotMatch(exact.textContent,/CVE-/);
      assert.match(counts.textContent,/0 references.*1 empty list.*6 unverified lists/);
      assert.equal(compare.disabled,true);
      assert.equal(reads.length,1);
      await read(match);
      for(const invalid of [{generation:'old'},{identifiers:[a,a]},{identifiers:[a]},{edition:'wrong'},
                            {coverage:'other'},{retrieved_at:'2026-10-03T00:00:00Z'},{identifiers:[a,'invalid']}]){
        await check({...data,...invalid});
        assert.match(coverage.textContent,/could not be verified/);
        assert.doesNotMatch(list.textContent,/Listed in/);
      }
      knowledge.state='needs_review';await poll();await check();
      assert.match(coverage.textContent,/starter subset.*Library needs review.*Local impact unknown/);
      knowledge.state='ready';await poll();
      assert.doesNotMatch(coverage.textContent,/distinct CVE IDs listed/);
      for(const change of ['rollback','clear','replace','updating','missing','failure']){
        await read(match);
        const late=compare.events.click();
        if(change==='rollback'){
          knowledge.generation='other';await poll();knowledge.generation=data.generation;await poll();
        }else if(change==='clear')get('ki-usn-clear').events.click();
        else if(change==='replace')await read(page({cves_ids:[b]}));
        else if(change==='updating'){
          knowledge.state='updating';await poll();assert.equal(compare.disabled,true);
          knowledge.state='ready';await poll();
        }else if(change==='missing'){
          delete knowledge.sources.kev;await poll();assert.equal(compare.disabled,true);
          knowledge.sources.kev=source;await poll();
        }else {statusFailed=true;await poll();statusFailed=false;}
        reads.at(-1).resolve(response(data));await late;
        assert.doesNotMatch(list.textContent,/Listed in|No matching ID/);
        assert.doesNotMatch(coverage.textContent,/distinct CVE IDs listed/);
      }
      assert.equal(writes.length,0);
      return;
    }
    await read(good);
    assert.match(list.textContent,/noble · demo · 1:2.0-1ubuntu0.1/);
    assert.equal(list.children[0].children[0].href,'https://ubuntu.com/security/notices/USN-1234-1');
    assert.match(status.textContent,/Local status unknown/);
    const filter=get('ki-usn-filter');
    assert.match(list.textContent,/First selection/);
    const other={...entry,name:'sample'};
    const page=items=>({notices:[{...notice,release_packages:{noble:items}}]});
    const readiness=get('ki-usn-readiness');
    await read(page([entry,other]));
    assert.match(readiness.textContent,/Notices: 1 · Published package rows: 2/);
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
    assert.match(readiness.textContent,/Notices: 1 · Published package rows: 1/);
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
    assert.equal(readiness.textContent,'No notice preview.');
    await read(good);
    assert.match(list.textContent,/First selection/);
    for (const bad of [null,{}, {notices:[]},{notices:[notice,notice]},
      ...[{id:'../bad'},{is_hidden:true},{published:'2026-02-31T00:00:00'},
          {release_packages:{noble:[{...entry,name:'<b>'}]}},{release_packages:{}}]
          .map(change=>({notices:[{...notice,...change}]}))]) {
      await read(bad);
      assert.equal(readiness.textContent,'No notice preview.');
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
