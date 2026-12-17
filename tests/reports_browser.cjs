const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const {code,stories}=JSON.parse(fs.readFileSync(0,'utf8'));
(async()=>{
 class E{constructor(tag='div'){this.tagName=tag;this.textContent='';this.children=[];this.hidden=false;this.disabled=false;this.value='';this.events={};this.attrs={};this.checked=false;this.open=false;}append(...nodes){this.children.push(...nodes);}replaceChildren(...nodes){this.children=nodes;}setAttribute(k,v){this.attrs[k]=v;}removeAttribute(k){delete this.attrs[k];}addEventListener(k,fn){this.events[k]=fn;}remove(){}click(){downloads.push(this.download);}focus(){}}
 const nodes=new Map(),get=id=>{if(!nodes.has(id))nodes.set(id,new E());return nodes.get(id);},timers=new Map(),listeners={},calls=[],downloads=[],blobs=[];let t=0,fail=false,loadingRelease=null,printed=0;
 get('reports-range').value='day';get('reports-time').value='09:00';get('reports-frequency').value='daily';get('reports-weekday').value='0';get('reports-schedule-enabled').checked=true;
 get('reports-document').contentWindow={focus(){},print(){printed++;}};
 const rid='a'.repeat(32),newid='b'.repeat(32),saved={id:rid,state:'incomplete',created_at:'2026-09-30T09:00:00Z',start:'2026-09-29T09:00:00Z',end:'2026-09-30T09:00:00Z',title:'Network report',coverage:{partial:true,gaps:['Sensor coverage unknown']},summary:{packet_records:0,finding_count:51}};
 let payload={schema:'megalodon-reports-v1',available:true,operator_token:'x'.repeat(32),reports:[saved],job:{state:'idle',processed_records:0},schedule:{enabled:true,time:'09:00',frequency:'daily',weekday:0,timezone:'America/Chicago',next_at:'2026-10-01T14:00:00Z'},local_only:true};
 const html='<!doctype html><html><head><style>body{color:black}</style></head><body><h1>Network report</h1><table><caption>Traffic</caption></table></body></html>';
 // Activate the weekly widget too. Both controllers listen for tab visibility.
 const weekly=get('week-save');
 weekly.tagName='BUTTON';
 const document={hidden:false,getElementById:get,createElement:tag=>new E(tag),body:new E(),addEventListener(event,fn){
   const previous=listeners[event];
   listeners[event]=value=>{previous?.(value);fn(value);};
 }};
 const context={window:{addEventListener(){}},document,Date,Intl,Number,Map,Set,Math,JSON,TextEncoder,TextDecoder,AbortController,Blob,URL:{createObjectURL:b=>{blobs.push(b);return 'blob:local';},revokeObjectURL(){}},setTimeout:(fn,ms)=>{timers.set(++t,{fn,ms});return t;},clearTimeout:id=>timers.delete(id),fetch:async(path,options)=>{calls.push({path,options});if(fail)throw Error('PRIVATE');let result=payload;if(path.endsWith('/html'))return{ok:true,headers:{get:()=>null},text:async()=>loadingRelease?await new Promise(resolve=>loadingRelease=resolve):html};if(path.includes('/findings?'))result={records:[{id:'seg:1',observed_at:saved.start,source:'<script>bad()</script>',title:'<img onerror=bad()>',severity:'HIGH',src_ip:'192.0.2.1',dst_ip:null,evidence_reference:'segment:event:1'}],total:51,offset:path.includes('offset=50')?50:0};else if(path.endsWith('/create')){payload={...payload,job:{id:'job1',state:'running',progress:20,processed_records:120}};result=payload;}else if(path.endsWith('/cancel')){payload={...payload,job:{state:'cancelled'}};result=payload;}else if(path.endsWith('/schedule')){payload={...payload,schedule:{...payload.schedule,...JSON.parse(options.body)}};result=payload;}else if(path.endsWith('/json'))result={report:'download'};return{ok:true,headers:{get:()=>null},text:async()=>JSON.stringify(result)};}};
 const settle=async()=>{await new Promise(r=>setImmediate(r));await new Promise(r=>setImmediate(r));},click=async id=>{get(id).events.click();await settle();},poll=async()=>{const item=[...timers].find(([,v])=>[2000,30000].includes(v.ms));assert.ok(item);timers.delete(item[0]);await item[1].fn();await settle();};
 let clock=Date.parse('2026-12-16T12:00:00Z');
 context.Date=class extends Date{static now(){return clock;}};
 vm.runInNewContext(code,context);await settle();assert.equal(calls.filter(c=>c.path.endsWith('/html')).length,1);assert.equal(calls.filter(c=>c.options.method==='POST').length,0,'opening reports never generates them');assert.equal(get('reports-document').hidden,false);assert.match(get('reports-document').srcdoc,/\/assets\/report.css/);assert.doesNotMatch(get('reports-document').srcdoc,/<style/);assert.equal(get('reports-print').disabled,true);
 assert.equal(get('ai-report-label').textContent,'Daily briefing →');
 get('reports-document').events.load();
 assert.equal(get('ai-report-label').textContent,'Last report →');
 assert.match(get('ai-report-reading').textContent,/0 packet records · 51 findings · Partial coverage/);
 assert.equal(get('reports-print').disabled,false);assert.match(get('reports-coverage').textContent,/Partial coverage/);
 await poll();assert.equal(calls.filter(c=>c.path.endsWith('/html')).length,1,'refresh reuses immutable HTML');await click('reports-save');assert.equal(downloads[0],'megalodon-report-'+rid+'.html');assert.equal(await blobs[0].text(),html,'download retains embedded CSS');await click('reports-print');assert.equal(printed,1);assert.match(get('reports-status').textContent,/If no print window opens/);
 get('reports-findings-panel').open=true;get('reports-findings-panel').events.toggle();await settle();assert.equal(get('reports-findings-next').disabled,false);await click('reports-findings-next');assert.ok(calls.some(c=>c.path.includes('offset=50')));const cell=get('reports-findings-rows').children[0].children[1];assert.equal(cell.children[0].textContent,'HIGH · <img onerror=bad()>','untrusted text remains text');
 get('reports-range').value='custom';get('reports-range').events.change();assert.equal(get('reports-custom').hidden,false);get('reports-start').value='invalid';await click('reports-create');assert.match(get('reports-status').textContent,/Choose a start/);assert.equal(calls.filter(c=>c.options.method==='POST').length,0);get('reports-range').value='day';await click('reports-create');const create=calls.find(c=>c.path.endsWith('/create'));assert.equal(create.options.headers['X-Megalodon-Reports-Token'],payload.operator_token);const range=JSON.parse(create.options.body);assert.equal(Date.parse(range.end)-Date.parse(range.start),86400000);assert.equal(get('reports-progress-panel').hidden,false);assert.equal(get('reports-create').disabled,true);await click('reports-cancel');assert.match(get('reports-status').textContent,/cancelled/);
 payload={...payload,job:{state:'ready',report_id:newid},reports:[{...saved,id:newid,state:'ready'},saved]};await poll();assert.equal(get('reports-saved').value,newid,'completed report becomes selected');loadingRelease=true;get('reports-saved').value=rid;get('reports-saved').events.change();await settle();assert.equal(get('reports-document').hidden,true,'previous document is hidden while another report loads');assert.match(get('reports-status').textContent,/Opening saved report/);assert.equal(get('reports-print').disabled,true);const finish=loadingRelease;loadingRelease=null;finish(html);await settle();assert.equal(get('reports-document').hidden,false);await poll();assert.equal(get('reports-saved').value,rid,'manual selection survives refresh');
 get('reports-frequency').value='weekly';get('reports-frequency').events.change();get('reports-time').value='07:23';get('reports-time').events.change();await poll();assert.equal(get('reports-time').value,'07:23','refresh preserves edited schedule');assert.equal(get('reports-weekday-label').hidden,false);get('reports-schedule-form').events.submit({preventDefault(){}});await settle();assert.equal(JSON.parse(calls.find(c=>c.path.endsWith('/schedule')).options.body).time,'07:23');
 // The selected report can contain identifying fields at every level.
 const privateTag='synthetic-model:private';
 const current={...saved,title:privateTag,start:'2026-09-29T09:00:00.123456Z',
   coverage:{partial:true,aggregation_complete:false,gaps:[privateTag]},
   summary:{packet_records:0,finding_count:51,flow_sources:[{producer:privateTag}]},
   derived_dependencies:[privateTag],intelligence:{reviews:[{facts:{model:privateTag,digest:'f'.repeat(64)}}]}};
 payload={...payload,reports:[current]};
 await poll();
 const summary=get('reports-summary');
 assert.equal(summary.disabled,true,'wait for the selected document to render');
 await click('reports-summary');
 assert.equal(downloads.length,1);
 get('reports-document').events.load();
 assert.equal(summary.disabled,false);
 const preview=get('reports-summary-preview').textContent;
 assert.match(preview,/0 packet records/);
 assert.match(preview,/51 findings/);
 assert.ok(!preview.includes(privateTag));
 const before=calls.length;
 await click('reports-summary');
 assert.equal(calls.length,before,'no additional request for a summary');
 assert.equal(downloads[1],'megalodon-report-summary.json');
 const expected={schema:'megalodon-report-summary-v1',start_date_utc:'2026-09-29',end_date_utc:'2026-09-30',
   packet_records:0,finding_count:51,partial_coverage:true,aggregation_complete:false,coverage_notes:1};
 assert.deepEqual(JSON.parse(await blobs[1].text()),expected,'no inherited source, model, ID, token or text fields');
 assert.equal(blobs.length,2);
 document.hidden=true;listeners.visibilitychange();
 assert.equal(summary.disabled,true);
 assert.doesNotMatch(get('reports-summary-preview').textContent,/51 findings/);
 await click('reports-summary');assert.equal(blobs.length,2);
 document.hidden=false;listeners.visibilitychange();await settle();
 assert.equal(summary.disabled,false);
 payload={...payload,reports:[current,current]};await poll();
 assert.equal(summary.disabled,true,'ambiguous selected ID');
 await click('reports-summary');assert.equal(blobs.length,2);
 for(const bad of [
   {summary:{packet_records:true,finding_count:1}},
   {summary:{packet_records:1,finding_count:privateTag}},
   {summary:{packet_records:-1,finding_count:0}},
   {summary:{packet_records:1,finding_count:2**53}},
   {start:'2026-02-29T09:00:00Z'}, {start:'2026-09-29T09:00:00+01:00'},
   {start:current.end}, {end:'2026-12-31T00:00:00Z'},
   {coverage:{...current.coverage,partial:false}},
   {coverage:{...current.coverage,aggregation_complete:true}},
   {state:'expired'}
 ]){
   payload={...payload,reports:[{...current,...bad}]};await poll();
   assert.equal(summary.disabled,true);
   assert.doesNotMatch(get('reports-summary-preview').textContent,/51 findings/);
   await click('reports-summary');
   assert.equal(downloads.length,2,'never fall back to a private download');
 }
 const valid={...current,state:'ready',coverage:{...current.coverage,aggregation_complete:true}};
 payload={...payload,reports:[valid]};await poll();get('reports-document').events.load();
 await click('reports-summary');
 assert.deepEqual(JSON.parse(await blobs[2].text()),{...expected,aggregation_complete:true});
 assert.equal(await blobs[0].text(),html,'preserve the private document');

 // Both downloads are available. Neither may read or fall back to the other.
 const review={id:privateTag,source_start:'2026-12-16T10:00:00Z',end:'2026-12-16T10:01:00Z',
   feedback:null,analysis:{text:privateTag},device:privateTag};
 const intelligence={schema:'megalodon-intelligence-v1',token:privateTag,gaps:[privateTag],
   enabled:false,truncated:false,reviews:[review]};
 const feed=context.weeklyIntelUpdate;
 const reads=calls.length;
 feed(intelligence);
 assert.equal(get('week-stories').hidden,false);
 assert.match(get('week-stories').textContent,/No current story sample/);
 let expectedStory=null;
 if(stories){
   const end=clock/1000,start=end-167*3600;
   const sample={schema:'megalodon-stories-v1',start,end,flows:[],names:[],changes:[],group:null,gaps:[privateTag]};
   const grid=get('story-grid');
   Object.assign(grid,{tagName:'DIV',contains:()=>false,querySelectorAll:()=>[]});
   get('story-hour').value='167';
   document.createElement=tag=>Object.assign(new E(tag),{dataset:{}});
   document.createElementNS=(namespaceURI,tag)=>Object.assign(new E(tag),{namespaceURI});
   document.dispatchEvent=event=>listeners[event.type]?.(event);
   const requests=[];
   vm.runInNewContext(stories,{
     document,Date:context.Date,AbortController,setTimeout:context.setTimeout,clearTimeout:context.clearTimeout,
     MutationObserver:class{observe(){}},
     CustomEvent:class{constructor(type,{detail}){this.type=type;this.detail=detail;}},
     fetch:async path=>{requests.push(path);return {ok:true,text:async()=>JSON.stringify(sample)};},
   });
   await settle();
   assert.deepEqual(requests,['/api/intelligence?view=stories']);
   const windows=get('story-windows').children;
   assert.equal(windows.length,7);
   for(const tile of windows){
     const chart=tile.children.find(child=>child.tagName==='svg');
     assert.equal(chart?.namespaceURI,'http://www.w3.org/2000/svg');
   }
   assert.match(get('week-stories').textContent,/INTEL sample/);
   get('story-hour').value='166';get('story-hour').events.input();
   assert.match(get('week-stories').textContent,/No current story sample/);
   get('story-hour').value='167';get('story-hour').events.input();
   get('workspace-intel').hidden=true;
   expectedStory={start,end,flows:0,names:0,changes:0,gaps:1};
 }
 assert.equal(weekly.disabled,false);
 await click('week-save');
 assert.equal(downloads[3],'megalodon-intel-2026-12-16.json');
 const totals=JSON.parse(await blobs[3].text());
 assert.equal(totals.schema,'megalodon-weekly-intel-v1');
 assert.equal(totals.through,'2026-12-16T12:00:00.000Z');
 assert.equal(totals.returned,1);
 assert.deepEqual(totals.storySample,expectedStory);
 assert.ok(!JSON.stringify(totals).includes(privateTag));
 assert.ok(!Object.hasOwn(totals,'packet_records'));
 feed(null);
 await click('week-save');
 assert.equal(weekly.disabled,true);
 assert.equal(summary.disabled,false);
 await click('reports-summary');
 assert.deepEqual(JSON.parse(await blobs[4].text()),{...expected,aggregation_complete:true});
 feed(intelligence);
 get('workspace-reports').hidden=true;
 await click('week-save');
 assert.equal(weekly.disabled,true);
 get('workspace-reports').hidden=false;
 document.hidden=true;listeners.visibilitychange();
 await click('week-save');
 assert.equal(weekly.disabled,true);
 assert.equal(blobs.length,5,'hidden tabs and workspaces cannot export weekly data');
 assert.equal(calls.length,reads,'both exports stay local');
 document.hidden=false;listeners.visibilitychange();await settle();
 assert.equal(weekly.disabled,false);
 const originalCreateURL=context.URL.createObjectURL;
 context.URL.createObjectURL=()=>{throw Error(privateTag);};
 await click('week-save');
 assert.match(get('week-result').textContent,/failed/);
 assert.ok(!get('week-result').textContent.includes(privateTag));
 context.URL.createObjectURL=originalCreateURL;
 clock+=300000;
 await click('week-save');
 assert.equal(weekly.disabled,true);
 assert.equal(summary.disabled,false,'weekly expiry does not expire a saved report');
 clock=Date.parse('2026-12-16T23:59:59Z');
 feed(intelligence);
 clock+=1000;
 await click('week-save');
 assert.equal(weekly.disabled,true,'UTC rollover expires even a recent review');
 assert.equal(downloads.length,5);
 feed(intelligence);
 fail=true;await poll();
 assert.equal(summary.disabled,true);
 await click('reports-summary');assert.equal(downloads.length,5);
 assert.equal(weekly.disabled,false,'a failed report poll does not replace current weekly data');

 assert.equal(get('ai-report-label').textContent,'Daily briefing →');
 assert.doesNotMatch(get('ai-report-reading').textContent,/51 findings/);
 assert.equal(get('reports-create').disabled,true);assert.equal(get('reports-save').disabled,false,'cached report survives failed status poll');assert.doesNotMatch(get('reports-status').textContent,/PRIVATE/);document.hidden=true;listeners.visibilitychange();assert.equal([...timers.values()].filter(t=>[2000,30000].includes(t.ms)).length,0);
 console.log('reports read-only load, cached export, print, exact range, cancellation, schedule, paging and failure states passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
