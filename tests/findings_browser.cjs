const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
(async()=>{
 const {code,html,fixture,caseFile=false,sensorCounts=false,stress=false,longText=false,cadence=false,linked=false,initialHandoff=false,contextPanel=false,investigation=false,reviewHistory=false,aiBlocked=false,pageEvidence=false,priorityBrief=false,evidenceAssistant=false,ruleTrust=false,pollVisibility=false}=JSON.parse(fs.readFileSync(0,'utf8')),nodes=new Map(),timers=new Map(),requests=[],mutations=[];let serial=0,feed=structuredClone(fixture),fail=false,postFail=false,current=Date.parse(feed.generated_at),caution=null,confirm=false;
 class E{constructor(tag='div'){this.tagName=tag.toUpperCase();this.children=[];this.dataset={};this.style={setProperty(k,v){this[k]=v;}};this.attrs={};this.events={};this.textContent='';this.value='';this.disabled=false;this.hidden=false;this.isConnected=true;}setAttribute(k,v){this.attrs[k]=String(v);}getAttribute(k){return this.attrs[k]??null;}append(...x){this.children.push(...x);}replaceChildren(...x){if(this.children.includes(document.activeElement))document.activeElement=null;this.children=x;this.textContent='';}addEventListener(k,f){this.events[k]=f;}querySelectorAll(s){return this.children.flatMap(x=>[...(x.tagName===s.toUpperCase()?[x]:[]),...x.querySelectorAll(s)]);}focus(){document.activeElement=this;}contains(n){return n===this||[...nodes.values()].includes(n);}set innerHTML(v){throw Error('Unsafe HTML sink');}}
 const get=id=>{if(!nodes.has(id)){const e=new E();e.id=id;nodes.set(id,e);}return nodes.get(id);};for(const id of html.matchAll(/\bid="([^"]+)"/g))get(id[1]);get('findings-workbench').setAttribute('data-findings-owned','true');get('fw-range').value='24';get('fw-source').value=get('fw-severity').value=get('fw-review-filter').value='all';for(const choice of ['expected','investigate','incorrect']){const b=new E('button');b.dataset.choice=choice;get('fw-feedback').append(b);}
 let visibilityChanged;
 const document={hidden:false,activeElement:null,getElementById:get,createElement:t=>new E(t),addEventListener(type,fn){if(type==="visibilitychange")visibilityChanged=fn;}};
 class Clock extends Date{static now(){return current;}}
 const window={MegalodonCaution:{invalidate(){if(caution)caution.cancelled=true;},async open(o){caution=o;return confirm;}}};
 const context={document,window,navigateWorkspace:name=>{assert.equal(name,'findings');get('workspace-findings').hidden=false;},textNode:(tag,value)=>Object.assign(new E(tag),{textContent:String(value??'')}),
   referenceExactKeys:(v,keys)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k)),URL,URLSearchParams,AbortController,Date:Clock,MutationObserver:class{constructor(fn){mutations.push(fn);}observe(){}},setTimeout(fn,ms){const id=++serial;timers.set(id,{fn,ms});return id;},clearTimeout:id=>timers.delete(id),fetch:async(path,opts)=>{requests.push({path,opts});if(fail)throw Error('Synthetic connection lost');if(opts.method==='POST'){const p=JSON.parse(opts.body);if(p.action==='plan_containment'){const plan={id:'e'.repeat(32),ip:p.target_ip,duration_seconds:300,expires_at:new Date(current+60000).toISOString(),effect:'Drop traffic on this PC.',impact:'All apps may lose connectivity.'};feed.defense.plans=[plan];feed.defense.job={state:'finished',action:p.action,request_id:'e'.repeat(32),result:plan,message:'Preview ready.'};}if(p.action==='feedback')feed.selected.finding.review_state=p.choice;if(p.action==='analyze'){feed.job.state='running';feed.selected.analysis.state='running';}if(p.action==='release_containment'){feed.defense.active=[];feed.defense.job={state:'finished',action:p.action,request_id:'9'.repeat(32),message:'Managed absence verified.',result:{ip:p.ip,present:false,verified:true}};}if(p.action==='apply_containment'&&postFail){feed.defense.active=[{ip:'1.1.1.1',state:'needs_review',verified:false,expires_at:new Date(current+300000).toISOString()}];throw Error('Synthetic response lost');}if(p.action==='cancel'){feed.job.state='cancelled';feed.selected.analysis.state='cancelled';}return {ok:true,headers:{get:()=>null},text:async()=>JSON.stringify({schema:'megalodon-findings-action-v1',job:feed.job,defense:feed.defense})};}const v=structuredClone(feed),q=new URL('http://fixture'+path).searchParams;if(q.get('selected')){const row=v.items.find(r=>r.id===q.get('selected'));if(row){v.selected.finding=row;if(row.kind==='pattern')v.selected.impact.targets[0]={...v.selected.impact.targets[0],ip:row.subject,eligible:false,reason:'Historical-only private target.'};}else v.selected=null;}else v.selected=null;for(const k of ['start','end','source','severity'])v.scope[k]=q.get(k);return {ok:true,headers:{get:()=>null},text:async()=>JSON.stringify(v)};}};
 let getGate=null,activeGets=0,maxGets=0;const baseFetch=context.fetch;context.fetch=async(path,options)=>{if(options.method==='POST')return baseFetch(path,options);activeGets++;maxGets=Math.max(maxGets,activeGets);try{if(getGate)await getGate;return await baseFetch(path,options);}finally{activeGets--;}};
 const settle=async()=>{for(let i=0;i<6;i++)await new Promise(r=>setImmediate(r));},click=async id=>{get(id).focus();await get(id).events.click();await settle();},poll=async()=>{const t=[...timers].find(([,x])=>x.ms===3000);assert.ok(t,'poll scheduled');timers.delete(t[0]);await t[1].fn();await settle();},posts=()=>requests.filter(r=>r.opts.method==='POST'),body=()=>JSON.parse(posts().at(-1).opts.body),text=n=>n.textContent+' '+n.children.map(text).join(' ');
 if(initialHandoff||pollVisibility)get('workspace-findings').hidden=true;
 if(pageEvidence)fail=true;
 vm.runInNewContext(code,context);await settle();
 if(pollVisibility){
  const scheduled=()=>[...timers.values()].filter(t=>t.ms===3000).length;
  const setHidden=hidden=>{get('workspace-findings').hidden=hidden;mutations[0]();};
  assert.equal(scheduled(),0);assert.equal(requests.length,0);
  setHidden(false);await settle();
  assert.equal(requests.length,2,'initial list and selected detail');assert.equal(scheduled(),1);
  document.hidden=true;visibilityChanged();assert.equal(scheduled(),0);
  document.hidden=false;visibilityChanged();visibilityChanged();await settle();
  assert.equal(requests.length,3);assert.equal(scheduled(),1);
  let release;getGate=new Promise(resolve=>release=resolve);
  const pending=poll();await settle();assert.equal(activeGets,1);
  setHidden(true);setHidden(false);await settle();
  release();await pending;await settle();
  assert.equal(maxGets,1);assert.equal(scheduled(),1);
  setHidden(true);assert.equal(scheduled(),0);assert.equal(posts().length,0);
  return;
 }
 if(ruleTrust){
  const line=get('fw-rule-trust'),rule=feed.selected.facts.rule;
  assert.equal(line.hidden,false);assert.match(line.textContent,new RegExp(`Your reviews of ${rule} in this range: 1 of 1 marked incorrect.*67%.*90% credible`));
  // Another window reviews a second finding of the same rule: only the posterior changes.
  feed.selected.rule_trust={reviewed:2,expected:1,investigate:0,incorrect:1,incorrect_share:0.5,credible_interval:[0.0976,0.9024]};
  await poll();
  assert.match(line.textContent,/1 of 2 marked incorrect.*50%.*10%.90%/,'a changed posterior refreshes the line');
  feed.selected.rule_trust={reviewed:-1,expected:0,investigate:0,incorrect:0,incorrect_share:2,credible_interval:[0,1]};
  await poll();
  assert.equal(line.hidden,true,'an invalid posterior is not shown');
  console.log('rule trust ok');return;
 }
 if(sensorCounts){
  get('fw-count-guide').open=true;get('fw-count-guide').events.toggle();
  const counts=()=>get('fw-sensor-counts').textContent;
  const search=value=>{get('fw-search').value=value;get('fw-search').events.input();};
  assert.equal(requests.length,2);
  get('fw-count-guide').open=false;get('fw-count-guide').events.toggle();assert.equal(counts(),'');
  get('fw-count-guide').open=true;get('fw-count-guide').events.toggle();
  assert.match(counts(),/4 sensor alerts.*1 repeat/,'exclude detectors, patterns and missing addresses from repeat counts');
  search(feed.items[2].id);assert.match(counts(),/1 sensor alert .*0 repeats/);
  search('no such result');assert.doesNotMatch(counts(),/\d/);
  search('');assert.equal(requests.length,2,'filtering is local');
  feed.items[3].source='Different';await poll();assert.match(counts(),/4 sensor alerts.*0 repeats/);
  feed.items[3].source='Synthetic';feed.items[3].title='New';await poll();
  assert.match(counts(),/0 repeats/,'changed titles do not match');
  feed.items[3].title='Retry';feed.gaps=['Source missing'];await poll();
  assert.match(counts(),/1 repeat.*Partial coverage/);
  feed.gaps=[];feed.state='partial';await poll();assert.match(counts(),/Partial coverage/);
  fail=true;await poll();assert.doesNotMatch(counts(),/\d/);
  fail=false;feed.state='available';await poll();assert.match(counts(),/4 sensor alerts/);
  current+=16000;await poll();assert.doesNotMatch(counts(),/\d/);
  assert.equal(posts().length,0);return;
 }
 if(priorityBrief){
  const panel=get('fw-brief'),chart=get('fw-severity-bar'),key=get('fw-severity-key');
  const open=get('fw-open-priority'),headline=get('fw-priority'),reason=get('fw-priority-reason');
  const selected=()=>get('fw-case-title').textContent;
  const find=value=>{const search=get('fw-search');search.value=value;search.events.input();};
  const review=value=>{const filter=get('fw-review-filter');filter.value=value;filter.events.change();};
  assert.equal(requests.length,2,'the usual page and detail reads, no extra request');
  assert.equal(selected(),fixture.items[1].title,'skip critical rows marked Expected or Incorrect');
  assert.equal(panel.hidden,false);assert.equal(open.hidden,true);
  assert.match(headline.textContent,/Review first: Unusual volume/);
  assert.match(reason.textContent,/High severity.*No assessment returned/);
  assert.match(text(key),/Critical 2.*High 2.*Unknown 1/);
  assert.deepEqual(chart.children.map(s=>s.style['--count']),['2','2','1']);
  assert.deepEqual(key.children.map(item=>item.children[1].value),[2,2,1]);
  assert.ok(key.children.every(item=>item.children[1].max===5));
  assert.deepEqual(key.children.map(item=>item.children[0].textContent),[.4,.4,.2].map(n=>n.toLocaleString(undefined,{style:'percent'})));
  const stableBar=chart.children[0];await poll();
  assert.equal(chart.children[0],stableBar,'identical reads keep the existing graph');
  assert.equal(requests.length,3);
  feed.items[3].severity='critical';feed.items[3].review_state='investigate';
  feed.items[3].title='New <script> label';
  await poll();
  assert.equal(requests.length,4);assert.equal(selected(),fixture.items[1].title);
  assert.match(headline.textContent,/New <script> label/);
  assert.match(reason.textContent,/Critical severity.*Investigate/);
  assert.equal(open.hidden,false);assert.equal(open.disabled,false);
  find(fixture.items[1].id);
  assert.equal(key.children[0].children[0].textContent,(1).toLocaleString(undefined,{style:'percent'}));
  assert.equal(open.hidden,true);assert.match(text(key),/High 1/);assert.doesNotMatch(text(key),/Critical/);
  find('not in the returned records');assert.equal(panel.hidden,true);assert.equal(chart.children.length,0);
  find('');review('expected');assert.doesNotMatch(headline.textContent,/Review first/);assert.equal(open.hidden,true);
  review('all');assert.equal(requests.length,4,'no requests on filter edits');
  feed.state='partial';await poll();assert.match(get('fw-breakdown-label').textContent,/Partial coverage/);
  assert.match(text(get('fw-evidence-assistant-result')),/Check Range & coverage/);
  await click('fw-open-priority');assert.equal(selected(),feed.items[3].title);
  assert.equal(requests.length,6,'one detail read on explicit navigation');
  assert.equal(open.hidden,true);
  feed.items[3].review_state='incorrect';await poll();assert.equal(open.hidden,false);
  current+=16000;const before=requests.length;await click('fw-open-priority');
  assert.equal(requests.length,before,'expired navigation cannot fetch another selection');
  await poll();assert.equal(panel.hidden,true);assert.equal(headline.textContent,'');
  feed.generated_at=new Date(current).toISOString();await poll();assert.equal(panel.hidden,false);
  get('workspace-findings').hidden=true;mutations[0]();assert.equal(panel.hidden,true);
  get('workspace-findings').hidden=false;mutations[0]();await settle();assert.equal(panel.hidden,false);
  fail=true;await poll();assert.equal(panel.hidden,true);assert.equal(text(key).trim(),'');
  fail=false;await poll();assert.equal(panel.hidden,false);
  feed.state='unavailable';await poll();assert.equal(panel.hidden,true);
  feed.state='available';await poll();assert.equal(panel.hidden,false);
  get('fw-scope').events.change();assert.equal(panel.hidden,true);
  assert.equal(get('fw-analyze').disabled,true);assert.equal(posts().length,0);
  return;
 }
 if(pageEvidence){
  const panel=get('fw-page-note'),clear=get('fw-clear-page-filters'),search=get('fw-search'),filter=get('fw-review-filter');
  const title=()=>get('fw-page-reason').textContent,hint=()=>get('fw-page-hint').textContent;
  const assistant=()=>text(get('fw-evidence-assistant-result')),list=get('fw-list');
  const find=value=>{search.value=value;search.events.input();};
  const review=value=>{filter.value=value;filter.events.change();};
  assert.match(title(),/Current results unknown/);assert.match(hint(),/No page received/);
  assert.equal(clear.hidden,true);
  fail=false;await poll();
  assert.equal(panel.hidden,true);
  assert.doesNotMatch(assistant(),/Partial coverage/,'an ordinary next page is not a source gap');
  const start=requests.length;
  find('never echo <script>');assert.match(title(),/Search hides 2 observations/);
  assert.doesNotMatch(hint(),/never echo/);
  review('expected');assert.match(title(),/Search and review history/);
  assert.equal(clear.hidden,false);
  get('fw-feed').open=false;await click('fw-clear-page-filters');
  assert.equal(get('fw-feed').open,true);assert.equal(document.activeElement,search);
  assert.equal(search.value,'');assert.equal(filter.value,'all');assert.equal(panel.hidden,true);
  assert.equal(list.querySelectorAll('button').length,2);assert.equal(get('fw-case-title').textContent,fixture.items[0].title);
  review('investigate');assert.match(title(),/Review history hides/);
  assert.equal(requests.length,start,'filter recovery uses no new read or action');
  feed.state='partial';feed.gaps=['One source unavailable.'];await poll();
  assert.match(hint(),/partial/i);assert.match(assistant(),/Partial coverage.*Range & coverage/);
  assert.doesNotMatch(assistant(),/No explicit gap was returned/);
  feed.state='available';feed.gaps=[];await poll();assert.doesNotMatch(assistant(),/Partial coverage/);
  fail=true;await poll();assert.match(title(),/Current results unknown/);
  assert.equal(clear.hidden,true);assert.equal(get('fw-evidence-assistant-result').children.length,0);
  fail=false;await poll();assert.match(title(),/Review history hides/);
  get('fw-severity').value='critical';get('fw-scope').events.change();
  assert.match(hint(),/Update view/);assert.equal(clear.hidden,true);
  feed.items=[];feed.selected=null;feed.page.returned=0;feed.state='partial';
  await get('fw-scope').events.submit({preventDefault(){}});await settle();
  assert.match(title(),/Partial coverage/);assert.match(hint(),/Next/);assert.equal(clear.hidden,true);
  feed.page.next_cursor=null;await poll();assert.doesNotMatch(hint(),/Next/);
  feed.state='unavailable';await poll();
  assert.match(title(),/Evidence unavailable/);assert.doesNotMatch(text(list),/No matching/);
  for(const id of ['fw-chart-count','fw-feed-count','fw-queue-count','fw-cluster-caption']){
   assert.doesNotMatch(get(id).textContent,/\b0\b/,'unknown count for '+id);
  }
  feed.state='empty';feed.page.truncated=false;await poll();
  assert.match(title(),/No matches for this severity/);assert.match(hint(),/Refine view/);
  assert.match(get('fw-chart-count').textContent,/^0 observations/);
  assert.doesNotMatch(text(get('fw-timeline')),/unavailable/i);
  feed.scope.review='reviewed';await poll();assert.doesNotMatch(title(),/severity/);
  delete feed.scope.review;
  feed.page.candidate_count='3';await poll();assert.doesNotMatch(title(),/severity/);
  feed.page.candidate_count=0;await poll();
  assert.match(title(),/No matching records/);assert.match(hint(),/cannot establish/i);
  assert.equal(clear.hidden,true,'filters cannot restore a genuinely empty page');
  fail=true;await poll();assert.match(title(),/Current results unknown/);
  fail=false;feed=structuredClone(fixture);review('all');await poll();
  assert.equal(panel.hidden,true);assert.equal(title(),'');assert.equal(hint(),'');
  assert.equal(get('fw-analyze').disabled,true);assert.equal(posts().length,0);
  return;
 }
 if(evidenceAssistant){
  const result=get('fw-evidence-assistant-result'),status=get('fw-evidence-assistant-status');
  assert.match(status.textContent,/Current returned evidence.*not model output/);
  assert.match(text(result),/Port scan threshold.*Recorded severity: medium/);
  assert.match(text(result),/What would prove it wrong\?.*scanner or inventory tool you run/);
  assert.match(text(result),/<script> is evidence, not markup/);
  assert.match(text(result),/1 retained reference returned.*Linked packet detail was not returned/);
  assert.match(text(result),/One event is not complete window coverage/);
  assert.match(text(result),/Malicious intent, identity and authorization are not established/);
  assert.equal(get('fw-analyze').disabled,true,'the evidence guide does not lift the release hold');
  assert.equal(posts().length,0);
  fail=true;await poll();assert.match(status.textContent,/unavailable.*cleared/);assert.equal(result.children.length,0);
  fail=false;await poll();assert.match(text(result),/Port scan threshold/);
  feed.items[1].evidence_refs=[];feed.selected.evidence_refs=[];feed.selected.gaps=[];
  await get('fw-list').querySelectorAll('button')[1].events.click();await settle();
  assert.match(text(result),/Unusual volume candidate/);assert.doesNotMatch(text(result),/Port scan threshold|One event is not complete window coverage/);
  assert.match(text(result),/0 retained references returned/);
  assert.match(text(result),/No explicit gap was returned; this does not establish completeness/);
  assert.doesNotMatch(text(result),/Before linking the signals/);
  // The two component lists can share more records than the eight shown in Findings.
  const refs=Array.from({length:8},(_,i)=>'a'.repeat(32)+':'+(i+1));
  const qualification={reference_scope:'selected_reference_pages',shared_reference_count:20,
   support_time_relation:'overlapping_extents',support_time_gap_seconds:0,authorization_context:'unavailable'};
  const evidence={relationship:'same_address_interface_hour',window_seconds:3600,
   independent_corroboration:false,attack_sequence_established:false,evidence_qualification:qualification};
  feed.items[1].evidence_refs=feed.selected.evidence_refs=refs;
  feed.selected.facts={rule:'LAYERED_ACTIVITY',recorded_evidence:evidence};
  const refresh=async()=>{
   const before=requests.length;await poll();
   assert.equal(requests.length,before+1,'only the normal Findings read');
   assert.equal(get('fw-analyze').disabled,true);
  };
  await refresh();
  assert.match(text(result),/8 retained references returned/);
  assert.match(text(result),/Before linking the signals.*20 shared references.*ranges overlap.*approved work/);
  assert.equal(result.querySelectorAll('button').length,0);
  assert.equal(result.querySelectorAll('a').length,0);
  // Re-render even if a changed projection arrives under the same selection and digest.
  const change=async fields=>{evidence.evidence_qualification={...qualification,...fields};await refresh();};
  await change({shared_reference_count:0,support_time_relation:'separated',support_time_gap_seconds:226.95});
  assert.match(text(result),/No shared references.*same traffic.*226\.95 seconds apart.*held the address/);
  assert.doesNotMatch(text(result),/20 shared references|ranges overlap/);
  await change({shared_reference_count:1,support_time_relation:'unavailable',support_time_gap_seconds:null});
  assert.match(text(result),/1 shared reference on.*Timing unknown/);
  await change({shared_reference_count:24,support_time_relation:'separated',support_time_gap_seconds:0.000001});
  assert.match(text(result),/24 shared references.*0\.000001 seconds apart/);
  for(const fields of [{shared_reference_count:-1},{shared_reference_count:25},{shared_reference_count:'2'},
   {shared_reference_count:0.5},{reference_scope:'other'},{authorization_context:'approved'},
   {support_time_relation:'separated'},{support_time_gap_seconds:5},{support_time_relation:'<script>'},
   {support_time_relation:'separated',support_time_gap_seconds:3601},{support_time_relation:'unavailable'}]){
   await change(fields);assert.match(text(result),/Shared references and timing unknown/);
   assert.doesNotMatch(text(result),/ranges overlap|seconds apart|20 shared references/);
  }
  await change({});
  for(const value of [{state:'omitted'},{...evidence,independent_corroboration:true},
   {...evidence,attack_sequence_established:true},{...evidence,window_seconds:60},{}]){
   feed.selected.facts.recorded_evidence=value;await refresh();
   assert.match(text(result),/Shared references and timing unknown/);
  }
  feed.selected.facts.recorded_evidence=evidence;
  feed.items[1].evidence_refs=feed.selected.evidence_refs=[];await refresh();
  assert.match(text(result),/Shared references and timing unknown/);
  feed.items[1].evidence_refs=feed.selected.evidence_refs=refs;
  feed.selected.facts={rule:'OTHER',recorded_evidence:evidence};await refresh();
  assert.doesNotMatch(text(result),/Before linking the signals/);
  assert.doesNotMatch(text(result),/What would prove it wrong/,'only detector rules carry a rule-out check');
  feed.selected.facts.rule='LAYERED_ACTIVITY';await change({});
  fail=true;await poll();assert.equal(result.children.length,0);
  fail=false;await poll();assert.match(text(result),/Before linking the signals/);
  await get('fw-list').querySelectorAll('button')[0].events.click();await settle();
  assert.match(text(result),/Port scan threshold/);
  assert.doesNotMatch(text(result),/Before linking the signals/,'a detector cannot claim a layered check');
  assert.equal(posts().length,0,'the guide only renders already returned data');
  return;
 }
 if(aiBlocked){
  const ask=get('fw-analyze'),state=get('fw-ai-state'),message=get('fw-ai-message'),setup=get('fw-ai-setup');
  assert.equal(ask.disabled,true);assert.equal(ask.hidden,true);assert.equal(state.textContent,'Analysis paused');
  assert.match(message.textContent,/UNBOUND.*OWNER_MODEL_BINDING_NOT_RECORDED.*cannot lift this hold/);
  assert.equal(setup.hidden,false);assert.match(text(get('fw-facts')),/30/);
  assert.equal(get('fw-feedback').children[0].disabled,false,'recorded assessment remains independent');
  await click('fw-analyze');assert.equal(posts().length,0);
  feed.model.review_block='DISABLED';await poll();assert.equal(ask.disabled,true);assert.equal(state.textContent,'Analysis paused','release hold remains visible even with disabled settings');
  feed.model.release_hold=false;await poll();assert.equal(ask.disabled,true);assert.equal(state.textContent,'AI disabled');
  delete feed.model.review_block;delete feed.model.release_hold;await poll();assert.equal(ask.disabled,true);assert.equal(state.textContent,'Availability unknown');
  feed.model.review_block='OWNER_MODEL_BINDING_NOT_RECORDED';await poll();
  feed.model.review_block='not-a-gate';await poll();assert.equal(ask.disabled,true);assert.equal(posts().length,0);
  feed.model.review_block='OWNER_MODEL_BINDING_NOT_RECORDED';await poll();assert.equal(state.textContent,'Analysis paused');
  assert.equal(ask.disabled,true);assert.equal(posts().length,0);
  return;
 }
 if(reviewHistory){
  const filter=get('fw-review-filter'),note=get('fw-review-history-note'),selectedNote=get('fw-review-selection-note'),list=get('fw-list');
  const rows=()=>list.querySelectorAll('button'),choose=value=>{filter.value=value;filter.events.change();};
  assert.equal(rows().length,4);assert.match(note.textContent,/3 of 4 returned observations have an assessment/);
  assert.match(text(rows()[0]),/No assessment returned/);assert.match(text(rows()[1]),/Expected activity/);
  const before=requests.length;choose('reviewed');assert.equal(rows().length,3);assert.equal(requests.length,before,'filter is display-only');
  assert.equal(get('fw-case-title').textContent,fixture.items[0].title);assert.equal(selectedNote.hidden,false);
  choose('investigate');assert.equal(rows().length,1);assert.equal(rows()[0].dataset.finding,fixture.items[2].id);
  await rows()[0].events.click();await settle();assert.equal(get('fw-case-title').textContent,fixture.items[2].title);
  assert.ok(requests.at(-1).path.includes('selected='+encodeURIComponent(fixture.items[2].id)));assert.equal(selectedNote.hidden,true);
  const search=get('fw-search');search.value=fixture.items[1].id;search.events.input();assert.equal(rows().length,0);
  assert.match(text(list),/No returned records match the review filter and search/);assert.equal(selectedNote.hidden,false);
  assert.equal(get('fw-case-title').textContent,fixture.items[2].title);
  search.value='';search.events.input();assert.equal(rows().length,1);
  rows()[0].focus();feed.items[2].review_state='expected';await poll();assert.equal(rows().length,0);
  assert.equal(document.activeElement,filter,'focus returns to the filter when an assessed row no longer matches');
  assert.equal(get('fw-case-title').textContent,fixture.items[2].title);assert.equal(selectedNote.hidden,false);
  choose('invalid');assert.equal(filter.value,'investigate');assert.equal(rows().length,0);
  choose('expected');assert.equal(rows().length,2);assert.equal(selectedNote.hidden,true);
  fail=true;await poll();assert.match(note.textContent,/Last returned page.*stale/);
  fail=false;await poll();assert.match(note.textContent,/3 of 4 returned observations/);
  choose('unreviewed');assert.equal(rows().length,1);
  const start=requests.length;await click('fw-next');assert.equal(filter.value,'unreviewed');
  assert.equal(get('fw-case-title').textContent,'Choose a finding','paging under a review filter does not select an unrelated observation');
  assert.ok(requests.slice(start).every(r=>!new URL('http://fixture'+r.path).searchParams.has('selected')));
  assert.equal(rows().length,1);await rows()[0].events.click();await settle();assert.equal(get('fw-case-title').textContent,fixture.items[0].title);
  choose('all');assert.equal(rows().length,4);assert.equal(posts().length,0);
  return;
 }
 if(caseFile){
  const add=get('fw-file-add'),load=get('fw-file-load'),save=get('fw-file-save'),rows=get('fw-file-list');
  const choice=get('fw-file-choice'),input=get('fw-file-json'),status=get('fw-file-status');
  const before=requests.length;
  get('fw-file').querySelector=()=>get('file-summary');
  const report=get('fw-file-report');
  assert.equal(report.disabled,true);
  await click('fw-desk-time');assert.equal(document.activeElement,get('fw-investigation-title'));
  await click('fw-desk-evidence');assert.equal(document.activeElement,get('fw-evidence-context-title'));
  get('ids-toggle').click=()=>get('ids-toggle').events.click();
  get('ids-impact').querySelector=()=>get('impact-summary');
  await click('fw-desk-sim');await click('fw-desk-sim');
  assert.equal(get('ids-room').hidden,false);assert.equal(get('ids-impact').open,true);
  assert.equal(document.activeElement,get('impact-summary'));
  let exported,filename,downloads=0;
  context.Blob=class{constructor(parts){exported=parts[0];}};
  context.URL=class extends URL{static createObjectURL(){return 'blob:local';}static revokeObjectURL(){}};
  E.prototype.click=function(){filename=this.download;downloads++;};
  assert.equal(add.disabled,false);await click(add.id);assert.equal(add.disabled,true);
  await click(add.id);assert.equal(rows.children.length,1);assert.equal(load.disabled,true);
  choice.value='investigate';await click(save.id);
  const file=JSON.parse(exported),f=fixture.items[0];
  assert.deepEqual(file,{schema:'megalodon-case-v1',conclusion:'investigate',references:[
    {id:f.id,observed_at:f.observed_at,severity:f.severity,review_state:f.review_state}]});
  assert.equal(downloads,1);assert.equal(filename,'MEGALODON-case.json');
  const saved=exported;
  assert.match(get('fw-desk-state').textContent,/ID in case/);
  await click(report.id);assert.equal(filename,'MEGALODON-case.html');
  assert.ok(exported.includes(f.id)&&exported.includes(f.observed_at));
  assert.match(exported,/Operator conclusion.*Investigate further/);
  assert.match(exported,/Unverified reference snapshots/);
  assert.doesNotMatch(exported,/<script|<iframe|<form|<img|href=|src=|192\.0\.2|1\.1\.1\.1|Port scan threshold/i);
  assert.ok(!exported.includes(fixture.token)&&!exported.includes(fixture.selected.context_sha256));
  exported=saved;
  const remove=()=>rows.children[0].children[1].events.click();
  remove();assert.equal(save.disabled,true);assert.equal(choice.value,'unresolved');
  assert.equal(report.disabled,true);await click(report.id);assert.equal(downloads,2);
  const ref=file.references[0],encode=references=>JSON.stringify({...file,references},null,2);
  for(const raw of ['{','x'.repeat(8193),exported.replace('{','{"schema":"bad",'),
    encode([]),encode([ref,ref]),encode([{...ref,ip:'private'}]),encode([{...ref,id:'unknown'}]),
    encode([{...ref,observed_at:'2026-02-31T12:00:00Z'}]),encode([{...ref,review_state:'constructor'}]),
    encode(Array.from({length:13},(_,i)=>({...ref,id:'sensor:'+'c'.repeat(32)+':'+i})))]){
    input.value=raw;await click(load.id);assert.equal(rows.children.length,0);assert.match(status.textContent,/Cannot reopen/);
  }
  const many=Array.from({length:12},(_,i)=>({...ref,id:'sensor:'+'c'.repeat(32)+':'+i,
    observed_at:'2026-01-01T00:00:00.'+String(12-i).padStart(6,'0')+'Z'}));
  input.value=encode(many);await click(load.id);
  assert.equal(rows.children.length,12);assert.equal(add.disabled,true);assert.equal(input.value,'');
  assert.match(text(rows.children[0]),/000001Z/);assert.match(status.textContent,/Unverified/);
  await click(report.id);
  assert.equal((exported.match(/<li>/g)||[]).length,12);
  assert.ok(exported.indexOf('000001Z')<exported.indexOf('000012Z'));
  assert.match(exported,/Unverified reference snapshots/);
  assert.equal(choice.value,'investigate');remove();assert.equal(choice.value,'unresolved');
  assert.equal(requests.length,before);
  fail=true;await poll();await click(add.id);assert.equal(rows.children.length,11);
  assert.equal(get('fw-desk-time').disabled,true);assert.equal(get('fw-desk-evidence').disabled,true);
  assert.equal(report.disabled,false,'detached case remains available');
  assert.equal(posts().length,0);return;
 }
 if(investigation){
  const panel=get('fw-investigation'),events=get('fw-investigation-events'),scope=get('fw-investigation-scope'),coverage=get('fw-investigation-coverage');
  const packet=get('fw-investigation-packet'),conversation=get('fw-investigation-conversation'),linked=get('fw-linked-packet'),sequence=get('fw-conversation');
  const kinds=()=>events.children.map(row=>row.dataset.kind);
  assert.equal(panel.hidden,false);assert.deepEqual(kinds(),['finding','linked','neighbor']);
  assert.match(text(events.children[0]),/Finding recorded.*Port scan threshold/);
  assert.match(text(events.children[0]),/Fixed detector · medium severity · 1 retained reference/);
  assert.match(text(events.children[1]),/Linked packet recorded.*Record 23/);
  assert.match(scope.textContent,/2 returned packets.*one recording run/);
  assert.match(coverage.textContent,/Capture coverage is unknown/);
  await click('fw-investigation-packet');assert.equal(linked.open,true);assert.equal(document.activeElement,get('fw-linked-packet-summary'));
  await click('fw-investigation-conversation');assert.equal(linked.open,true);assert.equal(sequence.open,true);assert.equal(document.activeElement,get('fw-conversation-summary'));
  const firstSecond=feed.items[0].observed_at.split('.')[0];
  const at=us=>firstSecond.replace(/Z$/,'')+'.'+String(us).padStart(6,'0')+'Z';
  feed.items[0].observed_at=at(11);feed.selected.linked_packet.observed_at=at(10);
  feed.selected.conversation={...feed.selected.conversation,start:new Date(Date.parse(at(10))-15000).toISOString(),end:new Date(Date.parse(at(10))+15000).toISOString(),truncated:true,records:[
    {id:'25',observed_at:at(12),byte_count:'60',direction:'reverse',tcp_flags:['ACK']},
    {id:'22',observed_at:at(9),byte_count:'54',direction:'forward',tcp_flags:['SYN']},
    {id:'24',observed_at:at(10),byte_count:'60',direction:'reverse',tcp_flags:['ACK']},
  ]};
  feed.selected.linked_packet.run_status='running';feed.selected.linked_packet.termination_reason=null;
  feed.selected.capture={producer:'tshark',segment:'a'.repeat(32),run_id:'2',interface:'eth0',interface_received:null,dropped:null,skipped:null};
  await poll();assert.deepEqual(kinds(),['neighbor','linked','finding','neighbor']);
  assert.match(text(events.children[0]),/Earliest returned packet.*\.000009 UTC.*Record 22/);
  assert.match(text(events.children[1]),/\.000010 UTC.*Record 23/);
  assert.match(text(events.children[2]),/\.000011 UTC.*Port scan threshold/);
  assert.match(text(events.children[3]),/Latest returned packet.*\.000012 UTC.*Record 25/);
  assert.match(scope.textContent,/4 returned packets.*bounded selection capped/);assert.match(coverage.textContent,/still running.*counts are unknown/);
  conversation.focus();
  const original=structuredClone(feed);
  feed.selected.linked_packet.run_status='completed';feed.selected.linked_packet.termination_reason='source_exhausted';
  feed.selected.capture.interface_received=12;feed.selected.capture.dropped=2;feed.selected.capture.skipped=1;
  await poll();assert.equal(document.activeElement,conversation);assert.deepEqual(kinds(),['neighbor','linked','finding','neighbor']);
  assert.match(coverage.textContent,/Completed · source exhausted.*reported drops.*skipped 1 metadata row.*Full capture coverage remains unverified/);
  feed.selected.conversation.records=[];await poll();assert.deepEqual(kinds(),['linked','finding']);assert.match(coverage.textContent,/Only the linked packet was returned/);
  feed.selected.conversation=null;await poll();assert.equal(conversation.hidden,true);assert.equal(packet.hidden,false);assert.equal(document.activeElement,get('fw-case-title'));assert.match(scope.textContent,/conversation detail unavailable/);
  feed.selected.linked_packet=null;delete feed.selected.capture;await poll();assert.deepEqual(kinds(),['finding']);assert.equal(packet.hidden,true);assert.match(scope.textContent,/Linked packet unavailable/);
  feed=structuredClone(original);await poll();assert.equal(panel.hidden,false);
  await poll();assert.deepEqual(kinds(),['neighbor','linked','finding','neighbor']);
  const nearby=get('fw-context-toggle'),note=get('fw-context-note');
  assert.equal(nearby.hidden,false);
  const alert={...feed.items[0],id:'sensor:'+'c'.repeat(32)+':9',kind:'sensor',source:'Synthetic',
    title:'<script>literal title</script>',observed_at:at(10),subject:feed.selected.linked_packet.src_ip};
  feed.items.push(alert);feed.page.returned++;
  const receipt={action:'plan_containment',state:'awaiting_confirmation',timestamp:at(11),
    receipt_id:'11111111-1111-4111-8111-111111111111',ip:feed.selected.linked_packet.dst_ip,message:'PRIVATE'};
  feed.defense.recent=[receipt,{...receipt,ip:'203.0.113.99'},{...receipt,timestamp:'2026-02-31T00:00:00Z'},
    {...receipt,state:'applied'},{...receipt,receipt_id:'bad'},null];
  await poll();assert.deepEqual(kinds(),['neighbor','linked','finding','neighbor']);
  const before=requests.length;await click('fw-context-toggle');
  assert.equal(requests.length,before);assert.equal(nearby.getAttribute('aria-pressed'),'true');
  assert.deepEqual(kinds(),['neighbor','linked','sensor','finding','response','neighbor']);
  assert.match(text(events),/unlinked.*<script>literal title.*Containment plan.*awaiting confirmation/);
  assert.doesNotMatch(text(events),/PRIVATE|applied/);
  assert.match(note.textContent,/2 of 2.*unrelated.*omitted: 4/);
  alert.subject='203.0.113.77';receipt.timestamp='2001-01-01T00:00:00Z';await poll();
  assert.match(note.textContent,/0 of 0/);assert.deepEqual(kinds(),['neighbor','linked','finding','neighbor']);
  const {start,end}=feed.selected.conversation;
  feed.defense.recent=[start,end,new Date(Date.parse(end)+1).toISOString(),new Date(Date.parse(start)-1).toISOString()]
    .map(timestamp=>({...receipt,timestamp,action:'release_containment',state:'applied'}));
  await poll();assert.match(note.textContent,/2 of 2/);
  assert.equal(kinds()[0],'response');assert.equal(kinds().at(-1),'response');
  assert.match(text(events),/Release request.*recorded state: applied/);
  feed.defense.recent=Array.from({length:10},(_,i)=>({...receipt,timestamp:at(20-i),state:'failed'}));
  await poll();assert.match(note.textContent,/8 of 10/);assert.equal(kinds().filter(k=>k==='response').length,8);
  assert.match(text(events.children.at(-1)),/\.000018 UTC/);
  await click('fw-context-toggle');assert.equal(note.hidden,true);assert.equal(note.textContent,'');
  assert.deepEqual(kinds(),['neighbor','linked','finding','neighbor']);
  await click('fw-context-toggle');
  const retained=events.children[0];await poll();assert.equal(events.children[0],retained,'unchanged timeline does not rebuild');
  feed.selected.capture.segment='b'.repeat(32);await poll();assert.equal(panel.hidden,true);assert.equal(events.children.length,0);
  assert.equal(nearby.hidden,true);assert.equal(note.textContent,'');assert.equal(document.activeElement,get('fw-case-title'));
  feed=structuredClone(original);await poll();assert.equal(panel.hidden,false);
  assert.equal(nearby.getAttribute('aria-pressed'),'false');
  conversation.focus();fail=true;await poll();assert.equal(panel.hidden,true);assert.equal(events.children.length,0);assert.equal(document.activeElement,get('fw-case-title'));
  fail=false;await poll();assert.equal(panel.hidden,false);
  feed.selected.linked_packet=null;feed.selected.conversation=null;delete feed.selected.capture;
  await get('fw-list').querySelectorAll('button')[1].events.click();await settle();
  assert.deepEqual(kinds(),['finding']);assert.match(scope.textContent,/no linked packet projection/);assert.doesNotMatch(text(events),/Record 23|Record 25/);
  assert.equal(posts().length,0,'timeline does not request any action');
  return;
 }
 if(contextPanel){
  const reads=requests.length,readout=get('ids-readout');
  await click('ids-toggle');
  assert.equal(get('ids-display').hidden,false);
  assert.match(text(readout),/No qualified packet link/);
  await click('ids-sensors');
  assert.match(text(readout),/<script> is evidence/);
  await click('ids-response');
  assert.match(text(readout),/Linked test result.*Unavailable/);
  await click('ids-library');
  assert.equal(requests.length,reads,'inspection stations require no API calls');
  assert.match(text(readout),/No KEV reference supplied/);

  const panel=get('fw-evidence-context'),reference=get('fw-evidence-context-reference'),status=get('fw-evidence-context-status'),assessment=get('fw-evidence-context-assessment');
  assert.equal(panel.hidden,false);assert.match(get('fw-evidence-context-recorded').textContent,/Fixed detector · medium recorded severity/);
  assert.match(status.textContent,/No local knowledge context supplied/);assert.match(assessment.textContent,/No assessment returned/);
  const good={state:'available',reference:{id:'d3fend@synthetic:reference',source:'d3fend',edition:'synthetic',identifier:'reference',title:'Synthetic defensive reference',url:'https://example.invalid/reference',context_only:true}};
  feed.selected.reference_context=good;await poll();
  assert.equal(panel.hidden,false);assert.match(text(reference),/Synthetic defensive reference/);assert.match(status.textContent,/Relevance to this event is unverified/);
  assert.match(text(readout),/Synthetic defensive reference/);
  feed.selected.reference_context={state:'available',reference:{...good.reference,source:'kev',identifier:'DEMO-ONLY'}};
  await poll();
  assert.match(text(readout),/DEMO-ONLY.*cannot establish/);
  feed.selected.reference_context=good;
  feed.items[0].review_state='expected';
  const analysis=feed.selected.analysis;
  Object.assign(analysis,{state:'ready',explanation:'Old model interpretation',citations:[feed.items[0].id]});
  await poll();
  assert.match(assessment.textContent,/Prior context.*Expected activity.*does not authorize/);
  assert.match(text(get('fw-list')),/Prior context.*Expected activity/);
  assert.match(text(get('fw-ai-result')),/Prior context.*Saved model summary.*Old model interpretation/);
  assert.ok(get('fw-ai-sources').children.length);
  feed.items[0].review_state='unreviewed';
  feed.selected.context_sha256='e'.repeat(64);
  Object.assign(analysis,{state:'invalidated',context_sha256:feed.selected.context_sha256,
    explanation:null,citations:[],message:'Evidence changed.'});
  await poll();
  assert.match(assessment.textContent,/No assessment returned/);
  assert.doesNotMatch(text(get('fw-list')),/Expected activity/);
  assert.equal(get('fw-ai-result').children.length,0);
  assert.equal(get('fw-ai-sources').children.length,0);
  for(const [state,message] of [['no_match','No mapped reference'],['not_mapped','no supported rule'],['unavailable','Local knowledge context unavailable']]){
    feed.selected.reference_context={state,reference:null};await poll();assert.equal(panel.hidden,false);assert.ok(status.textContent.includes(message));assert.equal(reference.children.length,0);
  }
  feed.selected.reference_context=good;await poll();assert.equal(panel.hidden,false);
  get('fw-evidence-context-library').focus();
  fail=true;await poll();assert.equal(panel.hidden,true);assert.equal(reference.children.length,0);assert.equal(document.activeElement,get('fw-case-title'));
  assert.equal(get('ids-display').hidden,true);
  assert.equal(readout.children.length,0);
  assert.equal(get('ids-case').children.length,0);
  fail=false;await poll();assert.equal(panel.hidden,false);
  feed.selected.reference_context={state:'available',reference:{...good.reference,excerpt:'Not admitted'}};await poll();assert.equal(panel.hidden,true);assert.equal(reference.children.length,0);
  feed.selected.reference_context=good;await poll();assert.equal(panel.hidden,false);assert.equal(posts().length,0);
  return;
 }
 if(initialHandoff){
  assert.equal(requests.length,0,'hidden Findings has not requested evidence yet');
  const packet=feed.selected.linked_packet, receipt={producer:'tshark',segment:'a'.repeat(32),run_id:'2',interface:'eth0',interface_received:12,dropped:0,skipped:0};
  feed.selected.capture=receipt;
  assert.equal(window.MegalodonFindings.openPacketFinding(feed.items[0].id,packet,receipt),true);
  await settle();
  assert.equal(get('workspace-findings').hidden,false);
  assert.match(get('fw-packet-handoff-status').textContent,/Exact packet and finding matched/);
  assert.equal(get('fw-case-title').textContent,fixture.items[0].title);
  assert.equal(document.activeElement,get('fw-case-title'));
  assert.equal(posts().length,0);
  return;
 }
 if(linked){
  await click('ids-toggle');
  assert.match(text(get('ids-readout')),/192.0.2.10:40000.*198.51.100.20:443.*Nearby reverse.*1/);
  assert.equal(get('ids-band').children.length,fixture.items.length);
  await click('ids-toggle');
  const panel=get('fw-linked-packet'),fields=get('fw-linked-packet-fields');
  const conversation=get('fw-conversation'),timeline=get('fw-conversation-packets');
  assert.equal(panel.hidden,false);
  // Two observations may reuse the same numeric finding ID in different segments.
  const originalId=feed.items[0].id, otherId='detector:'+'b'.repeat(32)+':7';
  feed.items.push({...structuredClone(feed.items[0]),id:otherId,evidence_refs:['b'.repeat(32)+':23']});
  feed.page.returned=feed.items.length;
  await poll();
  const search=get('fw-search');
  search.value=otherId;search.events.input();
  assert.deepEqual(get('fw-list').querySelectorAll('button').map(b=>b.dataset.finding),[otherId]);
  assert.equal(get('fw-case-title').textContent,fixture.items[0].title,'page search does not select another case');
  assert.equal(get('fw-list').querySelectorAll('button')[0].attrs['aria-pressed'],'false');
  search.value=originalId;search.events.input();
  assert.deepEqual(get('fw-list').querySelectorAll('button').map(b=>b.dataset.finding),[originalId]);
  search.value='detector:'+'c'.repeat(32)+':7';search.events.input();
  assert.equal(get('fw-list').querySelectorAll('button').length,0,'no fallback to matching numeric ID');
  search.value='';search.events.input();
  feed.items=structuredClone(fixture.items);feed.page.returned=feed.items.length;
  await poll();
  assert.match(text(fields),/198\.51\.100\.20:443/);
  assert.match(text(fields),/SYN/);
  assert.match(text(fields),/2 · completed/);
  panel.open=true;
  conversation.open=true;
  await poll();
  assert.equal(panel.open,true,'an unchanged linked packet stays open during polling');
  assert.equal(conversation.open,true,'an unchanged conversation stays open during polling');
  assert.equal(timeline.children[0].dataset.anchor,'true');
  assert.match(text(timeline.children[1]),/Destination to source.*ACK, SYN/);
  assert.equal(timeline.children[0].dataset.direction,'forward');
  assert.equal(timeline.children[1].dataset.direction,'reverse');
  assert.match(text(timeline.children[0]),/0 µs.*Linked packet.*Source to destination/);
  assert.match(text(timeline.children[1]),/\+1\.000000 s/);
  assert.equal(get('fw-conversation-source').textContent,'192.0.2.10:40000');
  assert.equal(get('fw-conversation-destination').textContent,'198.51.100.20:443');
  assert.equal(get('fw-conversation-total').textContent,'2');
  assert.equal(get('fw-conversation-forward').textContent,'1');
  assert.equal(get('fw-conversation-reverse').textContent,'1');
  assert.match(get('fw-conversation-reply').textContent,/both directions/);
  assert.match(get('fw-conversation-coverage').textContent,/eth0.*Capture coverage is unknown/);
  const beforeSequence=structuredClone(feed);
  // Preserve exact UTC ordering and signed microseconds across midnight. Equal
  // timestamps sort by qualified record ID, not by an invented elapsed time.
  feed=structuredClone(fixture);
  feed.selected.linked_packet.observed_at='2026-12-04T23:59:59.999999Z';
  feed.selected.conversation={interface:'eth0',start:'2026-12-04T23:59:45.000000Z',end:'2026-12-05T00:00:14.999999Z',truncated:false,records:[
    {id:'25',observed_at:'2026-12-05T00:00:00.000000Z',byte_count:'60',direction:'reverse',tcp_flags:['ACK']},
    {id:'24',observed_at:'2026-12-04T23:59:59.999999Z',byte_count:'60',direction:'reverse',tcp_flags:['ACK']},
    {id:'22',observed_at:'2026-12-04T23:59:59.999998Z',byte_count:'54',direction:'forward',tcp_flags:['SYN']},
  ]};
  await poll();
  await click('ids-toggle');
  const frame=get('ids-frame'),step=get('ids-step'),readCount=requests.length;
  assert.equal(step.value,'1');
  assert.match(frame.textContent,/Linked packet.*Record 23/);
  await click('ids-back');
  assert.match(frame.textContent,/−1 µs.*Record 22/);
  assert.equal(get('ids-back').disabled,true);
  await click('ids-anchor');
  await click('ids-next');
  assert.match(frame.textContent,/0 µs.*Nearby packet.*Record 24.*Destination → source/);
  step.value='3';step.events.input();
  assert.match(frame.textContent,/\+1 µs.*Record 25/);
  assert.equal(get('ids-next').disabled,true);
  assert.equal(requests.length,readCount,'scrubbing uses the validated snapshot only');
  await poll();
  assert.equal(step.value,'3','polling unchanged evidence keeps the selected frame');
  feed.selected.conversation.truncated=true;await poll();
  assert.match(get('ids-position').textContent,/2 \/ 4.*Truncated/);
  assert.deepEqual(timeline.children.map(row=>row.dataset.record),['22','23','24','25']);
  assert.match(text(timeline.children[0]),/2026-12-04 23:59:59\.999998 UTC.*−1 µs/);
  assert.match(text(timeline.children[1]),/0 µs.*Linked packet/);
  assert.match(text(timeline.children[2]),/0 µs/);assert.equal(timeline.children[2].dataset.anchor,undefined);
  assert.match(text(timeline.children[3]),/2026-12-05 00:00:00\.000000 UTC.*\+1 µs/);
  assert.equal(get('fw-conversation-total').textContent,'4');
  assert.equal(get('fw-conversation-forward').textContent,'2');
  assert.equal(get('fw-conversation-reverse').textContent,'2');
  feed.selected.conversation=null;await poll();
  assert.equal(get('ids-replay').hidden,true);
  assert.equal(frame.textContent,'');
  assert.equal(timeline.children.length,0);
  for(const id of ['source','destination','total','forward','reverse'])assert.equal(get('fw-conversation-'+id).textContent,'','unavailable conversation clears visual evidence');
  feed=beforeSequence;await poll();panel.open=true;conversation.open=true;
  feed.selected.linked_packet.run_status='running';
  feed.selected.linked_packet.termination_reason=null;
  await poll();
  panel.open=true;
  conversation.open=true;
  assert.match(get('fw-conversation-coverage').textContent,/recording is still running/);
  feed.selected.linked_packet.run_status='completed';
  feed.selected.linked_packet.termination_reason='source_exhausted';
  feed.selected.context_sha256='e'.repeat(64);
  feed.selected.analysis.context_sha256=feed.selected.context_sha256;
  feed.selected.capture={producer:'tshark',segment:'a'.repeat(32),run_id:'2',interface:'eth0',
    interface_received:12,dropped:2,skipped:1};
  await poll();
  assert.equal(panel.open,true,'finishing the linked capture preserves the disclosure');
  assert.equal(conversation.open,true,'finishing the linked capture preserves the timeline');
  assert.match(text(fields),/TShark.*2 dropped.*Incomplete/);
  assert.match(text(fields),/2 · completed/);
  assert.match(text(fields),/Completed · source exhausted/);
  assert.doesNotMatch(get('fw-conversation-coverage').textContent,/still running/);
  assert.match(get('fw-conversation-coverage').textContent,/reported drops.*skipped 1 metadata row\..*Full capture coverage remains unverified/);
  assert.match(get('fw-conversation-coverage').textContent,/Completed · source exhausted/);
  feed.selected.capture.dropped=0;feed.selected.capture.skipped=3;
  await poll();
  assert.equal(panel.open,true);assert.equal(conversation.open,true);
  assert.match(get('fw-conversation-coverage').textContent,/No drops reported.*skipped 3 metadata rows.*Session counts span recording segments.*Full capture coverage remains unverified/);
  assert.match(text(fields),/0 dropped · 12 received/);
  assert.doesNotMatch(text(fields),/Incomplete · drops reported/);
  feed.selected.capture.skipped=0;
  await poll();
  assert.match(get('fw-conversation-coverage').textContent,/No metadata rows reported skipped/);
  feed.selected.capture.interface_received=null;feed.selected.capture.dropped=null;feed.selected.capture.skipped=null;
  await poll();
  assert.match(get('fw-conversation-coverage').textContent,/Reported drop and received counts are unknown.*Skipped metadata count is unknown.*Full capture coverage remains unverified/);
  feed.selected.capture.segment='b'.repeat(32);
  await poll();
  assert.equal(panel.hidden,true,'a receipt from a different segment is refused');
  delete feed.selected.capture;
  await poll();
  panel.open=true;
  conversation.open=true;
  assert.match(get('fw-conversation-coverage').textContent,/No matched managed recording receipt/);
  feed.selected.conversation=null;
  await poll();
  assert.equal(panel.hidden,false);assert.equal(conversation.hidden,true);
  assert.equal(timeline.children.length,0);
  assert.equal(get('fw-conversation-unavailable').hidden,false);
  feed.selected.conversation=structuredClone(fixture.selected.conversation);
  await poll();conversation.open=true;
  feed.selected.conversation.records=[];
  await poll();
  assert.match(get('fw-conversation-reply').textContent,/Reply unknown/);
  assert.equal(get('fw-conversation-total').textContent,'1');
  assert.equal(get('fw-conversation-forward').textContent,'1');
  assert.equal(get('fw-conversation-reverse').textContent,'0');
  assert.equal(conversation.open,true,'updated rows do not close the disclosure');
  feed.selected.conversation=structuredClone(fixture.selected.conversation);
  feed.selected.conversation.records[0].id=fixture.selected.linked_packet.id;
  await poll();
  assert.equal(conversation.hidden,true,'a duplicate anchor is refused');
  assert.equal(timeline.children.length,0);
  feed.selected.conversation=structuredClone(fixture.selected.conversation);
  await poll();

  feed.selected.linked_packet.id='24';
  await poll();
  assert.equal(panel.hidden,true,'an unrelated record ID is refused');
  assert.equal(fields.children.length,0);
  feed.selected.linked_packet=structuredClone(fixture.selected.linked_packet);
  feed.selected.linked_packet.extra='unexpected data';
  await poll();
  assert.equal(panel.hidden,true,'the packet projection is closed');
  delete feed.selected.linked_packet.extra;
  await poll();
  assert.equal(panel.hidden,false);
  panel.open=true;fail=true;
  await poll();
  assert.equal(get('ids-replay').hidden,true);
  assert.equal(get('ids-ticks').children.length,0);
  assert.equal(step.attrs['aria-valuetext'],'');
  assert.equal(panel.hidden,true,'stale finding data cannot keep the linked packet open');
  assert.equal(panel.open,false);
  assert.equal(conversation.open,false);
  assert.equal(timeline.children.length,0);

  fail=false;feed.selected.linked_packet=null;delete feed.selected.conversation;
  await poll();
  assert.equal(panel.hidden,true);
  assert.equal(get('fw-linked-packet-unavailable').hidden,false);
  assert.equal(posts().length,0,'linked packet review uses the existing read only');
  // Direct handoff uses the existing GET scope and verifies the exact returned anchor.
  feed=structuredClone(fixture);
  const original=structuredClone(feed.selected.linked_packet);
  const receipt={producer:'tshark',segment:'a'.repeat(32),run_id:'2',interface:'eth0',interface_received:12,dropped:0,skipped:0};
  feed.selected.capture=structuredClone(receipt);
  const open=window.MegalodonFindings.openPacketFinding, ref=fixture.items[0].id;
  const savedScope=new URL('http://fixture'+requests.at(-1).path).searchParams;
  const handoffStatus=get('fw-packet-handoff-status');
  assert.equal(open(ref,null,receipt),false);
  assert.equal(open('detector:'+'b'.repeat(32)+':7',original,receipt),false);
  assert.equal(open(ref,original,null),false);
  get('fw-review-filter').value='reviewed';get('fw-review-filter').events.change();
  assert.equal(get('fw-list').querySelectorAll('button').length,0);
  assert.equal(open(ref,original,receipt),true);await settle();
  assert.equal(get('fw-review-filter').value,'all','exact handoff resets the display-only review filter');
  assert.match(handoffStatus.textContent,/Exact packet and finding matched/);
  assert.equal(get('fw-case-title').textContent,fixture.items[0].title);
  assert.equal(document.activeElement,get('fw-case-title'));
  const requested=new URL('http://fixture'+requests.at(-1).path).searchParams;
  for(const field of ['start','end','source','severity']) assert.equal(requested.get(field),savedScope.get(field));
  assert.equal(requested.get('selected'),ref);
  const returned=[];
  window.MegalodonPackets={returnToPacket:(packet,segment)=>{returned.push({packet,segment});return true;}};
  assert.equal(get('fw-return-packet').hidden,false);
  await click('fw-return-packet');
  assert.equal(returned.length,1);
  assert.equal(returned[0].packet.id,original.id);
  assert.equal(returned[0].segment,receipt.segment);
  assert.equal(handoffStatus.textContent,'');
  assert.equal(get('fw-return-packet').hidden,true);
  await click('fw-return-packet');
  assert.equal(returned.length,1,'a cleared handoff cannot return again');
  assert.equal(open(ref,original,receipt),true);await settle();
  // Same finding ID with changed packet metadata cannot establish a different case.
  feed.selected.linked_packet.byte_count='99';await poll();
  assert.match(handoffStatus.textContent,/unavailable.*No other case was selected/);
  assert.equal(panel.hidden,true);assert.equal(fields.children.length,0);
  assert.equal(get('fw-analyze').disabled,true);
  feed.selected.linked_packet=structuredClone(original);delete feed.selected.capture;await poll();
  assert.equal(panel.hidden,true,'missing returned capture provenance refuses handoff');
  feed.selected.capture=structuredClone(receipt);await poll();
  assert.match(handoffStatus.textContent,/Exact packet and finding matched/);
  const missing='detector:'+'a'.repeat(32)+':999';
  assert.equal(open(missing,original,receipt),true);await settle();await poll();
  assert.match(handoffStatus.textContent,/No other case was selected/);
  assert.equal(new URL('http://fixture'+requests.at(-1).path).searchParams.get('selected'),missing);
  assert.equal(get('fw-case-title').textContent,'Choose a finding');
  assert.equal(get('fw-analyze').disabled,true);
  const running={...original,run_status:'running',termination_reason:null};
  feed.selected.linked_packet=structuredClone(running);
  feed.selected.capture={...receipt,interface_received:null,dropped:null,skipped:null};
  assert.equal(open(ref,running,feed.selected.capture),true);await settle();
  assert.match(handoffStatus.textContent,/Exact packet and finding matched/);
  feed.selected.linked_packet=structuredClone(original);feed.selected.capture=structuredClone(receipt);await poll();
  assert.match(handoffStatus.textContent,/Exact packet and finding matched/);
  feed.selected.linked_packet=structuredClone(running);await poll();
  assert.match(handoffStatus.textContent,/unavailable/,'terminal receipt cannot regress to running');
  assert.equal(panel.hidden,true);
  feed.selected.linked_packet=structuredClone(original);
  await get('fw-list').querySelectorAll('button')[0].events.click();await settle();
  assert.equal(handoffStatus.textContent,'','explicit manual selection leaves handoff mode');
  assert.equal(panel.hidden,false);
  get('fw-source').value='sensor';get('fw-scope').events.change();
  const beforeDirty=requests.length;
  assert.equal(open(ref,original,receipt),false,'unsubmitted scope is not silently overwritten');
  assert.equal(requests.length,beforeDirty);
  assert.equal(posts().length,0,'direct review never sends a POST');
  return;
 }
 if(cadence){
  const row=feed.items[0];row.kind='pattern';row.id='pattern:'+'a'.repeat(32);feed.selected.finding=row;
  feed.selected.facts={rule:'REGULAR_INTERVAL',recorded_evidence:{protocol:'TCP',port:443,unique_observations:5,median_interval_us:10000000,interval_spread_us:500000}};
  row.source='zeek-conn';
  row.evidence_refs=feed.selected.evidence_refs=Array.from({length:5},(_,i)=>'b'.repeat(32)+':'+(i+1));
  feed.selected.cadence_connection={destination:'198.51.100.1',programs:{},checked:5};
  await poll();await get('fw-list').children[0].events.click();await settle();
  assert.match(text(get('fw-cadence')),/5 connection starts, typically 10 seconds/);
  assert.match(text(get('fw-cadence')),/0.5 seconds \(5% of the lower median gap\)/);
  assert.match(text(get('fw-cadence')),/not a maliciousness score/);
  assert.match(text(get('fw-cadence')),/missing starts or jitter/);
  const card=get('fw-cadence'),link=feed.selected.cadence_connection;
  assert.match(text(get('fw-investigation-events')),/zeek-conn · medium severity · 5 retained references/);
  link.programs={browser:3,updater:1};await poll();
  assert.match(text(card),/browser .*3 of 5.*updater .*1 of 5.*Program unknown for 1/);
  for(const change of [{programs:{browser:4,updater:2}},{checked:4},{programs:{browser:1,'<img>':1}},{destination:null}]){
    feed.selected.cadence_connection={...link,...change};await poll();
    assert.match(text(card),/Program unknown/);assert.doesNotMatch(text(card),/browser|updater|<img>/);
  }
  feed.selected.cadence_connection=link;
  const refs=feed.selected.evidence_refs;
  feed.selected.evidence_refs=[...refs].reverse();await poll();
  assert.doesNotMatch(text(card),/browser|updater/);
  feed.selected.evidence_refs=refs;await poll();
  assert.match(text(card),/browser/);
  feed.selected.facts.recorded_evidence.protocol='UDP';await poll();
  assert.doesNotMatch(text(card),/browser|updater/);
  feed.selected.facts.recorded_evidence.protocol='TCP';await poll();
  assert.match(text(card),/browser/);
  fail=true;await poll();assert.equal(card.hidden,true);assert.equal(card.children.length,0);
  fail=false;await poll();assert.match(text(card),/browser/);
  feed.selected.facts.recorded_evidence.interval_spread_us=500001;await poll();
  assert.doesNotMatch(text(get('fw-cadence')),/Why this pattern qualified/,'inconsistent facts cannot claim qualification');
  feed.selected.facts.recorded_evidence.interval_spread_us=0;feed.selected.facts.recorded_evidence.unique_observations=4;await poll();assert.doesNotMatch(text(get('fw-cadence')),/Why this pattern qualified/,'four starts cannot claim qualification');
  assert.equal(posts().length,0);console.log('Cadence explanation: measured spread, exact threshold boundary, limits and no actions passed');return;
 }
 if(longText){
  const source='<script> is recorded text. The retained source describes an observation; application ownership remains unknown.\n'+('An exact source sentence with Ω and emoji 🦈 stays available for inspection.\n'.repeat(25)),answers={explanation:'<script> is model data. This selected evidence may have several explanations; it does not establish malicious intent.\n'+('The full exact explanation retains every character Ω 🦈.\n'.repeat(50)),alternative:'Authorized inventory or an ordinary update may create these observations without malicious intent.\n'.repeat(30),missing:'Complete source coverage and application dependencies remain unknown from these retained observations.\n'.repeat(30)};
  feed.items[0].summary=source;feed.selected.analysis={...feed.selected.analysis,...answers,state:'ready',model:'Synthetic model',model_digest:'b'.repeat(64)};await poll();const preview=get('fw-case-summary').textContent;assert.ok(preview.length<=131,'source preview is short enough to lead with the connection');assert.ok(preview.endsWith('…'));assert.ok(source.startsWith(preview.slice(0,-1)),'source excerpt is an exact prefix, never an invented summary');assert.equal(get('fw-source-summary').hidden,false);assert.equal(get('fw-source-summary-full').textContent,source,'full source summary preserves exact Unicode, line breaks and text');assert.ok(get('fw-story').children.length>0);assert.match(text(get('fw-metrics')),/30/);
  const sections=get('fw-ai-result').children;assert.equal(sections.length,3);for(const [index,key]of ['explanation','alternative','missing'].entries()){const section=sections[index],snippet=section.children[1].textContent;assert.ok(snippet.length<=151,'each AI field has a compact independent budget');assert.ok(snippet.endsWith('…'));assert.ok(answers[key].startsWith(snippet.slice(0,-1)));const full=section.children[2].children[1];assert.equal(full.textContent,answers[key],'each complete AI field is retained exactly behind its disclosure');}assert.equal(posts().length,0,'long text rendering performs no actions');
  feed.items[0].summary='A short source summary.';await poll();assert.equal(get('fw-case-summary').textContent,'A short source summary.');assert.equal(get('fw-source-summary').hidden,true,'short complete summaries do not add redundant disclosure');console.log('Long source/model text: compact exact excerpts, full Unicode/newline retention, early connection/metrics and no actions passed');return;
 }
 if(stress){
  get('fw-page-size').value='50';await get('fw-page-size').events.change();await settle();assert.ok(requests.at(-1).path.includes('limit=50'));
  for(const count of [0,1,25,50])for(const mode of ['same','edge']){
   feed=structuredClone(fixture);feed.items=Array.from({length:count},(_,index)=>({...structuredClone(fixture.items[0]),id:'detector:'+'a'.repeat(32)+':'+(100+index),title:'Observation '+index,observed_at:new Date(current-1000-(mode==='same'?0:index<40?index%3:90000+index)).toISOString()}));feed.page={...feed.page,limit:50,returned:count,next_cursor:null};feed.selected=structuredClone(fixture.selected);feed.state=count?'available':'empty';await poll();const buttons=get('fw-timeline').querySelectorAll('button');assert.ok(buttons.length<=6,'bounded group hit areas');assert.equal(buttons.reduce((sum,b)=>sum+Number(b.children[0].textContent),0),count,'all returned records counted exactly once');for(const b of buttons){assert.equal(b.style.left,undefined,'no absolute marker positioning');if(b.disabled)assert.equal(b.style['--fill'],'0%','an empty interval has no invented amplitude');}
   for(const b of buttons){
    const fraction=Number(b.children[0].textContent)/count;
    assert.equal(b.children[2].textContent,fraction.toLocaleString(undefined,{style:'percent',maximumFractionDigits:1}));
   }
   const reachable=new Set();for(const button of buttons.filter(b=>!b.disabled)){await button.events.click();await settle();for(const option of get('fw-observation').children)if(option.value)reachable.add(option.value);const last=get('fw-observation').children.at(-1);if(last?.value){get('fw-observation').value=last.value;await get('fw-observation').events.change();await settle();assert.equal(get('fw-case-title').textContent,feed.items.find(r=>r.id===last.value).title,'every original observation can be selected through the grouped picker');}}
   assert.equal(reachable.size,count,'identical timestamps never hide original records');assert.equal(posts().length,0,'visual exploration never invokes AI or an action');
  }
  feed=structuredClone(fixture);feed.selected.analysis={...feed.selected.analysis,state:'ready',model:'m'.repeat(240),model_digest:'b'.repeat(64),explanation:'<script> untrusted text. '+('A long evidence interpretation sentence. '.repeat(90)),alternative:'An authorized check is possible.',missing:'Application identity is unknown.',citations:['citation-'+('x'.repeat(180))]};await poll();get('fw-list').children[0].events.click();await settle();assert.match(text(get('fw-ai-result')),/<script> untrusted/);assert.match(text(get('fw-ai-result')),/Read full explanation/);const first=get('fw-ai-result').children[0];assert.ok(first.children[1].textContent.length<=151,'long answers have a bounded readout');assert.ok(text(first).includes(feed.selected.analysis.explanation),'full exact model text remains inspectable');assert.match(text(get('fw-model')),/m{200}/);assert.match(text(get('fw-ai-sources')),/citation-/);assert.equal(posts().length,0);console.log('Dense Findings:0/1/25/50 same-time and edge bursts, every-record picker, exact counts, no actions, long untrusted AI text and inspectable sources passed');return;
 }
assert.equal(get('fw-list').children.length,2);assert.equal(get('fw-case-title').textContent,'Port scan threshold');assert.equal(posts().length,0,'selection/GET never calls model or response actions');assert.match(text(get('fw-facts')),/30/);assert.match(get('fw-case-summary').textContent,/<script>/);assert.match(text(get('fw-gaps')),/not complete window coverage/);assert.match(text(get('fw-refs')),/aaaaaaaa/);assert.match(get('fw-basis').textContent,/Recorded fixed severity/);assert.equal(get('fw-preview').disabled,false);const first=get('fw-list').children[0];first.focus();await poll();assert.equal(document.activeElement,first,'unchanged polling retains queue nodes and focus');
 let releaseRead;getGate=new Promise(resolve=>releaseRead=resolve);const pendingPoll=poll();await settle();assert.equal(activeGets,1);get('fw-list').children[1].events.click();get('fw-list').children[0].events.click();get('fw-list').children[1].events.click();await settle();assert.equal(activeGets,1,'latest selection queues behind passive read');assert.equal(maxGets,1,'no second GET competes for backend read lock');getGate=null;releaseRead();await pendingPoll;await settle();assert.equal(get('fw-case-title').textContent,'Unusual volume candidate','latest queued selection wins');assert.equal(maxGets,1);get('fw-list').children[0].events.click();await settle();
 let finishPage;getGate=new Promise(resolve=>finishPage=resolve);const pagePoll=poll();await settle();get('fw-next').events.click();assert.equal(get('fw-next').disabled,true,'pager disables while page intention is queued');get('fw-next').events.click();assert.equal(activeGets,1);getGate=null;finishPage();await pagePoll;await settle();assert.ok(requests.at(-1).path.includes('cursor=next-page'));assert.equal(get('fw-prev').disabled,false);await click('fw-prev');assert.ok(!requests.at(-1).path.includes('cursor='),'one Previous restores first-page history after repeated Next');assert.equal(get('fw-prev').disabled,true);assert.equal(maxGets,1);
 get('fw-list').children[1].events.click();await settle();assert.equal(get('fw-case-title').textContent,'Unusual volume candidate');assert.equal(get('fw-preview').disabled,true);assert.match(get('fw-eligibility').textContent,/Historical-only/);assert.equal(posts().length,0);get('fw-list').children[0].events.click();await settle();
 await click('fw-analyze');assert.equal(body().action,'analyze');assert.doesNotMatch(get('fw-action-status').textContent,/Request accepted|Sending/,'AI status stays out of containment');assert.equal(body().finding_id,fixture.items[0].id);assert.equal(body().context_sha256,'c'.repeat(64));assert.equal(get('fw-cancel').hidden,false);assert.equal(document.activeElement,get('fw-cancel'),'keyboard flow continues at Cancel');await click('fw-cancel');assert.equal(document.activeElement,get('fw-analyze'),'cancel returns to Ask');assert.deepEqual(body(),{action:'cancel'});const feedback=get('fw-feedback').children[1];await feedback.events.click();await settle();assert.deepEqual(body(),{action:'feedback',finding_id:fixture.items[0].id,context_sha256:'c'.repeat(64),choice:'investigate'});
 await click('fw-preview');assert.equal(body().action,'plan_containment');assert.equal(get('fw-apply').disabled,false);let count=posts().length;confirm=false;await click('fw-apply');assert.equal(posts().length,count,'cancel sends no Apply');assert.equal(caution.ip,'1.1.1.1');assert.equal(caution.validate(),true);
 feed.model.settings_sha256='d'.repeat(64);await poll();assert.equal(get('fw-apply').hidden,true,'model settings change invalidates plan');assert.match(get('fw-action-status').textContent,/Request a fresh preview/);await click('fw-preview');feed.selected.context_sha256='d'.repeat(64);feed.selected.analysis.context_sha256='d'.repeat(64);await poll();assert.equal(get('fw-apply').hidden,true,'context changes invalidate plan');await click('fw-preview');current+=61000;feed.generated_at=new Date(current).toISOString();await poll();assert.equal(get('fw-apply').hidden,true,'expired plan cannot confirm');
 await click('fw-preview');confirm=true;postFail=true;await click('fw-apply');assert.match(get('fw-action-status').textContent,/Outcome unconfirmed/);assert.match(text(get('fw-blocks')),/needs review/);const afterLost=posts().length;await poll();assert.equal(posts().length,afterLost,'ambiguous Apply is never replayed');postFail=false;assert.deepEqual(body(),{action:'apply_containment',plan_id:'e'.repeat(32),acknowledge_disruption:true});
 fail=true;count=posts().length;await poll();assert.equal(get('fw-analyze').disabled,true);assert.match(get('fw-status').textContent,/actions paused/);await poll();assert.equal(posts().length,count,'lost responses are not replayed');fail=false;await poll();assert.equal(get('fw-analyze').disabled,false);
 get('fw-source').value='sensor';get('fw-scope').events.change();assert.equal(get('fw-analyze').disabled,true,'draft scope pauses old actions');await get('fw-scope').events.submit({preventDefault(){}});await settle();assert.ok(requests.at(-1).path.includes('source=sensor'),'scope submit changes actual query');
 feed.items=[];feed.page.returned=0;feed.page.next_cursor='next-page';feed.selected=null;feed.state='partial';await poll();assert.equal(get('fw-next').disabled,false,'empty bounded page may still have next cursor');assert.match(get('fw-status').textContent,/partial/);assert.equal(get('fw-analyze').disabled,true);
 feed={...structuredClone(fixture),generated_at:new Date(current).toISOString(),state:'unavailable',items:[],selected:null,page:{...fixture.page,returned:0,next_cursor:null}};feed.defense.active=[{ip:'1.1.1.1',state:'needs_review',verified:false,expires_at:new Date(current+300000).toISOString()}];await poll();assert.equal(get('fw-analyze').disabled,true);assert.equal(get('fw-preview').disabled,true);assert.match(get('fw-status').textContent,/unknown/);assert.equal(get('fw-case-title').textContent,'Choose a finding');let release=get('fw-blocks').querySelectorAll('button')[0];assert.ok(release,'known managed block remains rendered without any selected finding');assert.equal(release.disabled,false,'fresh Defense authority allows early Release without evidence');count=posts().length;fail=true;await poll();assert.equal(release.disabled,true,'offline response cannot authorize Release');await release.events.click();await settle();assert.equal(posts().length,count);fail=false;await poll();assert.equal(release.disabled,false);feed.defense.active[0].verified='invalid';await poll();assert.equal(release.disabled,true,'malformed Defense snapshot pauses Release');feed.defense.active[0].verified=false;await poll();assert.equal(release.disabled,false);current+=16000;await poll();assert.equal(release.disabled,true,'stale generated snapshot cannot authorize Release');feed.generated_at=new Date(current).toISOString();await poll();assert.equal(release.disabled,false);await release.events.click();await settle();assert.deepEqual(body(),{action:'release_containment',ip:'1.1.1.1'});assert.match(text(get('fw-receipt')),/release_containment/);assert.match(text(get('fw-receipt')),/Present: No/);assert.match(text(get('fw-receipt')),/Verified: Yes/);assert.equal(get('fw-blocks').querySelectorAll('button').length,0,'verified release result clears managed block');
 console.log('Findings: source-bound selection, facts, AI/cancel, assessment, paging, confirmation, stale/model/context/expiry guards and no replay passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
