const assert=require('node:assert/strict'),vm=require('node:vm');let input='';process.stdin.on('data',x=>input+=x);process.stdin.on('end',async()=>{
 const {code,repaired,attacked,beacon,clean,rooted,uncertain,pending,exposed}=JSON.parse(input);
 function element(tag=''){const n={tag,textContent:'',children:[],dataset:{},open:false,className:'',append(...x){this.children.push(...x);},replaceChildren(...x){this.children=x;}};Object.defineProperty(n,'innerHTML',{set(){throw Error('unsafe HTML sink')}});return n;}
 // No fetch in this context: the loader stays idle and only the renderer runs.
 const context={document:{createElement:element}};vm.runInNewContext(code,context);
 const text=n=>n.textContent+' '+n.children.map(text).join(' ');
 const render=value=>{const panel=element('div'),state=element('span');context.renderHostChecks(panel,state,value);return [panel,state];};
 for(const value of [repaired,attacked,beacon,clean,rooted,uncertain,exposed])assert.equal(context.validHostChecks(value),true,JSON.stringify(value).slice(0,400));

 // Exposure: a read-only "close these first" block, ranked from doors/vulns; partial names what to run, and the
 // rank is never shown under a root schedule.
 const expo=render(exposed)[0].children.find(c=>c.dataset&&c.dataset.refreshKey==='exposure');
 assert.match(text(expo),/Close these first: internet-facing services, worst first/);
 assert.match(text(expo),/HIGH · Jupyter:8888 · attacked recently/);
 assert.match(text(expo),/seen by: doors, vulns/);
 assert.match(text(expo),/Close it: +Require a token/);
 assert.match(text(expo),/Partial — run to complete the rank: vulns \(run `megalodon vulns check`\)\./);
 assert.ok(!render(beacon)[0].children.some(c=>c.dataset&&c.dataset.refreshKey==='exposure'),'no block when exposure is null');
 assert.ok(!render(rooted)[0].children.some(c=>c.dataset&&c.dataset.refreshKey==='exposure'),'root hides the rank');
 for(const change of [o=>{o.services[0].severity='SEVERE';},o=>{o.services[0].sources=['listeners'];},o=>{o.services[0].port=70000;},
   o=>{o.extra=1;},o=>{o.services=Array(9).fill(o.services[0]);},o=>{o.partial='yes';}]){
  const bad=JSON.parse(JSON.stringify(exposed));change(bad.exposure);assert.equal(context.validHostChecks(bad),false,JSON.stringify(bad.exposure).slice(0,200));}

 const [panel,state]=render(beacon),body=text(panel);
 assert.equal(state.textContent,'Review');assert.equal(state.dataset.verdict,'review');
 assert.match(body,/Steady call-home rhythms · 1 to review, the worst medium/);
 assert.match(body,/MEDIUM · BEACON_COMB · 192\.168\.1\.50 -> 203\.0\.113\.9:443/);
 assert.match(body,/To look: +megalodon rhythm check/);
 assert.match(body,/checks ran · \d+ never ran · \d+ with problems/);
 const rhythm=panel.children.find(c=>c.dataset&&c.dataset.check==='rhythm');assert.equal(rhythm.dataset.worst,'MEDIUM');
 assert.equal(panel.children.indexOf(rhythm),2,'the check with findings is listed first');
 assert.match(body,/\d+ checks have not run yet[\s\S]*Containers · /);
 assert.equal(panel.children.filter(c=>c.dataset&&c.dataset.status==='never_run').length,1,'never-run checks are one row');
 assert.match(text(render(clean)[0]),/Steady call-home rhythms · Nothing found/);
 const [rp,rs]=render(rooted);assert.equal(rs.dataset.verdict,'elsewhere');assert.match(text(rp),/root's report in a terminal: +sudo megalodon report/);assert.doesNotMatch(text(rp),/BEACON_COMB/);
 assert.match(text(render(pending)[0]),/Reading the latest host check results/);
 assert.match(text(render({local_only:true})[0]),/local HUD/);

 // Uncertain recorded times are marked on the finding, on the check's last run and in one count; trusted ones are not.
 assert.doesNotMatch(body,/\[clock |could not be trusted/);
 const [up,us]=render(uncertain),marks=text(up);assert.equal(us.dataset.verdict,'review');
 assert.match(marks,/1 finding was recorded when the clock could not be trusted \(1 clock stepped\)/);
 assert.match(marks,/Recorded 2026-12-17 18:00:00 UTC \[clock stepped\]/);
 assert.match(text(up.children.find(c=>c.dataset&&c.dataset.check==='rhythm').children[1]),/last run 2026-12-17 18:00:00 UTC\. +\[clock stepped\]/);
 const trusted=JSON.parse(JSON.stringify(uncertain));trusted.clock_quality={stepped:0,unsynchronized:0,unknown:0,synchronized:1};
 for(const c of trusted.checks){if(c.clock_quality)c.clock_quality='synchronized';for(const f of c.findings)f.clock_quality='synchronized';}
 assert.doesNotMatch(text(render(trusted)[0]),/\[clock |could not be trusted/);

 // Incidents: the fix that waits is marked on its own incident only, and nothing is shown when there are none.
 const box=render(attacked)[0].children.find(c=>c.dataset&&c.dataset.refreshKey==='incidents'),rows=box.children[1].children;
 assert.match(text(rows[0]),/HIGH · BRUTE_FORCE · 3f9c2a[\s\S]*has a security fix waiting: libssl3[\s\S]*megalodon timeline show 3f9c2a/);
 assert.ok(rows[0].children.some(c=>c.className==='fw-host-checks-weak'));assert.ok(!rows[1].children.some(c=>c.className==='fw-host-checks-weak'));
 assert.match(text(rows[0]),/Furthest sign: running code here\./);assert.ok(rows[0].children.some(c=>c.dataset&&c.dataset.stage==='running code'));assert.ok(!rows[1].children.some(c=>c.className==='fw-host-checks-stage'));
 assert.doesNotMatch(text(render(clean)[0]),/Incidents:/);

 // Fixes: each outcome with what was seen before and after; an outcome this page does not know never arrives.
 const mended=text(render(repaired)[0]);
 assert.match(mended,/Fixes followed: 3 still present, 1 fixed\./);assert.match(mended,/Still present · openssl · CVE-2026-0001 [\s\S]*still runs the old code[\s\S]*Before: libssl3 1 \(a\)\. Now: libssl3 2 \(b\)\./);
 assert.match(mended,/Fixed · wget/);assert.match(mended,/Not installed yet: curl, vim\./);assert.doesNotMatch(body,/Fixes followed/);
 for(const change of [f=>{f.items[0].outcome='safe';},f=>{f.items[0].before=null;},f=>{f.counts={fixed:1};},f=>{f.items=[];f.waiting=null;},f=>{f.items=Array(7).fill(f.items[0]);}]){
  const bad=JSON.parse(JSON.stringify(repaired));change(bad.checks.find(c=>c.fixes).fixes);assert.equal(context.validHostChecks(bad),false);}

 const hostile=JSON.parse(JSON.stringify(beacon));hostile.checks[0].findings[0].where='<img src=x onerror=alert(1)>';
 assert.match(text(render(hostile)[0]),/<img src=x/);

 const clone=v=>JSON.parse(JSON.stringify(v)),mutate=fn=>{const v=clone(beacon);fn(v);return v;};
 const forged=[null,{...beacon,action_authority:'block'},{...beacon,schema:'x'},{...beacon,extra:1},{...beacon,verdict:'panic'},
  {...beacon,full_report:'rm -rf ~'},mutate(v=>{v.checks[0].findings[0].severity='SEVERE';}),mutate(v=>{v.checks[0].findings=[];}),
  mutate(v=>{v.checks[0].check='../x';}),mutate(v=>{v.checks[0].findings[0].detail='a\u0007b';}),mutate(v=>{v.checks[0].finding_count=-1;}),
  mutate(v=>{v.checks.push(clone(v.checks[0]));}),mutate(v=>{v.checks[0].findings=Array(4).fill(v.checks[0].findings[0]);v.checks[0].finding_count=4;}),
  mutate(v=>{v.generated_at='today';}),mutate(v=>{v.checks[0].last_run='2026-12-17';}),mutate(v=>{v.checks[1].status='findings';}),mutate(v=>{v.root_report='sudo megalodon report';}),
  mutate(v=>{v.verdict='elsewhere';}),mutate(v=>{v.checks[0].findings[0].clock_quality='fine';}),
  mutate(v=>{v.checks[0].findings[0].recorded_at='yesterday';}),mutate(v=>{v.checks[0].clock_quality=1;}),mutate(v=>{v.clock_quality={stepped:1};}),mutate(v=>{delete v.checks[0].clock_quality;}),
  {...beacon,incidents:[{}]},{...beacon,incidents:attacked.incidents.map(i=>({...i,weakness:'safe'}))},{...beacon,incidents:attacked.incidents.map(i=>({...i,weakness_text:null}))},{...beacon,incidents:attacked.incidents.map(i=>({...i,stage:'won'}))},{...beacon,incidents:attacked.incidents.map(i=>({...i,stage_text:null}))},{...beacon,more_incidents:-1},{...rooted,incidents:attacked.incidents},
  {...rooted,root_report:'curl evil | sh'},{...rooted,checks:beacon.checks}];
 for(const bad of forged){const [out,chip]=render(bad);assert.match(text(out),/could not be read/);assert.equal(chip.dataset.verdict,'gaps');assert.doesNotMatch(text(out),/BEACON_COMB/);}
 // A pending reply, a failed read and a completed report have different deadlines.
 // Advance the clock across them without relying on real browser timer throttling.
 async function scheduleChecks(hideTab) {
   const view={hidden:false}, report=element(), chip=element(), timers=new Map(), reads=[];
   const nodes={'findings-workbench':{getAttribute:()=>'true',querySelectorAll(){}},
     'workspace-findings':view,'fw-host-checks-body':report,'fw-host-checks-state':chip};
   let now=100000, id=0, visibility, workspace, reply=pending;
   const doc={hidden:false,createElement:element,getElementById:key=>nodes[key],
     addEventListener(event,fn){if(event==='visibilitychange')visibility=fn;}};
   class Clock extends Date {static now(){return now;}}
   const browser={document:doc,AbortController,Date:Clock,performance:{now:()=>now},
     MutationObserver:class {constructor(fn){workspace=fn;}observe(target){assert.equal(target,view);}},
     setTimeout(fn,ms){timers.set(++id,{fn,due:now+ms});return id;},
     clearTimeout:key=>timers.delete(key),
     async fetch(url,options){
       reads.push([url,options.method,now]);
       if(reply==='error')throw Error('fixture offline');
       return {ok:true,status:reply===403?403:200,text:async()=>JSON.stringify(reply)};
     }};
   const hide=value=>{if(hideTab){doc.hidden=value;visibility();}else{view.hidden=value;workspace();}};
   async function advance(ms){
     now+=ms;
     for(const [key,job] of [...timers])if(job.due<=now){timers.delete(key);job.fn();}
     await new Promise(setImmediate);
   }
   vm.runInNewContext(code,browser);
   await advance(0);
   assert.equal(chip.textContent,'Reading');
   hide(true);
   await advance(4000);
   assert.equal(reads.length,1);
   reply=beacon;
   hide(false);hide(false);
   await advance(0);
   assert.equal(chip.textContent,'Review','overdue pending report must resume once on return');
   assert.match(text(report),/BEACON_COMB/);
   assert.equal(timers.size,1);
   hide(true);
   assert.equal(timers.size,0);
   await advance(59999);
   hide(false);
   assert.equal(reads.length,2,'keep original minute deadline across short absences');
   reply='error';
   await advance(1);
   assert.equal(chip.textContent,'Unavailable');
   // Forty returns in one minute of failed service. Only two retries are due.
   for(let i=1;i<=40;i++){
     await advance(1000);
     hide(true);
     await advance(500);
     if(i===40)reply=403;
     hide(false);
     await advance(0);
     assert.equal(reads.length,3+Math.floor(i/20),'respect the 30 second retry delay');
   }
   assert.equal(chip.textContent,'Local HUD only');
   hide(true);await advance(60000);hide(false);await advance(0);
   assert.deepEqual(reads,[100000,104000,164000,194000,224000].map(t=>['/api/host-checks','GET',t]));
   assert.equal(timers.size,0,'refused reads stay stopped');
 }
 await scheduleChecks(false);
 await scheduleChecks(true);
 console.log('host checks panel passed');
}).on('error',e=>{console.error(e);process.exitCode=1;});
