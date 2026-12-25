const assert=require('node:assert/strict'),vm=require('node:vm');let input='';process.stdin.on('data',x=>input+=x);process.stdin.on('end',async()=>{
 const {code,page,real}=JSON.parse(input),clone=v=>JSON.parse(JSON.stringify(v));
 function element(tag=''){
  const n={tag,textContent:'',children:[],dataset:{},open:false,hidden:false,disabled:false,value:'',className:'',attributes:{},listeners:{},focused:0,
   append(...x){this.children.push(...x);},replaceChildren(...x){this.children=x;},focus(){this.focused+=1;},scrollIntoView(){},
   setAttribute(k,v){this.attributes[k]=v;},removeAttribute(k){delete this.attributes[k];},getAttribute(k){return this.attributes[k]??null;},
   addEventListener(k,f){(this.listeners[k]??=[]).push(f);},fire(k,e={}){for(const f of this.listeners[k]??[])f({preventDefault(){},...e});},
   querySelector(t){return this.children.find(c=>c.tag===t)??null;}};
  Object.defineProperty(n,'innerHTML',{set(){throw Error('unsafe HTML sink')}});return n;}
 const text=n=>n.textContent+' '+n.children.map(text).join(' ');
 const all=(n,tag)=>[...(n.tag===tag?[n]:[]),...n.children.flatMap(c=>all(c,tag))];
 const ids=Object.fromEntries(['findings-workbench','lookup-form','lookup-value','lookup-go','lookup-back','lookup-status','lookup-result','lookup-title','lookup-from-address','lookup-from-cve','ki-usn-exact','ki-usn-cve-coverage'].map(i=>[i,element(i)]));
 ids['findings-workbench'].setAttribute('data-findings-owned','true');
 const asked=[],rooms=[];let answer=v=>({ok:true,status:200,text:async()=>JSON.stringify({...clone(page),value:v})});
 const documentEvents={};
 const context={document:{createElement:element,getElementById:i=>ids[i]??null,addEventListener:(k,f)=>{documentEvents[k]=f;}},
  setTimeout,clearTimeout,AbortController,encodeURIComponent,navigateWorkspace:r=>rooms.push(r),
  fetch:async(url,options)=>{assert.equal(options.method,'GET');assert.equal(options.headers['X-Megalodon-Check'],'1');assert.equal(options.credentials,'same-origin');
   const value=decodeURIComponent(url.replace('/api/lookup?q=',''));asked.push(value);return answer(value);}};
 vm.runInNewContext(code,context);
 const settle=()=>new Promise(r=>setTimeout(r,5));
 assert.deepEqual(asked,[],'nothing is looked up until the owner asks');

 // The renderer: what was found first and open, the rest closed, each with its state.
 assert.equal(context.validLookup(page),true);assert.equal(context.validLookup(real),true,JSON.stringify(real).slice(0,900));
 const panel=element('div'),next=[];assert.equal(context.renderLookup(panel,page,v=>next.push(v)),true);
 const cards=all(panel,'details');assert.equal(cards.length,6);assert.equal(cards[0].dataset.state,'found');
 assert.deepEqual(cards.map(c=>c.open),[true,false,false,false,false,false]);
 const body=text(panel);
 assert.match(body,/Incidents and responses · 14 records/);assert.match(body,/2 more are not shown/);
 assert.match(body,/HIGH · Incident abc/);assert.match(body,/To look: +megalodon timeline show abc/);
 assert.match(body,/Recorded traffic · Could not be read\./);assert.match(body,/No record of it in what could be read\./);assert.match(body,/Nothing is kept here\./);
 assert.match(body,/Root keeps its own\. Run in a terminal: +sudo megalodon lookup/);assert.match(body,/Not looked through/);
 all(panel,'button')[0].fire('click');assert.deepEqual(next,['/usr/sbin/nginx']);

 // Typed, followed, and back.
 const input_=ids['lookup-value'],status=ids['lookup-status'],result=ids['lookup-result'],back=ids['lookup-back'];
 ids['lookup-form'].fire('submit');await settle();assert.deepEqual(asked,[]);assert.match(status.textContent,/first\.$/);
 input_.value=' 203.0.113.7 ';ids['lookup-form'].fire('submit');await settle();
 assert.deepEqual(asked,['203.0.113.7']);assert.match(status.textContent,/^Read 2026-12-25 12:00:00 UTC\. Nothing was sent anywhere\.$/);
 assert.equal(result.querySelector('h3').focused,1);back.hidden=true;
 all(result,'button')[0].fire('click');await settle();assert.equal(asked.at(-1),'/usr/sbin/nginx');assert.equal(back.hidden,false);
 back.fire('click');await settle();assert.equal(asked.at(-1),'203.0.113.7');assert.equal(back.hidden,true);assert.equal(input_.value,'203.0.113.7');

 // Refusals and failures say what happened and leave no old answer on the page.
 for(const [reply,said] of [[{ok:false,status:422,body:{error:'look up one address, not a network'}},/^Look up one address, not a network\.$/],
   [{ok:false,status:403,body:{error:'x'}},/local HUD/],[{ok:true,status:200,body:{...page,action_authority:'block'}},/could not be read/],[{ok:true,status:200,body:null},/could not be read/]]){
  answer=()=>({ok:reply.ok,status:reply.status,text:async()=>JSON.stringify(reply.body)});
  input_.value='x';ids['lookup-form'].fire('submit');await settle();assert.match(status.textContent,said);assert.equal(result.children.length,0);
  assert.equal(result.getAttribute('aria-busy'),null);}
 const before=asked.length;input_.value='é'.repeat(100);ids['lookup-form'].fire('submit');await settle();assert.equal(asked.length,before);assert.match(status.textContent,/too long/);

 // A slow first answer never replaces a later one.
 let release;answer=v=>v==='slow'?new Promise(r=>{release=()=>r({ok:true,status:200,text:async()=>JSON.stringify({...clone(page),value:'slow'})});}):{ok:true,status:200,text:async()=>JSON.stringify({...clone(page),value:v})};
 input_.value='slow';ids['lookup-form'].fire('submit');input_.value='fast';ids['lookup-form'].fire('submit');await settle();release();await settle();
 assert.match(text(result),/fast · address/);assert.equal(input_.value,'fast');

 // Hand-over from the address and the CVE view: only on a click there.
 const count=asked.length;documentEvents['megalodon:endpoint-selected']({detail:'198.51.100.9'});await settle();assert.equal(asked.length,count);
 ids['lookup-from-address'].fire('click');await settle();assert.equal(asked.at(-1),'198.51.100.9');assert.deepEqual(rooms,['analysis']);
 documentEvents['megalodon:endpoint-selected']({detail:null});assert.equal(ids['lookup-from-address'].disabled,true);
 ids['ki-usn-exact'].value='';ids['lookup-from-cve'].fire('click');await settle();assert.match(ids['ki-usn-cve-coverage'].textContent,/Choose one CVE/);
 ids['ki-usn-exact'].value='CVE-2024-3094';ids['lookup-from-cve'].fire('click');await settle();assert.equal(asked.at(-1),'CVE-2024-3094');

 const hostile=clone(page);hostile.places[0].rows[0].title='<img src=x onerror=alert(1)>';
 assert.equal(context.renderLookup(panel,hostile,()=>{}),true);assert.match(text(panel),/<img src=x/);
 const mutate=f=>{const v=clone(page);f(v);return v;};
 for(const bad of [null,[],{...page,schema:'x'},{...page,extra:1},{...page,kind:'constructor'},{...page,kind_text:'CVE'},{...page,places:[]},
  mutate(v=>{v.places[0].key='toString';}),mutate(v=>{v.places[0].title='All clear';}),mutate(v=>{v.places[1].state='safe';}),mutate(v=>{v.places[1].state='found';}),
  mutate(v=>{v.places[0].state='nothing';}),mutate(v=>{v.places[0].total=1;}),mutate(v=>{v.places[1]=v.places[0];}),mutate(v=>{v.places[0].rows[0].severity='SEVERE';}),
  mutate(v=>{v.places[0].rows[0].at='yesterday';}),mutate(v=>{v.places[0].rows[0].title='a\u0007';}),mutate(v=>{v.places[0].rows.push(v.places[0].rows[0]);}),
  mutate(v=>{v.places[0].rows[0].links=Array(7).fill(v.places[0].rows[0].links[0]);}),mutate(v=>{v.elsewhere={text:'x'};}),mutate(v=>{delete v.not_searched;})]){
  assert.equal(context.validLookup(bad),false,JSON.stringify(bad)?.slice(0,300));assert.equal(context.renderLookup(panel,bad,()=>{}),false);}
 // A page without the owned workbench (another room's preview, a test) starts nothing.
 ids['findings-workbench'].setAttribute('data-findings-owned','false');const other={...ids['lookup-form'].listeners};vm.runInNewContext(code,{...context});
 assert.equal(ids['lookup-form'].listeners.submit.length,other.submit.length);
});
