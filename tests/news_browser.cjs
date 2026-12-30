// Run against the exact intelligence closure, with no network or local files.
const assert=require('node:assert/strict'), vm=require('node:vm');
const code=require('node:fs').readFileSync(0,'utf8');
const nodes=new Map(), calls=[], events=[];
function node(tagName,text='',className=''){
  return {tagName,text,className,value:'',handlers:{},children:[],
    addEventListener(name,fn){this.handlers[name]=fn;},
    append(...items){this.children.push(...items);},replaceChildren(){this.children=[];},
    get textContent(){return this.text+' '+this.children.map(c=>c.textContent).join(' ');},
    set textContent(s){this.text=s;this.children=[];}};
}
function el(id){if(!nodes.has(id))nodes.set(id,node('DETAILS'));return nodes.get(id);}
const panel=el('ki-news'),ui=key=>el('ki-news-'+key);
const id='CVE-2026-1000', token='a'.repeat(32), generation='b'.repeat(32);
const item={id,day:'2026-12-01',publisher:'CISA',title:'Demo headline',products:['demo'],vendors:['Sample'],url:'file:///not-used'};
const source=(publisher,count)=>({publisher,notice:publisher+' notice',licence:'https://licence.example/',terms:'https://terms.example/',
  fetched:count?123:0,failed:false,skipped:0,count});
const headline={id:'ncsc:'+'c'.repeat(16),source:'ncsc',publisher:'NCSC UK',day:'2026-12-02',title:'Active exploitation of demo',
  url:'https://www.ncsc.gov.uk/news/demo',cves:[id,'CVE-2026-2000']};
const headlines={rows:[headline],sources:{ncsc:source('NCSC UK',1),certeu:source('CERT-EU',0)}};
const state={schema:'megalodon-news-v1',token,generation,hours:0,busy:false,failed:false,clock_error:false,
             retry_in:0,attempt:123,fetched:123,total:1,rows:[item],edition:'v1',fresh_ids:[id],headlines};
let get=async()=>state;
async function request(url, body, key){
  calls.push([url,body,key]);
  if(!body){assert.equal(url,'/api/knowledge?view=news');return get();}
  assert.equal(url,'/api/knowledge');assert.equal(key,token);
  if(body.action==='news-match')return {generation,matches:[id],epss:{date:item.day,model:'v1',attribution:'FIRST',scores:{[id]:0},gaps:[]}};
}
const timers=new Map();
let serial=0,visibility;
function hide(hidden){context.document.hidden=hidden;visibility();}
const context={document:{hidden:false,dispatchEvent:e=>events.push(e),addEventListener(k,f){if(k==='visibilitychange')visibility=f;}},CustomEvent:class {constructor(type,init){Object.assign(this,init,{type});}},
  el,node,request,link:(text,url)=>{assert.ok([ 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve='+id,
    headline.url,'https://cert.europa.eu/publications/security-advisories/2026-030/','https://licence.example/','https://terms.example/'].includes(url),url);return node('A',text);},
  clearTimeout(id){timers.delete(id);},setTimeout(fn,ms){timers.set(++serial,{fn,ms});return serial;}};
const flush=()=>new Promise(resolve=>setImmediate(resolve));
async function toggle(open){panel.open=open;panel.handlers.toggle();await flush();}
(async()=>{
  vm.runInNewContext(code,context);
  assert.equal(calls.length,0);
  await toggle(true);
  assert.equal(calls.length,1);assert.equal(ui('check').disabled,false);
  assert.match(ui('rows').textContent,/PC impact unknown.*Demo headline/);
  assert.equal(events.at(-1).detail.rows[0].packages[0],'demo');
  assert.match(ui('feeds').textContent,/NCSC UK.*CVE-2026-1000 · in KEV.*CVE-2026-2000.*Active exploitation of demo.*Read at NCSC UK/);
  assert.equal(ui('feeds').children[1].className,'ki-lead');
  assert.match(ui('feeds-scope').textContent,/Showing 1 of 1\. NCSC UK 1 saved · CERT-EU not checked/);
  assert.match(ui('credits').textContent,/NCSC UK notice.*Licence.*Terms/);
  assert.match(ui('count').textContent,/1 KEV · 1 headlines/);
  ui('match').handlers.click();await flush();
  assert.equal(calls.at(-1)[1].generation,generation);
  assert.match(ui('rows').textContent,/Package lead.*EPSS 0.00%/);
  ui('filter').value='none';ui('filter').handlers.input();
  assert.match(ui('result').textContent,/Showing 0 of 1/);
  assert.match(ui('feeds-scope').textContent,/Showing 0 of 1/);
  ui('filter').value='CVE-2026-2000';ui('filter').handlers.input();
  assert.match(ui('feeds-scope').textContent,/Showing 1 of 1/);
  ui('filter').value='Demo';ui('filter').handlers.input();
  assert.match(ui('result').textContent,/Showing 1 of 1/);
  ui('filter').value='';ui('filter').handlers.input();
  // A KEV failure leaves the generation alone while a publisher feed updates: the list must still repaint.
  const later={...headline,id:'certeu:'+'d'.repeat(16),source:'certeu',publisher:'CERT-EU',day:'2026-12-03',
    title:'Newer advisory',url:'https://cert.europa.eu/publications/security-advisories/2026-030/',cves:[]};
  get=async()=>({...state,failed:true,headlines:{rows:[later,headline],sources:{ncsc:source('NCSC UK',1),certeu:source('CERT-EU',1)}}});
  ui('check').handlers.click();await flush();
  assert.equal(calls.at(-2)[1].action,'news-check');
  assert.match(ui('feeds').textContent,/Newer advisory/);
  assert.match(ui('feeds-scope').textContent,/CERT-EU 1 saved/);
  get=async()=>state;
  await toggle(false);
  const before=calls.length;
  get=async()=>({...state,busy:true});
  hide(true);await toggle(true);
  assert.equal(calls.length,before,'opening while hidden waits for visibility');
  hide(false);await flush();
  assert.equal(calls.length,before+1);
  assert.deepEqual([...timers.values()].map(t=>t.ms),[1800]);
  const stale=[...timers.values()][0];
  hide(true);assert.equal(timers.size,0);
  stale.fn();assert.equal(calls.length,before+1);
  let reply;get=()=>new Promise(resolve=>{reply=resolve;});
  hide(false);hide(true);reply({...state,busy:true});await flush();
  assert.equal(timers.size,0,'late hidden result cannot restart the timer');
  get=async()=>({...state,hours:24});
  hide(false);await flush();
  assert.deepEqual([...timers.values()].map(t=>t.ms),[60000]);
  await toggle(false);assert.equal(timers.size,0);
  let finish; get=()=>new Promise(resolve=>{finish=resolve;});
  await toggle(true);assert.equal(ui('check').disabled,true);await toggle(false);
  get=async()=>({...state,headlines:null});
  await toggle(true);
  assert.match(ui('feeds-scope').textContent,/unavailable/);assert.match(ui('rows').textContent,/Demo headline/);
  await toggle(false);
  for(const bad of [{...headline,url:'https://untrusted.invalid/news'},{...headline,source:'certeu'},{...headline,cves:['CVE-1']}]){
    get=async()=>({...state,headlines:{...headlines,rows:[bad]}});
    await toggle(true);
    assert.match(ui('status').textContent,/unavailable/);assert.equal(ui('feeds').children.length,0);
    await toggle(false);
  }
  get=async()=>({...state,rows:[{...item,day:'2026-02-30'}]});
  await toggle(true);finish(state);await flush();
  assert.equal(ui('match').disabled,true);
  assert.match(ui('status').textContent,/unavailable/);
  assert.doesNotMatch(ui('rows').textContent,/Demo headline/);
})().catch(error=>{console.error(error);process.exitCode=1;});
