// Render the production Stories controller with one synthetic, local-only reader.
const assert=require('node:assert/strict'), vm=require('node:vm');
const code=require('node:fs').readFileSync(0,'utf8');
const nodes=new Map(), calls=[];
let focused, sync;
class Element {
  constructor(tag='div'){
    this.tagName=tag.toUpperCase();this.children=[];this.events={};
    this.dataset={};this.attrs={};this.hidden=false;this.textContent='';
  }
  append(...items){this.children.push(...items);}
  replaceChildren(...items){this.children=items;}
  setAttribute(key,value){this.attrs[key]=String(value);}
  removeAttribute(key){delete this.attrs[key];}
  addEventListener(key,fn){this.events[key]=fn;}
  contains(){return false;}
  querySelectorAll(){return [];}
  focus(){focused=this.id;}
}
function get(id){
  if(!nodes.has(id))nodes.set(id,new Element());
  return nodes.get(id);
}
const story=id=>get('story-'+id);
const document={hidden:false,getElementById:get,createElement:tag=>new Element(tag),
  createElementNS:(_,tag)=>new Element(tag),addEventListener(){},dispatchEvent(){}};
const end=Date.parse('2026-12-17T12:30:00Z')/1000, start=end-167*3600-1800;
const flow=i=>({at:start+i*3600+30,ref:'b'.repeat(32)+':'+(i+1),
  first:new Date((start+i*3600+30)*1000).toISOString().replace('Z','000+00:00'),
  src:'192.0.2.1',dst:'198.51.100.1',protocol:'TCP',port:443,source:'zeek-conn',
  interface:'sample',producer:null,country:null,service:null});
let snapshot={schema:'megalodon-stories-v1',start,end,flows:[0,23,24,167].map(flow),
  group:null,gaps:[],names:[],changes:[]};
const hour=story('hour'), windows=story('windows'), inputs=story('inputs');
hour.value='167';
const deck=vm.runInNewContext(code+"\nstoryDeck;",{document,AbortController,Date:class extends Date{static now(){return end*1000;}},
  MutationObserver:class{constructor(fn){sync=fn;}observe(){}},CustomEvent:class{},
  setTimeout(){},clearTimeout(){},fetch:async path=>{
    calls.push(path);return {ok:true,text:async()=>JSON.stringify(snapshot)};
  }});
const settle=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  await settle();
  const labels=()=>windows.children.map(b=>b.children[2].textContent);
  assert.deepEqual(labels(),['2','1','—','—','—','—','1']);
  windows.children[0].events.click();
  assert.equal(hour.value,'23');
  assert.deepEqual(labels(),['2','Later','Later','Later','Later','Later','Later']);
  assert.equal(windows.children[1].children[1].children.length,0);
  assert.equal(inputs.children[0].children[0].textContent,'2');
  for(const card of story('grid').children)nodes.set(card.id,card);
  inputs.children[0].events.click();assert.equal(focused,'story-routes');
  story('latest').events.click();assert.equal(hour.value,'167');
  assert.equal(inputs.children[0].children[0].textContent,'4');
  assert.deepEqual(calls,['/api/intelligence?view=stories']);
  snapshot={...snapshot,flows:[]};
  await story('refresh').events.click();
  assert.equal(windows.hidden,true);
  assert.equal(story('grid').children[0].id,'story-incidents');
  assert.equal(inputs.children[0].children[0].textContent,'None returned');
  deck.incidents([['2026-12-16',95],['2026-12-17',5]]);
  const reports=story('grid').children[0];
  assert.equal(reports.children[1].textContent,'95 reports','omit partial UTC day');
  const columns=reports.children[3].children;
  assert.deepEqual(columns.map(c=>c.children[0].textContent),['—','—','—','—','—','95']);
  assert.equal(columns[0].children[1].attrs.class,'no-row');
  deck.incidents(null);
  assert.equal(story('grid').children[0].children[1].textContent,'No source loaded');
  snapshot=null;
  await story('refresh').events.click();
  assert.equal(story('scope').hidden,true);
  assert.equal(windows.children[0].children.length,0);
  get('workspace-intel').hidden=true;sync();
  assert.equal(story('grid').children.length,0);
})().catch(e=>{console.error(e);process.exitCode=1;});
