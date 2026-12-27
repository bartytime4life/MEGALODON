const assert=require('node:assert/strict'),vm=require('node:vm');
const [source,data]=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const nodes=new Map();
function node(){
  return {children:[],events:{},value:'',textContent:'',
    append(...items){this.children.push(...items);},
    replaceChildren(...items){this.children=items;},
    setAttribute(){},addEventListener(k,fn){this.events[k]=fn;}};
}
function get(id){if(!nodes.has(id))nodes.set(id,node());return nodes.get(id);}
function contents(n){return n.textContent+' '+n.children.map(contents).join(' ');}
vm.runInNewContext(source,{document:{getElementById:get,createElement:node}});
const file=get('msnap-file'),status=get('msnap-status'),results=get('msnap-results');
const clear=()=>get('msnap-clear').events.click();
function read(report,size=1000){
  file.files=[{size,text:async()=>typeof report==='string'?report:JSON.stringify(report)}];
  return file.events.change();
}
(async()=>{
  data.observed='2020-02-01T00:00:00Z';
  data.checks.defender[1][1]='2020-01-31T00:00:00Z';
  await read(data);
  assert.match(status.textContent,/STALE/);
  assert.match(contents(results),/Restart marker present/);
  assert.match(contents(results),/KB1234567.*FAILED/);
  const newer=structuredClone(data);
  newer.observed=new Date(Date.now()-5000).toISOString().slice(0,19)+'Z';
  newer.checks.system[1][0]='22631.5678';
  await read(newer);
  assert.match(contents(results),/Earlier.*22631.1234/);
  assert.doesNotMatch(contents(results),/VERIFIED/);
  await read({...newer,device:'Desk02'});
  assert.doesNotMatch(contents(results),/Earlier/);
  for(const bad of ['{',JSON.stringify(data).replace('{','{"device":"fake",'),
    {...data,verified:true},{...data,device:'<img>'},{...data,observed:'2999-01-01T00:00:00Z'},
    {...data,checks:{}},{...data,checks:{...data.checks,history:['VERIFIED',null]}},
    {...data,checks:{...data.checks,store:['PASS',[false,Array(129).fill(['Example.Demo_123456789abcd','1.0.0.0'])]]}}]){
    await read(bad);assert.match(status.textContent,/rejected/);assert.equal(results.children.length,0);
  }
  const legacy=structuredClone(data);legacy.schema="megalodon-maintenance-1";
  for(const key of ["memory","apps","devices"])delete legacy.checks[key];
  await read(legacy);assert.match(status.textContent,/STALE/);
  await read(legacy,32769);assert.match(status.textContent,/rejected/);
  await read(data,262145);assert.match(status.textContent,/rejected/);
  await read(data);assert.match(contents(results),/16.0 GiB.*Desktop software.*Present devices.*partial/);
  const full=structuredClone(data);full.schema='megalodon-maintenance-3';
  full.checks.firmware=['PASS',['UEFI']];
  full.checks.hardware=['PASS',[false,[[17179869184,3200]],[[512000000000,17,4]]]];
  await read(full);assert.match(contents(results),/Module total agrees.*SSD.*NVMe/);
  assert.match(contents(results),/0 of 1 registrations match/);
  full.checks.hardware[1][1][0][0]=4096;await read(full);assert.match(contents(results),/Memory totals differ/);
  full.checks.hardware[1][2][0].push('serial');await read(full);assert.match(status.textContent,/rejected/);
  const dup=structuredClone(data);dup.checks.apps[1][1].push(dup.checks.apps[1][1][0]);
  await read(dup);assert.match(status.textContent,/rejected/);
  data.checks.devices[1][1][0][5]="VERIFIED";await read(data);assert.match(status.textContent,/rejected/);
  let finish;
  file.files=[{size:512,text:()=>new Promise(resolve=>{finish=resolve;})}];
  const late=file.events.change();clear();finish(JSON.stringify(data));await late;
  assert.equal(results.children.length,0);
  assert.equal(get('msnap-refresh').disabled,true);
})().catch(e=>{console.error(e);process.exitCode=1;});
