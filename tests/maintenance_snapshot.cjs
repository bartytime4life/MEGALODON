const assert=require('node:assert/strict'),vm=require('node:vm');
const [source,data]=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const nodes=new Map();
function node(){
  return {dataset:{},children:[],events:{},value:'',textContent:'',
    append(...items){this.children.push(...items);},
    replaceChildren(...items){this.children=items;},
    setAttribute(){},addEventListener(k,fn){this.events[k]=fn;}};
}
function get(id){if(!nodes.has(id))nodes.set(id,node());return nodes.get(id);}
function contents(n){return n.textContent+' '+n.children.map(contents).join(' ');}
let now=Date.now();
vm.runInNewContext(source,{Date:class extends Date{static now(){return now;}},document:{getElementById:get,createElement:node}});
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
  const history=results.children.find(n=>contents(n).includes('Update history'));
  assert.doesNotMatch(contents(results),/KB1234567/);
  history.open=true;history.events.toggle();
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
  const fixture=structuredClone(data);
  const clock='2026-12-27T18:00:00Z';
  fixture.observed=clock;
  fixture.checks.system[1]=['26200.10248','Professional','AMD64','3.14.0'];
  fixture.checks.history[1]=[1,[['2026-12-15T02:03:04','KB5135566','INSTALL','SUCCEEDED']]];
  fixture.checks.board[1]=['Gigabyte Technology Co., Ltd.','X870E AORUS ELITE WIFI7','1.1','NOT_COMPARED'];
  fixture.checks.bios[1]=['F10'];
  const ref={schema:'megalodon-board-reference-1',manufacturer:fixture.checks.board[1][0],
    model:fixture.checks.board[1][1],revision:'1.1',reference:'Guide-2',published:'2026-12-07T00:00:00Z',retrieved:clock};
  const picker=get('msnap-board-file'),target=get('msnap-board-result');
  async function compare(value,size=500){
    picker.files=[{size,text:async()=>typeof value==='string'?value:JSON.stringify(value)}];
    await picker.events.change();
  }
  now=Date.parse(clock);
  await read(fixture);
  assert.match(contents(results),/Build and history agree/);
  assert.match(contents(results),/Revision in scope.*Published F13/);
  assert.doesNotMatch(contents(results),/VERIFIED|UPDATE_AVAILABLE|CURRENT_CONFIRMED/);
  await compare(ref);assert.match(contents(target),/Exact text match only/);
  await compare({...ref,revision:'1.0'});assert.match(contents(target),/Mismatch/);
  await compare({...ref,retrieved:'2026-11-10T00:00:00Z',published:'2026-11-09T00:00:00Z'});
  assert.match(contents(target),/Stale/);
  for(const x of [{...ref,revision:'Rev 1.xx'},{...ref,reference:'<b>'},{...ref,model:'Unknown'},
    {...ref,published:'2027-12-16T00:00:00Z'},{...ref,url:'untrusted'},JSON.stringify(ref).replace('{','{"model":"x",')]){
    await compare(x);assert.match(contents(target),/rejected/);
  }
  await compare(ref,2049);assert.match(contents(target),/rejected/);
  const first=results.children[0];
  get('msnap-refresh').events.click();assert.equal(first,results.children[0]);
  now+=86400001;get('msnap-refresh').events.click();
  assert.match(contents(results),/Stale evidence/);now=Date.parse(clock);
  fixture.checks.history[1][1][0][0]='2026-12-01T02:03:04';
  await read(fixture);assert.match(contents(results),/History date needs review/);
  assert.doesNotMatch(contents(results),/Build and history agree/);
  fixture.checks.history[1][1][0][0]='2026-12-15T02:03:04';
  fixture.checks.history[1][1][0][2]='UNINSTALL';
  await read(fixture);assert.doesNotMatch(contents(results),/Build and history agree/);
  assert.equal(target.children.length,0);
  fixture.checks.history[1][1][0][2]='INSTALL';
  fixture.checks.history[1][1].push(fixture.checks.history[1][1][0]);fixture.checks.history[1][0]++;
  await read(fixture);assert.match(contents(results),/Multiple history entries/);
  fixture.checks.system[1][0]='26100.10248';
  fixture.checks.board[1][2]='1.2';
  await read(fixture);assert.match(contents(results),/Scope unresolved/);
  assert.doesNotMatch(contents(results),/Published F13/);
  fixture.checks.system[1][1]='Enterprise';fixture.checks.system[1][0]='26100.12345';
  fixture.checks.board[1]=['ASUSTeK COMPUTER INC.','ProArt X870E-CREATOR WIFI','Rev 1.xx','AMBIGUOUS'];
  await read(fixture);assert.match(contents(results),/Review build.*Revision required/);
  await compare(ref);assert.match(contents(target),/unresolved/);
  let resolveRef;
  picker.files=[{size:500,text:()=>new Promise(resolve=>{resolveRef=resolve;})}];
  const pending=picker.events.change();clear();resolveRef(JSON.stringify(ref));await pending;
  assert.equal(target.children.length,0);assert.equal(picker.disabled,true);
  now+=31*86400000;
  await read({...fixture,observed:new Date(now).toISOString().slice(0,19)+'Z'});
  assert.match(contents(results),/Stale evidence/);assert.doesNotMatch(contents(results),/Published F13/);
  now=Date.now();
  const dup=structuredClone(data);dup.checks.apps[1][1].push(dup.checks.apps[1][1][0]);
  await read(dup);assert.match(status.textContent,/rejected/);
  data.checks.devices[1][1][0][5]="VERIFIED";await read(data);assert.match(status.textContent,/rejected/);
  let finish;
  file.files=[{size:512,text:()=>new Promise(resolve=>{finish=resolve;})}];
  const late=file.events.change();clear();finish(JSON.stringify(data));await late;
  assert.equal(results.children.length,0);
  assert.equal(get('msnap-refresh').disabled,true);
})().catch(e=>{console.error(e);process.exitCode=1;});
