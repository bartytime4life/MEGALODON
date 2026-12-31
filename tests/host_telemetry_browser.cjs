const assert = require('node:assert/strict');
const vm = require('node:vm');
let input='';process.stdin.on('data',chunk=>input+=chunk);
process.stdin.on('end',async()=>{
  const {code, fixture}=JSON.parse(input), nodes=new Map(), listeners={}, timers=new Map();let seq=0, requests=[], payload=fixture, failure=false, oversized=false, hold=null;
  function element(tag='') {return {tag,textContent:'',children:[],attributes:{},dataset:{},events:{},value:'',hidden:false,disabled:false,
    replaceChild(next,old){const i=this.children.indexOf(old);assert.ok(i>=0);this.children[i]=next;},
    getAttribute(k){return this.attributes[k];},setAttribute(k,v){this.attributes[k]=v;},append(...items){this.children.push(...items);},replaceChildren(...items){this.children=items;},
    addEventListener(name,fn){this.events[name]=fn;}};}
  const get=id=>{if(!nodes.has(id))nodes.set(id,element());return nodes.get(id);};
  const details=element('details');
  details.open=false;
  get('pc-cpu-chart').closest=selector=>selector==='details.ops-resource-detail'?details:null;
  const document={hidden:false,getElementById:get,createElement:element,createElementNS:(_ns,tag)=>element(tag),addEventListener:(name,fn)=>listeners[name]=fn};
  const current=new Date('2026-09-30T18:04:19.460Z').getTime();
  let parses=0, clockSetups=0;
  class TimeFormat extends Intl.DateTimeFormat {
    constructor(...args){super(...args);clockSetups++;}
  }
  class Clock extends Date {
    toLocaleTimeString(...args){clockSetups++;return super.toLocaleTimeString(...args);}
    static now(){return current;}
    static parse(value){parses++;return super.parse(value);}
  }
  const context={localHudLaunch:{},document,Date:Clock,Intl:{NumberFormat:Intl.NumberFormat,DateTimeFormat:TimeFormat},TextEncoder,TextDecoder,AbortController,
    setTimeout(fn,ms){const id=++seq;timers.set(id,{fn,ms});return id;},clearTimeout(id){timers.delete(id);},
    fetch:async(path,opts)=>{requests.push({path,opts});if(hold)await hold;if(failure)throw Error('offline');return {ok:true,headers:{get:()=>oversized?'3000000':null},text:async()=>JSON.stringify(payload)};}};
  const settled=()=>new Promise(resolve=>setImmediate(resolve));
  const poll=async()=>{const next=[...timers.entries()].find(([,v])=>v.ms===2000);assert.ok(next,'poll scheduled');timers.delete(next[0]);await next[1].fn();await settled();};
  const status=()=>get('pc-status').textContent;
  const history=id=>get('pc-'+id+'-history').textContent;
  // The ordinary dashboard has no sampler. It must not retry a permanent mode mismatch.
  vm.runInNewContext(code,{...context, localPcCountersAvailable:false,
    fetch:async path=>{requests.push({path});return {ok:false,status:403};}});
  await settled();
  assert.equal(requests.length,0,'no Live PC reads without a collector');
  assert.equal(timers.size,0);
  assert.equal(listeners.visibilitychange,undefined);
  assert.equal(details.events.toggle,undefined);
  assert.equal(status(),'Unavailable');
  assert.match(get('pc-freshness').textContent,/local HUD/);
  assert.doesNotMatch(get('pc-freshness').textContent,/retry|waiting/i);
  assert.equal(get('pc-pause').disabled,true);
  assert.equal(get('ops-speed-unit').disabled,true);
  assert.equal(get('pc-suite-cpu').textContent,'—');
  assert.equal(get('ops-cpu-meter').attributes['aria-valuetext'],'Unavailable');
  assert.match(get('pc-network-history').textContent,/unavailable/i);
  nodes.clear();
  get('pc-cpu-chart').closest=selector=>selector==='details.ops-resource-detail'?details:null;
  vm.runInNewContext(code,{...context, localPcCountersAvailable:true});await settled();
  assert.equal(get('pc-cpu-chart').children.length,0,'no hidden CPU plot at startup');
  assert.equal(clockSetups,1,'share one local clock formatter across labels per reading');
  assert.ok(get('pc-freshness').textContent.includes(new Date(fixture.observed_at).toLocaleTimeString(
    undefined,{hour:'2-digit',minute:'2-digit',second:'2-digit'})));
  assert.match(get('pc-memory-window').textContent,/resident memory over 2 s/);
  assert.equal(parses,fixture.history.length+1,'parse each timestamp once');
  assert.equal(status(),'Live');assert.equal(requests[0].path,'/api/host-telemetry');assert.equal(get('ops-download').textContent,'10.13 Mbps');assert.equal(get('ops-upload').textContent,'0.46 Mbps');assert.match(get('ops-interface-label').textContent,/enp11s0.*includes LAN/);get('ops-speed-unit').value='bytes';get('ops-speed-unit').events.change();assert.equal(get('ops-download').textContent,'1.2 MiB/s');assert.equal(requests.length,1,'unit changes reuse the same measured sample');get('ops-speed-unit').value='mbps';get('ops-speed-unit').events.change();assert.equal(requests[0].opts.headers['X-Megalodon-Check'],'1');
  assert.match(get('pc-network-detail').textContent,/since the previous observation:/);
  assert.doesNotMatch(get('pc-network-detail').textContent,/cumulative/);
  assert.equal(get('pc-interface').value,'enp11s0','first non-loopback selected');assert.equal(get('pc-suite-cpu').textContent,'0%','measured zero remains zero');
  assert.match(get('pc-network-chart').children[0].textContent,/Collecting/,'only one valid rate does not fabricate a trend');
  assert.match(history('network'),/Download 1\/2 · Upload 1\/2/);
  assert.match(history('network'),/No adjacent readings/);
  assert.equal(history('cpu'),'','closed CPU panel does no coverage work');
  assert.match(get('pc-process-coverage').textContent,/Visible process counters read/);
  assert.doesNotMatch(get('pc-process-coverage').textContent,/observation complete/);
  assert.equal(get('pc-apps-body').children.length,9);assert.equal(get('pc-apps-body').children[0].children[0].textContent,'MEGALODON');
  // Reuse intact rows, but never skip freshness, name or I/O coverage changes.
  const firstRows=[...get('pc-apps-body').children];
  assert.match(get('pc-top-cpu').textContent,/^0% .*MEGALODON/);
  assert.equal(get('pc-disk-coverage').textContent,'1 of 1');
  await poll();
  firstRows.forEach((row,i)=>assert.equal(get('pc-apps-body').children[i],row));
  // Preserve unchanged socket text and list items without skipping later readings.
  const peer=get('pc-peers').children[0], tcp=get('pc-tcp');
  let writes=0, counter=tcp.textContent;
  Object.defineProperty(tcp,'textContent',{get:()=>counter,set:v=>{writes++;counter=v;}});
  await poll();
  assert.equal(get('pc-peers').children[0],peer);
  assert.equal(writes,0);
  payload={...fixture,sockets:{...fixture.sockets,tcp:0,remote_peers:[{address:'::1',connections:3}]},notes:['Partial view']};
  await poll();
  assert.equal(writes,1);
  assert.equal(counter,'0');
  assert.equal(peer.textContent,'::1 · 3 connections');
  const note=get('pc-notes').children[0];
  await poll();
  assert.equal(get('pc-notes').children[0],note);
  assert.equal(writes,1);
  payload.notes=['Changed'];
  payload.sockets.tcp=null;
  await poll();
  assert.equal(note.textContent,'Changed');
  assert.equal(counter,'—');
  payload=fixture;
  await poll();
  assert.equal(get('pc-notes').children.length,0);
  assert.equal(peer.textContent,'127.0.0.1 · 1 connections');
  assert.equal(counter,'245');
  const apps=fixture.apps.map(app=>({...app}));
  apps[1]={...apps[1],process_count:2,cpu_percent:3,rss_bytes:2048,read_bps:null,io_status:'unavailable'};
  payload={...fixture,apps};await poll();
  assert.equal(get('pc-apps-body').children[0],firstRows[0]);
  assert.notEqual(get('pc-apps-body').children[1],firstRows[1]);
  assert.match(get('pc-top-cpu').textContent,/^3% .*tshark/);
  assert.match(get('pc-top-ram').textContent,/^2 KiB .*tshark/);
  assert.equal(get('pc-disk-coverage').textContent,'1 of 2');
  assert.match(get('pc-process-coverage').textContent,/tshark × 2.*before assuming a duplicate/);
  apps[1].cpu_percent=0;await poll();
  assert.match(get('pc-top-cpu').textContent,/2 apps tied/);
  payload={...fixture,apps:[]};await poll();
  assert.equal(get('pc-top-cpu').textContent,'—');
  assert.equal(get('pc-disk-coverage').textContent,'—');
  assert.equal(get('pc-apps-body').children.length,1);
  assert.doesNotMatch(get('pc-process-coverage').textContent,/Multiple processes/);
  payload={...fixture,apps:[{...apps[1],cpu_percent:null,rss_bytes:null}]};await poll();
  assert.equal(get('pc-top-cpu').textContent,'—');
  assert.equal(get('pc-top-ram').textContent,'—');
  assert.equal(get('pc-disk-coverage').textContent,'0 of 1');
  // A second measured interval yields distinct receive/send paths and a unit-bearing accessible label.
  payload=JSON.parse(JSON.stringify(fixture));payload.history[0].interfaces=payload.history[1].interfaces;await poll();
  const chart=get('pc-network-chart').children.find(n=>n.tag==='svg');assert.equal(chart.tag,'svg');assert.match(chart.attributes['aria-label'],/bytes per second/);assert.equal(chart.children.filter(n=>n.tag==='path').length,2);
  assert.equal(get('pc-cpu-chart').children.length,0,'closed panel still defers CPU work');
  const beforeToggle=requests.length;
  details.open=true;details.events.toggle();
  assert.equal(requests.length,beforeToggle,'opening the panel uses retained history');
  assert.match(history('cpu'),/Suite 2\/2 · Whole PC 2\/2/,'zero CPU values count as readings');
  assert.match(history('network'),/Download 2\/2 · Upload 2\/2/);
  assert.equal(get('pc-network-history').dataset.warning,'false');
  const cpu=get('pc-cpu-chart').children.find(n=>n.tag==='svg');
  assert.deepEqual(cpu.children.filter(n=>n.tag==='path').map(n=>n.attributes.d),
    ['M5.00 80.10 L355.00 80.10 ','M5.00 85.00 L355.00 85.00 ']);
  assert.deepEqual(chart.children.filter(n=>n.tag==='path').map(n=>n.attributes.d),
    ['M5.00 20.00 L595.00 20.00 ','M5.00 80.00 L595.00 80.00 ']);
  get('ops-speed-unit').value='bytes';get('ops-speed-unit').events.change();
  assert.equal(get('pc-network-chart').children[1],chart,'speed unit does not redraw fixed byte scale');
  assert.equal(get('pc-cpu-chart').children[1],cpu);
  assert.match(get('pc-cpu-chart').children.find(n=>n.tag==='svg').attributes['aria-label'],/100 percent/);
  assert.equal(get('pc-cpu-chart').children.find(n=>n.tag==='svg').children.filter(n=>n.tag==='path').length,2);
  await poll();
  assert.equal(get('pc-network-chart').children[1],chart);
  assert.equal(get('pc-cpu-chart').children[1],cpu);
  payload.network.interfaces[1].rx_drops=3;
  payload.history[0].interfaces.find(x=>x.name==='enp11s0').rx_bps=900;
  await poll();
  assert.match(get('pc-quality').textContent,/drops recorded/);
  assert.notEqual(get('pc-network-chart').children[1],chart,'same timestamps can have revised values');
  assert.equal(get('pc-cpu-chart').children[1],cpu);
  payload.network.interfaces[1].rx_drops=null;
  await poll();
  assert.match(get('pc-quality').textContent,/incomplete/);
  details.open=false;details.events.toggle();
  payload.history[0].observed_at='2026-09-30T18:03:49.460Z';await poll();
  assert.equal(get('pc-cpu-chart').children[1],cpu,'closed chart is not rebuilt');
  details.open=true;details.events.toggle();
  assert.notEqual(get('pc-cpu-chart').children[1],cpu,'open shows latest accepted history');
  for(const id of ['pc-network-chart','pc-cpu-chart']) {
    const sparse=get(id).children.find(n=>n.tag==='svg');
    assert.equal(sparse.children.filter(n=>n.tag==='circle').length,4,'isolated readings remain visible');
    assert.ok(sparse.children.filter(n=>n.tag==='path').every(n=>!n.attributes.d.includes('L')),'coverage gaps remain unconnected');
    assert.match(get(id).children[0].textContent,/Dots are isolated readings/);
  }
  for(const id of ['cpu','network']){
    assert.match(history(id),/1 gap over 6 s/);
    assert.match(history(id),/No adjacent readings/);
    assert.equal(get('pc-'+id+'-history').dataset.warning,'true');
  }
  // An absent counter is distinct from a timed gap. Do not conflate the two.
  payload.history[0]={...payload.history[0],observed_at:'2026-09-30T18:04:13.460Z',
    interfaces:[{name:'enp11s0',rx_bps:0,tx_bps:null},{name:'lo',rx_bps:null,tx_bps:0}],suite_cpu_percent:null};
  await poll();
  assert.match(history('network'),/Download 2\/2 · Upload 1\/2/);
  assert.match(history('cpu'),/Suite 1\/2 · Whole PC 2\/2/);
  assert.doesNotMatch(history('network'),/gap over|No adjacent readings/);
  const beforeSwitch=requests.length;
  get('pc-interface').value='lo';get('pc-interface').events.change();assert.match(get('pc-network-chart').children.find(n=>n.tag==='svg').attributes['aria-label'],/^lo receive/);
  assert.match(history('network'),/Download 1\/2 · Upload 2\/2/);
  assert.equal(requests.length,beforeSwitch);
  // Pausing prevents polls and labels retained values, then resumes without a second poll chain.
  get('pc-pause').events.click();assert.equal(status(),'Paused');assert.match(get('ops-interface-label').textContent,/paused snapshot/);assert.equal(get('pc-pause').attributes['aria-pressed'],'true');assert.equal([...timers.values()].filter(t=>t.ms===2000).length,0);
  get('pc-interface').value='enp11s0';get('pc-interface').events.change();
  assert.match(get('ops-interface-label').textContent,/enp11s0.*paused snapshot/);
  assert.notEqual(get('pc-rx').textContent,'—','a paused valid snapshot remains available');
  get('pc-pause').events.click();await settled();assert.equal(status(),'Live');assert.equal([...timers.values()].filter(t=>t.ms===2000).length,1);
  document.hidden=true;listeners.visibilitychange();assert.equal(status(),'Hidden tab');assert.equal([...timers.values()].filter(t=>t.ms===2000).length,0);
  document.hidden=false;listeners.visibilitychange();await settled();assert.equal(status(),'Live');
  failure=true;await poll();assert.equal(status(),'Unavailable');assert.equal(get('pc-suite-cpu').textContent,'—');assert.equal(get('ops-download').textContent,'—');assert.equal(get('ops-upload').textContent,'—');assert.equal(get('pc-cpu-arc').attributes['stroke-dasharray'],'0 100');
  get('pc-interface').value='enp11s0';get('pc-interface').events.change();assert.equal(status(),'Unavailable','changing interface cannot revive failed readings');assert.equal(get('pc-rx').textContent,'—');
  get('ops-speed-unit').value='mbps';get('ops-speed-unit').events.change();
  assert.equal(get('ops-download').textContent,'—','unit change cannot revive failed readings');
  assert.equal(get('pc-top-cpu').textContent,'—');
  assert.equal(get('pc-disk-coverage').textContent,'—');
  failure=false;await poll();
  assert.equal(get('pc-apps-body').children.length,9,'rebuild identical data after a failed read');
  assert.equal(get('pc-disk-coverage').textContent,'1 of 1');
  oversized=true;await poll();assert.equal(status(),'Unavailable');oversized=false;
  payload={...payload,status:'partial',coverage:{processes:'partial'}};await poll();assert.equal(status(),'Partial readings');assert.match(get('pc-process-coverage').textContent,/Partial process visibility/);
  payload={...payload,status:'warming',suite:{...payload.suite,cpu_percent:null},network:{...payload.network,interfaces:payload.network.interfaces.map(i=>({...i,rx_bps:null,tx_bps:null}))}};await poll();assert.equal(status(),'Warming up');assert.equal(get('pc-suite-cpu').textContent,'—');assert.equal(get('pc-rx').textContent,'—');
  payload={...fixture,status:'ready',observed_at:'2026-09-30T18:03:19.460Z',history:[]};await poll();assert.equal(status(),'Stale');assert.match(get('pc-quality').textContent,/unavailable/);assert.equal(get('pc-top-ram').textContent,'—');assert.equal(get('pc-suite-memory').textContent,'—');
  assert.match(get('pc-memory-window').textContent,/unavailable/);
  assert.match(get('pc-memory-peak').textContent,/unavailable/);
  const staleRow=get('pc-apps-body').children[0], stalePeer=get('pc-peers').children[0];
  await poll();
  assert.equal(get('pc-apps-body').children[0],staleRow,'stale poll reused the blank table');
  assert.equal(get('pc-peers').children[0],stalePeer,'stale poll reused the blank peer list');
  assert.match(history('cpu'),/No retained samples/);
  assert.match(history('network'),/No retained samples/);
  get('pc-pause').events.click();
  const pausedRequests=requests.length;
  get('pc-interface').value='lo';get('pc-interface').events.change();
  assert.equal(get('pc-rx').textContent,'—','paused adapter switch cannot revive stale counters');
  assert.equal(get('ops-download').textContent,'—');
  assert.equal(requests.length,pausedRequests);
  get('pc-pause').events.click();await settled();assert.equal(status(),'Stale');
  payload={...payload,status:'unavailable',observed_at:null};await poll();assert.equal(status(),'Unavailable');
  payload={...fixture,system:{...fixture.system,cpu_percent:'oops'}};await poll();assert.equal(status(),'Unavailable','invalid value rejected');
  for(const invalid of ['badZ',fixture.history[1].observed_at,'2026-09-30T18:04:21.460Z']){
    payload={...fixture,history:[{...fixture.history[0],observed_at:invalid},fixture.history[1]]};
    await poll();assert.equal(status(),'Unavailable','reject invalid or unordered times');
  }
  const end=Date.parse(fixture.observed_at);
  const full=Array.from({length:300},(_,i)=>({...fixture.history[1],observed_at:new Date(end-2000*(299-i)).toISOString()}));
  payload={...fixture,history:[{...full[0],suite_rss_bytes:null},{...full[1],suite_rss_bytes:1048576},full[299]]};
  await poll();
  assert.match(get('pc-memory-peak').textContent,/1 MiB.*2\/3.*gaps over 6 s: 1/);
  payload={...fixture,history:full};
  parses=0;clockSetups=0;await poll();
  assert.equal(clockSetups,1,'format chart endpoints and freshness with one setup');
  assert.equal(status(),'Live');
  assert.match(history('network'),/Download 300\/300 · Upload 300\/300/);
  assert.equal(parses,301,'both charts reuse the same validated timeline');
  const prior=get('pc-network-chart').children[1];
  get('ops-speed-unit').value='bytes';get('ops-speed-unit').events.change();
  assert.equal(parses,301);
  assert.equal(get('pc-network-chart').children[1],prior);
  payload={...fixture,history:[...full,full.at(-1)]};
  await poll();assert.equal(status(),'Unavailable','overlong histories are rejected');
  // A pending response cannot overwrite pause or hidden-tab status.
  payload=fixture;let release;hold=new Promise(resolve=>release=resolve);const next=[...timers.entries()].find(([,v])=>v.ms===2000);timers.delete(next[0]);const pending=next[1].fn();get('pc-pause').events.click();release();await pending;await settled();assert.equal(status(),'Paused');
  console.log('host telemetry UI behavior passed');
}).on('error',error=>{console.error(error);process.exitCode=1;});
process.on('unhandledRejection',error=>{console.error(error);process.exitCode=1;});
