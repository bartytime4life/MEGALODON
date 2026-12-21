// Execute the real overview and polling loop together, with a synthetic clock
// and a recording canvas. No page, model, network or native capture is started.
const assert=require('node:assert/strict'),vm=require('node:vm');
let input='';
process.stdin.on('data',chunk=>input+=chunk);
process.stdin.on('end',async()=>{
 const {code,fixture,overview}=JSON.parse(input);
 const nodes=new Map(),timers=new Map(),frames=new Map(),requests=[],dots=[],curves=[];
 let seq=0,payload=structuredClone(fixture),failure=true,oversized=false,mediaChanged;
 let now=Date.parse(fixture.generated_at);
 const ctx=()=>new Proxy({
   createLinearGradient(){return {addColorStop(){}}},createRadialGradient(){return {addColorStop(){}}},
   createImageData(n){return {data:new Uint8ClampedArray(4*n*n)}},
   arc(x,y,r){if(r===2.45||r===1.55||r>=8&&r<=21)dots.push({x,y,r,alpha:this.globalAlpha})},
   quadraticCurveTo(...points){curves.push(points)}
 },{get:(o,k)=>o[k]??(()=>{})});
 function element(){return {
   children:[],dataset:{},attributes:{},events:{},style:{setProperty(){}},textContent:'',hidden:false,
   firstElementChild:{replaceChildren(){}},firstChild:{},value:'',clientWidth:0,clientHeight:0,
   setAttribute(k,v){this.attributes[k]=v},addEventListener(k,v){this.events[k]=v},
   append(...v){this.children.push(...v)},replaceChildren(...v){this.children=v},
   focus(){},setPointerCapture(){},getContext:ctx,querySelector:get,querySelectorAll:s=>s==='[data-hz]'?buttons:[]
 }}
 function get(k){if(!nodes.has(k))nodes.set(k,element());return nodes.get(k);}
 const button=k=>get('[data-hz="'+k+'"]');
 const buttons=['links','world','wide','motion','plus','minus','center','why','back','proof','unknownLimit'].map(k=>{
   const b=button(k);b.dataset.hz=k;return b;
 });
 const stage=get('.hz-stage'),camera=get('#live-globe-camera'),earth=get('.hz-earth');
 stage.clientWidth=930;stage.clientHeight=420;camera.value='follow';
 const media={matches:false,addEventListener:(_,fn)=>mediaChanged=fn};
 const window={devicePixelRatio:3,matchMedia:()=>media,
   setTimeout(fn,ms){const id=++seq;timers.set(id,{fn,ms});return id},clearTimeout:id=>timers.delete(id),
   requestAnimationFrame(fn){const id=++seq;frames.set(id,fn);return id},cancelAnimationFrame:id=>frames.delete(id),
   megalodonSupportConfiguration:{refresh(){},open(){get('configured').textContent='open'}}};
 class Clock extends Date{static now(){return now}}
 const maps=[];
 const context={...window,window,localHudLaunch:{},Date:Clock,performance:{now:()=>now},
   TextEncoder,TextDecoder,Uint8Array,AbortController,
   document:{hidden:false,getElementById:get,createElement:element,createElementNS:element,
     addEventListener(){},querySelector:()=>null,querySelectorAll:()=>[]},
   globeMask:()=>null,createImageBitmap:()=>{throw Error('unexpected decode')},
   fetch:async(path,options)=>{
     if(path==='/assets/black-marble-2016.jpg'){
       maps.push({...options});
       return {ok:false};
     }
     requests.push({path,options});return {ok:!failure,
     headers:{get:()=>oversized?'262145':null},text:async()=>JSON.stringify(payload)}}};
 const settle=()=>new Promise(resolve=>setImmediate(resolve)),click=id=>get(id).events.click();
 const flush=()=>{dots.length=0;curves.length=0;const queue=[...frames.values()];frames.clear();for(const fn of queue)fn(now)};
 const poll=async()=>{const list=[...timers].filter(([,v])=>v.ms===2000);
   assert.equal(list.length,1,'one live poll');const [id,v]=list[0];timers.delete(id);await v.fn();await settle();flush()};
 const count=()=>get('[data-hv="count"]').textContent;
 const particles=()=>dots.filter(d=>d.r===2.45);
 vm.runInNewContext(overview+'\n'+code,context);
 assert.equal(maps.length,0,'no map request before first frame');
 await settle();flush();assert.match(get('live-coverage').textContent,/could not be loaded/);
 assert.match(get('live-background-status').textContent,/Monitoring status unavailable/);
 assert.match(get('live-geography-status').textContent,/unavailable/);
 failure=false;await click('live-globe-retry');await settle();flush();
 const math=vm.runInNewContext('LiveGlobeMath',context);
 const hz=vm.runInNewContext('horizonDesk',context);
 const advice={title:'Check coverage',target:'#coverage',answers:{why:'Reason',proof:'Local values',unknown:'Missing values'}};
 hz.guide(advice,null,'Recent');
 for(const [key,answer] of [['why','Reason'],['proof','Local values'],['unknownLimit','Missing values']]){
   button(key).events.click();assert.equal(get('[data-hv="description"]').textContent,answer);
 }
 hz.guide({...advice,answers:null},null,'Paused');assert.equal(get('.hz-answers').hidden,true);
 assert.equal(requests.length,2);assert.equal(requests[0].path,'/api/live-connections');
 assert.equal(requests[0].options.headers['X-Megalodon-Check'],'1');
 assert.match(get('live-coverage').textContent,/observed in this capture session/);
 assert.match(get('live-coverage').textContent,/Cache evictions: 0/);
 assert.match(get('live-precision').textContent,/accuracy radius unknown/);
 assert.match(get('live-anchor').textContent,/Kansas/);
 const ends=get('live-connection-rows').children[0].children[0].children;
 assert.match(ends[0].textContent,/Internet exit anchor/);assert.match(ends[0].textContent,/not this address/);
 assert.match(ends[1].textContent,/approximate/);
 assert.equal(earth.width,1860,'pixel ratio capped at two');assert.equal(count(),'1');
 assert.equal(curves.length,1);assert.equal(particles().length,1);
 payload.connections[0].b_to_a={packets:2,bytes:100,last_seen:fixture.generated_at};
 await poll();assert.equal(particles().length,2,'bidirectional flows keep both directions');
 const row=payload.connections[0];
 [row.a,row.b]=[row.b,row.a];[row.a_to_b,row.b_to_a]=[row.b_to_a,row.a_to_b];
 now+=7500;payload.generated_at=new Date(now).toISOString();row.a_to_b.last_seen=payload.generated_at;
 await poll();assert.equal(particles().length,2);
 now+=7501;payload.generated_at=new Date(now).toISOString();await poll();
 assert.equal(particles().length,1,'only the recent direction remains');
 now=Date.parse(fixture.generated_at);
 for(const change of [p=>p.capture.state='stopped',p=>p.connections[0].state='closed',p=>p.connections[0].active=false,
   p=>p.connections[0].b.location=null,p=>p.connections[0].a_to_b.last_seen='2026-09-30T20:09:30Z']){
   payload=structuredClone(fixture);change(payload);await poll();assert.equal(curves.length,0);assert.equal(particles().length,0)
 }
 payload=structuredClone(fixture);await poll();
 button('motion').events.click();flush();assert.equal(frames.size,0);assert.equal(particles().length,0);
 const expiry=[...timers].find(([,v])=>v.ms===8001);assert.ok(expiry);
 now+=8001;timers.delete(expiry[0]);expiry[1].fn();flush();
 assert.equal(count(),'—');assert.equal(curves.length,0);assert.match(get('live-globe-status').textContent,/Stale/);
 now=Date.parse(fixture.generated_at);button('motion').events.click();await poll();
 media.matches=true;mediaChanged();flush();assert.equal(frames.size,0);assert.equal(particles().length,0);
 assert.match(get('#live-motion-status').textContent,/Reduced motion/);
 media.matches=false;mediaChanged();flush();
 const drag=(x,y,pointerType='mouse',button=0)=>{
   earth.events.pointerdown({pointerId:1,clientX:100,clientY:100,pointerType,button});
   earth.events.pointermove({pointerId:1,clientX:x,clientY:y,pointerType,buttons:1});
   earth.events.pointerup();flush();
 };
 drag(102,101);drag(101,165,'touch');drag(147,100,'mouse',1);assert.equal(camera.value,'follow');
 assert.equal(earth.events.wheel,undefined);drag(170,100);assert.equal(camera.value,'manual');
 camera.value='world';camera.events.change();flush();assert.equal(camera.value,'world');
 button('plus').events.click();flush();assert.equal(camera.value,'manual');
 button('links').events.click();flush();assert.equal(earth.tabIndex,-1);
 if(fixture.connections[0].protocol==='TCP'){
   const pin=()=>get('.hz-pins').children.find(e=>e.dataset.place!=='home');
   const list=()=>get('.hz-rows').children[0];
   const details=()=>get('live-connection-rows').children[0].children[0].children;
   const value=k=>get('[data-hv="'+k+'"]').textContent;
   assert.match(pin().title,/TCP 443 · Service unknown/);
   for(const name of ['ChatGPT','GitHub']){
     payload.connections[0].service_hint=name;await poll();
     assert.equal(pin().children[0].children[1].textContent,name);
     assert.equal(list().attributes['aria-label'],pin().title);
     assert.ok(pin().title.includes(name+' 1'));
     assert.equal(details()[2].textContent,'TLS hint · '+name);
     assert.equal(value('coverage'),'1 of 1 labeled');
     assert.equal(value('leaders'),name+' 1');
     list().onclick();assert.ok(value('description').includes(name+' 1'));
     assert.equal(get('.hz-primary').attributes.href,'#live-connection-table');
   }
   payload.connections[0].service_hint='<b>GitHub</b>';await poll();
   assert.equal(details().length,2);assert.equal(value('coverage'),'0 of 1 labeled');
   assert.match(value('description'),/No recognized TLS/);
   assert.doesNotMatch(pin().title+list().title+value('leaders'),/GitHub/);
   payload.connections[0].service_hint='Claude';await poll();
   hz.clearMap();flush();
   assert.equal(get('.hz-services').hidden,true);assert.equal(value('leaders')+value('services'),'');
   assert.equal(get('.hz-pins').children.length,0);
   payload=structuredClone(fixture);await poll();
 }
 button('world').events.click();button('center').events.click();flush();assert.equal(camera.value,'follow');
 get('.hz-rows').children[0].onclick();assert.equal(get('[data-hv="title"]').textContent,'London');
 stage.clientWidth=350;stage.clientHeight=380;button('wide').events.click();flush();assert.equal(earth.width,700);
 failure=true;await poll();assert.equal(count(),'—');assert.equal(get('live-active-count').textContent,'—');
 failure=false;oversized=true;await poll();assert.match(get('live-globe-status').textContent,/unavailable/);oversized=false;
 payload=structuredClone(fixture);payload.totals.evicted=12;payload.totals.truncated=true;
 await poll();assert.equal(get('live-active-count').textContent,'1');
 assert.match(get('live-coverage').textContent,/Cache evictions: 12/);assert.match(get('live-coverage').textContent,/Partial coverage/);
 for(const mutate of [p=>p.totals.evicted=-1,p=>p.connections[0].a.location.latitude=100,
   p=>delete p.connections[0].a.location_role,p=>p.connections[0].b.location_role='local_exit_anchor',
   p=>p.connections=Array(129).fill(p.connections[0])]){
   payload=structuredClone(fixture);mutate(payload);await poll();assert.match(get('live-globe-status').textContent,/unavailable/);
 }
 payload=structuredClone(fixture);payload.recording_mode='connection_summaries';await poll();
 assert.match(get('live-coverage').textContent,/sensor-reported packets/);
 assert.match(get('live-coverage').textContent,/connection-summary updates/);
 assert.match(get('live-globe-status').textContent,/Sensor-reported exchange/);
 click('live-interface-change');assert.equal(get('configured').textContent,'open');
 const dateLine=structuredClone(fixture);
 dateLine.connections[0].a.location.latitude=dateLine.connections[0].b.location.latitude=0;
 dateLine.connections[0].a.location.longitude=179;dateLine.connections[0].b.location.longitude=-179;
 assert.ok(Math.abs(math.scenes(dateLine,now)[0].longitude)>178);
 dateLine.connections[0].a.location.longitude=0;dateLine.connections[0].b.location.longitude=180;
 const scenes=math.scenes(dateLine,now);assert.equal(scenes.length,2);
 assert.ok(scenes.every(s=>[s.latitude,s.longitude,s.zoom].every(Number.isFinite)));
 assert.equal(math.scenes(dateLine,now+9000).length,0);
 dateLine.connections[0].state='closed';assert.equal(math.scenes(dateLine,now).length,0);
 assert.deepEqual(maps,[{mode:'same-origin',redirect:'error'}],'a missing map must not trigger retries during redraw');
 assert.ok(requests.every(r=>r.options.method==='GET'&&r.path==='/api/live-connections'));
}).on('error',e=>{console.error(e);process.exitCode=1});
