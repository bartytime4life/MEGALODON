const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const nodes=new Map(),timers=new Map(),requests=[],listeners=new Map();let serial=0;
function node(){return {textContent:'',hidden:false,disabled:false,children:[],events:{},replaceChildren(...children){this.children=children;},append(...children){this.children.push(...children);},addEventListener(type,fn){this.events[type]=fn;}};}
const get=id=>{if(!nodes.has(id))nodes.set(id,node());return nodes.get(id);};
const document={hidden:false,querySelector(){return {};},getElementById:get,createElement:node,addEventListener(type,fn){listeners.set(type,fn);}};
const c={document,TextDecoder,Uint8Array,AbortController,setTimeout(fn,delay){timers.set(++serial,{fn,delay});return serial;},clearTimeout(id){timers.delete(id);},fetch(path,options){return new Promise(resolve=>requests.push({path,options,resolve}));}};
vm.runInNewContext(fs.readFileSync(0,'utf8'),c);
const settle=async()=>{for(let i=0;i<4;i++)await new Promise(resolve=>setImmediate(resolve));};
function respond(index, host={state:'unknown',verified_at:null,expires_at:null,policy:null,counters:null}){const value={schema:'megalodon-defense-v1',token:'t'.repeat(32),audit_ready:true,job:{state:'idle'},host_protection:host};let sent=false;requests[index].resolve({ok:true,body:{getReader(){return {async read(){if(sent)return {done:true};sent=true;return {done:false,value:Buffer.from(JSON.stringify(value))};}};}}});}
(async()=>{
 assert.equal(get('host-protection-preview').disabled,true);
 assert.equal(get('defense-entry-pc').textContent,'Protection status unavailable');
 respond(0);await settle();assert.equal(get('host-protection-preview').disabled,false);
 assert.equal(get('defense-entry-pc').textContent,'Not checked');
 assert.equal(timers.size,1,'idle display has only the status timer');
 const timer=[...timers].find(([,t])=>t.delay===10000);timers.delete(timer[0]);const loading=timer[1].fn();
 assert.equal(get('host-protection-preview').disabled,true,'a refresh must visibly disable actions instead of silently ignoring a click');
 const active={state:'last_verified_active',verified:true,verified_at:new Date().toISOString(),
   expires_at:new Date(Date.now()+900000).toISOString(),policy:{duration_seconds:900,services:[]},counters:null};
 assert.equal(get('host-protection-check').disabled,true);respond(1,active);await loading;
 assert.equal(get('host-protection-preview').disabled,false,'completed refresh re-enables controls');
 assert.equal(get('defense-entry-pc').textContent,'Last verified active');
 const expiry=[...timers].find(([,t])=>t.delay===1000);
 assert.ok(expiry,'an active lease still gets a clock check');
 const service=get('host-protection-current-services').children[0];
 timers.delete(expiry[0]);expiry[1].fn();
 assert.equal(get('host-protection-current-services').children[0],service,'clock check did not redraw');
 document.hidden=true;listeners.get('visibilitychange')();
 assert.equal(timers.size,0,'no hidden display timer');
 assert.equal([...timers.values()].filter(t=>t.delay===10000||t.delay===750).length,0,'hidden document has no status-poll timer');
 document.hidden=false;listeners.get('visibilitychange')();assert.equal(requests.length,3,'foreground triggers a fresh read');
 const clock=Date.now();
 c.Date=class extends Date {static now(){return clock;}};
 respond(2,{...active,expires_at:new Date(clock+250).toISOString()});await settle();assert.equal(get('host-protection-check').disabled,false);
 const due=[...timers].find(([,t])=>t.delay===250);
 assert.ok(due,'a short remaining lease is checked at its own deadline');
 c.Date=class extends Date {static now(){return clock+250;}};
 timers.delete(due[0]);due[1].fn();
 assert.equal(get('defense-entry-pc').textContent,'Lease elapsed');
 assert.equal(timers.size,1,'elapsed lease no longer needs a clock timer');
 assert.equal(requests.length,3,'clock checks do not issue requests');
 assert.ok(requests.every(r=>r.options.method==='GET'),'visibility changes grant no host-action authority');
 console.log('refresh controls and visibility recovery passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
