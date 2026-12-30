const vm=require('node:vm'),assert=require('node:assert/strict'),fs=require('node:fs');
const js=fs.readFileSync(0,'utf8'), timers=new Map(), calls=[], shown=[];
let id=0,change;
const root={getAttribute:()=>'true',querySelectorAll:()=>[]};
const document={hidden:false,getElementById:()=>root,addEventListener:(k,f)=>{change=f}};
const clock={setTimeout:(fn,ms)=>{timers.set(++id,{fn,ms});return id},clearTimeout:i=>timers.delete(i)};
const panel={on:()=>true,root:()=>false,show:x=>shown.push(x)};
const fetch=(url,opt)=>new Promise((resolve,reject)=>{
 assert.equal(opt.method,'GET');assert.equal(url,'/api/guardian');
 opt.signal.addEventListener('abort',()=>reject(Error('cancelled')));
 calls.push({opt,done:(status=200)=>resolve({ok:status===200,status,text:async()=>'{}'})});
});
vm.runInNewContext(js.slice(js.indexOf('(function guardianScreen()')),{
 document,guardianPanel:()=>panel,fetch,AbortController,MutationObserver:class{},...clock});
const flush=()=>new Promise(r=>setImmediate(r));
const visible=v=>{document.hidden=!v;change()};
(async()=>{
 calls[0].done();await flush();assert.equal(timers.size,1);
 visible(false);let ticks=0;
 for(let i=0;i<360&&timers.size;i++){const [k,t]=timers.entries().next().value;timers.delete(k);await t.fn();ticks++}
 assert.equal(calls.length,1);
 visible(true);visible(false);visible(true);await flush();
 const active=calls.filter((v,i)=>i&& !v.opt.signal.aborted).length;
 calls[1].done();calls[2].done();await flush();
 assert.equal(shown.length,2);assert.equal(timers.size,1);
 visible(false);visible(true);calls.at(-1).done(403);await flush();visible(false);visible(true);
 assert.equal(calls.length,4);assert.equal(timers.size,0);
 console.log(JSON.stringify({hiddenTicks:ticks,activeReads:active,requests:calls.length}));
 assert.equal(ticks,0);assert.equal(active,1);
})().catch(e=>{console.error(e);process.exitCode=1});
