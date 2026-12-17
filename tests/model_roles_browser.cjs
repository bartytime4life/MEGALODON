const assert=require('node:assert/strict'),vm=require('node:vm');
let input='';process.stdin.on('data',chunk=>input+=chunk);
process.stdin.on('end',async()=>{
 const {code,fixture,unbound_model,library}=JSON.parse(input),nodes=new Map(),listeners={},timers=new Map(),requests=[];
 const installed=[{name:'qwen3:4b',digest:'b'.repeat(64),size_bytes:2**31},{name:'phi3:mini',digest:'d'.repeat(64),size_bytes:2**31}];
 const roles=(explain=null,state='none')=>({state,held:true,roles:[
  {role:'explain',label:'Explain',model:explain?.name??null,model_digest:explain?.digest??null},
  {role:'long_read',label:'Long read',model:null,model_digest:null},
  {role:'search',label:'Search',model:null,model_digest:null}]});
 let seq=0,payload={...fixture,model:{...unbound_model,options:installed,roles:roles()},model_library:library};
 function element(tag=''){return {tag,textContent:'',children:[],attributes:{},dataset:{},events:{},value:'',checked:false,hidden:false,disabled:false,setAttribute(k,v){this.attributes[k]=v;},append(...v){this.children.push(...v);},replaceChildren(...v){this.children=v;},addEventListener(k,v){this.events[k]=v;},focus(){this.focused=true;}};}
 const get=id=>{if(id==='workspace-setup')return null;if(!nodes.has(id))nodes.set(id,element());return nodes.get(id);};
 const document={hidden:false,getElementById:get,createElement:element,addEventListener:(k,v)=>listeners[k]=v};
 const context={localHudLaunch:{},document,TextEncoder,TextDecoder,Uint8Array,AbortController,setTimeout(fn,ms){const id=++seq;timers.set(id,{fn,ms});return id;},clearTimeout(id){timers.delete(id);},
  fetch:async(path,opts)=>{requests.push({path,opts});return {status:200,ok:true,headers:{get:()=>null},text:async()=>JSON.stringify(payload)};}};
 context.window={open:()=>null};
 const settle=()=>new Promise(resolve=>setImmediate(resolve)),click=id=>get(id).events.click({isTrusted:true});
 const posts=()=>requests.filter(x=>x.opts.method==='POST').map(x=>JSON.parse(x.opts.body));
 const choose=(id,value)=>{get(id).value=value;get(id).events.change();};
 const texts=id=>get(id).children.map(x=>x.textContent);
 vm.runInNewContext(code,context);await settle();assert.equal(requests.length,0);
 await click('support-apps-configure');await settle();assert.equal(posts().length,0,'opening Setup saves nothing');

 // Three roles, all off, and the hold is stated.
 assert.deepEqual(get('model-role-name').children.map(x=>x.value),['explain','long_read','search']);
 assert.equal(get('model-role-name').value,'explain');
 assert.deepEqual(get('model-role-model').children.map(x=>x.value),['','qwen3:4b','phi3:mini']);
 assert.deepEqual(texts('model-role-list'),['Explain · Off · no model saved','Long read · Off · no model saved','Search · Off · no model saved']);
 assert.match(get('model-role-summary').textContent,/roles stay off in this build/);
 assert.equal(get('model-role-name').disabled,false,'choosing a role is allowed while execution is held');
 assert.equal(get('model-role-save').disabled,true,'nothing to save yet');
 await click('model-role-save');assert.equal(posts().length,0);

 // Saving sends only the role, the name and the version the list reported.
 choose('model-role-model','qwen3:4b');assert.equal(get('model-role-save').disabled,false);
 const beforeReveal=requests.length;
 const privateLists=()=>[...texts('support-model-select'),...texts('model-role-model'),...texts('model-role-list')].join(' ');
 assert.doesNotMatch(privateLists(),/qwen3:4b|phi3:mini|bbbbbbbbbbbb/);
 await click('support-model-privacy');
 assert.match(privateLists(),/phi3:mini/);
 await click('support-model-privacy');
 assert.doesNotMatch(privateLists(),/qwen3:4b|phi3:mini|bbbbbbbbbbbb/);
 assert.equal(requests.length,beforeReveal);
 assert.equal(get('model-role-model').value,'qwen3:4b','relabeling preserves an unsaved role');
 await click('model-role-save');await settle();
 assert.deepEqual(posts(),[{action:'model_role_set',role:'explain',model:'qwen3:4b',model_digest:'b'.repeat(64)}]);
 assert.equal(get('support-model-load').disabled,true,'a role choice does not lift the hold');
 payload={...payload,job:{...fixture.job,state:'finished',action:'model_role_set',message:'Saved model for Explain.'},model:{...payload.model,roles:roles(installed[0],'saved')}};
 const next=[...timers.entries()].at(-1);timers.delete(next[0]);await next[1].fn();await settle();
 assert.equal(texts('model-role-list')[0],'Explain · Saved model · held');
 await click('support-model-privacy');
 assert.equal(texts('model-role-list')[0],'Explain · qwen3:4b · version bbbbbbbbbbbb · held');
 document.hidden=true;listeners.visibilitychange();
 assert.doesNotMatch(privateLists(),/qwen3:4b|phi3:mini|bbbbbbbbbbbb/);
 document.hidden=false;listeners.visibilitychange();await settle();
 assert.equal(get('model-role-model').value,'qwen3:4b');
 assert.equal(get('model-role-save').disabled,true,'the saved choice is not offered again');

 // Another role starts from its own saved value.
 choose('model-role-name','search');assert.equal(get('model-role-model').value,'');assert.equal(get('model-role-save').disabled,true);
 choose('model-role-name','explain');assert.equal(get('model-role-model').value,'qwen3:4b');

 // Off clears the role with a separate closed action.
 choose('model-role-model','');assert.equal(get('model-role-save').disabled,false);
 await click('model-role-save');await settle();
 assert.deepEqual(posts().at(-1),{action:'model_role_clear',role:'explain'});

 // A name that is not in the installed list is never sent.
 const before=posts().length;
 get('model-role-model').value='not-installed:1';get('model-role-model').events.change();
 assert.equal(get('model-role-save').disabled,true);
 await click('model-role-save');assert.equal(posts().length,before);

 // A malformed roles block is refused as a whole.
 for(const bad of [{...roles(),roles:roles().roles.slice(0,2)},{...roles(),held:'yes'},{...roles(),state:'bound'},
   {...roles(),roles:roles().roles.map((x,i)=>i?x:{...x,model:'qwen3:4b'})},
   {...roles(),roles:roles().roles.map((x,i)=>i?x:{...x,role:'deep'})},
   {...roles(),roles:roles().roles.map((x,i)=>i?x:{...x,model:'qwen3:4b',model_digest:'B'.repeat(64)})}]){
  payload={...fixture,model:{...unbound_model,options:installed,roles:bad},model_library:library};
  const timer=[...timers.entries()].at(-1);timers.delete(timer[0]);await timer[1].fn();await settle();
  assert.equal(get('model-role-save').disabled,true,'invalid role data blocks saving');
  assert.equal(get('model-role-name').disabled,true);
 }
 assert.ok(!JSON.stringify([...nodes.values()]).includes(fixture.token));
});
