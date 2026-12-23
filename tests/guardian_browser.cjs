const assert=require('node:assert/strict'),vm=require('node:vm');let input='';process.stdin.on('data',x=>input+=x);process.stdin.on('end',()=>{
 const {code,emoji,ready,denied,unscheduled,off,elsewhere,root}=JSON.parse(input);
 const document={activeElement:null,createElement:tag=>element(tag),createTextNode:text=>element('#text',text)};
 function element(tag,text=''){
  const n={tag,textContent:text,children:[],dataset:{},attributes:{},listeners:{},hidden:false,open:false,disabled:false,className:'',value:'',
   append(...x){this.children.push(...x);},replaceChildren(...x){this.children=x;this.replaced=(this.replaced||0)+1;},setAttribute(k,v){this.attributes[k]=v;},
   addEventListener(k,f){this.listeners[k]=f;},click(){if(!this.disabled)this.listeners.click();},focus(){document.activeElement=this;},
   all(){return [this,...this.children.flatMap(c=>c.all())];},contains(x){return this.all().includes(x);},
   querySelectorAll(s){return this.all().filter(c=>c!==this&&match(c,s));},querySelector(s){return this.querySelectorAll(s)[0]||null;}};
  Object.defineProperty(n,'innerHTML',{set(){throw Error('unsafe HTML sink')}});return n;}
 const match=(n,s)=>s==='button'?n.tag==='button':s==='details[open]'?n.tag==='details'&&n.open:s==='[data-guardian-left]'?'guardianLeft' in n.dataset:false;
 // No fetch in this context: the loader stays idle and only the panel runs.
 const context={document};vm.runInNewContext(code,context);
 const text=n=>n.textContent+' '+n.children.map(text).join(' ');
 const clone=v=>JSON.parse(JSON.stringify(v));
 for(const board of [emoji,ready,denied,unscheduled,off,elsewhere,root])assert.equal(context.validGuardian(board),true,JSON.stringify(board).slice(0,600));

 const make=()=>{const s={body:element('div'),chip:element('span'),said:element('p'),notice:element('a'),sent:[]};s.panel=context.guardianPanel(s.body,s.chip,s.said,s.notice,x=>s.sent.push(clone(x)));return s;};
 const buttons=(n,label)=>n.querySelectorAll('button').filter(b=>b.textContent.startsWith(label));
 const s=make();s.panel.show(ready);
 assert.equal(s.notice.hidden,false);assert.equal(s.notice.textContent,'2 assistant requests need your answer');assert.equal(s.chip.textContent,'2 waiting');
 assert.match(text(s.body),/<img src=x onerror=alert\(1\)>\.bin/);assert.match(text(s.body),/suspected malware/);
 const [card]=s.body.children.filter(c=>c.tag==='article'),request=ready.waiting[0];

 // One click approves nothing. The second names the action and sends the code shown with this request.
 buttons(card,'Approve')[0].click();assert.deepEqual(s.sent,[]);
 assert.equal(document.activeElement.textContent,'Go back','focus lands on the safe choice');
 assert.equal(buttons(card,'Deny').length,0);
 const drawn=s.body.replaced;s.panel.show(clone(ready));
 assert.equal(s.body.replaced,drawn,'an unchanged poll leaves the page alone');assert.equal(buttons(card,'Yes, move it aside').length,1);
 buttons(card,'Go back')[0].click();assert.equal(buttons(card,'Yes').length,0);
 buttons(card,'Approve')[0].click();const yes=buttons(card,'Yes')[0];yes.click();yes.click();
 assert.deepEqual(s.sent,[{action:'approve',request:request.request,code:request.code}],'a double click sends once');

 // A request whose code changed is a new card: a confirmation begun on the old one is gone.
 const t=make();t.panel.show(ready);buttons(t.body.children.find(c=>c.tag==='article'),'Approve')[0].click();
 const changed=clone(ready);changed.waiting[0].code='0'.repeat(12);changed.waiting[0].target='/other';t.panel.show(changed);
 assert.equal(buttons(t.body,'Yes').length,0);assert.match(text(t.body),/\/other/);
 const stopped=clone(ready);Object.assign(stopped.waiting[0],{code:null,stops:'EVIDENCE_TOO_OLD'});t.panel.show(stopped);
 assert.equal(buttons(t.body,'Approve').length,1);assert.equal(buttons(t.body,'Deny').length,2);assert.match(text(t.body),/evidence is too old/);

 t.panel.show(denied);assert.equal(t.said.textContent,'Denied. The same request is refused for a day.');assert.match(text(t.body),/Denied · move this file aside/);
 t.panel.show(unscheduled);assert.match(text(t.body),/not scheduled for this account/);
 buttons(t.body,'Turn requests off')[0].click();assert.deepEqual(t.sent,[{action:'disable'}]);
 t.panel.show(off);assert.equal(t.notice.hidden,true);assert.equal(t.body.querySelectorAll('button').length,0);assert.match(text(t.body),/megalodon guardian enable/);
 t.panel.show(elsewhere);assert.match(text(t.body),/sudo megalodon guardian status/);
 assert.match(text(t.body),/sudo megalodon guardian screen on/);
 t.panel.show({local_only:true});assert.match(text(t.body),/local HUD/);


 // Root's requests: approving also sends the passphrase, once, and it is never left on the page.
 const v=make();v.panel.show(root);const held=v.body.children.find(c=>c.tag==='article');
 assert.equal(v.panel.root(),true);assert.equal(s.panel.root(),false);
 buttons(held,'Approve')[0].click();const secret=document.activeElement;
 assert.equal(secret.tag,'input');assert.equal(secret.type,'password');assert.equal(secret.autocomplete,'off');
 buttons(held,'Yes')[0].click();assert.deepEqual(v.sent,[],'nothing is sent without a passphrase');
 secret.value='seven c';buttons(held,'Yes')[0].click();assert.deepEqual(v.sent,[]);
 v.panel.show(clone(root));assert.equal(secret.value,'seven c','a poll leaves what is being typed');
 secret.value='a long passphrase';buttons(held,'Yes')[0].click();
 assert.deepEqual(v.sent,[{action:'approve',request:root.waiting[0].request,code:root.waiting[0].code,passphrase:'a long passphrase'}]);assert.equal(secret.value,'');
 buttons(v.body,'Turn requests off')[0].click();assert.deepEqual(v.sent[1],{action:'disable'},'stopping needs no passphrase');
 v.panel.show({...off,passphrase:true,command:'sudo megalodon guardian'});assert.match(text(v.body),/sudo megalodon guardian enable/);

 const at=Date.parse(request.expires_at);
 assert.equal(context.guardianLeft(request,at-9.5*60000),'about 10 minutes');assert.equal(context.guardianLeft(request,at+1),'less than a minute');

 const mutate=fn=>{const v=clone(ready);fn(v);return v;},w=v=>v.waiting[0];
 for(const bad of [null,[],{...ready,extra:1},{...ready,schema:'x'},{...ready,state:'on'},{...ready,token:'x'},{...off,waiting:ready.waiting},
   mutate(v=>{w(v).action='disable_persistence';}),mutate(v=>{w(v).kind='address';}),mutate(v=>{w(v).target='a\u202eb';}),mutate(v=>{w(v).target='';}),
   mutate(v=>{w(v).code=null;}),mutate(v=>{w(v).stops='EVIDENCE_TOO_OLD';}),mutate(v=>{w(v).reason='please';}),mutate(v=>{w(v).minutes=-1;}),
   mutate(v=>{w(v).finding=null;}),mutate(v=>{v.waiting.push(clone(w(v)));}),mutate(v=>{w(v).carry='yes';}),{...ready,passphrase:'yes'},{...denied,accepted:'yes'}]){
  const u=make();u.panel.show(ready);u.panel.show(bad);assert.match(text(u.body),/could not be read/);assert.equal(u.body.querySelectorAll('button').length,0);assert.equal(u.notice.hidden,true);
 }
 console.log('guardian screen passed');
}).on('error',e=>{console.error(e);process.exitCode=1;});
