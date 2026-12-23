const assert=require('node:assert/strict'),vm=require('node:vm');let input='';process.stdin.on('data',x=>input+=x);process.stdin.on('end',()=>{
 const {code,result,empty,pending,wide}=JSON.parse(input);
 function element(tag=''){const n={tag,textContent:'',children:[],dataset:{},setAttribute(k,v){this[k]=v;},append(...x){this.children.push(...x);},replaceChildren(...x){this.children=x;}};Object.defineProperty(n,'innerHTML',{set(){throw Error('unsafe HTML sink')}});return n;}
 const document={createElement:element};const context={document};vm.runInNewContext(code,context);
 const text=n=>n.textContent+' '+n.children.map(text).join(' ');
 const render=value=>{const panel=element('div');context.renderProcessNetwork(panel,value);return panel;};
 for(const value of [result,empty,wide])assert.equal(context.validProcessNetwork(value),true);
 assert.equal(context.validProcessNetwork({...result,gaps:Array(7).fill('gap')}),true,'every gap the review can emit at once is accepted');
 const panel=render(result),body=text(panel);
 const shares=p=>p.children.filter(c=>c.className==='socket-share').map(row=>row.children[1]);
 const values=['established','listening','other'].map(k=>result.programs.reduce((n,r)=>n+r[k],0));
 const programs=panel.children.filter(c=>c.tag==='details'&&c.dataset.refreshKey!=='gaps');
 assert.equal(programs.length,result.programs.length);
 programs.forEach((item,i)=>{
   const [label,bar]=item.children[0].children,r=result.programs[i];
   assert.match(label.textContent,/of shown sockets/);
   const reason=item.children[0].children.find(n=>n.className==='program-reason');
   assert.equal(!!reason, r.flags.length>0);
   if(reason)assert.ok(text(item.children.at(-1)).includes(reason.textContent.split(' · ')[0]+' · ATT&CK'));
   assert.equal(bar.value,r.established+r.listening+r.other);
   assert.equal(bar.max,values.reduce((a,b)=>a+b));
 });
 assert.deepEqual(shares(panel).map(bar=>bar.value),values);
 assert.ok(shares(panel).every(bar=>bar.max===values.reduce((a,b)=>a+b)));
 for(const state of [empty,pending,null])assert.equal(shares(render(state)).length,0);
 assert.match(body,/4 programs observed with network sockets · 3 need review · \d+ of this account's processes reviewed · checked \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC/);
 assert.match(body,/Review · x · \/home\/u\/\.cache\/x/);assert.match(body,/Program file deleted · ATT&CK T1070\.004/);
 assert.match(body,/Program runs from memory · ATT&CK T1620/);assert.match(body,/Program in a temporary folder · ATT&CK T1105/);
 assert.match(body,/curl · \/usr\/bin\/curl[\s\S]*Remote peers\s+203\.0\.113\.10:443, 203\.0\.113\.9:443/);
 assert.equal(panel.children.filter(c=>c.dataset.review==='true').length,3);
 assert.match(text(render(empty)),/No non-loopback sockets were observed/);
 for(const key of ['tables_complete','scan_complete']){
   const incomplete=text(render({...empty,[key]:false}));
   assert.match(incomplete,/Partial review/);
   assert.match(incomplete,key==='tables_complete'?/Socket tables incomplete/:/Process scan incomplete/);
   assert.doesNotMatch(incomplete,/No program of this account holds/);
 }
 const missingPeers={...result.programs[0],remotes:[],remotes_total:2};
 assert.match(text(render({...result,programs:[missingPeers]})),/Peer details unavailable/);
 const omitted=text(render({...result,programs:[]}));
 assert.match(omitted,/Program details are unavailable/);
 assert.doesNotMatch(omitted,/No non-loopback sockets/);
 const group=render({...result,programs:[{...result.programs[0],processes:2,flags:['EXECUTABLE_DELETED','EXECUTABLE_IN_TEMPORARY']} ]});
 assert.match(text(group),/Program file deleted · 1 more/);
 assert.match(text(group),/name and parent come from one process/);
 assert.match(text(render(pending)),/Reviewing programs on the network/);assert.equal(context.processPending(pending),true);
 assert.match(text(render(wide)),/\u{1F600}+\.\.\./u);
 const hostile=JSON.parse(JSON.stringify(result));hostile.programs[0].executable='<img src=x onerror=alert(1)>';assert.match(text(render(hostile)),/<img src=x/);
 // Forged authority, shapes and flags never render a program.
 const first=patch=>({...result,programs:[{...result.programs[0],...patch},...result.programs.slice(1)]});
 for(const bad of [null,{...result,action_authority:'kill'},{...result,action_status:'stopped'},{...result,schema:'x'},{...result,extra:1},
   {...pending,extra:1},first({flags:['KILLED']}),first({flags:['EXECUTABLE_DELETED','EXECUTABLE_DELETED']}),first({pid:42}),first({processes:0}),
   first({established:0,listening:0,other:0}),first({hash_status:'hashed',sha256:null}),first({hash_status:'hashed',sha256:'A'.repeat(64)}),first({hash_status:'skipped'}),first({hash_status:'too_large',sha256:'a'.repeat(64)}),first({remotes:['example.com:443']}),first({remotes_total:0}),first({executable:''}),
   {...result,programs_total:1},{...result,flagged_total:0},{...result,programs:Array(17).fill(result.programs[3])},{...result,scan_complete:'yes'},
   {...result,gaps:Array(9).fill('gap')},{...result,reviewed_at:'yesterday'}]){
   const out=text(render(bad));assert.match(out,/unavailable|could not be read/);assert.doesNotMatch(out,/Review ·|Remote peers/);
   assert.equal(context.processPending(bad),false);
 }
 console.log('process network panel passed');
}).on('error',e=>{console.error(e);process.exitCode=1;});
