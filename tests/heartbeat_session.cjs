const assert=require('node:assert/strict'),vm=require('node:vm');
let input='';process.stdin.on('data',chunk=>input+=chunk);process.stdin.on('end',async()=>{
 const {code,support}=JSON.parse(input),nodes=new Map(),controls=[],requests=[],timers=[];
 let token='t'.repeat(32),mode='ready',confirmations=0,confirmed=true;
 const node=(tag='')=>({tag,children:[],value:'',textContent:'',events:{},append(...items){this.children.push(...items);},replaceChildren(...items){this.children=items;},setAttribute(){},addEventListener(key,fn){this.events[key]=fn;}});
 const byId=id=>{if(!nodes.has(id))nodes.set(id,node());return nodes.get(id);};
 const tool={id:'lynis',installed:'no',light:'red',service:'none'},recipe={id:'lynis',method:'apt',one_click:true,terminal:'sudo apt-get install lynis',summary:'Fixed test recipe'};
 const context={Date,Map,AbortController,workflowToolIds:['lynis'],byId,textNode:(tag,text='',className='')=>Object.assign(node(tag),{textContent:text,className}),formatRefreshTime:date=>date.toISOString(),
  document:{visibilityState:'visible',createElement:node,addEventListener(){},querySelectorAll:selector=>selector==='[data-heartbeat-install]'?controls:[]},
  window:{setTimeout(fn,ms){timers.push({fn,ms});return timers.length;},clearTimeout(){},confirm(){confirmations++;return confirmed;}},
  localStorage:new Proxy({},{get(){throw Error('Session token must stay in page memory');}}),
  fetch:async(path,options)=>{requests.push({path,options});
   if(options.method==='POST'){
    if(path==='/api/support-apps'&&mode==='ready'){
     assert.equal(options.headers['X-Megalodon-Install-Token'],token);
     assert.equal(options.headers['X-Megalodon-Support-App'],'1');
     return {ok:true,status:202,json:async()=>({app:JSON.parse(options.body).app,state:'launch_requested',window_verified:false})};
    }
    if(mode==='network'){mode='ready';throw Error('Connection interrupted');}
    if(mode==='expired'){mode='ready';token='u'.repeat(32);return{ok:false,status:403,json:async()=>({error:'expired session'})};}
    if(mode==='forbidden')return{ok:false,status:403,json:async()=>({error:'denied'})};
    assert.equal(options.headers['X-Megalodon-Install-Token'],token);return{ok:true,status:202,json:async()=>({tool:JSON.parse(options.body).tool,action:'install',state:'succeeded',output:[]})};
   }
   const value=path==='/api/heartbeat'?{schema:'megalodon-tool-heartbeat-v1',checked_at:new Date().toISOString(),tools:[tool]}:path==='/api/install/token'?{schema:'megalodon-tool-session-v1',enabled:true,token}:path==='/api/install'?{tools:[recipe,{...recipe,id:'wireshark'}],management:{enabled:true},job:{state:'idle'}}:{schema:'megalodon-support-apps-v1',apps:[['wireshark','Wireshark'],['zenmap','Zenmap'],['clamtk','ClamTk']].map(([id,name])=>({id,name,available:false,reason:'not_found'}))};
   return{ok:true,status:200,json:async()=>value};
  }};
 vm.createContext(context);vm.runInContext(code+support,context);
 const run=script=>vm.runInContext(script,context),settle=()=>new Promise(resolve=>setImmediate(resolve)),posts=()=>requests.filter(request=>request.options.method==='POST');
 await run('pollHeartbeat()');
 const wrap=run('installControl("lynis","Lynis")');controls.push(wrap);
 assert.equal(byId('tool-management-token').value,'','installed launch requires no pasted token');
 assert.equal(wrap.children[0].disabled,false,'fresh local session enables Install');
 const original=wrap.children[0];await run('pollHeartbeat()');assert.equal(wrap.children[0],original,'unchanged polls retain the focused control node');
 confirmed=false;
 assert.match(wrap.children[1].textContent,/Fixed test recipe/);
 await run('startInstall("lynis","Lynis",heartbeatState.catalog[0],"start")');
 assert.equal(posts().length,0,'service starts retain confirmation');
 const rows=byId('support-app-launch-list').children;
 const install=rows[0].children[1].children[0];
 assert.equal(install.textContent,'Install Wireshark');
 assert.equal(rows[1].children[1].children[0].disabled,true,'no recipe for Zenmap');
 run('heartbeatState.failed=true;renderSupportApps()');
 assert.equal(byId('support-app-launch-list').children[0].children[1].children[0].disabled,true);
 await install.events.click();
 assert.equal(posts().length,0,'stale observations prevent submission');
 run('heartbeatState.failed=false;renderSupportApps()');
 const beforeClick=confirmations;
 await byId('support-app-launch-list').children[0].children[1].children[0].events.click();await settle();
 assert.equal(posts().length,1);
 assert.deepEqual(JSON.parse(posts()[0].options.body),{tool:'wireshark',action:'install'});
 assert.equal(confirmations,beforeClick,'no browser prompt for system packages');
 run("heartbeatState.supportApps.apps[0].available=true;heartbeatState.supportApps.apps[0].reason='available';renderSupportApps()");
 assert.equal(byId('support-app-launch-list').children[0].children[1].children[0].textContent,'Open Wireshark');
 const update=byId('ubuntu-update-open'),beforeUpdate=posts().length;
 assert.equal(update.disabled,true,'missing capability disables Update');
 await update.events.click();assert.equal(posts().length,beforeUpdate);
 run("heartbeatState.supportApps.ubuntu_update=true;renderSupportApps()");
 assert.equal(update.disabled,false);
 const first=update.events.click();await update.events.click();await first;
 assert.equal(posts().length,beforeUpdate+1,'only one in-flight launch');
 assert.equal(posts().at(-1).path,'/api/support-apps');
 assert.deepEqual(JSON.parse(posts().at(-1).options.body),{app:'ubuntu_update'});
 assert.match(byId('ubuntu-update-state').textContent,/Window requested/);
 mode='network';await update.events.click();
 assert.equal(posts().length,beforeUpdate+2,'ambiguous launch cannot retry automatically');
 assert.match(byId('ubuntu-update-state').textContent,/Could not confirm/);
 const desktop=byId('desktop-update-open'),beforeDesktop=posts().length;
 assert.equal(desktop.disabled,true,'Ubuntu assistant alone cannot enable app-only updates');
 await desktop.events.click();assert.equal(posts().length,beforeDesktop);
 run("heartbeatState.supportApps.desktop_update=true;renderSupportApps()");
 assert.equal(desktop.disabled,false);
 const opening=desktop.events.click();
 await desktop.events.click();await update.events.click();await opening;
 assert.equal(posts().length,beforeDesktop+1,'both actions share the in-flight guard');
 assert.deepEqual(JSON.parse(posts().at(-1).options.body),{app:'desktop_update'});
 assert.match(byId('ubuntu-update-state').textContent,/Type 1/);
 run('heartbeatState.supportAppsFailed=true;renderSupportApps()');
 assert.equal(desktop.disabled,true);
 await desktop.events.click();assert.equal(posts().length,beforeDesktop+1);
 run('heartbeatState.supportAppsFailed=false;renderSupportApps()');
 confirmed=true;mode='expired';const beforeExpired=posts().length,beforeConfirm=confirmations;
 await run('startInstall("lynis","Lynis",heartbeatState.catalog[0])');await settle();
 assert.equal(posts().length,beforeExpired+2,'known 403 refreshes once and retries once');assert.equal(confirmations,beforeConfirm,'session refresh needs no browser prompt');
 assert.equal(posts().at(-1).options.headers['X-Megalodon-Install-Token'],token);
 mode='network';const beforeNetwork=posts().length;await run('startInstall("lynis","Lynis",heartbeatState.catalog[0])');await settle();assert.equal(posts().length,beforeNetwork+1,'an unknown network outcome never resubmits installation');
 mode='forbidden';const beforeDenied=posts().length;await run('startInstall("lynis","Lynis",heartbeatState.catalog[0])');await settle();assert.equal(posts().length,beforeDenied+2,'repeated 403 is bounded at two explicit submissions');
 assert.ok(requests.filter(request=>request.options.method!=='POST').every(request=>!request.path.includes(token)&&!request.options.headers['X-Megalodon-Install-Token']));
 console.log('Local installation session, bounded retry and stable controls passed');
}).on('error',error=>{console.error(error);process.exitCode=1;});process.on('unhandledRejection',error=>{console.error(error);process.exitCode=1;});
