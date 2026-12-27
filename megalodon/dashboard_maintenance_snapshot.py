"""Shared local-file review for INTEL and the offline Windows acceptance kit."""

SNAPSHOT_HTML = '''
<div id="msnap" role="group" aria-labelledby="msnap-title">
 <h3 id="msnap-title">Windows 11 · Local evidence</h3>
 <p>Choose a private Maintenance JSON report, up to 256 KiB (32 KiB for v1). Select a newer report for the same alias to compare readings. No upload or installation.</p>
 <div class="snap-controls">
  <label>Load local evidence <input type="file" id="msnap-file" accept=".json,application/json"></label>
  <button type="button" id="msnap-refresh" disabled>Refresh view</button>
  <button type="button" id="msnap-clear">Clear evidence</button>
 </div>
 <p id="msnap-status" role="status">No report selected. Collection and patch status unknown.</p>
 <div id="msnap-results"></div>
 <details id="msnap-compare">
  <summary>Compare a board reference</summary>
  <p>Use a local JSON reference from a document you reviewed. This checks exact text only. No upload or firmware approval.</p>
  <label>Board reference · up to 2 KiB<input type="file" id="msnap-board-file" accept=".json,application/json" disabled></label>
  <div id="msnap-board-result" role="status"></div>
 </details>
 <small>Imported file · Unverified. PASS means a reader returned data. It cannot confirm authenticity, protection, available updates or successful maintenance.</small>
</div>
'''

SNAPSHOT_CSS = '''
#msnap{background:#081d29;color:#e4eff6;padding:1rem;margin:.7rem 0 1rem;border:1px solid #356173;border-radius:12px;overflow-wrap:anywhere}
#msnap .snap-controls{display:flex;flex-wrap:wrap;align-items:end;gap:.6rem}
#msnap label{display:grid;flex:1 1 15rem;gap:.35rem;min-width:0}
#msnap input,#msnap button{box-sizing:border-box;max-width:100%;min-width:0;min-height:44px;border:1px solid #577c8d;border-radius:7px;padding:.6rem;color:inherit;background:#113348;font:inherit}
#msnap button:disabled{opacity:.6}
#msnap :focus-visible{outline:3px solid #ffd092;outline-offset:3px}
#msnap-status,#msnap summary{color:#95eadc}
#msnap summary.snap-alert{color:#ffcf91}
#msnap .snap-focus{color:#ffcf91;background:#2e2b25;padding:.8rem;border-left:3px solid #ffcf91}
#msnap details{border-top:1px solid #325260;padding:.2rem 0}
#msnap summary{cursor:pointer;font-weight:600;padding:.75rem 0}
#msnap small{display:block;color:#bbd3df;line-height:1.55}
#msnap ol{max-height:18rem;overflow:auto;padding-left:1.6rem}
#msnap .snap-sources{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,19rem),1fr));gap:.7rem;margin-bottom:.8rem}
#msnap .snap-sources article{background:#0c2a39;border:1px solid #31596d;border-radius:9px;padding:.85rem;min-width:0}
#msnap .snap-sources p{line-height:1.45;margin:.55rem 0}
#msnap .snap-sources a{color:#9ce6ff;text-decoration:underline;display:inline-block;padding:.4rem 0}
#msnap .snap-sources strong{color:#95eadc}
#msnap .snap-sources .snap-warn{color:#ffcf91}
#msnap li{margin-bottom:.45rem}
'''

SNAPSHOT_JS = r'''
(()=>{
 const get=k=>document.getElementById('msnap-'+k),file=get('file');
 if(!file)return;
 const results=get('results'),status=get('status'),refresh=get('refresh');
 const labels={
   system:['Windows','Running build and CurrentVersion','Confirm edition and build in System → About.'],
   cpu:['Processor','Local processor registry','Use the exact model for supplier review.'],
   display:['Graphics','Display class registry','Registrations can outlive a device. Confirm the active driver in Device Manager.'],
   board:['Motherboard','BIOS registry','Confirm the exact model and physical revision. Stop if uncertain.'],
   bios:['BIOS version','BIOS registry','Check official recovery instructions and backup before considering firmware work.'],
   defender:['Defender intelligence','Get-MpComputerStatus','Check the signature time in Windows Security. Protection status remains unknown.'],
   store:['Store packages','Current user · Store-signed main packages','Compare publishers and versions in Microsoft Store. Missing apps may be outside this list.'],
   history:['Update history','Local Windows Update Agent','Review the operation and result together. A historical success does not prove current installation.'],
   memory:['Installed memory','Windows firmware memory total','Usable memory can differ. Check System → About.'],
   firmware:['Boot mode','Windows firmware type','Boot mode alone cannot establish Secure Boot or firmware compatibility.'],
   hardware:['Memory modules and storage','Local Windows memory and storage providers','Compare counts and sizes in Task Manager and Storage settings. Unknown values need manual review.'],
   apps:['Desktop software','Machine and current-user registrations','Search by title, publisher, version or registry view. Confirm in Installed apps.'],
   devices:['Present devices','Windows Plug and Play · selected classes','Check driver details in Device Manager. Virtual devices can appear.'],
   restart:['Restart marker','Windows Update registry','Check the current restart prompt before scheduling downtime.']
 };
 let current=null,prior=null,ticket=0;
 const make=(tag,value)=>{const n=document.createElement(tag);n.textContent=value;return n;};
 const text=(s,r)=>typeof s==='string'&&r.test(s);
 const label=v=>text(v,/^[A-Za-z0-9 ._+()/:?-]{1,96}$/);
 const identity=s=>text(s,/^[A-Za-z0-9][A-Za-z0-9 .(),+_/-]{0,79}$/)&&s===s.trim()&&
   !/^(unknown|none|defaultstring|systemproductname|tobefilledbyoem|na|notapplicable|unspecified|notavailable|oem|default|null)$/i.test(s.replace(/[^a-z0-9]/gi,''));
 const tuple=(v,n)=>Array.isArray(v)&&v.length===n;
 const date=s=>text(s,/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/)&&new Date(s).toISOString()===s.slice(0,-1)+'.000Z';
 const version=v=>text(v,/^\d{1,5}(?:\.\d{1,5}){3}$/);
 const pairs=(v,max)=>Array.isArray(v)&&v.length<=max&&v.every(r=>tuple(r,2)&&r.every(label));
 function valid(k,v,stamp){
   if(!Array.isArray(v))return false;
   switch(k){
     case 'firmware':return tuple(v,1)&&['BIOS','UEFI'].includes(v[0]);
     case 'hardware':return tuple(v,3)&&typeof v[0]==='boolean'&&
       v.slice(1).every((rows,i)=>Array.isArray(rows)&&rows.length<=32&&rows.every(r=>
         tuple(r,2+i)&&r.every((n,j)=>Number.isSafeInteger(n)&&n>=0&&(!j||n<=65535))))&&
       (!v[0]||v[1].length===32||v[2].length===32);
     case 'memory':return tuple(v,1)&&Number.isSafeInteger(v[0])&&v[0]>0;
     case 'devices':case 'apps':{
       const app=k==='apps',limits=app?[80,48,32]:[32,80,48,32,16];
       const classes='Display System Net Bluetooth SCSIAdapter HDC DiskDrive MEDIA USB USBDevice HIDClass Keyboard Mouse Camera Monitor Processor Firmware Battery SecurityDevices'.split(' ');
       return tuple(v,2)&&typeof v[0]==='boolean'&&Array.isArray(v[1])&&v[1].length<=(app?512:256)&&
        v[1].every(r=>tuple(r,app?5:6)&&limits.every((n,i)=>r[i]==='?'||
          (text(r[i],/^[A-Za-z0-9 ._+()&,\/-]+$/)&&r[i].length<=n&&!/\/\/|[A-Fa-f0-9]{16,}/.test(r[i])))&&
          (app?r[0]!=='?'&&((r[3]==='Machine'&&['32','64'].includes(r[4]))||(r[3]==='User'&&r[4]==='Shared')):
            classes.includes(r[0])&&['UNKNOWN','PRESENT','DISABLED','STARTED','PROBLEM'].includes(r[5])))&&
        (!app||new Set(v[1].map(r=>r.join('|').toLowerCase())).size===v[1].length);
     }
     case 'system':return tuple(v,4)&&v.every(label)&&/^\d{4,6}\.\d{1,10}$/.test(v[0]);
     case 'cpu':case 'bios':return tuple(v,1)&&label(v[0]);
     case 'display':return v.length>0&&pairs(v,8);
     case 'board':return tuple(v,4)&&v.slice(0,3).every(identity)&&['AMBIGUOUS','NOT_COMPARED'].includes(v[3]);
     case 'defender':return tuple(v,2)&&version(v[0])&&date(v[1])&&v[1]<=stamp;
     case 'restart':return tuple(v,1)&&['PRESENT','NOT_SEEN'].includes(v[0]);
     case 'store':return tuple(v,2)&&typeof v[0]==='boolean'&&pairs(v[1],128)&&(!v[0]||v[1].length===128)&&
       v[1].every(([name,ver])=>/^[A-Za-z0-9.-]{3,50}_[A-Za-z0-9]{13}$/.test(name)&&version(ver))&&
       new Set(v[1].map(pair=>pair.join('|'))).size===v[1].length;
     case 'history':return tuple(v,2)&&Number.isSafeInteger(v[0])&&v[0]>=0&&v[0]<=2147483647&&
       tuple(v[1],Math.min(v[0],64))&&v[1].every((r,i)=>tuple(r,4)&&text(r[0],/^.{19}$/)&&date(r[0]+'Z')&&
       (!i||r[0]<=v[1][i-1][0])&&text(r[1],/^(?:KB\d{6,8}|-|\?)$/)&&['INSTALL','UNINSTALL'].includes(r[2])&&
       ['NOT_STARTED','IN_PROGRESS','SUCCEEDED','PARTIAL','FAILED','ABORTED'].includes(r[3]));
   }
   return false;
 }
 const formats=['megalodon-maintenance-1','megalodon-maintenance-2','megalodon-maintenance-3'];
 const keysFor=d=>Object.keys(labels).filter(k=>formats.indexOf(d.schema)>=
   (['hardware','firmware'].includes(k)?2:['memory','devices','apps'].includes(k)?1:0));
 function parse(raw,size){
   const s=raw.trim(),d=JSON.parse(s);
   if(Math.max(size,raw.length)>(d.schema===formats[0]?32768:262144)||JSON.stringify(d)!==s||Object.keys(d).sort().join()!=='checks,device,observed,platform,schema'||
      !formats.includes(d.schema)||d.platform!=='windows'||!text(d.device,/^[A-Za-z][A-Za-z0-9_-]{0,31}$/)||
      !date(d.observed)||Date.parse(d.observed)>Date.now()||Object.keys(d.checks).length!==keysFor(d).length)throw Error();
   for(const k of keysFor(d)){
     const row=d.checks[k];
     if(!tuple(row,2)||(row[0]==='PASS'?!valid(k,row[1],d.observed):
        !['UNKNOWN','FAIL','UNAVAILABLE'].includes(row[0])||row[1]!==null))throw Error();
   }
   return d;
 }
 function summary(k,v){
   if(!v)return 'No reliable reading';
   if(k==='hardware')return v[1].length+' module records · '+v[2].length+' drive records'+(v[0]?' · partial':'');
   if(k==='memory')return (v[0]/1048576).toFixed(1)+' GiB';
   if(k==='devices'||k==='apps')return v[1].length+' records'+(v[0]?' · partial':'')+
     (k==='devices'?' · '+v[1].filter(r=>r[0]==='Display').length+' display':'');
   if(k==='restart')return v[0]==='PRESENT'?'Restart marker present':'No marker seen · restart unknown';
   if(k==='store')return v[1].length+' packages'+(v[0]?' · truncated':'');
   if(k==='history')return v[1].length+' of '+v[0]+' events · '+v[1].filter(r=>['FAILED','PARTIAL','ABORTED'].includes(r[3])).length+' incomplete or failed';
   if(k==='display')return v.map(r=>r.join(' · ')).join(' / ');
   return v.join(' · ');
 }
 function inventory(card,k,rows,title){
   card.addEventListener('toggle',()=>{
     if(!card.open||card.dataset.loaded)return;
     card.dataset.loaded='yes';
     const field=make('input',''),label=make('label','Filter '+title.toLowerCase()),list=make('ol','');
     field.type='search';field.maxLength=80;field.autocomplete='off';label.append(field);
     const count=make('small',''),prev=make('button','Previous'),next=make('button','Next');
     prev.type=next.type='button';count.setAttribute('role','status');list.tabIndex=0;
     list.setAttribute('aria-label',title);
     let pos=0;
     function show(){
       const q=field.value.trim().toLowerCase(),matches=rows.filter(r=>r.join(' ').toLowerCase().includes(q));
       list.replaceChildren();list.start=pos+1;
       for(const row of matches.slice(pos,pos+20))list.append(make('li',row.join(' · ')));
       count.textContent=matches.length?(pos+1)+'–'+Math.min(pos+20,matches.length)+' of '+matches.length:'No matching records';
       prev.disabled=!pos;next.disabled=pos+20>=matches.length;
     }
     field.addEventListener('input',()=>{pos=0;show();});
     prev.addEventListener('click',()=>{pos=Math.max(0,pos-20);show();});
     next.addEventListener('click',()=>{pos+=20;show();});
     card.append(label,make('small',(k==='apps'?'Title · Publisher · Version · Scope · Registry view':'Class · Description · Driver provider · Version · Date · State')+' · ? means unknown'),count,list,prev,next);
     show();
   });
 }
 function hardwareList(card,v,total){
   const buses={3:'ATA',7:'USB',10:'SAS',11:'SATA',12:'SD',13:'MMC',17:'NVMe'};
   const media={3:'HDD',4:'SSD',5:'Storage class memory'};
   const size=n=>n?(n/1073741824).toFixed(1)+' GiB':'Unknown size';
   const rows=make('ol','');rows.tabIndex=0;rows.setAttribute('aria-label','Module and drive records');
   for(const [bytes,clock] of v[1])rows.append(make('li','RAM · '+size(bytes)+' · Configured clock '+(clock||'unknown')));
   for(const [bytes,bus,type] of v[2])rows.append(make('li',(media[type]||'Unknown medium')+' · '+(buses[bus]||'Other or unknown bus')+' · '+size(bytes)));
   const sum=v[1].reduce((n,r)=>n+r[0],0);
   const compare=!total||v[0]||!v[1].length||v[1].some(r=>!r[0])||!Number.isSafeInteger(sum)?'Memory comparison unavailable':
     sum/1024===total[0]?'Module total agrees with installed memory':'Memory totals differ. Check the module configuration.';
   card.append(make('p',compare),rows);
 }
 function graphics(card,display,nodes){
   const present=nodes[1].filter(r=>r[0]==='Display');
   const count=display.filter(([name,version])=>present.some(r=>r[1]===name&&r[3]===version)).length;
   card.append(make('p',count+' of '+display.length+' registrations match a present description and driver version.'+
     (nodes[0]?' Device list is partial.':'')+' Text matches cannot establish device identity or active use.'));
 }
 // Curated release facts. No host or URL ever comes from the selected files.
 const kb='KB5135566',reviewed='2026-12-27',day=86400000;
 const releases=new Map([['26100','24H2'],['26200','25H2'],['26300','26H2']]);
 const boardModel='ProArt X870E-CREATOR WIFI';
 const sources={
   windows:['Microsoft · '+kb,'2026-12-08','https://support.microsoft.com/en-au/servicing/os/windows-11/2026/12/kb5135566-windows-11-24h2-25h2-26h2-security-update'],
   gigabyte:['GIGABYTE · X870E AORUS ELITE WIFI7','2026-12-07','https://www.gigabyte.com/Motherboard/X870E-AORUS-ELITE-WIFI7-rev-10-11/support'],
   asus:['ASUS · '+boardModel,'2026-11-26','https://www.asus.com/us/supportonly/proart%20x870e-creator%20wifi/helpdesk_bios/']
 };
 const boardFile=get('board-file'),boardResult=get('board-result');
 let reference=null,boardTicket=0,ageState=null;
 function fresh(stamp,days){
   const age=Date.now()-Date.parse(stamp);
   return age>=0&&age<=days*day;
 }
 function exactRevision(s){
   return text(s,/^(?:Rev(?:ision)?[. ]*)?[A-WYZ]?\d{1,4}(?:[.-]\d{1,4}){0,3}[A-WYZ]?$/i);
 }
 function boardReview(){
   boardResult.replaceChildren();
   if(!current||!reference)return;
   const r=reference,b=current.checks.board[1];
   const info=make('p','Operator reference · '+r.reference+' · '+r.manufacturer+' · '+r.model+' · '+r.revision);
   const reason=!fresh(current.observed,1)||!fresh(r.retrieved,30)?'Stale evidence. Refresh both records.':
     !b||b[3]!=='NOT_COMPARED'||!exactRevision(b[2])?'Board identity unresolved. Confirm the physical revision.':
     b[0]!==r.manufacturer||b[1]!==r.model||b[2]!==r.revision?'Mismatch. Stop and check the manufacturer, model and exact revision.':
     'Exact text match only. Confirm the physical revision and supplier restrictions independently.';
   boardResult.append(info,make('small','Published '+r.published+' · Retrieved '+r.retrieved),
     make('p',reason+' Firmware compatibility remains unknown.'));
 }
 function resetBoard(){
   ++boardTicket;reference=null;boardFile.value='';boardFile.disabled=!current;
   boardResult.replaceChildren();
 }
 boardFile.addEventListener('change',async()=>{
   const file=boardFile.files?.[0];resetBoard();
   if(!file||!current)return;
   const id=boardTicket;
   try{
     if(!Number.isInteger(file.size)||file.size<1||file.size>2048)throw Error();
     const raw=(await file.text()).trim();
     if(id!==boardTicket)return;
     const r=JSON.parse(raw);
     if(raw.length>2048||JSON.stringify(r)!==raw||
        Object.keys(r).sort().join()!=='manufacturer,model,published,reference,retrieved,revision,schema'||
        r.schema!=='megalodon-board-reference-1'||!text(r.reference,/^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/)||
        ![r.manufacturer,r.model].every(identity)||
        !exactRevision(r.revision)||!date(r.published)||!date(r.retrieved)||
        r.published>r.retrieved||Date.parse(r.retrieved)>Date.now())throw Error();
     reference=r;boardReview();
   }catch(_){
     if(id===boardTicket)boardResult.append(make('p','Reference rejected. Check the format, dates and exact revision.'));
   }
 });
 function releaseCard(key,title,detail,warning){
   const [supplier,published,url]=sources[key],box=make('article','');
   const heading=make('strong',title);
   if(warning)heading.className='snap-warn';
   const link=make('a',supplier+' ↗');
   link.href=url;link.rel='noopener noreferrer';link.target='_blank';
   box.append(heading,make('p',detail),link,make('small','Published '+published+' · Reviewed '+reviewed));
   return box;
 }
 function supplierReview(data){
   const box=make('div','');box.className='snap-sources';
   const system=data.system[1],board=data.board[1],build=system?.[0],branch=build?.split('.')[0];
   const stale=!fresh(current.observed,1)||!fresh(reviewed,30);
   const edition=system?.[1],release=releases.get(branch);
   const scope=release&&['Core','CoreSingleLanguage','Professional','ProfessionalWorkstation','Education','Enterprise','ProfessionalEducation'].includes(edition)&&
      (branch!=='26100'||['Enterprise','Education'].includes(edition));
   const expected=branch+'.10248',events=data.history[1]?.[1].filter(row=>row[1]===kb)||[];
   const latest=events[0];
   // History uses the local source clock. Do not infer ordering within a day.
   const disputed=latest&&(latest[0].slice(0,10)<sources.windows[1]||
     latest[0].slice(0,10)>current.observed.slice(0,10));
   const history=disputed?'History date needs review.':events.length>1?'Multiple history entries. Check for removals.':latest?'Latest label in history · '+latest[2]+' / '+latest[3]+'.':
     'No exact history label available.';
   const agrees=scope&&!disputed&&build===expected&&events.length===1&&latest?.[2]==='INSTALL'&&latest[3]==='SUCCEEDED';
   const title=stale?'Windows · Stale evidence':!scope?'Windows · Scope unresolved':
     agrees?'Windows · Build and history agree':build===expected?'Windows · Build text matches':'Windows · Review build';
   const detail=stale?'Refresh the inventory and check the publication again.':
     !scope?'Confirm Windows edition and release. This record covers 24H2 Enterprise or Education, and 25H2 or 26H2.':
     release+' · Observed '+build+' · Published '+expected+'. '+history;
   box.append(releaseCard('windows',title,detail+' Check Windows Update for replacements and restart status. Installation remains unverified.',stale||!agrees));
   if(board&&['ASUSTeK COMPUTER INC.','ASUS'].includes(board[0])&&board[1]===boardModel){
     box.append(releaseCard('asus',stale?'ASUS · Stale evidence':'ASUS · Revision required',
       'BIOS reading · '+(data.bios[1]?.[0]||'unknown')+'. The model listing does not establish an exact revision. Stop before choosing firmware.',true));
   }
   if(board&&['Gigabyte Technology Co., Ltd.','Gigabyte Technology Co. Ltd.','GIGABYTE'].includes(board[0])&&
      board[1]==='X870E AORUS ELITE WIFI7'){
     const bios=data.bios[1]?.[0];
     if(!stale&&board[3]==='NOT_COMPARED'&&['1.0','1.1'].includes(board[2])&&text(bios,/^F[0-9]{1,3}[a-z]?$/)){
       box.append(releaseCard('gigabyte','GIGABYTE · Revision in scope',
         'Revision '+board[2]+' · Observed '+bios+' · Published F13. '+(bios==='F13'?'Version text matches. ':'Versions differ. ')+
         'Confirm the printed revision, backup, power and recovery procedure. Compatibility and update need remain unknown.',true));
     }else{
       box.append(make('article','GIGABYTE · Stop. Confirm the exact physical revision, BIOS reading and evidence date before choosing firmware.'));
     }
   }
   return box;
 }
 function render(){
   const stale=!fresh(current.observed,1),ageKey=Number(stale)+2*Number(fresh(reviewed,30));
   // An age refresh normally leaves every card, filter and focus position intact.
   if(ageState===ageKey){boardReview();return;}
   ageState=ageKey;results.replaceChildren();
   const data=current.checks,keys=keysFor(current);
   const missing=keys.filter(k=>data[k][0]!=='PASS');
   const partial=k=>['devices','apps','store','hardware'].includes(k)&&data[k][1]?.[0]===true;
   const restart=data.restart[1]?.[0]==='PRESENT';
   const failed=data.history[1]?.[1].some(r=>['FAILED','PARTIAL','ABORTED'].includes(r[3]));
   const priority=stale?'Check the clock and collect a fresh report. This reading is outside the last 24 hours.':
     restart?'Check Windows Update for a restart prompt. Save work before scheduling downtime.':
     failed?'Review incomplete or failed operations in update history and check later events.':
     missing.length?'Review missing evidence first. Do not assume missing components are current.':
     keys.some(partial)?'Some lists are partial. Confirm missing records in Windows before making decisions.':
     'Compare the observations with current supplier guidance before planning work.';
   status.textContent=current.device+' · '+current.observed+' · '+(stale?'STALE':'Within 24 hours at last view')+
     ' · '+(keys.length-missing.length)+' of '+keys.length+' readers returned data';
   const note=make('p',priority);note.className='snap-focus';results.append(note);
   results.append(supplierReview(data));boardFile.disabled=false;boardReview();
   if(prior)results.append(make('p','Compared with '+prior.observed+' · Same alias only. Confirm both reports belong to the same PC.'));
   for(const k of keys.sort((a,b)=>Number(missing.includes(b))-Number(missing.includes(a)))){
     const [state,v]=data[k],[title,source,next]=labels[k],card=document.createElement('details');
     const heading=make('summary',title+' · '+(state==='PASS'?'Observed':state)+' · '+summary(k,v));
     if(!v||partial(k)||(k==='board'&&v[3]==='AMBIGUOUS')||(k==='history'&&failed)||(k==='restart'&&restart))heading.className='snap-alert';
     card.append(heading,make('small',source+' · '+next));
     if(k==='hardware'&&v)hardwareList(card,v,data.memory[1]);
     if(k==='display'&&v&&data.devices?.[1])graphics(card,v,data.devices[1]);
     if(prior?.checks[k]){
       const before=prior.checks[k];
       card.append(make('p','Earlier · '+before[0]+' · '+summary(k,before[1])));
     }
     if(v&&(k==='apps'||k==='devices'))inventory(card,k,v[1],title);
     if(v&&(k==='store'||k==='history'))card.addEventListener('toggle',()=>{
       if(!card.open||card.dataset.loaded||!current)return;
       card.dataset.loaded='yes';
       const list=document.createElement('ol');list.tabIndex=0;
       list.setAttribute('aria-label',title+' records');
       const old=new Map();
       if(k==='store')for(const [family,version] of prior?.checks.store[1]?.[1]||[]){
         old.set(family,old.has(family)?null:version);
       }
       for(const r of v[1]){
         const prev=old.get(r[0]);
         list.append(make('li',r.join(' · ')+(prev&&prev!==r[1]?' · Earlier '+prev:'')));
       }
       card.append(list);
     });
     results.append(card);
   }
   results.append(make('small','Coverage varies. Portable apps, other users and supplier availability remain unknown. Refresh view rechecks evidence age. External links open only when selected.'));
 }
 function clear(){
   ++ticket;ageState=null;current=prior=null;resetBoard();get('compare').open=false;file.value='';refresh.disabled=true;results.replaceChildren();
   status.textContent='Evidence cleared. No report selected.';
 }
 get('clear').addEventListener('click',clear);
 refresh.addEventListener('click',()=>{if(current)render();});
 file.addEventListener('change',async()=>{
   const f=file.files?.[0],previous=current;clear();
   if(!f)return;
   const id=ticket;
   try{
     if(!Number.isInteger(f.size)||f.size<1||f.size>262144)throw Error();
     const raw=await f.text();
     if(id!==ticket)return;
     current=parse(raw,f.size);
     if(previous&&previous.device===current.device&&previous.observed<current.observed)prior=previous;
     refresh.disabled=false;render();
   }catch(_){
     if(id===ticket){clear();status.textContent='Report rejected. Choose an original, bounded Windows report and check the clock.';}
   }
 });
})();
'''
