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
     case 'board':return tuple(v,4)&&v.every(label)&&['AMBIGUOUS','NOT_COMPARED'].includes(v[3]);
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
 function render(){
   results.replaceChildren();
   const age=Date.now()-Date.parse(current.observed),stale=age>86400000||age<0;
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
     if(v&&(k==='store'||k==='history')){
       const list=document.createElement('ol');list.tabIndex=0;
       list.setAttribute('aria-label',title+' records');
       const old=prior?.checks.store[1]?.[1];
       for(const r of v[1]){
         const prev=k==='store'&&old?old.filter(p=>p[0]===r[0]):[];
         list.append(make('li',r.join(' · ')+(prev.length===1&&prev[0][1]!==r[1]?' · Earlier '+prev[0][1]:'')));
       }
       card.append(list);
     }
     results.append(card);
   }
   results.append(make('small','Coverage varies. Portable apps, other users and supplier availability remain unknown. Refresh view recalculates age only.'));
 }
 function clear(){
   ++ticket;current=prior=null;file.value='';refresh.disabled=true;results.replaceChildren();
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
