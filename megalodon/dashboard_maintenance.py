"""Session-only guidance embedded inside the existing INTEL notice review."""

MAINTENANCE_HTML = '''
<details id="maint">
 <summary>Patch &amp; Remediation Center · Guided review</summary>
 <p>Use “Choose Ubuntu notices” to open a file, then match the release and source package to your computer. Use a device alias only. Entries disappear when you change files or reload.</p>
 <label>1 · Notice / release / source / published version
  <select id="maint-target" disabled></select>
 </label>
 <div id="maint-guide" hidden>
  <div id="maint-source"></div>
  <p>The selected file lists this source in a security notice. Check its affected releases and installed binary packages before planning work. A different version may include a backported fix.</p>
  <details><summary>2 · Prepare maintenance and recovery</summary>
   <ol>
    <li>Confirm the notice on Ubuntu’s site separately. Stop if the release, source or support channel differs.</li>
    <li>Save work, verify a restorable backup and plan downtime. Services may stop. Restart requirements are unknown until checked locally.</li>
    <li>Review the proposed changes in Ubuntu Software Updater yourself. Stop on unexpected removals or changes.</li>
    <li>If maintenance fails, keep the error locally. Consult Ubuntu support or your tested recovery plan before retrying.</li>
   </ol>
  </details>
  <p>3 · Reopen the native updater. Check update history, any restart prompt and the installed source version for this release. Recheck after any required restart.</p>
  <div class="maint-grid">
   <label>Device alias<input id="maint-device" maxlength="32" autocomplete="off" spellcheck="false"></label>
   <label>Before · optional<input id="maint-before" maxlength="120" autocomplete="off" spellcheck="false"></label>
   <label>After · optional<input id="maint-after" maxlength="120" autocomplete="off" spellcheck="false"></label>
   <label>Operator report<select id="maint-report">
    <option value="REVIEW_REQUIRED">Needs review</option><option value="PLANNED">Planned</option>
    <option value="USER_REPORTED_INSTALLED">I installed it</option><option value="FAILED">Failed</option>
    <option value="DEFERRED">Deferred</option></select></label>
   <label>Restart prompt<select id="maint-restart"><option>Unknown</option><option>Pending</option><option>None observed</option></select></label>
  </div>
  <div class="ki-actions"><button type="button" id="maint-add">Record observation</button>
   <button type="button" id="maint-clear">Clear session notes</button></div>
 </div>
 <p role="status" id="maint-status"></p>
 <div id="maint-log" hidden>
  <label>Filter history by device<select id="maint-filter"></select></label>
  <p id="maint-count"></p>
  <ol id="maint-history"></ol>
 </div>
</details>
'''

MAINTENANCE_CSS = '''
#maint{border-top:1px solid #416071;margin-top:1rem;overflow-wrap:anywhere}
#maint label{display:grid;gap:.3rem;min-width:0;color:#c7dfed}
#maint input,#maint select{width:100%;min-width:0;max-width:100%;box-sizing:border-box;min-height:44px;background:#071c28;color:#effaff;border:1px solid #648797;border-radius:.5rem;padding:.5rem}
#maint .maint-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,12rem),1fr));gap:.8rem;margin:1rem 0}
#maint-source,#maint-history>li{background:#081e2b;border-left:3px solid #83e7d8;padding:.8rem;margin:.8rem 0}
#maint-history{list-style:none;padding:0}
#maint :focus-visible{outline:3px solid #ffcf91;outline-offset:2px}
#maint-status{color:#9cf2df}
'''

# Runs inside KNOWLEDGE_JS with its validated selection, DOM helpers and link policy.
MAINTENANCE_JS = r'''
 function maintenanceReview(){
   const field=name=>el('maint-'+name),panel=el('maint');
   const target=field('target'),filter=field('filter'),status=field('status');
   let targets=[],history=[];
   function option(value,label){
     const item=node('option',label);
     item.value=value;
     return item;
   }
   function clearInputs(){
     for(const name of ['device','before','after'])field(name).value='';
     field('report').value='REVIEW_REQUIRED';
     field('restart').value='Unknown';
   }
   function clear(){
     history=[];
     clearInputs();
     filter.replaceChildren();
     field('history').replaceChildren();
     field('count').textContent='';
     field('log').hidden=true;
     status.textContent='No independent verification. Installation and support status unknown.';
   }
   function choose(){
     clearInputs();
     const row=targets[target.value];
     field('guide').hidden=!row;
     field('source').replaceChildren();
     status.textContent='Installation unknown. Manual reports cannot verify an update.';
     if(row)field('source').append(
       link('Open Ubuntu site (external) · '+row.id,'https://ubuntu.com/security/notices/'+row.id),
       node('p',row.release+' · '+row.product+' · Published version '+row.version),
       node('small','Selected file · Published '+row.day+' · Retrieval date, authenticity and freshness unknown'));
   }
   function load(){
     if(!panel.open||targets.length||!selection.length)return;
     for(const {id,day,lines} of selection){
       for(const line of new Set(lines)){
         const [release,product,version]=line.split(' · ');
         targets.push({id,day,release,product,version});
       }
     }
     target.replaceChildren(option('','Choose an exact entry'),...targets.map((r,i)=>
       option(String(i),[r.id,r.release,r.product,r.version].join(' · '))));
     target.disabled=false;
     status.textContent='Choose the matching release and source. Applicability unknown.';
   }
   function render(){
     const rows=history.filter(r=>!filter.value||filter.value===r.device);
     const latest=new Map();
     const list=field('history');
     list.replaceChildren();
     for(const r of rows){
       const key=JSON.stringify([r.device,r.id,r.release,r.product]);
       const prior=latest.has(key);
       if(!prior)latest.set(key,r);
       const item=node('li'),details=node('details');
       const next=r.report==='FAILED'?'Review recovery before retrying.':
         r.restart==='Pending'?'Plan downtime and recheck after restart.':
         r.after===r.version?'Reported text matches. Confirm the installed build and support channel independently.':
         'Check the installed source and Ubuntu guidance. Version order alone is inconclusive.';
       item.append(node('strong',r.device+' · '+r.product+' · '+r.state.replaceAll('_',' ')),
         node('p','Before '+(r.before||'unknown')+' → After '+(r.after||'unknown')+' · Published '+r.version),
         node('p',prior?'Earlier observation':next));
       details.append(node('summary','Evidence and limitations'),
         node('p',r.time+' · Operator entry time · '+r.report+' · Restart: '+r.restart),
         node('p','Ubuntu '+r.release+' · '+r.id+' · Published '+r.day+' · Selected file, freshness unknown.'),
         node('p','Unverified. No independent inventory, install or security conclusion. Recovery: use the tested backup plan or Ubuntu support.'));
       item.append(details);
       list.append(item);
     }
     const current=[...latest.values()];
     field('count').textContent=current.length+' current reviews · '+current.filter(r=>r.restart==='Pending').length+
       ' restart prompts · '+current.filter(r=>r.report==='FAILED').length+' failures · Verified completion unknown';
   }
   field('add').addEventListener('click',()=>{
     const row=targets[target.value];
     const [device,before,after,report,restart]=['device','before','after','report','restart'].map(k=>field(k).value);
     if(!row||!/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(device)||
        ![before,after].every(v=>/^[A-Za-z0-9.+:~_-]{0,120}$/.test(v))||
        !['REVIEW_REQUIRED','PLANNED','DEFERRED','FAILED','USER_REPORTED_INSTALLED'].includes(report)||
        !['Unknown','Pending','None observed'].includes(restart)){
       status.textContent='Select a package. Use a short alias with letters, digits, dash or underscore and plain package versions.';
       return;
     }
     if(history.length>=32){status.textContent='32 observations reached. Clear session notes to start over.';return;}
     const state=report!=='FAILED'&&restart==='Pending'?'RESTART_PENDING':report;
     history.unshift({...row,device,before,after,report,restart,state,time:new Date().toISOString(),
       platform:'ubuntu',source:'operator',retrieved:null,verified:false,recovery:'backup-or-supplier'});
     filter.replaceChildren(option('','All devices'),...[...new Set(history.map(r=>r.device))].map(d=>option(d,d)));
     filter.value='';
     field('log').hidden=false;
     render();
     clearInputs();
     status.textContent='Recorded locally for this page only. Independent verification still required.';
   });
   filter.addEventListener('change',render);
   target.addEventListener('change',choose);
   field('clear').addEventListener('click',clear);
   panel.addEventListener('toggle',load);
   return ()=>{
     if(!panel.open&&!targets.length)return;
     clear();
     targets=[];
     target.replaceChildren();
     target.disabled=true;
     field('guide').hidden=true;
     status.textContent='Choose Ubuntu notices to begin.';
     field('source').replaceChildren();
     load();
   };
 }
 const resetMaintenance=maintenanceReview();
'''
