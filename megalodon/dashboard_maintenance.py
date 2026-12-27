"""Session-only guidance embedded inside the existing INTEL notice review."""

from .dashboard_maintenance_snapshot import SNAPSHOT_CSS, SNAPSHOT_HTML, SNAPSHOT_JS

MAINTENANCE_HTML = '''
<details id="maint">
 <summary>Patch &amp; Remediation Center · Ubuntu and Windows</summary>
 ''' + SNAPSHOT_HTML + '''
 <label>Maintenance platform<select id="maint-platform">
  <option value="ubuntu">Ubuntu</option><option value="windows">Windows</option>
 </select></label>
 <p>Use aliases only. Changing the Ubuntu file or reloading clears all session notes.</p>
 <div id="maint-ubuntu">
 <p>Use “Choose Ubuntu notices” to open a file, then match the release and source package to your computer.</p>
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
  <details><summary>Independent local check</summary>
   <p>From a reviewed checkout on the computer, use the terminal helper below. Replace each uppercase label with your own reviewed value. Never paste commands from a notice.</p>
   <code>python3 -B -m megalodon.maintenance_check ubuntu RELEASE BINARY ARCH SOURCE VERSION</code>
   <p>Use the release, source and published version above. Supply the installed binary name and architecture separately. VERIFIED covers only that binary’s installed source version. Other packages, running services and restart status remain unknown.</p>
  </details>
 </div>
 </div>
 <div id="maint-windows" hidden>
  <label>Update channel<select id="maint-channel">
   <option value="os">Windows Update</option>
   <option value="defender">Microsoft Defender</option>
   <option value="store">Microsoft Store</option>
   <option value="driver">Manufacturer driver</option>
   <option value="firmware">BIOS and firmware</option>
  </select></label>
  <div id="maint-os">
  <p>1 · Open Settings → Windows Update → Update history. Check the KB number, result and restart prompt. Compare the edition and OS build in System → About with the supplier’s requirements.</p>
  <p>2 · Save work and verify your backup and recovery options before maintenance. Plan for downtime. If an update fails, keep the error locally and review Windows recovery options before retrying.</p>
  <details><summary>Check the build and update history</summary>
   <p>From the reviewed checkout on Windows, read the build with <code>py -B -m megalodon.maintenance_check windows</code>. Recheck after a required restart. A cumulative update may supersede an older KB.</p>
   <p>For recent local events, add <code>--kb KB_NUMBER</code> using the exact KB label including KB. The check reads at most 64 events. Check the latest operation and result together. A successful removal is different from a successful installation.</p>
   <p>If Microsoft documents a replacement for your release and architecture, also supply <code>--replacement NEW_KB --expected-build BUILD.REVISION</code>. A match supports further review only. Missing history does not mean an update is needed.</p>
   <p>Use the <a href="#ki-timeline">Microsoft publisher timeline</a> for release dates only. Confirm applicability separately in the <a href="https://msrc.microsoft.com/update-guide/" rel="noopener noreferrer" target="_blank">Microsoft Update Guide (external)</a>.</p>
  </details>
  <label>3 · Windows Update reference<input id="maint-kb" maxlength="10" placeholder="KB followed by 6–8 digits" autocomplete="off" spellcheck="false"></label>
  <p>Enter OS builds below as build.revision. This records a manual report only.</p>
  </div>
  <div id="maint-defender" hidden>
   <details><summary>Read the local intelligence version</summary>
    <p>From a reviewed checkout on Windows, run <code>py -B -m megalodon.maintenance_check windows --defender</code>. Compare the UTC timestamp and age in hours. Age alone cannot establish protection or update availability.</p>
   </details>
   <p>In Windows Security → Virus &amp; threat protection → Protection updates, review the security intelligence version and last update time. This helps you check whether threat definitions are being refreshed.</p>
   <p>Record the intelligence version only. Engine and platform versions are separate. Reopen the same view after maintenance. If protection is managed, unavailable or still out of date, consult your administrator or Microsoft support. Leave protection enabled.</p>
  </div>
  <div id="maint-store" hidden>
   <details><summary>List Store-signed packages locally</summary>
    <p>From a reviewed checkout on Windows, run <code>py -B -m megalodon.maintenance_check windows --store</code>. Keep the list private. Only the current user’s first 128 Store-signed main package records are shown. Check the truncation flag and record a short alias here.</p>
   </details>
   <p>Open Microsoft Store → Library or Downloads. Match the app and publisher, then compare its installed version in Settings → Apps or the app’s About screen. An empty list does not prove the app is current.</p>
   <p>Save work and back up local app data before maintenance. The app may close. Reopen it and check its version and data afterward. If it fails, consult the publisher before resetting or removing anything.</p>
  </div>
  <div id="maint-driver" hidden>
   <p>In Device Manager, open the component’s Properties → Driver. Note the provider, version and date. Compare the exact PC model, component, Windows release and architecture with the manufacturer’s official support page.</p>
   <p>For graphics, chipset or network drivers, check the PC maker’s compatibility notes. Save work and prepare recovery media before maintenance. Expect possible display or network interruption and a restart. Recheck the driver and device function afterward. Consult the manufacturer about recovery if it fails.</p>
  </div>
  <div id="maint-firmware" hidden>
   <details><summary>Compare the motherboard identity</summary>
    <p>From a reviewed checkout on Windows, run <code>py -B -m megalodon.maintenance_check windows --board</code>. For a supplier comparison, replace <code>--board</code> with <code>--compare-board "MAKER" "MODEL" "REVISION" REF</code> using manually reviewed values and a short document reference. Even an exact text match leaves firmware compatibility unknown.</p>
   </details>
   <p>Stop if the manufacturer, model or hardware revision is unknown or differs from the supplier documentation. A similar name is insufficient. This panel cannot establish compatibility.</p>
   <p>Review the official recovery procedure, verified backup, reliable power, downtime and access to any required recovery key. Never paste the key here. Compare the version in the manufacturer’s own interface after maintenance. Seek supplier help if recovery is uncertain.</p>
  </div>
  <label id="maint-component-label" hidden>App or component alias · no serial numbers
   <input id="maint-component" maxlength="40" spellcheck="false" autocomplete="off">
  </label>
 </div>
 <div id="maint-entry" hidden>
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

MAINTENANCE_CSS = SNAPSHOT_CSS + '''
#maint{border-top:1px solid #416071;margin-top:1rem;overflow-wrap:anywhere}
#maint code{white-space:normal;overflow-wrap:anywhere}
#maint label:not([hidden]){display:grid;gap:.3rem;min-width:0;color:#c7dfed}
#maint input,#maint select{width:100%;min-width:0;max-width:100%;box-sizing:border-box;min-height:44px;background:#071c28;color:#effaff;border:1px solid #648797;border-radius:.5rem;padding:.5rem}
#maint .maint-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,12rem),1fr));gap:.8rem;margin:1rem 0}
#maint-source,#maint-history>li{background:#081e2b;border-left:3px solid #83e7d8;padding:.8rem;margin:.8rem 0}
#maint-history{list-style:none;padding:0}
#maint :focus-visible{outline:3px solid #ffcf91;outline-offset:2px}
#maint-status{color:#9cf2df}
'''

# Runs inside KNOWLEDGE_JS with its validated selection, DOM helpers and link policy.
MAINTENANCE_JS = SNAPSHOT_JS + r'''
 function maintenanceReview(){
   const field=name=>el('maint-'+name),panel=el('maint');
   const target=field('target'),filter=field('filter'),status=field('status');
   let targets=[],history=[];
   const windows=()=>field('platform').value==='windows';
   const channels=new Map([
     ['os',['Windows Update','Recheck the build and KB history. Supersedence and applicability unknown.']],
     ['defender',['Microsoft Defender','Recheck security intelligence version and last update time.']],
     ['store',['Microsoft Store','Reopen the app and check its publisher, version and data.']],
     ['driver',['Manufacturer driver','Confirm the provider and driver version, then check device function.']],
     ['firmware',['BIOS and firmware','Recheck the hardware revision and firmware version with the supplier.']]
   ]);
   const channel=()=>field('channel').value||'os';
   const followUp=new Map([...channels.values()]);
   function showChannel(){
     clearInputs();
     for(const name of channels.keys())field(name).hidden=name!==channel();
     field('component-label').hidden=['os','defender'].includes(channel());
     status.textContent='Review '+channels.get(channel())[0]+'. Installation unknown.';
   }
   field('channel').addEventListener('change',showChannel);
   function option(value,label){
     const item=node('option',label);
     item.value=value;
     return item;
   }
   function clearInputs(){
     for(const name of ['device','before','after','kb','component'])field(name).value='';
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
     field('entry').hidden=!row&&!windows();
     field('source').replaceChildren();
     status.textContent='Installation unknown. Manual reports cannot verify an update.';
     if(row)field('source').append(
       link('Open Ubuntu site (external) · '+row.id,'https://ubuntu.com/security/notices/'+row.id),
       node('p',row.release+' · '+row.product+' · Published version '+row.version),
       node('small','Selected file · Published '+row.day+' · Retrieval date, authenticity and freshness unknown'));
   }
   function load(){
     if(windows()||!panel.open||targets.length||!selection.length)return;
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
       const key=JSON.stringify([r.platform,r.device,r.id,r.release,r.product]);
       const prior=latest.has(key);
       if(!prior)latest.set(key,r);
       const item=node('li'),details=node('details');
       const next=r.report==='FAILED'?'Review recovery before retrying.':
         r.restart==='Pending'?'Plan downtime and recheck after restart.':
         r.platform==='windows'?followUp.get(r.product):
         r.after===r.version?'Reported text matches. Confirm the installed build and support channel independently.':
         'Check the installed source and Ubuntu guidance. Version order alone is inconclusive.';
       item.append(node('strong',r.device+' · '+r.product+' · '+(r.platform==='windows'?r.id+' · ':'')+r.state.replaceAll('_',' ')),
         node('p','Before '+(r.before||'unknown')+' → After '+(r.after||'unknown')+(r.platform==='ubuntu'?' · Published '+r.version:'')),
         node('p',prior?'Earlier observation':next));
       details.append(node('summary','Evidence and limitations'),
         node('p',r.time+' · Operator entry time · '+r.report+' · Restart: '+r.restart),
         node('p',r.platform==='windows'?r.product+' · '+r.id+' · Operator report only.':'Ubuntu '+r.release+' · '+r.id+' · Published '+r.day+' · Selected file, freshness unknown.'),
         node('p','Unverified. No independent inventory, install or security conclusion. Recovery: use the tested backup plan or supplier support.'));
       item.append(details);
       list.append(item);
     }
     const current=[...latest.values()];
     field('count').textContent=current.length+' current reviews · '+current.filter(r=>r.restart==='Pending').length+
       ' restart prompts · '+current.filter(r=>r.report==='FAILED').length+' failures · Verified completion unknown';
   }
   field('add').addEventListener('click',()=>{
     const kind=channel();
     if(windows()&&!channels.has(kind))return;
     const reference=kind==='os'?field('kb').value.toUpperCase():
       kind==='defender'?'Security intelligence':field('component').value.trim();
     const row=windows()?{id:reference,release:'Windows',product:channels.get(kind)[0],
       version:'',day:null}:targets[target.value];
     const [device,before,after,report,restart]=['device','before','after','report','restart'].map(k=>field(k).value);
     if(windows()&&kind!=='os'&&!/^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,39}$/.test(reference)){
       status.textContent='Enter a short app or component alias without paths or serial numbers.';
       return;
     }
     if(windows()&&kind==='os'&&(!/^KB[0-9]{6,8}$/.test(row.id)||![before,after].every(v=>!v||/^[0-9]{4,6}\.[0-9]{1,10}$/.test(v)))){
       status.textContent='Use KB with 6–8 digits and build.revision or leave the build blank.';
       return;
     }
     if(!row||!/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(device)||
        ![before,after].every(v=>/^[A-Za-z0-9.+:~_-]{0,120}$/.test(v))||
        !['REVIEW_REQUIRED','PLANNED','DEFERRED','FAILED','USER_REPORTED_INSTALLED'].includes(report)||
        !['Unknown','Pending','None observed'].includes(restart)){
       status.textContent='Use a short alias with letters, digits, dash or underscore and plain package versions.';
       return;
     }
     if(history.length>=32){status.textContent='32 observations reached. Clear session notes to start over.';return;}
     const state=report!=='FAILED'&&restart==='Pending'?'RESTART_PENDING':report;
     history.unshift({...row,device,before,after,report,restart,state,time:new Date().toISOString(),
       platform:windows()?'windows':'ubuntu',source:'operator',retrieved:null,verified:false,recovery:'backup-or-supplier'});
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
   function platform(){
     target.value='';
     choose();
     field('ubuntu').hidden=windows();
     field('windows').hidden=!windows();
     if(windows())showChannel();
     else status.textContent='Choose Ubuntu notices to begin.';
     load();
   }
   field('platform').addEventListener('change',platform);
   panel.addEventListener('toggle',load);
   return ()=>{
     if(!panel.open&&!targets.length&&!windows()&&!history.length)return;
     clear();
     targets=[];
     target.replaceChildren();
     target.disabled=true;
     platform();
   };
 }
 const resetMaintenance=maintenanceReview();
'''
