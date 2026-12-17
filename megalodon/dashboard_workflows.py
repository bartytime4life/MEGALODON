"""Local-only background workflow presentation over bounded observed status."""
import re

from .dashboard_action_plane import ACTION_HTML
from . import dashboard_zeek
from .dashboard_integrations import INTEGRATIONS_HTML


def local_workflow_script(script: str) -> str:
    """Resolve the current local renderer when shared filter handlers run."""
    return script.replace(
        "addEventListener('input', renderIntegrationMap)",
        "addEventListener('input', () => renderIntegrationMap())",
    ).replace(
        "addEventListener('change', renderIntegrationMap)",
        "addEventListener('change', () => renderIntegrationMap())",
    )


def compose_workflows(html: str) -> str:
    """Keep the compatibility reference separate from current workflow observations."""
    source = INTEGRATIONS_HTML
    before, advanced = source.split(ACTION_HTML, 1)
    advanced = ACTION_HTML + advanced
    cards = '<div class="integration-cards" id="integrations-cards" aria-busy="false"></div>'
    advanced = advanced.replace(cards, '')
    moved = []
    for control in ('integrations-query', 'integrations-status-filter'):
        pattern = r'<label class="field" for="' + control + r'">.*?</label>'
        match = re.search(pattern, advanced, re.S)
        if not match:
            raise AssertionError('workflow filter missing')
        moved.append(match.group())
        advanced = advanced.replace(match.group(), '')
    clear = '<button id="integrations-clear" type="button" class="button-secondary">Clear map filters</button>'
    advanced = advanced.replace(clear, '')
    filters = moved[0] + '''<label class="field" for="integrations-status-filter"><span>Workflow status</span><select id="integrations-status-filter"><option value="ALL">All tools</option><option value="attention">Needs review</option><option value="connected">Data connected</option><option value="saved_result">Saved result available</option><option value="collecting">Collecting</option><option value="ready">Ready</option><option value="stopped">Configured · stopped</option><option value="standby">Standby alternative</option><option value="needs_setup">Needs setup</option><option value="unavailable">Unavailable</option><option value="error">Error</option></select></label>''' + clear.replace('Clear map filters', 'Clear filters')
    advanced = advanced.replace('id="integrations-status"', 'id="workflow-reference-status"')
    advanced = advanced.replace('<h3 id="support-app-launch-title">Open desktop support apps</h3>', '<h3 id="support-app-launch-title">Optional desktop apps</h3>')
    before = before.replace('Actions &amp; apps', 'Background tools').replace('No profile loaded', 'Local status · not checked')
    before = re.sub(r'(<h2 id="integrations-title".*?</h2>)<p>.*?</p>', r'\1<p>See what each local tool is doing and which data has reached MEGALODON.</p>', before, count=1, flags=re.S)
    overview = '''
    <div class="workflow-overview" role="group" aria-label="Filter background tool activity" aria-describedby="workflows-overview-note">
      <button id="workflows-show-ALL" class="workflow-overview-item" type="button" aria-pressed="true"><span>All tools</span><strong id="workflows-count-ALL">—</strong><small>Observed in this HUD</small></button>
      <button id="workflows-show-attention" class="workflow-overview-item" type="button" aria-pressed="false" disabled><span>Needs review</span><strong id="workflows-count-attention">—</strong><small>Flagged results, errors or setup gaps</small></button>
      <button id="workflows-show-collecting" class="workflow-overview-item" type="button" aria-pressed="false" disabled><span>Collecting</span><strong id="workflows-count-collecting">—</strong><small>Work reported in progress</small></button>
      <button id="workflows-show-saved_result" class="workflow-overview-item" type="button" aria-pressed="false" disabled><span>Saved results</span><strong id="workflows-count-saved_result">—</strong><small>Completed checks to inspect</small></button>
    </div>
    <p id="workflows-overview-note" class="workflow-explainer">Waiting for local observations. Tool counts are not threat counts or a safety score. A tool can need review while collecting.</p>
    '''
    local = before + dashboard_zeek.HTML + overview + '''
    <nav class="workflow-actions" aria-label="Background tool controls"><a class="companion-button" href="#support-apps-title">Start background tools</a><a href="#support-config-title" id="workflows-configure">Configure apps</a><a href="#live-globe-title">Monitoring start / stop</a><button type="button" id="workflows-refresh">Refresh status</button></nav>
    <p class="workflow-explainer">Normal startup uses background commands. No Wireshark, Zenmap or ClamTk windows open.</p>
    <section class="scanner-check" aria-labelledby="scanner-check-title">
      <h3 id="scanner-check-title">Is my file scanner working?</h3>
      <p>ClamAV scans a copy of the harmless EICAR test file and an ordinary file. This checks the scanner installed on this PC.</p>
      <details><summary>Get the test file first</summary><p>Save the official 68-byte <strong>eicar.com</strong> file in your Downloads folder.
      If your browser or another security tool blocks it, leave that protection on. ClamAV needs the file to complete this check.
      <a href="https://www.amtso.org/feature-settings-check-download-of-malware/" target="_blank" rel="noreferrer noopener">AMTSO instructions (opens a new tab)</a></p></details>
      <button type="button" id="scanner-check-run" disabled>Check my file scanner</button>
      <p id="scanner-check-status" role="status">Waiting for local scanner status.</p>
      <p id="scanner-check-counts"></p><small id="scanner-check-version"></small>
    </section>
    <div class="integration-controls workflow-filters">''' + filters + '''</div>
    <p class="reference-status workflow-status" id="integrations-status" role="status" aria-live="polite" aria-atomic="true">Checking local workflow status…</p>
    ''' + cards + '''
    <p class="workflow-explainer">Sensor counts are bounded source summaries. They are separate from HUD packet totals and admitted detector findings.</p>
    <details class="workflow-advanced"><summary>Advanced actions, desktop apps and capability reference</summary>''' + advanced.rsplit('</section>', 1)[0] + '</details></section>'
    result = html.replace(INTEGRATIONS_HTML, local)
    result = result.replace('Start installed support apps and configured collectors', 'Start installed background tools and configured collectors').replace('Support apps control in the HUD', 'Background tools control in the HUD')
    return result.replace('<strong id="room-overall">Unknown</strong>',
                          '<strong id="room-overall">Unknown</strong>' + dashboard_zeek.SHORTCUT, 1)


WORKFLOWS_CSS = r'''
.scanner-check {margin:1rem 22px;padding:1rem 1.15rem;border:1px solid #355361;border-radius:10px;background:#102631;color:#d7e7eb;overflow-wrap:anywhere}
.scanner-check h3,.scanner-check p {margin:.3rem 0}.scanner-check details {margin:.65rem 0}.scanner-check a {color:#a9ece5}
.scanner-check button {min-height:44px;margin:.4rem 0}.scanner-check small {color:#bdd0db}
.workflow-actions { display:flex; flex-wrap:wrap; gap:.8rem 1.2rem; align-items:center; padding:.4rem 22px 0; }
.workflow-actions a { color:#a9ece5; font-size:.9rem; text-underline-offset:3px; }
.workflow-actions button { margin-left:auto; min-height:44px; }
.workflow-explainer { padding:0 22px; color:#bdd0db; font-size:.875rem; line-height:1.6; }
.workflow-status { min-height:1.6em; }
.workflow-overview { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:1px; margin:0 22px 1rem; border:1px solid #355361; background:#355361; }
.workflow-overview-item { display:grid; gap:.45rem; min-width:0; padding:1rem 1.1rem; border:0; border-radius:0; background:#0b1e29; color:#c9d9e2; text-align:left; white-space:normal; font:inherit; }
.workflow-overview-item > span { font-size:.875rem; font-weight:650; }
.workflow-overview-item > strong { font-size:2rem; line-height:1.1; font-variant-numeric:tabular-nums; color:#edf7f7; }
.workflow-overview-item > small { color:#a9becb; font-size:.8rem; line-height:1.4; }
.workflow-overview-item[aria-pressed="true"] { background:#12323d; box-shadow:inset 0 -3px #a2efda; }
.workflow-overview-item:not(:disabled):hover { background:#12323d; }
.workflow-overview-item:focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; position:relative; z-index:1; }
.workflow-overview-item:disabled { opacity:.65; cursor:default; }
#workflows-show-attention > strong { color:#f0cc8c; }
.workflow-card { border-radius:5px; border-color:#355361; background:#0b1e29; }
.workflow-card > summary { grid-template-columns:minmax(10rem,1fr) auto; padding:1rem; min-height:84px; }
.workflow-card .integration-title { font-size:1rem; font-weight:650; }
.workflow-card .integration-zone { color:#9bb7c5; font-size:.75rem; font-weight:500; letter-spacing:0; text-transform:none; }
.workflow-role { display:block; color:#c6dce4; font-size:.825rem; line-height:1.5; }
.workflow-preview { display:block; grid-column:1 / -1; font-size:.875rem; font-weight:400; color:#b5cbd7; line-height:1.5; overflow-wrap:anywhere; }
.workflow-result-link { display:inline-block; min-height:44px; padding:.6rem 0; color:#a9ece5; text-underline-offset:3px; }
.workflow-state { justify-self:end; border:1px solid #607b89; border-radius:3px; padding:.3rem .55rem; color:#c9d9e2; font-size:.85rem; }
.workflow-card[data-state="connected"] .workflow-state { color:#a2efda; border-color:#559b85; }
.workflow-card[data-state="collecting"] .workflow-state { color:#a5def1; border-color:#52879d; }
.workflow-card[data-state="needs_setup"] .workflow-state,.workflow-card[data-state="needs_review"] .workflow-state,.workflow-card[data-review-required="true"] .workflow-state,.workflow-card[data-state="error"] .workflow-state { color:#f0cc8c; border-color:#a38750; }
.workflow-metrics { display:flex; flex-wrap:wrap; gap:.4rem 1.4rem; grid-column:1 / -1; margin:.2rem 0 0; font-size:.875rem; color:#b5cbd7; }
.workflow-metrics strong { color:#e1f1f6; font-weight:600; font-variant-numeric:tabular-nums; }
.workflow-message { margin:0 0 .5rem; color:#cee0e8; line-height:1.6; font-size:.925rem; }
.workflow-time { display:block; margin:.5rem 0 .8rem; color:#a9becb; font-size:.825rem; }
.workflow-reference { border-top:1px solid #355361; padding-top:.3rem; }
.workflow-reference > summary { cursor:pointer; min-height:44px; padding:.7rem 0; color:#9fc4d2; font-size:.875rem; }
.workflow-card .integration-card-body { padding:1rem; }
.workflow-advanced { margin:1rem 22px; border-top:1px solid #375361; }
.workflow-advanced > summary { padding:1rem 0; cursor:pointer; color:#b6d1dc; font-size:.925rem; min-height:44px; }
.workflow-actions :is(a,button):focus-visible,.workflow-card summary:focus-visible,.workflow-advanced > summary:focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; }
@media(max-width:600px) { .workflow-actions { padding:0 14px; gap:.65rem 1rem; } .workflow-actions button { margin-left:0; } .workflow-explainer { padding:0 14px; } .workflow-advanced { margin:1rem 14px; } .workflow-card > summary { grid-template-columns:1fr; gap:.65rem; } .workflow-state { justify-self:start; } }
@media(max-width:760px) { .workflow-overview { grid-template-columns:repeat(2,minmax(0,1fr)); } }
@media(max-width:600px) { .workflow-overview { margin-inline:14px; } .workflow-overview-item { padding:.85rem; } }
'''

WORKFLOWS_JS = r'''
(() => {
  if(typeof localHudLaunch==='undefined'||!byId('workflows-refresh'))return;
  const ids=['core','tshark','zeek','suricata','scapy','nftables','clamav','osquery','qwen','nmap','lynis','aide'];
  const names={core:'MEGALODON',tshark:'TShark',zeek:'Zeek',suricata:'Suricata',scapy:'Scapy',nftables:'nftables',clamav:'ClamAV',osquery:'osquery',qwen:'Local AI',nmap:'Nmap',lynis:'Lynis',aide:'AIDE'};
  const roles={core:'Local evidence and storage',tshark:'Accepted packet metadata',zeek:'Sampled connection context',suricata:'Recent sensor context',scapy:'Alternative capture engine',nftables:'Operator-reviewed containment',clamav:'Completed file-scan summary',osquery:'Installed package inventory',qwen:'Local explanations · advisory',nmap:'Completed network inventory',lynis:'Host configuration review',aide:'File integrity comparison'};
  const destinations={core:['storage-evidence-title','Inspect evidence store'],tshark:['room-traffic-title','Inspect packet observations'],zeek:['setup-app-zeek','Review Zeek setup'],suricata:['room-findings-title','Review saved findings'],scapy:['setup-app-scapy','Review capture alternative'],nftables:['setup-app-nftables','Review containment setup'],clamav:['clamav-title','Inspect saved scan summary'],osquery:['osquery-title','Inspect saved package inventory'],qwen:['support-model-title','Review local model'],nmap:['inventory-title','Inspect saved network inventory'],lynis:['support-host-security','Inspect host findings'],aide:['support-host-security','Inspect host findings']};
  const overviewFilters=['ALL','attention','collecting','saved_result'];
  const attention=new Set(['error','needs_review','needs_setup','unavailable','stopped']);
  const labels={connected:'Data connected',saved_result:'Saved result available',collecting:'Collecting',ready:'Ready',stopped:'Configured · stopped',standby:'Standby alternative',needs_setup:'Needs setup',needs_review:'Review required',unavailable:'Unavailable',error:'Error'};
  const view={payload:null,failed:false,pending:false,visible:false,timer:null,lastAt:0,open:new Set(),reference:new Set()};
  const workspace=byId('workspace-interfaces');
  const visible=()=>!document.hidden&&!(workspace&&workspace.hidden)&&(typeof IntersectionObserver==='undefined'||view.visible);
  const fresh=()=>view.payload&&!view.failed&&Date.now()-view.lastAt<15000&&Date.now()-Date.parse(view.payload.observed_at)<30000;
  const text=(value,max)=>typeof value==='string'&&value.length<=max&&!/[\x00-\x1f\x7f]/.test(value);
  const stamp=value=>text(value,40)&&/Z$/.test(value)&&Number.isFinite(Date.parse(value));
  const time=value=>new Date(value).toISOString().replace('T',' ').replace('.000Z',' UTC');
  let submittingCheck=false, checkError='', acceptedCheck=null;
  function validCheck(c){
    if(!c||!['idle','running','recognized','missed','unavailable'].includes(c.state)||!text(c.message,512))return false;
    if(c.state==='idle')return c.run_id===null&&c.finished_at===null;
    if(typeof c.run_id!=='string'||!/^[0-9a-f]{16}$/.test(c.run_id))return false;
    if(c.state==='running')return c.finished_at===null;
    if(!stamp(c.finished_at)||(c.engine!=null&&!/^\d+(?:\.\d+){1,3}$/.test(c.engine))
       ||(c.database!=null&&!/^[1-9]\d{0,9}$/.test(c.database)))return false;
    const count=x=>x==null||(x.scanned===1&&[0,1].includes(x.matched));
    if(!count(c.clean)||!count(c.test))return false;
    if(c.state==='recognized'||c.state==='missed')return c.clean?.matched===0&&c.test?.matched===(c.state==='recognized'?1:0);
    return true;
  }
  function showCheck(){
    const c=view.payload?.scanner_check, current=fresh()&&validCheck(c);
    byId('scanner-check-run').disabled=!current||view.pending||submittingCheck||acceptedCheck||c?.state==='running';
    byId('scanner-check-status').textContent=checkError||(submittingCheck?'Requesting a check…':acceptedCheck?'Check requested. Waiting for the result…':
      current?c.message:view.failed?'Scanner status unavailable. Refresh to try again.':'Waiting for local scanner status.');
    const report=current&&!submittingCheck&&!acceptedCheck&&!checkError&&c.finished_at;
    byId('scanner-check-counts').textContent=report?[['Ordinary file',c.clean],['Test file',c.test]].filter(([,x])=>x).map(([label,x])=>label+': '+x.matched+' of '+x.scanned+' flagged').join(' · '):'';
    byId('scanner-check-version').textContent=report?['Last check '+time(c.finished_at),c.engine?'ClamAV '+c.engine:'',c.database?'Signatures '+c.database:''].filter(Boolean).join(' · '):'';
  }
  function checked(value){
    if(!value||value.schema!=='megalodon-support-workflows-v1'||value.mode!=='background'||!stamp(value.observed_at)||Date.parse(value.observed_at)>Date.now()+5000||!Array.isArray(value.tools)||value.tools.length>12)throw Error('Invalid workflow status');
    const seen=new Set();for(const row of value.tools){if(!row||!ids.includes(row.id)||seen.has(row.id)||!text(row.name,80)||!row.name.length||(!Object.hasOwn(labels,row.state)||row.state==='saved_result')||(row.review_required!==undefined&&typeof row.review_required!=='boolean')||!text(row.message,512)||(row.updated_at!==null&&(!stamp(row.updated_at)||Date.parse(row.updated_at)>Date.parse(value.observed_at)+5000))||!Array.isArray(row.metrics)||row.metrics.length>6||!row.metrics.every(metric=>metric&&text(metric.label,64)&&metric.label.length>0&&Number.isFinite(metric.value)&&text(metric.unit,32)))throw Error('Invalid workflow row');seen.add(row.id);}
    return value;
  }
  const periodic=new Set(['clamav','osquery','nmap','lynis','aide']);
  const displayState=row=>!fresh()?'unavailable':periodic.has(row.id)&&row.state==='connected'?'saved_result':row.state;
  const matches=(row,filter)=>filter==='ALL'||(filter==='attention'?(attention.has(displayState(row))||(fresh()&&row.review_required===true)):displayState(row)===filter);
  const aiLabels={connected:'Recent AI response',ready:'Model available',collecting:'Checking or working',needs_setup:'AI setup needed',error:'AI unavailable'};
  const displayLabel=row=>fresh()?(row.id==='qwen'&&Object.hasOwn(aiLabels,displayState(row))?aiLabels[displayState(row)]:labels[displayState(row)])+(row.review_required===true&&displayState(row)!=='needs_review'?' · review required':''):'Status unavailable';
  const timeLabel=row=>row.id==='tshark'?'Capture started':row.id==='clamav'?'Result saved':periodic.has(row.id)?'Result completed':row.id==='qwen'?'Model checked':'Source updated';
  function age(value){const seconds=Math.max(0,Math.floor((Date.now()-Date.parse(value))/1000));return seconds<60?seconds+'s ago':seconds<3600?Math.floor(seconds/60)+'m ago':seconds<86400?Math.floor(seconds/3600)+'h ago':Math.floor(seconds/86400)+'d ago';}
  function overview(filter){
    for(const key of overviewFilters){const button=byId('workflows-show-'+key);button.setAttribute('aria-pressed',String(filter===key));button.disabled=key!=='ALL'&&!fresh();byId('workflows-count-'+key).textContent=fresh()?String(view.payload.tools.filter(row=>matches(row,key)).length):'—';}
    byId('workflows-overview-note').textContent=fresh()?'Select a count to focus the list. Counts cover all tools; search narrows the matches. Saved results can be old; inspect their source times. Tool counts are not threat counts or a safety score. A tool can need review while collecting.':'Current activity counts are unavailable. Refresh status to check again; retained observations do not prove tools are running.';
  }
  const originalCard=integrationCard;
  function card(row){
    const item=document.createElement('details');item.className='integration-card workflow-card';item.dataset.state=displayState(row);item.dataset.reviewRequired=String(fresh()&&row.review_required===true);item.open=view.open.has(row.id);
    item.addEventListener('toggle',()=>{if(item.open)view.open.add(row.id);else view.open.delete(row.id);});
    const summary=document.createElement('summary'),identity=textNode('span','','integration-identity');
    identity.append(textNode('span',names[row.id],'integration-title'),textNode('span',roles[row.id],'workflow-role'),textNode('span',row.updated_at?timeLabel(row)+' '+time(row.updated_at)+' · '+age(row.updated_at):timeLabel(row)+' · time unavailable','integration-zone'));
    summary.append(identity,textNode('span',displayLabel(row),'workflow-state'));
    summary.append(textNode('span',(fresh()?'':'Last observation: ')+row.message,'workflow-preview'));
    if(fresh()&&row.metrics.length){const metrics=textNode('span','','workflow-metrics');if(periodic.has(row.id))metrics.append(textNode('span','Saved result'));for(const metric of row.metrics){const part=textNode('span',metric.label+' ');part.append(textNode('strong',new Intl.NumberFormat(undefined,{maximumFractionDigits:2}).format(metric.value)+(metric.unit?' '+metric.unit:'')));metrics.append(part);}summary.append(metrics);}
    const body=textNode('div','','integration-card-body');body.append(textNode('p',(fresh()?'':'Last observation: ')+row.message,'workflow-message'));
    const destination=destinations[row.id],link=textNode('a',destination[1],'workflow-result-link');link.href='#'+destination[0];body.append(link);
    const when=textNode('time','View checked '+time(view.payload.observed_at)+(fresh()?'':' · refresh needed'),'workflow-time');when.setAttribute('datetime',view.payload.observed_at);body.append(when);
    const index=ids.indexOf(row.id),reference=integrationState.snapshot?.workflows.find(entry=>entry.id===integrationIds[index]);
    if(reference){const detail=originalCard(reference);detail.className='workflow-reference';detail.open=view.reference.has(row.id);detail.firstElementChild.replaceChildren(textNode('span','Capability reference · '+integrationStatuses[reference.selected_status]));detail.addEventListener('toggle',()=>{if(detail.open)view.reference.add(row.id);else view.reference.delete(row.id);});body.append(detail);}
    item.append(summary,body);return item;
  }
  renderIntegrationMap=function(){
    const payload=view.payload,query=byId('integrations-query').value.slice(0,160).trim().toLowerCase(),filter=byId('integrations-status-filter').value;
    overview(filter);
    showCheck();
    const rows=payload?payload.tools.filter(row=>matches(row,filter)&&(!query||[names[row.id],roles[row.id],row.name,row.message,displayLabel(row),...row.metrics.map(metric=>metric.label)].some(value=>value.toLowerCase().includes(query)))):[];
    if(typeof deskLenses!=='undefined'){
      const points=fresh()?rows.map(row=>({id:row.id,name:names[row.id],state:displayState(row),
        label:displayLabel(row),attention:matches(row,'attention')})):[];
      deskLenses.sensors(points,id=>{
        const i=points.findIndex(p=>p.id===id);
        const item=byId('integrations-cards').children[i];
        if(i<0||!fresh()||!item?.matches('details'))return;
        item.open=true;item.querySelector('summary')?.focus();item.scrollIntoView({block:'nearest'});
      });
    }
    const children=rows.map(card);if(!children.length)children.push(textNode('p',payload?(payload.tools.length?'No tools match these filters.':'No tool observations were returned.'):(view.failed?'Local workflow status is unavailable. Refresh to try again.':'Checking local workflow status…'),'integration-empty'));
    byId('integrations-cards').replaceChildren(...children);byId('integrations-cards').setAttribute('aria-busy',view.pending?'true':'false');
    byId('integrations-profile').textContent=payload?'Local background view':'Local status · not checked';
    byId('integrations-status').textContent=payload?(fresh()?`${rows.length} of ${payload.tools.length} tools · checked ${time(payload.observed_at)}`:`Status unavailable · last view ${time(payload.observed_at)}. Refresh before relying on these observations.`):(view.failed?'Unable to read local workflow status.':'Checking local workflow status…');
    if(!visible()&&payload)byId('integrations-status').textContent='View updates paused. Background tools continue on this PC. Last check '+time(payload.observed_at)+'.';
    if(byId('workflow-reference-status'))byId('workflow-reference-status').textContent=integrationViewStatus(integrationState.snapshot?.workflows.length||0);
    byId('workflows-refresh').disabled=view.pending;
  };
  function cancel(){if(view.timer!==null)clearTimeout(view.timer);view.timer=null;}
  function schedule(){cancel();if(visible())view.timer=setTimeout(read,5000);}
  async function body(response, limit=65536){if(Number(response.headers.get('content-length'))>limit)throw Error('Response too large');if(response.body&&response.body.getReader){const reader=response.body.getReader(),parts=[];let length=0;try{while(true){const part=await reader.read();if(part.done)break;length+=part.value.byteLength;if(length>limit)throw Error('Response too large');parts.push(part.value);}}catch(error){await reader.cancel();throw error;}const bytes=new Uint8Array(length);let offset=0;for(const part of parts){bytes.set(part,offset);offset+=part.byteLength;}return JSON.parse(new TextDecoder().decode(bytes));}const content=await response.text();if(new TextEncoder().encode(content).length>limit)throw Error('Response too large');return JSON.parse(content);}
  async function read(){if(view.pending||submittingCheck||!visible())return;cancel();view.pending=true;renderIntegrationMap();const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),8000);try{const response=await fetch('/api/support-workflows',{method:'GET',credentials:'same-origin',cache:'no-store',headers:{'X-Megalodon-Check':'1'},signal:controller.signal});if(!response.ok)throw Error('Unavailable');view.payload=checked(await body(response));if(acceptedCheck){if(view.payload.scanner_check?.run_id!==acceptedCheck)checkError='The requested result is no longer current. Refresh status to see the latest check.';acceptedCheck=null;}view.failed=false;view.lastAt=Date.now();}catch(_){view.failed=true;}finally{clearTimeout(timeout);view.pending=false;renderIntegrationMap();schedule();}}
  function sync(){cancel();if(visible())read();else renderIntegrationMap();}
  async function checkScanner(){
    if(!visible()||byId('scanner-check-run').disabled||submittingCheck)return;
    cancel();submittingCheck=true;checkError='';showCheck();
    const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),10000);
    const options={credentials:'same-origin',cache:'no-store',signal:controller.signal};
    try{
      const session=await fetch('/api/support-config',{...options,headers:{'X-Megalodon-Check':'1'}});
      if(!session.ok)throw Error();
      const token=(await body(session,1048576)).token;
      if(typeof token!=='string'||!/^[A-Za-z0-9_-]{32}$/.test(token))throw Error();
      const reply=await fetch('/api/support-config',{...options,method:'POST',headers:{'Content-Type':'application/json','X-Megalodon-Config-Token':token},body:JSON.stringify({action:'clamav_self_check'})});
      if(reply.status===409)checkError='Another local check is running. Try again when it finishes.';
      else if(reply.status!==202)throw Error();
      else{
        const id=(await body(reply,1048576)).scanner_check_id;
        if(typeof id!=='string'||!/^[0-9a-f]{16}$/.test(id))throw Error();
        acceptedCheck=id;
      }
    }catch(_){checkError='Could not confirm the request. Refresh status to see whether the check started.';}
    finally{clearTimeout(timeout);submittingCheck=false;showCheck();await read();}
  }
  byId('scanner-check-run').addEventListener('click',checkScanner);
  byId('workflows-refresh').addEventListener('click',()=>{checkError='';acceptedCheck=null;read();});
  for(const key of overviewFilters)byId('workflows-show-'+key).addEventListener('click',()=>{if(byId('workflows-show-'+key).disabled)return;byId('integrations-status-filter').value=key;renderIntegrationMap();});
  byId('workflows-configure').addEventListener('click',()=>{if(window.megalodonSupportConfiguration)window.megalodonSupportConfiguration.open();});
  document.addEventListener('visibilitychange',sync);
  if(typeof MutationObserver!=='undefined'&&workspace)new MutationObserver(sync).observe(workspace,{attributes:true,attributeFilter:['hidden']});
  if(typeof IntersectionObserver!=='undefined')new IntersectionObserver(entries=>{view.visible=entries.some(entry=>entry.isIntersecting);sync();},{root:byId('workspace-content'),rootMargin:'80px'}).observe(workspace||byId('integrations-cards'));
  renderIntegrationMap();if(typeof IntersectionObserver==='undefined')read();
})();
'''

WORKFLOWS_CSS += dashboard_zeek.CSS
WORKFLOWS_JS += dashboard_zeek.JS
