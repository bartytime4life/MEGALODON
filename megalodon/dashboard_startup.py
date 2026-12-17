"""Startup overview composed into Setup; actions use the existing protected route."""

STARTUP_HTML = r'''
<section id="startup-settings" class="startup-panel" aria-labelledby="startup-title">
  <header class="startup-heading">
    <div><h4 id="startup-title" tabindex="-1">After a restart</h4>
      <p id="startup-status" role="status" aria-live="polite">Reading saved settings…</p>
    </div>
    <button type="button" id="startup-check" disabled>Check startup</button>
  </header>
  <div class="startup-cards">
    <article>
      <h5>HUD at sign-in</h5><strong class="setup-indicator" id="startup-login-state">Not checked</strong>
      <p>Applies to your next Linux sign-in.</p>
      <div class="support-config-actions">
        <button type="button" id="startup-enable" hidden disabled>Enable at sign-in</button>
        <button type="button" id="startup-disable" hidden disabled>Turn off at sign-in</button>
      </div>
    </article>
    <article>
      <h5>Background monitoring</h5><strong class="setup-indicator" id="startup-monitor-state">Not checked</strong>
      <p id="startup-collectors"></p><a href="#support-capture-title">Traffic settings →</a>
    </article>
    <article>
      <h5>Saved model</h5><strong class="setup-indicator" id="startup-model-name">Not checked</strong>
      <p id="startup-model-note"></p><a href="#support-model-title">Local AI →</a>
    </article>
  </div>
  <details class="settings-disclosure" id="startup-services">
    <summary id="startup-services-title">Services at boot <span id="startup-service-count">Not checked</span></summary>
    <ul id="startup-service-list" aria-label="Service startup status"><li>Use Check startup to read service status.</li></ul>
    <p class="support-config-note">This starts and enables eligible installed services: Ollama, configured passive Suricata and the ClamAV updater for a configured folder. The updater downloads signatures. Linux may ask for your password.</p>
    <button type="button" id="startup-services-enable" disabled>Enable service startup</button>
  </details>
  <details class="settings-disclosure"><summary>How the other helpers run</summary><p>TShark and Zeek resume with saved background monitoring. Configured Nmap, ClamAV scans and osquery resume on their collection schedules. Lynis and AIDE run when requested. Scapy remains an alternative capture backend; nftables is a command-line tool. No extra application windows open.</p><p>Sign-in startup does not enable a pre-login system HUD. Service activity, capture health, and AI acceptance are separate checks.</p></details>
</section>
'''

STARTUP_CSS = r'''
#workspace-setup :is(.startup-panel,.model-hero) { margin:20px 0; padding:20px; border:1px solid #335465; border-radius:12px; background:#0c202d; }
#workspace-setup :is(.startup-panel,.settings-model) [hidden] { display:none!important; }
#workspace-setup .startup-heading { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
#workspace-setup :is(.startup-heading h4,.model-hero h5) { font-size:1.25rem; margin:0; }
#workspace-setup .startup-panel p { margin:.4rem 0; font-size:.83rem; }
#workspace-setup .startup-cards,#workspace-setup .model-signals { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:12px; margin:16px 0; }
#workspace-setup :is(.startup-cards article,.model-signals div) { min-width:0; padding:15px; background:#081a25; border:1px solid #304b59; border-radius:9px; }
#workspace-setup .startup-cards article { display:flex; flex-direction:column; align-items:flex-start; }
#workspace-setup .startup-cards h5,#workspace-setup .model-signals dt { font-weight:550; font-size:.84rem; color:#bfd4de; margin:0; }
#workspace-setup .setup-indicator { display:flex; gap:.5rem; align-items:baseline; margin:.5rem 0 0; line-height:1.4; font-weight:650; font-size:1rem; color:#cad7df; overflow-wrap:anywhere; max-width:100%; }
#workspace-setup .setup-indicator:before { content:""; flex:0 0 .63rem; height:.63rem; box-sizing:border-box; border-radius:50%; border:2px solid currentColor; }
#workspace-setup .setup-indicator[data-tone="ok"] { color:#8be3ce; }
#workspace-setup .setup-indicator[data-tone="ok"]:before { background:currentColor; }
#workspace-setup .setup-indicator[data-tone="review"] { color:#f3c881; }
#workspace-setup .setup-indicator[data-tone="review"]:before { background:currentColor; border-radius:1px; transform:rotate(45deg); }
#workspace-setup .startup-cards :is(a,.support-config-actions) { margin:auto 0 0; min-height:44px; display:flex; align-items:center; font-size:.85rem; }
#workspace-setup .startup-cards a { text-underline-offset:4px; }
#workspace-setup #startup-service-count { color:#bdeae5; display:inline-block; padding-left:.7rem; font-weight:400; }
#workspace-setup #startup-service-list { padding:0; list-style:none; }
#workspace-setup #startup-service-list li { display:flex; gap:6px 16px; flex-wrap:wrap; justify-content:space-between; padding:10px 0; border-bottom:1px solid #253e49; }
#workspace-setup #startup-service-list small { flex-basis:100%; color:#9db6c1; font-size:.78rem; overflow-wrap:anywhere; }
#workspace-setup #startup-service-list span { color:#ecc68d; font-size:.8rem; }
#workspace-setup #startup-service-list [data-ready="true"] span { color:#b6edda; }
#workspace-setup .model-signals { grid-template-columns:repeat(4,minmax(0,1fr)); margin-bottom:0; }
#workspace-setup #support-model-saved { font-size:1rem; margin:.3rem 0; color:#c3f3e5; overflow-wrap:anywhere; }
#workspace-setup .model-signals dd { font-size:.92rem; }
@media(max-width:1100px) { #workspace-setup .model-signals { grid-template-columns:repeat(2,minmax(0,1fr)); } }
@media(max-width:560px) {
  #workspace-setup .model-signals { gap:.5rem; }
  #workspace-setup .model-signals div { padding:.6rem; }
  #workspace-setup .model-signals dd { font-size:.83rem; gap:.35rem; }
}
@media(max-width:360px) { #workspace-setup .model-signals { grid-template-columns:1fr; } }
#workspace-setup .model-privacy { display:flex; align-items:center; flex-wrap:wrap; gap:8px 14px; margin:12px 0; color:#b9d1da; font-size:.88rem; }
#workspace-setup .model-privacy span { flex:1 1 220px; }
#workspace-setup .model-privacy button { min-height:44px; }
#workspace-setup .model-privacy button[data-visible="true"] { color:#ffe2ac; border-color:#e1ab54; }
#workspace-setup #support-model-saved { overflow-wrap:anywhere; }
#workspace-setup .model-step { padding:20px; margin:14px 0; border:1px solid #29434f; border-radius:8px; background:#0b1c27; }
#workspace-setup .settings-model button[data-next="true"] { border-color:#9be3cb; box-shadow:inset 0 0 0 1px #9be3cb; }
#workspace-setup #support-model-next { overflow-wrap:anywhere; }
#workspace-setup .model-step h6 { font-size:1rem; margin:0 0 12px; }
#workspace-setup .model-step .support-config-actions { margin-bottom:0; }
#workspace-setup .model-step #support-model-test-status { color:#c3e8df; }
#workspace-setup #support-model-authorization { border-radius:8px; margin:18px 0; }
@media(max-width:950px) { #workspace-setup .startup-cards { grid-template-columns:1fr; } }
@media(max-width:560px) { #workspace-setup .startup-panel { padding:16px; } #workspace-setup .model-step,#workspace-setup .model-hero { padding:16px; } }
'''

STARTUP_JS = r'''
  function startupChecked(v){
    if(v===undefined)return;
    if(!object(v)||!stamp(v.checked_at)||!['unchecked','enabled','disabled','unavailable'].includes(v.login)||!text(v.message)||!Array.isArray(v.services)||v.services.length>3)throw Error('Invalid startup status');
    const ids=new Set();
    for(const r of v.services){if(!object(r)||!['qwen','suricata','signatures'].includes(r.id)||ids.has(r.id)||!text(r.name,80)||!text(r.message)||!(r.unit===null||['ollama','snap.ollama.listener','suricata','clamav-freshclam'].includes(r.unit))||!['running','stopped','unknown'].includes(r.active)||!['enabled','disabled','masked','temporary','static','unknown'].includes(r.enabled))throw Error('Invalid service status');ids.add(r.id);}
  }
  // Presentation only. Derive each indicator from the last validated snapshot,
  // not from another indicator or an implicit service/model request.
  function setupSignal(id,value,tone='neutral'){
    const field=el(id);
    if(!field)return;
    if(field.textContent!==value)field.textContent=value;
    if(field.dataset.tone!==tone)field.dataset.tone=tone;
  }
  function testMatchesProfile(m){
    const test=m?.response_test;
    return test?.selection_saved===true&&m.selection_state!=='none'&&m.selection_state!=='invalid'&&
      !m.drift&&test.model===m.model&&test.compute_mode===m.compute_mode;
  }
  function modelSignals(m,draft){
    const show=(id,label,tone)=>{
      setupSignal('model-signal-'+id,label,tone);
      if(id!=='analysis')setupSignal('ai-local-'+id,label,tone);
    };
    const t=m?.response_test;
    el('support-model-test-cancel').hidden=t?.state!=='running';
    el('support-model-test').hidden=t?.state==='running';
    if(!m){
      for(const id of ['profile','ollama','test','analysis'])show(id,'Unavailable');
      return;
    }
    const saved=['saved','configured','restored'].includes(m.selection_state);
    const invalid=m.selection_state==='invalid'||!!m.drift;
    const profile=m.selection_state==='invalid'?'Unreadable':invalid?'Check version':draft?'Unsaved edits':m.selection_state==='restored'?'Restored':
      saved?'Saved':m.selection_state==='none'?'None saved':'Unconfirmed';
    show('profile',profile,invalid||draft?'review':saved?'ok':'neutral');
    const connection=m.connection_state;
    show('ollama',connection==='reachable'?'Reached':['error','unavailable'].includes(connection)?'Not reached':'Not checked',
      connection==='reachable'?'ok':['error','unavailable'].includes(connection)?'review':'neutral');
    const results={idle:'Not run',running:'Testing…',passed:'Passed',failed:'Failed',cancelled:'Cancelled'};
    const result=!t?'Unavailable':draft?'Save first':invalid?'Recheck':
      !testMatchesProfile(m)?'Not verified':results[t.state];
    show('test',result,result==='Passed'?'ok':result==='Failed'?'review':'neutral');
    show('analysis',modelUnbound(m)?'Paused':'Not confirmed');
  }
  function startupRender(v){
    if(!el('startup-settings'))return;
    const s=v.startup,m=v.model,b=v.background;
    const saved=['saved','restored','configured'].includes(m?.selection_state);
    const login={enabled:'On · at user sign-in',disabled:'Off · open manually',unavailable:'Not confirmed',unchecked:'Not checked'};
    const known=s?.checked_at&&['enabled','disabled'].includes(s.login);
    setupSignal('startup-login-state',!s?'Unavailable':!s.checked_at?'Not checked':login[s.login],
      known&&s.login==='enabled'?'ok':s?.login==='unavailable'?'review':'neutral');
    const monitor=!b?'Unavailable':b.state==='failed'?'Needs attention':
      b.enabled?'On · resumes with HUD':'Off · not saved';
    setupSignal('startup-monitor-state',monitor,b?.state==='failed'?'review':b?.enabled?'ok':'neutral');
    const names={nmap:'Nmap',clamav:'ClamAV',osquery:'osquery'};
    const selected=(v.configured_collectors||[]).map(id=>names[id]);
    const activity={running:'Running',starting:'Starting',waiting:'Waiting',failed:'Failed',stopped:'Stopped'};
    el('startup-collectors').textContent=(b?'Now: '+activity[b.state]+'.':'Status not available.')+
      (selected.length?' Saved: '+selected.join(', ')+'.':'');
    const invalid=m?.selection_state==='invalid';
    setupSignal('startup-model-name',!m?'Unavailable':invalid?'Check profile':saved?'Saved model':'None saved',
      invalid||m?.drift?'review':saved?'ok':'neutral');
    el('startup-model-note').textContent=!m?'No model status.':invalid?'Saved settings could not be read.':
      m.drift?'Installed version needs review.':saved?'Remembered, not necessarily loaded.':'Choose a model once to remember it.';
    const status=!s?'Startup status unavailable.':s.checked_at?'Last service check: '+time(s.checked_at):
      'Saved choices are shown automatically. Check startup to read Linux services.';
    if(el('startup-status').textContent!==status)el('startup-status').textContent=status;
    const labels={enabled:'Enabled at boot',disabled:'Off at boot',masked:'Masked',temporary:'Until next reboot',static:'Managed by another unit',unknown:'Not confirmed'};
    const rows=(s?.services||[]).map(r=>{const li=document.createElement('li'),name=document.createElement('strong'),status=document.createElement('span'),detail=document.createElement('small');name.textContent=r.name;status.textContent=labels[r.enabled]+' · '+({running:'running',stopped:'stopped',unknown:'activity unknown'}[r.active]);detail.textContent=r.unit?r.unit+'.service':r.message;li.dataset.ready=String(r.enabled==='enabled'&&r.active==='running');li.append(name,status,detail);return li;});
    if(!rows.length){const li=document.createElement('li');li.textContent=!s?'Service status unavailable.':s.checked_at?'No service results returned.':'Use Check startup to read service status.';rows.push(li);}
    el('startup-service-list').replaceChildren(...rows);
    const count=s?.services.filter(r=>r.enabled==='enabled'&&r.active==='running').length;
    const total=s?.services.length;
    el('startup-service-count').textContent=!s?'Unavailable':!s.checked_at?'Not checked':
      total?count+' of '+total+' enabled and running':'No results';
  }
  function startupControls(blocked){
    if(!el('startup-settings'))return;
    const s=state.valid?state.payload?.startup:null,disabled=blocked||!!working()||!s;
    for(const id of ['startup-check','startup-enable','startup-disable','startup-services-enable'])el(id).disabled=disabled;
    const known=!!s?.checked_at;
    el('startup-enable').hidden=!known||s.login!=='disabled';
    el('startup-disable').hidden=!known||s.login!=='enabled';
    el('startup-enable').disabled=disabled||el('startup-enable').hidden;
    el('startup-disable').disabled=disabled||el('startup-disable').hidden;
  }
'''
