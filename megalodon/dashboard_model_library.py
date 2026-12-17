"""Download/staging controls composed into the protected Setup workflow."""

MODEL_LIBRARY_HTML = r'''
      <details id="model-library-options" class="settings-disclosure"><summary>Advanced: model files and downloads <small id="model-library-summary">Optional tools for existing files or staged downloads.</small></summary>
      <div class="model-library" aria-labelledby="model-library-title">
        <h5 id="model-library-title">Model library</h5>
        <p class="support-config-note">Use existing Ollama files first. File availability, byte verification and runtime acceptance are separate.</p>
        <label for="model-library-store">Existing Ollama file location</label><select id="model-library-store" disabled></select>
        <label for="model-library-profile">Offline verification budget</label><select id="model-library-profile"><option value="standard">Standard · 32 GiB / 120 seconds</option><option value="large-local">Large local · 96 GiB / 300 seconds</option></select>
        <button id="model-library-reuse" type="button" disabled>Use existing files · verify saved model</button>
        <ul id="model-library-local" aria-label="Existing local model references"></ul>
        <p id="model-library-acceptance" class="support-config-note">Runtime acceptance: held (UNBOUND). Checking or downloading files does not activate Local AI.</p>
        <p>Already installed in Ollama? Use <strong>Refresh installed models</strong> above. Those files stay in place.</p>
        <p>Or download a pinned GGUF file to this computer. MEGALODON keeps the file and its staging history locally. Staging does not import it into Ollama, select it, or enable responses.</p>
        <label for="model-library-select">Download catalog</label><select id="model-library-select" disabled><option value="">Loading catalog…</option></select>
        <p id="model-library-source" class="support-config-note"></p>
        <div class="support-config-actions"><button id="model-library-review-source" type="button" disabled>Review source online</button><button id="model-library-review-license" type="button" disabled>Read license online</button></div>
        <p id="model-library-review-note" class="support-config-note">Opens Hugging Face in a new tab. Reviewing does not confirm or start a download.</p>
        <p id="model-library-space" class="support-config-note">Available space has not been checked.</p>
        <details class="settings-disclosure"><summary>File verification details</summary><p id="model-library-pin" class="support-config-note"></p><p class="support-config-note">Files: ~/.local/share/megalodon/model-library. SHA-256 checks file identity against the catalog; it does not establish model safety, loaded identity, or acceptance.</p></details>
        <label class="model-library-consent" for="model-library-online"><input id="model-library-online" type="checkbox" disabled> Download this file from Hugging Face to this computer.</label>
        <div class="support-config-actions"><button id="model-library-download" type="button" class="support-config-primary" disabled>Download &amp; stage</button><button id="model-library-check" type="button" disabled>Check staged files and space</button><button id="model-library-cancel" type="button" disabled>Stop staging or check</button></div>
        <progress id="model-library-progress" aria-label="Model download progress" max="1" value="0" hidden></progress>
        <p id="model-library-status" role="status" aria-live="polite" class="support-config-note">No staging action has run.</p>
        <ul id="model-library-models" aria-label="Staged model files"></ul>
        <ul id="model-library-history" aria-label="Recent staging jobs"></ul>
        <p class="support-config-note">One transfer at a time. No automatic downloads, resume, or activation. Cancellation removes partial staging bytes after the current bounded read returns. Every catalog entry is one pinned publisher file; adding other downloads requires reviewed source and file pins.</p>
      </div>
      </details>
'''

MODEL_LIBRARY_CSS = r'''
#model-library-options .model-library { margin-top:12px; padding-top:0; border-top:0; }
#model-library-options summary small { display:block; color:#a9c6cf; font-size:.8rem; font-weight:normal; margin-top:4px; }
.model-library { margin-top:28px; padding-top:24px; border-top:1px solid #355464; }
.model-library .model-library-consent { display:flex; align-items:center; gap:10px; }
.model-library input[type="checkbox"] { width:20px; max-width:20px; min-height:20px; flex:none; }
.model-library progress { width:100%; max-width:560px; accent-color:#88e0cb; }
.model-library #model-library-pin { overflow-wrap:anywhere; }
.model-library ul { padding-left:20px; font-size:.8rem; color:#b7ccd8; }
'''

# Runs inside SUPPORT_CONFIG_JS, using its checked response, token, action
# queue, textContent rendering and visibility/connection failure controls.
MODEL_LIBRARY_JS = r'''
  const libraryStates=['unchecked','checked','downloading','verifying','staged_verified','failed','cancelled'];
  const libraryJobStates=['downloading','verifying','staged_verified','failed','cancelled','interrupted'];
  const libraryErrors=['UNAVAILABLE','BUSY','JOB_LIMIT','NO_SPACE','NETWORK','SOURCE','SIZE','DIGEST','CANCELLED','DEADLINE','FILE','INTERRUPTED','LOCAL_LIMIT','IDENTITY','MANIFEST','FILES_UNAVAILABLE','VERIFICATION','CHECK_CANCELLED'];
  function libraryReviewPages(entry){
    const repository=typeof entry?.source==='string'?/^Hugging Face \/ ([A-Za-z0-9][A-Za-z0-9._-]{0,95})\/([A-Za-z0-9][A-Za-z0-9._-]{0,95})$/.exec(entry.source):null;
    if(!repository||typeof entry?.revision!=='string'||!/^[a-f0-9]{40}$/.test(entry.revision)||typeof entry?.filename!=='string'||entry.filename.length>120||!/^[A-Za-z0-9][A-Za-z0-9._-]*\.gguf$/.test(entry.filename))return null;
    const base='https://huggingface.co/'+repository[1]+'/'+repository[2]+'/blob/'+entry.revision+'/';
    return {source:base+entry.filename,license:base+'LICENSE'};
  }
  function libraryChecked(v){
    if(v===undefined)return;
    const id=x=>typeof x==='string'&&/^[a-z0-9-]{1,40}$/.test(x);
    const hex=(x,n)=>typeof x==='string'&&x.length===n&&/^[a-f0-9]+$/.test(x);
    const job=x=>object(x)&&hex(x.job_id,32)&&id(x.catalog_id)&&libraryJobStates.includes(x.state)&&count(x.bytes_received)&&(x.error_code===null||libraryErrors.includes(x.error_code));
    if(!object(v)||v.schema!=='megalodon-model-library-v1'||!libraryStates.includes(v.state)||!text(v.message)||!Array.isArray(v.catalog)||v.catalog.length>8||!v.catalog.every(x=>object(x)&&id(x.id)&&text(x.title,120)&&text(x.source,200)&&text(x.filename,120)&&hex(x.revision,40)&&hex(x.sha256,64)&&text(x.license,40)&&count(x.size_bytes)&&x.size_bytes>0&&x.size_bytes<=4*1024**3)||new Set(v.catalog.map(x=>x.id)).size!==v.catalog.length||!Array.isArray(v.models)||v.models.length>8||!v.models.every(x=>object(x)&&id(x.catalog_id)&&['missing','unverified','staged_verified'].includes(x.state)&&count(x.checked_at))||!Array.isArray(v.jobs)||v.jobs.length>16||!v.jobs.every(x=>job(x)&&count(x.started_at)&&count(x.updated_at))||(v.active!==undefined&&v.active!==null&&!job(v.active))||!(v.free_bytes===null||count(v.free_bytes))||!count(v.reserve_bytes))throw Error('Invalid model library');
    const entries=new Map(v.catalog.map(x=>[x.id,x]));
    if(v.models.some(x=>!entries.has(x.catalog_id))||[...v.jobs,...(v.active?[v.active]:[])].some(x=>!entries.has(x.catalog_id)||x.bytes_received>entries.get(x.catalog_id).size_bytes))throw Error('Invalid model staging reference');
    if(v.binding_status!=='UNBOUND'||!Array.isArray(v.stores)||v.stores.length!==4||!v.stores.every(x=>object(x)&&['user','system','service','snap'].includes(x.id)&&text(x.label,100))||new Set(v.stores.map(x=>x.id)).size!==4||!Array.isArray(v.local_models)||v.local_models.length>16||!v.local_models.every(x=>object(x)&&v.stores.some(s=>s.id===x.store_id)&&text(x.model,160)&&hex(x.manifest_sha256,64)&&(x.provider_sha256===null||hex(x.provider_sha256,64))&&count(x.verified_bytes)&&['standard','large-local'].includes(x.profile)&&x.verified_bytes<=(x.profile==='standard'?32:96)*1024**3&&['verifying','files_verified','failed','interrupted'].includes(x.state)&&(x.error_code===null||libraryErrors.includes(x.error_code))&&count(x.checked_at)&&(x.state==='files_verified'?(x.verified_bytes>0&&x.provider_sha256!==null&&x.error_code===null):(x.verified_bytes===0&&x.provider_sha256===null))))throw Error('Invalid existing model reference');
  }
  function libraryDetails(){
    const v=state.payload?.model_library,entry=v?.catalog.find(x=>x.id===el('model-library-select').value);
    el('model-library-source').textContent=entry?entry.source+' · '+entry.license+' · '+(entry.size_bytes/1024**2).toFixed(1)+' MiB':'';
    el('model-library-review-note').textContent=entry&&!libraryReviewPages(entry)?'Publisher review is unavailable. Refresh the catalog before downloading.':'Opens Hugging Face in a new tab. Reviewing does not confirm or start a download.';
    el('model-library-pin').textContent=entry?'Revision '+entry.revision+' · '+entry.filename+' · SHA-256 '+entry.sha256:'';
    el('model-library-space').textContent=v?.free_bytes===null||v?.free_bytes===undefined?'Available space has not been checked; it is checked before any transfer.':(v.free_bytes/1024**3).toFixed(1)+' GiB available at last check · '+(v.reserve_bytes/1024**2).toFixed(0)+' MiB reserve required.';
  }
  function libraryRender(v){
    const busy=['downloading','verifying'].includes(v?.active?.state)||(v?.local_models||[]).some(x=>x.state==='verifying');
    el('model-library-summary').textContent=busy?'File work in progress · open for status and cancellation.':v?.state==='failed'?'Last file action needs attention · open for details.':v?'Optional · not needed to test an installed Ollama model.':'File tools unavailable · retry Setup status.';
    if(busy)el('model-library-options').open=true;

    const select=el('model-library-select'),catalog=v?.catalog||[],key=JSON.stringify(catalog);
    if(select.dataset.catalog!==key){const chosen=select.value;select.replaceChildren(...catalog.map(x=>{const option=document.createElement('option');option.value=x.id;option.textContent=x.title;return option;}));if(catalog.some(x=>x.id===chosen))select.value=chosen;select.dataset.catalog=key;el('model-library-online').checked=false;}
    libraryDetails();
    const stores=el('model-library-store'),storeKey=JSON.stringify(v?.stores||[]);
    if(stores.dataset.catalog!==storeKey){const chosen=stores.value;stores.replaceChildren(...(v?.stores||[]).map(x=>{const o=document.createElement('option');o.value=x.id;o.textContent=x.label;return o;}));stores.value=(v?.stores||[]).some(x=>x.id===chosen)?chosen:'user';stores.dataset.catalog=storeKey;}
    el('model-library-local').replaceChildren(...(v?.local_models||[]).map(x=>{const row=document.createElement('li'),m=state.payload?.model;
      const current=m?.model===x.model&&m?.selected_digest===x.manifest_sha256;
      const status=' · '+x.store_id+' · '+({verifying:'Checking existing files',files_verified:'Files verified at last check',failed:'Not verified',interrupted:'Interrupted · recheck required'}[x.state])+(current?'':' · Previous selection; recheck before use')+(x.error_code?' · '+x.error_code:'');
      modelLabel(row,'Local model'+status,x.model+status+' · '+x.manifest_sha256.slice(0,12));return row;}));
    el('model-library-status').textContent=v?.message||'Staging status unavailable. Retry the Setup connection.';
    const active=v?.active,entry=catalog.find(x=>x.id===active?.catalog_id),progress=el('model-library-progress');
    progress.hidden=!active||!entry;progress.max=entry?.size_bytes||1;progress.value=active?.bytes_received||0;
    const names={downloading:'Downloading',verifying:'Verifying',staged_verified:'Downloaded · files verified · acceptance held',failed:'Failed',cancelled:'Cancelled',interrupted:'Interrupted'};
    el('model-library-models').replaceChildren(...(v?.models||[]).map(x=>{const row=document.createElement('li');row.textContent=(catalog.find(e=>e.id===x.catalog_id)?.title||'Model')+' · '+({missing:'Not staged',unverified:'Not verified',staged_verified:'Verified at last check'}[x.state]);return row;}));
    el('model-library-history').replaceChildren(...(v?.jobs||[]).map(x=>{const row=document.createElement('li');row.textContent=(catalog.find(e=>e.id===x.catalog_id)?.title||'Model')+' · '+names[x.state]+' · '+(x.bytes_received/1024**2).toFixed(1)+' MiB'+(x.error_code?' · '+x.error_code:'');return row;}));
  }
  function libraryControls(blocked){
    const available=!!state.payload?.model_library;
    const review=libraryReviewPages(state.payload?.model_library?.catalog.find(x=>x.id===el('model-library-select').value));
    const active=working()&&['model_stage_download','model_library_check','model_library_reuse'].includes(state.payload?.job.action);
    const model=state.payload?.model;
    el('model-library-store').disabled=blocked||!available||!!working();
    el('model-library-profile').disabled=blocked||!available||!!working();
    el('model-library-reuse').disabled=blocked||!available||!!working()||!['configured','restored','saved'].includes(model?.selection_state)||!model?.model?.includes(':')||model.model.endsWith(':latest')||state.dirty.has('model');
    el('model-library-select').disabled=blocked||!available||!!working();
    el('model-library-review-source').disabled=blocked||!review||!!working();
    el('model-library-review-license').disabled=blocked||!review||!!working();
    el('model-library-online').disabled=blocked||!available||!review||!!working();
    el('model-library-download').disabled=blocked||!available||!review||!!working()||!el('model-library-online').checked||!el('model-library-select').value;
    el('model-library-check').disabled=blocked||!available||!!working();
    el('model-library-cancel').disabled=blocked||!available||!active;
  }
  el('model-library-select').addEventListener('change',()=>{el('model-library-online').checked=false;libraryDetails();controls();});
  el('model-library-online').addEventListener('change',()=>controls());
  for(const [id,kind] of [['model-library-review-source','source'],['model-library-review-license','license']])el(id).addEventListener('click',event=>{
    if(event?.isTrusted!==true||el(id).disabled||document.hidden)return;
    const pages=libraryReviewPages(state.payload?.model_library?.catalog.find(x=>x.id===el('model-library-select').value));
    if(pages)window.open(pages[kind],'_blank','noopener,noreferrer');
  });
'''
