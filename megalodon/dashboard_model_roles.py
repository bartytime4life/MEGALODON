"""Per-role model choice controls composed into the protected Setup workflow.

A saved role is a preference. Nothing on this page loads a model or sends a
prompt, and every role stays off while the release fence holds.
"""

MODEL_ROLES_HTML = r'''
      <details id="model-role-options" class="settings-disclosure"><summary>Advanced: a model for each kind of help <small id="model-role-summary">Optional · roles stay off in this build.</small></summary>
      <div class="model-roles" aria-labelledby="model-role-title">
        <h5 id="model-role-title">Models by role</h5>
        <p class="support-config-note">Save one installed model for each kind of help: Explain (short help on one approved passage), Long read (help across a larger approved document set) and Search (finding approved reference passages). Roles stay off until local AI is accepted for this build. Saving a role loads no model and sends no prompt. A role with no saved model stays off.</p>
        <ul id="model-role-list" aria-label="Saved model for each role"></ul>
        <div class="settings-model-fields"><div><label for="model-role-name">Role</label><select id="model-role-name" disabled></select></div><div><label for="model-role-model">Installed model for this role</label><select id="model-role-model" disabled><option value="">Off · no model for this role</option></select></div></div>
        <div class="support-config-actions"><button id="model-role-save" type="button" disabled>Save for this role</button></div>
        <p class="support-config-note">The list comes from <strong>Refresh installed models</strong> above. The model saved under Model settings is separate and is not changed here.</p>
      </div>
      </details>
'''

MODEL_ROLES_CSS = r'''
#model-role-options summary small { display:block; color:#a9c6cf; font-size:.8rem; font-weight:normal; margin-top:4px; }
.model-roles { margin-top:12px; }
.model-roles ul { padding-left:20px; font-size:.8rem; color:#b7ccd8; overflow-wrap:anywhere; }
'''

# Runs inside SUPPORT_CONFIG_JS, using its checked response, action queue and
# textContent rendering. Role names are a closed list, as in model_roles.py.
MODEL_ROLES_JS = r'''
  const roleNames=['explain','long_read','search'];
  function rolesChecked(v){
    if(v===undefined)return;
    const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
    if(!object(v)||!['none','restored','saved','invalid'].includes(v.state)||typeof v.held!=='boolean'||!Array.isArray(v.roles)||v.roles.length!==roleNames.length
        ||!v.roles.every((x,i)=>object(x)&&x.role===roleNames[i]&&text(x.label,40)&&x.label.length>0
          &&((x.model===null&&x.model_digest===null)||(text(x.model,96)&&x.model.length>0&&hex(x.model_digest)))))throw Error('Invalid model roles');
  }
  function rolesModels(model){
    const select=el('model-role-model'),role=model?.roles?.roles.find(x=>x.role===el('model-role-name').value),installed=model?.options||[];
    const key=JSON.stringify([role?.role,role?.model,installed.map(row=>row.name)]);
    if(select.dataset.models===key)return;
    const option=(value,label,masked=label)=>{
      const item=document.createElement('option');item.value=value;modelLabel(item,masked,label);return item;
    };
    const rows=installed.map((row,index)=>option(row.name,row.name,'Model '+(index+1)));
    if(role?.model&&!installed.some(row=>row.name===role.model))rows.unshift(option(role.model,role.model+' · saved choice (not in last installed list)','Saved choice · not in last installed list'));
    select.replaceChildren(option('','Off · no model for this role'),...rows);select.value=role?.model||'';select.dataset.models=key;
  }
  function rolesRender(model){
    const v=model?.roles,rows=v?.roles||[];
    el('model-role-summary').textContent=!v?'Role choices unavailable · retry Setup status.':v.state==='invalid'?'Saved role choices could not be read · open to choose again.':v.held?'Optional · roles stay off in this build.':'Optional · one saved model per kind of help.';
    el('model-role-list').replaceChildren(...rows.map(x=>{const row=document.createElement('li');
      if(!x.model){row.textContent=x.label+' · Off · no model saved';return row;}
      const known=model.options.some(o=>o.name===x.model&&o.digest===x.model_digest);
      const note=(known?'':' · not confirmed in the last installed list')+(v.held?' · held':'');
      modelLabel(row,x.label+' · Saved model'+note,x.label+' · '+x.model+' · version '+x.model_digest.slice(0,12)+note);
      return row;}));
    const names=el('model-role-name'),key=JSON.stringify(rows.map(x=>[x.role,x.label]));
    if(names.dataset.roles!==key){const chosen=names.value;names.replaceChildren(...rows.map(x=>{const item=document.createElement('option');item.value=x.role;item.textContent=x.label;return item;}));names.value=rows.some(x=>x.role===chosen)?chosen:(rows[0]?.role||'');names.dataset.roles=key;}
    rolesModels(model);
  }
  function rolesChoice(){
    const model=state.payload?.model,role=model?.roles?.roles.find(x=>x.role===el('model-role-name').value),name=el('model-role-model').value;
    if(!role||!roleNames.includes(role.role))return null;
    if(!name)return role.model===null?null:{action:'model_role_clear',role:role.role};
    const row=model.options.find(o=>o.name===name);
    if(!row||(role.model===row.name&&role.model_digest===row.digest))return null;
    return {action:'model_role_set',role:role.role,model:row.name,model_digest:row.digest};
  }
  function rolesControls(blocked){
    const model=state.payload?.model,off=blocked||!model?.roles||!!working()||(modelUnbound()&&model?.selection_available!==true);
    el('model-role-name').disabled=off;el('model-role-model').disabled=off;
    el('model-role-save').disabled=off||!rolesChoice();
  }
  el('model-role-name').addEventListener('change',()=>{rolesModels(state.payload?.model);controls();});
  el('model-role-model').addEventListener('change',()=>controls());
'''
