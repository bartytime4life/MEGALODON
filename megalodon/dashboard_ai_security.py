"""Read-only AI role receipt viewer. The fixed manual lookup has no settings or generator."""
import json

from . import role_uses

SECURITY_PANEL = """
    <section id="ai-security" aria-labelledby="ais-title">
      <div class="ais-head">
        <h3 id="ais-title">AI security</h3>
        <button type="button" id="ais-open" aria-describedby="ais-scope">Open receipt</button>
        <input type="file" hidden id="ais-file" aria-label="Activity receipt JSON" accept=".json,application/json">
      </div>
      <div class="ais-options" role="group" aria-label="Inspect an AI decision">
        <button type="button" id="ais-release">Release check</button>
        <button type="button" id="ais-timeout">Example · Timeout</button>
        <button type="button" id="ais-rejected">Example · Rejected reply</button>
        <button type="button" id="ais-clear">Clear</button>
      </div>
      <div id="ais-status" role="status" aria-atomic="true"></div>
      <div id="ais-steps" role="group" aria-label="Inspect each recorded step"></div>
      <p id="ais-detail" aria-live="polite" hidden></p>
      <section id="ais-history" aria-labelledby="ais-history-title" hidden>
        <h4 id="ais-history-title">AI decision history</h4>
        <p>Last 12 valid imports in this tab, newest first. Reopening a file counts again.
        Receipts have no decision time. Origin is unverified. Examples and release checks are excluded.</p>
        <div id="ais-totals"></div>
        <ol id="ais-order" aria-label="Imported decisions, newest first"></ol>
      </section>
      <p id="ais-scope">Open only the activity_receipt object (JSON, up to 2 KiB). Clear removes the review and import history. Nothing is saved outside this tab. No model or host action runs.</p>
    </section>
"""

SECURITY_CSS = """
#ai-security{margin:1rem;padding:clamp(.7rem,2vw,1.2rem);border:1px solid #375869;border-radius:14px;
  background:linear-gradient(118deg,#102c3b,#0b1929 75%);color:#e5f2fa;overflow-wrap:anywhere;container-type:inline-size}
#ai-security [hidden]{display:none}
#ai-security :is(.ais-head,.ais-options){display:flex;align-items:center;flex-wrap:wrap;gap:.5rem}
#ai-security .ais-head{justify-content:space-between}
#ai-security h3{color:#f0f8ff;font:700 1.12rem/1.3 system-ui;margin:0}
#ai-security button{font:600 .82rem/1.35 system-ui;cursor:pointer;min-height:42px;min-width:0;white-space:normal;
  padding:.5rem .8rem;border-radius:8px;border:1px solid #426176;color:#c4dce8;background:#102638}
#ai-security button:is(:hover,[aria-pressed=true]){background:#17404c;color:#e7fff9;border-color:#79e4cd}
#ai-security button:focus-visible{outline:3px solid #ffda86;outline-offset:3px}
#ai-security #ais-open{background:#8ae8d7;color:#08242b;border-color:#8ae8d7}
#ai-security .ais-options{margin:.8rem 0 1rem}
#ai-security #ais-clear{margin-left:auto}
#ais-status{line-height:1.55;font-size:.88rem;color:#c6dae6}
#ais-status strong{color:#f3f9fd;font-size:1rem;display:block}
#ais-status small{display:block;color:#96e4de;letter-spacing:.06em;font-size:.74rem;font-weight:700;text-transform:uppercase}
#ais-status code{display:block;font-size:.75rem;color:#b1cadb;background:transparent;padding:0;white-space:normal}
#ais-steps:not(:empty){display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:.45rem;margin-top:1rem}
#ai-security #ais-steps button{--dot:#91aaba;text-align:left;display:grid;align-content:start;gap:.24rem;
  background:#0a1c2d;position:relative;min-height:6rem;padding:.7rem .62rem}
#ai-security #ais-steps button:before{content:'';height:.55rem;width:.55rem;display:block;background:var(--dot);
  box-shadow:0 0 10px var(--dot);border-radius:50%;margin:.1rem 0 .42rem}
#ai-security #ais-steps [data-tone=yes]{--dot:#80e8cf}
#ai-security #ais-steps [data-tone=unknown]{--dot:#ffcf7a}
#ai-security #ais-steps [data-tone=stop]{--dot:#ffabb1}
#ai-security #ais-steps [aria-pressed=true]{box-shadow:inset 0 -3px var(--dot);border-color:var(--dot);background:#183448}
#ais-steps b{font-size:.9rem;color:var(--dot)}
#ai-security #ais-detail{background:#162f43;color:#e0f0f9;padding:.8rem;border-radius:8px;font-size:.88rem;line-height:1.55;margin:.6rem 0}
#ais-history{margin-top:1rem;border-top:1px solid #375869;font-variant-numeric:tabular-nums}
#ais-history h4{margin:1rem 0 .2rem}#ais-history p{font-size:.82rem;color:#bdd2e2;line-height:1.5}
#ais-totals{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.6rem}
#ais-totals div,#ais-order li{background:#0a1c2d;padding:.65rem;border-radius:9px;font-size:.78rem}
#ais-history [data-result=ANSWER]{--result:#84e4cf}
#ais-history [data-result=ABSTAIN]{--result:#b4c9f9}
#ais-history [data-result=DENY]{--result:#ffce81}
#ais-history [data-result=ERROR]{--result:#ffacba}
#ais-totals b{display:block;color:var(--result);margin-bottom:.25rem}
#ais-totals progress{width:100%;height:.42rem;margin-top:.5rem;accent-color:var(--result)}
#ais-totals progress::-webkit-progress-value{background:var(--result)}
#ais-totals progress::-moz-progress-bar{background:var(--result)}
#ais-order{display:flex;flex-wrap:wrap;gap:.4rem;padding:0;list-style:none}
#ais-order li{border-left:3px solid var(--result);margin:0}
@container(max-width:600px){#ais-totals{grid-template-columns:repeat(2,minmax(0,1fr))}}
#ai-security #ais-scope{color:#a9c1d1;margin:.75rem 0 0;font-size:.78rem;line-height:1.55}
@container(max-width:830px){#ais-steps:not(:empty){grid-template-columns:repeat(4,minmax(0,1fr))}}
@container(max-width:480px){#ais-steps:not(:empty){grid-template-columns:repeat(2,minmax(0,1fr))}
  #ai-security #ais-steps button{min-height:4.3rem;padding:.5rem .7rem}
  #ai-security #ais-steps button:before{position:absolute;top:.55rem;right:.5rem;width:.38rem;height:.38rem}
  #ai-security .ais-options{align-items:stretch}
  #ai-security .ais-options button{flex:1 1 40%}}
@media(prefers-reduced-motion:no-preference){#ais-steps button:before{animation:ais-arrive .32s ease-out both}}
@keyframes ais-arrive{from{opacity:.25;transform:scale(.55)}to{opacity:1;transform:scale(1)}}
"""


def _release_check():
    # An assembly-time snapshot. Never sample a user's model preferences or activity.
    return role_uses.answer("manual", "model files", {})["activity_receipt"]


SECURITY_JS = r"""
;(()=>{
  const el=id=>document.getElementById('ais-'+id), file=el('file');
  if(file?.type!=='file')return;
  const release=__RELEASE__, refusals=__REFUSALS__;
  const roles=__ROLES__;
  const roleNames={explain:'Explain',search:'Search',long_read:'Long read'};
  const names={technique:'Technique',label:'Status label',manual:'Manual search',report:'Report summary'};
  const fields=['schema','use','role','decision','reason','role_authorized','generation_attempted','request_sent',
    'communication_confirmed','response_received','reply_validation','action_state','action_verified','grants_authority'];

  function valid(r){
    if(!r||typeof r!=='object'||Array.isArray(r)||Object.keys(r).length!==fields.length||
       !fields.every(k=>Object.hasOwn(r,k))||r.schema!=='megalodon-role-activity-v1'||
       r.action_state!=='not_attempted'||r.action_verified!==false||r.grants_authority!==false)return false;
    const {use,role,decision,reason,role_authorized:auth,generation_attempted:attempt,request_sent:sent,
      communication_confirmed:contact,response_received:body,reply_validation:check}=r;
    const invalid=reason==='USE_UNKNOWN'||reason==='SUBJECT_INVALID';
    if(use===null){if(!invalid||role!==null)return false;}
    else if(typeof use!=='string'||!Object.hasOwn(roles,use)||role!==roles[use]||reason==='USE_UNKNOWN')return false;
    if(attempt===false){
      if(sent!==false||contact!==false||body!==false||check!=='not_run')return false;
      if(invalid)return auth===null&&decision==='DENY';
      if(reason==='NO_APPROVED_MATERIAL')return use!=='report'&&auth===null&&decision==='ABSTAIN';
      if(reason==='ADMISSION_FAILED')return auth===null&&decision==='ERROR';
      if(reason==='ROLE_RUNTIME_NOT_CONNECTED')return (auth===true||auth===null)&&decision==='ERROR';
      return auth===false&&decision==='DENY'&&(refusals.includes(reason)||reason==='ADMISSION_REFUSED');
    }
    if(attempt!==true||invalid||(auth!==true&&auth!==null))return false;
    const unknown=sent===null&&contact===null&&body===null;
    const complete=sent===true&&contact===true&&body===true;
    if(auth===null&&!unknown)return false;
    if(reason==='GENERATION_FAILED'){
      return decision==='ERROR'&&check==='not_run'&&(unknown||complete||
        (sent===false&&contact===false&&body===false)||(sent===true&&contact===null&&body===null)||
        (sent===true&&contact===true&&body===false));
    }
    if(!complete&&!unknown)return false;
    return (decision==='ANSWER'&&reason===null&&check==='accepted')||
      (decision==='DENY'&&reason==='REPLY_REJECTED'&&check==='rejected')||
      (decision==='ABSTAIN'&&reason==='MODEL_ABSTAINED'&&check==='abstained');
  }

  const steps=el('steps'), detail=el('detail'), status=el('status');
  const controls=['release','timeout','rejected'];
  let revision=0;
  function reset(message){
    revision++;
    file.value='';
    status.textContent=message;
    steps.replaceChildren();
    detail.textContent='';detail.hidden=true;
    for(const id of controls)el(id).setAttribute('aria-pressed','false');
  }
  function node(tag,text){
    const n=document.createElement(tag);n.textContent=text;return n;
  }
  // Preserve only fixed labels from validated imports, never an opened file or its contents.
  const imports=[];
  function clearHistory(){
    imports.length=0;
    el('totals').replaceChildren();el('order').replaceChildren();el('history').hidden=true;
  }
  function remember(r){
    imports.unshift({decision:r.decision,task:r.use?names[r.use]:'Invalid input'});
    if(imports.length>12)imports.pop();
    el('totals').replaceChildren(...['ANSWER','ABSTAIN','DENY','ERROR'].map(decision=>{
      const count=imports.filter(item=>item.decision===decision).length;
      const tile=node('div',''),bar=document.createElement('progress');
      tile.dataset.result=decision;
      bar.max=imports.length;bar.value=count;bar.setAttribute('aria-hidden','true');
      tile.append(node('b',decision));
      tile.append(node('span',count+' of '+imports.length));
      tile.append(bar);
      return tile;
    }));
    el('order').replaceChildren(...imports.map(({decision,task})=>{
      const item=node('li',decision+' · '+task);
      item.dataset.result=decision;
      return item;
    }));
    el('history').hidden=false;
  }
  function show(r,source){
    reset('Receipt unavailable. Choose a valid activity receipt.');
    if(!valid(r))return;
    if(source==='file')remember(r);
    const origin=source==='release'?'Release check · Fixed manual search at HUD startup':
      source==='file'?'Imported receipt · Unverified origin':'Example · Simulated activity';
    if(controls.includes(source))el(source).setAttribute('aria-pressed','true');
    const outcome={ANSWER:'Role output accepted',ABSTAIN:'No model contribution',DENY:'Model contribution denied',ERROR:'Model path failed'};
    const held=source==='release'&&r.reason==='OWNER_MODEL_BINDING_NOT_RECORDED';
    const heading=held?'General AI is paused':outcome[r.decision];
    const task=r.use?names[r.use]+' · '+roleNames[r.role]+' role':'Invalid input';
    status.replaceChildren(node('small',origin),node('strong',heading),
      node('span',task+' · '+r.decision));
    if(r.reason)status.append(node('code',r.reason));
    const values=[
      ['Role',r.role_authorized,'Allowed','Denied',held?
        'No approved model binding is recorded. The local manual index still works without a model.':
        'The role check covers this request only. A saved model or a READY test cannot approve analysis.'],
      ['Generation',r.generation_attempted,'Attempted','No attempt','Entering the generation function alone cannot confirm that a request left the application.'],
      ['Send',r.request_sent,'Written','No send','A completed write records the generation request only. An interrupted write can leave delivery unknown.'],
      ['Contact',r.communication_confirmed,'Confirmed','None','Response headers confirm contact, even when the provider returns an error.'],
      ['Body',r.response_received,'Complete',r.communication_confirmed?'Incomplete':'Not read','A complete response can still fail parsing or the role checks.'],
      ['Validation',r.reply_validation==='accepted', 'Accepted',
        {not_run:'Not run',rejected:'Rejected',abstained:'Abstained'}[r.reply_validation],
        'Role checks can accept a note or approved page suggestions. They cannot establish factual accuracy.'],
      ['Host action',false,'','None','No host action was attempted or verified. A receipt never authorizes one.']
    ];
    const buttons=[];
    function select(i){
      buttons.forEach((b,j)=>b.setAttribute('aria-pressed',String(i===j)));
      const [label,value,,,hint]=values[i];
      detail.textContent=label+' · '+(value===null?'Unknown. ': '')+hint;
      detail.hidden=false;
    }
    for(const [i,[label,value,yes,no]] of values.entries()){
      const b=node('button',label);b.type='button';
      const stopped=(i===0&&value===false)||(i===5&&r.reply_validation==='rejected');
      b.dataset.tone=stopped?'stop':value===null?'unknown':value?'yes':'idle';
      b.append(node('b',value===null?'Unknown':value?yes:no));
      b.addEventListener('click',()=>select(i));buttons.push(b);
    }
    steps.replaceChildren(...buttons);
    select(!r.generation_attempted?0:r.request_sent!==true?2:r.communication_confirmed!==true?3:r.response_received!==true?4:5);
  }
  const base={...release,use:'report',role:'long_read',role_authorized:true,generation_attempted:true,request_sent:true};
  el('release').addEventListener('click',()=>show(release,'release'));
  el('timeout').addEventListener('click',()=>show({...base,decision:'ERROR',reason:'GENERATION_FAILED',
    communication_confirmed:null,response_received:null,reply_validation:'not_run'},'timeout'));
  el('rejected').addEventListener('click',()=>show({...base,decision:'DENY',reason:'REPLY_REJECTED',
    communication_confirmed:true,response_received:true,reply_validation:'rejected'},'rejected'));
  el('clear').addEventListener('click',()=>{clearHistory();reset('Review cleared. Choose a receipt or example.');});
  el('open').addEventListener('click',()=>{
    reset('Choose an activity receipt to review.');file.click();
  });
  file.addEventListener('change',async()=>{
    const picked=file.files?.[0];
    reset('Reading receipt…');
    const current=revision;
    try{
      if(!picked||picked.size<1||picked.size>2048)throw Error();
      const bytes=await picked.arrayBuffer();
      if(current!==revision)return;
      if(bytes.byteLength!==picked.size)throw Error();
      const raw=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
      // All allowed values are scalars without colons. An extra field separator
      // catches duplicate keys before JSON.parse can silently discard them.
      if(raw.split(':').length!==fields.length+1)throw Error();
      show(JSON.parse(raw),'file');
    }catch{
      if(current===revision)reset('Receipt unavailable. Open one activity_receipt object up to 2 KiB.');
    }
  });
  window.addEventListener('pagehide',()=>{clearHistory();reset('Review cleared.');});
  show(release,'release');
})();
""".replace('__RELEASE__', json.dumps(_release_check(), sort_keys=True)).replace(
    '__REFUSALS__', json.dumps(sorted(role_uses._REFUSALS))).replace(
    '__ROLES__', json.dumps({use: role for use, _, role in role_uses.USES}))
