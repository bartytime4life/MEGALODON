"""One explicit, finite session on the existing protected configuration lane."""
import json

from .zeek_versions import SESSION_PRODUCERS

SHORTCUT = '<a id="zeek-shortcut" href="#zeek-title">Capture with Zeek</a>'
HTML = """
<section id="zeek-panel" aria-labelledby="zeek-title">
  <header><h3 id="zeek-title" tabindex="-1">Zeek session</h3>
    <strong id="zeek-status" role="status">Status unavailable</strong></header>
  <p id="zeek-scope">One interface · no packet file · no automatic restart</p>
  <div class="zeek-row" id="zeek-form" hidden>
    <label>Interface<select id="zeek-interface" disabled></select></label>
    <label>Duration<select id="zeek-duration" disabled>
      <option value="60">1 min</option><option value="300">5 min</option><option value="900">15 min</option>
    </select></label>
    <label>Packet limit<select id="zeek-limit" disabled>
      <option>2000</option><option>10000</option><option>50000</option>
    </select></label>
    <button type="button" id="zeek-start" disabled>Capture with Zeek</button>
  </div>
  <div id="zeek-reading" hidden>
    <div class="zeek-row">
      <strong id="zeek-clock"></strong><span id="zeek-packets"></span>
      <span id="zeek-rows"></span><button type="button" id="zeek-stop" disabled>Stop Zeek</button>
    </div>
    <progress id="zeek-progress" aria-label="Elapsed session time"></progress>
    <div id="zeek-summary"></div>
  </div>
  <a id="zeek-setup" href="#support-capture-title">Review capture setup</a>
  <a id="zeek-intel" href="#workspace-intel" hidden>Open INTEL</a>
  <details><summary>What this can't tell you</summary>
    <p>Zeek 8.0.10 or 8.0.12, unqualified producer (#445). The packet counter covers valid link headers Zeek processed. Counts can lag.
    Missing rows, sampling gaps and encryption limit visibility. Addresses are unique only within this session.
    Originator counts describe connections, not devices or intent. Sensor logs can overlap other sources.
    INTEL has separate coverage. A session never changes permissions or firewall rules.</p>
  </details>
</section>"""

CSS = """
#zeek-panel{margin:0 0 1rem;padding:1rem;border:1px solid #345567;border-radius:12px;background:#0b1b29;color:#e4f6ff;overflow-wrap:anywhere}
#zeek-panel header,.zeek-row{display:flex;align-items:center;flex-wrap:wrap;gap:.6rem 1rem}
#zeek-panel h3,#zeek-panel p{margin:.4rem 0}
#zeek-panel header{justify-content:space-between}
#zeek-panel strong,#zeek-shortcut{color:#82e5d3}
#zeek-shortcut{font-size:.8rem;padding-block:.45rem}
#zeek-panel p,#zeek-panel details{font-size:.875rem;line-height:1.45;color:#b5cddd}
#zeek-panel label{display:grid;gap:.25rem;min-width:0;font-size:.85rem;flex:1 1 100px}
#zeek-panel select,#zeek-panel button{min-width:0;min-height:44px;border:1px solid #567582;border-radius:8px;padding:.5rem;color:white;background:#183448}
#zeek-panel button{align-self:end;font-weight:650}
#zeek-panel #zeek-start{background:#70e1ca;color:#061e23}
#zeek-panel #zeek-stop{border-color:#e09b6f;color:#ffcc9d}
#zeek-panel :disabled{opacity:.6}
#zeek-panel progress{width:100%;height:10px;accent-color:#70e1ca}
#zeek-panel [hidden]{display:none}
#zeek-panel a,#zeek-panel summary{display:inline-block;padding:.55rem 0;cursor:pointer}
#zeek-panel summary{display:list-item}
#zeek-reading,#zeek-form{margin-block:.65rem}
"""

JS = r"""
(() => {
  if(typeof localHudLaunch==='undefined'||document.getElementById('zeek-start')?.tagName!=='BUTTON')return;
  const el=key=>document.getElementById('zeek-'+key), sensor=document.getElementById('workspace-interfaces');
  const start=el('start'), stop=el('stop'), choice=el('interface'), shortcut=el('shortcut');
  const statuses={idle:'Ready to request',starting:'Starting',running:'Running',stopping:'Stopping',stopped:'Stopped',
    failed:'Incomplete · check Zeek version and isolation',memory:'Summary only · storage off',
    storage_error:'Storage uncertain · review Evidence',complete:'Finished',permission:'Check capture access',
    cleanup_error:'Check cleanup before restarting'};
  const reasons={linux:'Requires non-root Linux HUD',zeek:'Locate Zeek 8.0.10 or 8.0.12',sandbox:'Check bubblewrap and prlimit',
    permission:'Configure capture access',available:'Review capture setup'};
  const kinds=['conn','http','ssl','dns','files','x509','software','known_services','notice','weird'];
  const count=n=>Number.isSafeInteger(n)&&n>=0&&n<=1000000000000;
  const live=s=>['starting','running','stopping'].includes(s?.state);
  const hud=document.getElementById('workspace-live');
  const watching=()=>visible()||!hud.hidden||live(data);
  const visible=()=>!document.hidden&&!sensor.hidden;
  let data=null, token=null, timer=null, revision=0, action=false, reading=false, fresh=0;
  function check(s){
    if(!s||!Object.hasOwn(statuses,s.state)||!Object.hasOwn(reasons,s.readiness)||typeof s.dns_names!=='boolean')throw Error();
    if(s.state==='idle'&&s.session===null)return s;
    if(!/^[0-9a-f]{32}$/.test(s.session)||!/^[A-Za-z0-9_.:@-]{1,15}$/.test(s.interface)||
       ![60,300,900].includes(s.seconds)||!count(s.limit)||s.limit<1||s.limit>50000||
       !count(s.elapsed)||!count(s.rows)||s.rows>50000||!count(s.stored)||s.stored>s.rows||
       !(s.packets===null||count(s.packets)&&s.packets<=s.limit)||!(s.drops===null||count(s.drops)))throw Error();
    if(s.protocols!==undefined){
      if(!__ZEEK_PRODUCERS__.includes(s.producer)||
        !s.protocols||Array.isArray(s.protocols)||typeof s.protocols!=='object'||!count(s.addresses)||
        !Object.entries(s.protocols).every(([k,n])=>kinds.includes(k)&&count(n))||
        !Array.isArray(s.talkers)||s.talkers.length>3||
        !s.talkers.every(t=>/^[0-9a-f:.]{1,45}$/.test(t.address)&&count(t.flows)))throw Error();
    }
    return s;
  }
  const controls=()=>{
    const allowed=data?.readiness==='available'&&fresh>Date.now()&&!!token&&!live(data)&&data.state!=='cleanup_error'&&!action&&visible();
    for(const item of [choice,el('duration'),el('limit')])item.disabled=!allowed;
    start.disabled=!allowed||!choice.value;
    stop.disabled=!live(data)||action||!token;
  };
  function show(s){
    data=check(s);
    const ready=s.readiness==='available', active=live(s);
    el('status').textContent=s.state==='idle'&&!ready?'Setup needed':statuses[s.state];
    shortcut.textContent=active?'Zeek · '+statuses[s.state]:'Capture with Zeek';
    el('form').hidden=!ready||active||s.state==='cleanup_error';
    const setup=el('setup');
    setup.hidden=active||ready&&choice.options.length>1&&!['permission','failed'].includes(s.state);
    setup.href=s.readiness==='zeek'||s.state==='failed'?'#support-config-tool-id':'#support-capture-title';
    setup.textContent=s.state==='permission'?'Configure capture access':reasons[s.readiness];
    el('scope').textContent='Full frames in pipes only · DNS names '+(s.dns_names?'on':'off')+' · no restart';
    el('reading').hidden=s.state==='idle';
    el('intel').hidden=!s.protocols;
    if(s.state==='idle')return;
    stop.hidden=!active;
    el('clock').textContent=s.interface+' · '+s.elapsed+' / '+s.seconds+' s';
    el('packets').textContent=(s.packets??'—')+' / '+s.limit+' packets';
    el('rows').textContent=s.rows+' rows · '+s.stored+' saved';
    el('progress').max=s.seconds;el('progress').value=Math.min(s.elapsed,s.seconds);
    const summary=el('summary');summary.replaceChildren();
    function line(text){const p=document.createElement('p');p.textContent=text;summary.append(p);}
    line((s.protocols?s.producer:'Zeek version unconfirmed')+' · Drops '+(s.drops??'unknown'));
    if(s.protocols){
      line(Object.entries(s.protocols).map(([k,n])=>k+' '+n).join(' · ')||'No protocol rows returned');
      line(s.addresses+' distinct addresses · Top originators by flow count');
      for(const t of s.talkers)line(t.address+' · '+t.flows);
    }
  }
  function retry(){
    fresh=0;start.disabled=true;
    el('status').textContent='Status unavailable · retrying';
    el('setup').hidden=false;
    shortcut.textContent='Zeek · status unknown';
    if(!live(data))el('form').hidden=true;
    el('reading').hidden=!live(data);
    el('intel').hidden=true;
  }
  function schedule(){
    clearTimeout(timer);
    if(!document.hidden&&watching())timer=setTimeout(refresh,live(data)?1000:6000);
  }
  async function call(body){
    const controller=new AbortController(), timeout=setTimeout(()=>controller.abort(),5000);
    try{
      const options={cache:'no-store',credentials:'same-origin',signal:controller.signal,method:'GET',headers:{'X-Megalodon-Check':'1'}};
      if(body)Object.assign(options,{method:'POST',headers:{'Content-Type':'application/json','X-Megalodon-Config-Token':token},body:JSON.stringify(body)});
      const res=await fetch('/api/support-config',options);
      if(res.status!==(body?202:200))throw Error();
      const reader=res.body.getReader(), decoder=new TextDecoder('utf-8',{fatal:true});
      let raw='', total=0;
      for(;;){
        const part=await reader.read();
        if(part.done)break;
        total+=part.value.byteLength;
        if(total>65536){controller.abort();throw Error();}
        raw+=decoder.decode(part.value,{stream:true});
      }
      raw+=decoder.decode();
      const value=JSON.parse(raw);
      if(value.schema!=='megalodon-support-config-v1')throw Error();
      return value;
    }finally{clearTimeout(timeout);}
  }
  async function refresh(){
    if(action||reading||document.hidden||!watching())return;
    reading=true;const mine=revision;
    try{
      const value=await call();
      if(mine!==revision)return;
      const list=value.interfaces;
      if(!Array.isArray(list)||list.length>32||!list.every(i=>typeof i.name==='string'&&/^[A-Za-z0-9_.:@-]{1,15}$/.test(i.name)&&typeof i.default==='boolean')
         ||typeof value.token!=='string'||!/^[A-Za-z0-9_-]{32}$/.test(value.token))throw Error();
      const ids=list.filter(i=>i.name!=='any'&&!i.name.startsWith('-')&&!/^\d+$/.test(i.name));
      const key=JSON.stringify(ids.map(i=>[i.name,i.default]));
      if(choice.dataset.names!==key){
        const previous=choice.dataset.names===undefined?ids.find(i=>i.default)?.name:choice.value;
        choice.replaceChildren(new Option('Choose…',''),...ids.map(i=>new Option(i.name,i.name)));
        choice.value=ids.some(i=>i.name===previous)?previous:'';
        choice.dataset.names=key;
      }
      show(value.zeek_session);
      token=value.token;
      fresh=Date.now()+12000;
    }catch(_){if(mine===revision)retry();}
    finally{reading=false;controls();schedule();}
  }
  async function post(stopping){
    controls();
    if(action||!visible()||(stopping?stop:start).disabled)return;
    const request=stopping?{action:'zeek_stop',session:data.session}:
      {action:'zeek_start',interface:choice.value,seconds:Number(el('duration').value),packets:Number(el('limit').value)};
    ++revision;action=true;clearTimeout(timer);controls();
    try{show((await call(request)).zeek_session);}
    catch(_){retry();}
    finally{action=false;controls();schedule();}
  }
  start.addEventListener('click',()=>post(false));stop.addEventListener('click',()=>post(true));
  choice.addEventListener('change',controls);
  function sync(){clearTimeout(timer);fresh=0;controls();refresh();}
  new MutationObserver(sync).observe(hud,{attributes:true,attributeFilter:['hidden']});
  new MutationObserver(sync).observe(sensor,{attributes:true,attributeFilter:['hidden']});
  document.addEventListener('visibilitychange',sync);
  sync();
})();
""".replace("__ZEEK_PRODUCERS__", json.dumps(SESSION_PRODUCERS))
