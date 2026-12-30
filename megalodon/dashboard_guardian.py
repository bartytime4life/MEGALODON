"""Findings workbench panel: requests an outside assistant made, for the owner to approve or deny one at a time.

Reads GET /api/guardian and answers with POST /api/guardian (megalodon.guardian_view). Approving takes two clicks: the
second is on a button that repeats the action, and it sends the code that came with exactly the request on screen. Where
root keeps the requests, the owner's approval passphrase goes with it. A
notice in every room says when a request is waiting, since one lasts about ten minutes.
"""
import json

from .guardian_contract import (BOARD_SCHEMA, CARRY, KINDS, MAX_RECENT, MAX_TARGET, MAX_WAITING, OUTCOMES, REASONS,
                                SEVERITIES, STATES, STOPS)

GUARDIAN_HTML = r'''
<section id="fw-guardian" class="fw-guardian" aria-labelledby="fw-guardian-title">
 <header><div><p class="eyebrow">THIS PC / YOUR APPROVAL</p><h3 id="fw-guardian-title" tabindex="-1">Assistant requests</h3></div><span id="fw-guardian-state" class="fw-guardian-state" data-tone="quiet">Reading</span></header>
 <p id="fw-guardian-said" class="fw-guardian-said" role="status"></p>
 <div id="fw-guardian-body"><p>Requests have not been read yet.</p></div>
</section>
'''

GUARDIAN_NOTICE_HTML = '<div class="guardian-notice" role="status"><a id="guardian-notice" href="#fw-guardian-title" hidden></a></div>'

GUARDIAN_CSS = r'''
#fw-guardian { border:1px solid #28424e; border-left:3px solid #9aedde; border-radius:8px; padding:14px 16px; margin:0 0 18px; min-width:0; overflow-wrap:anywhere; }
#fw-guardian > header { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap; margin-bottom:6px; }
#fw-guardian .fw-guardian-state { font-size:.8rem; font-weight:700; padding:.35rem .6rem; border:1px solid #647888; border-radius:4px; color:#cfdae3; }
#fw-guardian .fw-guardian-state[data-tone="waiting"] { border-color:#90743f; color:#f2ce8b; }
#fw-guardian .fw-guardian-state[data-tone="ready"] { border-color:#427c71; color:#a6f4d7; }
#fw-guardian .fw-guardian-said:empty { display:none; }
#fw-guardian .fw-guardian-said { border-left:3px solid #e9bc6b; padding:.3rem .8rem; margin:.5rem 0; }
#fw-guardian-title { scroll-margin-top:60px; }
#fw-guardian p { margin:.5rem 0; line-height:1.6; }
#fw-guardian h4 { margin:0 0 .5rem; font-size:1.05rem; }
#fw-guardian article { border:1px solid #90743f; border-radius:8px; padding:12px 14px; margin:12px 0; }
#fw-guardian code { display:inline-block; direction:ltr; unicode-bidi:isolate; white-space:pre-wrap; overflow-wrap:anywhere; font-size:.88rem; padding:.15rem .4rem; border:1px solid #3d5965; border-radius:4px; }
#fw-guardian dl { display:grid; grid-template-columns:minmax(7rem,max-content) 1fr; gap:.35rem 1rem; margin:.6rem 0; }
#fw-guardian dt { color:#b0c5cf; }
#fw-guardian dd { margin:0; min-width:0; unicode-bidi:isolate; }
#fw-guardian .fw-guardian-warn { color:#f2ce8b; }
#fw-guardian .fw-guardian-buttons { display:flex; flex-wrap:wrap; gap:10px; margin-top:.8rem; }
#fw-guardian button,#fw-guardian input { min-height:44px; }
#fw-guardian .fw-guardian-buttons label { flex-basis:100%; }
#fw-guardian input { display:block; width:min(100%,22rem); box-sizing:border-box; margin-top:.3rem; padding:.4rem .6rem; font:inherit; color:inherit; background:#0d1b22; border:1px solid #647888; border-radius:4px; }
#fw-guardian button:focus-visible,#fw-guardian input:focus-visible,#fw-guardian h3:focus-visible,#fw-guardian summary:focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; }
#fw-guardian summary { cursor:pointer; min-height:44px; line-height:1.6; padding:.5rem 0; }
#fw-guardian ul { list-style:none; margin:.3rem 0; padding:0; }
#fw-guardian li { margin:.6rem 0; line-height:1.6; }
#guardian-notice { position:fixed; right:18px; bottom:18px; z-index:60; min-height:44px; display:flex; align-items:center; padding:.5rem 1rem; border:1px solid #e9bc6b; border-radius:8px; background:#2b2412; color:#ffe2ad; font-weight:650; text-decoration:none; box-shadow:0 6px 24px rgba(0,0,0,.45); }
#guardian-notice[hidden] { display:none; }
#guardian-notice:focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; }
@media(max-width:640px) { #fw-guardian dl { grid-template-columns:1fr; gap:.1rem; } #fw-guardian dd { margin-bottom:.5rem; } }
'''

GUARDIAN_JS = r'''
const guardianWords={
  suspend_process:['Pause this program','pause it'],block_address:['Block this address','block it'],quarantine_file:['Move this file aside','move it aside'],
  ACTIVE_INTRUSION:'an intrusion in progress',MALWARE_SUSPECTED:'suspected malware',RANSOMWARE_SUSPECTED:'suspected ransomware',
  DATA_LEAVING:'data leaving this PC',CREDENTIAL_THEFT:'stolen sign-in details',OWNER_ASKED:'you asked for it',
  TARGET_NOT_IN_INCIDENT:'No finding names this target any more.',EVIDENCE_TOO_OLD:'The evidence is too old. The assistant has to look again and ask again.',
  NEEDS_SECOND_SOURCE:'Your response policy wants a second source to agree first.',GUARD_REFUSED:'Your response policy protects this target or its limit is reached.',
  POLICY_CHANGED:'The response policy changed after this was asked. It has to be asked again.',TOO_LONG_TO_SHOW:'The target is too long to show whole here. Read it in a terminal before you decide.',
  not_scheduled:'Enforcement is on but not scheduled for this account. After you approve, run megalodon enforce run within a few minutes.',
  off:'Enforcement is off, so approving will not carry this out.',not_listed:'Your enforcement policy does not list this action, so approving will not carry it out.',
  policy_changed:'Enforcement is pinned to an older response policy, so approving will not carry this out.',not_set_up:'Enforcement is not set up, so approving will not carry this out.',
  expired:'Expired',denied:'Denied',withdrawn:'Withdrawn',approved:'Approved, waiting for enforcement',applied:'Carried out',failed:'Tried and failed',
  not_carried_out:'Approved but not carried out',ended:'Carried out, then ended or undone',outcome_unknown:'Outcome unknown'};
function validGuardian(p) {
  // Characters are counted as Python counts them: an emoji is one, not two.
  const keys=hudReviewKeys,stamp=hudReviewStamp,text=(s,max)=>typeof s==='string'&&s.length>0&&[...s].length<=max&&!/[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/.test(s);
  const minutes=m=>m===null||(Number.isSafeInteger(m)&&m>0),kinds=__KINDS__,base=['request','action','kind','target','spelled_out','minutes','reason','asked_at'];
  const request=(r,extra)=>keys(r,[...base,...extra])&&typeof r.request==='string'&&/^req-[0-9a-f]{16}$/.test(r.request)&&Object.hasOwn(kinds,r.action)
    &&r.kind===kinds[r.action]&&text(r.target,__MAX_TARGET__)&&typeof r.spelled_out==='boolean'&&minutes(r.minutes)&&__REASONS__.includes(r.reason)&&stamp(r.asked_at);
  const finding=f=>f===null||(keys(f,['rule_id','severity','source','summary','last_seen'])&&text(f.rule_id,80)&&__SEVERITIES__.includes(f.severity)
    &&text(f.source,40)&&(f.summary===''||text(f.summary,400))&&(f.last_seen===null||stamp(f.last_seen)));
  const waiting=r=>request(r,['incident','expires_at','stops','code','carry','finding'])&&/^[0-9a-f]{12}$/.test(r.incident)&&stamp(r.expires_at)
    &&(r.stops===null||__STOPS__.includes(r.stops))&&(r.stops===null?typeof r.code==='string'&&/^[0-9a-f]{12}$/.test(r.code)&&r.finding!==null:r.code===null)
    &&__CARRY__.includes(r.carry)&&finding(r.finding);
  const past=r=>request(r,['status','undo'])&&__OUTCOMES__.includes(r.status)&&(r.undo===null||(r.status==='applied'&&/^[A-Za-z0-9_.:-]{1,80}$/.test(r.undo)));
  const board=['schema','state','token','waiting','recent','command','problem','passphrase'],answer=[...board,'accepted','said'];
  return (keys(p,board)||(keys(p,answer)&&typeof p.accepted==='boolean'&&text(p.said,400)))&&p.schema===__SCHEMA__&&__STATES__.includes(p.state)
    &&typeof p.token==='string'&&/^[0-9a-f]{32}$/.test(p.token)&&text(p.command,400)&&typeof p.passphrase==='boolean'&&(p.problem===null||text(p.problem,400))
    &&Array.isArray(p.waiting)&&p.waiting.length<=__MAX_WAITING__&&p.waiting.every(waiting)&&Array.isArray(p.recent)&&p.recent.length<=__MAX_RECENT__&&p.recent.every(past)
    &&(p.state==='ready'||(p.waiting.length===0&&p.recent.length===0))&&(p.state==='unavailable')===(p.problem!==null)
    &&new Set([...p.waiting,...p.recent].map(r=>r.request)).size===p.waiting.length+p.recent.length;
}
function guardianLength(minutes){return minutes===null?'until you undo it':minutes===1?'for 1 minute':`for ${minutes} minutes`;}
function guardianLeft(r,now){const left=Math.ceil((Date.parse(r.expires_at)-now)/60000);return left<1?'less than a minute':left===1?'about 1 minute':`about ${left} minutes`;}
function guardianCard(r,answer,needs=false) {
  const node=hudTextNode,card=document.createElement('article'),title=node('h4',`${guardianWords[r.action][0]}?`),facts=document.createElement('dl');
  card.dataset.request=r.request;title.id='fw-guardian-'+r.request;card.setAttribute('aria-labelledby',title.id);
  const fact=(name,value)=>{const dd=document.createElement('dd');dd.append(typeof value==='string'?document.createTextNode(value):value);facts.append(node('dt',name),dd);return dd;};
  const target=node('code',r.target);fact(r.kind==='process'?'Program':r.kind==='address'?'Address':'File',target);
  fact('How long',guardianLength(r.minutes));
  fact('The assistant says',guardianWords[r.reason]);
  if(r.finding){
    fact('MEGALODON found',`${r.finding.severity} · ${r.finding.rule_id} · from ${r.finding.source}`);
    if(r.finding.summary)fact('Finding text',node('code',r.finding.summary));
    fact('Last seen',r.finding.last_seen?r.finding.last_seen.replace('T',' ').replace('Z',' UTC'):'unknown');
  }
  const left=fact('Time left','');left.dataset.guardianLeft=r.request;
  card.append(title,facts);
  if(r.spelled_out){const p=node('p','This target has characters that do not print. They are shown as codes such as \\u{202e}. That is unusual.');p.className='fw-guardian-warn';card.append(p);}
  if(r.stops){const p=node('p',guardianWords[r.stops]);p.className='fw-guardian-warn';card.append(p);}
  else if(r.carry!=='ready'){const p=node('p',guardianWords[r.carry]);p.className='fw-guardian-warn';card.append(p);}
  const buttons=document.createElement('div');buttons.className='fw-guardian-buttons';
  const button=(label,act)=>{const b=node('button',label);b.type='button';b.setAttribute('aria-describedby',title.id);b.addEventListener('click',act);return b;};
  const start=()=>{
    const list=[];
    if(!r.stops)list.push(button('Approve…',confirm));
    list.push(button('Deny',()=>answer({action:'deny',request:r.request},card)));
    buttons.replaceChildren(...list);
  };
  function confirm(){
    // Where root keeps the requests, approving also needs the owner's passphrase. It is sent once and never kept.
    const secret=needs?document.createElement('input'):null,ask=needs?node('label','Your approval passphrase '):null;
    if(secret){secret.type='password';secret.autocomplete='off';secret.minLength=8;secret.maxLength=64;secret.setAttribute('aria-describedby',title.id);ask.append(secret);}
    const yes=button(`Yes, ${guardianWords[r.action][1]}${r.minutes===null?'':' '+guardianLength(r.minutes)}`,()=>{
      const what={action:'approve',request:r.request,code:r.code};
      if(secret){if(!/^[ -~]{8,64}$/.test(secret.value)){secret.focus();return;}what.passphrase=secret.value;secret.value='';}
      answer(what,card);
    });
    const back=button('Go back',()=>{start();buttons.children[0].focus?.();});
    buttons.replaceChildren(...(secret?[ask]:[]),yes,back);(secret||back).focus?.();
  }
  start();card.append(buttons);return card;
}
function guardianPanel(body,chip,said,notice,send) {
  // Cards are kept by what they say: one that has not changed keeps its half-finished confirmation and its focus.
  const node=hudTextNode,cards=new Map();let shown=null,rest='';
  const tone=(label,value)=>{chip.textContent=label;chip.dataset.tone=value;};
  const command=(before,text,after)=>{const p=node('p',before);p.append(node('code',text),document.createTextNode(after));return p;};
  const answer=(what,holder)=>{for(const b of holder.querySelectorAll('button'))b.disabled=true;send(what);};
  function off(){
    const box=document.createElement('div');box.className='fw-guardian-buttons';
    const b=node('button','Turn requests off');b.type='button';b.addEventListener('click',()=>answer({action:'disable'},box));box.append(b);return box;
  }
  function tick(now=Date.now()){
    if(!shown)return;
    for(const r of shown.waiting){const at=cards.get(r.request)?.node.querySelector('[data-guardian-left]');if(at)at.textContent=guardianLeft(r,now);}
  }
  function show(p){
    if(p&&p.local_only===true){shown=null;notice.hidden=true;tone('Local HUD only','quiet');cards.clear();rest='';body.replaceChildren(node('p','Requests are answered in the local HUD on this PC, not run as root. In a terminal: megalodon guardian status.'));return;}
    if(!validGuardian(p)){shown=null;notice.hidden=true;tone('Unavailable','waiting');cards.clear();rest='';body.replaceChildren(node('p','Requests could not be read. In a terminal: megalodon guardian status.'));return;}
    shown=p;if(p.said)said.textContent=p.said;
    const n=p.waiting.length;
    notice.hidden=n===0;notice.textContent=n===0?'':n===1?'1 assistant request needs your answer':`${n} assistant requests need your answer`;
    for(const id of [...cards.keys()])if(!p.waiting.some(r=>r.request===id))cards.delete(id);
    for(const r of p.waiting){const key=JSON.stringify(r);if(cards.get(r.request)?.key!==key||p.said)cards.set(r.request,{key,node:guardianCard(r,answer,p.passphrase)});}
    const key=JSON.stringify([p.state,p.problem,p.command,p.recent,p.waiting.map(r=>r.request)]);
    const list=[];
    if(p.state==='off'){tone('Off','quiet');list.push(command('Off. Nothing can ask. To let an assistant ask for a response, set it up in a terminal: ',p.command+' enable','. The guide is docs/guardian.md.'));}
    else if(p.state==='elsewhere'){tone('Root runs checks','quiet');list.push(command('Root runs this PC\'s checks, so requests are kept in root\'s account. Answer them in a terminal: ',p.command+' status','.'),command('To answer them here instead, let this account do so: ',p.command+' screen on','. Approving will then ask for a passphrase you choose.'));}
    else if(p.state==='unavailable'){tone('Needs attention','waiting');list.push(node('p',p.problem),off());}
    else{
      tone(n?`${n} waiting`:'On, none waiting',n?'waiting':'ready');
      list.push(node('p',n?'Read the target before you approve. Nothing happens to a request you do not answer.':'An assistant may ask. Nothing is carried out until you approve it here or in a terminal.'));
      for(const r of p.waiting)list.push(cards.get(r.request).node);
      if(p.recent.length){
        const old=document.createElement('details'),ul=document.createElement('ul');old.append(node('summary','Answered or expired in the last day'),ul);
        for(const r of p.recent){const li=node('li',`${guardianWords[r.status]} · ${guardianWords[r.action][0].toLowerCase()} · `);li.append(node('code',r.target));if(r.undo)li.append(document.createTextNode(' · to undo: '),node('code',p.command.replace(/ guardian$/,'')+' enforce undo '+r.undo));ul.append(li);}
        old.open=!!body.querySelector('details[open]');list.push(old);
      }
      list.push(off());
    }
    // Only touch the page when what it says changed, so a poll never moves focus.
    if(key!==rest||p.said||p.waiting.some(r=>!body.contains(cards.get(r.request).node))){
      const held=document.activeElement;rest=key;body.replaceChildren(...list);
      if(held&&held!==document.activeElement&&body.contains(held))held.focus({preventScroll:true});
    }
    tick();
  }
  return {show,tick,token:()=>shown?.token||null,waiting:()=>shown?shown.waiting.length:0,on:()=>!!shown&&(shown.state==='ready'||shown.state==='unavailable'),root:()=>!!shown&&shown.passphrase};
}
(function guardianScreen(){
  // Only in a real page: the Findings workbench owns its markup there, and timers and observers exist.
  if(typeof document==='undefined'||typeof fetch!=='function'||typeof setTimeout!=='function'||typeof MutationObserver!=='function')return;
  const root=document.getElementById('findings-workbench');
  if(root?.getAttribute?.('data-findings-owned')!=='true'||typeof root.querySelectorAll!=='function')return;
  const body=document.getElementById('fw-guardian-body'),chip=document.getElementById('fw-guardian-state'),said=document.getElementById('fw-guardian-said'),notice=document.getElementById('guardian-notice');
  if(!body||!chip||!said||!notice)return;
  let timer=null,busy=false,stopped=false,serial=0;
  const panel=guardianPanel(body,chip,said,notice,send);
  let currentRead=null;
  async function call(options){
    const controller=new AbortController(),abort=setTimeout(()=>controller.abort(),12000);
    // A newer read supersedes only an earlier GET. Never cancel an operator reply.
    if(options.method==='GET'){
      currentRead?.abort();
      currentRead=controller;
    }
    try{
      const r=await fetch('/api/guardian',{credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store',signal:controller.signal,...options});
      if(r.status===403&&options.method==='GET')return {local_only:true};
      const raw=await r.text();if((!r.ok&&r.status!==409)||raw.length>1048576)throw Error('guardian');
      return JSON.parse(raw);
    }finally{clearTimeout(abort);if(currentRead===controller)currentRead=null;}
  }
  const plan=()=>{clearTimeout(timer);if(!stopped&&!document.hidden)timer=setTimeout(read,panel.on()?(panel.root()?20000:10000):60000);};
  async function read(){
    if(busy||stopped)return;
    if(document.hidden){plan();return;}
    const mine=++serial;
    let value=null;try{value=await call({method:'GET',headers:{'X-Megalodon-Check':'1'}});}catch(e){}
    if(mine!==serial)return;                       // an answer was sent meanwhile: its reply is newer
    if(value?.local_only===true)stopped=true;
    panel.show(value);plan();
  }
  async function send(what){
    const token=panel.token();if(busy||!token)return;
    busy=true;serial++;clearTimeout(timer);said.textContent='Sending your answer…';
    let value=null;
    try{value=await call({method:'POST',headers:{'Content-Type':'application/json','X-Megalodon-Guardian-Token':token},body:JSON.stringify(what)});}catch(e){}
    busy=false;
    if(validGuardian(value)&&value.said){panel.show(value);document.getElementById('fw-guardian-title')?.focus({preventScroll:true});plan();}
    else{said.textContent='No reply, so this may or may not have been recorded. Check the list below before you answer again.';panel.show(null);read();}
  }
  document.addEventListener('visibilitychange',()=>{clearTimeout(timer);if(!document.hidden&&!busy)read();});
  read();
})();
'''
for _name, _value in (('__SCHEMA__', BOARD_SCHEMA), ('__KINDS__', KINDS), ('__REASONS__', list(REASONS)),
                      ('__SEVERITIES__', list(SEVERITIES)), ('__STATES__', list(STATES)), ('__STOPS__', list(STOPS)),
                      ('__CARRY__', list(CARRY)), ('__OUTCOMES__', list(OUTCOMES)), ('__MAX_TARGET__', MAX_TARGET),
                      ('__MAX_WAITING__', MAX_WAITING), ('__MAX_RECENT__', MAX_RECENT)):
    GUARDIAN_JS = GUARDIAN_JS.replace(_name, json.dumps(_value))
