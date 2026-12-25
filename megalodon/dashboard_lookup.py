"""Evidence workspace panel: one lookup for an address, program, package or CVE.

Shows what GET /api/lookup (megalodon.lookup) says, each place asked with its records, what it could not read and what
to look up next. Read-only: a lookup starts only when the owner asks for one, commands are text to copy, and nothing
leaves this PC.
"""
import json

from .lookup import KINDS, MAX_LINKS, MAX_NOTE, MAX_ROWS, PLACES, RANK, SCHEMA, STATE_TEXT, STATES

LOOKUP_HTML = r'''
<section class="storage-panel" id="lookup" aria-labelledby="lookup-title">
 <header class="storage-head"><div><p class="eyebrow">THIS PC / ALL LOCAL RECORDS</p><h2 id="lookup-title" tabindex="-1">Look up</h2>
 <p>Type an address, program, package or CVE and see every record of it on this PC.</p></div></header>
 <form id="lookup-form" role="search" aria-label="Look up in all local records">
  <label for="lookup-value">Address, program, package or CVE</label>
  <div><input id="lookup-value" type="search" maxlength="200" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="203.0.113.7, /usr/sbin/sshd, openssl or CVE-2024-3094"><button type="submit" id="lookup-go">Look up</button><button type="button" id="lookup-back" hidden>← Back</button></div>
 </form>
 <p id="lookup-status" class="storage-caption" role="status" aria-live="polite">Nothing is sent anywhere. Only records kept on this PC are read.</p>
 <div id="lookup-result"></div>
</section>
'''

LOOKUP_CSS = r'''
#lookup { overflow-wrap:anywhere; }
#lookup-form label { display:block; margin:.6rem 0 .35rem; font-size:.85rem; }
#lookup-form > div { display:flex; gap:.5rem; flex-wrap:wrap; }
#lookup-form input { flex:1 1 18rem; min-width:0; min-height:44px; padding:.5rem .7rem; font:inherit; color:#eaf3f7; background:#071821; border:1px solid #3d5965; border-radius:4px; }
#lookup-form button,#lookup .lookup-next button { min-height:44px; }
#lookup-result > h3 { margin:1rem 0 .2rem; font-size:1.2rem; }
#lookup-result > p { margin:.3rem 0 .8rem; line-height:1.6; }
#lookup-result details { border-top:1px solid #28424e; padding:.3rem 0; }
#lookup-result summary { cursor:pointer; min-height:44px; line-height:1.6; padding:.5rem 0; }
#lookup-result summary:focus-visible,#lookup-title:focus-visible,#lookup-result h3:focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; }
#lookup-result [data-state="found"] > summary { font-weight:650; color:#f2ce8b; }
#lookup-result [data-state="nothing"] > summary { color:#b0c5cf; }
#lookup-result [data-state="incomplete"] > summary,#lookup-result [data-state="not_kept"] > summary { color:#cfdae3; }
#lookup-result [data-state="unreadable"] > summary { color:#ffb3a7; }
#lookup-result ul { list-style:none; margin:.2rem 0; padding:0; }
#lookup-result li { margin:.5rem 0; padding:.1rem 0 .1rem .7rem; border-left:3px solid #3d5965; line-height:1.6; }
#lookup-result li[data-severity="CRITICAL"],#lookup-result li[data-severity="HIGH"] { border-left-color:#b0544a; }
#lookup-result li[data-severity="MEDIUM"] { border-left-color:#90743f; }
#lookup-result li strong { display:block; }
#lookup-result li p { margin:.15rem 0; }
#lookup-result time { color:#b0c5cf; font-size:.85rem; }
#lookup-result code { display:inline-block; white-space:normal; overflow-wrap:anywhere; font-size:.82rem; padding:.1rem .35rem; border:1px solid #3d5965; border-radius:4px; }
#lookup-result .lookup-next { display:flex; flex-wrap:wrap; gap:.4rem; align-items:center; margin:.35rem 0; font-size:.85rem; }
#lookup-result .lookup-next button { max-width:100%; overflow-wrap:anywhere; text-align:left; }
'''

LOOKUP_JS = r'''
function validLookup(p) {
  const text=(s,max)=>typeof s==='string'&&s.length>0&&[...s].length<=max&&!/[\x00-\x1f\x7f\u2028\u2029]/.test(s);
  const maybe=(s,max)=>s===null||text(s,max);
  const keys=hudReviewKeys,count=hudReviewCount,stamp=hudReviewStamp;
  const kinds=__KINDS__,states=__STATES__,rank=__RANK__,places=__PLACES__;
  const link=l=>keys(l,['kind','value'])&&Object.hasOwn(kinds,l.kind)&&text(l.value,512);
  const row=r=>keys(r,['title','text','at','severity','command','links'])&&text(r.title,200)&&maybe(r.text,600)
    &&(r.at===null||stamp(r.at))&&(r.severity===null||rank.includes(r.severity))&&maybe(r.command,300)
    &&Array.isArray(r.links)&&r.links.length<=__MAX_LINKS__&&r.links.every(link);
  const place=s=>keys(s,['key','title','state','note','total','rows'])&&Object.hasOwn(places,s.key)&&s.title===places[s.key]
    &&states.includes(s.state)&&maybe(s.note,__MAX_NOTE__)&&count(s.total)&&Array.isArray(s.rows)&&s.rows.length<=__MAX_ROWS__
    &&s.rows.every(row)&&s.total>=s.rows.length&&(s.state==='found')===(s.rows.length>0)&&(s.state==='found'||s.total===0);
  return keys(p,['schema','action_authority','kind','kind_text','value','generated_at','headline','places','elsewhere','not_searched'])
    &&p.schema===__SCHEMA__&&p.action_authority==='none'&&Object.hasOwn(kinds,p.kind)&&p.kind_text===kinds[p.kind]
    &&text(p.value,512)&&stamp(p.generated_at)&&text(p.headline,900)&&Array.isArray(p.places)&&p.places.length>0
    &&p.places.length<=Object.keys(places).length&&p.places.every(place)&&new Set(p.places.map(s=>s.key)).size===p.places.length
    &&(p.elsewhere===null||(keys(p.elsewhere,['text','command'])&&text(p.elsewhere.text,200)&&text(p.elsewhere.command,700)))
    &&text(p.not_searched,400);
}
function renderLookup(panel, payload, next) {
  const node=hudTextNode,when=s=>s.replace('T',' ').replace('Z',' UTC');
  const words=__STATE_TEXT__;
  if(!validLookup(payload)){panel.replaceChildren(node('p','The answer could not be read. Run megalodon lookup in a terminal.'));return false;}
  const title=node('h3',`${payload.value} · ${payload.kind_text}`);title.tabIndex=-1;
  const children=[title,node('p',payload.headline)];
  const command=(before,said)=>{const p=node('p',before);p.append(node('code',said));return p;};
  if(payload.elsewhere!==null)children.push(command(payload.elsewhere.text+' Run in a terminal: ',payload.elsewhere.command));
  const found=payload.places.filter(s=>s.state==='found'),rest=payload.places.filter(s=>s.state!=='found');
  for(const place of [...found,...rest]){
    const card=document.createElement('details');card.dataset.place=place.key;card.dataset.state=place.state;card.open=place.state==='found';
    card.append(node('summary',`${place.title} · ${place.state==='found'?`${place.total} ${place.total===1?'record':'records'}`:words[place.state]}`));
    if(place.rows.length){
      const list=document.createElement('ul');
      for(const r of place.rows){
        const item=document.createElement('li');if(r.severity)item.dataset.severity=r.severity;
        item.append(node('strong',(r.severity?r.severity+' · ':'')+r.title));
        if(r.text)item.append(node('p',r.text));
        if(r.at){const at=node('time',when(r.at));at.dateTime=r.at;item.append(at);}
        if(r.command)item.append(command('To look: ',r.command));
        if(r.links.length){
          const box=document.createElement('div');box.className='lookup-next';box.append(node('span','Look up next:'));
          for(const l of r.links){const b=node('button',l.value);b.type='button';b.addEventListener('click',()=>next(l.value));box.append(b);}
          item.append(box);
        }
        list.append(item);
      }
      card.append(list);
      if(place.total>place.rows.length)card.append(node('p',`${place.total-place.rows.length} more are not shown.`));
    }
    if(place.note){
      // Commands in a note are between backquotes, as in the terminal.
      const note=document.createElement('p');note.append(...place.note.split('`').map((said,i)=>node(i%2?'code':'span',said)));card.append(note);
    }
    children.push(card);
  }
  children.push(node('p',payload.not_searched));
  panel.replaceChildren(...children);
  return true;
}
(function lookupPanel(){
  // Only in a real page that holds this panel.
  if(typeof document==='undefined'||typeof fetch!=='function'||typeof setTimeout!=='function'||typeof AbortController!=='function')return;
  const el=id=>document.getElementById(id);
  if(el('findings-workbench')?.getAttribute?.('data-findings-owned')!=='true')return;
  const form=el('lookup-form'),input=el('lookup-value'),go=el('lookup-go'),back=el('lookup-back'),status=el('lookup-status'),panel=el('lookup-result');
  if(!form||!input||!go||!back||!status||!panel)return;
  const trail=[];let current=null,serial=0,running=null;
  async function find(value,{returning=false}={}){
    value=value.trim();
    if(!value){status.textContent='Type an address, a program, a package or a CVE first.';input.focus();return;}
    const mine=++serial;running?.abort();
    const controller=new AbortController(),abort=setTimeout(()=>controller.abort(),30000);running=controller;
    input.value=value;status.textContent=`Reading local records of ${value}…`;panel.setAttribute('aria-busy','true');
    let said='The records could not be read. Try again, or run megalodon lookup in a terminal.';
    try{
      if(encodeURIComponent(value).length>240){said='That is too long to look up here. Run megalodon lookup in a terminal.';throw Error('lookup');}
      const r=await fetch('/api/lookup?q='+encodeURIComponent(value),{method:'GET',headers:{'X-Megalodon-Check':'1'},credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store',signal:controller.signal});
      const raw=await r.text();if(raw.length>262144)throw Error('lookup');
      if(mine!==serial)return;
      const answer=JSON.parse(raw);
      if(!r.ok){
        if(r.status===403)said='Lookups work in the local HUD on this PC. Run megalodon lookup in a terminal.';
        else if([422,503].includes(r.status)&&typeof answer?.error==='string'&&answer.error.length<=200)said=answer.error[0].toUpperCase()+answer.error.slice(1)+'.';
        throw Error('lookup');
      }
      if(!renderLookup(panel,answer,next=>find(next)))throw Error('lookup');
      if(!returning&&current!==null&&current!==answer.value){trail.push(current);if(trail.length>20)trail.shift();}
      current=answer.value;input.value=current;back.hidden=!trail.length;
      status.textContent=`Read ${answer.generated_at.replace('T',' ').replace('Z',' UTC')}. Nothing was sent anywhere.`;
      panel.querySelector?.('h3')?.focus?.();
    }catch(e){if(mine===serial){panel.replaceChildren();current=null;status.textContent=said;}}
    finally{clearTimeout(abort);if(mine===serial){running=null;panel.removeAttribute('aria-busy');}}
  }
  form.addEventListener('submit',event=>{event.preventDefault();find(input.value);});
  back.addEventListener('click',()=>{const value=trail.pop();if(value!==undefined)find(value,{returning:true});});
  // Other rooms hand over one value; the owner's click there is the request.
  const open=value=>{navigateWorkspace('analysis');el('lookup-title')?.scrollIntoView?.({block:'start'});find(value);};
  let selected=null;const address=el('lookup-from-address'),notice=el('lookup-from-cve'),cves=el('ki-usn-exact');
  if(address){
    document.addEventListener('megalodon:endpoint-selected',event=>{
      selected=typeof event.detail==='string'&&/^[0-9a-fA-F:.]{2,45}$/.test(event.detail)?event.detail:null;address.disabled=selected===null;});
    address.addEventListener('click',()=>{if(selected)open(selected);});
  }
  if(notice&&cves)notice.addEventListener('click',()=>{
    if(/^CVE-\d{4}-\d{4,8}$/.test(cves.value))open(cves.value);
    else{const said=el('ki-usn-cve-coverage');if(said)said.textContent='Choose one CVE first.';}});
})();
'''
for _name, _value in (('__SCHEMA__', SCHEMA), ('__KINDS__', KINDS), ('__STATES__', list(STATES)),
                      ('__RANK__', list(RANK)), ('__PLACES__', {k: v[0] for k, v in PLACES.items()}),
                      ('__MAX_LINKS__', MAX_LINKS), ('__MAX_NOTE__', MAX_NOTE), ('__MAX_ROWS__', MAX_ROWS),
                      ('__STATE_TEXT__', STATE_TEXT)):
    LOOKUP_JS = LOOKUP_JS.replace(_name, json.dumps(_value))
