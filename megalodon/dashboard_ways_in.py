"""Findings workbench panel: the map from your network to root, drawn from the checks' kept results.

Reads GET /api/ways-in (megalodon.ways_in). Read-only: nothing in this panel runs, opens, probes or changes anything, and
commands are text to copy. The table under the picture has the same facts, and replaces it on a narrow screen.
"""
import json

from .ways_in import (COLUMNS, LEVEL_WORDS, LEVELS, MAX_ACCOUNTS, MAX_NOTE, MAX_PORTS, MAX_SLOTS, MAX_TEXT, MAX_TITLE, READ_STATES,
                      SCHEMA, STATES)

WAYS_IN_HTML = r'''
<section id="fw-ways-in" class="fw-ways-in" aria-labelledby="fw-ways-in-title">
 <header><div><p class="eyebrow">THIS PC / SAVED RESULTS</p><h3 id="fw-ways-in-title" tabindex="-1">From your network to root</h3></div></header>
 <p id="fw-ways-in-said" class="fw-ways-in-said" role="status">The map has not been read yet.</p>
 <div id="fw-ways-in-map" hidden><p class="fw-meta">A thick line is a way to close first. A dashed box or line is not known.</p>
 <div id="fw-ways-in-picture" role="region" aria-label="Map from your network to root. The table below has the same facts." tabindex="0"></div></div>
 <div id="fw-ways-in-table"></div>
 <div id="fw-ways-in-read" class="fw-meta"></div>
</section>
'''

WAYS_IN_CSS = r'''
#fw-ways-in { border:1px solid #28424e; border-left:3px solid #9aedde; border-radius:8px; padding:14px 16px; margin:0 0 18px; min-width:0; overflow-wrap:anywhere; }
#fw-ways-in .fw-ways-in-said { font-size:1.05rem; font-weight:700; margin:.4rem 0; }
#fw-ways-in-picture { overflow-x:auto; margin:.6rem 0 1rem; padding-bottom:6px; }
#fw-ways-in-picture:focus-visible,#fw-ways-in h3:focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; }
#fw-ways-in .ways-sheet { position:relative; }
#fw-ways-in .ways-sheet svg { position:absolute; left:0; top:0; }
#fw-ways-in .ways-sheet path { fill:none; stroke:#5f7f8d; stroke-width:2; }
#fw-ways-in .ways-sheet path[data-level="look"],#fw-ways-in .ways-sheet path[data-level="unknown"] { stroke:#ffd166; }
#fw-ways-in .ways-sheet path[data-level="first"] { stroke:#ff8fa3; stroke-width:5; }
#fw-ways-in .ways-sheet path[data-gap="true"] { stroke-dasharray:6 6; }
#fw-ways-in .ways-column { position:absolute; top:0; font-weight:700; color:#a9bfc6; }
#fw-ways-in .ways-box { position:absolute; box-sizing:border-box; padding:5px 9px; border:1px solid #4b6a78; border-radius:9px; background:#0c1c26; display:flex; flex-direction:column; justify-content:center; overflow:hidden; }
#fw-ways-in .ways-box b { font-size:.9rem; line-height:1.25; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; color:#e8f4f5; }
#fw-ways-in .ways-box span { font-size:.78rem; line-height:1.25; color:#b9ccd2; display:-webkit-box; -webkit-box-orient:vertical; -webkit-line-clamp:3; overflow:hidden; }
#fw-ways-in .ways-box[data-level="look"] { border-color:#ffd166; background:#2e2610; }
#fw-ways-in .ways-box[data-level="first"] { border:2px solid #ff8fa3; background:#3a1420; }
#fw-ways-in .ways-box[data-level="stopped"] { border-color:#51e6cf; background:#0b2a2b; }
#fw-ways-in .ways-box[data-gap="true"] { border-style:dashed; border-color:#ffd166; }
#fw-ways-in table { width:100%; border-collapse:collapse; font-size:.88rem; }
#fw-ways-in caption { text-align:left; font-weight:700; padding:.4rem 0; }
#fw-ways-in th,#fw-ways-in td { text-align:left; vertical-align:top; padding:.5rem .6rem .5rem 0; border-top:1px solid #28424e; line-height:1.45; }
#fw-ways-in tr[data-level="first"] td:first-child { color:#ffb3a7; font-weight:700; }
#fw-ways-in tr[data-level="look"] td:first-child,#fw-ways-in tr[data-level="unknown"] td:first-child { color:#f2ce8b; font-weight:700; }
#fw-ways-in code { white-space:normal; overflow-wrap:anywhere; padding:.1rem .35rem; border:1px solid #3d5965; border-radius:4px; }
#fw-ways-in-read p { margin:.4rem 0; line-height:1.5; }
@media (max-width:760px) {
 #fw-ways-in-map { display:none; }
 #fw-ways-in table,#fw-ways-in caption,#fw-ways-in tbody,#fw-ways-in tr,#fw-ways-in td { display:block; }
 #fw-ways-in thead { position:absolute; width:1px; height:1px; overflow:hidden; clip-path:inset(50%); }
 #fw-ways-in tr { border-top:1px solid #28424e; padding:.7rem 0; }
 #fw-ways-in td { border:0; padding:.15rem 0; }
 #fw-ways-in td[data-label]::before { content:attr(data-label) ": "; color:#a9bfc6; }
}
'''

WAYS_IN_JS = r'''
function validWaysIn(p) {
  const length=(s,max)=>[...s].length<=max,bare=s=>!/[\x00-\x1f\x7f\u2028\u2029]/.test(s);
  const text=(s,max)=>typeof s==='string'&&s.length>0&&length(s,max)&&bare(s),loose=(s,max)=>s===''||text(s,max);
  const keys=hudReviewKeys,count=hudReviewCount,stamp=hudReviewStamp,levels=__LEVELS__;
  const step=s=>keys(s,['title','text','gap'])&&text(s.title,__MAX_TITLE__)&&loose(s.text,__MAX_TEXT__)&&typeof s.gap==='boolean';
  const way=w=>keys(w,['level','firewall','port','program','account','root'])&&levels.includes(w.level)
    &&[w.firewall,w.port,w.program].every(step)&&[w.account,w.root].every(s=>s===null||step(s))
    &&!(w.level==='plain'&&[w.firewall,w.port,w.program,w.account,w.root].some(s=>s!==null&&s.gap))&&!(w.level==='stopped'&&w.firewall.gap);
  const slot=n=>count(n)&&n<p.slots;
  const box=b=>keys(b,['column','slot','span','level','gap','title','text'])&&count(b.column)&&b.column<6&&slot(b.slot)&&count(b.span)
    &&b.span>0&&b.slot+b.span<=p.slots&&levels.includes(b.level)&&typeof b.gap==='boolean'&&text(b.title,__MAX_TITLE__)&&loose(b.text,__MAX_TEXT__);
  const line=l=>keys(l,['column','a','b','level','gap'])&&count(l.column)&&l.column<5&&slot(l.a)&&slot(l.b)&&levels.includes(l.level)&&typeof l.gap==='boolean';
  const read=r=>keys(r,['check','title','at','state','text','command','gap'])&&/^[a-z]{1,16}$/.test(r.check)&&text(r.title,80)
    &&(r.at===null||stamp(r.at))&&__READ_STATES__.includes(r.state)&&text(r.text,__MAX_TEXT__)&&text(r.command,__MAX_NOTE__)&&(r.gap===null||text(r.gap,__MAX_NOTE__));
  const room=__MAX_PORTS__*__MAX_ACCOUNTS__;
  return keys(p,['schema','state','action_authority','generated_at','headline','gaps','slots','boxes','lines','ways','more','read','note','command'])
    &&p.schema===__SCHEMA__&&__STATES__.includes(p.state)&&p.action_authority==='none'&&stamp(p.generated_at)&&text(p.headline,300)
    &&typeof p.gaps==='boolean'&&count(p.slots)&&p.slots<=__MAX_SLOTS__&&Array.isArray(p.boxes)&&p.boxes.length<=6*__MAX_SLOTS__&&p.boxes.every(box)
    &&Array.isArray(p.lines)&&p.lines.length<=room+5*__MAX_SLOTS__&&p.lines.every(line)&&Array.isArray(p.ways)&&p.ways.length<=room&&p.ways.every(way)
    &&count(p.more)&&Array.isArray(p.read)&&p.read.length===3&&p.read.every(read)&&text(p.note,__MAX_NOTE__)
    &&(p.gaps||p.read.every(r=>r.state==='fresh'&&r.gap===null))&&(p.command===null)===(p.state==='ready')&&(p.command===null||text(p.command,__MAX_NOTE__))
    &&(p.state==='ready'||p.ways.length===0);
}
function renderWaysIn(at, payload) {
  const node=hudTextNode,clear=()=>{at.map.hidden=true;at.picture.replaceChildren();at.table.replaceChildren();at.read.replaceChildren();};
  const say=words=>{if(at.said.textContent!==words)at.said.textContent=words;};
  if(payload&&payload.schema===__SCHEMA__&&payload.state==='pending'){say('Reading the saved results…');clear();return;}
  if(payload&&payload.local_only===true){say('The map is shown in the local HUD on this PC only.');clear();return;}
  if(!validWaysIn(payload)){say('The map could not be read, so nothing is known from it.');clear();return;}
  say(payload.headline+'.');
  const wide=156,gap=34,row=92,high=78,top=30,names=__COLUMNS__,left=c=>c*(wide+gap);
  at.map.hidden=payload.ways.length===0;
  if(payload.ways.length){
    const sheet=document.createElement('div');sheet.className='ways-sheet';sheet.setAttribute('aria-hidden','true');
    const w=6*wide+5*gap,h=top+payload.slots*row;sheet.style.width=w+'px';sheet.style.height=h+'px';
    const space='http://www.w3.org/2000/svg',svg=document.createElementNS(space,'svg');svg.setAttribute('width',w);svg.setAttribute('height',h);
    for(const l of payload.lines){
      const x=left(l.column)+wide,end=left(l.column+1),a=top+l.a*row+high/2,b=top+l.b*row+high/2,path=document.createElementNS(space,'path');
      path.setAttribute('d',`M${x} ${a} C${x+18} ${a} ${end-18} ${b} ${end} ${b}`);path.dataset.level=l.level;path.dataset.gap=String(l.gap);svg.append(path);
    }
    sheet.append(svg);
    names.forEach((name,c)=>{const head=node('span',name);head.className='ways-column';head.style.left=left(c)+'px';sheet.append(head);});
    for(const b of payload.boxes){
      const box=document.createElement('div');box.className='ways-box';box.dataset.level=b.level;box.dataset.gap=String(b.gap);
      box.style.left=left(b.column)+'px';box.style.top=top+b.slot*row+'px';box.style.width=wide+'px';box.style.height=high+(b.span-1)*row+'px';
      box.append(node('b',b.title));if(b.text)box.append(node('span',b.text));sheet.append(box);
    }
    at.picture.replaceChildren(sheet);
    const table=document.createElement('table'),head=document.createElement('thead'),body=document.createElement('tbody'),titles=document.createElement('tr');
    const labels=['What to do',...names.slice(1)],words=__LEVEL_WORDS__;
    for(const label of labels){const cell=node('th',label);cell.setAttribute('scope','col');titles.append(cell);}
    head.append(titles);
    for(const way of payload.ways){
      const line=document.createElement('tr');line.dataset.level=way.level;
      const said=s=>s===null?'Not reached':s.title+(s.text?'. '+s.text:'');
      [words[way.level],...[way.firewall,way.port,way.program,way.account,way.root].map(said)].forEach((value,i)=>{
        const cell=node('td',value);cell.dataset.label=labels[i];line.append(cell);});
      body.append(line);
    }
    table.append(node('caption','The same facts as a table, worst first'),head,body);at.table.replaceChildren(table);
    if(payload.more)at.table.append(node('p',`${payload.more} more left out, none worse than the last one here.`));
  }else{at.picture.replaceChildren();at.table.replaceChildren();}
  const notes=[];
  if(payload.command!==null){const p=node('p','Draw the map from root\'s results in a terminal, then open report.html: ');p.append(node('code',payload.command));notes.push(p);}
  else for(const r of payload.read){
    const p=node('p',`${r.title}: ${r.text}.${r.gap===null?'':' Could not see: '+r.gap+'.'}`);
    if(r.state!=='fresh')p.append(node('span',' To read it again: '),node('code',r.command));
    notes.push(p);
  }
  notes.push(node('p',payload.note+' Nothing was opened or tried to draw this.'));at.read.replaceChildren(...notes);
}
(function waysInPanel(){
  // Only in a real page: the Findings workbench owns its markup there, and timers and observers exist.
  if(typeof document==='undefined'||typeof fetch!=='function'||typeof setTimeout!=='function'||typeof MutationObserver!=='function')return;
  const root=document.getElementById('findings-workbench');
  if(root?.getAttribute?.('data-findings-owned')!=='true'||typeof root.querySelectorAll!=='function')return;
  const at={};for(const name of ['said','map','picture','table','read'])at[name]=document.getElementById('fw-ways-in-'+name);
  const view=document.getElementById('workspace-findings');
  if(!view||Object.values(at).some(part=>!part))return;
  let timer=null,reading=false,nextRead=0,stopped=false;
  const visible=()=>!document.hidden&&!view.hidden;
  async function read(){
    if(reading||stopped||!visible())return;reading=true;
    const controller=new AbortController(),abort=setTimeout(()=>controller.abort(),12000);
    let delay=60000;
    try{
      const r=await fetch('/api/ways-in',{method:'GET',headers:{'X-Megalodon-Check':'1'},credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store',signal:controller.signal});
      if(r.status===403){stopped=true;renderWaysIn(at,{local_only:true});return;}
      const raw=await r.text();if(!r.ok||raw.length>262144)throw Error('ways in');
      const value=JSON.parse(raw);renderWaysIn(at,value);if(value.state==='pending')delay=3000;
    }catch(e){renderWaysIn(at,null);delay=30000;}
    finally{clearTimeout(abort);reading=false;nextRead=performance.now()+delay;wake();}
  }
  function wake(){
    clearTimeout(timer);
    if(!visible()||reading||stopped)return;
    const remaining=nextRead-performance.now();
    if(remaining<=0)read();else timer=setTimeout(read,Math.ceil(remaining));
  }
  document.addEventListener('visibilitychange',wake);
  new MutationObserver(wake).observe(view,{attributes:true,attributeFilter:['hidden']});
  read();
})();
'''
for _name, _value in (('__SCHEMA__', SCHEMA), ('__STATES__', list(STATES)), ('__READ_STATES__', list(READ_STATES)),
                      ('__LEVELS__', list(LEVELS)), ('__LEVEL_WORDS__', LEVEL_WORDS), ('__COLUMNS__', list(COLUMNS)),
                      ('__MAX_TITLE__', MAX_TITLE), ('__MAX_TEXT__', MAX_TEXT), ('__MAX_NOTE__', MAX_NOTE),
                      ('__MAX_PORTS__', MAX_PORTS), ('__MAX_ACCOUNTS__', MAX_ACCOUNTS), ('__MAX_SLOTS__', MAX_SLOTS)):
    WAYS_IN_JS = WAYS_IN_JS.replace(_name, json.dumps(_value))
