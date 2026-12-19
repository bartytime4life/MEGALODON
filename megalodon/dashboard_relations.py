"""INTEL connections view: a rule or library entry drawn with what the local library links to it.

Read-only. The graph comes from GET /api/knowledge?view=relations&key=...
(megalodon/knowledge_relations.py). Every label is set with textContent or an
SVG text node; no data reaches innerHTML. Selecting a node recentres the view
on it, and the drawing can be saved as an SVG file.
"""
from __future__ import annotations

from html import escape

from .knowledge_relations import rule_links

_OPTIONS = ''.join(f'<option value="{escape(rule)}">{escape(rule)}</option>' for rule in sorted(rule_links()))

RELATIONS_HTML = (
    '<details id="ki-relations-panel"><summary>See how a rule connects to ATT&amp;CK, ATLAS and D3FEND</summary>'
    '<form id="ki-relations-form"><label for="ki-relations-rule">MEGALODON rule or review pattern</label>'
    '<div class="ki-actions"><select id="ki-relations-rule">' + _OPTIONS + '</select>'
    '<button type="submit">Show connections</button>'
    '<button type="button" id="ki-relations-back" disabled>Back</button>'
    '<button type="button" id="ki-relations-save" disabled>Save picture (SVG)</button></div></form>'
    '<p id="ki-relations-status" role="status" aria-live="polite">Pick a rule, or use Show connections on a '
    'search result.</p>'
    '<div id="ki-relations-figure"></div>'
    '<details id="ki-relations-list-box"><summary>Connections as a list</summary><ul id="ki-relations-list"></ul>'
    '</details>'
    '<p class="ki-meta" id="ki-relations-note"></p></details>'
)

RELATIONS_CSS = '''
#ki-relations-figure svg{width:100%;max-width:820px;height:auto;display:block;background:#0b1f28;border:1px solid #2c4752;border-radius:10px}
#ki-relations-figure .rel-node{cursor:pointer}
#ki-relations-figure .rel-node:focus{outline:none}
#ki-relations-figure .rel-node:focus circle,#ki-relations-figure .rel-node:hover circle{stroke:#ffffff;stroke-width:3}
#ki-relations-list li{margin:4px 0}
#ki-relations-list button{margin-left:8px}
'''

RELATIONS_JS = r'''
(()=>{
 const el=id=>document.getElementById(id);
 if(!el('ki-relations-panel')||typeof setTimeout!=='function'||typeof document.createElementNS!=='function')return;
 const NS='http://www.w3.org/2000/svg',W=880,H=640,CX=W/2,CY=H/2,R1=150,R2=262;
 const COLOURS={megalodon:'#e6ba70',attack:'#e06c5c',atlas:'#b38be8',d3fend:'#5cc2a8'};
 const NAMES={megalodon:'MEGALODON rule',attack:'MITRE ATT&CK',atlas:'MITRE ATLAS',d3fend:'MITRE D3FEND'};
 const node=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);return n;};
 const shape=(tag,attrs,text)=>{const n=document.createElementNS(NS,tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));if(text!==undefined)n.textContent=String(text);return n;};
 const short=(v,n)=>v.length>n?v.slice(0,n-1)+'…':v;
 let revision=0,current=null,history=[];
 function valid(v){
   const text=(x,n)=>typeof x==='string'&&x.length>=1&&x.length<=n;
   if(!v||typeof v!=='object'||!Array.isArray(v.nodes)||!Array.isArray(v.edges)||v.nodes.length<1||v.nodes.length>40||
      v.edges.length>600||!Number.isSafeInteger(v.more)||v.more<0||!text(v.center,200)||!text(v.note,400))return false;
   const keys=new Set();
   for(const n of v.nodes){
     if(!n||!text(n.key,200)||keys.has(n.key)||!['rule','reference'].includes(n.kind)||!(n.source in COLOURS)||
        (n.kind==='rule')!==(n.source==='megalodon')||!text(n.identifier,120)||!text(n.title,300)||![0,1,2].includes(n.depth)||
        !(n.url===null||(typeof n.url==='string'&&n.url.startsWith('https://'))))return false;
     keys.add(n.key);
   }
   if(v.nodes[0].key!==v.center||v.nodes[0].depth!==0)return false;
   return v.edges.every(e=>e&&keys.has(e.origin)&&keys.has(e.target)&&e.origin!==e.target&&text(e.relation,64));
 }
 function layout(v){
   // Each first-ring entry gets a slice of the circle in proportion to how many second-ring entries hang from it,
   // so a mitigation with many techniques does not crowd its neighbours.
   const at=new Map(),first=v.nodes.filter(n=>n.depth===1),second=v.nodes.filter(n=>n.depth===2),parent=new Map();
   at.set(v.center,[CX,CY,0]);
   for(const e of v.edges){
     for(const [a,b] of [[e.origin,e.target],[e.target,e.origin]]){
       if(!parent.has(a)&&second.some(n=>n.key===a)&&first.some(n=>n.key===b))parent.set(a,b);
     }
   }
   const children=new Map(first.map(n=>[n.key,[]]));
   for(const n of second)(children.get(parent.get(n.key))||children.get(first[0]?.key)||[]).push(n);
   const weight=n=>1.6+0.5*children.get(n.key).length,total=first.reduce((sum,n)=>sum+weight(n),0)||1;
   let start=first.length?-Math.PI/2-Math.PI*weight(first[0])/total:0;
   for(const n of first){
     const slice=2*Math.PI*weight(n)/total,middle=start+slice/2;
     at.set(n.key,[CX+R1*Math.cos(middle),CY+R1*Math.sin(middle),middle]);
     const list=children.get(n.key),width=Math.min(slice*0.92,0.42*list.length);
     list.forEach((c,i)=>{const a=middle+(list.length>1?-width/2+width*i/(list.length-1):0);at.set(c.key,[CX+R2*Math.cos(a),CY+R2*Math.sin(a),a]);});
     start+=slice;
   }
   return at;
 }
 function draw(v){
   const at=layout(v),svg=shape('svg',{viewBox:`0 0 ${W} ${H}`,xmlns:NS,role:'group','aria-label':`Connections around ${v.nodes[0].identifier}`});
   svg.append(shape('rect',{x:0,y:0,width:W,height:H,fill:'#0b1f28'}));
   for(const e of v.edges){
     const [x1,y1]=at.get(e.origin),[x2,y2]=at.get(e.target);
     const line=shape('line',{x1,y1,x2,y2,stroke:'#47707d','stroke-width':1.5});line.append(shape('title',{},`${e.origin} ${e.relation} ${e.target}`));svg.append(line);
   }
   for(const n of v.nodes){
     const [x,y]=at.get(n.key),g=shape('g',{class:'rel-node',tabindex:0,role:'button','aria-label':`${NAMES[n.source]} ${n.identifier}: ${n.title}. Recentre here.`});
     g.append(shape('circle',{cx:x,cy:y,r:n.depth===0?22:n.depth===1?15:10,fill:COLOURS[n.source],stroke:'#0b1f28','stroke-width':2}));
     const angle=at.get(n.key)[2],font={fill:'#e8f1f2','font-family':'system-ui,sans-serif'};
     let label;
     if(n.depth===0){
       label=shape('text',{...font,x,y:y+40,'text-anchor':'middle','font-size':15});
       label.append(shape('tspan',{x,dy:0,'font-weight':600},short(n.identifier,24)));
       if(n.kind==='reference')label.append(shape('tspan',{x,dy:15,fill:'#a9c0c5','font-size':12},short(n.title,34)));
     }else if(n.depth===1&&v.edges.some(e=>(e.origin===n.key||e.target===n.key)&&e.origin!==v.center&&e.target!==v.center)){
       // A hub of its own: the label goes above it, clear of its outer spokes.
       label=shape('text',{...font,x,y:y-(n.kind==='reference'?34:22),'text-anchor':'middle','font-size':12});
       label.append(shape('tspan',{x,dy:0,'font-weight':600},short(n.identifier,24)));
       if(n.kind==='reference')label.append(shape('tspan',{x,dy:13,fill:'#a9c0c5','font-size':11},short(n.title,28)));
     }else{
       // Labels sit outside the node along its spoke, so they never lie on the lines into the centre.
       const gap=n.depth===1?20:14,lx=x+gap*Math.cos(angle),ly=y+gap*Math.sin(angle)+4,
             anchor=Math.abs(Math.cos(angle))<0.25?'middle':Math.cos(angle)>0?'start':'end',
             shift=anchor==='middle'?(Math.sin(angle)>0?8:-8):0;
       label=shape('text',{...font,x:lx,y:ly+shift,'text-anchor':anchor,'font-size':n.depth===1?12:11});
       label.append(shape('tspan',{x:lx,dy:0,'font-weight':n.depth===1?600:400},short(n.identifier,24)));
       if(n.depth===1&&n.kind==='reference')label.append(shape('tspan',{x:lx,dy:13,fill:'#a9c0c5','font-size':11},short(n.title,28)));
     }
     g.append(shape('title',{},`${NAMES[n.source]} · ${n.identifier}\n${n.title}`),label);
     if(n.key!==v.center){
       g.addEventListener('click',()=>show(n.key,true));
       g.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();show(n.key,true);}});
     }
     svg.append(g);
   }
   let y=20;
   for(const [source,colour] of Object.entries(COLOURS)){
     if(!v.nodes.some(n=>n.source===source))continue;
     svg.append(shape('circle',{cx:20,cy:y,r:6,fill:colour}),shape('text',{x:32,y:y+4,fill:'#c7d6d9','font-size':12,'font-family':'system-ui,sans-serif'},NAMES[source]));y+=20;
   }
   return svg;
 }
 function list(v){
   const names=new Map(v.nodes.map(n=>[n.key,n]));
   return v.edges.map(e=>{
     const li=node('li'),a=names.get(e.origin),b=names.get(e.target),other=a.key===v.center?b:a;
     li.append(node('span',`${a.identifier} ${e.relation} ${b.identifier} · ${short(other.title,120)}`));
     if(other.url){const link=node('a','Open source');link.href=other.url;link.target='_blank';link.rel='noopener noreferrer';li.append(' ',link);}
     const go=node('button','Recentre');go.type='button';go.addEventListener('click',()=>show(other.key,true));li.append(go);
     return li;
   });
 }
 async function show(key,remember){
   const mine=++revision,status=el('ki-relations-status');
   el('ki-relations-panel').open=true;status.textContent='Reading the local library…';
   try{
     const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);
     let v;
     try{
       const r=await fetch('/api/knowledge?view=relations&key='+encodeURIComponent(key),{headers:{'X-Megalodon-Check':'1'},credentials:'same-origin',cache:'no-store',signal:controller.signal});
       const raw=await r.text();if(raw.length>524288)throw Error('The connections answer exceeded its display limit.');
       v=JSON.parse(raw);if(!r.ok)throw Error(v.error||'The local library is unavailable.');
     }finally{clearTimeout(timer);}
     if(mine!==revision)return;
     if(!valid(v))throw Error('The connections answer could not be validated.');
     if(remember&&current&&current!==key)history.push(current);
     current=key;
     el('ki-relations-figure').replaceChildren(draw(v));
     el('ki-relations-list').replaceChildren(...list(v));
     const c=v.nodes[0];
     status.textContent=`${NAMES[c.source]} ${c.identifier}: ${v.nodes.length-1} connected entries${v.more?`, ${v.more} more not shown`:''}. Select one to recentre.`;
     el('ki-relations-note').textContent=v.note;
     el('ki-relations-save').disabled=false;el('ki-relations-back').disabled=!history.length;
   }catch(error){
     if(mine!==revision)return;
     el('ki-relations-figure').replaceChildren();el('ki-relations-list').replaceChildren();
     el('ki-relations-save').disabled=true;
     status.textContent=error.name==='AbortError'?'The local library did not answer in time.':error.message;
   }
 }
 el('ki-relations-form').addEventListener('submit',e=>{e.preventDefault();history=[];show(el('ki-relations-rule').value,false);});
 el('ki-relations-back').addEventListener('click',()=>{const key=history.pop();if(key)show(key,false);});
 el('ki-relations-save').addEventListener('click',()=>{
   const svg=el('ki-relations-figure').querySelector('svg');if(!svg||!current)return;
   const data='<?xml version="1.0" encoding="UTF-8"?>\n'+new XMLSerializer().serializeToString(svg)+'\n';
   const url=URL.createObjectURL(new Blob([data],{type:'image/svg+xml'})),a=document.createElement('a');
   a.href=url;a.download='megalodon-connections-'+current.replace(/[^A-Za-z0-9_.-]+/g,'-').slice(0,80)+'.svg';
   document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
 });
 window.MegalodonRelations={show:key=>{history=[];return show(key,false);}};
})();
'''
