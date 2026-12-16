"""In-tab world map of publicly reported ransomware claims from an operator-selected file.

The operator saves a ransomware.live victims list themselves. This tab reads it in the
browser, keeps no copy, follows no file-supplied link and never contacts the publisher.
ThreatAtlas (threatatlas.live) publishes no API, export, license or terms, so it is
linked as an outside reference rather than imported.
"""
import json

from .country_points import POINTS, SOURCE as POINT_SOURCE

RANSOMWARE_LIVE = 'https://www.ransomware.live/'
RANSOMWARE_LIVE_API = 'https://www.ransomware.live/apidocs'
RANSOMWARE_LIVE_TERMS = 'https://www.ransomware.live/t&c'
THREATATLAS = 'https://www.threatatlas.live/'
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_RECORDS = 5000
PAGE_SIZE = 10

ATLAS_HTML = f'''
<details id="ki-atlas" class="storage-panel">
 <summary>Incident atlas · reported ransomware claims by country</summary>
 <p>See where publicly claimed ransomware victims are reported, by country, group and sector.
 Save the <a href="{RANSOMWARE_LIVE_API}" target="_blank" rel="noopener noreferrer">ransomware.live recent victims list</a>
 as JSON, then select the file here. It is read in this tab only and forgotten on reload.</p>
 <div class="ki-actions">
  <label>Victims JSON · 4 MiB <input id="ki-atlas-file" type="file" accept=".json,application/json"></label>
  <button id="ki-atlas-clear" type="button">Clear atlas</button>
 </div>
 <p id="ki-atlas-status" role="status">No file selected.</p>
 <p id="ki-atlas-total"></p>
 <iframe id="ki-atlas-frame" title="World map of reported ransomware claims by country"
   sandbox="allow-scripts allow-same-origin" referrerpolicy="no-referrer" hidden></iframe>
 <div class="ki-actions">
  <label>Country <select id="ki-atlas-country" autocomplete="off"><option value="all">All countries</option></select></label>
  <label>Group <select id="ki-atlas-group" autocomplete="off"><option value="all">All groups</option></select></label>
  <label>Sector <select id="ki-atlas-sector" autocomplete="off"><option value="all">All sectors</option></select></label>
  <label>Find victim, group, sector or date <input id="ki-atlas-filter" type="search" maxlength="120" autocomplete="off"></label>
  <button type="button" id="ki-atlas-reset">Reset atlas filters</button>
 </div>
 <div class="ki-atlas-grid">
  <div role="group" aria-labelledby="ki-atlas-top-title"><h4 id="ki-atlas-top-title">Most reported countries</h4><ol id="ki-atlas-countries"></ol></div>
  <div role="group" aria-labelledby="ki-atlas-claims-title"><h4 id="ki-atlas-claims-title">Claims, newest first</h4>
   <div class="ki-actions"><button id="ki-atlas-prev" type="button" disabled>Previous claims</button>
    <span id="ki-atlas-page" role="status"></span><button id="ki-atlas-next" type="button" disabled>Next claims</button></div>
   <div id="ki-atlas-list"></div></div>
 </div>
 <p>A leak-site claim is not a confirmed breach, and the country is the publisher's tag. None of this describes your network.
 Data: <a href="{RANSOMWARE_LIVE}" target="_blank" rel="noopener noreferrer">Source: Ransomware.live</a>,
 free for non-commercial use with attribution under its <a href="{RANSOMWARE_LIVE_TERMS}" target="_blank" rel="noopener noreferrer">terms</a>.
 Onion, screenshot and press links in the file are never shown or followed.</p>
 <p>For news-based incident reports, open <a href="{THREATATLAS}" target="_blank" rel="noopener noreferrer">ThreatAtlas</a>.
 It publishes no API, export or reuse terms, so MEGALODON links to it instead of importing it.</p>
</details>
'''

ATLAS_CSS = '''
#ki-atlas summary{cursor:pointer;font-weight:700}
#ki-atlas label{min-width:0;max-width:100%}
#ki-atlas input,#ki-atlas select{display:block;max-width:100%;min-width:0;margin-top:.4rem}
#ki-atlas iframe{box-sizing:border-box;width:100%;height:420px;margin:.7rem 0;border:1px solid #375661;border-radius:10px;background:#0a1e28}
#ki-atlas .ki-atlas-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,19rem),1fr));gap:1rem}
#ki-atlas h4{margin:.8rem 0 .4rem}
#ki-atlas ol{margin:0;padding-left:1.4rem}
#ki-atlas ol li{margin:.3rem 0}
#ki-atlas ol button{font:inherit;color:#86e4cf;background:none;border:0;padding:0;cursor:pointer;text-align:left;text-decoration:underline}
#ki-atlas meter{display:block;width:100%;height:.6rem}
#ki-atlas-list article{padding:.75rem 1rem;background:#0d2530;border-left:3px solid #ff7a6b;margin:.5rem 0;overflow-wrap:anywhere}
#ki-atlas-list strong{color:#ffc2b8}
#ki-atlas-list p{margin:.25rem 0 0}
'''

ATLAS_JS = r'''
const incidentAtlas=(()=>{
 const el=name=>document.getElementById('ki-atlas-'+name);
 const file=el('file'),frame=el('frame'),host=globalThis.window;
 if(!file?.addEventListener||!frame)return null;
 const points=__POINTS__,pageSize=__PAGE__,maxBytes=__BYTES__,maxRecords=__RECORDS__;
 const filters={country:el('country'),group:el('group'),sector:el('sector')},search=el('filter');
 let rows=[],matches=[],offset=0,revision=0,ready=false;
 function check(ok){if(!ok)throw Error('Unsupported victims record');}
 function text(value,max){
   if(typeof value!=='string')return '';
   const clean=value.replace(/\s+/g,' ').trim();
   check(clean.length<=max&&!/[\p{Cc}\p{Cf}\p{Cs}]/u.test(clean));
   return /^(?:n\/?a|not found|unknown|none|null)$/i.test(clean)?'':clean;
 }
 function day(value){
   if(value===null||value===undefined||value==='')return '';
   check(typeof value==='string'&&value.length<=40&&/^\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d{1,6})?)?)?(?:Z|[+-]\d\d:?\d\d)?$/.test(value));
   const date=value.slice(0,10);
   check(Number.isFinite(Date.parse(date+'T00:00:00Z'))&&new Date(date+'T00:00:00Z').toISOString().startsWith(date));
   return date;
 }
 function parse(raw){
   const data=JSON.parse(raw);
   check(Array.isArray(data)&&data.length>0&&data.length<=maxRecords);
   const seen=new Set(),out=[];
   for(const record of data){
     check(record!==null&&typeof record==='object'&&!Array.isArray(record));
     const victim=text(record.victim??record.post_title,200),group=text(record.group??record.group_name,80);
     check(victim&&group);
     let country=record.country??'';
     check(typeof country==='string'&&country.length<=3);
     country=country.trim().toUpperCase();
     check(country===''||/^[A-Z]{2}$/.test(country));
     const discovered=day(record.discovered),attacked=day(record.attackdate),date=discovered||attacked;
     check(date);
     const key=victim.toLowerCase()+'\n'+group.toLowerCase()+'\n'+date;
     if(seen.has(key))continue;
     seen.add(key);
     out.push({victim,group,country,sector:text(record.activity,80),discovered,attacked,date});
   }
   return out;
 }
 const name=code=>points[code]?.[0]||(code?code:'No country tag');
 function node(tag,value){const n=document.createElement(tag);n.textContent=value;return n;}
 function option(value,label){const n=node('option',label);n.value=value;return n;}
 function choices(select,values,all){
   const keep=select.value;
   select.replaceChildren(option('all',all),...values.map(([value,label])=>option(value,label)));
   select.value=values.some(([value])=>value===keep)?keep:'all';
 }
 function tally(list,key){
   const counts=new Map();
   for(const row of list)counts.set(row[key],(counts.get(row[key])||0)+1);
   return [...counts].sort((a,b)=>b[1]-a[1]||String(a[0]).localeCompare(String(b[0]),'en'));
 }
 function passes(row,skipCountry){
   const query=search.value.trim().toLowerCase();
   return (skipCountry||filters.country.value==='all'||row.country===filters.country.value)
     &&(filters.group.value==='all'||row.group===filters.group.value)
     &&(filters.sector.value==='all'||row.sector===filters.sector.value)
     &&(!query||[row.victim,row.group,row.sector,row.date,name(row.country)].join(' ').toLowerCase().includes(query));
 }
 function send(){
   if(!ready||!rows.length||!frame.contentWindow)return;
   const selected=filters.country.value;
   const counts=tally(rows.filter(row=>passes(row,true)&&points[row.country]),'country');
   frame.contentWindow.postMessage({type:'megalodon:incident-points',points:counts.map(([code,count])=>({
     code,name:points[code][0],longitude:points[code][1],latitude:points[code][2],count,selected:code===selected}))},host.location.origin);
 }
 function countries(){
   const counts=tally(rows.filter(row=>passes(row,true)),'country').slice(0,12),top=counts[0]?.[1]||1;
   el('countries').replaceChildren(...counts.map(([code,count])=>{
     const item=document.createElement('li'),pick=node('button',name(code)+' · '+count),bar=document.createElement('meter');
     pick.type='button';
     pick.addEventListener('click',()=>{filters.country.value=code;refresh();});
     bar.min=0;bar.max=top;bar.value=count;bar.setAttribute('aria-label',name(code)+' share of listed claims');
     item.append(pick,bar);
     return item;
   }));
 }
 function render(){
   const page=matches.slice(offset,offset+pageSize);
   el('list').replaceChildren(...page.map(row=>{
     const card=document.createElement('article');
     card.append(node('strong',row.date+' · '+row.group),node('p',row.victim),
       node('p',name(row.country)+' · '+(row.sector||'Sector not reported')+(row.attacked&&row.attacked!==row.discovered?' · Reported attack day '+row.attacked:'')));
     return card;
   }));
   el('prev').disabled=offset===0;
   el('next').disabled=offset+pageSize>=matches.length;
   el('page').textContent=matches.length?'Showing '+(offset+1)+'–'+(offset+page.length)+' of '+matches.length:rows.length?'No matching claims.':'';
 }
 function refresh(){
   matches=rows.filter(row=>passes(row,false)).sort((a,b)=>b.date.localeCompare(a.date)||a.victim.localeCompare(b.victim,'en'));
   offset=0;
   countries();render();send();
 }
 function load(list){
   rows=list;
   const days=rows.map(row=>row.date).sort(),unmapped=rows.filter(row=>!points[row.country]).length;
   choices(filters.country,tally(rows,'country').map(([code,count])=>[code||'',name(code)+' ('+count+')']),'All countries');
   choices(filters.group,tally(rows,'group').map(([value,count])=>[value,value+' ('+count+')']),'All groups');
   choices(filters.sector,tally(rows,'sector').map(([value,count])=>[value,(value||'Sector not reported')+' ('+count+')']),'All sectors');
   el('total').textContent=rows.length?rows.length+' claims · '+new Set(rows.map(r=>r.country).filter(Boolean)).size+' countries · '
     +new Set(rows.map(r=>r.group)).size+' groups · '+days[0]+' to '+days[days.length-1]+(unmapped?' · '+unmapped+' without a mapped country':''):'';
   if(rows.length){frame.hidden=false;if(frame.getAttribute('src')!=='/incident-map'){ready=false;frame.setAttribute('src','/incident-map');}}
   else{frame.hidden=true;ready=false;frame.removeAttribute('src');}
   refresh();
 }
 function clear(){
   ++revision;file.value='';search.value='';
   for(const select of Object.values(filters))select.value='all';
   load([]);
   el('status').textContent='No file selected.';
 }
 host?.addEventListener?.('message',event=>{
   if(event.source!==frame.contentWindow||event.origin!==host.location.origin)return;
   if(event.data?.type==='megalodon:incident-map-ready'){ready=true;send();}
   else if(event.data?.type==='megalodon:incident-country'&&typeof event.data.code==='string'&&rows.some(row=>row.country===event.data.code)){
     filters.country.value=filters.country.value===event.data.code?'all':event.data.code;refresh();}
 });
 for(const select of Object.values(filters))select.addEventListener('change',refresh);
 search.addEventListener('input',refresh);
 el('reset').addEventListener('click',()=>{search.value='';for(const select of Object.values(filters))select.value='all';refresh();});
 el('prev').addEventListener('click',()=>{if(offset){offset-=pageSize;render();}});
 el('next').addEventListener('click',()=>{if(offset+pageSize<matches.length){offset+=pageSize;render();}});
 el('clear').addEventListener('click',clear);
 file.addEventListener('change',async()=>{
   const selected=file.files?.[0];
   ++revision;load([]);
   if(!selected){el('status').textContent='No file selected.';return;}
   const ticket=revision;
   el('status').textContent='Reading selected file…';
   try{
     check(selected.size>0&&selected.size<=maxBytes);
     const raw=await selected.text();
     if(ticket!==revision)return;
     const list=parse(raw.replace(/^\uFEFF/,''));
     load(list);
     el('status').textContent=list.length+' distinct claims read in this tab. Nothing was uploaded or saved.';
   }catch{
     if(ticket===revision){load([]);el('status').textContent='Cannot read the selected file. Choose a ransomware.live victims JSON list up to 4 MiB.';}
   }
 });
 return {count:()=>rows.length};
})();
'''.replace('__POINTS__', json.dumps(POINTS, separators=(',', ':'), sort_keys=True)) \
   .replace('__PAGE__', str(PAGE_SIZE)).replace('__BYTES__', str(MAX_FILE_BYTES)) \
   .replace('__RECORDS__', str(MAX_RECORDS))

MAP_PAGE = f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Reported ransomware claims by country</title>
<link rel="stylesheet" href="/assets/address-map/maplibre-gl.css">
<link rel="stylesheet" href="/assets/address-map/viewer.css">
<link rel="stylesheet" href="/assets/address-map/incident-viewer.css">
<script type="module" src="/assets/address-map/incident-viewer.mjs"></script></head>
<body><main><nav aria-label="Map controls"><button id="zoom-in" type="button" disabled>Zoom in</button>
<button id="zoom-out" type="button" disabled>Zoom out</button><button id="reset" type="button" disabled>Reset view</button></nav>
<p id="map-status" role="status">Map loading. Country counts remain listed beside the map if graphics are unavailable.</p>
<div id="map" aria-label="Reported claims by country; arrow keys pan and plus/minus keys zoom"></div>
<p class="credit">Circles mark each country's label point, not a victim's location. MapLibre GL JS 6.15.0 ·
{POINT_SOURCE["name"]} and outlines (public domain). Claims: Source: Ransomware.live. No external tiles.</p>
</main></body></html>'''.encode()
