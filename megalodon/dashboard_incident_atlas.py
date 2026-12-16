"""In-tab world map of publicly reported cyber incidents from operator-selected files.

The operator saves a ransomware.live victims list or the EuRepoC global dataset themselves. This tab reads it in the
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
EUREPOC = 'https://zenodo.org/records/14965395'
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_EUREPOC_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 10000
PAGE_SIZE = 10

ATLAS_HTML = f'''
<details id="ki-atlas" class="storage-panel">
 <summary>Incident atlas · reported cyber incidents by country</summary>
 <p>Our own map of publicly reported incidents. Save either list from its publisher, then select it here.
 Files are read in this tab only and forgotten on reload. Links open external sites.</p>
 <div class="ki-imports">
  <div><label>ransomware.live victims JSON · 4 MiB <input id="ki-atlas-file" type="file" accept=".json,application/json"></label>
   <button id="ki-atlas-clear" type="button">Clear ransomware claims</button>
   <p>Recent leak-site claims. Save the <a href="{RANSOMWARE_LIVE_API}" target="_blank" rel="noopener noreferrer">recent victims list</a>.</p>
   <p id="ki-atlas-status" role="status">No file selected.</p></div>
  <div><label>EuRepoC global dataset CSV · 16 MiB <input id="ki-atlas-eurepoc-file" type="file" accept=".csv,text/csv"></label>
   <button id="ki-atlas-eurepoc-clear" type="button">Clear EuRepoC incidents</button>
   <p>Researched state-linked and political incidents since 2000. Save <code>eurepoc_global_dataset_1_3.csv</code> from the
   <a href="{EUREPOC}" target="_blank" rel="noopener noreferrer">EuRepoC Zenodo record</a>.</p>
   <p id="ki-atlas-eurepoc-status" role="status">No file selected.</p></div>
 </div>
 <p id="ki-atlas-total"></p>
 <iframe id="ki-atlas-frame" title="World map of reported cyber incidents by country"
   sandbox="allow-scripts allow-same-origin" referrerpolicy="no-referrer" hidden></iframe>
 <div class="ki-actions">
  <label>Source <select id="ki-atlas-source" autocomplete="off"><option value="all">All sources</option>
   <option value="rl">ransomware.live claims</option><option value="eu">EuRepoC incidents</option></select></label>
  <label>Country <select id="ki-atlas-country" autocomplete="off"><option value="all">All countries</option></select></label>
  <label>Actor <select id="ki-atlas-group" autocomplete="off"><option value="all">All actors</option></select></label>
  <label>Category <select id="ki-atlas-sector" autocomplete="off"><option value="all">All categories</option></select></label>
  <label>Find text or date <input id="ki-atlas-filter" type="search" maxlength="120" autocomplete="off"></label>
  <button type="button" id="ki-atlas-reset">Reset atlas filters</button>
 </div>
 <div class="ki-atlas-grid">
  <div role="group" aria-labelledby="ki-atlas-top-title"><h4 id="ki-atlas-top-title">Most reported countries</h4><ol id="ki-atlas-countries"></ol></div>
  <div role="group" aria-labelledby="ki-atlas-claims-title"><h4 id="ki-atlas-claims-title">Incidents, newest first</h4>
   <div class="ki-actions"><button id="ki-atlas-prev" type="button" disabled>Previous incidents</button>
    <span id="ki-atlas-page" role="status"></span><button id="ki-atlas-next" type="button" disabled>Next incidents</button></div>
   <div id="ki-atlas-list"></div></div>
 </div>
 <p>Countries are the publishers' tags for who was hit, not locations on your network. A leak-site claim is not a confirmed breach,
 and a EuRepoC initiator is the dataset's coded attribution. None of this describes your computer or network.
 Links, screenshots and descriptions in the files are never shown or followed.</p>
 <p>Data: <a href="{RANSOMWARE_LIVE}" target="_blank" rel="noopener noreferrer">Source: Ransomware.live</a>
 (non-commercial use with attribution, <a href="{RANSOMWARE_LIVE_TERMS}" target="_blank" rel="noopener noreferrer">terms</a>) ·
 European Repository of Cyber Incidents (EuRepoC), Global Dataset of Cyber Incidents, CC BY-NC 4.0.</p>
 <p>For news-based incident reports, open <a href="{THREATATLAS}" target="_blank" rel="noopener noreferrer">ThreatAtlas</a>.
 It publishes no API, export or reuse terms, so MEGALODON links to it instead of importing it.</p>
</details>
'''

ATLAS_CSS = '''
#ki-atlas summary{cursor:pointer;font-weight:700}
#ki-atlas label{min-width:0;max-width:100%}
#ki-atlas input,#ki-atlas select{display:block;max-width:100%;min-width:0;margin-top:.4rem}
#ki-atlas .ki-imports{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,21rem),1fr));gap:1rem}
#ki-atlas .ki-imports>div{padding:1rem;background:#0d2530;border:1px solid #375661;border-radius:10px;min-width:0}
#ki-atlas .ki-imports p{margin:.65rem 0 0;overflow-wrap:anywhere}
#ki-atlas iframe{box-sizing:border-box;width:100%;height:420px;margin:.7rem 0;border:1px solid #375661;border-radius:10px;background:#0a1e28}
#ki-atlas .ki-atlas-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,19rem),1fr));gap:1rem}
#ki-atlas h4{margin:.8rem 0 .4rem}
#ki-atlas ol{margin:0;padding-left:1.4rem}
#ki-atlas ol li{margin:.3rem 0}
#ki-atlas ol button{font:inherit;color:#86e4cf;background:none;border:0;padding:0;cursor:pointer;text-align:left;text-decoration:underline}
#ki-atlas meter{display:block;width:100%;height:.6rem}
#ki-atlas-list article{padding:.75rem 1rem;background:#0d2530;border-left:3px solid #ff7a6b;margin:.5rem 0;overflow-wrap:anywhere}
#ki-atlas-list article.ki-eu{border-color:#b9a4ff}
#ki-atlas-list strong{color:#ffc2b8}
#ki-atlas-list .ki-eu strong{color:#d8ccff}
#ki-atlas-list p{margin:.25rem 0 0}
'''

ATLAS_JS = r'''
const incidentAtlas=(()=>{
 const el=name=>document.getElementById('ki-atlas-'+name);
 const frame=el('frame'),host=globalThis.window;
 if(!el('file')?.addEventListener||!frame)return null;
 const points=__POINTS__,pageSize=__PAGE__,maxRecords=__RECORDS__;
 const sources={rl:'ransomware.live',eu:'EuRepoC'};
 const filters={source:el('source'),country:el('country'),group:el('group'),sector:el('sector')},search=el('filter');
 const groups={rl:[],eu:[]};
 let rows=[],matches=[],offset=0,ready=false;
 function check(ok){if(!ok)throw Error('Unsupported incident record');}
 function text(value,max){
   if(typeof value!=='string')return '';
   const clean=value.replace(/\s+/g,' ').trim();
   check(clean.length<=max&&!/[\p{Cc}\p{Cf}\p{Cs}]/u.test(clean));
   return /^(?:n\/?a|not found|not available|unknown|none|null)$/i.test(clean)?'':clean;
 }
 function real(date){
   const at=new Date(date+'T00:00:00Z');
   check(Number.isFinite(at.getTime())&&at.toISOString().startsWith(date));
   return date;
 }
 function day(value){
   if(value===null||value===undefined||value==='')return '';
   check(typeof value==='string'&&value.length<=40&&/^\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d{1,6})?)?)?(?:Z|[+-]\d\d:?\d\d)?$/.test(value));
   return real(value.slice(0,10));
 }
 function dotted(value){
   const match=/^(\d\d)\.(\d\d)\.(\d{4})$/.exec(value.trim());
   check(match);
   return real(match[3]+'-'+match[2]+'-'+match[1]);
 }
 function codes(value){
   const out=[];
   for(const part of String(value||'').split(';')){
     const code=part.trim().toUpperCase();
     if(/^[A-Z]{2}$/.test(code)&&points[code]&&!out.includes(code))out.push(code);  // Drops EU and other non-country codes.
   }
   check(out.length<=40);
   return out;
 }
 function unique(value,max){
   const out=[];
   for(const part of String(value||'').split(';')){const item=text(part,max);if(item&&!out.includes(item))out.push(item);}
   return out.slice(0,6).join(', ');
 }
 function ransomware(raw){
   const data=JSON.parse(raw);
   check(Array.isArray(data)&&data.length>0&&data.length<=maxRecords);
   const out=[];let skipped=0;
   for(const record of data){
     try{
       check(record!==null&&typeof record==='object'&&!Array.isArray(record));
       const title=text(record.victim??record.post_title,200),actor=text(record.group??record.group_name,80);
       check(title&&actor);
       let country=record.country??'';
       check(typeof country==='string'&&country.length<=3);
       country=country.trim().toUpperCase();
       check(country===''||/^[A-Z]{2}$/.test(country));
       const discovered=day(record.discovered),attacked=day(record.attackdate),date=discovered||attacked;
       check(date);
       out.push({source:'rl',title,actor,countries:country?[country]:[],category:text(record.activity,80),date,
         note:attacked&&attacked!==discovered?'Reported attack day '+attacked:''});
     }catch{skipped++;}
   }
   return {out,skipped};
 }
 function csv(raw){
   // RFC 4180 rows; quoted fields may hold commas, quotes and line breaks.
   const table=[];let row=[],field='',quoted=false,i=0;
   for(;i<raw.length;i++){
     const c=raw[i];
     if(quoted){
       if(c==='"'){if(raw[i+1]==='"'){field+='"';i++;}else quoted=false;}
       else field+=c;
       continue;
     }
     if(c==='"'){check(field==='');quoted=true;}
     else if(c===','){row.push(field);field='';check(row.length<=200);}
     else if(c==='\n'||c==='\r'){
       if(c==='\r'&&raw[i+1]==='\n')i++;
       row.push(field);field='';table.push(row);row=[];check(table.length<=maxRecords+1);
     }else field+=c;
   }
   check(!quoted);
   if(field!==''||row.length){row.push(field);table.push(row);}
   return table.filter(cells=>cells.length>1||cells[0]!=='');
 }
 function eurepoc(raw){
   const [header,...body]=csv(raw);
   check(Array.isArray(header)&&body.length>0);
   const at={};
   header.forEach((name,index)=>{if(!(name in at))at[name]=index;});
   for(const name of ['incident_id','name','start_date','incident_type','receiver_country_alpha_2_code','receiver_category','initiator_country'])check(name in at);
   const out=[],seen=new Set();let skipped=0;
   for(const cells of body){
     try{
       check(cells.length===header.length);
       const id=cells[at.incident_id].trim();
       check(/^[0-9]{1,8}$/.test(id)&&!seen.has(id));
       seen.add(id);
       const title=text(cells[at.name],300);
       check(title);
       const initiator=unique(cells[at.initiator_country],80),kind=unique(cells[at.incident_type],80);
       out.push({source:'eu',id,title,date:dotted(cells[at.start_date]),countries:codes(cells[at.receiver_country_alpha_2_code]),
         actor:initiator?'Initiator: '+initiator:'',category:unique(cells[at.receiver_category],80),
         note:'EuRepoC #'+id+(kind?' · '+kind:'')});
     }catch{skipped++;}
   }
   return {out,skipped};
 }
 const name=code=>points[code]?.[0]||(code?code:'No country tag');
 const keys=row=>row.countries.length?row.countries:[''];
 function node(tag,value){const n=document.createElement(tag);n.textContent=value;return n;}
 function option(value,label){const n=node('option',label);n.value=value;return n;}
 function choices(select,values,all){
   const keep=select.value;
   select.replaceChildren(option('all',all),...values.map(([value,label])=>option(value,label)));
   select.value=values.some(([value])=>value===keep)?keep:'all';
 }
 function tally(list,pick){
   const counts=new Map();
   for(const row of list)for(const key of pick(row))counts.set(key,(counts.get(key)||0)+1);
   return [...counts].sort((a,b)=>b[1]-a[1]||String(a[0]).localeCompare(String(b[0]),'en'));
 }
 function passes(row,skipCountry){
   const query=search.value.trim().toLowerCase(),country=filters.country.value;
   return (filters.source.value==='all'||row.source===filters.source.value)
     &&(skipCountry||country==='all'||keys(row).includes(country))
     &&(filters.group.value==='all'||row.actor===filters.group.value)
     &&(filters.sector.value==='all'||row.category===filters.sector.value)
     &&(!query||[row.title,row.actor,row.category,row.date,row.note,...keys(row).map(name)].join(' ').toLowerCase().includes(query));
 }
 function send(){
   if(!ready||!rows.length||!frame.contentWindow)return;
   const selected=filters.country.value;
   const counts=tally(rows.filter(row=>passes(row,true)),row=>row.countries.filter(code=>points[code])).slice(0,300);
   frame.contentWindow.postMessage({type:'megalodon:incident-points',points:counts.map(([code,count])=>({
     code,name:points[code][0],longitude:points[code][1],latitude:points[code][2],count,selected:code===selected}))},host.location.origin);
 }
 function countries(){
   const counts=tally(rows.filter(row=>passes(row,true)),keys).slice(0,12),top=counts[0]?.[1]||1;
   el('countries').replaceChildren(...counts.map(([code,count])=>{
     const item=document.createElement('li'),pick=node('button',name(code)+' · '+count),bar=document.createElement('meter');
     pick.type='button';
     pick.addEventListener('click',()=>{filters.country.value=code;refresh();});
     bar.min=0;bar.max=top;bar.value=count;bar.setAttribute('aria-label',name(code)+' share of listed incidents');
     item.append(pick,bar);
     return item;
   }));
 }
 function render(){
   const page=matches.slice(offset,offset+pageSize);
   el('list').replaceChildren(...page.map(row=>{
     const card=document.createElement('article');
     if(row.source==='eu')card.className='ki-eu';
     card.append(node('strong',row.date+' · '+sources[row.source]+(row.actor?' · '+row.actor:'')),node('p',row.title),
       node('p',(row.countries.length?row.countries.map(name).join(', '):'No country tag')+' · '+(row.category||'Category not reported')+(row.note?' · '+row.note:'')));
     return card;
   }));
   el('prev').disabled=offset===0;
   el('next').disabled=offset+pageSize>=matches.length;
   el('page').textContent=matches.length?'Showing '+(offset+1)+'–'+(offset+page.length)+' of '+matches.length:rows.length?'No matching incidents.':'';
 }
 function refresh(){
   matches=rows.filter(row=>passes(row,false)).sort((a,b)=>b.date.localeCompare(a.date)||a.title.localeCompare(b.title,'en'));
   offset=0;
   countries();render();send();
 }
 function load(){
   rows=[...groups.rl,...groups.eu];
   const days=rows.map(row=>row.date).sort(),unmapped=rows.filter(row=>!row.countries.some(code=>points[code])).length;
   choices(filters.country,tally(rows,keys).map(([code,count])=>[code,name(code)+' ('+count+')']),'All countries');
   choices(filters.group,tally(rows,row=>[row.actor]).map(([value,count])=>[value,(value||'Actor not reported')+' ('+count+')']).slice(0,400),'All actors');
   choices(filters.sector,tally(rows,row=>[row.category]).map(([value,count])=>[value,(value||'Category not reported')+' ('+count+')']).slice(0,400),'All categories');
   const parts=Object.entries(groups).filter(([,list])=>list.length).map(([key,list])=>sources[key]+' '+list.length);
   el('total').textContent=rows.length?rows.length+' incidents ('+parts.join(' · ')+') · '+new Set(rows.flatMap(r=>r.countries)).size+' countries · '
     +days[0]+' to '+days[days.length-1]+(unmapped?' · '+unmapped+' without a mapped country':''):'';
   if(rows.length){frame.hidden=false;if(frame.getAttribute('src')!=='/incident-map'){ready=false;frame.setAttribute('src','/incident-map');}}
   else{frame.hidden=true;ready=false;frame.removeAttribute('src');}
   refresh();
 }
 host?.addEventListener?.('message',event=>{
   if(event.source!==frame.contentWindow||event.origin!==host.location.origin)return;
   if(event.data?.type==='megalodon:incident-map-ready'){ready=true;send();}
   else if(event.data?.type==='megalodon:incident-country'&&typeof event.data.code==='string'&&rows.some(row=>row.countries.includes(event.data.code))){
     filters.country.value=filters.country.value===event.data.code?'all':event.data.code;refresh();}
 });
 for(const select of Object.values(filters))select.addEventListener('change',refresh);
 search.addEventListener('input',refresh);
 el('reset').addEventListener('click',()=>{search.value='';for(const select of Object.values(filters))select.value='all';refresh();});
 el('prev').addEventListener('click',()=>{if(offset){offset-=pageSize;render();}});
 el('next').addEventListener('click',()=>{if(offset+pageSize<matches.length){offset+=pageSize;render();}});
 function picker(key,prefix,max,parse,unit,help){
   const file=el(prefix+'file'),status=el(prefix+'status');
   let revision=0;
   function clear(){++revision;file.value='';groups[key]=[];load();status.textContent='No file selected.';}
   el(prefix+'clear').addEventListener('click',clear);
   file.addEventListener('change',async()=>{
     const selected=file.files?.[0];
     ++revision;groups[key]=[];load();
     if(!selected){status.textContent='No file selected.';return;}
     const ticket=revision;
     status.textContent='Reading selected file…';
     try{
       check(selected.size>0&&selected.size<=max);
       const raw=await selected.text();
       if(ticket!==revision)return;
       const {out,skipped}=parse(raw.replace(/^\uFEFF/,''));
       const seen=new Set(),list=out.filter(row=>{const id=(row.id||'')+'\n'+row.title.toLowerCase()+'\n'+row.actor.toLowerCase()+'\n'+row.date;return !seen.has(id)&&seen.add(id);});
       check(list.length>0);
       groups[key]=list;load();
       status.textContent=list.length+' distinct '+unit+' read in this tab'+(skipped?' · '+skipped+' unreadable rows skipped':'')+'. Nothing was uploaded or saved.';
     }catch{
       if(ticket===revision){groups[key]=[];load();status.textContent='Cannot read the selected file. '+help;}
     }
   });
 }
 picker('rl','',__RL_BYTES__,ransomware,'claims','Choose a ransomware.live victims JSON list up to 4 MiB.');
 picker('eu','eurepoc-',__EU_BYTES__,eurepoc,'incidents','Choose the EuRepoC global dataset CSV up to 16 MiB.');
 return {count:()=>rows.length};
})();
'''.replace('__POINTS__', json.dumps(POINTS, separators=(',', ':'), sort_keys=True)) \
   .replace('__PAGE__', str(PAGE_SIZE)).replace('__RL_BYTES__', str(MAX_FILE_BYTES)) \
   .replace('__EU_BYTES__', str(MAX_EUREPOC_BYTES)).replace('__RECORDS__', str(MAX_RECORDS))

MAP_PAGE = f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Reported cyber incidents by country</title>
<link rel="stylesheet" href="/assets/address-map/maplibre-gl.css">
<link rel="stylesheet" href="/assets/address-map/viewer.css">
<link rel="stylesheet" href="/assets/address-map/incident-viewer.css">
<script type="module" src="/assets/address-map/incident-viewer.mjs"></script></head>
<body><main><nav aria-label="Map controls"><button id="zoom-in" type="button" disabled>Zoom in</button>
<button id="zoom-out" type="button" disabled>Zoom out</button><button id="reset" type="button" disabled>Reset view</button></nav>
<p id="map-status" role="status">Map loading. Country counts remain listed beside the map if graphics are unavailable.</p>
<div id="map" aria-label="Reported incidents by country; arrow keys pan and plus/minus keys zoom"></div>
<p class="credit">Circles mark each country's label point, not an incident location. MapLibre GL JS 6.15.0 ·
{POINT_SOURCE["name"]} and outlines (public domain). Data: Source: Ransomware.live; EuRepoC (CC BY-NC 4.0). No external tiles.</p>
</main></body></html>'''.encode()
