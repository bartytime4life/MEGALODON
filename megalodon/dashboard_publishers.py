"""In-tab timeline of bounded, operator-selected publisher metadata."""

TIMELINE_HTML = '''
<details id="ki-timeline" class="storage-panel">
 <summary>Publisher timeline · Microsoft, Cisco, Ubuntu &amp; ABB</summary>
 <p>Save the <a href="https://api.msrc.microsoft.com/cvrf/v3.0/updates" target="_blank" rel="noopener noreferrer">Microsoft release index</a>
 or <a href="https://www.cisco.com/.well-known/csaf/changes.csv" target="_blank" rel="noopener noreferrer">Cisco release list</a>
 from the publisher. Links open external sites. Select files below to read them in this tab.</p>
 <div class="ki-imports">
  <div><label>Microsoft JSON · 1 MiB <input id="ki-ms-file" type="file" accept=".json,application/json"></label>
   <button id="ki-ms-clear" type="button">Clear Microsoft</button><p id="ki-ms-status" role="status">No Microsoft file selected.</p></div>
  <div><label>Cisco CSV · 512 KiB <input id="ki-cisco-file" type="file" accept=".csv,text/csv"></label>
   <button id="ki-cisco-clear" type="button">Clear Cisco</button><p id="ki-cisco-status" role="status">No Cisco file selected.</p></div>
 </div>
 <p>Selections from <a href="#ki-ubuntu">Ubuntu notices</a> and <a href="#ki-abb">ABB guidance</a> also appear here.
 Files may be incomplete or stale. Dates describe publisher records. Local installation and patch status are unknown.</p>
 <div class="ki-actions">
  <label>Supplier <select id="ki-timeline-source" autocomplete="off">
   <option value="all">All suppliers</option><option value="ms">Microsoft</option><option value="cisco">Cisco</option>
   <option value="ubuntu">Ubuntu</option><option value="abb">ABB</option>
  </select></label>
  <label>Evidence <select id="ki-timeline-kind" autocomplete="off">
   <option value="all">All records</option><option value="gap">Dates or references to check</option>
   <option value="fix">Vendor fix labels</option><option value="revised">Reported revisions</option>
  </select></label>
  <label>Find date, ID, path or title <input id="ki-timeline-filter" type="search" maxlength="120" autocomplete="off"></label>
  <button type="button" id="ki-timeline-reset">Reset timeline filters</button>
 </div>
 <p id="ki-timeline-total"></p>
 <div class="ki-actions">
  <button id="ki-timeline-prev" type="button" disabled>Previous records</button>
  <span id="ki-timeline-status" role="status">No files selected.</span>
  <button id="ki-timeline-next" type="button" disabled>Next records</button>
 </div>
 <div id="ki-timeline-list"></div>
</details>
'''

TIMELINE_CSS = '''
#ki-timeline summary{cursor:pointer;font-weight:700}
#ki-timeline .ki-imports{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,21rem),1fr));gap:1rem}
#ki-timeline .ki-imports>div{padding:1rem;background:#0d2530;border:1px solid #375661;border-radius:10px;min-width:0}
#ki-timeline .ki-imports p{margin:.65rem 0 0}
#ki-timeline .ki-actions{align-items:end}
#ki-timeline label{min-width:0;max-width:100%}
#ki-timeline input,#ki-timeline select{display:block;max-width:100%;min-width:0;margin-top:.4rem}
#ki-timeline input[type=file]{margin-bottom:.7rem}
#ki-timeline-status{align-self:center}
#ki-timeline-list article{padding:.85rem 1rem;background:#0d2530;border-left:3px solid #66bdbc;margin:.5rem 0;overflow-wrap:anywhere}
#ki-timeline-list strong{color:#86e4cf}
#ki-timeline-list p{margin:.25rem 0 0}
#ki-timeline-list .ki-check{border-color:#e6ba70}
#ki-timeline-list .ki-check strong{color:#ffdc96}
'''

TIMELINE_JS = r'''
const publisherTimeline=(()=>{
 const el=name=>document.getElementById('ki-'+name);
 const panel=name=>el('timeline-'+name);
 const filter=panel('filter'),source=panel('source'),kind=panel('kind');
 if(!filter?.addEventListener)return null;
 const suppliers={ms:'Microsoft',cisco:'Cisco',ubuntu:'Ubuntu',abb:'ABB'};
 const groups={ms:[],cisco:[],ubuntu:[],abb:[]};
 const pageSize=8;
 let matches=[],offset=0;
 function check(ok){if(!ok)throw Error('Unsupported publisher record');}
 function utc(value){
   check(typeof value==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value));
   check(new Date(value).toISOString()===value.slice(0,-1)+'.000Z');
   return value;
 }
 function microsoft(raw){
   const data=JSON.parse(raw);
   check(data['@odata.context']==='https://api.msrc.microsoft.com/$metadata#Updates'&&
         Array.isArray(data.value)&&data.value.length>0&&data.value.length<=500);
   const seen=new Set();
   return data.value.map(record=>{
     const {ID:id,DocumentTitle:title}=record;
     check(typeof id==='string'&&/^[A-Za-z0-9][A-Za-z0-9-]{0,31}$/.test(id)&&!seen.has(id));
     check(record.Alias===id&&record.CvrfUrl==='https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/'+id);
     check(typeof title==='string'&&title.trim()&&title.length<=200&&!/[\p{Cc}\p{Cf}\p{Cs}]/u.test(title));
     seen.add(id);
     const first=utc(record.InitialReleaseDate),current=utc(record.CurrentReleaseDate);
     const gap=current<first,revised=current>first;
     return {id,title,gap,revised,date:gap?first:current,
       label:gap?'Date conflict · sorted by initial release':revised?'Revised release':'Initial release',
       detail:'Initial '+first+' · Reported current '+current+(gap?' · Update time unknown':'')};
   });
 }
 function cisco(raw){
   // Cisco's two-column CSAF profile. Paths are display identifiers only.
   const lines=raw.replace(/\r\n/g,'\n').replace(/\n$/,'').split('\n');
   check(lines.length<=5000);
   const seen=new Set();
   return lines.map(line=>{
     check(line.length<=150);
     const fields=line.split(',');
     check(fields.length===2);
     const [id,stamp]=fields.map(v=>v.startsWith('"')&&v.endsWith('"')?v.slice(1,-1):v);
     check(/^\d{4}\/cisco-[a-z0-9][a-z0-9._-]{0,95}\.json$/.test(id)&&!id.includes('..'));
     const date=utc(stamp),identity=id+','+date;
     check(!seen.has(identity));
     seen.add(identity);
     return {id,date,label:'Indexed release',detail:date+' · Guidance and fix status unknown'};
   });
 }
 function line(tag,value){
   const node=document.createElement(tag);
   node.textContent=value;
   return node;
 }
 function render(){
   const page=matches.slice(offset,offset+pageSize);
   panel('list').replaceChildren(...page.map(({supplier,row})=>{
     const card=document.createElement('article');
     if(row.gap)card.className='ki-check';
     card.append(line('strong',row.date.slice(0,10)+' · '+suppliers[supplier]+' · '+row.label),
       line('p',row.id+(row.title?' · '+row.title:'')),line('p',row.detail));
     return card;
   }));
   panel('prev').disabled=offset===0;
   panel('next').disabled=offset+pageSize>=matches.length;
   panel('status').textContent=matches.length?'Showing '+(offset+1)+'–'+(offset+page.length)+' of '+matches.length:
     Object.values(groups).some(rows=>rows.length)?'No matching records.':'No files selected.';
 }
 function refresh(){
   const query=filter.value.trim().toLowerCase();
   matches=[];
   for(const [supplier,rows] of Object.entries(groups)){
     if(source.value&&source.value!=='all'&&source.value!==supplier)continue;
     for(const row of rows){
       if(kind.value&&kind.value!=='all'&&!row[kind.value])continue;
       if((row.date.slice(0,10)+' '+row.id+' '+(row.title||'')).toLowerCase().includes(query))matches.push({supplier,row});
     }
   }
   // Ubuntu publishes some times without an offset. Do not synthesize a cross-supplier clock.
   matches.sort((a,b)=>b.row.date.slice(0,10).localeCompare(a.row.date.slice(0,10))||
     a.supplier.localeCompare(b.supplier)||b.row.date.localeCompare(a.row.date)||
     a.row.id.localeCompare(b.row.id,'en')||a.row.label.localeCompare(b.row.label,'en'));
   offset=0;
   render();
 }
 function replace(supplier,rows){
   groups[supplier]=rows;
   const counts=Object.entries(groups).filter(([,items])=>items.length)
     .map(([key,items])=>suppliers[key]+' '+items.length);
   panel('total').textContent=counts.length?'All selected records · '+counts.join(' · '):'';
   refresh();
 }
 filter.addEventListener('input',refresh);
 source.addEventListener('change',refresh);
 kind.addEventListener('change',refresh);
 panel('reset').addEventListener('click',()=>{filter.value='';source.value=kind.value='all';refresh();});
 panel('prev').addEventListener('click',()=>{if(offset){offset-=pageSize;render();}});
 panel('next').addEventListener('click',()=>{if(offset+pageSize<matches.length){offset+=pageSize;render();}});
 function picker(supplier,max,parse){
   const file=el(supplier+'-file'),status=el(supplier+'-status');
   let revision=0;
   function clear(){
     ++revision;
     file.value='';
     replace(supplier,[]);
     status.textContent='No '+suppliers[supplier]+' file selected.';
   }
   el(supplier+'-clear').addEventListener('click',clear);
   file.addEventListener('change',async()=>{
     const selected=file.files?.[0];
     clear();
     if(!selected)return;
     const ticket=revision;
     status.textContent='Reading selected file…';
     try{
       check(selected.size>0&&selected.size<=max);
       const raw=await selected.text();
       if(ticket!==revision)return;
       const rows=parse(raw.replace(/^\uFEFF/,''));
       replace(supplier,rows);
       status.textContent=rows.length+' records'+(supplier==='ms'?' · '+rows.filter(r=>r.gap).length+' date conflicts':' · Indexed release times');
     }catch{
       if(ticket===revision)status.textContent='Cannot read the selected '+suppliers[supplier]+' file. Check format and size.';
     }
   });
 }
 picker('ms',1048576,microsoft);
 picker('cisco',524288,cisco);
 return {
   ubuntu(cards){
     replace('ubuntu',cards.map(({id,day,lines,refs})=>({
       id,date:day,label:'Notice published',gap:!refs.ids?.length,
       detail:lines.length+' source package rows'+(refs.ids?.length?'':' · No comparable CVE references')
     })));
   },
   abb(index,advisory){
     const rows=[...(index?.entries.values()||[])].map(entry=>({
       id:entry.id,title:entry.title,date:entry.updated,gap:!!entry.missing,revised:entry.updated>entry.published,
       label:entry.updated>entry.published?'Revised index entry':'Index publication',
       detail:entry.updated+(entry.missing?' · Missing links for '+entry.missing:' · Index metadata only')
     }));
     if(advisory)rows.push({...advisory,label:advisory.revised?'Revised advisory':'Advisory release',
       detail:advisory.date+' · Vendor fix labels '+advisory.fix+' · Applicability unknown'});
     replace('abb',rows);
   }
 };
})();
'''
