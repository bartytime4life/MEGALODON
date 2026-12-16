"""Preview locally selected ABB metadata without network or storage access."""

ABB_HTML = '''
<details class="storage-panel" id="ki-abb">
 <summary>ABB advisory history</summary>
 <p>Compare two saved <a href="https://psirt.abb.com/csaf/abb-csaf-feed-tlp-white.json" target="_blank" rel="noopener noreferrer">ABB indexes</a>
 or open a CSAF file from <a href="https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications" target="_blank" rel="noopener noreferrer">ABB advisories</a>
 for release dates and fix labels. Both links open external sites.</p>
 <p>Files stay in this tab until cleared or reloaded. Origin, signatures, freshness and local impact are unverified.</p>
 <div class="ki-actions">
  <label>ABB index or advisory (1 MiB maximum) <input type="file" id="ki-abb-file" accept=".json,application/json"></label>
  <button type="button" id="ki-abb-clear">Clear ABB</button>
 </div>
 <p id="ki-abb-status" role="status">No ABB file selected.</p>
 <div id="ki-abb-document"></div>
 <div id="ki-abb-controls" hidden>
  <div class="ki-actions">
   <label>Advisory ID or title <input type="search" id="ki-abb-filter" maxlength="120" autocomplete="off"></label>
   <label>Show <select id="ki-abb-view">
    <option value="all">All entries</option><option value="changed">Changes between files</option>
    <option value="revised">Revised since publication</option><option value="missing">Missing integrity links</option>
   </select></label>
  </div>
  <div class="ki-actions">
   <button type="button" id="ki-abb-prev">Previous page</button><span id="ki-abb-page" role="status"></span>
   <button type="button" id="ki-abb-next">Next page</button>
  </div>
  <div id="ki-abb-list"></div>
 </div>
</details>
'''

ABB_CSS = '''
#ki-abb{overflow-wrap:anywhere}
#ki-abb summary{font-weight:700;cursor:pointer}
#ki-abb .ki-actions{align-items:center}
#ki-abb label{min-width:0}
#ki-abb input,#ki-abb select{display:block;margin-top:.4rem;max-width:100%;min-width:0}
#ki-abb-list{display:grid;gap:.75rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,24rem),1fr))}
#ki-abb article{border:1px solid #375661;background:#0d2530;border-radius:10px;padding:1rem}
#ki-abb article strong{color:#86e4cf}
#ki-abb article p{margin:.5rem 0}
#ki-abb .abb-change{border-left:3px solid #e6ba70}
#ki-abb .abb-change strong{color:#ffdc96}
'''

ABB_JS = r'''
(()=>{
 const el=name=>document.getElementById('ki-abb-'+name);
 const file=el('file');
 if(!file?.addEventListener)return;
 const timeline=typeof publisherTimeline==='undefined'?null:publisherTimeline;
 const status=el('status'),list=el('list'),report=el('document'),filter=el('filter'),view=el('view');
 const pageSize=8;
 let revision=0,index=null,rows=[],offset=0;
 function text(tag,value){
   const node=document.createElement(tag);
   node.textContent=value;
   return node;
 }
 function requireField(ok){if(!ok)throw Error('Unsupported ABB file');}
 function bounded(items,max,min=0){
   requireField(Array.isArray(items)&&items.length>=min&&items.length<=max);
   return items;
 }
 function utc(value){
   requireField(typeof value==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value));
   const canonical=new Date(value).toISOString();
   requireField(value===canonical||value===canonical.replace('.000Z','Z'));
   return canonical;
 }
 const display=value=>value.replace('.000Z','Z').replace('T',' ');
 const identifier=id=>typeof id==='string'&&/^[a-z0-9][a-z0-9-]{0,63}$/.test(id);
 function readIndex(feed){
   requireField(feed.id==='abb-security-advisories-csaf-feed-tlp-white');
   const stamp=utc(feed.updated),entries=new Map();
   for(const item of bounded(feed.entry,500,1)){
     const {id,content}=item,published=utc(item.published),updated=utc(item.updated);
     requireField(identifier(id)&&!entries.has(id)&&published<=updated&&updated<=stamp);
     requireField(typeof item.title==='string'&&item.title.length<=300);
     const title=item.title.replace(/\u200b/g,'').trim();
     requireField(title&&!/[\p{Cc}\p{Cf}\p{Cs}]/u.test(title));
     requireField(item.format.version==='2.0'&&content.type==='application/json'&&typeof content.src==='string');
     const year=/^https:\/\/psirt\.abb\.com\/csaf\/(\d{4})\//.exec(content.src)?.[1];
     requireField(year&&content.src==='https://psirt.abb.com/csaf/'+year+'/'+id+'.json');
     // Only count exact sidecar references. Never make file-supplied URLs navigable.
     const links=bounded(item.link===undefined?[]:item.link,12);
     const artifacts=[['hash','sha256'],['hash','sha512'],['signature','asc']];
     const missing=artifacts.filter(([rel,suffix])=>
       !links.some(link=>link?.rel===rel&&link.href===content.src+'.'+suffix)
     ).map(([,suffix])=>suffix==='asc'?'signature':suffix.toUpperCase()).join(', ');
     entries.set(id,{id,title,published,updated,year,missing});
   }
   return {stamp,entries};
 }
 function compare(current,previous){
   const ids=new Set([...current.entries.keys(),...(previous?.entries.keys()||[])]);
   const result=[];
   for(const id of ids){
     const now=current.entries.get(id),old=previous?.entries.get(id);
     let label='';
     if(previous){
       if(!now)label='Previous file only';
       else if(!old)label='Only in this file';
       else if(now.updated!==old.updated)label=now.updated>old.updated?'Updated later':'Earlier update';
       else label=['title','published','year','missing'].some(k=>now[k]!==old[k])?'Metadata changed':'No change';
     }
     result.push({entry:now||old,old:now&&old,label,changed:!!label&&label!=='No change'});
   }
   return result.sort(({entry:a},{entry:b})=>b.updated.localeCompare(a.updated)||a.id.localeCompare(b.id,'en'));
 }
 function describe(entry){
   return entry.title+' · Published '+display(entry.published)+' · Updated '+display(entry.updated)+
     ' · Document folder '+entry.year+' · '+(entry.missing?'Missing links for '+entry.missing:'Two hash links and a signature link');
 }
 function render(){
   const query=filter.value.trim().toLowerCase();
   const matches=rows.filter(({entry,changed})=>{
     const scope=view.value;
     return (scope==='all'||(scope==='changed'&&changed)||(scope==='missing'&&entry.missing)||
       (scope==='revised'&&entry.updated>entry.published))&&(entry.id+' '+entry.title).toLowerCase().includes(query);
   });
   const cards=matches.slice(offset,offset+pageSize).map(({entry,old,label,changed})=>{
     const card=document.createElement('article');
     if(changed)card.className='abb-change';
     const state=entry.updated>entry.published?'Revised':'Published';
     card.append(text('strong',[entry.id,state,label].filter(Boolean).join(' · ')),text('p',describe(entry)));
     if(old&&changed){
       const prior=document.createElement('details');
       prior.append(text('summary','Previous metadata'),text('p',describe(old)));
       card.append(prior);
     }
     return card;
   });
   list.replaceChildren(...cards);
   el('prev').disabled=offset===0;
   el('next').disabled=offset+pageSize>=matches.length;
   el('page').textContent=matches.length?(offset+1)+'–'+(offset+cards.length)+' of '+matches.length+
     (index?.previousStamp?' across both files':' in this index'):
     view.value==='changed'&&!rows.some(row=>row.label)?'Choose a second index to compare.':'No entries match.';
 }
 function firstPage(){offset=0;render();}
 filter.addEventListener('input',firstPage);
 view.addEventListener('change',firstPage);
 el('prev').addEventListener('click',()=>{if(!el('prev').disabled){offset-=pageSize;render();}});
 el('next').addEventListener('click',()=>{if(!el('next').disabled){offset+=pageSize;render();}});

 // Advisory revisions have their own clock. An ID match cannot authenticate a file or its edition.
 function readAdvisory(data){
   const doc=data.document,t=doc.tracking;
   requireField(doc.category==='csaf_security_advisory'&&doc.csaf_version==='2.0'&&
     doc.publisher.name==='ABB PSIRT'&&doc.publisher.category==='vendor'&&
     doc.publisher.namespace==='https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications');
   requireField(typeof t.id==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9-]{0,63}$/.test(t.id)&&t.status==='final');
   const id=t.id.toLowerCase(),first=utc(t.initial_release_date),last=utc(t.current_release_date);
   const versions=new Map();
   for(const item of bounded(t.revision_history,64,1)){
     requireField(typeof item.number==='string'&&/^[1-9]\d{0,7}$/.test(item.number)&&!versions.has(item.number));
     const date=utc(item.date);
     requireField(first<=date&&date<=last);
     versions.set(item.number,date);
   }
   const releases=[...versions].sort((a,b)=>Number(b[0])-Number(a[0]));
   requireField(releases[0][0]===t.version&&versions.get(t.version)===last&&releases.at(-1)[1]===first);
   requireField(releases.every(([,date],i)=>i===0||date<=releases[i-1][1]));
   const names={vendor_fix:'Vendor fix',workaround:'Workaround',mitigation:'Mitigation',
     none_available:'None available',no_fix_planned:'No fix planned'};
   const counts=new Map();
   for(const item of bounded(data.vulnerabilities===undefined?[]:data.vulnerabilities,256)){
     requireField(item&&typeof item==='object'&&!Array.isArray(item));
     for(const action of bounded(item.remediations===undefined?[]:item.remediations,128)){
       const key=action.category;
       requireField(typeof key==='string'&&Object.hasOwn(names,key)&&typeof action.details==='string'&&action.details.trim());
       counts.set(key,(counts.get(key)||0)+1);
     }
   }
   const card=document.createElement('article');
   card.append(text('strong',id+' · Advisory version '+t.version+' · Released '+display(last)));
   const labels=Object.entries(names).filter(([key])=>counts.has(key)).map(([key,name])=>name+' × '+counts.get(key));
   card.append(text('p',labels.length?labels.join(' · '):'No remediation labels supplied. Fix status unknown.'));
   card.append(text('p','Counts describe labels across the file. They may cover different products. Check the supplier’s scope and version before using any guidance.'));
   if(index)card.append(text('p',index.entries.has(id)?
     'Same ID in the selected index. Release and index times are separate. Edition match unverified.':
     'ID absent from the selected index. This document stands alone.'));
   const history=document.createElement('details');
   history.append(text('summary','Release history ('+versions.size+')'));
   for(const [number,date] of releases){
     history.append(text('p','Version '+number+' · '+display(date)));
   }
   card.append(history);
   return {card,release:{id,date:last,fix:counts.get('vendor_fix')||0,revised:releases.length>1}};
 }
 function reset(message){
   ++revision;
   index=null;rows=[];offset=0;
   timeline?.abb(null,null);
   el('readiness').textContent='No advisory preview.';
   file.value='';filter.value='';view.value='all';
   report.replaceChildren();list.replaceChildren();
   el('controls').hidden=true;
   status.textContent=message;
 }
 el('clear').addEventListener('click',()=>reset('No ABB file selected.'));
 file.addEventListener('change',async()=>{
   const selected=file.files[0],previous=index,priorRows=rows;
   reset(selected?'Reading ABB file…':'No ABB file selected.');
   if(!selected)return;
   const read=revision;
   try{
     requireField(selected.size>0&&selected.size<=1048576);
     const raw=await selected.text();
     if(read!==revision)return;
     const data=JSON.parse(raw);
     requireField(Object.hasOwn(data,'feed')!==Object.hasOwn(data,'document'));
     let advisory=null;
     if(Object.hasOwn(data,'feed')){
       index=readIndex(data.feed);
       index.previousStamp=previous?.stamp;
       rows=compare(index,previous);
     }else{
       index=previous;rows=priorRows;
       advisory=readAdvisory(data);
       report.append(advisory.card);
       el('readiness').textContent='Selected advisory · Vendor fix labels: '+advisory.release.fix+'. Applicability unknown.';
     }
     if(index){
       const entries=[...index.entries.values()];
       const revised=entries.filter(r=>r.updated>r.published).length;
       const differences=rows.filter(r=>r.changed).length;
       status.textContent='Selected index '+display(index.stamp)+' · '+entries.length+(entries.length===1?' advisory':' advisories')+
         ' · '+revised+' revised · '+entries.filter(r=>r.missing).length+' with missing integrity links.'+
         (index.previousStamp?' Previous index '+display(index.previousStamp)+' · '+differences+
           (differences===1?' difference.':' differences.')+
           ' The latest selection may be older. A missing ID does not establish withdrawal.':'')+
         (data.document?' Advisory preview ready.':'');
       el('controls').hidden=false;
       firstPage();
     }else status.textContent='Advisory only. No index selected.';
     timeline?.abb(index,advisory?.release);
   }catch{
     if(read===revision)reset('Cannot preview this file. Select a supported ABB index or final CSAF 2.0 advisory up to 1 MiB. ABB history cleared.');
   }
 });
})();
'''
