"""Local headline review. The only network-facing action uses a compiled source."""
NEWS_HTML = '''
<details class="storage-panel" id="ki-news">
 <summary>News · CISA KEV, NCSC UK and CERT-EU <span id="ki-news-count">Open saved headlines</span></summary>
 <p>One check reads CISA’s catalog via GitHub and the NCSC UK and CERT-EU headline feeds.</p>
 <div class="ki-actions">
  <button type="button" id="ki-news-check" disabled>Check now</button>
  <button type="button" id="ki-news-match" disabled>Compare this PC and EPSS</button>
 </div>
 <p id="ki-news-status" role="status">Open to read local status.</p>
 <p id="ki-news-scope"></p>
 <div class="ki-actions">
  <label>Find a CVE, publisher, vendor or product <input type="search" id="ki-news-filter" maxlength="100" autocomplete="off"></label>
  <label>Show <select id="ki-news-view" autocomplete="off">
   <option value="all">All saved</option><option value="new">New since review</option>
   <option value="match">Package leads</option><option value="score">Has EPSS score</option>
  </select></label>
 </div>
 <p id="ki-news-result" role="status"></p>
 <div id="ki-news-rows"></div>
 <h3 id="ki-news-feeds-title">Publisher headlines</h3>
 <p id="ki-news-feeds-scope" role="status"></p>
 <div id="ki-news-feeds"></div>
 <ul id="ki-news-credits"></ul>
 <details><summary>Review history and schedule</summary>
  <p>Mark all saved IDs, including filtered rows, to compare with the next edition.</p>
  <button type="button" id="ki-news-seen" disabled>Mark all saved IDs as seen</button>
  <label>Check CISA KEV via GitHub while the HUD runs
   <select id="ki-news-hours" autocomplete="off" disabled>
    <option value="0">Off</option><option value="6">Every 6 hours</option><option value="24">Every 24 hours</option>
   </select>
  </label>
  <button type="button" id="ki-news-save" disabled>Save schedule</button>
  <p>An overdue check can start immediately. Turning off the schedule leaves the separate reference library and atlas settings unchanged.</p>
 </details>
 <details><summary>What this can't tell you</summary>
  <p>A package name match is a lead. It cannot establish exposure, installed version, available fixes or patch status. Only exact product names matching installed Debian binary or source names qualify. Aliases, other package managers and missing inventory can hide matches.</p>
  <p>KEV records known exploitation elsewhere. The latest 100 additions can omit changes, removals and older notices. New means absent from the last marked list. EPSS estimates exploitation activity over 30 days across systems. Missing or low scores cannot establish safety. Neither the local clock nor publisher signatures are independently verified.</p>
  <p>Headlines keep the publisher’s title, link and day plus CVE IDs named in the item. Summaries are read for IDs and not kept. A headline is not an alert for this PC, and a missing one does not mean nothing happened.</p>
  <p>Only the news check sends requests: the CISA license and catalog, then the two fixed feeds. No local names or evidence leave the PC. Publisher links open external sites.</p>
 </details>
 <p><a href="#ki-ubuntu">Review Ubuntu notices</a> · <a href="#ki-timeline">Compare supplier files</a> · <a href="#ki-atlas">Incident atlas</a></p>
</details>
'''

NEWS_CSS = '''
#ki-news{min-width:0;overflow-wrap:anywhere}
#ki-news summary{font-weight:700;cursor:pointer}
#ki-news-count{color:#8fe8d8;display:inline-block;padding-inline-start:.4rem}
#ki-news label,#ki-news input,#ki-news select{min-width:0;max-width:100%}
#ki-news-scope,#ki-news-status,#ki-news-result{font-size:.9rem;line-height:1.45;color:#b5d4da;margin:.55rem 0}
#ki-news-rows h3{font-size:1rem;margin:.6rem 0}
#ki-news-rows{max-height:33rem;overflow:auto;scroll-padding-block:1rem}
#ki-news-rows article{border-inline-start:.25rem solid #3b7477;padding:.8rem 1rem;background:#102b35;margin-block:.4rem}
#ki-news-rows article.ki-lead{border-color:#ffd078}
#ki-news-rows span{display:inline-block;padding:.24rem .55rem;border:1px solid #3b7477;border-radius:1rem;margin:.15rem .4rem .15rem 0;color:#a5ebdf}
#ki-news-rows .ki-lead span{color:#ffdc97}
#ki-news-rows p{margin:.3rem 0}
#ki-news-feeds{max-height:28rem;overflow:auto}
#ki-news-feeds h4{font-size:.95rem;margin:.6rem 0}
#ki-news-feeds article{border-inline-start:.25rem solid #5a6fa8;padding:.7rem 1rem;background:#102b35;margin-block:.4rem}
#ki-news-feeds article.ki-lead{border-color:#ffd078}
#ki-news-feeds span{display:inline-block;padding:.2rem .5rem;border:1px solid #5a6fa8;border-radius:1rem;margin:.15rem .4rem .15rem 0;color:#c3cff5}
#ki-news-feeds p{margin:.3rem 0}
#ki-news-feeds-scope,#ki-news-credits{font-size:.85rem;color:#b5d4da}
#ki-news-credits{padding-inline-start:1.1rem}
'''

# Inside the intelligence closure, reusing its bounded, same-origin request helper.
NEWS_JS = r'''
(()=>{
 const panel=el('ki-news');
 if(!panel||panel.tagName!=='DETAILS')return;
 const ui=key=>el('ki-news-'+key),status=ui('status'),hours=ui('hours');
 const buttons=['check','match','seen','save'];
 let data=null,match=null,timer,revision=0,waiting=false,dirty=false;
 const validId=s=>typeof s==='string'&&/^CVE-[0-9]{4}-[0-9]{4,8}$/.test(s);
 const day=s=>typeof s==='string'&&/^\d{4}-\d\d-\d\d$/.test(s)&&new Date(s+'T00:00:00Z').toISOString().slice(0,10)===s;
 const count=v=>Number.isSafeInteger(v)&&v>=0;
 function check(ok){if(!ok)throw Error('Unsupported local edition');}
 function validate(v){
   check(v?.schema==='megalodon-news-v1'&&/^[a-f0-9]{32}$/.test(v.token)&&typeof v.token==='string'&&
     [0,6,24].includes(v.hours)&&typeof v.busy==='boolean'&&typeof v.failed==='boolean'&&typeof v.clock_error==='boolean'&&
     count(v.retry_in)&&count(v.fetched)&&count(v.attempt)&&v.attempt>=v.fetched&&count(v.total)&&v.total<=40000&&
     Array.isArray(v.rows)&&v.rows.length===Math.min(v.total,100));
   check(v.total?(/^[a-f0-9]{32}$/.test(v.generation)&&/^[A-Za-z0-9._-]{1,64}$/.test(v.edition)&&v.fetched>0):
     (v.generation===''&&v.edition===''&&v.fetched===0));
   const ids=new Set();
   for(const row of v.rows){
     check(validId(row.id)&&!ids.has(row.id)&&row.publisher==='CISA'&&day(row.day)&&
       typeof row.title==='string'&&row.title.length<=200&&row.title.trim()&&
       [row.vendors,row.products].every(a=>Array.isArray(a)&&a.length===1&&typeof a[0]==='string'&&a[0].length<=240&&a[0].trim()));
     ids.add(row.id);
   }
   v.headlines=validateFeeds(v.headlines);
   check(v.fresh_ids===null||(Array.isArray(v.fresh_ids)&&v.fresh_ids.length<=v.rows.length&&
     new Set(v.fresh_ids).size===v.fresh_ids.length&&v.fresh_ids.every(id=>ids.has(id))));
   return v;
 }
 const FEEDS={ncsc:['NCSC UK','www.ncsc.gov.uk'],certeu:['CERT-EU','cert.europa.eu']};
 function validateFeeds(h){
   if(h===null)return null;
   check(h&&Array.isArray(h.rows)&&h.rows.length<=100&&h.sources&&typeof h.sources==='object'&&
     Object.keys(h.sources).sort().join()===Object.keys(FEEDS).sort().join());
   for(const [key,s] of Object.entries(h.sources))
     check(s.publisher===FEEDS[key][0]&&typeof s.notice==='string'&&s.notice.length<=200&&
       [s.licence,s.terms].every(u=>typeof u==='string'&&u.startsWith('https://'))&&
       count(s.fetched)&&typeof s.failed==='boolean'&&count(s.skipped)&&count(s.count)&&s.count<=50);
   const ids=new Set();
   for(const r of h.rows){
     const f=FEEDS[r.source];
     check(f&&!ids.has(r.id)&&new RegExp('^'+r.source+':[a-f0-9]{16}$').test(r.id)&&r.publisher===f[0]&&day(r.day)&&
       typeof r.title==='string'&&r.title.length<=200&&r.title.trim()&&typeof r.url==='string'&&r.url.length<=300&&
       r.url.startsWith('https://'+f[1]+'/')&&!/\s/.test(r.url)&&Array.isArray(r.cves)&&r.cves.length<=8&&r.cves.every(validId));
     ids.add(r.id);
   }
   return h;
 }
 function renderFeeds(query){
   const list=ui('feeds'),credits=ui('credits'),h=data?.headlines;
   list.replaceChildren();credits.replaceChildren();
   if(!data){ui('feeds-scope').textContent='';return 0;}
   if(!h){ui('feeds-scope').textContent='Saved headlines unavailable. The next check rebuilds them.';return 0;}
   const kev=new Set(data.rows.map(r=>r.id));
   let shown=0,group='';
   for(const r of h.rows){
     if(![r.day,r.publisher,r.title,...r.cves].join(' ').toLowerCase().includes(query))continue;
     if(group!==r.day){group=r.day;list.append(node('h4',group));}
     const known=r.cves.filter(c=>kev.has(c));
     const box=node('article',undefined,known.length?'ki-lead':'');
     box.append(node('span',r.publisher));
     for(const c of r.cves)box.append(node('span',kev.has(c)?c+' · in KEV':c));
     box.append(node('p',r.title),link('Read at '+r.publisher+' ↗',r.url));
     list.append(box);shown++;
   }
   const parts=Object.values(h.sources).map(s=>s.publisher+' '+(s.fetched?s.count+' saved'+(s.failed?' · last check failed':''):(s.failed?'check failed':'not checked')));
   ui('feeds-scope').textContent=(h.rows.length?'Showing '+shown+' of '+h.rows.length+'. ':'No saved headlines. ')+parts.join(' · ');
   for(const s of Object.values(h.sources)){
     const item=node('li',s.notice+' ');item.append(link('Licence ↗',s.licence),node('span',' · '),link('Terms ↗',s.terms));credits.append(item);
   }
   return shown;
 }
 function validateMatch(v){
   const ids=new Set(data.rows.map(r=>r.id)),e=v?.epss;
   check(v?.generation===data.generation&&(v.matches===null||
     (Array.isArray(v.matches)&&v.matches.length<=ids.size&&v.matches.every(id=>ids.has(id)))));
   check(e===null||(day(e.date)&&typeof e.model==='string'&&typeof e.attribution==='string'&&Array.isArray(e.gaps)&&
     e.gaps.length<=5&&e.gaps.every(g=>typeof g==='string'&&g.length<=300)&&Object.keys(e.scores).length===ids.size&&
     Object.entries(e.scores).every(([id,s])=>ids.has(id)&&(s===null||(typeof s==='number'&&s>=0&&s<=1)))));
   return v;
 }
 function notify(rows,truncated){
   document.dispatchEvent(new CustomEvent('megalodon:news',{detail:{truncated,rows:rows.map(r=>({
     id:r.id,day:r.day,packages:r.products.map(p=>p.toLowerCase()).filter(p=>/^[a-z0-9][a-z0-9.+-]{0,95}$/.test(p)),cves:[r.id]
   }))}}));
 }
 function render(){
   const list=ui('rows'),query=ui('filter').value.trim().toLowerCase(),view=ui('view').value;
   list.replaceChildren();
   renderFeeds(query);
   if(!data){ui('result').textContent='';ui('scope').textContent='';ui('count').textContent='Status unavailable';return;}
   const epss=match?.epss;
   ui('count').textContent=data.rows.length+' KEV'+(data.headlines?' · '+data.headlines.rows.length+' headlines':'')+(data.fresh_ids?' · '+data.fresh_ids.length+' new':'');
   ui('scope').textContent=(data.rows.length?'Edition '+data.edition+' · '+data.rows.length+' of '+data.total+
     ' · '+data.rows.at(-1).day+' to '+data.rows[0].day+' · Checked '+new Date(data.fetched*1000).toISOString().slice(0,16).replace('T',' ')+' UTC'+
     (data.fresh_ids===null?' · No prior review':''):'No saved edition.')+
     (match?(match.matches===null?' · Inventory unavailable':' · '+match.matches.length+' package lead'+(match.matches.length===1?'':'s'))+
     (epss?' · '+epss.attribution+' · '+epss.date+' · '+epss.model+(epss.gaps.length?' · '+epss.gaps.join(' '):''):' · Local EPSS unavailable'):'');
   let shown=0,group='';
   for(const row of data.rows){
     const fresh=data.fresh_ids?.includes(row.id),lead=match?.matches?.includes(row.id),score=epss?.scores[row.id];
     const names=row.vendors[0]+' · '+row.products[0];
     if((view==='new'&&!fresh)||(view==='match'&&!lead)||(view==='score'&&score==null)||
        ![row.day,row.id,names,row.title].join(' ').toLowerCase().includes(query))continue;
     if(group!==row.day){group=row.day;list.append(node('h3',group));}
     const box=node('article',undefined,lead?'ki-lead':'');
     box.append(node('span','CISA KEV'),node('span',lead?'Package lead':match?.matches?'No exact match':'PC impact unknown'));
     if(fresh)box.append(node('span','New'));
     if(score!=null)box.append(node('span','EPSS '+(score*100).toFixed(2)+'%'));
     box.append(node('p',row.title),node('p',names),
        link(row.id+' ↗','https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve='+row.id));
     list.append(box);shown++;
   }
   ui('result').textContent=view==='new'&&!data.fresh_ids?'Mark a list first to compare IDs.':
     (view==='match'&&!match?.matches)||(view==='score'&&!epss)?'Use Compare this PC and EPSS to check available data.':
     'Showing '+shown+' of '+data.rows.length+' saved KEV entries.';
 }
 function controls(){
   const blocked=waiting||!data||data.busy;
   for(const key of buttons)ui(key).disabled=blocked||(key==='check'&&data.retry_in>0)||
     (['match','seen'].includes(key)&&!data.rows.length);
   hours.disabled=blocked;
 }
 async function load(action){
   if(waiting||!panel.open||(!action&&document.hidden))return;
   clearTimeout(timer);
   const ticket=++revision;
   waiting=true;
   if(action||!data){
     controls();
     status.textContent='Reading local news status…';
   }
   try{
     let value,repaint=true;
     if(action){
       const body={action:'news-'+action};
       if(action==='match'||action==='seen')body.generation=data.generation;
       if(action==='schedule')body.hours=Number(hours.value);
       value=await request('/api/knowledge',body,data.token);
       if(ticket!==revision)return;
     }
     if(action==='match')match=validateMatch(value);
     else{
       const result=validate(await request('/api/knowledge?view=news'));
       if(ticket!==revision)return;
       const changed=data?.generation!==result.generation;
       repaint=changed||JSON.stringify(data?.fresh_ids)!==JSON.stringify(result.fresh_ids)||
         JSON.stringify(data?.headlines)!==JSON.stringify(result.headlines);
       if(changed)match=null;
       data=result;
       if(action==='schedule')dirty=false;
       if(!dirty)hours.value=String(data.hours);
       if(changed)notify(data.rows,data.rows.length<data.total);
     }
     if(repaint)render();
     status.textContent=(data.busy?'Checking CISA KEV, NCSC UK and CERT-EU…':data.clock_error?'Clock moved backward. Check the system time.':
       data.failed?'Last check failed or was interrupted. Saved data may be stale.':
       data.hours?'Scheduled every '+data.hours+' hours.':'Automatic news checks off.')+
       (data.retry_in&&!data.busy&&!data.clock_error?' Check again in '+Math.ceil(data.retry_in/60)+' min.':'');
     if(!document.hidden&&panel.open&&(data.busy||data.retry_in||data.hours))timer=setTimeout(()=>{if(!document.hidden)load();},data.busy?1800:60000);
   }catch{
     if(ticket!==revision)return;
     data=null;match=null;notify([],true);render();
     status.textContent='News status unavailable. Reopen to retry. Check the supplier file options below.';
   }finally{
     if(ticket===revision){waiting=false;controls();}
   }
 }
 document.addEventListener('visibilitychange',()=>{clearTimeout(timer);if(!document.hidden&&panel.open)load();});
 panel.addEventListener('toggle',()=>{
   if(panel.open)load();
   else{
     clearTimeout(timer);revision++;waiting=false;match=null;data=null;controls();
     ui('rows').replaceChildren();ui('scope').textContent='';ui('result').textContent='';
     ui('feeds').replaceChildren();ui('credits').replaceChildren();ui('feeds-scope').textContent='';
   }
 });
 hours.addEventListener('change',()=>{dirty=true;});
 ui('filter').addEventListener('input',render);
 ui('view').addEventListener('change',render);
 for(const key of buttons)ui(key).addEventListener('click',()=>{if(!ui(key).disabled&&!waiting)load(key==='save'?'schedule':key);});
})();
'''
