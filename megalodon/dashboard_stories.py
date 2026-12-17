"""INTEL Stories. The page uses only retained projections and local selections."""

STORIES_HTML = '''
<div class="storage-panel" id="ki-stories" aria-labelledby="ki-stories-title">
 <header><div><p class="eyebrow">INTEL / STORED OBSERVATIONS</p>
  <h2 id="ki-stories-title" tabindex="-1">Stories</h2></div>
  <button type="button" id="story-refresh">Refresh</button></header>
 <div class="story-replay"><label for="story-hour">Replay through</label>
  <input id="story-hour" type="range" min="0" max="167" value="167" step="1" disabled autocomplete="off">
  <output id="story-time" for="story-hour">No window</output></div>
 <p id="story-status" role="status">Open INTEL to read retained observations.</p>
 <div id="story-grid"></div>
 <details id="story-inventory"><summary>Compare source package names</summary>
  <label for="story-packages">Local source package names, one per line</label>
  <textarea id="story-packages" autocomplete="off" spellcheck="false" rows="3" maxlength="131072"></textarea>
  <p>Paste up to 5,000 source names, for example from <code>dpkg-query -W -f='${source:Package}\\n'</code>.
  Count-only osquery reports cannot identify packages. This list stays on this page.</p>
  <button type="button" id="story-clear">Clear list</button><span id="story-count" role="status"></span>
 </details>
</div>
'''

STORIES_CSS = '''
#ki-stories{overflow-wrap:anywhere;border-top:2px solid #82e2d3}
#ki-stories header,.story-replay{display:flex;align-items:center;justify-content:space-between;gap:.5rem 1rem;flex-wrap:wrap}
#ki-stories header p,#ki-stories h2,#ki-stories h3,#ki-stories p{margin:.2rem 0}
#ki-stories .story-replay{margin-top:.85rem;padding:.45rem .8rem;background:#112c3a;border-radius:.45rem}
#ki-stories input[type=range]{flex:1 1 12rem;min-width:0;accent-color:#82e2d3;min-height:44px}
#ki-stories output{font-variant-numeric:tabular-nums;font-size:.9rem;color:#aff3df}
#story-status,#ki-stories small{color:#b2cbd7;font-size:.84rem;line-height:1.5}
#story-grid{display:grid;gap:.8rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,20rem),1fr));margin:1rem 0}
#story-grid article{background:#0f2533;border:1px solid #315464;border-radius:.65rem;padding:.95rem;min-width:0;display:flex;flex-direction:column;gap:.5rem}
#story-grid article h3{font-size:1rem;font-weight:600;color:#c8e3eb}
#story-grid article strong{font-size:1.45rem;line-height:1.2;font-variant-numeric:tabular-nums;color:#91ecd9}
#story-grid article small{display:block}
#story-grid .story-links{margin-top:auto;padding-top:.35rem;border-top:1px solid #335363}
#story-grid a,#ki-stories summary{display:inline-flex;align-items:center;min-height:44px}
#ki-stories summary{display:list-item;line-height:1.6;padding:.55rem 0;cursor:pointer;color:#b9d7e5}
#story-grid a{color:#99e8ff}
#story-grid .story-bars{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(0,1fr) auto;align-items:center;gap:.45rem .5rem;font-size:.9rem}
#story-grid progress{display:block;width:100%;min-width:0;max-width:100%;margin:0;height:.65rem;accent-color:#80dfca}
#ki-stories .story-heat{display:grid;grid-template-columns:1rem repeat(24,minmax(0,1fr));gap:2px;line-height:1;font-size:.68rem;color:#c0dce6}
#ki-stories .story-heat i{border-radius:1px;background:repeating-linear-gradient(135deg,#344651 0 2px,#263944 2px 4px)}
#ki-stories .story-heat i[data-level=seen]{background:#76d9c7}
#ki-stories .story-heat i[data-level=above]{background:#f6bf79}
#ki-stories .story-heat i[data-level=partial]{background:#929cc9}
#ki-stories .story-heat i[data-level=later]{background:#14232e}
#ki-stories .story-rows{max-height:14rem;overflow:auto;font-size:.85rem;line-height:1.5}
#ki-stories .story-rows p{border-top:1px solid #375463;padding:.4rem 0}
#ki-stories .story-hop{display:grid;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr) auto minmax(0,.7fr);gap:.4rem;align-items:center;font-size:.84rem}
#ki-stories .story-hop b{color:#8ce4d3;font-weight:600}
#ki-stories textarea{display:block;width:100%;margin:.6rem 0;max-width:100%}
#ki-stories :focus-visible{outline:3px solid #ffd397;outline-offset:2px}
@media(max-width:540px){#ki-stories input[type=range]{order:3;flex-basis:100%}#ki-stories header h2{font-size:1.3rem}}
'''

STORIES_JS = r'''
const storyDeck=(()=>{
 const el=id=>document.getElementById('story-'+id);
 const tab=document.getElementById('workspace-intel'), grid=el('grid'), hour=el('hour');
 if(grid?.tagName!=='DIV'||!tab||typeof MutationObserver!=='function')return null;
 const node=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;};
 const input=el('packages'), now=()=>Math.floor(Date.now()/1000), H=3600;
 const day=t=>new Date(t*1000).toISOString().slice(0,10);
 const stamp=t=>new Date(t*1000).toISOString().slice(5,16).replace('T',' ');
 const valid=(condition)=>{if(!condition)throw Error('Unsupported metadata');};
 const safe=(v,size)=>typeof v==='string'&&v.length>0&&v.length<=size&&!/[\p{C}\p{Zl}\p{Zp}]/u.test(v);
 const address=v=>safe(v,45)&&/^[0-9a-f:.]+$/.test(v);
 const ref=v=>safe(v,52)&&/^[a-f0-9]{32}:[1-9][0-9]{0,18}$/.test(v);
 const packageName=v=>safe(v,96)&&/^[a-z0-9][a-z0-9+.\-]*$/.test(v);
 const dateOk=v=>safe(v,10)&&/^\d{4}-\d\d-\d\d$/.test(v)&&day(Date.parse(v)/1000)===v;
 const count=(n,noun,plural=noun+'s')=>n+' '+(n===1?noun:plural);
 const scope=f=>JSON.stringify([f.source,f.interface,f.producer,f.src,f.dst,f.protocol,f.port]);
 const group=(rows,key)=>{
   const result=new Map();
   for(const row of rows){const k=key(row);if(!result.has(k))result.set(k,[]);result.get(k).push(row);}
   return [...result].sort((a,b)=>b[1].length-a[1].length||a[0].localeCompare(b[0]));
 };
 function checked(v){
   valid(v?.schema==='megalodon-stories-v1'&&Number.isSafeInteger(v.start)&&Number.isSafeInteger(v.end)&&v.start>0&&v.end<=now()+60&&v.start===(Math.floor(v.end/H)-167)*H);
   const at=r=>Number.isSafeInteger(r?.at)&&r.at>=v.start&&r.at<v.end;
   valid(Array.isArray(v.gaps)&&v.gaps.length<=24&&v.gaps.every(g=>safe(g,180)));
   valid(Array.isArray(v.flows)&&v.flows.length<=512&&v.flows.every(f=>at(f)&&ref(f.ref)&&address(f.src)&&address(f.dst)&&
     ['zeek-conn','zeek-sample','suricata-eve'].includes(f.source)&&safe(f.protocol,16)&&safe(f.interface,64)&&
     (f.producer===null||safe(f.producer,128))&&(f.country===null||/^[A-Z]{2}$/.test(f.country))&&(f.service===null||safe(f.service,64))&&
     (f.port===null||(Number.isInteger(f.port)&&f.port>=0&&f.port<=65535))&&safe(f.first,40)&&
     /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}\+00:00$/.test(f.first)&&Date.parse(f.first)<(f.at+1)*1000));
   const sessions=v.sessions===undefined?[]:v.sessions;
   valid(Array.isArray(sessions)&&sessions.length<=128&&sessions.every(f=>at(f)&&ref(f.ref)&&address(f.src)&&address(f.dst)&&
     f.producer==='Zeek 8.0.10, unqualified producer (#445)'&&safe(f.interface,15)&&['TCP','UDP'].includes(f.protocol)&&
     Number.isInteger(f.port)&&f.port>=0&&f.port<=65535));
   valid(Array.isArray(v.names)&&v.names.length<=128&&v.names.every(n=>at(n)&&ref(n.ref)&&address(n.src)&&
     safe(n.name,253)&&safe(n.domain,253)&&(n.name===n.domain||n.name.endsWith('.'+n.domain))));
   valid(Array.isArray(v.changes)&&v.changes.length<=64&&v.changes.every(c=>at(c)&&ref(c.ref)&&address(c.src)&&safe(c.label,100)&&
     (c.hours===null?c.label==='Inventory addition':Number.isInteger(c.hours)&&c.hours>=24&&c.hours<=168)&&Number.isSafeInteger(c.since)&&c.since<=c.at));
   const g=v.group;
   valid(g===null||(Array.isArray(g.scope)&&[4,5].includes(g.scope.length)&&g.scope.every(s=>safe(s,128))&&address(g.scope[0])&&
     ['flow','packet'].includes(g.scope[3])&&Array.isArray(g.samples)&&g.samples.length<=168&&g.samples.every((s,i)=>at(s)&&
     s.at%H===0&&s.at+H<=v.end&&(!i||s.at>g.samples[i-1].at)&&typeof s.eligible==='boolean'&&Number.isSafeInteger(s.count)&&s.count>0&&/^[a-f0-9]{32}$/.test(s.ref))));
   return v;
 }
 // UTC microseconds are exact for these contemporary observations. A
 // periodic summary update is not another start. Match the retained
 // REGULAR_INTERVAL window; BEACONING has separate admission and settings.
 function rhythms(flows,start,until){
   const found=[];
   for(const [,rows] of group(flows,scope)){
     const starts=new Map();
     for(const f of rows){
       const t=Date.parse(f.first.slice(0,19)+'Z')*1000+Number(f.first.slice(20,26));
       if(Number.isSafeInteger(t)&&t>=start*1e6&&t<until*1e6)starts.set(t,f);
     }
     for(const [,pairs] of group([...starts],p=>String(Math.floor(p[0]/3.6e9)))){
       pairs.sort((a,b)=>a[0]-b[0]);
       if(pairs.length<5)continue;
       const intervals=pairs.slice(1).map(([n],i)=>n-pairs[i][0]).sort((a,b)=>a-b);
       const median=intervals[Math.floor((intervals.length-1)/2)];
       const spread=intervals.at(-1)-intervals[0];
       if(median>=1e6&&median<=3.6e9&&spread*20<=median)found.push({median,spread,rows:pairs.map(p=>p[1])});
     }
   }
   return found.sort((a,b)=>b.rows.length-a.rows.length);
 }
 let data=null,revision=0,active=null,packages=new Set(),notices=[],news=[],newsLimited=false,atlas=null,kev=null,epss=null;
 let issue='No retained snapshot', through=0, caption='';
 function bars(rows){
   const b=node('div',undefined,'story-bars');
   const max=Math.max(...rows.map(r=>r[1]),1);
   for(const [name,n] of rows){
     const bar=node('progress');bar.max=max;bar.value=n;bar.setAttribute('aria-label',name+' · '+n);
     b.append(node('span',name),bar,node('b',n));
   }
   return b;
 }
 function disclosure(title,content){
   const d=node('details');d.append(node('summary',title),content);return d;
 }
 function card(key,title,lead,headline,chart,gap,rows,href,action,note,period=caption){
   const box=node('article');box.id='story-'+key;
   if(!data&&period===issue){lead='Awaiting observations';gap='Coverage unknown';}
   box.append(node('h3',title),node('strong',lead),node('p',headline));
   if(chart)box.append(chart);
   box.append(node('small',period+' · '+gap));
   const links=node('div',undefined,'story-links');
   if(rows.length){
     const list=node('div',undefined,'story-rows');list.tabIndex=0;list.setAttribute('aria-label',title+' evidence');
     for(const row of rows)list.append(node('p',row));
     links.append(disclosure('Evidence rows ('+rows.length+')',list));
   }
   const link=node('a',action+' →');link.href='#'+href;
   if(key==='rhythm')link.addEventListener('click',()=>{
     const query=document.getElementById('dm-query'),filter=document.getElementById('dm-filter');
     if(query&&filter){filter.value='';query.value='BEACONING';query.dispatchEvent(new Event('input'));}
   });
   links.append(link,disclosure("What this can't tell you",node('p',note)));
   box.append(links);return box;
 }
 // Compare destinations only where each reference hour can be joined
 // back to the same number of retained connection summaries.
 function novelty(flows,g,samples){
   if(!g||g.scope[3]!=='flow')return [];
   const [src,iface,source,,producer=null]=g.scope;
   const scoped=flows.filter(f=>f.src===src&&f.interface===iface&&f.source===source&&f.producer===producer);
   const hours=new Map(group(scoped,f=>String(Math.floor(f.at/H)*H)));
   let eligible=0;const prior=[],reviews=[];
   for(const s of samples){
     const rows=hours.get(String(s.at))||[];
     if(rows.length!==s.count)continue;
     if(eligible>=24){
       for(const [field,label] of [['dst','Destination'],['country','Country estimate']]){
         if(prior.some(f=>!f[field]))continue;
         const seen=new Set(prior.map(f=>f[field]));
         for(const f of rows)if(f[field]&&!seen.has(f[field])){
           seen.add(f[field]);
           reviews.push({label:label+' '+f[field],ref:f.ref,src,at:s.at+H-1,since:prior[0].at,hours:eligible});
         }
       }
     }
     if(s.eligible){prior.push(...rows);eligible++;}
   }
   return reviews;
 }
 function comparison(changes,samples,flows){
   const leads=novelty(flows,data?.group,samples);
   const saved=changes.length;
   changes=[...changes,...leads].sort((a,b)=>b.at-a.at);
   const hours=samples.filter(s=>s.eligible).length;
   const grouped=group(changes,c=>c.label);
   const marks=changes.length?bars(grouped.slice(0,3).map(([label,items])=>[label,items.length])):
     samples.length?bars([['Eligible hours',hours],['Required',24]]):null;
   return card('changes','What changed?',changes.length?count(changes.length,'change'):samples.length?hours+' / 24 hours':'No comparison',
     changes.length?changes[0].label+' on '+changes[0].src+'.':samples.length?'No change review returned for this window.':'Learning needs eligible completed hours.',
     marks,saved+' saved · '+leads.length+' new labels in matched hours',changes.map(c=>stamp(c.at)+' · '+c.src+' · '+c.label+' · '+(c.hours===null?'prior inventory':c.hours+' eligible hours')+' since '+stamp(c.since)+' · '+c.ref),
     'pattern-reviews-title','Review patterns','Ports and service or protocol shares use at least 24 eligible hours per group. Device additions use a nearby inventory snapshot. Destination and country leads compare the selected group with at least 24 eligible hours whose flow totals match this page. Countries use today’s local estimates. Missing or replaced rows can obscure changes. ASNs, DNS names and TLS fingerprints lack comparable learned histories. Growth in this group does not qualify another group.');
 }
 function activity(samples){
   const g=data?.group, cells=node('div',undefined,'story-heat');
   const byHour=new Map(samples.map(s=>[s.at,s]));
   const prior=[];
   const levels=new Map();
   for(const s of samples){
     const high=prior.length>=24&&BigInt(s.count)*BigInt(prior.length)>prior.reduce((n,v)=>n+BigInt(v),0n);
     levels.set(s.at,!s.eligible?'partial':high?'above':'seen');
     if(s.eligible)prior.push(s.count);
   }
   const hours=[];
   if(data)for(let h=data.start;h<data.start+168*H;h+=H)hours[(new Date(h*1000).getUTCDay()+6)%7*24+(h/H)%24]=h;
   for(let i=0;i<hours.length;i++){
     if(i%24===0)cells.append(node('span','MTWTFSS'[i/24]));
     const h=hours[i],cell=node('i'),s=byHour.get(h);
     cell.dataset.level=levels.get(h)||(h>=through?'later':'gap');
     cell.title=stamp(h)+' UTC · '+(s?s.count+' '+g.scope[3]+'s · '+(s.eligible?'eligible':'excluded'):h>=through?'Later':'Not observed');
     cells.append(cell);
   }
   cells.setAttribute('role','img');cells.setAttribute('aria-label','Monday through Sunday, columns 00–23 UTC. '+samples.length+' hours with observations. Stripes mean not observed. Counts in evidence rows.');
   return card('activity','When?',samples.length?count(samples.length,'hour')+' observed':'No hourly counts',
     g?g.scope[0]+' · '+g.scope.slice(1).join(' / '):'One source group appears after learning.',
     data?cells:null,'00–23 UTC · Stripes unobserved · Violet excluded · Green eligible · Amber above prior mean',
     samples.map(s=>stamp(s.at)+' UTC · '+s.count+' '+g.scope[3]+'s · '+(s.eligible?'eligible':'excluded')+' · '+s.ref),
     'storage-evidence-title','Browse history','The group with the most eligible hours in the full window stays fixed during replay. Amber requires 24 previous eligible hours in view. Missing counts are unknown. The last hour may be incomplete. The mean is descriptive and cannot establish suspicious activity.');
 }
 function routes(flows){
   const groups=group(flows,f=>JSON.stringify([scope(f),f.service])),paths=node('div');
   for(const [,items] of groups.slice(0,3)){
     const f=items[0],line=node('div',undefined,'story-hop');
     line.append(node('span',f.src),node('b','→'),node('span',(f.service||f.protocol)+' / '+(f.port??'—')),node('b','→'),node('span',(f.country||'?')+' × '+items.length));
     paths.append(line);
   }
   return card('routes','Who talks to what?',flows.length?count(flows.length,'flow summary','flow summaries'):'No flow rows',
     flows.length?count(groups.length,'path')+' by sensor, endpoint pair and service.':'Retained Zeek or Suricata flows are needed.',
     paths,'Top three · '+flows.filter(f=>!f.country).length+' unmapped · ASN unavailable',
     flows.map(f=>stamp(f.at)+' · '+f.source+' / '+f.interface+' / '+(f.producer||'unnamed')+' · '+f.src+' → '+f.dst+' · '+f.protocol+' / '+(f.port??'—')+' · '+(f.service||'unknown')+' · '+(f.country||'?')+' · '+f.ref),
     'storage-evidence-title','Browse history','Flow counts are not bytes or packets. Sensors can overlap. The latest update per connection in the returned page is used. A source IP is not a device identity. Ports are hints. Country uses the current local DB-IP City Lite estimate. It cannot establish origin. Zeek remains unqualified (#445), and samples have gaps.');
 }
 function explicitSessions(rows){
   const grouped=group(rows,f=>f.src);
   return card('sessions','Explicit Zeek sessions',count(rows.length,'connection row'),
     rows.length?'Leading source addresses in stored sessions.':'No session rows through this replay hour.',
     bars(grouped.slice(0,3).map(([src,items])=>[src,items.length])),
     'Zeek 8.0.10, unqualified producer (#445) · Up to 128 log candidates',
     rows.map(f=>stamp(f.at)+' · '+f.interface+' · '+f.src+' → '+f.dst+' · '+f.protocol+' / '+f.port+' · '+f.ref),
     document.getElementById('zeek-title')?'zeek-title':'workspace-interfaces','Review Sensors',
     'TCP and UDP starts only. Connections can still be open when a session stops. Storage and capture gaps can hide rows. Sessions can overlap other sensors and are kept separate from flow totals, exports, timing and learning.');
 }
 function cadence(flows){
   const rhythmsFound=data?rhythms(flows,data.start,through):[],first=rhythmsFound[0];
   const fmt=n=>String(n/1e6)+' s';
   return card('rhythm','Rhythm',first?fmt(first.median)+' median':'No candidate',
     first?first.rows.length+' starts with '+fmt(first.spread)+' interval spread.':'Five distinct starts in one UTC hour are needed.',
     first?bars([['Median (ms)',first.median/1000],['Spread (ms)',first.spread/1000]]):null,
     'Flow starts only · Sampling can hide intervals',
     rhythmsFound.flatMap(r=>r.rows.map(f=>f.first+' · '+f.source+' · '+f.src+' → '+f.dst+' / '+f.port+' · '+fmt(r.median)+' median · '+fmt(r.spread)+' spread · '+f.ref)),
     'defense-matrix','See BEACONING','This timing lead uses a lower median of 1–3,600 seconds and a maximum spread of 5%. BEACONING has separate settings and admission. Updates and keep-alives can repeat regularly. No finding is created.');
 }
 function rare(names){
   const isolated=key=>group(names,key).filter(([,rows])=>new Set(rows.map(r=>r.src)).size===1);
   const domains=isolated(r=>r.domain),hosts=isolated(r=>r.name);
   return card('names','Rare names',names.length?count(hosts.length,'name'):'No flagged DNS rows',
     names.length?count(domains.length,'registrable domain')+' seen on just one source address.':'Only retained DNS findings supply names.',
     bars(domains.slice(0,3).map(([domain,rows])=>[domain,rows.length])),
     'Selected DNS findings only',names.map(n=>stamp(n.at)+' · '+n.src+' · '+n.name+' → '+n.domain+' · finding '+n.ref),
     'workspace-findings','Inspect findings','Grouping uses the bundled Public Suffix List including private rules. Only DGA_DOMAIN and IOC_MATCH DNS evidence is counted. A single address in this sample does not establish device identity or network rarity.');
 }
 // Coarse publisher dates cannot be assigned to a partial replay day.
 const fromDay=()=>day(Math.ceil((data?.start??now()-604800)/86400)*86400);
 const dateRange=()=>fromDay()>=day(through)?'No complete UTC day':fromDay()+' to '+day(through)+' (exclusive) UTC';
 function outside(flows){
   const observed=new Set(flows.map(f=>f.service).filter(Boolean));
   const items=[...notices,...news].filter(r=>r.day>=fromDay()&&r.day<day(through));
   const overlaps=items.map(r=>({...r,local:r.packages.filter(p=>packages.has(p)||observed.has(p))})).filter(r=>r.local.length);
   const ids=[...new Set(overlaps.flatMap(r=>r.cves))],hits=ids.filter(id=>kev?.has(id));
   const scores=ids.map(id=>epss?.get(id)?.epss).filter(v=>typeof v==='number');
   const score=scores.length?' · Top FIRST EPSS '+Math.max(...scores).toFixed(3):'';
   const missing=[!packages.size?'No pasted inventory':'Operator list',newsLimited?'Limited news':news.length?'CISA KEV product names':'No news rows',
     !kev?'Library KEV unchecked':'Local KEV only',
     scores.length<ids.length?'EPSS partial':''].filter(Boolean).join(' · ');
   return card('outside','Outside meets inside',!items.length?'No dated notices':!packages.size&&!observed.size?'No comparison':count(ids.length,'CVE ID'),
     items.length?count(overlaps.length,'notice')+(overlaps.length===1?' matches':' match')+' local names'+(kev?' · '+hits.length+' in local KEV':'')+score+'.':'Choose Ubuntu notices or review publisher data.',
     overlaps.length?bars([['ID matches',ids.length],...(kev?[['KEV listed',hits.length]]:[]),['EPSS scored',scores.length]]):null,missing,
     overlaps.map(r=>r.day+' · '+r.id+' · '+r.local.map(v=>v+(packages.has(v)?' (list)':' (service label)')).join(', ')+' · '+r.cves.join(', ')),
     packages.size?'ki-ubuntu':'story-inventory',packages.size?'Compare KEV and EPSS':'Compare packages',
     'A shared name is a lead, not proof of exposure. The list and local KEV and EPSS editions are current selections even during replay. Check edition dates and gaps in Ubuntu notices. Versions, installed state and applicability remain unknown. EPSS estimates exploitation across systems, not this PC. Only compared Ubuntu IDs have EPSS context. A notice may cover several packages. Publisher metadata can overlap or omit dates. Partial days are excluded.',
     dateRange());
 }
 function context(){
   const matches=(atlas||[]).filter(r=>r[0]>=fromDay()&&r[0]<day(through));
   const n=matches.reduce((sum,r)=>sum+r[1],0);
   return card('incidents','Incident context',atlas===null?'No source loaded':n?count(n,'report'):'No reports in view',
     atlas?'Filters follow the atlas country and sector selection.':'Load local incident data in the atlas.',
     bars(matches.slice(0,3)),'Partial days excluded · Public coverage varies',
     matches.map(([date,count])=>date+' · '+count+' public reports'),
     'ki-atlas','Filter atlas','Public reports cannot link an incident to this PC. Ransomware.live claims are unverified, non-commercial and attributed. EuRepoC is CC BY-NC 4.0. Dates and reporting coverage vary.',
     dateRange());
 }
 let expire;
 function totals(detail){
   document.dispatchEvent(new CustomEvent('megalodon:story-totals',{detail}));
 }
 function render(){
   const focus=document.activeElement;
   const owner=grid.contains(focus)?focus.closest('article'):null;
   const slot=owner?[...owner.querySelectorAll('a,summary,.story-rows')].indexOf(focus):-1;
   const open=new Set([...grid.querySelectorAll('details[open]')].map(d=>d.closest('article').id+'-'+d.querySelector('summary').textContent.split(' (')[0]));
   const frame=Number(hour.value);
   through=data?Math.min(data.end,data.start+(frame+1)*H):now();
   caption=data?stamp(data.start)+' – '+stamp(through)+' UTC':issue;
   const until=rows=>rows.filter(r=>r.at<through);
   const flows=until(data?.flows||[]).filter(f=>f.port!==null&&['TCP','UDP'].includes(f.protocol));
   const counts=(data?.group?.samples||[]).filter(s=>s.at+H<=through);
   totals(data&&frame===167&&now()-data.end<300?
     {start:data.start,end:data.end,flows:flows.length,names:data.names.length,changes:data.changes.length,gaps:data.gaps.length}:null);
   const untilLabel=data?stamp(through)+' UTC':'No window';
   el('time').textContent=untilLabel;hour.setAttribute('aria-valuetext',untilLabel);
   el('status').textContent=data?caption+' · TCP / UDP · Up to 512 flow and 128 name candidates · Coverage incomplete. '+data.gaps.join(' '):issue;
   grid.replaceChildren(comparison(until(data?.changes||[]),counts,flows),routes(flows),activity(counts),cadence(flows),
     rare(until(data?.names||[])),outside(flows),context(),
     ...(data?.sessions?.length?[explicitSessions(until(data.sessions))]:[]));
   for(const d of grid.querySelectorAll('details'))d.open=open.has(d.closest('article').id+'-'+d.querySelector('summary').textContent.split(' (')[0]);
   if(slot>=0){
     const next=document.getElementById(owner.id)?.querySelectorAll('a,summary,.story-rows')[slot];
     if(next?.tagName===focus.tagName)next.focus({preventScroll:true});
   }
 }
 function invalidate(){
   revision++;active?.abort();active=null;hour.disabled=true;data=null;
 }
 async function read(){
   invalidate();
   const mark=revision,controller=active=new AbortController();
   const timeout=setTimeout(()=>controller.abort(),8000);
   issue='Reading local evidence…';render();
   try{
     const response=await fetch('/api/intelligence?view=stories',{signal:controller.signal,headers:{'X-Megalodon-Check':'1'},cache:'no-store',redirect:'error',credentials:'same-origin'});
     if(!response.ok)throw Error();
     const raw=await response.text();valid(raw.length<=393216);
     if(mark!==revision)return;
     data=checked(JSON.parse(raw));hour.disabled=false;
     clearTimeout(expire);
     expire=setTimeout(()=>{
       totals(null);
       if(!data||active)return;
       invalidate();issue='Snapshot expired. Refresh local view.';render();
     },300000);
   }catch{if(mark===revision){data=null;issue='Local observations unavailable. Check Sensors or retry.';}}
   finally{clearTimeout(timeout);if(mark===revision){active=null;render();}}
 }
 const visible=()=>!tab.hidden&&!document.hidden;
 function sync(){
   if(visible())read();
   else {invalidate();grid.replaceChildren();}
 }
 new MutationObserver(sync).observe(tab,{attributes:true,attributeFilter:['hidden']});
 document.addEventListener('visibilitychange',sync);
 el('refresh').addEventListener('click',read);
 hour.addEventListener('input',render);
 function pasted(){
   const rows=input.value.trim().split(/\s+/);
   packages=rows.length<=5000&&rows.every(packageName)?new Set(rows):new Set();
   el('count').textContent=packages.size?' '+packages.size+' distinct source names.':input.value.trim()?' List withheld. Check names and size.':' List empty.';
   if(visible())render();
 }
 input.addEventListener('input',pasted);
 el('clear').addEventListener('click',()=>{input.value='';pasted();input.focus();});
 document.addEventListener('megalodon:news',e=>{
   news=[];newsLimited=true;
   try{
     const {rows,truncated}=e.detail;
     valid(typeof truncated==='boolean'&&Array.isArray(rows)&&rows.length<=500&&rows.every(r=>safe(r.id,100)&&dateOk(r.day)&&
       Array.isArray(r.cves)&&r.cves.length<=128&&r.cves.every(c=>safe(c,20)&&/^CVE-\d{4}-\d{4,8}$/.test(c))&&
       Array.isArray(r.packages)&&r.packages.length<=40&&r.packages.every(packageName)));
     valid(rows.every(r=>r.cves.length===1&&r.id===r.cves[0]));
     news=rows;newsLimited=truncated;
   }catch{}
   if(visible())render();
 });
 if(visible())read();
 return {
   ubuntu(rows){notices=rows.map(r=>({id:r.id,day:r.day,packages:[...new Set(r.lines.map(line=>line.split(' · ')[1]))],cves:r.refs.ids||[]}));if(visible())render();},
   kev(ids){kev=ids;if(visible())render();},
   epss(values){epss=values;if(visible())render();},
   incidents(days){atlas=days;if(visible())render();}
 };
})();
'''
