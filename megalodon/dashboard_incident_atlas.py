"""INTEL incident atlas: a world map, trend and rankings of publicly reported cyber incidents.

Rows come from the local /api/incidents cache that megalodon/incident_atlas.py keeps
current on this PC, or from a file the operator selects as a fallback. The tab
follows no file-supplied link and never contacts a publisher itself.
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
<div id="ki-atlas" class="storage-panel" role="region" aria-labelledby="ki-atlas-title">
 <header class="ki-atlas-head">
  <div><p class="eyebrow">INTEL / INCIDENT ATLAS</p><h2 id="ki-atlas-title">Reported cyber incidents worldwide</h2>
   <p>Ransomware leak-site claims and researched state-linked incidents, with optional updates on this PC.</p></div>
  <div class="ki-atlas-fresh"><span id="ki-atlas-dot" class="ki-dot" aria-hidden="true"></span>
   <span id="ki-atlas-fresh" role="status">Reading local incident data…</span>
   <button id="ki-atlas-update" type="button" disabled>Update now</button>
   <label class="ki-every">Check ransomware.live <select id="ki-atlas-every" disabled>
    <option value="3600">every hour</option><option value="21600">every 6 hours</option><option value="86400">once a day</option></select></label></div>
 </header>
 <div class="ki-atlas-kpis" id="ki-atlas-kpis" aria-live="polite">
  <div><strong id="ki-atlas-kpi-incidents">–</strong><span>incidents</span></div>
  <div><strong id="ki-atlas-kpi-countries">–</strong><span>countries tagged</span></div>
  <div><strong id="ki-atlas-kpi-actors">–</strong><span>groups and initiators</span></div>
  <div><strong id="ki-atlas-kpi-newest">–</strong><span>newest report</span></div>
 </div>
 <div id="ki-atlas-mix" role="group" aria-label="Reports by source" hidden>
  <div><strong>What’s in this view</strong><span id="ki-atlas-mix-note"></span></div>
  <svg viewBox="0 0 1000 12" preserveAspectRatio="none" aria-hidden="true">
   <rect width="1000" height="12" fill="#243f50"/>
   <rect id="ki-atlas-mix-claims" width="0" height="12" fill="#ff877b"/>
   <rect id="ki-atlas-mix-research" width="0" height="12" fill="#bda6ff"/>
  </svg>
  <div class="ki-chips" role="group" aria-label="Source" id="ki-atlas-sources">
   <button type="button" data-source="all" aria-pressed="true">All sources</button>
   <button type="button" data-source="rl" aria-pressed="false"><i class="ki-sw ki-rl"></i>Ransomware claims <span id="ki-atlas-mix-rl"></span></button>
   <button type="button" data-source="eu" aria-pressed="false"><i class="ki-sw ki-eu"></i>State-linked (EuRepoC) <span id="ki-atlas-mix-eu"></span></button></div>
 </div>
 <div class="ki-atlas-live" role="group" aria-labelledby="ki-atlas-live-title">
  <div><span id="ki-atlas-beat" class="ki-live" aria-hidden="true"></span><h4 id="ki-atlas-live-title">Latest reports</h4>
   <span id="ki-atlas-arrived" class="ki-badge" hidden></span><span id="ki-atlas-countdown"></span></div>
  <ol id="ki-atlas-feed"></ol>
 </div>
 <div role="group" aria-labelledby="ki-atlas-facts-title"><h4 id="ki-atlas-facts-title">What the data shows <small>· select a fact to focus on it</small></h4>
  <div id="ki-atlas-facts" class="ki-atlas-facts"></div></div>
 <div class="ki-atlas-bar">
  <div class="ki-chips" role="group" aria-label="Time range" id="ki-atlas-range">
   <button type="button" data-range="7" aria-pressed="false">7 days</button><button type="button" data-range="30" aria-pressed="false">30 days</button>
   <button type="button" data-range="90" aria-pressed="false">90 days</button><button type="button" data-range="365" aria-pressed="false">1 year</button>
   <button type="button" data-range="all" aria-pressed="true">All time</button></div>
  <label class="ki-atlas-find">Search <input id="ki-atlas-filter" type="search" maxlength="120" autocomplete="off" placeholder="Victim, group, sector, date…"></label>
 </div>
 <div id="ki-atlas-active" class="ki-chips ki-active" role="group" aria-label="Active filters"></div>
 <iframe id="ki-atlas-frame" title="World map of reported cyber incidents by country"
   sandbox="allow-scripts allow-same-origin" referrerpolicy="no-referrer" hidden></iframe>
 <p id="ki-atlas-empty" class="ki-atlas-empty" hidden></p>
 <div class="ki-atlas-replay" role="group" aria-label="Replay incidents over time">
  <button id="ki-atlas-play" type="button" aria-pressed="false" disabled>▶ Replay</button>
  <input id="ki-atlas-scrub" type="range" min="0" max="0" value="0" step="1" disabled aria-label="Replay position">
  <span id="ki-atlas-when"></span>
  <label><input id="ki-atlas-build" type="checkbox"> Build up over time</label>
  <label>Speed <select id="ki-atlas-speed"><option value="1">Slow</option><option value="2" selected>Normal</option><option value="4">Fast</option></select></label>
 </div>
 <figure class="ki-atlas-trend"><figcaption><strong>Incidents over time</strong> <span id="ki-atlas-trend-note"></span></figcaption>
  <div id="ki-atlas-trend" role="img" aria-label="Incident counts over time"></div></figure>
 <div id="ki-atlas-cross" role="group" aria-labelledby="ki-atlas-cross-title" hidden>
  <div class="ki-cross-head">
   <h4 id="ki-atlas-cross-title">Reports by country</h4>
   <div class="ki-chips" role="group" aria-label="Compare countries by">
    <button type="button" id="ki-atlas-by-sector" aria-pressed="true">Sectors</button>
    <button type="button" id="ki-atlas-by-actor" aria-pressed="false">Groups &amp; initiators</button>
   </div>
  </div>
  <div class="ki-cross-body">
   <div>
    <table id="ki-atlas-matrix" aria-labelledby="ki-atlas-cross-title" aria-describedby="ki-atlas-coverage"></table>
    <p id="ki-atlas-coverage"></p>
   </div>
   <div class="ki-cross-detail" id="ki-atlas-inspect" hidden>
    <div id="ki-atlas-pair"></div>
    <button type="button" id="ki-atlas-open-pair">Show matching reports</button>
   </div>
  </div>
 </div>
 <div class="ki-atlas-grid">
  <div role="group" aria-labelledby="ki-atlas-top-title"><h4 id="ki-atlas-top-title">Most targeted countries</h4><ol id="ki-atlas-countries"></ol></div>
  <div role="group" aria-labelledby="ki-atlas-actors-title"><h4 id="ki-atlas-actors-title">Most active groups and initiators</h4><ol id="ki-atlas-actors"></ol></div>
  <div role="group" aria-labelledby="ki-atlas-sectors-title"><h4 id="ki-atlas-sectors-title">Most hit sectors</h4><ol id="ki-atlas-sectors"></ol></div>
 </div>
 <div role="group" aria-labelledby="ki-atlas-claims-title"><h4 id="ki-atlas-claims-title" tabindex="-1">Incidents, newest first</h4>
  <div class="ki-actions"><button id="ki-atlas-prev" type="button" disabled>Previous</button>
   <span id="ki-atlas-page" role="status"></span><button id="ki-atlas-next" type="button" disabled>Next</button></div>
  <div id="ki-atlas-list"></div></div>
 <details class="ki-atlas-sources"><summary>Sources, updates and licenses</summary>
  <label><input id="ki-atlas-auto" type="checkbox" disabled> Keep incident data updated automatically on this PC
   (ransomware.live on the schedule chosen above, EuRepoC weekly)</label>
  <ul id="ki-atlas-source-status"></ul>
  <p>Updates download two fixed public lists and keep only dates, names, groups, sectors and country tags.
  Nothing about this computer or network is sent. Links, screenshots, onion addresses and descriptions are discarded.</p>
  <details><summary>Use a saved file instead</summary>
   <p>For an offline PC, or if an update fails. A selected file replaces that source in this tab until reload.</p>
   <div class="ki-imports">
    <div><label>ransomware.live victims JSON · 4 MiB <input id="ki-atlas-file" type="file" accept=".json,application/json"></label>
     <button id="ki-atlas-clear" type="button">Stop using this file</button>
     <p>Save the <a href="{RANSOMWARE_LIVE_API}" target="_blank" rel="noopener noreferrer">recent victims list</a>.</p>
     <p id="ki-atlas-status" role="status">No file selected.</p></div>
    <div><label>EuRepoC global dataset CSV · 16 MiB <input id="ki-atlas-eurepoc-file" type="file" accept=".csv,text/csv"></label>
     <button id="ki-atlas-eurepoc-clear" type="button">Stop using this file</button>
     <p>Save <code>eurepoc_global_dataset_1_3.csv</code> from the <a href="{EUREPOC}" target="_blank" rel="noopener noreferrer">EuRepoC Zenodo record</a>.</p>
     <p id="ki-atlas-eurepoc-status" role="status">No file selected.</p></div>
   </div>
  </details>
  <p>Countries are the publishers' tags for who was hit. A leak-site claim is not a confirmed breach, and a EuRepoC
  initiator is the dataset's coded attribution. None of this describes your computer or network.</p>
  <p>Data: <a href="{RANSOMWARE_LIVE}" target="_blank" rel="noopener noreferrer">Source: Ransomware.live</a>
  (non-commercial use with attribution, <a href="{RANSOMWARE_LIVE_TERMS}" target="_blank" rel="noopener noreferrer">terms</a>) ·
  European Repository of Cyber Incidents (EuRepoC), Global Dataset of Cyber Incidents, CC BY-NC 4.0.</p>
  <p>For news-based incident reports, open <a href="{THREATATLAS}" target="_blank" rel="noopener noreferrer">ThreatAtlas</a>.
  It publishes no API, export or reuse terms, so MEGALODON links to it instead of importing it.</p>
 </details>
</div>
'''

ATLAS_CSS = '''
#ki-atlas{--rl:#ff7a6b;--eu:#b9a4ff}
#ki-atlas .ki-atlas-head{display:flex;flex-wrap:wrap;gap:1rem;justify-content:space-between;align-items:flex-start}
#ki-atlas .ki-atlas-head h2{margin:.2rem 0}
#ki-atlas .ki-atlas-head p{margin:.2rem 0}
#ki-atlas .ki-atlas-fresh{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;max-width:100%}
#ki-atlas .ki-dot{width:.7rem;height:.7rem;border-radius:50%;background:#6f8a94;flex:none}
#ki-atlas .ki-dot.ok{background:#5bd6a3}#ki-atlas .ki-dot.busy{background:#e9c46a}#ki-atlas .ki-dot.bad{background:#ff7a6b}
#ki-atlas-mix{padding:.9rem;border:1px solid #355a6b;border-radius:10px;background:#0b2230;margin:.8rem 0}
#ki-atlas-mix>div{display:flex;gap:.45rem 1rem;align-items:center;flex-wrap:wrap}
#ki-atlas-mix-note{font-size:.85rem;color:#b9cedb}
#ki-atlas-mix svg{display:block;margin:.75rem 0 .5rem;width:100%;height:12px;border-radius:6px}
#ki-atlas-mix button{min-height:44px;font-size:.9rem;white-space:normal;overflow-wrap:anywhere}
#ki-atlas-mix button[aria-pressed=true]{outline:2px solid #91e4db}
#ki-atlas .ki-atlas-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,9rem),1fr));gap:.8rem;margin:1rem 0}
#ki-atlas .ki-atlas-kpis div{padding:.8rem 1rem;background:#0d2530;border:1px solid #375661;border-radius:10px;min-width:0}
#ki-atlas .ki-atlas-kpis strong{display:block;font-size:1.6rem;line-height:1.2;color:#f1f7f9;overflow-wrap:anywhere}
#ki-atlas .ki-atlas-kpis span{color:#acc5ce;font-size:.85rem}
#ki-atlas .ki-atlas-bar{display:flex;flex-wrap:wrap;gap:.8rem 1.2rem;align-items:end}
#ki-atlas .ki-chips{display:flex;flex-wrap:wrap;gap:.4rem;min-width:0}
#ki-atlas .ki-chips button{font:inherit;font-size:.85rem;color:#d7e9ef;background:#102a35;border:1px solid #375661;border-radius:999px;padding:.35rem .8rem;cursor:pointer;min-height:2.1rem}
#ki-atlas .ki-chips button[aria-pressed="true"]{background:#86e4cf;color:#06202a;border-color:#86e4cf;font-weight:700}
#ki-atlas .ki-active{margin:.6rem 0}
#ki-atlas .ki-active button{background:#1b3c48}
#ki-atlas .ki-sw{display:inline-block;width:.65rem;height:.65rem;border-radius:2px;margin-right:.35rem;vertical-align:baseline}
#ki-atlas .ki-rl{background:var(--rl)}#ki-atlas .ki-eu{background:var(--eu)}
#ki-atlas .ki-atlas-find{min-width:0;max-width:100%;flex:1 1 14rem}
#ki-atlas .ki-atlas-find input{display:block;width:100%;max-width:100%;margin-top:.3rem}
#ki-atlas iframe{box-sizing:border-box;width:100%;height:500px;margin:.4rem 0;border:1px solid #375661;border-radius:10px;background:#0a1e28}
#ki-atlas .ki-atlas-empty{padding:2rem 1rem;text-align:center;background:#0d2530;border:1px dashed #375661;border-radius:10px}
#ki-atlas .ki-atlas-trend{margin:1rem 0}
#ki-atlas .ki-atlas-trend figcaption{margin-bottom:.4rem}
#ki-atlas .ki-atlas-trend svg{display:block;width:100%;height:130px}
#ki-atlas .ki-atlas-trend rect{cursor:pointer}
#ki-atlas .ki-atlas-trend rect.rl{fill:var(--rl)}#ki-atlas .ki-atlas-trend rect.eu{fill:var(--eu)}
#ki-atlas .ki-atlas-trend rect.hit{fill:transparent}#ki-atlas .ki-atlas-trend rect.hit:hover{fill:rgba(255,255,255,.08)}
#ki-atlas .ki-atlas-trend text{fill:#acc5ce;font-size:10px}
#ki-atlas-cross{margin:1rem 0;padding:clamp(.45rem,1.5vw,1rem);border:1px solid #31535f;border-radius:12px;background:#0a1e28;color:#e0edf0}
#ki-atlas .ki-cross-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem;margin-bottom:.7rem}
#ki-atlas .ki-cross-head h4{margin:0;font-size:1.1rem}
#ki-atlas .ki-cross-body{display:flex;flex-wrap:wrap;gap:1rem}
#ki-atlas .ki-cross-body>div{min-width:0;flex:3 1 29rem}
#ki-atlas .ki-cross-body .ki-cross-detail{flex:1 1 15rem;padding:1rem;background:#102e39;border-radius:9px;overflow-wrap:anywhere}
#ki-atlas-matrix{width:100%;table-layout:fixed;border-collapse:separate;border-spacing:3px;font-variant-numeric:tabular-nums}
#ki-atlas-matrix th,#ki-atlas-matrix td{padding:0;border:0;text-align:center;white-space:normal;overflow-wrap:anywhere;color:#bcd3db;font-size:.8rem}
#ki-atlas-matrix th:first-child{width:32%;text-align:left;font-weight:500}
#ki-atlas-matrix th span{display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
#ki-atlas-matrix button{display:block;width:100%;min-width:0;min-height:2.6rem;margin:0;padding:.2rem 0;border:1px solid transparent;border-radius:5px;background:#193744;color:#e1eff3;font:bold .85rem system-ui;cursor:pointer;overflow-wrap:anywhere}
#ki-atlas-matrix button:disabled{opacity:1;background:#0e2934;color:#8eabb7;cursor:default}
#ki-atlas-matrix button.level1{background:#19535c}
#ki-atlas-matrix button.level2{background:#28716e;color:white}
#ki-atlas-matrix button.level3{background:#52bbac;color:#05242d}
#ki-atlas-matrix button.level4{background:#95f2d5;color:#05242d}
#ki-atlas-matrix button[aria-pressed=true]{outline:2px solid #ffd166;outline-offset:1px}
#ki-atlas-matrix button:focus-visible,#ki-atlas-matrix button:enabled:hover{outline:2px solid white;outline-offset:1px}
#ki-atlas-coverage,#ki-atlas-pair p{font-size:.83rem;line-height:1.5;color:#bcd3db;margin:.55rem 0 0}
#ki-atlas-pair strong{display:block;color:#96efd9;font-size:1.15rem;line-height:1.3}
#ki-atlas-pair .ki-compare{display:grid;grid-template-columns:1fr auto;gap:.2rem .6rem;margin-top:.75rem;font-variant-numeric:tabular-nums;font-size:.85rem}
#ki-atlas-pair .ki-compare i{display:block;grid-column:1/-1;background:#071d27;height:.5rem;border-radius:4px;overflow:hidden}
#ki-atlas-pair .ki-compare i span{display:block;height:100%;background:#8eebd1}
#ki-atlas-pair .ki-compare.other i span{background:#8facc5}
#ki-atlas-pair .ki-mix{display:flex;height:.55rem;overflow:hidden;border-radius:6px;margin:.85rem 0}
#ki-atlas-open-pair{width:100%;font:inherit;font-weight:600;background:#96efd9;color:#07232c;min-height:2.7rem;border:0;border-radius:7px;cursor:pointer;margin-top:1rem}
#ki-atlas .ki-atlas-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,16rem),1fr));gap:1rem}
#ki-atlas h4{margin:.8rem 0 .4rem}
#ki-atlas ol{margin:0;padding:0;list-style:none}
#ki-atlas ol li{margin:.15rem 0}
#ki-atlas ol button{display:block;width:100%;font:inherit;color:#d7e9ef;background:none;border:0;padding:.25rem .2rem;cursor:pointer;text-align:left;border-radius:6px}
#ki-atlas ol button:hover,#ki-atlas ol button:focus-visible{background:#123341}
#ki-atlas ol button span{display:flex;justify-content:space-between;gap:.5rem}
#ki-atlas ol button b{font-weight:600;color:#86e4cf}
#ki-atlas ol button i{display:block;height:.35rem;margin-top:.25rem;border-radius:3px;background:linear-gradient(90deg,#4f8a8b,#e76f51)}
#ki-atlas-list article{padding:.7rem 1rem;background:#0d2530;border-left:3px solid var(--rl);margin:.5rem 0;overflow-wrap:anywhere}
#ki-atlas-list article.ki-eu{border-color:var(--eu);background:#0d2530}
#ki-atlas-list strong{color:#ffc2b8}
#ki-atlas-list .ki-eu strong{color:#d8ccff}
#ki-atlas-list p{margin:.25rem 0 0}
#ki-atlas .ki-atlas-sources{margin-top:1rem}
#ki-atlas .ki-atlas-sources summary{cursor:pointer;font-weight:700}
#ki-atlas .ki-atlas-sources li{margin:.4rem 0}
#ki-atlas .ki-imports{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,21rem),1fr));gap:1rem}
#ki-atlas .ki-imports>div{padding:1rem;background:#0d2530;border:1px solid #375661;border-radius:10px;min-width:0}
#ki-atlas .ki-imports p{margin:.65rem 0 0;overflow-wrap:anywhere}
#ki-atlas .ki-imports input{display:block;max-width:100%;margin-top:.4rem}
#ki-atlas .ki-every{font-size:.85rem}
#ki-atlas .ki-every select{margin-left:.3rem}
#ki-atlas .ki-atlas-live{margin:.8rem 0;padding:.7rem 1rem;background:#0d2530;border:1px solid #375661;border-radius:10px}
#ki-atlas .ki-atlas-live>div{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}
#ki-atlas .ki-atlas-live h4{margin:0}
#ki-atlas-countdown{color:#acc5ce;font-size:.85rem;margin-left:auto}
#ki-atlas .ki-live{width:.65rem;height:.65rem;border-radius:50%;background:#6f8a94;flex:none}
#ki-atlas .ki-live.on{background:#ff5d5d;animation:ki-beat 1.8s ease-out infinite}
#ki-atlas .ki-badge{font-size:.75rem;font-weight:700;background:#ffd166;color:#06202a;border-radius:4px;padding:.05rem .4rem}
#ki-atlas-feed{display:grid;gap:.1rem;margin:.5rem 0 0}
#ki-atlas-feed li{display:flex;gap:.3rem .7rem;align-items:baseline;flex-wrap:wrap;padding:.3rem 0;border-top:1px solid #1d3b47;min-width:0}
#ki-atlas-feed time{color:#86e4cf;min-width:5.5rem;font-size:.85rem}
#ki-atlas-feed b{color:#f1f7f9;overflow-wrap:anywhere}
#ki-atlas-feed span{color:#acc5ce;font-size:.9rem;overflow-wrap:anywhere}
#ki-atlas .ki-atlas-facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr));gap:.6rem;margin-bottom:.8rem}
#ki-atlas .ki-fact{display:flex;flex-direction:column;gap:.15rem;text-align:left;font:inherit;color:#d7e9ef;background:#0d2530;border:1px solid #375661;
 border-left:4px solid #86e4cf;border-radius:10px;padding:.7rem .9rem;cursor:pointer;min-width:0;overflow-wrap:anywhere}
#ki-atlas .ki-fact:hover,#ki-atlas .ki-fact:focus-visible{background:#123341}
#ki-atlas .ki-fact strong{font-size:1.45rem;line-height:1.15;color:#f1f7f9}
#ki-atlas .ki-fact small{color:#acc5ce}
#ki-atlas .ki-fact.up{border-left-color:#ff7a6b}#ki-atlas .ki-fact.down{border-left-color:#5bd6a3}#ki-atlas .ki-fact.new{border-left-color:#ffd166}
#ki-atlas .ki-atlas-replay{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;margin:.2rem 0 .6rem}
#ki-atlas .ki-atlas-replay input[type=range]{flex:1 1 12rem;min-width:0;accent-color:#86e4cf}
#ki-atlas-play{min-width:7.5rem}
#ki-atlas-when{font-weight:700;color:#86e4cf;min-width:9rem}
#ki-atlas .ki-atlas-trend rect.later{opacity:.18}
#ki-atlas .ki-atlas-trend rect.now{fill:none;stroke:#f1f7f9;stroke-width:2;pointer-events:none}
#ki-atlas-list article.ki-new{box-shadow:inset 0 0 0 1px #ffd166}
#ki-atlas.ki-animate .ki-atlas-trend rect.rl,#ki-atlas.ki-animate .ki-atlas-trend rect.eu{transform-box:fill-box;transform-origin:50% 100%;animation:ki-grow .6s cubic-bezier(.2,.8,.2,1) both}
#ki-atlas.ki-animate ol button i{transform-origin:0 50%;animation:ki-bar .6s ease-out both}
#ki-atlas.ki-animate .ki-fact,#ki-atlas.ki-animate #ki-atlas-feed li{animation:ki-in .45s ease-out both}
@keyframes ki-grow{from{transform:scaleY(0)}to{transform:scaleY(1)}}
@keyframes ki-bar{from{transform:scaleX(0)}to{transform:scaleX(1)}}
@keyframes ki-in{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
@keyframes ki-beat{0%{box-shadow:0 0 0 0 rgba(255,93,93,.7)}100%{box-shadow:0 0 0 .7rem rgba(255,93,93,0)}}
@media (prefers-reduced-motion:reduce){#ki-atlas *{animation:none!important;transition:none!important}}
'''

ATLAS_JS = r'''
const incidentAtlas=(()=>{
 const el=name=>document.getElementById('ki-atlas-'+name);
 const frame=el('frame'),host=globalThis.window,svgNS='http://www.w3.org/2000/svg';
 if(!el('filter')?.addEventListener||frame?.tagName!=='IFRAME')return null;
 const points=__POINTS__,pageSize=__PAGE__,maxRecords=__RECORDS__;
 const sources={rl:'ransomware.live',eu:'EuRepoC'};
 const server={rl:[],eu:[]},imported={rl:null,eu:null};
 const state={range:'all',period:null,source:'all',country:null,actor:null,category:null};
 const search=el('filter');
 let rows=[],matches=[],offset=0,ready=false,snapshot=null,timer=0,pending=false,visible=false,epoch=0;
 // Replay frames are the trend buckets; cursor is the frame on screen, or -1 when not replaying.
 let frames=[],unit='day',cursor=-1,playing=false,replayTimer=0,known=null,animate=true;
 const arrived=new Set(),shown=new Map();
 let nextRead=0,reading=false;
 const calm=typeof globalThis.matchMedia!=='function'||globalThis.matchMedia('(prefers-reduced-motion: reduce)').matches;
 const rowKey=r=>[r.source,r.id,r.title,r.actor,r.date].join('\n');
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
 function node(tag,value,cls){const n=document.createElement(tag);if(value!==undefined)n.textContent=value;if(cls)n.className=cls;return n;}
 function svg(tag,attrs){const n=document.createElementNS(svgNS,tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));return n;}
 const since=back=>new Date(Date.now()-back*864e5).toISOString().slice(0,10);
 function shift(date,days){const at=new Date(date+'T00:00:00Z');at.setUTCDate(at.getUTCDate()+days);return at.toISOString().slice(0,10);}
 // A country filter holds one code or the three codes shown when the fact was selected.
 const mentionsAny=(row,codes)=>row.countries.some(c=>codes.includes(c));
 function toggleCountry(code){
   state.country=state.country?.length===1&&state.country[0]===code?null:[code];
 }
 // Read the search box and calculate the UTC boundary once per synchronous pass.
 function matching(skip,whole=false){
   const query=search.value.trim().toLowerCase();
   const period=!whole&&state.period;
   const cutoff=skip==='time'||period||state.range==='all'?null:since(Number(state.range));
   return row=>(state.source==='all'||row.source===state.source)
     &&(skip==='time'||(period?row.date>=period.from&&row.date<=period.to:!cutoff||row.date>=cutoff))
     &&(skip==='country'||!state.country||mentionsAny(row,state.country))
     &&(skip==='actor'||state.actor===null||row.actor===state.actor)
     &&(skip==='category'||state.category===null||row.category===state.category)
     &&(!query||row.hay.includes(query));
 }
 function tally(list,pick){
   const counts=new Map();
   for(const row of list)for(const key of pick(row))counts.set(key,(counts.get(key)||0)+1);
   return [...counts].sort((a,b)=>b[1]-a[1]||String(a[0]).localeCompare(String(b[0]),'en'));
 }
 function ago(stamp){
   const ms=Date.now()-Date.parse(stamp);
   if(!Number.isFinite(ms))return 'at an unknown time';
   const m=Math.max(0,Math.round(ms/60000));
   return m<2?'just now':m<120?m+' minutes ago':m<2880?Math.round(m/60)+' hours ago':Math.round(m/1440)+' days ago';
 }
 function valid(row){
   const str=(v,max)=>typeof v==='string'&&v.length<=max;
   return row!==null&&typeof row==='object'&&Object.hasOwn(sources,row.source)&&str(row.id,12)&&str(row.title,300)&&row.title.length>0
     &&str(row.actor,200)&&str(row.category,600)&&str(row.note,400)&&/^\d{4}-\d\d-\d\d$/.test(row.date)
     &&Array.isArray(row.countries)&&row.countries.length<=40&&row.countries.every(c=>typeof c==='string'&&Object.hasOwn(points,c));
 }
 function checked(v){
   check(v!==null&&typeof v==='object'&&v.schema==='megalodon-incident-atlas-v1'&&typeof v.token==='string'&&/^[a-f0-9]{32}$/.test(v.token)
     &&typeof v.enabled==='boolean'&&['ready','updating'].includes(v.state)&&v.sources&&typeof v.sources==='object'
     &&Object.keys(sources).every(k=>v.sources[k]&&typeof v.sources[k]==='object')&&Array.isArray(v.rows)&&v.rows.length<=maxRecords);
   return v;
 }
 async function call(body){
   const controller=new AbortController(),stop=setTimeout(()=>controller.abort(),15000);
   try{
     const options=body?{method:'POST',headers:{'Content-Type':'application/json','X-Megalodon-Intelligence-Token':snapshot.token},body:JSON.stringify(body)}
       :{headers:{'X-Megalodon-Check':'1'}};
     const response=await fetch('/api/incidents',{...options,signal:controller.signal,credentials:'same-origin',cache:'no-store',redirect:'error'});
     const raw=await response.text();
     check(raw.length<=4194304);
     const value=JSON.parse(raw);
     if(!response.ok)throw Error('Local incident data is unavailable.');
     return checked(value);
   }finally{clearTimeout(stop);}
 }
 let readFailed=false;
 function accept(value){
   readFailed=false;
   snapshot=value;
   // A source's first download is all history, so only later replies can bring new reports.
   const before=new Set(Object.keys(sources).filter(key=>server[key].length));
   for(const key of Object.keys(sources))server[key]=[];
   for(const row of value.rows)if(valid(row))server[row.source].push(row);
   // Rows that were not in the previous reply arrived while this tab was open.
   const list=Object.values(server).flat(),now=new Set(list.map(rowKey));
   // Badges describe the current server snapshot. Never retain evicted row keys.
   for(const key of arrived)if(!now.has(key))arrived.delete(key);
   if(known)for(const row of list)if(before.has(row.source)&&!known.has(rowKey(row)))arrived.add(rowKey(row));
   known=now;
   merge();
 }
 function schedule(ms){
   clearTimeout(timer);
   nextRead=Date.now()+ms;
   if(!document.hidden)timer=setTimeout(load,ms);
 }
 document.addEventListener?.('visibilitychange',()=>{
   clearTimeout(timer);
   if(document.hidden){
     if(playing){stop();replayControls();}
     return;
   }
   if(pending||reading)return;
   const remaining=nextRead-Date.now();
   if(remaining>0&&remaining<=600000)timer=setTimeout(load,remaining);
   else load();
 });
 function later(fast){
   if(snapshot?.state==='updating')return fast;
   const first=snapshot?.enabled&&Object.values(snapshot.sources).some(s=>!s.retrieved_at&&!s.error);
   return first?15000:600000;
 }
 async function load(){
   if(pending||reading||document.hidden)return;
   clearTimeout(timer);
   reading=true;
   const mark=epoch;
   try{const value=await call();if(mark===epoch&&!pending)accept(value);}
   catch{
     if(mark!==epoch||pending)return;
     readFailed=true;
     if(snapshot)status();
     else fresh('bad','Local incident data is unavailable. You can still use a saved file under Sources.');
   }
   finally{if(mark===epoch){reading=false;schedule(later(4000));}}
 }
 async function act(body){
   if(!snapshot||pending)return;
   pending=true;epoch+=1;reading=false;clearTimeout(timer);status();
   try{accept(await call(body));}catch{fresh('bad','That change could not be saved on this PC. Try again.');}
   finally{pending=false;status();schedule(later(2500));}
 }
 function countdown(){
   const beat=el('beat'),next=snapshot?.sources?.rl?.next_check_at,good=!readFailed&&snapshot?.enabled&&!snapshot.sources.rl.error;
   beat.className='ki-live'+(good?' on':'');
   if(!snapshot)return;
   if(readFailed){el('countdown').textContent='Update status unknown';return;}
   if(snapshot.state==='updating'){el('countdown').textContent='Checking publishers now…';return;}
   if(!snapshot.enabled||!next){el('countdown').textContent='Automatic updates are off';return;}
   // Refreshed on every local read (at least every 10 minutes), so the wording stays coarse.
   const left=(Date.parse(next)-Date.now())/60000;
   el('countdown').textContent=!Number.isFinite(left)?'':left<15?'Next check in a few minutes'
     :left<90?'Next check within the hour':'Next check in about '+Math.round(left/60)+' hours';
 }
 function fresh(kind,message){el('dot').className='ki-dot '+kind;el('fresh').textContent=message;}
 function status(){
   el('update').disabled=!snapshot||pending||snapshot.state==='updating';
   el('auto').disabled=!snapshot||pending;
   if(!snapshot)return;
   el('auto').checked=snapshot.enabled;
   el('every').disabled=pending||!snapshot.enabled;
   if(Number.isSafeInteger(snapshot.every))el('every').value=String(snapshot.every);
   countdown();
   const info=Object.entries(snapshot.sources),stamps=info.map(([,s])=>s.retrieved_at).filter(Boolean).sort();
   const failed=info.filter(([,s])=>s.error).map(([k])=>sources[k]),files=Object.keys(imported).filter(k=>imported[k]).map(k=>sources[k]);
   if(readFailed)fresh('bad','Local read failed · last snapshot is stale');
   else if(snapshot.state==='updating')fresh('busy','Updating incident lists…');
   else if(failed.length)fresh('bad',failed.join(' and ')+' could not update'+(stamps.length?' · using the copy from '+ago(stamps[stamps.length-1]):''));
   else if(stamps.length)fresh('ok','Updated '+ago(stamps[stamps.length-1])+(snapshot.enabled?' · updates automatically':' · automatic updates off'));
   else fresh('',snapshot.enabled?'Getting incident lists shortly…':'No incident data yet. Select Update now.');
   if(files.length)el('fresh').textContent+=' · using your saved '+files.join(' and ')+' file';
   el('source-status').replaceChildren(...info.map(([key,s])=>{
     const item=node('li');
     item.append(node('strong',s.name),node('span',' · '+s.count+' incidents · '+(s.retrieved_at?'downloaded '+ago(s.retrieved_at):'not downloaded yet')
       +(s.next_check_at&&snapshot.enabled?' · next check '+ago(s.next_check_at).replace(' ago','').replace('just now','now'):'')
       +(s.skipped?' · '+s.skipped+' unreadable rows skipped':'')),node('p',s.license),...(s.error?[node('p',s.error)]:[]));
     return item;
   }));
 }
 function merge(){
   animate=true;rows=[];
   for(const key of Object.keys(sources))for(const row of imported[key]??server[key]){
     row.hay=[row.title,row.actor,row.category,row.date,row.note,...keys(row).map(name)].join(' ').toLowerCase();
     rows.push(row);
   }
   status();refresh();
 }
 function send(){
   if(!ready||!frame.contentWindow)return;
   const list=rows.filter(matching('country')),counts=tally(list,row=>row.countries.filter(code=>points[code])).slice(0,300);
   const total=Math.max(1,list.length),recentFrom=since(2),groups=new Map(),recent=new Map(),fresh=new Set();
   for(const row of list)for(const code of row.countries){
     if(row.actor){const g=groups.get(code)||new Map();g.set(row.actor,(g.get(row.actor)||0)+1);groups.set(code,g);}
     if(row.date>=recentFrom)recent.set(code,(recent.get(code)||0)+1);
     if(arrived.has(rowKey(row)))fresh.add(code);
   }
   const top=code=>[...(groups.get(code)||[])].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0],'en'))[0]?.[0]||'';
   // During a replay the newest frame pulses; otherwise countries with reports in the last 3 days or new arrivals pulse.
   const pulsing=code=>cursor>=0?false:recent.has(code)||fresh.has(code);
   frame.contentWindow.postMessage({type:'megalodon:incident-points',caption:cursor>=0?state.period.label.slice(0,40):'',
     points:counts.map(([code,count])=>({code,name:points[code][0],longitude:points[code][1],latitude:points[code][2],count,
       selected:!!state.country?.includes(code),share:Math.round(count/total*100),top:top(code).slice(0,80),recent:recent.get(code)||0,pulse:pulsing(code)}))},
     host.location.origin);
 }
 // A report may occur in several country columns. Coverage counts it only once.
 const matrixKeys=new WeakMap();
 let axis='category',focusPair=null;
 function matrix(){
   const box=el('matrix'),note=el('coverage'),sector=axis==='category';
   // Keyboard navigation can be on a different cell from the inspected pair.
   const keyboard=matrixKeys.get(document.activeElement);
   const toggle=el(sector?'by-sector':'by-actor');
   el('cross').hidden=!matches.length;
   el('by-sector').setAttribute('aria-pressed',String(sector));
   el('by-actor').setAttribute('aria-pressed',String(!sector));
   const tagged=matches.filter(r=>r.countries.length&&r[axis]);
   const countries=tally(tagged,r=>new Set(r.countries.filter(c=>!state.country||state.country.includes(c)))).slice(0,5);
   const cols=new Map(countries),visibleRows=tagged.filter(r=>r.countries.some(c=>cols.has(c)));
   const labels=tally(visibleRows,r=>[r[axis]]).slice(0,6);
   const cells=new Map(labels.map(([key])=>[key,new Map(countries.map(([c])=>[c,[]]))]));
   let covered=0;
   for(const r of visibleRows){
     const line=cells.get(r[axis]);
     if(!line)continue;
     covered++;
     for(const c of new Set(r.countries))line.get(c)?.push(r);
   }
   box.replaceChildren();el('inspect').hidden=!covered;
   const field=sector?'sector':'group or initiator';
   note.textContent=covered+' of '+matches.length+' shown · Missing country or '+field+': '+(matches.length-tagged.length)+
     ' · Outside top rows or columns: '+(tagged.length-covered)+'.';
   if(!covered){
     focusPair=null;el('pair').replaceChildren();
     if(keyboard)(matches.length?toggle:search).focus({preventScroll:true});
     return;
   }
   note.textContent+=' Brighter cells have more reports. A report can appear in several countries. Select a count for details.';
   const header=node('tr');
   header.append(node('th',sector?'Sector':'Group or initiator'));
   for(const [c] of countries){
     const th=node('th',c);th.title=name(c);th.setAttribute('aria-label',name(c));th.scope='col';header.append(th);
   }
   const head=node('thead'),body=node('tbody'),choices=[];
   head.append(header);box.append(head,body);
   let peak=0;
   for(const [label,line] of cells){
     const tr=node('tr'),th=node('th');
     th.scope='row';th.title=label;th.append(node('span',label));tr.append(th);
     for(const [code,reports] of line){
       const td=node('td'),b=node('button',String(reports.length));
       b.type='button';b.disabled=!reports.length;
       b.setAttribute('aria-label',name(code)+' · '+label+' · '+reports.length+(reports.length===1?' report':' reports'));
       td.append(b);tr.append(td);
       if(reports.length){choices.push({code,label,reports,b});peak=Math.max(peak,reports.length);}
     }
     body.append(tr);
   }
   function inspect(choice){
     const {code,label,reports}=choice,n=reports.length,rl=reports.filter(r=>r.source==='rl').length;
     focusPair={code,label};
     for(const other of choices)other.b.setAttribute('aria-pressed',String(other===choice));
     const mix=node('div',undefined,'ki-mix');
     mix.setAttribute('aria-hidden','true');
     for(const [source,count] of [['rl',rl],['eu',n-rl]]){
       const bar=node('i',undefined,'ki-'+source);bar.style.width=(100*count/n)+'%';mix.append(bar);
     }
     const first=reports[n-1].date,last=reports[0].date;
     const legend=node('p');
     legend.append(node('i','','ki-sw ki-rl'),rl+' ransomware.live  ',node('i','','ki-sw ki-eu'),(n-rl)+' EuRepoC');
     // Contrast disjoint sets of tagged reports, including countries outside the grid.
     const elsewhere=tagged.filter(r=>!r.countries.includes(code));
     function share(place,hits,total,cls){
       const line=node('div',undefined,'ki-compare '+cls),rail=node('i'),bar=node('span');
       bar.style.width=(100*hits/total)+'%';rail.append(bar);
       line.append(node('span',place),node('b',hits+' of '+total+' · '+Math.round(100*hits/total)+'%'),rail);
       return line;
     }
     el('pair').replaceChildren(node('strong',name(code)+' · '+label),
       node('p','Share among reports tagged with country and '+field),
       share(code,n,cols.get(code),'here'),
       elsewhere.length?share('Elsewhere',elsewhere.filter(r=>r[axis]===label).length,elsewhere.length,'other')
         :node('p','No tagged reports elsewhere to compare.'),
       node('p','Sources for '+code+' · '+n+(n===1?' report':' reports')),
       mix,legend,
       node('p',first===last?first:first+' – '+last),
       node('p','Newest report · '+reports[0].title));
   }
   for(const item of choices){
     matrixKeys.set(item.b,{axis,code:item.code,label:item.label});
     item.b.className='level'+Math.ceil(4*item.reports.length/peak);
     item.b.addEventListener('click',()=>{stop();replayControls();inspect(item);});
   }
   inspect(choices.find(x=>x.code===focusPair?.code&&x.label===focusPair.label)||choices.find(x=>x.reports.length===peak));
   if(keyboard){
     const target=choices.find(x=>keyboard.axis===axis&&x.code===keyboard.code&&x.label===keyboard.label);
     (target?.b||toggle).focus({preventScroll:true});
   }
 }
 for(const [id,kind] of [['by-sector','category'],['by-actor','actor']]){
   el(id).addEventListener('click',()=>{axis=kind;focusPair=null;matrix();});
 }
 el('open-pair').addEventListener('click',()=>{
   if(!focusPair)return;
   stop();state.country=[focusPair.code];state[axis]=focusPair.label;refresh();
   el('claims-title').focus?.();
 });
 function ranking(id,kind,list,label){
   const counts=tally(list,row=>kind==='country'?keys(row).filter(Boolean):[row[kind]].filter(Boolean)).slice(0,8),top=counts[0]?.[1]||1;
   el(id).replaceChildren(...(counts.length?counts.map(([value,count])=>{
     const item=node('li'),pick=node('button'),bar=node('i'),line=node('span');
     const selected=kind==='country'?!!state.country?.includes(value):state[kind]===value;
     pick.type='button';pick.setAttribute('aria-pressed',String(selected));
     line.append(node('span',label(value)),node('b',String(count)));
     bar.style.width=Math.max(2,Math.round(count/top*100))+'%';
     pick.append(line,bar);
     pick.addEventListener('click',()=>{
       if(kind==='country')toggleCountry(value);
       else state[kind]=selected?null:value;
       refresh();
     });
     item.append(pick);return item;
   }):[node('li','None in this selection.')]));
 }
 function bucket(unit,date){
   if(unit==='day')return [date,date,date];
   if(unit==='month')return [date.slice(0,7),date.slice(0,7)+'-01',date.slice(0,7)+'-31'];
   if(unit==='year')return [date.slice(0,4),date.slice(0,4)+'-01-01',date.slice(0,4)+'-12-31'];
   const start=new Date(date+'T00:00:00Z');start.setUTCDate(start.getUTCDate()-((start.getUTCDay()+6)%7));
   const from=start.toISOString().slice(0,10);start.setUTCDate(start.getUTCDate()+6);
   return ['Week of '+from,from,start.toISOString().slice(0,10)];
 }
 function trend(){
   const box=el('trend'),list=rows.filter(matching('',cursor>=0));
   if(!list.length){frames=[];box.replaceChildren();el('trend-note').textContent='';replayControls();return;}
   const dates=list.map(r=>r.date).sort(),first=dates[0],last=dates[dates.length-1];
   const span=(Date.parse(last)-Date.parse(first))/864e5;
   unit=span<=45?'day':span<=200?'week':span<=1500?'month':'year';
   const groups=new Map();
   for(const row of list){const [label,from,to]=bucket(unit,row.date);const g=groups.get(from)||{label,from,to,rl:0,eu:0};g[row.source]++;groups.set(from,g);}
   // Fill gaps so quiet periods show as empty bars.
   const filled=[];let walk=bucket(unit,first)[1];
   while(walk<=last&&filled.length<400){
     const [label,from,to]=bucket(unit,walk);
     filled.push(groups.get(from)||{label,from,to,rl:0,eu:0});
     const next=new Date(to+'T00:00:00Z');
     if(unit==='month'||unit==='year'){next.setUTCDate(1);if(unit==='month')next.setUTCMonth(Number(to.slice(5,7)));else next.setUTCFullYear(Number(to.slice(0,4))+1,0,1);}
     else next.setUTCDate(next.getUTCDate()+1);
     walk=next.toISOString().slice(0,10);
   }
   frames=filled;
   if(cursor>=frames.length){cursor=-1;stop();}
   const width=1000,height=130,base=112,max=Math.max(1,...filled.map(g=>g.rl+g.eu)),step=width/filled.length;
   const build=el('build').checked,later=i=>cursor>=0&&(build?i>cursor:i!==cursor);
   const chart=svg('svg',{viewBox:`0 0 ${width} ${height}`,preserveAspectRatio:'none'});
   filled.forEach((g,i)=>{
     const x=i*step+step*.12,w=Math.max(1,step*.76);let y=base;
     for(const key of ['rl','eu']){if(!g[key])continue;const h=g[key]/max*(base-8);y-=h;chart.append(svg('rect',{x,y,width:w,height:h,class:key+(later(i)?' later':'')}));}
     const hit=svg('rect',{x:i*step,y:0,width:step,height:base,class:'hit'}),title=svg('title',{});
     title.textContent=g.label+' · '+(g.rl+g.eu)+' incidents (ransomware.live '+g.rl+', EuRepoC '+g.eu+') · select to focus';
     hit.append(title);hit.addEventListener('click',()=>{stop();state.period={from:g.from,to:g.to,label:g.label};refresh();});
     chart.append(hit);
   });
   if(cursor>=0)chart.append(svg('rect',{x:(build?0:cursor*step)+1,y:1,width:(build?(cursor+1)*step:step)-2,height:base-1,class:'now'}));
   for(const i of [...new Set([0,Math.floor((filled.length-1)/2),filled.length-1])]){
     const t=svg('text',{x:Math.min(width-4,Math.max(4,i*step+step/2)),y:height-4,'text-anchor':i===0?'start':i===filled.length-1?'end':'middle'});
     t.textContent=filled[i].label.replace('Week of ','');chart.append(t);
   }
   const peak=svg('text',{x:4,y:10});peak.textContent='Peak '+max+' per '+unit;chart.append(peak);
   box.replaceChildren(chart);
   box.setAttribute('aria-label',`${list.length} incidents by ${unit}, ${first} to ${last}. Highest: ${max} in one ${unit}.`);
   el('trend-note').textContent=`· per ${unit} · select a bar to focus on that period`;
   replayControls();
 }
 function replayControls(){
   const scrub=el('scrub'),play=el('play');
   play.disabled=scrub.disabled=frames.length<2;
   scrub.max=String(Math.max(0,frames.length-1));
   scrub.value=String(cursor>=0?cursor:Math.max(0,frames.length-1));
   const label=cursor>=0?frames[cursor]?.label||'':frames.length?'All '+frames.length+' '+unit+'s':'';
   scrub.setAttribute('aria-valuetext',label);
   el('when').textContent=label;
   play.textContent=playing?'❚❚ Pause':cursor>=0&&cursor<frames.length-1?'▶ Resume':'▶ Replay';
   play.setAttribute('aria-pressed',String(playing));
 }
 function show(index){
   cursor=Math.max(0,Math.min(frames.length-1,index));
   const f=frames[cursor],build=el('build').checked;
   state.period={from:build?frames[0].from:f.from,to:f.to,label:(build?'Up to ':'')+f.label.replace('Week of ','week of '),replay:true};
   refresh(false);
 }
 function stop(){playing=false;clearTimeout(replayTimer);}
 function step(){
   if(!playing)return;
   show(cursor+1);
   if(cursor>=frames.length-1){stop();replayControls();return;}
   replayTimer=setTimeout(step,1400/Number(el('speed').value||2));
 }
 function play(){
   if(playing){stop();replayControls();return;}
   if(frames.length<2)return;
   if(cursor>=frames.length-1)cursor=-1;
   playing=true;
   if(cursor<0){show(0);replayTimer=setTimeout(step,1400/Number(el('speed').value||2));}else step();
   replayControls();
 }
 function rel(date){
   const days=Math.round((Date.parse(since(0))-Date.parse(date))/864e5);
   return days<=0?'Today':days===1?'Yesterday':days<60?days+' days ago':date;
 }
 function feed(){
   const fresh=rows.filter(row=>arrived.has(rowKey(row))).length;
   el('arrived').hidden=!fresh;
   el('arrived').textContent=fresh?fresh.toLocaleString('en')+' new since you opened this':'';
   el('feed').replaceChildren(...matches.slice(0,5).map(row=>{
     const item=node('li'),when=node('time',rel(row.date));when.setAttribute('datetime',row.date);
     item.append(when,node('b',row.title),node('span',[row.actor||sources[row.source],row.countries.map(name).join(', ')].filter(Boolean).join(' · ')));
     if(arrived.has(rowKey(row)))item.append(node('span','New','ki-badge'));
     return item;
   }));
   if(!matches.length)el('feed').replaceChildren(node('li','Nothing in this selection yet.'));
 }
 function count(id,value){
   const box=el(id),from=shown.get(id)??0,run=(shown.get(id+':run')||0)+1;
   shown.set(id+':run',run);
   if(value===null){shown.delete(id);box.textContent='–';return;}
   shown.set(id,value);
   if(calm||typeof requestAnimationFrame!=='function'||from===value){box.textContent=value.toLocaleString('en');return;}
   const start=performance.now();
   const tick=now=>{
     if(shown.get(id+':run')!==run)return;
     const t=Math.min(1,(now-start)/500),eased=1-(1-t)**3;
     box.textContent=Math.round(from+(value-from)*eased).toLocaleString('en');
     if(t<1)requestAnimationFrame(tick);
   };
   requestAnimationFrame(tick);
 }
 function facts(){
   const out=[],base=rows.filter(matching('time')),plural=(n,word)=>n.toLocaleString('en')+' '+word+(n===1?'':'s');
   if(base.length){
     const anchor=base.reduce((m,r)=>r.date>m?r.date:m,''),first=base.reduce((m,r)=>r.date<m?r.date:m,anchor);
     const within=(from,to)=>base.filter(r=>r.date>=from&&r.date<=to);
     if(first<=shift(anchor,-13)){
       const now=within(shift(anchor,-6),anchor).length,before=within(shift(anchor,-13),shift(anchor,-7)).length;
       if(now||before){
         const change=before?Math.round((now-before)/before*100):null;
         out.push({tone:now>before?'up':now<before?'down':'',big:change===null?'New':(change>0?'+':'')+change+'%',
           text:plural(now,'incident')+' in the 7 days to '+anchor,detail:'Against '+before.toLocaleString('en')+' the week before',
           go:()=>{state.period={from:shift(anchor,-6),to:anchor,label:'7 days to '+anchor};}});
       }
     }
     if(first<=shift(anchor,-59)){
       const actors=list=>tally(list,r=>[r.actor].filter(Boolean));
       const prior=new Map(actors(within(shift(anchor,-59),shift(anchor,-30))));
       const rising=actors(within(shift(anchor,-29),anchor)).map(([a,n])=>[a,n,prior.get(a)||0]).filter(([,n,p])=>n>=3&&n>p)
         .sort((x,y)=>(y[1]-y[2])-(x[1]-x[2])||x[0].localeCompare(y[0],'en'))[0];
       if(rising)out.push({tone:'up',big:'↑ '+rising[1],text:rising[0]+' is rising',
         detail:rising[1]+' in the last 30 days, '+rising[2]+' in the 30 before',go:()=>{state.actor=rising[0];}});
       const firstSeen=new Map();
       for(const r of base)if(r.source==='rl'&&r.actor&&!(firstSeen.get(r.actor)<=r.date))firstSeen.set(r.actor,r.date);
       const fresh=[...firstSeen].filter(([,d])=>d>=shift(anchor,-29)).sort((a,b)=>b[1].localeCompare(a[1])).map(([a])=>a);
       if(fresh.length)out.push({tone:'new',big:String(fresh.length),text:'new '+(fresh.length===1?'group':'groups')+' first seen in 30 days',
         detail:fresh.slice(0,3).join(', ')+(fresh.length>3?' and '+(fresh.length-3)+' more':''),go:()=>{state.actor=fresh[0];}});
     }
   }
   if(matches.length){
     if(!state.country){
       const codes=tally(matches,r=>new Set(r.countries)).slice(0,3).map(([c])=>c);
       if(codes.length===3){
         const hits=matches.filter(r=>mentionsAny(r,codes)).length;
         out.push({tone:'',big:Math.round(hits/matches.length*100)+'%',text:'Top 3 countries · '+hits+' of '+matches.length+' reports',
           detail:codes.map(name).join(', '),go:()=>{state.country=codes;},showReports:true});
       }
     }
     const tagged=matches.filter(r=>r.category),sectors=tally(tagged,r=>[r.category]);
     if(sectors.length)out.push({tone:'',big:Math.round(sectors[0][1]/tagged.length*100)+'%',text:'hit '+sectors[0][0],
       detail:'The most targeted sector of '+plural(tagged.length,'incident')+' with a sector',go:()=>{state.category=sectors[0][0];}});
     const days=tally(matches,r=>[r.date]);
     if(days.length>1&&days[0][1]>1)out.push({tone:'',big:String(days[0][1]),text:'incidents on '+days[0][0]+', the busiest day',
       detail:'Select to see that day',go:()=>{state.period={from:days[0][0],to:days[0][0],label:days[0][0]};}});
   }
   el('facts').replaceChildren(...(out.length?out.map((f,i)=>{
     const b=node('button',undefined,'ki-fact'+(f.tone?' '+f.tone:''));b.type='button';
     b.append(node('strong',f.big),node('span',f.text),node('small',f.detail));
     b.style.animationDelay=i*70+'ms';
     b.addEventListener('click',()=>{stop();cursor=-1;f.go();refresh();if(f.showReports)el('claims-title').focus();});
     return b;
   }):[node('p','Facts appear when this selection has enough incidents.')]));
 }
 function chips(){
   const active=[];
   if(state.period)active.push(['period',(state.period.replay?'Replay: ':'Period: ')+state.period.label]);
   if(state.country)active.push(['country',(state.country.length===1?'Country: ':'Any of: ')+state.country.map(name).join(', ')]);
   if(state.actor!==null)active.push(['actor',state.actor.startsWith('Initiator: ')?state.actor:'Group: '+state.actor]);
   if(state.category!==null)active.push(['category','Sector: '+state.category]);
   if(search.value.trim())active.push(['query','Search: '+search.value.trim()]);
   el('active').replaceChildren(...active.map(([key,label])=>{
     const b=node('button',label+' ✕');b.type='button';b.setAttribute('aria-label','Remove filter '+label);
     b.addEventListener('click',()=>{if(key==='query')search.value='';else state[key]=null;if(key==='period'){stop();cursor=-1;}refresh();});
     return b;
   }),...(active.length>1?[(()=>{const b=node('button','Clear all');b.type='button';b.addEventListener('click',reset);return b;})()]:[]));
   for(const b of el('range').querySelectorAll?.('button')||[])b.setAttribute('aria-pressed',String(!state.period&&b.dataset.range===state.range));
   for(const b of el('sources').querySelectorAll?.('button')||[])b.setAttribute('aria-pressed',String(b.dataset.source===state.source));
 }
 function render(){
   const page=matches.slice(offset,offset+pageSize);
   el('list').replaceChildren(...page.map(row=>{
     const card=node('article',undefined,[row.source==='eu'?'ki-eu':'',arrived.has(rowKey(row))?'ki-new':''].filter(Boolean).join(' '));
     card.append(node('strong',row.date+' · '+sources[row.source]+(row.actor?' · '+row.actor:'')),node('p',row.title),
       node('p',(row.countries.length?row.countries.map(name).join(', '):'No country tag')+' · '+(row.category||'Sector not reported')+(row.note?' · '+row.note:'')));
     return card;
   }));
   el('prev').disabled=offset===0;
   el('next').disabled=offset+pageSize>=matches.length;
   el('page').textContent=matches.length?'Showing '+(offset+1)+'–'+(offset+page.length)+' of '+matches.length:rows.length?'No incidents match these filters.':'';
 }
 function frameOn(){
   if(rows.length&&visible&&frame.getAttribute('src')!=='/incident-map'){ready=false;frame.setAttribute('src','/incident-map');}
 }
 function refresh(motion){
   // Data and filter changes animate; replay frames redraw without restarting the entry animations.
   if(motion!==false)animate=true;
   if(!state.period?.replay&&cursor>=0){cursor=-1;stop();}
   document.getElementById('ki-atlas')?.classList?.toggle('ki-animate',animate&&!calm);
   animate=false;
   matches=rows.filter(matching('')).sort((a,b)=>b.date.localeCompare(a.date)||a.title.localeCompare(b.title,'en'));
   if(typeof storyDeck!=='undefined')storyDeck?.incidents(
     rows.some(row=>state.source==='all'||row.source===state.source)?tally(matches,r=>[r.date]):null);
   offset=0;
   const countries=new Set(matches.flatMap(r=>r.countries)),actors=new Set(matches.map(r=>r.actor).filter(Boolean));
   // Empty filters can yield zero. A missing source cannot supply a count.
   const loaded=rows.some(row=>state.source==='all'||row.source===state.source);
   count('kpi-incidents',loaded?matches.length:null);
   el('mix').hidden=!rows.length;
   const claims=matches.filter(r=>r.source==='rl').length;
   const cut=matches.length?1000*claims/matches.length:0;
   el('mix-claims').setAttribute('width',cut);
   el('mix-research').setAttribute('x',cut);
   el('mix-research').setAttribute('width',matches.length?1000-cut:0);
   for(const [key,n] of [['rl',claims],['eu',matches.length-claims]]){
     const value=state.source!=='all'&&state.source!==key?'filtered out':
       rows.some(r=>r.source===key)?n.toLocaleString('en'):'unavailable';
     el('mix-'+key).textContent='· '+value;
   }
   el('mix-note').textContent=matches.length?'Different sources cover different periods. Public reports do not establish local exposure.':
     loaded?'No reports match.':'Selected source unavailable.';
   count('kpi-countries',loaded?countries.size:null);
   count('kpi-actors',loaded?actors.size:null);
   el('kpi-newest').textContent=matches[0]?.date||'–';
   frame.hidden=!rows.length;
   el('empty').hidden=!!rows.length;
   if(!rows.length)el('empty').textContent=!snapshot?'No incident rows loaded. Choose a saved file under Sources.'
     :snapshot.state==='updating'?'Downloading incident lists for the first time. This usually takes under a minute.'
     :snapshot&&!snapshot.enabled?'Automatic updates are off. Select Update now, or use a saved file under Sources.'
     :'No incident rows loaded. Check publisher status under Sources.';
   frameOn();
   ranking('countries','country',rows.filter(matching('country')),name);
   ranking('actors','actor',rows.filter(matching('actor')),v=>v);
   ranking('sectors','category',rows.filter(matching('category')),v=>v);
   chips();trend();render();feed();facts();matrix();send();
 }
 function reset(){stop();cursor=-1;search.value='';Object.assign(state,{range:'all',period:null,source:'all',country:null,actor:null,category:null});refresh();}
 host?.addEventListener?.('message',event=>{
   if(event.source!==frame.contentWindow||event.origin!==host.location.origin)return;
   if(event.data?.type==='megalodon:incident-map-ready'){ready=true;send();}
   else if(event.data?.type==='megalodon:incident-country'&&typeof event.data.code==='string'&&rows.some(row=>row.countries.includes(event.data.code))){
     toggleCountry(event.data.code);refresh();}
 });
 el('range').addEventListener('click',event=>{const b=event.target?.closest?.('button')||event.target;if(b?.dataset?.range){stop();cursor=-1;state.range=b.dataset.range;state.period=null;refresh();}});
 el('sources').addEventListener('click',event=>{const b=event.target?.closest?.('button')||event.target;if(b?.dataset?.source){state.source=b.dataset.source;refresh();}});
 search.addEventListener('input',refresh);
 el('prev').addEventListener('click',()=>{if(offset){offset-=pageSize;render();}});
 el('next').addEventListener('click',()=>{if(offset+pageSize<matches.length){offset+=pageSize;render();}});
 el('update').addEventListener('click',()=>act({action:'update'}));
 el('auto').addEventListener('change',()=>act({action:'configure',enabled:el('auto').checked}));
 el('every').addEventListener('change',()=>act({action:'configure',every:Number(el('every').value)}));
 el('play').addEventListener('click',play);
 el('scrub').addEventListener('input',()=>{stop();show(Number(el('scrub').value));replayControls();});
 el('build').addEventListener('change',()=>{if(cursor>=0)show(cursor);});
 function picker(key,prefix,max,parse,unit,help){
   const file=el(prefix+'file'),note=el(prefix+'status');
   let revision=0;
   function clear(){++revision;file.value='';imported[key]=null;merge();note.textContent='No file selected.';}
   el(prefix+'clear').addEventListener('click',clear);
   file.addEventListener('change',async()=>{
     const selected=file.files?.[0];
     ++revision;imported[key]=null;merge();
     if(!selected){note.textContent='No file selected.';return;}
     const ticket=revision;
     note.textContent='Reading selected file…';
     try{
       check(selected.size>0&&selected.size<=max);
       const raw=await selected.text();
       if(ticket!==revision)return;
       const {out,skipped}=parse(raw.replace(/^﻿/,''));
       const seen=new Set(),list=out.filter(row=>{row.id=row.id||'';const id=row.id+'\n'+row.title.toLowerCase()+'\n'+row.actor.toLowerCase()+'\n'+row.date;return !seen.has(id)&&seen.add(id);});
       check(list.length>0);
       imported[key]=list;merge();
       note.textContent=list.length+' distinct '+unit+' read in this tab'+(skipped?' · '+skipped+' unreadable rows skipped':'')+'. Nothing was uploaded or saved.';
     }catch{
       if(ticket===revision){imported[key]=null;merge();note.textContent='Cannot read the selected file. '+help;}
     }
   });
 }
 picker('rl','',__RL_BYTES__,ransomware,'claims','Choose a ransomware.live victims JSON list up to 4 MiB.');
 picker('eu','eurepoc-',__EU_BYTES__,eurepoc,'incidents','Choose the EuRepoC global dataset CSV up to 16 MiB.');
 if(typeof IntersectionObserver==='function'){
   new IntersectionObserver(entries=>{visible=entries.some(e=>e.isIntersecting);if(visible)frameOn();}).observe(frame.parentElement||frame);
 }else visible=true;
 refresh();load();
 return {count:()=>rows.length,load};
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
<div class="map-wrap"><div id="map" role="region" aria-label="Countries shaded by reported incident count; arrow keys pan and plus/minus keys zoom"></div>
<p id="map-caption" aria-hidden="true" hidden></p>
<div id="map-tip" hidden></div><div id="map-legend" role="group" aria-label="Incident count colour scale" hidden></div></div>
<p class="credit">Shading shows where incidents were reported, by the publishers' country tags. Yellow rings mark reports from the last 3 days. MapLibre GL JS 6.15.0 ·
{POINT_SOURCE["name"]} and 1:110m outlines (public domain). Data: Source: Ransomware.live; EuRepoC (CC BY-NC 4.0). No external tiles.</p>
</main></body></html>'''.encode()
