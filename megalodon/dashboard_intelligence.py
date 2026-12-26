"""Plain-language security reviews, with configuration confined to Setup."""

from html import escape

from .dashboard_abb import ABB_CSS, ABB_HTML, ABB_JS
from .dashboard_incident_atlas import ATLAS_CSS, ATLAS_HTML, ATLAS_JS
from .dashboard_maintenance import MAINTENANCE_CSS, MAINTENANCE_HTML, MAINTENANCE_JS
from .dashboard_news import NEWS_CSS, NEWS_HTML, NEWS_JS
from .dashboard_publishers import TIMELINE_CSS, TIMELINE_HTML, TIMELINE_JS
from .dashboard_relations import RELATIONS_CSS, RELATIONS_HTML, RELATIONS_JS
from .dashboard_stories import STORIES_CSS, STORIES_HTML, STORIES_JS


KNOWLEDGE_HTML = '''
<section class="storage-panel ki-setup" id="knowledge-setup" aria-labelledby="knowledge-title">
 <header class="storage-head"><div><p class="eyebrow">LOCAL AI / SECURITY LIBRARY</p><h3 id="knowledge-title" tabindex="-1">AI knowledge &amp; patterns</h3></div><span id="ki-library-state">Checking library…</span></header>
 <p>Give your selected local model a source-backed second look at network activity. It can explain and suggest; you approve changes to devices or connections. <a href="#security-lab-title">Explore alert mathematics and defensive evidence in Help.</a></p>
 <div class="ki-settings"><label><input id="ki-enabled" type="checkbox" checked> Learn usual activity from saved observations</label><label><input id="ki-automatic" type="checkbox" checked> Automatically explain new review candidates (up to 4 per hour)</label><label><input id="ki-updates" type="checkbox" checked> Check approved public references daily at 8 AM on this PC</label></div>
 <div class="ki-actions"><button id="ki-save" type="button" disabled>Save preferences</button><button id="ki-update" type="button" disabled>Check references now</button><button id="ki-rollback" type="button" disabled>Use previous library</button></div>
 <p id="ki-setup-status" role="status" aria-live="polite">Reading current settings…</p>
 <p id="ki-learning">Learning requires 24 eligible hourly samples for each device, interface and sensor.</p><p id="ki-storage">Public references have a separate 512 MiB limit. Your evidence history keeps its existing limit.</p>
 <details><summary>Sources, freshness and licenses</summary><div id="ki-sources"></div><p>Downloaded documents are reference data. They cannot install scripts, alter detector rules or grant permissions. Port registrations from the existing IANA library describe possible services, not confirmed applications.</p></details>
 <p><a href="#workspace-intel">Open INTEL to compare Ubuntu supplier notices →</a></p>
 <details><summary>Search the local security library</summary><form id="ki-search-form"><label for="ki-search">Technique, networking term or exact CVE</label><div class="ki-actions"><input id="ki-search" maxlength="160" placeholder="For example: prompt injection" required><button type="submit">Search references</button></div></form><div id="ki-search-results" aria-live="polite"></div></details>
''' + RELATIONS_HTML + '''
</section>
'''

# Only these built-in destinations can appear in the directory.
INTEL_SOURCES = (
    ("Security advisories", "CISA advisories", "https://www.cisa.gov/news-events/cybersecurity-advisories"),
    ("Security advisories", "NCSC UK", "https://www.ncsc.gov.uk/"),
    ("Security advisories", "CERT-EU", "https://www.cert.europa.eu/"),
    ("Patch notices", "Ubuntu", "https://ubuntu.com/security/notices"),
    ("Patch notices", "Windows release health", "https://learn.microsoft.com/en-us/windows/release-health/"),
    ("Patch notices", "Apple security releases", "https://support.apple.com/en-us/100100"),
    ("Patch notices", "Android bulletins", "https://source.android.com/docs/security/bulletin"),
    ("Patch notices", "Mozilla advisories", "https://www.mozilla.org/en-US/security/advisories/"),
    ("Patch notices", "NVIDIA security", "https://www.nvidia.com/en-us/security/"),
    ("Service incidents", "GitHub", "https://www.githubstatus.com/"),
    ("Service incidents", "Cloudflare", "https://www.cloudflarestatus.com/"),
    ("Service incidents", "Google Cloud", "https://status.cloud.google.com/"),
    ("Service incidents", "OpenAI", "https://status.openai.com/"),
    ("Service incidents", "Apple services", "https://www.apple.com/support/systemstatus/"),
    ("Security research", "Microsoft Security Blog", "https://www.microsoft.com/en-us/security/blog/"),
    ("Security research", "Malwarebytes Labs", "https://www.malwarebytes.com/blog"),
    ("Security research", "ESET Research", "https://www.eset.com/blog/en/research/"),
    ("Incident maps", "ThreatAtlas", "https://www.threatatlas.live/"),
    ("Incident maps", "ransomware.live", "https://www.ransomware.live/"),
)


def _source_directory() -> str:
    cards = []
    for category, name, url in INTEL_SOURCES:
        cards.append(
            f'<li><small>{escape(category)}</small>'
            f'<a href="{escape(url)}" target="_blank" rel="noopener noreferrer">{escape(name)} ↗</a>'
            f'<label><input type="checkbox" autocomplete="off" aria-label="Pin {escape(name)}"> Pin</label></li>'
        )
    return "".join(cards)


INTEL_HTML = '''
<section class="workspace-view" id="workspace-intel" role="tabpanel" aria-labelledby="workspace-tab-intel" hidden>
''' + STORIES_HTML + '''
 <div class="storage-panel">
  <p class="eyebrow">INTEL / OFFLINE REVIEW</p>
  <h2>Defensive readiness</h2>
  <p>Local patch status unknown. Compare supplier guidance with installed versions before deciding whether a fix applies.</p>
  <div id="ki-patch" aria-labelledby="ki-patch-title" role="group">
   <h3 id="ki-patch-title">Patch readiness · Ubuntu</h3>
   <p id="ki-patch-status" role="status">Select a notice file to start a review.</p>
   <div id="ki-patch-metrics"></div>
   <p id="ki-patch-dates"></p>
   <details id="ki-patch-review" hidden>
    <summary id="ki-patch-summary">Manual review</summary>
    <p>Check the installed release and version against the publisher’s guidance. Names alone cannot confirm a fix. Opening a notice clears both notice filters.</p>
    <ol id="ki-patch-queue"></ol>
   </details>
   <div class="ki-actions"><button type="button" id="ki-patch-names">Compare source names</button>
    <a href="#ki-ubuntu">Choose Ubuntu notices</a></div>
  ''' + MAINTENANCE_HTML + '''
  </div>
  <ul id="ki-readiness">
   <li><a href="#osquery-title">Package inventory</a>Check the saved DEB count and time. Versions are unavailable here.</li>
   <li><a href="#ki-ubuntu">Ubuntu notices</a><span id="ki-usn-readiness">No notice preview.</span></li>
   <li><a href="#ki-abb">ABB guidance</a><span id="ki-abb-readiness">No advisory preview.</span></li>
   <li><a href="#ki-atlas">Incident atlas</a>See where cyber incidents are being reported worldwide. Updates are optional.</li>
   <li><a href="#ki-timeline">Publisher timeline</a>Compare Microsoft, Cisco, Ubuntu and ABB records by day.</li>
   <li><a href="#ops-sensor-coverage">Sensor coverage</a>Check observation times and gaps.</li>
   <li><a href="#fw-desk">Incident investigation</a>Choose a finding to review its evidence and timeline.</li>
  </ul>
 </div>
''' + NEWS_HTML + ATLAS_HTML + '''
 <div class="storage-panel">
  <h2>Source directory</h2>
  <p>Links open external sites in a new tab. Check the publisher for current information.
  Pins last until you reload. Nothing is monitored or installed.</p>
  <div id="ki-directory">
   <div class="ki-actions">
    <label>Find a source <input type="search" maxlength="80" autocomplete="off" placeholder="Apple, patch, incidents…"></label>
    <label><input type="checkbox" autocomplete="off"> Pinned only</label>
    <button type="button">Reset filters</button>
   </div>
   <p class="ki-topic-scale">Share of sources matching search and pin filters. Select a topic to narrow the list.</p>
   <div id="ki-categories" role="group" aria-label="Filter sources by topic"></div>
   <p role="status"></p>
   <ul>''' + _source_directory() + '''</ul>
  </div>
 </div>
''' + TIMELINE_HTML + ABB_HTML + '''
 <div class="storage-panel">
  <h2 id="ki-ubuntu">Ubuntu security updates · supplier notices</h2>
  <p>Select two files in sequence to compare published package rows by notice ID. The second file may be older.
  An absent notice does not imply withdrawal. Clear notices or reload to forget both selections.</p>
  <p>Open <a href="https://ubuntu.com/security/notices.json?limit=10" target="_blank" rel="noopener noreferrer">Canonical’s latest 10 notices (JSON)</a>, save the page as JSON and select it here. The link opens an external site.</p>
  <p>Local preview only. File origin, freshness, installed versions and update availability on this computer are unverified. Confirm each notice with Canonical.</p>
  <div class="ki-actions"><label>Notice file (2 MiB maximum) <input id="ki-usn-file" type="file" accept=".json,application/json"></label><button type="button" id="ki-usn-compare" disabled>Compare with local KEV</button><button type="button" id="ki-usn-epss" disabled>Rank by local EPSS</button><button type="button" id="ki-usn-cve" disabled>Show CVE details</button><button type="button" id="ki-usn-clear">Clear notices</button></div>
  <p>Check CVE IDs against the local CISA Known Exploited Vulnerabilities (KEV) catalog. The file stays in this browser. A listing does not establish exposure, and a missing ID does not establish safety.</p>
  <p id="ki-usn-coverage" role="status"></p>
  <p>Rank notices by FIRST’s Exploit Prediction Scoring System (EPSS): the estimated chance of exploitation activity against each CVE in the next 30 days, across all systems. Scores come from the edition kept by <code>megalodon epss update</code> or <code>megalodon epss import</code> on this computer. A high score does not establish exposure here, and a low one does not establish safety.</p>
  <p id="ki-usn-epss-coverage" role="status"></p>
  <p>Show each notice’s CVE records from the CVE Program: CISA’s SSVC decision points (exploitation none, proof of concept or active; automatable; technical impact), CVSS scores and weakness types. Records not kept yet are fetched once from the CVE list on GitHub through the fixed download worker, then kept on this computer (<code>megalodon cve lookup</code> does the same). A record describes a flaw, not this computer.</p>
  <p id="ki-usn-cve-coverage" role="status"></p>
  <div id="ki-usn-index" hidden>
   <strong>CVE cross-reference</strong>
   <p id="ki-usn-counts"></p>
   <label>Exact CVE ID <select id="ki-usn-exact" disabled></select></label>
   <button type="button" id="lookup-from-cve">Look up in all local records</button>
   <p id="ki-usn-trace" role="status"></p>
   <small>Shared IDs appear in multiple notices. Repetition does not establish local exposure. Selecting an ID makes no request.</small>
   <div id="ki-usn-history" hidden>
    <h3 id="ki-usn-history-title">Evidence timeline</h3>
    <small>Oldest first by reported day. Package versions apply to the whole notice. Local installation and patch status are unknown.</small>
    <ol id="ki-usn-events" aria-labelledby="ki-usn-history-title"></ol>
   </div>
  </div>
  <label>Filter by notice, CVE, release, package or version <input type="search" id="ki-usn-filter" maxlength="120" disabled></label>
  <p role="status" id="ki-usn-status">No file selected.</p><div id="ki-usn-list"></div>
 </div>
</section>
'''

REVIEWS_HTML = '''
<section class="storage-panel ki-reviews" id="pattern-reviews" aria-labelledby="pattern-reviews-title">
 <header class="storage-head"><div><p class="eyebrow">A SECOND LOOK</p><h3 id="pattern-reviews-title" tabindex="-1">Activity to review</h3></div><a href="#knowledge-setup">Pattern settings →</a></header>
 <p id="ki-review-state" role="status" aria-live="polite">Waiting for committed observations.</p><button id="ki-cancel" type="button" hidden>Cancel AI explanation</button>
 <div id="ki-reviews"></div><details><summary>Coverage and learning</summary><p id="ki-coverage"></p><p>Expected activity and Incorrect match feedback stay with the review. They do not disable detectors. A pattern alone cannot identify an attacker or prove AI involvement.</p></details>
</section>
'''

HUD_HTML = '''<div class="ki-strip" id="ki-hud"><span id="ki-hud-status" role="status">Local analysis · checking</span><a href="#pattern-reviews">Review activity →</a></div>'''
INSPECTOR_HTML = '''<section class="ki-device" aria-labelledby="ki-device-title"><h4 id="ki-device-title">What this activity means</h4><div id="ki-device-review">Select a device to see its saved reviews.</div></section>'''

KNOWLEDGE_CSS = NEWS_CSS + '''
.ki-strip{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;padding:12px 16px;border:1px solid #31515c;border-radius:8px;margin-bottom:12px;background:#0c222b}
.ki-settings{display:grid;gap:12px;margin:20px 0}.ki-setup .ki-settings label{display:flex;flex-direction:row;align-items:center;gap:12px;max-width:80ch}.ki-setup .ki-settings input{margin:0;padding:0;width:18px;height:18px;min-height:18px;flex:none}
#workspace-intel .storage-panel{max-width:76rem;margin:1rem auto;overflow-wrap:anywhere}
#ki-patch{padding:1rem;border:1px solid #365666;border-radius:12px;background:linear-gradient(110deg,#102f3e,#091e2b)}
#ki-patch h3,#ki-patch p{margin:.25rem 0 .65rem}
#ki-patch-metrics{display:grid;gap:.6rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,14rem),1fr))}
#ki-patch-metrics>div{min-width:0;padding:.8rem;background:#0a1e29;border-radius:8px;border-top:2px solid #76c3e8}
#ki-patch-metrics strong{display:block;color:#9cf2df;font-size:1.4rem;font-variant-numeric:tabular-nums;margin:.3rem 0}
#ki-patch-metrics progress{width:100%;display:block;height:.55rem;accent-color:#83e7d8;margin:.5rem 0}
#ki-patch-metrics small,#ki-patch-dates{color:#bfd6e0;font-size:.9rem}
#ki-patch summary{cursor:pointer;color:#ffcf91;font-weight:600;padding:.8rem 0}
#ki-patch-queue{list-style:none;padding:0;margin:0}
#ki-patch-queue li{display:flex;align-items:center;flex-wrap:wrap;gap:.7rem;padding:.6rem 0;border-top:1px solid #315363}
#ki-patch-queue span{flex:1 1 18rem;min-width:0}
#ki-patch button{min-height:44px;white-space:normal}
#ki-patch .ki-actions{align-items:center;margin-bottom:0}
#ki-patch a{color:#9cf2df}
#ki-usn-list article:focus{outline:3px solid #86e4cf;outline-offset:2px}
#ki-readiness,#ki-directory ul{list-style:none;padding:0;display:grid;gap:.75rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr))}
#ki-readiness li,#ki-directory li{padding:1rem;border-radius:10px;border:1px solid #375661;background:#0d2530}
#ki-directory li:has(:checked){border-color:#86e4cf}
#ki-directory small{display:block;color:#b3cad4}
#ki-directory li:not([hidden]){display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;column-gap:.6rem;padding:.65rem .9rem;border-left:3px solid var(--topic,#567689)}
#ki-directory li a{grid-column:1;overflow-wrap:anywhere;margin:.2rem 0}
#ki-directory li label{grid-column:2;grid-row:1/3}
#ki-directory label:has(input[type=checkbox]){display:inline-flex;align-items:center;gap:.4rem;min-height:44px;cursor:pointer}
#ki-directory input[type=checkbox]{accent-color:#83e7d8;margin:0}
#ki-categories{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,9rem),1fr));gap:.45rem;margin-top:.7rem}
#ki-categories button{display:grid;align-content:space-between;text-align:left;gap:.35rem;padding:.7rem;background:#102936;border:1px solid #385a6d;color:#c8dfe8;min-width:0;white-space:normal}
#ki-categories button[aria-pressed=true]{border-color:var(--topic);color:white;background:#1a3c4c}
#ki-categories .ki-topic-share,.ki-topic-scale{font-size:.8rem;color:#c8dfe8;font-variant-numeric:tabular-nums}
#ki-categories strong{font:600 1.25rem/1.2 system-ui;color:var(--topic)}
#ki-categories progress{display:block;width:100%;height:.5rem;accent-color:var(--topic)}
#ki-directory .topic-0{--topic:#87e5ce}
#ki-directory .topic-1{--topic:#7bcfff}
#ki-directory .topic-2{--topic:#ffca83}
#ki-directory .topic-3{--topic:#c2afff}
#ki-directory .topic-4{--topic:#ffabaf}
#ki-directory .topic-5{--topic:#9ee2f5}
#ki-readiness a,#ki-directory a{display:block;margin:.5rem 0;color:#86e4cf}
#ki-directory .ki-actions{align-items:center}
#ki-directory input[type=checkbox]{min-width:0;width:1.1rem;height:1.1rem;flex:none;vertical-align:middle}
#ki-directory input[type=search]{max-width:100%;min-width:0}
#ki-usn-filter{display:block;width:min(100%,32rem);margin-top:.5rem}
#ki-usn-index{margin:1rem 0;padding:1rem;background:#0d2530;border:1px solid #375661;border-radius:10px}
#ki-usn-index strong{color:#86e4cf}
#ki-usn-index p{margin:.55rem 0;font-variant-numeric:tabular-nums}
#ki-usn-exact{display:block;margin-top:.4rem;width:min(100%,25rem);min-height:44px}
#ki-usn-trace:not(:empty){padding-left:.75rem;border-left:3px solid #86e4cf;line-height:1.6}
#ki-usn-index small{display:block;color:#b3cad4}
#ki-usn-history h3{margin:1rem 0 .25rem}
#ki-usn-events{list-style:none;margin:1rem 0 0 .4rem;padding:0 0 0 1.2rem;border-left:2px solid #426475}
#ki-usn-events>li{--dot:#85cfff;position:relative;display:grid;grid-template-columns:7rem minmax(0,1fr);gap:.3rem .6rem;padding:.4rem 0 .65rem}
#ki-usn-events>li::before{content:"";position:absolute;top:.8rem;left:calc(-1.2rem - 6px);width:10px;height:10px;border-radius:50%;background:var(--dot);box-shadow:0 0 0 3px #0d2530}
#ki-usn-events>li.notice{--dot:#86e4cf}
#ki-usn-events>li.supplier{--dot:#ffcf91}
#ki-usn-events>li.local{--dot:#cebaff}
#ki-usn-events>li>span{color:var(--dot);font-variant-numeric:tabular-nums}
#ki-usn-events details{grid-column:2;min-width:0;overflow-wrap:anywhere}
#ki-usn-events summary{cursor:pointer;color:#bce5ff}
@media(max-width:640px){#ki-usn-events>li{grid-template-columns:minmax(0,1fr)}#ki-usn-events details{grid-column:1}}
#ki-usn-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,25rem),1fr));gap:1rem;overflow-wrap:anywhere}
#ki-usn-list article{padding:1rem;border:1px solid #375661;border-radius:10px;background:#0d2530}
#ki-usn-list strong{display:block;color:#86e4cf;margin-top:.6rem}
#ki-usn-coverage:not(:empty){padding:.75rem 1rem;background:#102c39;border-left:3px solid #86e4cf}
#ki-usn-list .ki-kev-hit{border-color:#e6ba70}
#ki-usn-list .ki-kev-hit .ki-kev-result{color:#ffdc96}
#ki-usn-epss-coverage:not(:empty){padding:.75rem 1rem;background:#102c39;border-left:3px solid #9fc3ff}
#ki-usn-list .ki-epss-result:not(:empty){color:#c9dcff}
#ki-usn-cve-coverage:not(:empty){padding:.75rem 1rem;background:#102c39;border-left:3px solid #e6ba70}
#ki-usn-list .ki-cve-result:not(:empty){color:#ffe2b0}
#ki-usn-list details{margin-top:.6rem}
#ki-usn-file{display:block;max-width:100%;min-width:0}.ki-actions label:has(#ki-usn-file){min-width:0}
.ki-actions{display:flex;flex-wrap:wrap;gap:10px;margin:12px 0}.ki-actions input{min-width:160px;flex:1}.ki-setup details{border-top:1px solid #31515c;padding:16px 0}.ki-setup summary{cursor:pointer;font-weight:600}
.ki-card{border:1px solid #375661;border-left:3px solid #e6ba70;border-radius:10px;padding:20px;margin:16px 0;background:#0d2530}.ki-card h4{margin:0 0 8px;font-size:18px}.ki-card h5{margin:16px 0 4px;font-size:14px;color:#a3e9e3}.ki-card p{margin:5px 0;max-width:90ch}.ki-card details{margin-top:16px}.ki-card pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;max-height:240px;overflow:auto}.ki-card .ki-meta{font-size:12px;color:#aec5ce}.ki-card a,.ki-source a{overflow-wrap:anywhere}.ki-feedback{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}.ki-feedback button[aria-pressed=true]{border-color:#a5eee3;background:#17483f}.ki-source{padding:12px 0;border-bottom:1px solid #31515c}.ki-source p{font-size:13px}.ki-device{border-top:1px solid #31515c;margin-top:18px;padding-top:16px}.ki-device .ki-card{padding:12px}.ki-empty{padding:20px;background:#0a1c24;border:1px dashed #31515c;border-radius:10px}
.ki-comparison-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.ki-comparison-grid>div{border-left:2px solid #375661;padding-left:12px}
@media(max-width:640px){.ki-comparison-grid{grid-template-columns:1fr}.ki-card{padding:14px}.ki-actions>*{flex:1 1 100%}.ki-feedback button{flex:1 1 auto}.ki-strip{padding:10px}.ki-card pre{max-width:100%}}
'''

KNOWLEDGE_JS = r'''
(()=>{
 const el=id=>document.getElementById(id);if(el('knowledge-setup')?.getAttribute?.('aria-labelledby')!=='knowledge-title'||typeof setTimeout!=='function')return;
 const node=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n;};
 let knowledge=null,patterns=null,selected=null,pending=false,refreshing=false,dirty=false,lastKey='',lastLibrary='',deviceReviews=null,searchRevision=0,selectionRevision=0;
 const stamp=v=>v?new Date(v).toLocaleString():'Not checked yet';
 const link=(text,url)=>{const a=node('a',text);try{const u=new URL(url);if(u.protocol==='https:'){a.href=u.href;a.target='_blank';a.rel='noopener noreferrer';}}catch(_){}return a;};
 const directory=el('ki-directory');
 if(directory?.querySelector){
   const search=directory.querySelector('input[type=search]');
   const only=directory.querySelector('.ki-actions input[type=checkbox]');
   const cards=Array.from(directory.querySelectorAll('li'));
   const status=directory.querySelector('[role=status]');
   const topics=['All sources',...new Set(cards.map(card=>card.querySelector('small').textContent))];
   let selectedTopic=0;
   const groups=topics.map((name,i)=>{
     const button=node('button',undefined,'topic-'+i),value=node('strong'),bar=node('progress');
     button.type='button';bar.max=cards.length;bar.setAttribute('aria-hidden','true');
     const share=node('span','','ki-topic-share');
     button.append(node('span',name),value,share,bar);
     button.addEventListener('click',()=>{selectedTopic=selectedTopic===i?0:i;filterSources();});
     el('ki-categories').append(button);
     return {button,value,share,bar};
   });
   for(const card of cards)card.classList.add('topic-'+topics.indexOf(card.querySelector('small').textContent));
   function filterSources(){
     const query=search.value.trim().toLowerCase();
     let visible=0,pinned=0;
     const counts=topics.map(()=>0);
     for(const card of cards){
       const checked=card.querySelector('input').checked;
       const text=card.querySelector('small').textContent+' '+card.querySelector('a').textContent;
       const topic=topics.indexOf(card.querySelector('small').textContent);
       const matches=(!only.checked||checked)&&text.toLowerCase().includes(query);
       if(matches){counts[0]++;counts[topic]++;}
       card.hidden=!matches||(selectedTopic!==0&&selectedTopic!==topic);
       if(!card.hidden)visible++;
       if(checked)pinned++;
     }
     const percent=new Intl.NumberFormat(undefined,{style:'percent',maximumFractionDigits:1});
     groups.forEach(({button,value,share,bar},i)=>{
       button.setAttribute('aria-pressed',String(i===selectedTopic));
       value.textContent=String(counts[i]);
       share.textContent=counts[0]?percent.format(counts[i]/counts[0]):'No matches';
       bar.max=counts[0]||1;bar.value=counts[i];
     });
     status.textContent='Showing '+visible+' of '+cards.length+' sources · '+pinned+' pinned.'+
       (visible?'':' Reset filters to see all sources.');
   }
   directory.addEventListener('input',filterSources);
   directory.querySelector('button').addEventListener('click',()=>{
     search.value='';
     only.checked=false;selectedTopic=0;
     filterSources();
     search.focus();
   });
   filterSources();
 }
 // Render a bounded selection of supplier claims. Never use URLs from the file.
 const usnFile=el('ki-usn-file'),usnList=el('ki-usn-list'),usnStatus=el('ki-usn-status');
 const usnFilter=el('ki-usn-filter');
 const exactCve=el('ki-usn-exact'),noticeIndex=new Map();
 let recordHistory=null;
 const compare=el('ki-usn-compare'),coverage=el('ki-usn-coverage');
 let usnRevision=0,selection=[],kevRevision=0,epssRevision=0;
 const rankEpss=el('ki-usn-epss'),epssCoverage=el('ki-usn-epss-coverage');
 const showCve=el('ki-usn-cve'),cveCoverage=el('ki-usn-cve-coverage');let cveRevision=0;
 const validCve=id=>typeof id==='string'&&/^CVE-[0-9]{4}-[0-9]{4,8}$/.test(id);
 function catalogKey(status){
   const source=status?.sources.kev;
   return JSON.stringify([status?.generation,status?.state,source?.edition,source?.entries,source?.coverage,source?.retrieved_at]);
 }
 function noticeReferences(ids,objects){
   // Compare only structured IDs on this notice, never descriptions or related notices.
   const lists=[];
   for(const [values,nested] of [[ids,false],[objects,true]]){
     if(values===undefined)continue;
     if(!Array.isArray(values))return {issue:'Invalid CVE list'};
     if(values.length>128)return {issue:'More than 128 CVE entries'};
     const codes=values.map(value=>nested?value?.id:value);
     if(!codes.every(validCve)||new Set(codes).size!==codes.length)return {issue:'Invalid or duplicate CVE IDs'};
     lists.push(codes.sort());
   }
   if(!lists.length)return {issue:'CVE fields absent'};
   if(lists.length===2&&lists[0].join()!==lists[1].join())return {issue:'Conflicting CVE lists'};
   return {ids:lists[0]};
 }
 // Index each checked (notice, ID) pair once. Keep file order independent of EPSS ranking.
 function indexNotices(){
   noticeIndex.clear();
   let references=0,empty=0,unverified=0;
   for(const row of selection){
     const {refs}=row;
     if(!refs.ids){++unverified;continue;}
     if(!refs.ids.length)++empty;
     for(const code of refs.ids){
       if(!noticeIndex.has(code))noticeIndex.set(code,[]);
       noticeIndex.get(code).push(row);
       ++references;
     }
   }
   const entries=[...noticeIndex].sort(([a,x],[b,y])=>y.length-x.length||(a<b?-1:a>b?1:0));
   const shared=entries.filter(([,rows])=>rows.length>1).length;
   const count=(n,noun)=>n+' '+noun+(n===1?'':'s');
   el('ki-usn-counts').textContent=selection.length?['Whole file',count(references,'reference'),
     count(entries.length,'distinct ID'),count(shared,'shared ID'),count(empty,'empty list'),
     count(unverified,'unverified list')].join(' · '):'';
   const all=node('option','All notices');
   all.value='';
   exactCve.replaceChildren(all);
   for(const [id,rows] of entries){
     const option=node('option',id+' · '+count(rows.length,'notice'));
     option.value=id;
     exactCve.append(option);
   }
   exactCve.value='';
   exactCve.disabled=!entries.length;
   el('ki-usn-index').hidden=!selection.length;
 }
 function packageList(values){
   const list=node('ul');
   list.append(...values.map(value=>node('li',value)));
   return list;
 }
 function reportedDay(stamp){
   if(typeof stamp!=='string'||stamp.length>24||
      !/^\d{4}-\d\d-\d\d(?:T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,4})?Z?)?$/.test(stamp))return null;
   const day=stamp.slice(0,10),date=new Date(day+'T00:00:00Z');
   return Number.isFinite(date.getTime())&&date.toISOString().slice(0,10)===day?day:null;
 }
 // Keep only bounded display fields from a complete lookup. No inferred dates.
 function recordEvents(r){
   const events=[];
   function add(stamp,label,kind='record'){
     const day=reportedDay(stamp);
     if(day||kind==='supplier')events.push({day,label,kind});
   }
   if(r.state==='PUBLISHED'){
     add(r.published,'CVE Program · Record published');
     add(r.kev_date_added,'CISA · Added to KEV');
     for(const s of r.suppliers||[])add(s.updated,s.supplier+' · Supplier product status · '+s.status,'supplier');
   }
   add(r.updated,'CVE Program · Record updated');
   add(r.kept_at,'Local copy saved','local');
   return {state:r.state,events,saved:reportedDay(r.kept_at),
     statuses:r.state==='PUBLISHED'?(r.suppliers||[]).map(s=>s.status):[]};
 }
 // Whole-file evidence only. Neither replayed service labels nor osquery counts identify packages.
 let inventory=null;
''' + MAINTENANCE_JS + r'''
 function patchReadiness(){
   const metrics=el('ki-patch-metrics'),queue=el('ki-patch-queue'),review=el('ki-patch-review');
   const status=el('ki-patch-status'),dates=el('ki-patch-dates');
   metrics.replaceChildren();
   queue.replaceChildren();
   dates.textContent='';
   review.hidden=!selection.length;
   const names=inventory?.size;
   const source=names?names+(names===1?' distinct source name':' distinct source names')+' · Inventory date unknown':
     inventory?.invalid?'List withheld · Check names and size':'No source list';
   if(!selection.length){
     review.open=false;
     el('ki-patch-summary').textContent='Manual review';
     status.textContent=source+' · Select a notice file to start a review.';
     return;
   }
   const rows=selection.map(row=>{
     const matches=names?[...new Set(row.lines.map(line=>line.split(' · ')[1]).filter(inventory.has))]:[];
     return {row,matches};
   }).sort((a,b)=>Number(!!b.matches.length)-Number(!!a.matches.length)||a.row.order-b.row.order);
   const records=[...(recordHistory?.values()||[])],published=records.filter(r=>r.state==='PUBLISHED');
   const statements=published.flatMap(r=>r.statuses),total=noticeIndex.size;
   const missing=selection.filter(row=>!row.refs.ids?.length).length;
   const checked=records.length>0;
   status.textContent='Whole file · '+source+' · Latest notice '+selection.map(row=>row.day).sort().at(-1);
   function metric(title,value,limit,note){
     const box=node('div');
     box.append(node('span',title),node('strong',value===null?'Unknown':limit?value+' / '+limit:String(value)));
     if(value!==null&&limit){
       const bar=node('progress');
       bar.setAttribute('aria-label',title);
       bar.max=limit;bar.value=value;
       box.append(bar);
     }
     box.append(node('small',note));
     metrics.append(box);
   }
   metric('Notices with name matches',names?rows.filter(r=>r.matches.length).length:null,rows.length,
     names?'Exact source names only':'Supply a valid source list');
   metric('Notices with CVE IDs',rows.length-missing,rows.length,'Checked structured lists');
   metric('Published CVE records',checked?published.length:null,total,
     checked?(records.length-published.length)+' rejected · '+(total-records.length)+' unavailable':
     recordHistory!==null?'Records unavailable':!total?'No comparable IDs':total>500?'Over the 500-ID lookup limit':'Use Show CVE details to check');
   metric('Supplier statements',published.length?statements.length:null,0,
     statements.length?SUPPLIER_STATUS.map(s=>statements.filter(v=>v===s).length+' '+s).join(' · '):'Supplier guidance unconfirmed');
   const today=new Date().toISOString().slice(0,10);
   const saved=records.map(r=>r.saved).filter(day=>day&&day<=today).sort();
   dates.textContent=(saved.length?'Oldest local copy '+saved[0]+' · '+saved.length+' of '+total+' IDs with usable save dates':
     'Local copy dates unknown')+'. File freshness and installed versions remain unverified.';
   el('ki-patch-summary').textContent='Manual review · '+rows.length+(rows.length===1?' notice':' notices');
   for(const {row,matches} of rows){
     const item=node('li'),button=node('button','Review '+row.id);
     button.type='button';
     button.addEventListener('click',()=>{
       if(!selection.includes(row))return;
       exactCve.value='';usnFilter.value='';
       traceCve();renderNotices();
       row.card.tabIndex=-1;
       row.card.focus();
     });
     const match=!names?'Inventory unchecked':matches.length?'Matched names · '+matches.join(', '):'No exact name match';
     const refs=row.refs.ids;
     const evidence=!refs?.length?'No comparable CVE IDs':!checked?(recordHistory===null?'Records unchecked':'Records unavailable'):
       refs.filter(id=>recordHistory.get(id)?.state==='PUBLISHED').length+' of '+refs.length+' IDs published';
     item.append(button,node('span',row.day+' · '+match+' · '+evidence));
     queue.append(item);
   }
 }
 storyDeck?.onInventory(value=>{inventory=value;patchReadiness();});
 el('ki-patch-names').addEventListener('click',()=>{
   el('story-inventory').open=true;
   el('story-packages').focus();
 });
 function traceCve(){
   const id=exactCve.value,rows=noticeIndex.get(id),record=recordHistory?.get(id);
   const state=recordHistory===null?'Record not checked':record?'CVE record '+record.state:'Record unavailable';
   const list=el('ki-usn-events');
   list.replaceChildren();
   el('ki-usn-history').hidden=!rows;
   el('ki-usn-trace').textContent=rows?id+' · '+state+' · Whole file · '+rows.map(r=>r.id+' ('+r.day+')').join(' · '):'';
   if(!rows)return;
   const events=[...(record?.events||[])];
   for(const row of rows){
     events.push({day:row.day,label:'Ubuntu · '+row.id,kind:'notice',lines:row.lines});
     const prior=row.prior;
     if(prior?.refs.ids?.includes(id)){
       events.push({day:prior.day,label:'Ubuntu · '+row.id+' · Previous file',kind:'notice',lines:prior.lines});
     }
   }
   events.sort((a,b)=>{
     if(a.day===b.day)return 0;
     if(!a.day)return 1;
     if(!b.day)return -1;
     return a.day<b.day?-1:1;
   });
   for(const {day,label,kind,lines} of events){
     const item=node('li',undefined,kind);
     item.append(node('span',day||'Date unknown'),node('b',label));
     if(lines){
       const details=node('details');
       details.append(node('summary','Published versions ('+lines.length+')'),packageList(lines));
       item.append(details);
     }
     list.append(item);
   }
 }
 exactCve.addEventListener('change',()=>{traceCve();renderNotices();});
 function referenceDetails(card,refs,prior){
   if(refs.issue){
     card.append(node('p',refs.issue+'. References unverified.'));
     return;
   }
   if(refs.ids.length){
     const details=node('details');
     details.append(node('summary','CVE IDs ('+refs.ids.length+')'),node('p',refs.ids.join(', ')));
     card.append(details);
   }else card.append(node('p','No structured CVE IDs supplied.'));
   if(!prior)return;
   if(!prior.ids){
     card.append(node('p','Previous references unavailable.'));
     return;
   }
   const added=refs.ids.filter(id=>!prior.ids.includes(id));
   const removed=prior.ids.filter(id=>!refs.ids.includes(id));
   if(!added.length&&!removed.length)return;
   const delta=node('details');
   delta.append(node('summary','References changed · +'+added.length+' / −'+removed.length));
   if(added.length)delta.append(node('p','Only in this selection · '+added.join(', ')));
   if(removed.length)delta.append(node('p','Only in previous selection · '+removed.join(', ')));
   card.append(delta);
 }
 function clearRanking(){
   storyDeck?.epss(null);
   // No score or ranked order outlives the answer it came from.
   for(const item of selection){item.epss.textContent='';item.top=undefined;}
   if(selection.some((item,i)=>item.order!==i)){selection.sort((a,b)=>a.order-b.order);renderNotices();}
 }
 function resetEpss(){
   ++epssRevision;
   clearRanking();
   rankEpss.disabled=!selection.some(item=>item.refs.ids?.length);
   epssCoverage.textContent='';
 }
 function resetCve(){
   ++cveRevision;
   recordHistory=null;
   patchReadiness();
   traceCve();
   for(const item of selection)item.cve.textContent='';
   showCve.disabled=!selection.some(item=>item.refs.ids?.length);
   cveCoverage.textContent='';
 }
 function resetComparison(){
   storyDeck?.kev(null);
   storyDeck?.ubuntu(selection);
   ++kevRevision;
   for(const item of selection){
     item.result.textContent='';
     item.card.className='ki-source';
   }
   const hasIds=selection.some(item=>item.refs.ids?.length);
   compare.disabled=!hasIds||!knowledge?.sources.kev||knowledge.state==='updating';
   coverage.textContent=!selection.length?'':!hasIds?'No comparable CVE IDs. Review the supplier notices.':
     compare.disabled?'Local KEV unavailable or updating. No comparison shown.':
     'Select Compare with local KEV to check this file.';
 }
 compare.addEventListener('click',async()=>{
   if(compare.disabled||!selection.length)return;
   resetComparison();
   const revision=kevRevision;
   compare.disabled=true;
   coverage.textContent='Reading the local KEV catalog…';
   try{
     const data=await request('/api/knowledge?view=kev');
     if(revision!==kevRevision)return;
     const source=knowledge.sources.kev,ids=data.identifiers;
     if(data.generation!==knowledge.generation||data.edition!==source.edition||
        typeof data.edition!=='string'||!data.edition||typeof data.coverage!=='string'||!data.coverage||
        typeof data.retrieved_at!=='string'||!Number.isFinite(Date.parse(data.retrieved_at))||
        data.retrieved_at!==source.retrieved_at||data.coverage!==source.coverage||
        !Array.isArray(ids)||!ids.length||ids.length>40000||ids.length!==source.entries||
        !ids.every(validCve))throw Error('Invalid local catalog');
     const catalog=new Set(ids),all=new Set(),hits=new Set();
     if(catalog.size!==ids.length)throw Error('Ambiguous local catalog');
     let checked=0;
     for(const item of selection){
       if(!item.refs.ids?.length)continue;
       ++checked;
       const matches=item.refs.ids.filter(id=>catalog.has(id));
       item.refs.ids.forEach(id=>all.add(id));
       matches.forEach(id=>hits.add(id));
       if(matches.length)item.card.className='ki-source ki-kev-hit';
       item.result.textContent=matches.length?'Listed in this KEV edition · '+matches.join(', '):
         'No matching ID in this local copy.';
     }
     storyDeck?.kev(catalog);
     coverage.textContent='Whole file · '+hits.size+' of '+all.size+' distinct CVE IDs listed · '+checked+' of '+selection.length+' notices compared. '+
       'KEV '+data.edition+' · '+ids.length+' records · '+data.coverage+' · Retrieved '+stamp(data.retrieved_at)+
       (knowledge.state==='needs_review'?' · Library needs review.':' ·')+' Local impact unknown.';
   }catch{
     if(revision!==kevRevision)return;
     resetComparison();
     coverage.textContent='Local KEV could not be verified. Check library status and compare again.';
   }finally{
     if(revision===kevRevision)compare.disabled=false;
   }
 });
 const percent=value=>(value*100).toFixed(value>=.1?0:value>=.01?1:2)+'%';
 rankEpss.addEventListener('click',async()=>{
   if(rankEpss.disabled||!selection.length)return;
   const revision=++epssRevision;
   rankEpss.disabled=true;
   clearRanking();
   const ids=[...new Set(selection.flatMap(item=>item.refs.ids||[]))];
   if(!ids.length||ids.length>500){
     epssCoverage.textContent=ids.length?'More than 500 distinct CVE IDs. Rank a smaller file.':'No comparable CVE IDs.';
     rankEpss.disabled=!ids.length;return;
   }
   epssCoverage.textContent='Reading the local EPSS edition…';
   try{
     const scores=new Map();let edition,gaps=new Set();
     for(let at=0;at<ids.length;at+=50){
       const batch=ids.slice(at,at+50);
       const data=await request('/api/knowledge?view=epss&ids='+batch.join(','));
       if(revision!==epssRevision)return;
       const e=data.edition;
       if(!e||typeof e.sha256!=='string'||!/^[0-9a-f]{64}$/.test(e.sha256)||(edition&&edition.sha256!==e.sha256)||
          typeof e.score_date!=='string'||!/^\d{4}-\d\d-\d\d$/.test(e.score_date)||typeof e.model_version!=='string'||
          typeof e.attribution!=='string'||!Array.isArray(data.scores)||data.scores.length!==batch.length||
          (edition&&(edition.score_date!==e.score_date||edition.model_version!==e.model_version)))throw Error('Invalid EPSS answer');
       edition=e;
       for(const row of data.scores){
         const unscored=row.epss===null&&row.percentile===null;
         if(!batch.includes(row.cve)||scores.has(row.cve)||(!unscored&&!(typeof row.epss==='number'&&row.epss>=0&&row.epss<=1&&
            typeof row.percentile==='number'&&row.percentile>=0&&row.percentile<=1)))throw Error('Invalid EPSS row');
         scores.set(row.cve,unscored?null:row);
       }
       (Array.isArray(data.gaps)?data.gaps:[]).filter(g=>typeof g==='string'&&/kept scores are from/.test(g)).forEach(g=>gaps.add(g));
     }
     let scored=0;
     for(const item of selection){
       const rows=(item.refs.ids||[]).map(id=>scores.get(id)).filter(Boolean).sort((a,b)=>b.epss-a.epss);
       item.top=rows.length?rows[0].epss:-1;
       item.epss.textContent=!item.refs.ids?.length?'':!rows.length?'No CVE ID in this notice is scored in this EPSS edition.':
         'EPSS highest · '+rows.slice(0,3).map(r=>r.cve+' '+percent(r.epss)+' (percentile '+Math.floor(r.percentile*100)+')').join(' · ');
     }
     scores.forEach(v=>{if(v)++scored;});
     storyDeck?.epss(scores);
     selection.sort((a,b)=>(b.top??-1)-(a.top??-1));
     renderNotices();
     epssCoverage.textContent='Notices ranked by their highest EPSS score · '+scored+' of '+ids.length+' distinct CVE IDs scored · EPSS '+
       edition.score_date+' · model '+edition.model_version+' · '+edition.attribution+'.'+(gaps.size?' '+[...gaps].join(' ')+'.':'')+' Local exposure unknown.';
   }catch(error){
     if(revision!==epssRevision)return;
     clearRanking();
     epssCoverage.textContent=/No verified local EPSS edition/.test(error?.message||'')?
       'No verified local EPSS edition. Run megalodon epss update (or megalodon epss import FILE) on this computer, then rank again.':
       'Local EPSS scores could not be verified. Rank again, or check megalodon epss lookup.';
   }finally{
     if(revision===epssRevision)rankEpss.disabled=false;
   }
 });
 const SSVC_RANK={active:3,poc:2,none:1},SUPPLIER_STATUS=['affected','not affected','mixed','unknown'];
 function cveRank(r){const v=r.ssvc||{};return (SSVC_RANK[v.exploitation]||0)*100+(v.automatable==='yes'?50:0)+(v.technical_impact==='total'?20:0)+Math.max(0,...(r.cvss||[]).map(c=>c.score));}
 function cveLine(r){
   if(r.state==='REJECTED')return r.cve+' · rejected by the CVE Program';
   const parts=[r.cve],v=r.ssvc;
   if(v)parts.push('SSVC exploitation '+(v.exploitation||'?')+', automatable '+(v.automatable||'?')+', impact '+(v.technical_impact||'?'));
   const kevDay=reportedDay(r.kev_date_added);
   if(kevDay)parts.push('KEV since '+kevDay);
   const top=(r.cvss||[]).slice().sort((a,b)=>b.score-a.score)[0];
   if(top)parts.push('CVSS '+top.version+' '+top.score.toFixed(1)+(top.severity?' '+top.severity:''));
   if(r.cwe?.length)parts.push(r.cwe.slice(0,2).join(', '));
   for(const s of (r.suppliers||[]).slice(0,2))parts.push(s.supplier+' says '+s.status+(s.severity?' ('+s.severity+')':''));
   return parts.join(' · ');
 }
 const validRecord=r=>r&&typeof r==='object'&&validCve(r.cve)&&(r.state==='PUBLISHED'||r.state==='REJECTED')&&
   (r.ssvc===null||r.ssvc===undefined||typeof r.ssvc==='object')&&(r.cvss===undefined||Array.isArray(r.cvss))&&
   (r.cvss||[]).every(c=>typeof c?.score==='number'&&c.score>=0&&c.score<=10&&typeof c.version==='string')&&
   (r.cwe===undefined||(Array.isArray(r.cwe)&&r.cwe.every(c=>typeof c==='string'&&/^CWE-[0-9]{1,6}$/.test(c))))&&
   (r.suppliers===undefined||(Array.isArray(r.suppliers)&&r.suppliers.length<=8&&r.suppliers.every(s=>s&&
     typeof s.supplier==='string'&&s.supplier.length<=80&&s.supplier.trim()&&[...s.supplier].length<=40&&
     !/[\p{C}\p{Zl}\p{Zp}]/u.test(s.supplier)&&
     SUPPLIER_STATUS.includes(s.status)&&(s.severity===null||s.severity===undefined||typeof s.severity==='string'))));
 async function readCve(ids,records,revision){
   let missing=[],busy=false;
   for(let at=0;at<ids.length;at+=50){
     const batch=ids.slice(at,at+50);
     const data=await request('/api/knowledge?view=cve&ids='+batch.join(','));
     if(revision!==cveRevision)throw Error('Notice selection changed');
     // A response must account for each requested ID exactly once, including on re-read.
     const expected=new Set(batch);
     if(!Array.isArray(data.records)||!Array.isArray(data.missing)||data.records.length+data.missing.length!==batch.length||
        !data.missing.every(id=>expected.delete(id))||
        !data.records.every(r=>validRecord(r)&&expected.delete(r.cve)))throw Error('Invalid CVE answer');
     for(const id of data.missing)records.delete(id);
     for(const r of data.records)records.set(r.cve,r);
     missing=missing.concat(data.missing);busy=busy||data.busy===true;
   }
   return {missing,busy};
 }
 function renderCve(records,ids,fetching){
   let exploited=0;
   for(const item of selection){
     const rows=(item.refs.ids||[]).map(id=>records.get(id)).filter(Boolean).sort((a,b)=>cveRank(b)-cveRank(a));
     item.cve.textContent=!item.refs.ids?.length?'':!rows.length?(fetching?'Fetching CVE records…':'No CVE record kept for this notice.'):
       'CVE records · '+rows.slice(0,3).map(cveLine).join(' | ');
   }
   records.forEach(r=>{if(r.state==='PUBLISHED'&&r.ssvc?.exploitation==='active')++exploited;});
   return 'CVE records for '+records.size+' of '+ids.length+' distinct CVE IDs · '+exploited+' marked exploited in the wild by CISA SSVC.';
 }
 showCve.addEventListener('click',async()=>{
   if(showCve.disabled||!selection.length)return;
   resetCve();
   if(!knowledge){cveCoverage.textContent='Local library status is still loading. Try again in a moment.';return;}
   const revision=cveRevision;
   showCve.disabled=true;
   const ids=[...new Set(selection.flatMap(item=>item.refs.ids||[]))];
   if(!ids.length||ids.length>500){
     cveCoverage.textContent=ids.length?'More than 500 distinct CVE IDs. Use a smaller file.':'No comparable CVE IDs.';
     showCve.disabled=!ids.length;return;
   }
   const records=new Map(),wait=ms=>new Promise(done=>setTimeout(done,ms));
   const attribution=' CVE records from the CVE Program (cve.org), CVE Program Terms of Use; SSVC from CISA. Local exposure unknown.';
   cveCoverage.textContent='Reading kept CVE records…';
   try{
     let {missing}=await readCve(ids,records,revision),asked=0;
     // At most 200 downloads per click, 50 at a time; each round waits for the one background fetch to finish.
     // A batch refused because another tab's fetch is running is kept and asked for again once that fetch ends.
     let refusals=0;
     while(missing.length&&asked<200){
       if(revision!==cveRevision)return;
       const batch=missing.slice(0,50);
       cveCoverage.textContent=renderCve(records,ids,true)+' Fetching '+batch.length+' more from the CVE list…';
       const started=await request('/api/knowledge',{action:'cve-fetch',ids:batch},knowledge.token);
       const accepted=started?.accepted!==false;
       if(accepted){missing=missing.slice(50);asked+=batch.length;}
       else if(!started.busy||++refusals>3)break;
       let state={busy:true};
       for(let tries=0;tries<40&&state.busy;tries++){
         await wait(1500);
         if(revision!==cveRevision)return;
         state=await readCve(batch,records,revision);
       }
       if(state.busy)break;
       if(!accepted)missing=missing.filter(id=>!records.has(id));
     }
     if(revision!==cveRevision)return;
     const unread=ids.filter(id=>!records.has(id)).length;
     cveCoverage.textContent=renderCve(records,ids,false)+(unread?' '+unread+' have no record yet (unpublished, unreachable or past the 200 per click limit).':'')+attribution;
     recordHistory=new Map([...records].map(([id,r])=>[id,recordEvents(r)]));
     traceCve();
   }catch{
     if(revision!==cveRevision)return;
     recordHistory=new Map();
     traceCve();
     for(const item of selection)item.cve.textContent='';
     cveCoverage.textContent='CVE records could not be read or verified. Try again, or run megalodon cve lookup on this computer.';
   }finally{
     if(revision===cveRevision){showCve.disabled=false;patchReadiness();}
   }
 });
 function renderNotices(){
   const query=usnFilter.value.trim().toLowerCase();
   const matches=selection.filter(item=>(!exactCve.value||item.refs.ids?.includes(exactCve.value))&&item.search.includes(query));
   usnList.replaceChildren(...matches.map(item=>item.card));
   usnStatus.textContent='Notices in this file: '+selection.length+'. Showing '+matches.length+'. Ubuntu release · source package · published version. Local status unknown.';
 }
 usnFilter.addEventListener('input',()=>{if(selection.length)renderNotices();});
 function resetNotices(){
   ++usnRevision;
   selection=[];
   resetMaintenance();
   indexNotices();
   publisherTimeline?.ubuntu(selection);
   el('ki-usn-readiness').textContent='No notice preview.';
   resetComparison();
   resetEpss();
   resetCve();
   usnFilter.value='';
   usnFilter.disabled=true;
   usnList.replaceChildren();
   usnStatus.textContent='No file selected.';
 }
 el('ki-usn-clear').addEventListener('click',()=>{usnFile.value='';resetNotices();});
 usnFile.addEventListener('change',async()=>{
   // Carry only normalized rows, never a chain of prior cards or raw files.
   const previous=new Map(selection.map(({id,day,lines,refs})=>[id,{day,lines,refs}]));
   resetNotices();
   const revision=usnRevision,file=usnFile.files?.[0];
   if(!file)return;
   usnFile.value='';
   usnStatus.textContent='Reading selected notices…';
   try{
     const requireField=ok=>{if(!ok)throw Error('Invalid notice');};
     requireField(file.size>0&&file.size<=2097152);
     const raw=await file.text();
     if(revision!==usnRevision)return;
     const {notices}=JSON.parse(raw),seen=new Set();
     requireField(Array.isArray(notices)&&notices.length>0&&notices.length<=10);
     const cards=notices.map(({id,published,type,is_hidden,release_packages:packages,cves_ids,cves},order)=>{
       requireField(type==='USN'&&is_hidden===false&&typeof id==='string'&&/^USN-[0-9]{1,8}-[0-9]{1,4}$/.test(id)&&!seen.has(id));
       seen.add(id);
       requireField(typeof published==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z?$/.test(published));
       const day=published.slice(0,10);
       requireField(new Date(published.slice(0,19)+'Z').toISOString().slice(0,19)===published.slice(0,19));
       requireField(packages&&typeof packages==='object'&&!Array.isArray(packages)&&Object.keys(packages).length<=20);
       const card=node('article',undefined,'ki-source'),rows=[];
       card.append(link(id+' · '+day,'https://ubuntu.com/security/notices/'+id));
       for(const [release,entries] of Object.entries(packages)){
         requireField(/^[a-z]{1,24}$/.test(release)&&Array.isArray(entries)&&entries.length<=2000);
         for(const item of entries){
           requireField(typeof item.is_source==='boolean');
           if(!item.is_source)continue;
           requireField(rows.length<40&&typeof item.name==='string'&&/^[a-z0-9][a-z0-9+.\-]{0,95}$/.test(item.name));
           requireField(typeof item.version==='string'&&/^[A-Za-z0-9.+:~_-]{1,120}$/.test(item.version));
           rows.push(release+' · '+item.name+' · '+item.version);
         }
       }
       requireField(rows.length>0);
       const lines=rows.sort();
       const prior=previous.get(id);
       const changed=prior&&lines.join('\n')!==prior.lines.join('\n');
       const label=!previous.size?'First selection':!prior?'Only in this selection':
         changed?'Package rows changed':'Same package rows';
       card.append(node('strong',label));
       const refs=noticeReferences(cves_ids,cves),result=node('p','','ki-kev-result'),epss=node('p','','ki-epss-result'),cve=node('p','','ki-cve-result');
       card.append(result,epss,cve);
       referenceDetails(card,refs,prior?.refs);
       card.append(packageList(lines));
       if(changed){
         const details=node('details');
         details.append(node('summary','Previous selection'),packageList(prior.lines));
         card.append(details);
       }
       return {id,day,order,lines,refs,prior:prior&&(changed||day!==prior.day)?prior:null,
         result,epss,cve,card,search:[id,...lines,...(refs.ids||[])].join('\n').toLowerCase()};
     });
     selection=cards;
     resetMaintenance();
     indexNotices();
     publisherTimeline?.ubuntu(cards);
     resetComparison();
     resetEpss();
     resetCve();
     usnFilter.disabled=false;
     renderNotices();
     const total=cards.reduce((sum,item)=>sum+item.lines.length,0);
     el('ki-usn-readiness').textContent='Selected file · Notices: '+cards.length+' · Published package rows: '+total;
   }catch{
     if(revision===usnRevision)usnStatus.textContent='Cannot preview this file. Select a valid Ubuntu notices JSON page with 1–10 notices, up to 2 MiB.';
   }
 });
 async function request(path,body,token){const options=body?{method:'POST',headers:{'Content-Type':'application/json','X-Megalodon-Intelligence-Token':token},body:JSON.stringify(body)}:{headers:{'X-Megalodon-Check':'1'}};const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),12000);try{const r=await fetch(path,{...options,signal:controller.signal,credentials:'same-origin',cache:'no-store'});const raw=await r.text();if(raw.length>2097152)throw Error('The local response exceeded its display limit.');const v=JSON.parse(raw);if(!r.ok)throw Error(v.error||'Local analysis is unavailable.');return v;}finally{clearTimeout(timeout);}}
''' + NEWS_JS + r'''
 function statusPair(k,p){
   const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v),count=v=>Number.isSafeInteger(v)&&v>=0,token=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
   if(!object(k)||k.schema!=='megalodon-knowledge-v1'||!token(k.token)||!['ready','updating','needs_review'].includes(k.state)||!count(k.entries)||!count(k.used_bytes)||!object(k.sources)||typeof k.generation!=='string'||!k.generation||typeof k.enabled!=='boolean'||typeof k.rollback_available!=='boolean'||!object(p)||p.schema!=='megalodon-intelligence-v1'||!token(p.token)||typeof p.enabled!=='boolean'||typeof p.automatic!=='boolean'||!object(p.baseline)||!count(p.baseline.ready_groups)||!count(p.baseline.largest_group_hours)||!count(p.unresolved)||!object(p.job)||!['idle','running','ready','failed','cancelled'].includes(p.job.state)||typeof p.job.message!=='string'||!Array.isArray(p.reviews)||p.reviews.length>64||!Array.isArray(p.gaps)||!p.gaps.every(g=>typeof g==='string')||typeof p.truncated!=='boolean')throw Error('Local status could not be validated. Actions are paused until a successful refresh.');
 }
 function comparison(review){
   const section=node('section',undefined,'ki-comparison');
   section.append(node('h5','Compare possible explanations'));
   const a=review.analysis||{};
   if(a.state!=='ready'){
     section.append(node('p','No completed AI comparison is saved for this review. The recorded observations remain available.'));
     return section;
   }
   section.append(node('p','These are model suggestions, not verified causes. Missing evidence may leave both explanations unresolved.','ki-meta'));
   const grid=node('div',undefined,'ki-comparison-grid');
   for(const [title,value] of [['Interpretation to investigate',a.explanation],['Alternative explanation',a.alternative]]){
     const column=node('div');column.append(node('h5',title),node('p',value||'Not recorded.'));grid.append(column);
   }
   section.append(grid,node('h5','Evidence that could help distinguish them'),node('p',a.missing||'No distinguishing evidence recorded.'),
     node('h5','Next review step'),node('p',review.what_you_can_do||'Inspect the supporting records.'),
     node('p','Model citation references: '+((a.citations||[]).join(', ')||'Not recorded.'),'ki-meta'));
   return section;
 }
 function details(review){const d=node('details'),s=node('summary','Advanced · explanations, measurements and sources');d.append(s);d.append(node('p',`${review.sensor} · ${review.measurement} · ${stamp(review.start)} to ${stamp(review.end)}`,'ki-meta'),node('p',`Required: ${review.required_measurements}`));const pre=node('pre',JSON.stringify(review.facts,null,2));d.append(pre);const a=review.analysis||{};d.append(comparison(review));for(const gap of review.missing_information||[])d.append(node('p',gap));for(const ref of a.references||[]){const p=node('p');p.append(link(`${ref.source} · ${ref.identifier} · ${ref.edition}: ${ref.title}`,ref.url));d.append(p);}d.append(node('p','Evidence: '+(review.evidence_refs||[]).join(', '),'ki-meta'));return d;}
 function card(review,compact=false){const box=node('article',undefined,'ki-card');box.append(node('h4',review.device+' · '+review.label),node('p',`${review.interface} · ${review.measurement}`,'ki-meta'));for(const [title,key] of [['What happened','what_happened'],['Why it matters','why_it_matters'],['What you can do','what_you_can_do']])box.append(node('h5',title),node('p',review[key]));const a=review.analysis||{};if(a.state==='ready'&&a.explanation)box.append(node('p',a.explanation),node('p','Local model: '+a.model+' · Advice only','ki-meta'));else if(a.message)box.append(node('p',a.message));if(!compact){const actions=node('div',undefined,'ki-actions');const explain=node('button',a.state==='ready'?'Explanation saved':'Ask local AI');explain.type='button';explain.disabled=a.state==='ready'||pending;explain.addEventListener('click',()=>act('/api/intelligence',{action:'analyze',candidate_id:review.id}));actions.append(explain);const inspect=node('button','Review device & response');inspect.type='button';inspect.addEventListener('click',()=>{if(window.MegalodonOperations&&review.device!=='this PC'&&review.device!=='unknown')window.MegalodonOperations.selectEndpoint(review.device);else location.hash='knowledge-setup';});actions.append(inspect);box.append(actions);}box.append(details(review));if(!compact){const feedback=node('div',undefined,'ki-feedback');feedback.setAttribute('aria-label','Your assessment of this activity');for(const choice of ['Expected activity','Investigate','Incorrect match']){const b=node('button',choice);b.type='button';b.setAttribute('aria-pressed',String(review.feedback===choice));b.addEventListener('click',()=>act('/api/intelligence',{action:'feedback',candidate_id:review.id,choice}));feedback.append(b);}box.append(feedback);}return box;}
 function renderDevice(){const target=el('ki-device-review');if(!target)return;const rows=(deviceReviews||patterns?.reviews||[]).filter(r=>r.device===selected);target.replaceChildren(...(rows.length?[card(rows[0],true)]:[node('p',selected?'No saved pattern review for this address. Use Ask local AI to review committed observations.':'Select a device to see its saved reviews.')]));}
 function render(){el('ki-cancel').disabled=pending||refreshing||!knowledge||!patterns;if(knowledge){el('ki-library-state').textContent=knowledge.state==='updating'?'Updating references…':`${knowledge.entries.toLocaleString()} local references`;el('ki-update').disabled=pending||refreshing||knowledge.state==='updating';el('ki-rollback').disabled=pending||refreshing||!knowledge.rollback_available;el('ki-storage').textContent=`Public reference storage: ${(knowledge.used_bytes/1048576).toFixed(1)} MiB of 512 MiB. Separate from your evidence budget. Last check: ${stamp(knowledge.last_check)}.`;if(lastLibrary!==knowledge.generation){lastLibrary=knowledge.generation;el('ki-sources').replaceChildren(...Object.entries(knowledge.sources).map(([key,source])=>{const box=node('div',undefined,'ki-source');box.append(node('strong',source.name),node('p',`${source.edition} · ${source.coverage} · Retrieved ${stamp(source.retrieved_at)}`),node('p',`${source.attribution} · ${source.license}`));const d=node('details');d.append(node('summary','License & content identity'),node('p',source.license_text),node('p','SHA-256: '+source.sha256));box.append(d);return box;}));}if(knowledge.error)el('ki-setup-status').textContent=knowledge.error;else if(el('ki-setup-status').textContent==='Reading current settings…')el('ki-setup-status').textContent='Ready. These preferences are saved on this PC.';}
 if(patterns){const b=patterns.baseline;const learning=`${b.ready_groups} source/device groups ready for comparison. ${patterns.enabled?'Learning':'Saved baseline'}: ${b.largest_group_hours} of 24 required eligible hours in the furthest-along group. Finding-associated and incomplete hours are excluded.${patterns.enabled?'':' Local learning is paused; no new observations are being learned.'}`;el('ki-learning').textContent=learning;const activity=patterns.job.state==='running'?'explaining saved activity':patterns.unresolved?patterns.unresolved+' saved reviews to consider':patterns.enabled?(b.ready_groups?'watching for changes':'learning usual activity'):'';el('ki-hud-status').textContent=(patterns.enabled?'Local analysis':'Local learning paused')+(activity?' · '+activity:'');el('ki-review-state').textContent=patterns.error||patterns.job.message;el('ki-cancel').hidden=patterns.job.state!=='running';el('ki-coverage').textContent=learning+' '+patterns.gaps.join(' ')+(patterns.truncated?' Showing the first 64 retained reviews.':'');const key=JSON.stringify([patterns.reviews,patterns.job.state,patterns.enabled]);if(key!==lastKey&&!el('ki-reviews').contains(document.activeElement)){lastKey=key;if(el('findings-workbench')?.getAttribute?.('data-findings-owned')!=='true')el('ki-reviews').replaceChildren(...(patterns.reviews.length?patterns.reviews.map(r=>card(r)):[node('p',patterns.enabled?'No pattern reviews yet. MEGALODON is reading saved observations and learning this network. Missing data is not a clean bill of health.':'No saved pattern reviews. Local learning is paused. Existing observations remain available.','ki-empty')]));renderDevice();}}
 if(knowledge&&patterns){el('ki-save').disabled=pending||refreshing;if(!dirty){el('ki-enabled').checked=patterns.enabled;el('ki-automatic').checked=patterns.automatic;el('ki-updates').checked=knowledge.enabled;}}}
 // A submission includes pending requests and completed empty results.
 let searchSubmitted=false;
 function clearSearch(message){
   searchSubmitted=false;
   searchRevision++;
   const results=el('ki-search-results');
   results.setAttribute('aria-busy','false');
   results.textContent=message;
 }
 function unavailable(error){
   if(typeof weeklyIntelUpdate==='function')weeklyIntelUpdate(null);
   knowledge=null;patterns=null;lastLibrary='';lastKey='';selectionRevision++;deviceReviews=null;
   resetComparison();
   for(const id of ['ki-save','ki-update','ki-rollback','ki-cancel'])el(id).disabled=true;
   el('ki-cancel').hidden=true;el('ki-hud-status').textContent='Local analysis unavailable';
   el('ki-library-state').textContent='Library unavailable';el('ki-setup-status').textContent=['TypeError','SyntaxError'].includes(error.name)?'Local status could not be validated. Actions are paused until a successful refresh.':error.message;
   el('ki-learning').textContent='Current learning status is unavailable.';
   el('ki-storage').textContent='Current reference storage and freshness are unavailable.';
   el('ki-sources').replaceChildren();
   clearSearch('Reference status unavailable. Retry after the next successful refresh.');
   el('ki-review-state').textContent='Local analysis unavailable. Previously displayed reviews may be stale.';
   el('ki-coverage').textContent='Current comparison coverage is unavailable.';
   el('ki-device-review').textContent='Saved reviews could not be verified. Retry after status recovers.';
 }
 async function refresh(){
   if(pending||refreshing||document.hidden)return;
   refreshing=true;
   render();
   try{
     const recovering=!knowledge||!patterns;
     const values=await Promise.all([request('/api/knowledge'),request('/api/intelligence')]);
     statusPair(...values);
     if(searchSubmitted&&knowledge?.generation!==values[0].generation){
       clearSearch(knowledge?'The reference library changed. Search again to see current results.':
         'The reference library is now available. Search again to confirm the results.');
     }
     const libraryChanged=catalogKey(knowledge)!==catalogKey(values[0]);
     [knowledge,patterns]=values;
     if(libraryChanged)resetComparison();
     if(recovering)el('ki-setup-status').textContent=dirty?'Status recovered. Your unsaved choices are still in the form.':'Status available. Preferences are saved on this PC.';
     render();
     if(typeof weeklyIntelUpdate==='function')weeklyIntelUpdate(patterns);
   }catch(e){unavailable(e);}finally{refreshing=false;render();}
 }
 async function act(path,body){if(pending||refreshing||!patterns||!knowledge)return false;pending=true;render();try{await request(path,body,path==='/api/knowledge'?knowledge.token:patterns.token);el('ki-setup-status').textContent='Saved locally.';lastKey='';return true;}catch(e){el('ki-setup-status').textContent=e.message;el('ki-review-state').textContent=e.message;return false;}finally{pending=false;await refresh();}}
 for(const id of ['ki-enabled','ki-automatic','ki-updates'])el(id).addEventListener('change',()=>{dirty=true;});
 el('ki-save').addEventListener('click',async()=>{if(pending||!knowledge||!patterns)return;const choices={enabled:el('ki-enabled').checked,automatic:el('ki-automatic').checked};const updates=el('ki-updates').checked;if(!await act('/api/intelligence',{action:'configure',...choices}))return;if(!await act('/api/knowledge',{action:'configure',enabled:updates})){el('ki-setup-status').textContent='Pattern preferences saved; reference update preference could not be saved. Please retry.';return;}dirty=false;render();});
 el('ki-update').addEventListener('click',()=>act('/api/knowledge',{action:'update'}));el('ki-rollback').addEventListener('click',()=>act('/api/knowledge',{action:'rollback'}));el('ki-cancel').addEventListener('click',()=>act('/api/intelligence',{action:'cancel'}));
 el('ki-search').addEventListener('input',()=>clearSearch('Search changed. Submit to read matching local references.'));
 el('ki-search-form').addEventListener('submit',async e=>{
   e.preventDefault();searchSubmitted=true;const revision=++searchRevision,query=el('ki-search').value;
   const current=()=>revision===searchRevision&&query===el('ki-search').value;
   el('ki-search-results').setAttribute('aria-busy','true');el('ki-search-results').textContent='Searching local references…';
   try{const value=await request('/api/knowledge/search?q='+encodeURIComponent(query));if(!current())return;
     el('ki-search-results').replaceChildren(...(value.results.length?value.results.map(r=>{const p=node('article',undefined,'ki-source');p.append(link(`${r.title} · ${r.identifier} (${r.edition})`,r.url),node('p',r.excerpt));if(['attack','atlas','d3fend'].includes(r.source)&&window.MegalodonRelations){const b=node('button','Show connections');b.type='button';b.addEventListener('click',()=>window.MegalodonRelations.show(r.id));p.append(b);}return p;}):[node('p','No matching reference in the active library.')]));
   }catch(error){if(current())el('ki-search-results').textContent=error.message;}
   finally{if(current())el('ki-search-results').setAttribute('aria-busy','false');}
 });
 async function deviceReview(address){const revision=selectionRevision;const current=()=>revision===selectionRevision&&address===selected;try{const value=await request('/api/intelligence?device='+encodeURIComponent(address));if(current()){deviceReviews=value.reviews;renderDevice();}}catch(_){if(current())el('ki-device-review').textContent='Saved reviews could not be read. Retry the selected device.';}}
 document.addEventListener('megalodon:endpoint-selected',e=>{if(selected===e.detail)return;selectionRevision++;selected=e.detail;deviceReviews=null;renderDevice();if(selected)deviceReview(selected);});document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});let timer;async function poll(){await refresh();timer=setTimeout(poll,15000);}timer=setTimeout(poll,750);
})();
'''


KNOWLEDGE_JS = STORIES_JS + KNOWLEDGE_JS
KNOWLEDGE_CSS += STORIES_CSS + MAINTENANCE_CSS
KNOWLEDGE_CSS += ABB_CSS + TIMELINE_CSS + ATLAS_CSS + RELATIONS_CSS
KNOWLEDGE_JS = '(()=>{\n' + TIMELINE_JS + KNOWLEDGE_JS + ABB_JS + ATLAS_JS + RELATIONS_JS + '\n})();\n'


def compose_intelligence(html):
    html=html.replace('<section class="storage-panel" id="storage-setup"',KNOWLEDGE_HTML+'<section class="storage-panel" id="storage-setup"',1)
    html=html.replace('<section class="support-apps" id="support-apps"',HUD_HTML+'<section class="support-apps" id="support-apps"',1)
    marker='<section class="workspace-view" id="workspace-findings" role="tabpanel" aria-labelledby="workspace-tab-findings" hidden>'
    html=html.replace(marker,INTEL_HTML+marker,1)
    start=html.index(marker)
    insert=html.index('</p>',start)+4
    html=html[:insert]+REVIEWS_HTML+html[insert:]
    html=html.replace('<section class="ops-defense" aria-labelledby="ops-defense-title">',INSPECTOR_HTML+'<section class="ops-defense" aria-labelledby="ops-defense-title">',1)
    return html
