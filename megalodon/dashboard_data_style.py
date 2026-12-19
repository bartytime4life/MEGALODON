"""One shared look for every table, bar, meter and number the HUD shows.

Presentation only; no side effects on import. The stylesheet is appended last
so it can settle colours, separators and numerals that dozens of panels
declared slightly differently. It never changes layout, padding or what is
shown: panel-specific sizes keep winning through ``:where()`` selectors.

The script only reads table text that panels already rendered and adds two
presentation attributes to cells: ``data-num`` (a column of measured values,
right-aligned so digits line up) and ``data-quiet`` (a zero or a dash, dimmed
so non-zero readings stand out). It never fetches, never writes text and never
hides a cell; a dimmed zero is still read aloud and still visible.
"""

DATA_STYLE_CSS = r'''
/* ---- Data style: one look for tables, bars, meters and numbers ---- */
.shell {
  --data-line: rgba(148, 188, 202, .13);
  --data-line-strong: rgba(148, 188, 202, .3);
  --data-head: #a7c2cc;
  --data-row-label: #e2f0f3;
  --data-zebra: rgba(148, 188, 202, .026);
  --data-hover: rgba(110, 216, 255, .06);
  --data-quiet: #6f8c96;
  --data-track: rgba(148, 188, 202, .14);
  --data-fill: linear-gradient(90deg, #3fcdb8, #6ed8ff);
  --data-warn: linear-gradient(90deg, #e0ad45, #ffd166);
  --data-bad: linear-gradient(90deg, #ff758f, #ff9f68);
}
/* Digits share one width everywhere a value is read, so columns and
   refreshing counters stop jittering. */
.shell :is(td, dd, output, data, time, strong, b) { font-variant-numeric: tabular-nums; }

/* Tables: one separator colour, a firmer header rule, calm row labels. */
.shell table :is(th, td) { border-bottom-color: var(--data-line); }
.shell thead th { border-bottom: 1px solid var(--data-line-strong); color: var(--data-head); }
.shell tbody th {
  color: var(--data-row-label); font-size: inherit; font-weight: 650;
  letter-spacing: 0; text-transform: none;
}
.shell tbody tr:last-child > :is(th, td) { border-bottom-color: transparent; }
.shell td[data-num], .shell th[data-num] { text-align: right; white-space: nowrap; }
.shell td[data-quiet] { color: var(--data-quiet); }
@media (min-width: 721px) {
  .shell tbody tr:nth-child(even) > :is(th, td) { background-color: var(--data-zebra); }
  .shell tbody tr:hover > :is(th, td) { background-color: var(--data-hover); }
}
@media (prefers-reduced-motion: no-preference) {
  .shell tbody tr > :is(th, td) { transition: background-color .14s ease; }
}

/* Horizontal table scrollers: a slim scrollbar in the HUD palette. */
.shell :is(.room-table, .reports-table-scroll, .telemetry-table, .live-connection-table, .network-panel, .storage-panel) {
  scrollbar-width: thin; scrollbar-color: rgba(148, 188, 202, .35) transparent;
}

/* Meters: rounded track, palette fill, and native low/high states drawn in
   the HUD's amber and rose instead of the browser's stock green and yellow.
   :where() keeps every panel's own size and colour rules in charge. */
:where(.shell) meter {
  -webkit-appearance: none; appearance: none; display: block; height: 8px;
  border: 0; border-radius: 999px; background: var(--data-track); overflow: hidden;
}
:where(.shell) meter::-webkit-meter-inner-element { display: block; height: 100%; }
:where(.shell) meter::-webkit-meter-bar { height: 100%; border: 0; border-radius: 999px; background: var(--data-track); }
:where(.shell) meter::-webkit-meter-optimum-value { border-radius: 999px; background: var(--data-fill); }
:where(.shell) meter::-webkit-meter-suboptimum-value { border-radius: 999px; background: var(--data-warn); }
:where(.shell) meter::-webkit-meter-even-less-good-value { border-radius: 999px; background: var(--data-bad); }
:where(.shell) meter::-moz-meter-bar { border-radius: 999px; background: var(--data-fill); }
:where(.shell) meter:-moz-meter-sub-optimum::-moz-meter-bar { background: var(--data-warn); }
:where(.shell) meter:-moz-meter-sub-sub-optimum::-moz-meter-bar { background: var(--data-bad); }
/* Panels that coloured their meters with accent-color keep that meaning. */
.clamav-row.alert meter::-webkit-meter-optimum-value { background: var(--data-bad); }
.clamav-row.alert meter::-moz-meter-bar { background: var(--data-bad); }
.room-bars li { align-items: baseline; }
.room-bars li > span { color: #d3e5ea; }
.room-bars strong { color: #c8fff7; }
.room-bars meter { height: 7px; margin-top: 2px; }

/* Progress bars: every bar rounded and on the same track. A topic colour
   the panel already declares (INTEL source topics) now reaches the fill. */
:where(.shell) progress { -webkit-appearance: none; appearance: none; border: 0; border-radius: 999px; background: var(--data-track); overflow: hidden; }
:where(.shell) progress::-webkit-progress-bar { border-radius: 999px; background: var(--data-track); }
#ki-categories progress::-webkit-progress-value { background: var(--topic, #6ed8ff); }
#ki-categories progress::-moz-progress-bar { background: var(--topic, #6ed8ff); }
'''

DATA_STYLE_JS = r'''
(()=>{
 const root=typeof document==='object'&&document?.getElementById?.('workspace-content');
 if(!root||typeof root.querySelectorAll!=='function'||typeof MutationObserver!=='function'||typeof requestAnimationFrame!=='function')return;
 // A measured value: an optional sign, digits with separators, an optional
 // decimal part and at most one short unit. Words, addresses and times do not
 // match, so only columns of readings are right-aligned.
 const NUM=/^[−+-]?(?:\d{1,3}(?:[,\u202f\u00a0 ]\d{3})+|\d+)(?:\.\d+)?\s?(?:%|[KMGT]i?B(?:\/s)?|B(?:\/s)?|[kMG]?bps|Mbps|ms|s|min|h|d|x|×)?$/;
 const QUIET=/^(?:[—–-]|[−+-]?0(?:\.0+)?\s?(?:%|[KMGT]i?B(?:\/s)?|B(?:\/s)?|[kMG]?bps|Mbps|ms|s|min)?)$/;
 const SKIP='#room-findings-table';
 const pending=new Set();let queued=false;
 function columns(table){
  if(table.closest?.(SKIP))return;
  const rows=[...table.querySelectorAll('tbody tr')];
  if(!rows.length||table.querySelector('[colspan],[rowspan]')){
   // Empty states can reuse headers and cells from a previous numeric layout.
   table.querySelectorAll('[data-num],[data-quiet]').forEach(cell=>{
    cell.removeAttribute('data-num');
    cell.removeAttribute('data-quiet');
   });
   return;
  }
  const numeric=[];
  rows.forEach(row=>[...row.children].forEach((cell,i)=>{
   const t=(cell.textContent||'').trim();
   if(cell.tagName==='TD'){
    if(QUIET.test(t))cell.setAttribute('data-quiet','');else cell.removeAttribute('data-quiet');
   }
   if(!t||/^[—–-]$/.test(t))return;
   numeric[i]=numeric[i]!==false&&cell.tagName==='TD'&&NUM.test(t);
  }));
  const heads=table.querySelectorAll('thead tr:last-child > *');
  rows.forEach(row=>[...row.children].forEach((cell,i)=>{if(numeric[i])cell.setAttribute('data-num','');else cell.removeAttribute('data-num');}));
  heads.forEach((cell,i)=>{if(numeric[i])cell.setAttribute('data-num','');else cell.removeAttribute('data-num');});
 }
 function flush(){queued=false;const tables=[...pending];pending.clear();tables.forEach(t=>{if(t.isConnected!==false)columns(t);});}
 function queue(table){if(!table)return;pending.add(table);if(!queued){queued=true;requestAnimationFrame(flush);}}
 new MutationObserver(records=>{
  for(const r of records){
   const n=r.target.nodeType===1?r.target:r.target.parentElement;
   if(!n)continue;
   const t=n.closest?.('table');
   if(t){queue(t);continue;}
   if(r.type==='childList'&&n.querySelectorAll)n.querySelectorAll('table').forEach(queue);
  }
 }).observe(root,{
  childList:true,characterData:true,subtree:true,
  // Observe layout changes, never the presentation attributes written above.
  attributeFilter:['colspan','rowspan']
 });
 root.querySelectorAll('table').forEach(queue);
})();
'''
