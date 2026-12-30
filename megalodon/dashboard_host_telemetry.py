"""Presentation for the read-only local PC sampler."""

HOST_TELEMETRY_HTML = r'''
<section class="pc-live" id="pc-live" aria-labelledby="pc-live-title">
  <header class="pc-live-head"><div><p class="eyebrow">THIS PC / LIVE RESOURCES</p><h3 id="pc-live-title" tabindex="-1">Live PC resources</h3><p>MEGALODON and companion activity, alongside this computer’s network use.</p></div>
    <div class="pc-live-controls"><span class="pc-status" id="pc-status" data-state="waiting" role="status">Connecting</span><button type="button" id="pc-pause" aria-pressed="false">Pause live view</button></div>
  </header>
  <p class="pc-caption" id="pc-freshness">Waiting for the first local observation.</p>
  <div class="pc-check"><strong>Reading quality</strong><span id="pc-quality">Waiting for counters.</span></div>
  <section class="pc-attribution" aria-labelledby="pc-attribution-title">
    <h4 id="pc-attribution-title">Load by active app</h4>
    <p>Recognized processes only, including companions opened separately. A gap can change the ranking.</p>
    <dl>
      <div><dt>Highest visible CPU</dt><dd id="pc-top-cpu">—</dd></div>
      <div><dt>Largest resident memory</dt><dd id="pc-top-ram">—</dd></div>
      <div><dt>Apps with both disk rates</dt><dd id="pc-disk-coverage">—</dd></div>
    </dl>
  </section>
  <details class="pc-scope" id="pc-cost-guide">
    <summary>Resource and performance center · interpret this sample</summary>
    <p id="pc-memory-window">Waiting for local memory history.</p>
    <p id="pc-memory-peak">Waiting for measured samples.</p>
    <p>Compare the same workload with this tab visible and hidden. Check the browser task manager separately. Several workers can belong to one sensor. A process count alone cannot establish duplicate collection.</p>
    <p><strong>Core</strong> serves local evidence. <strong>TShark, Zeek and Suricata</strong> supply independent observations when configured. Check each source timestamp before relying on coverage.</p>
    <p><strong>ClamAV and osquery</strong> support file and inventory reviews. Absence between jobs can be normal. <strong>Local AI</strong> is optional and has no response authority.</p>
    <p>Startup duration, database growth and sensor health are outside this process sample. Pausing this view changes display refresh only.</p>
  </details>
  <div class="pc-main-grid">
    <section class="pc-resources" aria-labelledby="pc-resources-title"><h4 id="pc-resources-title">MEGALODON + companions</h4>
      <div class="pc-gauges">
        <div class="pc-gauge"><svg viewBox="0 0 120 120" aria-hidden="true"><circle class="pc-gauge-track" cx="60" cy="60" r="50"/><circle id="pc-cpu-arc" class="pc-gauge-value" cx="60" cy="60" r="50" pathLength="100" stroke-dasharray="0 100"/></svg><div class="pc-gauge-label"><strong id="pc-suite-cpu">—</strong><span>CPU capacity</span></div></div>
        <div class="pc-gauge pc-gauge-memory"><svg viewBox="0 0 120 120" aria-hidden="true"><circle class="pc-gauge-track" cx="60" cy="60" r="50"/><circle id="pc-memory-arc" class="pc-gauge-value" cx="60" cy="60" r="50" pathLength="100" stroke-dasharray="0 100"/></svg><div class="pc-gauge-label"><strong id="pc-suite-memory">—</strong><span>RAM capacity</span></div></div>
      </div>
      <p class="pc-resource-total" id="pc-suite-detail">Resource readings unavailable.</p>
      <div class="pc-machine"><span>Whole PC CPU</span><strong id="pc-system-cpu">—</strong><span>Whole PC RAM</span><strong id="pc-system-memory">—</strong></div>
      <div class="pc-cpu-trend-head"><h5>CPU over time</h5><p><span class="pc-legend-rx">MEGALODON + companions</span> · <span class="pc-legend-tx">Whole PC</span></p></div><div id="pc-cpu-chart" class="pc-chart pc-chart-compact"><p class="pc-empty">Waiting for two CPU observations.</p></div>
      <p id="pc-cpu-history" class="pc-history">Waiting for CPU history.</p>
    </section>
    <section class="pc-network" id="pc-network-panel" aria-labelledby="pc-network-title"><div class="pc-section-head"><h4 id="pc-network-title">Upload &amp; download</h4><label for="pc-interface">Interface <select id="pc-interface" disabled><option value="">Waiting</option></select></label></div>
      <div class="pc-network-rates"><div><span class="pc-legend-rx">↓ Download</span><strong id="pc-rx">—</strong></div><div><span class="pc-legend-tx">↑ Upload</span><strong id="pc-tx">—</strong></div></div>
      <div id="pc-network-chart" class="pc-chart"><p class="pc-empty">Waiting for two rate observations to draw a trend.</p></div>
      <p id="pc-network-history" class="pc-history">Waiting for interface history.</p>
      <p class="pc-caption" id="pc-network-detail">Rates are measured for one interface at a time.</p>
    </section>
  </div>
  <div class="pc-secondary-grid">
    <section class="pc-apps" aria-labelledby="pc-apps-title"><h4 id="pc-apps-title">What is using resources?</h4><div class="pc-table-scroll" tabindex="0" role="region" aria-label="Per-app CPU, memory and disk activity"><table><thead><tr><th scope="col">App</th><th scope="col">Processes</th><th scope="col">CPU</th><th scope="col">RAM</th><th scope="col">Disk read / s</th><th scope="col">Disk write / s</th></tr></thead><tbody id="pc-apps-body"><tr><td colspan="6">Waiting for process observations.</td></tr></tbody></table></div><p class="pc-caption" id="pc-process-coverage">Process visibility is being checked.</p></section>
    <section class="pc-sockets" aria-labelledby="pc-sockets-title"><h4 id="pc-sockets-title">Connections on this PC</h4><div class="pc-socket-totals"><div><strong id="pc-tcp">—</strong><span>TCP sockets</span></div><div><strong id="pc-udp">—</strong><span>UDP sockets</span></div></div><dl class="pc-state-list"><div><dt>Established TCP</dt><dd id="pc-established">—</dd></div><div><dt>Listening TCP</dt><dd id="pc-listening">—</dd></div><div><dt>TCP time wait</dt><dd id="pc-time-wait">—</dd></div></dl><details><summary>Most connected remote addresses</summary><ol id="pc-peers"><li>No observation yet.</li></ol></details></section>
  </div>
  <details class="pc-scope"><summary>What these readings tell you</summary><p>Read-only Linux measurements every 2 seconds, with up to 10 minutes of history held in memory. CPU percentages use whole-PC capacity. RAM is resident memory; shared pages can appear in multiple processes. Companion rows include all recognized instances on this PC.</p><p>Receive and send rates belong to the selected interface. Bridges and VPNs can count the same traffic again. Socket counts describe connections, not the protocol share of captured bytes. Comparing resource and network activity can help investigate load; it does not prove traffic caused it. GPU use and network bytes per app are not measured.</p><p>Charts count measured values among retained samples. Suite means MEGALODON and recognized companions. Missing values break the line, while measured zeros count. Gaps over six seconds also break the line. These counts cannot establish uninterrupted monitoring or the number of packets lost.</p><p>Pause stops this view’s refresh. Local collection continues while the HUD runs. Traffic metadata and detection charts below use their own saved evidence and selected time range.</p><ul id="pc-notes"></ul></details>
</section>
'''

HOST_TELEMETRY_CSS = r'''
.pc-live { --pc-cyan:#75e6e1; --pc-amber:#e9bc6b; margin:1.5rem 0 2rem; border:1px solid #3b5b6a; border-top:3px solid var(--pc-cyan); background:#0c1a25; color:#e5f0f6; padding:1.25rem; border-radius:8px; min-width:0; }
.pc-live h3,.pc-live h4 { margin:0; } .pc-live h3 { font-size:1.4rem; letter-spacing:-.025em; } .pc-live h4 { font-size:1rem; }
.pc-live-head,.pc-section-head { display:flex; align-items:flex-start; justify-content:space-between; gap:1rem; flex-wrap:wrap; }
.pc-live-head p { margin:.5rem 0; max-width:64ch; color:#bdceda; } .pc-live-head .eyebrow { color:var(--pc-cyan); }
.pc-live-controls { display:flex; gap:.6rem; align-items:center; flex-wrap:wrap; } .pc-status { font-size:.875rem; font-weight:700; padding:.4rem .6rem; border:1px solid #647888; color:#cfdae3; }
.pc-status[data-state="live"] { border-color:#427c71; color:#a6f4d7; } .pc-status[data-state="stale"],.pc-status[data-state="unavailable"] { border-color:#90743f; color:#f2ce8b; }
.pc-live button,.pc-live select { background:#162c3b; color:#edf6fb; border:1px solid #527081; border-radius:4px; padding:.6rem .8rem; font:inherit; min-height:44px; max-width:100%; }
.pc-live button { cursor:pointer; } .pc-live button:hover { background:#213f51; } .pc-live button:active { background:#2a5263; }
.pc-live :is(button,select,summary,[tabindex]):focus-visible { outline:3px solid var(--pc-cyan); outline-offset:3px; }
.pc-live select:disabled { opacity:.65; } .pc-live summary { cursor:pointer; padding:.7rem 0; min-height:44px; line-height:1.5; }
.pc-check { display:flex; flex-wrap:wrap; gap:.35rem 1rem; padding:.75rem 1rem; background:#102b39; border-left:3px solid #55e7d2; border-radius:.35rem; font-size:.9rem; line-height:1.5; color:#dfedf9; }
.pc-check strong { color:#8af2de; } .pc-check span { flex:1 1 18rem; overflow-wrap:anywhere; }
.pc-check span[data-warning="true"] { color:#ffda93; }
.pc-caption { font-size:.875rem; line-height:1.6; color:#b4c8d5; overflow-wrap:anywhere; } .pc-live > .pc-caption { margin:.5rem 0 1.25rem; }
.pc-history { margin:.85rem 0 0; padding:.65rem .85rem; font-size:.875rem; line-height:1.5; font-variant-numeric:tabular-nums; border-radius:.35rem; background:#102b39; color:#b4ece9; overflow-wrap:anywhere; }
.pc-history[data-warning="true"] { color:#ffda93; background:#302821; }
.pc-attribution { margin:1rem 0 1.5rem; }
.pc-attribution p { margin:.35rem 0 .8rem; font-size:.875rem; color:#bdceda; }
.pc-attribution dl { display:grid; gap:.7rem; grid-template-columns:repeat(auto-fit,minmax(min(100%,15rem),1fr)); margin:0; }
.pc-attribution dl div { min-width:0; padding:.8rem 1rem; background:#112938; border-left:3px solid var(--pc-cyan); border-radius:4px; }
.pc-attribution dl div:last-child { border-color:var(--pc-amber); }
.pc-attribution dt { color:#bfd0dc; font-size:.875rem; }
.pc-attribution dd { margin:.35rem 0 0; overflow-wrap:anywhere; font-weight:650; font-variant-numeric:tabular-nums; }
.pc-main-grid { display:grid; grid-template-columns:minmax(250px,.8fr) minmax(0,1.4fr); gap:1.5rem; }
.pc-resources { padding-right:1.5rem; border-right:1px solid #2c4555; } .pc-gauges { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,8.5rem),1fr)); gap:1rem; max-width:370px; margin:1.2rem auto .5rem; }
.pc-gauge { position:relative; width:100%; aspect-ratio:1; } .pc-gauge svg { width:100%; height:100%; overflow:visible; transform:rotate(-90deg); }
.pc-gauge circle { fill:none; stroke-width:5; } .pc-gauge-track { stroke:#293f4e; } .pc-gauge-value { stroke:var(--pc-cyan); stroke-linecap:round; transition:stroke-dasharray .5s ease; } .pc-gauge-memory .pc-gauge-value { stroke:var(--pc-amber); }
.pc-gauge-label { position:absolute; inset:0; display:flex; flex-direction:column; justify-content:center; align-items:center; padding:1rem; gap:.2rem; }
.pc-gauge-label strong { font-size:clamp(1.4rem,2.4vw,2rem); font-variant-numeric:tabular-nums; letter-spacing:-.05em; }
.pc-gauge-label span { font-size:.875rem; color:#bfd0dc; text-align:center; } .pc-resource-total { text-align:center; font-size:.875rem; color:#c3d8e3; }
.pc-machine { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1.2fr); font-size:.875rem; border-top:1px solid #2c4555; padding-top:.9rem; gap:.65rem; } .pc-machine span { color:#b8cbd7; } .pc-machine strong { text-align:right; overflow-wrap:anywhere; }
.pc-section-head label { display:flex; align-items:center; gap:.5rem; font-size:.875rem; flex-wrap:wrap; }
.pc-network-rates { display:flex; gap:2rem; margin:1rem 0; flex-wrap:wrap; } .pc-network-rates div { display:flex; flex-direction:column; gap:.3rem; }
.pc-network-rates strong { font-size:1.6rem; font-variant-numeric:tabular-nums; } .pc-network-rates span { font-size:.875rem; font-weight:600; }
.pc-legend-rx { color:var(--pc-cyan); } .pc-legend-tx { color:var(--pc-amber); } .pc-chart { min-height:160px; } .pc-chart svg { width:100%; height:160px; display:block; overflow:visible; }
.pc-chart-grid { stroke:#2c4555; stroke-width:1; } .pc-chart-rx,.pc-chart-tx { fill:none; stroke:var(--pc-cyan); stroke-width:2; vector-effect:non-scaling-stroke; } .pc-chart-tx { stroke:var(--pc-amber); stroke-dasharray:5 3; }
.pc-cpu-trend-head { margin-top:1.2rem; } .pc-cpu-trend-head h5 { font-size:.875rem; margin:0 0 .4rem; } .pc-cpu-trend-head p { font-size:.875rem; margin:.3rem 0; line-height:1.5; } .pc-chart-compact { min-height:100px; } .pc-chart-compact svg { height:100px; } .pc-chart-scale { font-size:.875rem; color:#bfd0dc; margin:.4rem 0; }
.pc-chart text { fill:#bfd0dc; font:12px sans-serif; } .pc-chart-axis { display:flex; justify-content:space-between; color:#bdceda; font-size:.875rem; gap:1rem; }
.pc-empty { border:1px dashed #486271; padding:2rem 1rem; color:#c0d2df; margin:.5rem 0; font-size:.875rem; line-height:1.6; }
.pc-secondary-grid { display:grid; grid-template-columns:minmax(0,1.7fr) minmax(220px,.7fr); border-top:1px solid #2c4555; margin-top:1.5rem; padding-top:1.5rem; gap:1.5rem; }
.pc-table-scroll { max-width:100%; overflow:auto; margin-top:.75rem; } .pc-live table { width:100%; border-collapse:collapse; font-size:.875rem; }
.pc-live td,.pc-live th { text-align:right; padding:.7rem .6rem; border-bottom:1px solid #2c4555; white-space:nowrap; font-variant-numeric:tabular-nums; } .pc-live th { color:#bed2df; font-weight:500; }
.pc-live td:first-child,.pc-live th:first-child { text-align:left; } .pc-live tbody th { color:#edf5f8; font-weight:600; }
.pc-socket-totals { display:flex; gap:2rem; margin:1rem 0; } .pc-socket-totals div { display:flex; flex-direction:column; gap:.3rem; } .pc-socket-totals strong { font-size:1.7rem; font-variant-numeric:tabular-nums; } .pc-socket-totals span { font-size:.875rem; color:#bcd0de; }
.pc-state-list { margin:0; font-size:.875rem; } .pc-state-list div { display:flex; justify-content:space-between; gap:1rem; padding:.5rem 0; border-bottom:1px solid #2c4555; } .pc-state-list dd { margin:0; font-variant-numeric:tabular-nums; }
.pc-sockets summary { font-size:.875rem; } .pc-sockets ol { margin:0; padding-left:1.5rem; font-size:.875rem; overflow-wrap:anywhere; } .pc-sockets li { padding:.35rem 0; }
.pc-scope { margin-top:1rem; border-top:1px solid #2c4555; } .pc-scope p,.pc-scope li { max-width:105ch; color:#baceDB; font-size:.875rem; line-height:1.6; }
@media(max-width:980px) { .pc-main-grid,.pc-secondary-grid { grid-template-columns:minmax(0,1fr); } .pc-resources { border-right:0; border-bottom:1px solid #2c4555; padding:0 0 1rem; } .pc-machine { max-width:370px; margin:0 auto; } }
@media(max-width:480px) { .pc-live { padding:.9rem; } .pc-gauges { gap:.5rem; } .pc-gauge-label { padding:.5rem; } .pc-gauge-label span { font-size:.875rem; } .pc-live-controls { width:100%; } .pc-section-head label { width:100%; } .pc-section-head select { min-width:0; flex:1; } }
@media(prefers-reduced-motion:reduce) { .pc-gauge-value { transition:none; } }
'''

HOST_TELEMETRY_JS = r'''
(() => {
  if (typeof localHudLaunch === 'undefined' || !document.getElementById('pc-live')) return;
  const el = id => document.getElementById(id);
  // Validate every reading. Only mutate visible leaves that actually changed.
  function display(id, value) {
    const item=el(id);
    if(item && item.textContent!==value)item.textContent=value;
  }
  function attribute(item,key,value) {
    if(item.getAttribute(key)!==value)item.setAttribute(key,value);
  }
  function list(id, values) {
    const item=el(id);
    if(item.children.length!==values.length) {
      item.replaceChildren(...values.map(value=>node('li',value)));
      return;
    }
    values.forEach((value,i)=>{
      if(item.children[i].textContent!==value)item.children[i].textContent=value;
    });
  }
  const workspace=el('workspace-live');
  const visible=()=>!document.hidden&&!(workspace&&workspace.hidden);
  function strip() {
    for(const [target,source] of [['ops-cpu','pc-suite-cpu'],['ops-memory','pc-suite-memory'],
                                  ['ops-pc-cpu','pc-system-cpu'],['ops-pc-memory','pc-system-memory']]) {
      if(!el(target))continue;
      const value=el(source).textContent;
      display(target,value);
      const meter=el(target+'-meter');
      if(meter) {
        const numeric=parseFloat(value);
        const fill=Number.isFinite(numeric)?Math.min(100,Math.max(0,numeric)):0;
        if(meter.value!==fill)meter.value=fill;
        attribute(meter,'aria-valuetext',value==='—'?'Unavailable':value);
      }
    }
  }
  const state = {paused:false, pending:false, payload:null, speedReading:null, selected:'', unit:'mbps', timer:null, controller:null, revision:0, failed:false};
  const number = value => typeof value === 'number' && Number.isFinite(value) && value >= 0;
  const metric = value => value === null || number(value);
  const text = value => typeof value === 'string' && value.length <= 512 && !/[\x00-\x1f\x7f]/.test(value);
  function timestamp(value) {
    const at=typeof value==='string' && value.length<=40 && /Z$/.test(value) ? Date.parse(value) : NaN;
    if(!Number.isFinite(at)) throw Error('Invalid observation time');
    return at;
  }
  const object = value => value && typeof value === 'object' && !Array.isArray(value);
  function checked(value) {
    if (!object(value) || value.schema !== 'megalodon-host-telemetry-v1' || !['ready','warming','partial','unavailable'].includes(value.status)
      || value.interval_seconds !== 2 || value.history_seconds !== 600
      || !object(value.system) || !object(value.suite) || !object(value.network) || !['ready','partial','unavailable'].includes(value.network.status)
      || !object(value.sockets) || !['ready','unavailable'].includes(value.sockets.status) || !object(value.coverage)
      || !Array.isArray(value.apps) || value.apps.length > 10 || !Array.isArray(value.network.interfaces) || value.network.interfaces.length > 64
      || !Array.isArray(value.history) || value.history.length > 300 || !Array.isArray(value.sockets.remote_peers) || value.sockets.remote_peers.length > 10
      || !Array.isArray(value.notes) || value.notes.length > 30 || !value.notes.every(text)) throw Error('Invalid local reading');
    const fields = (item, names) => names.every(name => metric(item[name]));
    const percent = v => metric(v) && (v === null || v <= 100);
    if (!fields(value.system,['cpu_percent','memory_total_bytes','memory_used_bytes','memory_percent'])
      || !fields(value.suite,['cpu_percent','rss_bytes','memory_percent','process_count'])
      || !percent(value.system.cpu_percent) || !percent(value.system.memory_percent) || !percent(value.suite.cpu_percent)) throw Error('Invalid resource reading');
    const interfaces = items => Array.isArray(items) && items.length <= 64 && new Set(items.map(item=>item?.name)).size === items.length
      && items.every(item=>object(item) && text(item.name) && fields(item,['rx_bps','tx_bps']));
    if (!interfaces(value.network.interfaces) || !value.network.interfaces.every(item=>fields(item,['rx_pps','tx_pps','rx_errors','tx_errors','rx_drops','tx_drops']))
      || !value.apps.every(item=>object(item) && text(item.id) && text(item.name) && text(item.io_status) && fields(item,['process_count','cpu_percent','rss_bytes','read_bps','write_bps']) && percent(item.cpu_percent))
      || !fields(value.sockets,['tcp','udp','established','listening','time_wait'])
      || !value.sockets.remote_peers.every(item=>object(item) && text(item.address) && number(item.connections))
      || !value.history.every(item=>object(item) && fields(item,['system_cpu_percent','suite_cpu_percent','suite_rss_bytes']) && interfaces(item.interfaces))) throw Error('Invalid local detail');
    const observed=value.observed_at===null ? null : timestamp(value.observed_at);
    let previous=-Infinity,peak=null,measured=0,gaps=0;
    const times=value.history.map(item=>{
      const at=timestamp(item.observed_at);
      if(at<=previous || (observed!==null && at>observed)) throw Error('Invalid observation order');
      if(previous!==-Infinity && at-previous>maxJoinMs)gaps++;
      if(number(item.suite_rss_bytes)){
        measured++;
        peak=Math.max(peak??0,item.suite_rss_bytes);
      }
      previous=at;
      return at;
    });
    // Share locale setup within a reading. Pick up time-zone changes on the next poll.
    const formatTime=new Intl.DateTimeFormat(undefined,{hour:'2-digit',minute:'2-digit',second:'2-digit'}).format;
    return {...value,observed,times,formatTime,peak,measured,gaps};
  }
  // Reuse locale setup across cells and refreshes. Keep the same display precision.
  const integer=new Intl.NumberFormat(undefined,{maximumFractionDigits:0});
  const decimal=new Intl.NumberFormat(undefined,{maximumFractionDigits:1});
  const speed=new Intl.NumberFormat(undefined,{minimumFractionDigits:2,maximumFractionDigits:2});
  const fmt = value => number(value) ? integer.format(value) : '—';
  const pct = value => number(value) ? decimal.format(value)+'%' : '—';
  function bytes(value, rate=false) {
    if (!number(value)) return '—';
    const units = ['B','KiB','MiB','GiB','TiB']; let index = 0;
    while (value >= 1024 && index < units.length-1) { value /= 1024; index++; }
    return (index?decimal:integer).format(value)+' '+units[index]+(rate?'/s':'');
  }
  function node(tag, content, className='') { const item=document.createElement(tag); item.textContent=content; if(className)item.className=className; return item; }
  function status(label, kind) { display('pc-status',label); attribute(el('pc-status'),'data-state',kind); }
  function gauge(id, value) { attribute(el(id),'stroke-dasharray',`${number(value)?Math.min(value,100):0} 100`); }
  function speeds(reading=null) {
    state.speedReading=reading;
    const rate=value=>number(value)?state.unit==='bytes'?bytes(value,true):speed.format(value*8/1000000)+' Mbps':'—';
    display('ops-download',rate(reading?.rx_bps));
    display('ops-upload',rate(reading?.tx_bps));
    display('ops-interface-label',reading?state.selected+(state.paused?' · paused snapshot':' · includes LAN'):'Interface unavailable');
  }
  let blankRow=null;
  function clearCurrent() {
    quality('Current counters unavailable. Check the observation time before comparing activity.',true);
    display('pc-memory-window','Memory comparison unavailable.');
    display('pc-memory-peak','Sampled peak unavailable.');
    lastApps=null;
    for(const id of ['top-cpu','top-ram','disk-coverage','suite-cpu','suite-memory','system-cpu','system-memory','rx','tx','tcp','udp','established','listening','time-wait']) display('pc-'+id,'—');
    gauge('pc-cpu-arc',null); gauge('pc-memory-arc',null);
    display('pc-suite-detail','Current resource readings unavailable.');
    display('pc-process-coverage','Current process coverage unavailable.');
    const table=el('pc-apps-body');
    if(table.children[0]!==blankRow) {
      const cell=node('td','Current app readings unavailable.');
      cell.setAttribute('colspan','6');
      blankRow=node('tr','');blankRow.append(cell);
      table.replaceChildren(blankRow);
    }
    list('pc-peers',['Current socket readings unavailable.']);
    display('pc-network-detail','Current interface readings unavailable.');strip();speeds();
  }
  const maxJoinMs=6000;
  function historySummary(target,times,readings) {
    const cpu=target===cpuTarget;
    const item=el(cpu?'pc-cpu-history':'pc-network-history');
    const a=cpu?'suite_cpu_percent':'rx_bps', b=cpu?'system_cpu_percent':'tx_bps';
    const total=times.length;
    let left=0,right=0,gaps=0,joined=false;
    for(let i=0;i<total;i++) {
      const hasA=number(readings[i]?.[a]), hasB=number(readings[i]?.[b]);
      if(hasA)left++;
      if(hasB)right++;
      if(!i)continue;
      if(times[i]-times[i-1]>maxJoinMs)gaps++;
      else if((hasA&&number(readings[i-1]?.[a]))||(hasB&&number(readings[i-1]?.[b])))joined=true;
    }
    let caption='No retained samples.';
    if(total) {
      caption='Retained samples · '+(cpu?'Suite ':'Download ')+left+'/'+total+
        (cpu?' · Whole PC ':' · Upload ')+right+'/'+total;
      if(gaps)caption+=' · '+gaps+(gaps===1?' gap':' gaps')+' over '+maxJoinMs/1000+' s';
      if(!joined)caption+=' · No adjacent readings to connect.';
    }
    if(item.textContent!==caption) {
      item.textContent=caption;
      item.dataset.warning=String(!joined||gaps>0||left<total||right<total);
    }
  }
  function emptyChart(message) { el('pc-network-chart').replaceChildren(node('p',message,'pc-empty')); }
  // Only the rendered SVG owns this key. Replacing it with a gap invalidates the key.
  const plotted=new WeakMap();
  function trend(target,{times,formatTime},readings,series,width,height,grid,max,label,scale) {
    const start=times[0], duration=Math.max(1,times.at(-1)-start);
    const from=formatTime(start), to=formatTime(times.at(-1));
    const description=label(from,to);
    const prior=target.children[1];
    const key=prior && plotted.get(prior);
    const a=series[0][0], b=series[1][0];
    if(key && key.description===description && key.times.length===times.length &&
      times.every((t,i)=>t===key.times[i] && readings[i]?.[a]===key.left[i] &&
        readings[i]?.[b]===key.right[i]))return;
    historySummary(target,times,readings);
    const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('viewBox',`0 0 ${width} ${height}`);
    svg.setAttribute('preserveAspectRatio','none');
    svg.setAttribute('role','img');
    svg.setAttribute('aria-label',description);
    function shape(tag,attrs) {
      const item=document.createElementNS('http://www.w3.org/2000/svg',tag);
      for(const [key,value] of Object.entries(attrs)) item.setAttribute(key,String(value));
      svg.append(item);
    }
    for(const y of grid) shape('line',{x1:5,y1:y,x2:width-5,y2:y,class:'pc-chart-grid'});
    let isolated=0;
    for(const [key,kind] of series) {
      let path='', previous=null;
      for(const [i,reading] of readings.entries()) {
        const value=reading?.[key];
        if(!number(value)){previous=null;continue;}
        const at=times[i], x=5+(at-start)/duration*(width-10);
        const y=grid[2]-Math.min(max,value)/max*(grid[2]-grid[0]);
        const connected=previous!==null && at-previous<=maxJoinMs;
        if(!connected && !(number(readings[i+1]?.[key]) && times[i+1]-at<=maxJoinMs)) {
          shape('circle',{cx:x,cy:y,r:3,class:'pc-chart-'+kind});
          isolated++;
        }
        path+=(connected?'L':'M')+x.toFixed(2)+' '+y.toFixed(2)+' ';
        previous=at;
      }
      if(path)shape('path',{d:path,class:'pc-chart-'+kind});
    }
    const axis=node('div','','pc-chart-axis');
    axis.append(node('span',from),node('span',to));
    const note=isolated?' · Dots are isolated readings; gaps stay blank.':'';
    plotted.set(svg,{description,times,left:readings.map(r=>r?.[a]),right:readings.map(r=>r?.[b])});
    target.replaceChildren(node('p',scale+note,'pc-chart-scale'),svg,axis);
  }
  function plot(payload) {
    let count=0, max=1;
    const readings=payload.history.map(sample=>{
      const row=sample.interfaces.find(item=>item.name===state.selected);
      if(number(row?.rx_bps)||number(row?.tx_bps)) {
        count++;
        max=Math.max(max,row.rx_bps??0,row.tx_bps??0);
      }
      return row;
    });
    if(count<2) {
      historySummary(el('pc-network-chart'),payload.times,readings);
      return emptyChart('Collecting rate observations. The trend appears after two measured intervals.');
    }
    const limit=bytes(max,true);
    trend(el('pc-network-chart'),payload,readings,[['rx_bps','rx'],['tx_bps','tx']],
      600,150,[20,80,140],max,
      (from,to)=>`${state.selected} receive and send rates in bytes per second, ${from} to ${to}. Scale 0 to ${limit}. Gaps indicate unavailable measurements.`,
      'Scale: 0–'+limit);
  }
  const cpuTarget=el('pc-cpu-chart');
  const details=cpuTarget.closest?.('details.ops-resource-detail');
  function cpuPlot(payload) {
    if(!payload || (details && !details.open))return;
    let count=0;
    for(const row of payload.history) {
      if(number(row.system_cpu_percent)||number(row.suite_cpu_percent)) count++;
      if(count===2)break;
    }
    if(count<2) {
      historySummary(cpuTarget,payload.times,payload.history);
      cpuTarget.replaceChildren(node('p','Collecting CPU observations. The trend appears after two measured intervals.','pc-empty'));
      return;
    }
    trend(cpuTarget,payload,payload.history,[['system_cpu_percent','tx'],['suite_cpu_percent','rx']],
      360,100,[15,50,85],100,
      (from,to)=>`CPU use from ${from} to ${to}. Cyan: MEGALODON and companions. Dashed amber: whole PC. Scale 0 to 100 percent of whole-PC capacity. Gaps are unavailable.`,
      'Scale: 0–100% of PC capacity');
  }
  details?.addEventListener('toggle',()=>cpuPlot(state.payload));
  function quality(message,warning) {
    const item=el('pc-quality');
    display('pc-quality',message);
    if(item.dataset.warning!==String(warning))item.dataset.warning=String(warning);
  }
  function interfaces(payload, historyOnly=false) {
    const options=payload.network.interfaces;
    if(!options.some(item=>item.name===state.selected)) state.selected=(options.find(item=>item.name!=='lo')||options[0])?.name||'';
    const select=el('pc-interface');
    const names=options.map(item=>item.name).join('\n');
    if(select.dataset.interfaces!==names) { select.replaceChildren(...options.map(item=>{const option=node('option',item.name);option.value=item.name;return option;})); select.dataset.interfaces=names; }
    if(select.value!==state.selected)select.value=state.selected;
    if(select.disabled!==!options.length)select.disabled=!options.length;
    if(historyOnly){plot(payload);return;}
    const current=options.find(item=>item.name===state.selected);
    display('pc-rx',bytes(current?.rx_bps,true));display('pc-tx',bytes(current?.tx_bps,true));
    display('pc-network-detail',current?`${state.selected} · ${fmt(current.rx_pps)} receive / ${fmt(current.tx_pps)} send packets/s · since the previous observation: ${fmt(current.rx_errors)} receive / ${fmt(current.tx_errors)} send errors; ${fmt(current.rx_drops)} receive / ${fmt(current.tx_drops)} send drops.`:'No interface readings available.');
    const issues=[];
    if(payload.coverage.processes!=='complete')issues.push('Some processes may be missing.');
    if(payload.sockets.status!=='ready')issues.push('Socket totals unavailable.');
    const counters=[current?.rx_drops,current?.tx_drops];
    if(counters.some(v=>number(v)&&v>0))issues.push('Interface drops recorded. Check the selected adapter below.');
    if(!counters.every(number))issues.push('Drop counts incomplete.');
    if(payload.network.status!=='ready')issues.push('Network coverage limited.');
    if(!state.paused)quality(issues.join(' ') || 'No drops reported on the selected adapter this interval. Sensor health must be checked separately.',issues.length>0);
    speeds(current);plot(payload);
  }
  // Retain only the current bounded table. Never reuse a row after clearCurrent.
  let lastApps=null, processHint='';
  const appFields=['id','name','process_count','cpu_percent','rss_bytes','read_bps','write_bps','io_status'];
  function renderApps(apps) {
    const table=el('pc-apps-body');
    const unchanged=apps.map((app,i)=>lastApps?.[i] &&
      appFields.every(key=>app[key]===lastApps[i][key]));
    if(lastApps?.length===apps.length && unchanged.every(Boolean))return;
    const active=apps.filter(app=>app.process_count>0);
    const groups=active.filter(app=>app.process_count>1);
    processHint=groups.length?' Multiple processes: '+groups.map(app=>app.name+' × '+fmt(app.process_count)).join(', ')+'. Check launchers and service roles before assuming a duplicate.':'';
    function largest(key,format) {
      const measured=active.filter(app=>number(app[key]));
      if(!measured.length)return '—';
      const peak=Math.max(...measured.map(app=>app[key]));
      const tied=measured.filter(app=>app[key]===peak);
      return format(peak)+' · '+(tied.length===1?tied[0].name:fmt(tied.length)+' apps tied');
    }
    display('pc-top-cpu',largest('cpu_percent',pct));
    display('pc-top-ram',largest('rss_bytes',value=>bytes(value)));
    const disk=active.filter(app=>app.io_status==='ready' && number(app.read_bps) && number(app.write_bps));
    display('pc-disk-coverage',active.length?fmt(disk.length)+' of '+fmt(active.length):'—');
    const rows=apps.map((app,i)=>{
      if(unchanged[i])return table.children[i];
      const row=node('tr',''), name=node('th',app.name);
      name.setAttribute('scope','row');
      row.append(name,...[fmt(app.process_count),pct(app.cpu_percent),bytes(app.rss_bytes),
        bytes(app.read_bps,true),bytes(app.write_bps,true)].map(value=>node('td',value)));
      return row;
    });
    if(!rows.length) {
      const row=node('tr',''),cell=node('td','No recognized app processes observed.');
      cell.setAttribute('colspan','6'); row.append(cell); rows.push(row);
    }
    if(apps.length && lastApps?.length===apps.length){
      rows.forEach((row,i)=>{if(!unchanged[i])table.replaceChild(row,table.children[i]);});
    } else table.replaceChildren(...rows);
    lastApps=apps;
  }
  function render(payload) {
    display('pc-suite-cpu',pct(payload.suite.cpu_percent));display('pc-suite-memory',pct(payload.suite.memory_percent));
    gauge('pc-cpu-arc',payload.suite.cpu_percent);gauge('pc-memory-arc',payload.suite.memory_percent);
    display('pc-suite-detail',`${bytes(payload.suite.rss_bytes)} resident memory · ${fmt(payload.suite.process_count)} recognized processes`);
    display('pc-system-cpu',pct(payload.system.cpu_percent));display('pc-system-memory',`${pct(payload.system.memory_percent)} · ${bytes(payload.system.memory_used_bytes)} / ${bytes(payload.system.memory_total_bytes)}`);
    // Compare measured endpoints only. Never interpolate gaps or infer a leak.
    const first=payload.history[0]?.suite_rss_bytes,last=payload.history.at(-1)?.suite_rss_bytes;
    const span=payload.times.at(-1)-payload.times[0];
    display('pc-memory-window',span>0&&span<=600000&&number(first)&&number(last)
      ? `Recorded resident memory over ${decimal.format(span/1000)} s · ${bytes(first)} → ${bytes(last)}. Process membership may change.`
      : 'Two measured memory endpoints within ten minutes are needed.');
    display('pc-memory-peak',payload.measured
      ? `Sampled peak ${bytes(payload.peak)} · ${payload.measured}/${payload.times.length} retained readings with memory · gaps over 6 s: ${payload.gaps}`
      : 'Sampled peak unavailable.');
    renderApps(payload.apps);
    display('pc-process-coverage',(payload.coverage.processes==='complete'?'Visible process counters read.':'Partial process visibility; inaccessible or changing processes may be missing.')+' A dash means unavailable. Disk counters are not network traffic.'+processHint);
    for(const [id,key] of [['tcp','tcp'],['udp','udp'],['established','established'],['listening','listening'],['time-wait','time_wait']]) display('pc-'+id,fmt(payload.sockets[key]));
    list('pc-peers',payload.sockets.remote_peers.length
      ?payload.sockets.remote_peers.map(peer=>`${peer.address} · ${fmt(peer.connections)} connections`)
      :[payload.sockets.status==='ready'?'No remote peer addresses observed.':'Remote peer addresses unavailable.']);
    list('pc-notes',payload.notes);
    interfaces(payload);cpuPlot(payload);strip();
  }
  function freshness(payload) {
    if(state.failed || payload.status==='unavailable') {status('Unavailable','unavailable');clearCurrent();display('pc-freshness','Local readings are unavailable. Any trend is retained history; retrying automatically.');return;}
    const age=payload.observed===null?Infinity:Date.now()-payload.observed;
    if (age>10000 || age< -5000) { status('Stale','stale'); clearCurrent(); display('pc-freshness','Latest observation is outside the live window. Any trend is retained history.'); return; }
    const warming=payload.status==='warming';
    status(warming?'Warming up':payload.status==='ready'?'Live':'Partial readings',warming?'waiting':payload.status==='ready'?'live':'waiting');
    display('pc-freshness',`Observed ${payload.formatTime(payload.observed)} · refreshes every 2 seconds · trend holds up to 10 minutes${warming?' · rate measurements need another sample':''}.`);
    return true;
  }
  function schedule() { clearTimeout(state.timer); if(!state.paused && visible())state.timer=setTimeout(refresh,2000); }
  async function readBounded(response) {
    if(Number(response.headers?.get('content-length'))>2097152)throw Error('Reading too large');
    if(response.body?.getReader) {const reader=response.body.getReader(), decoder=new TextDecoder();let size=0,body='';
      try {while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>2097152)throw Error('Reading too large');body+=decoder.decode(value,{stream:true});}body+=decoder.decode();return JSON.parse(body);}
      finally {await reader.cancel().catch(()=>{});}
    }
    const body=await response.text(); if(new TextEncoder().encode(body).byteLength>2097152)throw Error('Reading too large');return JSON.parse(body);
  }
  async function refresh() {
    if(state.paused || !visible() || state.pending)return;
    state.pending=true;const revision=state.revision;state.controller=new AbortController();const timeout=setTimeout(()=>state.controller?.abort(),5000);
    try {
      const response=await fetch('/api/host-telemetry',{cache:'no-store',headers:{'X-Megalodon-Check':'1'},signal:state.controller.signal});
      if(!response.ok)throw Error('Local reading unavailable');
      const payload=checked(await readBounded(response));
      if(revision!==state.revision || state.paused || !visible())return;
      state.failed=false;state.payload=payload;
      // Keep the history selectable without publishing stale counters first.
      if(freshness(payload))render(payload);
      else {list('pc-notes',payload.notes);interfaces(payload,true);cpuPlot(payload);}
    } catch(_) {
      if(revision!==state.revision || state.paused || !visible())return;
      state.failed=true;status('Unavailable','unavailable');clearCurrent();el('pc-freshness').textContent='Local readings could not refresh. Any trend is retained history; retrying automatically.';
      if(!state.payload)emptyChart('The local resource collector is unavailable. The HUD must run with local tool inspection enabled.');
    } finally { clearTimeout(timeout);state.pending=false;state.controller=null;schedule(); }
  }
  el('pc-pause').addEventListener('click',()=>{
    state.paused=!state.paused;state.revision++;clearTimeout(state.timer);state.controller?.abort();
    el('pc-pause').textContent=state.paused?'Resume live view':'Pause live view';el('pc-pause').setAttribute('aria-pressed',String(state.paused));
    if(state.paused){quality('Paused snapshot. Resume to check current counters.',true);if(el('ops-interface-label'))el('ops-interface-label').textContent=state.selected+' · paused snapshot';status('Paused','paused');el('pc-freshness').textContent='View paused. Displayed values are retained observations; collection continues locally.';}
    else {status('Connecting','waiting');clearCurrent();refresh();}
  });
  el('pc-interface').addEventListener('change',()=>{
    state.selected=el('pc-interface').value;
    if(!state.payload)return;
    // A paused view may still have history after clearCurrent removed the counters.
    if(state.paused && !state.speedReading){plot(state.payload);return;}
    interfaces(state.payload,!state.paused && !freshness(state.payload));
  });
  el('ops-speed-unit')?.addEventListener('change',()=>{
    state.unit=el('ops-speed-unit').value==='bytes'?'bytes':'mbps';
    if(!state.speedReading)return;
    speeds(state.speedReading);
    if(!state.paused)freshness(state.payload);
  });
  const syncVisibility=()=>{
    state.revision++;clearTimeout(state.timer);state.controller?.abort();
    if(!visible()) {status(state.paused?'Paused':'Hidden tab','paused');el('pc-freshness').textContent='Refresh suspended while this tab is hidden. Displayed values are retained observations.';}
    else if(!state.paused) {status('Connecting','waiting');clearCurrent();refresh();}
  };
  document.addEventListener('visibilitychange',syncVisibility);
  if(typeof MutationObserver!=='undefined'&&workspace)new MutationObserver(syncVisibility).observe(workspace,{attributes:true,attributeFilter:['hidden']});
  refresh();
})();
'''
