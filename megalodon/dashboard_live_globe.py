"""Single live connection reader, monitoring controls and stored history visibility."""

LIVE_GLOBE_HTML = r'''
<section id="live-globe" class="live-globe" aria-labelledby="live-globe-title">
  <header class="live-globe-head"><div><h3 id="live-globe-title" tabindex="-1">Monitoring &amp; coverage</h3></div><span id="live-globe-status" class="live-globe-badge">Checking local capture</span></header>
  <div class="live-monitor-controls"><button id="live-background-start" type="button" disabled>Enable background monitoring</button><button id="live-background-stop" type="button" disabled>Stop monitoring</button><button id="live-interface-change" type="button">Choose interface</button><span id="live-interface-name">Reading saved interface…</span></div>
  <p id="live-background-status" class="live-globe-note" role="status" aria-live="polite">Checking saved monitoring settings…</p><p id="live-action-status" class="live-action-status" role="status" aria-live="polite" aria-atomic="true"></p><button id="live-action-retry" type="button" hidden>Retry local controls</button>
  <details class="live-globe-readout"><summary>Session &amp; location · <span id="live-active-count">—</span> recent connections</summary><p id="live-coverage" class="live-globe-note">Coverage is being checked.</p><h4>Approximate internet exit</h4><p id="live-anchor">Location not loaded.</p><p id="live-precision" class="live-globe-note">IP location describes a network exit, not an exact PC position.</p><button id="live-geography-refresh" type="button" disabled aria-describedby="live-geography-destinations">Update location data</button><button id="live-geography-disable" type="button" disabled aria-describedby="live-geography-destinations">Disable automatic location updates</button><p id="live-geography-opt-in" class="live-globe-note">Checking location-update setting…</p><p id="live-geography-destinations" class="live-globe-note">Downloads the DB-IP database from download.db-ip.com and checks your public internet address with api64.ipify.org. No captured peer addresses are uploaded.</p><p id="live-geography-status" class="live-globe-note">Checking the local location database…</p><p class="live-globe-note">IP location: <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">DB-IP City Lite</a></p><time id="live-globe-updated" class="live-globe-note">No live snapshot yet.</time><button id="live-globe-retry" type="button" hidden>Retry live connection check</button></details>
  <details class="live-connection-detail"><summary>Connection details <span id="live-connection-count"></span></summary><p class="live-globe-note">Counts accumulate while a connection remains in this bounded live view. TCP and UDP describe transport. A service hint comes from a requested TLS server name. It cannot confirm which app ran.</p><div id="live-connection-table" class="live-connection-table" role="region" aria-label="Recent observed connections" tabindex="0"><table><thead><tr><th scope="col">Endpoints</th><th scope="col">Transport</th><th scope="col">A → B</th><th scope="col">B → A</th><th scope="col">Last packet</th></tr></thead><tbody id="live-connection-rows"><tr><td colspan="5">Waiting for a live snapshot.</td></tr></tbody></table></div></details>
  <details class="live-location-detail"><summary>Location accuracy, animation and coverage</summary><p>Locations come from the local DB-IP City Lite database. Your internet-exit anchor uses your public internet address; a VPN, carrier gateway or proxy can place it away from this PC. Unknown precision is shown as unknown. Location setup downloads the public database from download.db-ip.com and discovers your public internet address through api64.ipify.org. Enabling location setup allows periodic refresh while background monitoring is on. No captured peer address is sent to either service.</p><p>Locations group connections between this PC’s exit and a mapped peer. Paths show recent exchanges, not physical routes. Mint dots move out, violet dots move in. A fading ring marks recent incoming traffic, not a threat. One dot is not one packet. Stopped or stale snapshots do not animate.</p><p>In Globe view, drag or use arrow keys to turn. Choose Follow activity to frame recent exchanges or World rotation to tour the globe. Links shows locations on both sides of Earth.</p><p>Up to 512 connections are tracked in bounded memory and up to 128 are returned. Counts cover this cache; they do not represent every connection on the PC. Older connections may be evicted. Recent means packet evidence within 15 seconds while capture runs; it does not mean an operating-system established socket. Rows can remain for 60 seconds after paths disappear. Background monitoring saves your choice and renews bounded capture sessions while the local HUD runs; brief gaps between sessions may occur. Stopping disables automatic resumption.</p><p id="live-location-source" class="live-globe-note"></p></details>
</section>
'''

LIVE_GLOBE_CSS = r'''
.live-globe { margin:1.6rem 0; padding:1.25rem; background:#081923; color:#e7f1f6; border:1px solid #3b6673; border-top:3px solid #86e9e3; border-radius:8px; min-width:0; }
.live-globe h3 { font-size:clamp(1.5rem,2.3vw,2rem); letter-spacing:-.035em; margin:.3rem 0 .5rem; } .live-globe h4 { font-size:1rem; margin:1.4rem 0 .4rem; }
.live-globe .eyebrow { font-size:.875rem; color:#83ded9; } .live-globe p { color:#c4d6df; line-height:1.6; margin:.45rem 0; }
.live-globe-head { display:flex; justify-content:space-between; align-items:flex-start; gap:1rem; flex-wrap:wrap; } .live-globe-head p { max-width:70ch; }
.live-globe-badge { border:1px solid #67828f; color:#d5e5ed; padding:.4rem .65rem; font-size:.875rem; line-height:1.6; border-radius:3px; } .live-globe-badge[data-state="live"] { color:#a9f0dd; border-color:#548a7c; } .live-globe-badge[data-state="stale"],.live-globe-badge[data-state="unavailable"] { color:#f0cf8d; border-color:#8f794a; }
.live-monitor-controls { display:flex; flex-wrap:wrap; align-items:center; gap:.65rem; margin:1rem 0 .5rem; } .live-monitor-controls > span { font-size:.875rem; color:#b7cdd9; }
.live-globe button { font:inherit; min-height:44px; padding:.6rem .8rem; border:1px solid #668591; border-radius:4px; color:#e6f4f7; background:#142f3d; cursor:pointer; } .live-globe #live-background-start { background:#8ae9e2; color:#0a222b; font-weight:700; border-color:#8ae9e2; } .live-globe button:hover { filter:brightness(1.15); } .live-globe button:disabled { opacity:.5; cursor:default; filter:none; }
.live-globe :is(button,a,summary,[tabindex]):focus-visible { outline:3px solid #ecd093; outline-offset:3px; } .live-globe a { color:#a8eaf1; }
.live-globe .live-globe-note { font-size:.875rem; line-height:1.6; color:#b8ceda; } .live-action-status { min-height:0; color:#f0cf8d; }
.live-globe-readout time { display:block; margin:.75rem 0; } .live-globe summary,.live-globe-history > summary { min-height:44px; cursor:pointer; padding:.75rem 0; line-height:1.6; font-weight:600; } .live-globe details { border-top:1px solid #2d4c5c; margin-top:.8rem; }
.live-connection-table { width:100%; max-width:100%; overflow:auto; } .live-connection-table table { border-collapse:collapse; width:100%; font-size:.875rem; } .live-connection-table th,.live-connection-table td { border-bottom:1px solid #294653; text-align:left; padding:.7rem .6rem; font-variant-numeric:tabular-nums; } .live-connection-table td:first-child { min-width:17rem; overflow-wrap:anywhere; } .live-connection-table td span { display:block; margin:.15rem 0; color:#bdd1dd; } .live-connection-table td:not(:first-child) { white-space:nowrap; }
.live-globe-history { margin:1rem 0; border-top:1px solid #3b596a; } .live-globe-history > summary { font-size:1rem; color:#c9e0e8; } .live-globe-history .room-globe-entry { margin-top:.5rem; }
@media(max-width:480px) { .live-globe { padding:.9rem; } .live-monitor-controls button { flex:1 1 12rem; } }
'''

LIVE_GLOBE_JS = r'''
const LiveGlobeMath = (()=>{
  const rad=Math.PI/180, dot=(a,b)=>a[0]*b[0]+a[1]*b[1]+a[2]*b[2],scale=(a,n)=>a.map(v=>v*n),add=(a,b)=>a.map((v,i)=>v+b[i]),norm=a=>{const n=Math.hypot(...a);return n?scale(a,1/n):[0,0,0];};
  const vector=(lat,lon)=>[Math.cos(lat*rad)*Math.cos(lon*rad),Math.cos(lat*rad)*Math.sin(lon*rad),Math.sin(lat*rad)];
  const fresh=(payload,now)=>!!payload&&now>=Date.parse(payload.generated_at)-2000&&now-Date.parse(payload.generated_at)<=8000;
  const recent=(direction,now)=>direction.packets>0&&direction.last_seen!==null&&now>=Date.parse(direction.last_seen)-2000&&now-Date.parse(direction.last_seen)<=15000;
  function directions(flow,payload,now){if(!fresh(payload,now)||payload.capture.state!=='running'||!flow.active||flow.state==='closed')return [];return ['a_to_b','b_to_a'].filter(key=>recent(flow[key],now));}
  function framing(points){
    const vectors=points.map(p=>vector(p.latitude,p.longitude)),sum=vectors.reduce((a,b)=>add(a,b),[0,0,0]);
    const center=Math.hypot(...sum)>1e-7?norm(sum):vectors[0]||vector(20,-30),spread=Math.max(0,...vectors.map(v=>Math.acos(Math.max(-1,Math.min(1,dot(v,center))))));
    return {latitude:Math.asin(Math.max(-1,Math.min(1,center[2])))/rad,longitude:Math.atan2(center[1],center[0])/rad,spread,zoom:Math.max(.84,Math.min(1,.99-.12*spread/(Math.PI/2)))};
  }
  function scenes(payload,now){
    if(!fresh(payload,now)||payload.capture.state!=='running')return [];
    const flows=payload.connections.filter(flow=>flow.a.local!==flow.b.local&&flow.a.location&&flow.b.location&&directions(flow,payload,now).length),points=new Map(),pairs=new Map(),key=p=>`${p.latitude},${p.longitude}`;
    for(const flow of flows){const a=flow.a.location,b=flow.b.location;points.set(key(a),a);points.set(key(b),b);pairs.set([key(a),key(b)].sort().join('|'),[a,b]);}
    if(!points.size)return [];const all=framing([...points.values()]);if(all.spread<Math.PI*.42)return [{key:'all',...all}];
    // Opposite endpoints cannot be visible together on a sphere. Tour each end
    // instead of choosing an unstable average near antipodes or the date line.
    const result=new Map();for(const [,pair]of [...pairs].sort(([a],[b])=>a.localeCompare(b))){const frame=framing(pair),sets=frame.spread<Math.PI*.42?[pair]:pair.map(p=>[p]);for(const subset of sets){const focus=framing(subset),region=`${Math.round(focus.latitude/20)}:${Math.round(focus.longitude/25)}`;if(!result.has(region))result.set(region,{key:region,...focus});}}
    return [...result.values()];
  }
  return {fresh,directions,scenes};
})();
(() => {
  const el=id=>document.getElementById(id);if(typeof localHudLaunch==='undefined'||!el('live-globe'))return;
  const history=el('live-globe-history'),workspace=el('workspace-live');
  const operationsHistory=el('operations-history');
  const historyWorkspace=history?.closest?.('[role="tabpanel"]') || workspace;
  const historyVisible=()=>!!history&&history.open&&(!operationsHistory||operationsHistory.open)&&!document.hidden&&!historyWorkspace.hidden;
  // Guard only the local composition. Original stored-history functions and Site assets stay intact.
  if(typeof refreshGlobeHour==='function'){const original=refreshGlobeHour;refreshGlobeHour=function(force=false){if(historyVisible())return original(force);};}
  if(typeof startGlobeHour==='function')startGlobeHour=function(){if(!historyVisible()||globeState.hour.started)return;const hour=globeState.hour;hour.started=true;const generation=hour.generation=(hour.generation||0)+1;const tick=async()=>{if(hour.generation!==generation)return;if(!historyVisible()){hour.started=false;return;}if(!state.paused)await refreshGlobeHour();if(historyVisible()&&hour.started&&hour.generation===generation)hour.timer=window.setTimeout(tick,Math.max(2,state.config.refresh_seconds)*1000);};tick();};
  // A tick still awaiting its read when History closes and reopens belongs to
  // the old loop; its generation no longer matches, so it never reschedules.
  if(typeof refreshGlobeLocations==='function'){const original=refreshGlobeLocations;refreshGlobeLocations=function(model){if(historyVisible())return original(model);};}
  if(typeof startGlobeSpin==='function'){const original=startGlobeSpin;startGlobeSpin=function(view){if(historyVisible())return original(view);};}
  if(typeof renderGlobeView==='function'){const original=renderGlobeView;renderGlobeView=function(){if(historyVisible())return original();};}
  if(typeof drawGlobe==='function'){const original=drawGlobe;drawGlobe=function(view){if(historyVisible())return original(view);};}
  function historySync(){if(historyVisible()){if(typeof initializeGlobe==='function'&&typeof globeState!=='undefined'){startGlobeHour();renderGlobeView();}}else{if(typeof stopGlobeSpin==='function')stopGlobeSpin();if(typeof stopGlobeFocusTimer==='function')stopGlobeFocusTimer();if(typeof globeState!=='undefined'){if(globeState.frame!==null)window.cancelAnimationFrame(globeState.frame);globeState.frame=null;if(globeState.hour.timer!==null)window.clearTimeout(globeState.hour.timer);globeState.hour.timer=null;globeState.hour.started=false;globeState.hour.generation=(globeState.hour.generation||0)+1;}}}
  function revealHistory(){if(history&&window.location&&/^#(?:activity-globe|traffic-volume|live-globe-history)/.test(window.location.hash)){history.open=true;historySync();}}
  if(typeof MutationObserver!=='undefined'&&historyWorkspace!==workspace)new MutationObserver(historySync).observe(historyWorkspace,{attributes:true,attributeFilter:['hidden']});
  if(history)history.addEventListener('toggle',historySync);if(operationsHistory)operationsHistory.addEventListener('toggle',historySync);if(typeof window.addEventListener==='function')window.addEventListener('hashchange',revealHistory);revealHistory();
  const view={payload:null,valid:false,pending:false,poll:null,expiry:null,controller:null,visible:typeof IntersectionObserver==='undefined'};
  const object=v=>v&&typeof v==='object'&&!Array.isArray(v),text=(v,max=512)=>typeof v==='string'&&v.length<=max&&!/[\x00-\x1f\x7f]/.test(v),count=v=>Number.isSafeInteger(v)&&v>=0,stamp=v=>typeof v==='string'&&v.length<=40&&/Z$/.test(v)&&Number.isFinite(Date.parse(v)),optionalStamp=v=>v===null||stamp(v);
  function location(v){return v===null||(object(v)&&Number.isFinite(v.latitude)&&Math.abs(v.latitude)<=90&&Number.isFinite(v.longitude)&&Math.abs(v.longitude)<=180&&text(v.label)&&text(v.country,100)&&text(v.source,100)&&v.approximate===true&&(v.accuracy_radius_km===null||(Number.isFinite(v.accuracy_radius_km)&&v.accuracy_radius_km>=0)));}
  const endpoint=e=>object(e)&&text(e.ip,64)&&typeof e.local==='boolean'&&e.location_role===(e.local?'local_exit_anchor':'observed_network_endpoint')&&(e.port===null||(Number.isInteger(e.port)&&e.port>=0&&e.port<=65535))&&location(e.location);
  const direction=d=>object(d)&&count(d.packets)&&count(d.bytes)&&optionalStamp(d.last_seen);
  function checked(v){if(!object(v)||v.schema!=='megalodon-live-connections-v1'||!(v.recording_mode===undefined||['packet_metadata','connection_summaries'].includes(v.recording_mode))||!stamp(v.generated_at)||!object(v.capture)||!['idle','starting','running','stopped','failed'].includes(v.capture.state)||!text(v.capture.interface,64)||!text(v.capture.message)||!['accepted','received','skipped'].every(k=>count(v.capture[k]))||!optionalStamp(v.capture.started_at)||!optionalStamp(v.capture.finished_at)
    ||!object(v.background)||typeof v.background.enabled!=='boolean'||!['stopped','starting','running','waiting','failed'].includes(v.background.state)||!text(v.background.message)||!count(v.background.session_count)
    ||!object(v.geography)||!['ready','missing','unavailable','updating'].includes(v.geography.status)||v.geography.source!=='DB-IP City Lite'||!text(v.geography.message)||!location(v.geography.anchor)||!optionalStamp(v.geography.anchor_checked_at)||!(v.geography.build_date===null||text(v.geography.build_date,40))||!optionalStamp(v.geography.updated_at)||v.geography.attribution_url!=='https://db-ip.com'
    ||!object(v.totals)||!['active','returned','unmapped','packets','bytes'].every(k=>count(v.totals[k]))||typeof v.totals.truncated!=='boolean'||!(v.totals.evicted===undefined||count(v.totals.evicted))||!object(v.limits)||v.limits.idle_seconds!==15||v.limits.retention_seconds!==60||v.limits.max_connections!==128||!(v.limits.tracked_connections===undefined||v.limits.tracked_connections===512)||!Array.isArray(v.connections)||v.connections.length>128
    ||!v.connections.every(c=>object(c)&&typeof c.id==='string'&&/^[a-f0-9]{1,128}$/.test(c.id)&&['TCP','UDP','ICMP','ICMPV6','SCTP','OTHER'].includes(c.protocol)&&endpoint(c.a)&&endpoint(c.b)&&direction(c.a_to_b)&&direction(c.b_to_a)&&stamp(c.first_seen)&&stamp(c.last_seen)&&typeof c.active==='boolean'&&['recent','closing','closed'].includes(c.state)))throw Error('Invalid live connection snapshot');return v;}
  // Share this one polling loop between the single map and monitoring details.
  const overview=typeof horizonDesk!=='undefined'?horizonDesk:null;
  let overviewVisible=false;
  const visible=()=>!document.hidden&&!workspace.hidden&&(view.visible||overviewVisible)&&!el('live-globe').hidden;
  function presentOverview(){
    if(!overview||!overviewVisible)return;
    const p=view.payload,now=Date.now();
    overview.showMap(p,current(),f=>LiveGlobeMath.directions(f,p,now),current()?LiveGlobeMath.scenes(p,now):[]);
  }
  const current=()=>view.valid&&LiveGlobeMath.fresh(view.payload,Date.now());
  const utc=v=>v?new Date(v).toISOString().replace('T',' ').replace('.000Z',' UTC'):'Unavailable';
  function status(){const p=view.payload,live=current(),isFlow=p?.recording_mode==='connection_summaries',observed=live&&p.connections.some(flow=>LiveGlobeMath.directions(flow,p,Date.now()).length>0);el('live-active-count').textContent=live?String(p.totals.active):'—';if(p){el('live-connection-count').textContent=`· ${p.connections.length}${live?'':' retained'}`;if(!live){el('live-coverage').textContent='Current connection coverage unavailable. Connection rows and locations below are retained from the last successful snapshot.';el('live-background-status').textContent='Monitoring status unavailable; the last received setting is unverified.';}}let label=!view.valid?'Connection check unavailable':!live?'Stale · traffic motion stopped':p.capture.state==='running'?(p.capture.accepted===0?(isFlow?'Sensors running · awaiting flow summaries':'Capture running · awaiting packets'):observed?(isFlow?'Sensor-reported exchange':'Live packet observations'):'Capture running · no recent connections'):p.capture.state==='starting'?'Starting capture':'Reference view · capture '+p.capture.state;
    if(!visible())label='View paused while hidden';if(el('live-globe-status').textContent!==label)el('live-globe-status').textContent=label;el('live-globe-status').dataset.state=!view.valid?'unavailable':!live?'stale':p.capture.state==='running'&&observed?'live':'reference';
  }
  function render(){
    const p=view.payload;if(!p)return;
    el('live-coverage').textContent=`${p.totals.packets} ${p.recording_mode==='connection_summaries'?'sensor-reported packets':'packets'} / ${p.totals.bytes} bytes ${p.recording_mode==='connection_summaries'?'reported by connection-summary updates in this session':'observed in this capture session'}. ${p.totals.returned} connection rows retained for up to 60 seconds.${p.totals.evicted===undefined?'':' Cache evictions: '+p.totals.evicted+'.'}${p.totals.truncated?' Partial coverage: return cap or memory eviction.':''}`;
    el('live-background-status').textContent=`Background monitoring ${p.background.enabled?'enabled':'off'} · ${p.background.message}`;
    const anchor=p.geography.anchor;el('live-anchor').textContent=anchor?anchor.label+(anchor.country?' · '+anchor.country:''):'Internet-exit location unavailable';el('live-precision').textContent=anchor?`Approximate IP location · ${anchor.accuracy_radius_km===null?'accuracy radius unknown':anchor.accuracy_radius_km+' km reported accuracy radius'}. This is a network exit, not an exact PC position.`:'Unknown locations remain unmapped; packet collection can continue.';
    el('live-geography-refresh').textContent=p.geography.status==='missing'?'Set up IP locations':p.geography.status==='unavailable'?'Retry location setup':p.geography.status==='updating'?'Updating locations…':'Update location data';el('live-geography-status').textContent=p.geography.message;el('live-location-source').textContent=`DB-IP City Lite build: ${p.geography.build_date||'unknown'} · Database updated: ${utc(p.geography.updated_at)} · Internet exit checked: ${utc(p.geography.anchor_checked_at)}.`;el('live-globe-updated').textContent='Snapshot '+utc(p.generated_at);el('live-connection-count').textContent='· '+p.connections.length;
    const rows=p.connections.map(c=>{const row=document.createElement('tr');const endpoints=document.createElement('td');for(const [name,e] of [['A',c.a],['B',c.b]]){const line=document.createElement('span'),where=e.location_role==='local_exit_anchor'?(e.location?'Internet exit anchor · '+e.location.label+' (shared routing reference; not this address)':'Internet exit anchor unavailable'):(e.location?e.location.label+' (approximate; '+(e.location.accuracy_radius_km===null?'precision unknown':e.location.accuracy_radius_km+' km reported radius')+')':'unmapped');line.textContent=`${name}: ${e.local?'This PC · ':''}${e.ip}${e.port===null?'':':'+e.port} · ${where}`;endpoints.append(line);}
      const hint=typeof horizonService==='function'?horizonService(c,p):null;
      if(hint){
        const service=document.createElement('strong');
        service.textContent='TLS hint · '+hint;endpoints.append(service);
      }
      row.append(endpoints);for(const value of [c.protocol,`${c.a_to_b.packets} packets / ${c.a_to_b.bytes} B`,`${c.b_to_a.packets} packets / ${c.b_to_a.bytes} B`,utc(c.last_seen)]){const cell=document.createElement('td');cell.textContent=value;row.append(cell);}return row;});if(!rows.length){const row=document.createElement('tr'),cell=document.createElement('td');cell.setAttribute('colspan','5');cell.textContent='No recent connections returned. The globe remains a geographic reference.';row.append(cell);rows.push(row);}el('live-connection-rows').replaceChildren(...rows);
    status();
  }
  // Expire stale values even with reduced motion, a slow request, or a paused map.
  function expire(){
    window.clearTimeout(view.expiry);
    if(visible()&&current()){
      const now=Date.now(),p=view.payload;
      let until=Date.parse(p.generated_at)+8001;
      for(const flow of p.connections){
        for(const key of LiveGlobeMath.directions(flow,p,now)){
          until=Math.min(until,Date.parse(flow[key].last_seen)+15001);
        }
      }
      view.expiry=window.setTimeout(()=>{status();presentOverview();expire();},Math.max(1,until-now));
    }
  }
  function cancelPoll(){if(view.poll!==null)window.clearTimeout(view.poll);view.poll=null;}
  function schedule(){cancelPoll();if(visible())view.poll=window.setTimeout(read,2000);}
  async function responseBody(response){if(Number(response.headers.get('content-length'))>262144)throw Error('Live response too large');if(response.body&&response.body.getReader){const reader=response.body.getReader(),parts=[];let size=0;try{while(true){const part=await reader.read();if(part.done)break;size+=part.value.byteLength;if(size>262144)throw Error('Live response too large');parts.push(part.value);}}catch(error){await reader.cancel();throw error;}const bytes=new Uint8Array(size);let offset=0;for(const part of parts){bytes.set(part,offset);offset+=part.byteLength;}return JSON.parse(new TextDecoder().decode(bytes));}const text=await response.text();if(new TextEncoder().encode(text).length>262144)throw Error('Live response too large');return JSON.parse(text);}
  async function read(){if(view.pending||!visible())return;cancelPoll();view.pending=true;const controller=new AbortController();view.controller=controller;const timer=window.setTimeout(()=>controller.abort(),8000);try{const response=await fetch('/api/live-connections',{method:'GET',credentials:'same-origin',cache:'no-store',headers:{'X-Megalodon-Check':'1'},signal:controller.signal});if(!response.ok)throw Error('Live read failed');view.payload=checked(await responseBody(response));view.valid=true;el('live-globe-retry').hidden=true;render();}catch(_){view.valid=false;el('live-globe-retry').hidden=false;if(!view.payload){el('live-coverage').textContent='Connection coverage could not be loaded. Retry the live connection check.';el('live-background-status').textContent='Monitoring status unavailable; this view cannot confirm whether capture is running.';el('live-geography-status').textContent='Location data status unavailable.';}status();}finally{window.clearTimeout(timer);view.pending=false;view.controller=null;schedule();expire();if(visible())presentOverview();}}
  function sync(){
    if(overview)overview.setAway(!overviewVisible||!visible());
    historySync();cancelPoll();expire();status();
    if(visible()){presentOverview();read();}
    else if(view.controller)view.controller.abort();
  }
  el('live-globe-retry').addEventListener('click',read);
  document.addEventListener('visibilitychange',sync);
  if(typeof MutationObserver!=='undefined')new MutationObserver(sync).observe(workspace,{attributes:true,attributeFilter:['hidden']});
  if(typeof IntersectionObserver!=='undefined'){
    const seen=new Map();
    const observer=new IntersectionObserver(entries=>{
      const before=visible(),oldOverview=overviewVisible;
      for(const entry of entries)seen.set(entry.target||el('live-globe'),entry.isIntersecting);
      view.visible=!!seen.get(el('live-globe'));
      overviewVisible=!!overview&&!!seen.get(el('horizon'));
      if(before!==visible()){sync();return;}
      if(overview&&oldOverview!==overviewVisible){
        overview.setAway(!overviewVisible||!visible());if(overviewVisible)presentOverview();
      }
    },{root:el('workspace-content'),rootMargin:'80px'});
    observer.observe(el('live-globe'));
    if(overview)observer.observe(el('horizon'));
  }else overviewVisible=!!overview;
  if(typeof window.megalodonSupportConfiguration==='object')window.megalodonSupportConfiguration.refresh();
  el('live-interface-change').addEventListener('click',()=>{if(window.megalodonSupportConfiguration)window.megalodonSupportConfiguration.open();});
  sync();
})();
'''


def compose_live_globe(html: str, history_html: str) -> str:
    """Keep the full original history markup under one local disclosure."""
    html = html.replace('  <section class="room-globe-entry"', LIVE_GLOBE_HTML + '\n<details class="live-globe-history" id="live-globe-history"><summary>History · stored activity and time sweep</summary>\n  <section class="room-globe-entry"', 1)
    return html.replace(history_html, history_html + '\n</details>', 1)
