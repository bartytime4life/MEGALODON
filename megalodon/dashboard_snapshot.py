"""Shared aggregate schema validator and explicit local export controls."""

SNAPSHOT_VALIDATOR_JS = r'''
/* Aggregate snapshots are local, unverified self-reports, never live telemetry. */
const snapshotLabels = {
  protocols:['TCP','UDP','ICMP','ICMPV6','DNS','HTTP','TLS','OTHER'],
  sources:['JSONL import','Scapy'], severities:['LOW','MEDIUM','HIGH','CRITICAL'],
  detectors:__RULE_IDS__, lanes:['Normal · no linked finding','Review · LOW / MEDIUM','Danger · HIGH / CRITICAL']
};
// Earlier exports used shorter detector lists in their own order; label each by length.
const snapshotLegacyDetectors={3:__CORE_IDS__,8:__PRE_DECOY_IDS__,9:__PRE_DNS_IDS__,11:__PRE_TLS_IDS__,12:__PRE_LAN_IDS__,14:__PRE_IPV6_IDS__,16:__PRE_DNS_BYPASS_IDS__,17:__PRE_SLOW_SCAN_IDS__,18:__PRE_OAST_IDS__,19:__PRE_WALK_IDS__,21:__PRE_DNS_VOLUME_IDS__,22:__PRE_LATERAL_IDS__,23:__PRE_DIRECT_IP_IDS__,24:__PRE_LOOKALIKE_IDS__,25:__PRE_SLOW_BRUTE_IDS__,26:__PRE_SHARED_IDS__};
function snapshotDetectorLabels(length){return snapshotLegacyDetectors[length]||snapshotLabels.detectors;}
function validateHudSnapshot(text, now=Date.now()) {
  if(typeof text!=='string'||new TextEncoder().encode(text).byteLength>16384)throw new Error('Choose a HUD summary smaller than 16 KiB.');
  let data; try {
    // Inspect JSON tokens before parsing so duplicate keys cannot hide another claim.
    const stack = [];
    for (let index = 0; index < text.length; index += 1) {
      const token = text[index];
      if (token === "{") stack.push(new Set());
      else if (token === "[") stack.push(null);
      else if (token === "}" || token === "]") stack.pop();
      else if (token === '"') {
        const start = index;
        index += 1;
        while (index < text.length && text[index] !== '"') { if (text[index] === "\\") index += 1; index += 1; }
        let following = index + 1;
        while (/\s/.test(text[following] || "x")) following += 1;
        if (text[following] === ":") {
          const keys = stack[stack.length - 1];
          const key = JSON.parse(text.slice(start, index + 1));
          if (!(keys instanceof Set) || keys.has(key)) throw new Error("duplicate key");
          keys.add(key);
        }
      }
      if (stack.length > 4) throw new Error("excessive nesting");
    }
    data = JSON.parse(text);
  } catch { throw new Error("Choose valid JSON without duplicate keys or excessive nesting."); }

  const keys=['schema','generated_at','start','end','events','findings','reported_bytes','lanes','timeline','protocols','sources','severities','detectors','limited','quality'];
  if(!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).length!==keys.length||!keys.every(k=>Object.hasOwn(data,k))||data.schema!=='megalodon-hud-snapshot-v1')throw new Error('Unsupported HUD snapshot. Export using megalodon.hud_snapshot.');
  const count=(n,max)=>Number.isInteger(n)&&n>=0&&n<=max;
  const timestamp=value=>{
    if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(value))return NaN;
    const stamp=Date.parse(value); if(!Number.isFinite(stamp))return NaN;
    return new Date(stamp).toISOString().slice(0,19)===value.slice(0,19)?stamp:NaN;
  };
  const generated=timestamp(data.generated_at),start=timestamp(data.start),end=timestamp(data.end);
  if(![generated,start,end].every(Number.isFinite)||generated>now+60000||start>end||end>generated+60000)throw new Error('Invalid or future snapshot time.');
  if(!count(data.events,500)||data.events<1||!count(data.findings,200)||typeof data.reported_bytes!=='string'||!/^(0|[1-9][0-9]{0,21})$/.test(data.reported_bytes)||BigInt(data.reported_bytes)>BigInt(data.events)*9223372036854775807n||typeof data.limited!=='boolean'||!['unknown','degraded'].includes(data.quality))throw new Error('Invalid snapshot counts or quality.');
  for(const [key,length,total] of [['lanes',3,data.events],['timeline',12,data.events],['protocols',8,data.events],['sources',2,data.events],['severities',4,data.findings],['detectors',snapshotLabels.detectors.length,data.findings]]){
    // Earlier exports carry fewer detector counts: 3 (core only) or 8 (before DECOY_TOUCH).
    const legacy=key==='detectors'&&Array.isArray(data[key])&&Object.hasOwn(snapshotLegacyDetectors,data[key].length);
    if(!Array.isArray(data[key])||(data[key].length!==length&&!legacy)||!data[key].every(v=>count(v,total))||data[key].reduce((a,b)=>a+b,0)!==total)throw new Error('Inconsistent snapshot totals.');
  }
  if(data.lanes[1]>data.severities[0]+data.severities[1]||data.lanes[2]>data.severities[2]+data.severities[3]||data.findings>0&&data.lanes[1]+data.lanes[2]===0)throw new Error('Inconsistent traffic lanes.');
  return data;
}
if(typeof module!=='undefined')module.exports={validateHudSnapshot,snapshotLabels,snapshotDetectorLabels};
'''
import json as _json
from .rule_catalog import ALL_RULE_IDS as _RULE_IDS
# The 8-count export predates DECOY_TOUCH and every rule after IOC_MATCH.
_PRE_DECOY_IDS = [rule for rule in _RULE_IDS[:9] if rule != 'DECOY_TOUCH']
# Rules after the first nine were appended, so a 9-count export is a prefix.
for _marker, _ids in (('__RULE_IDS__', list(_RULE_IDS)), ('__CORE_IDS__', list(_RULE_IDS[:3])),
                      ('__PRE_DECOY_IDS__', _PRE_DECOY_IDS), ('__PRE_DNS_IDS__', list(_RULE_IDS[:9])),
                      ('__PRE_TLS_IDS__', list(_RULE_IDS[:11])), ('__PRE_LAN_IDS__', list(_RULE_IDS[:12])),
                      ('__PRE_IPV6_IDS__', list(_RULE_IDS[:14])),
                      ('__PRE_DNS_BYPASS_IDS__', list(_RULE_IDS[:16])),
                      ('__PRE_SLOW_SCAN_IDS__', list(_RULE_IDS[:17])),
                      ('__PRE_OAST_IDS__', list(_RULE_IDS[:18])),
                      ('__PRE_WALK_IDS__', list(_RULE_IDS[:19])),
                      ('__PRE_DNS_VOLUME_IDS__', list(_RULE_IDS[:21])),
                      ('__PRE_LATERAL_IDS__', list(_RULE_IDS[:22])),
                      ('__PRE_DIRECT_IP_IDS__', list(_RULE_IDS[:23])),
                      ('__PRE_LOOKALIKE_IDS__', list(_RULE_IDS[:24])),
                      ('__PRE_SLOW_BRUTE_IDS__', list(_RULE_IDS[:25])),
                      ('__PRE_SHARED_IDS__', list(_RULE_IDS[:26]))):
    SNAPSHOT_VALIDATOR_JS = SNAPSHOT_VALIDATOR_JS.replace(_marker, _json.dumps(_ids).replace('"', "'"))

SNAPSHOT_HOSTED_JS = r'''
if(typeof document!=='undefined'){
  const el=id=>document.getElementById(id);let generation=0;
  function chart(id,labels,values,unit='records'){
    const root=el(id);root.replaceChildren();
    if(!values){const p=document.createElement('p');p.className='snapshot-empty';p.textContent='Import a saved summary to display this chart.';root.append(p);return;}
    const peak=Math.max(1,...values);
    labels.forEach((label,i)=>{const row=document.createElement('div');row.className='snapshot-row';const name=document.createElement('span');name.textContent=label;const count=document.createElement('b');count.textContent=String(values[i]);const bar=document.createElement('meter');bar.min=0;bar.max=peak;bar.value=values[i];bar.setAttribute('aria-label',`${label}: ${values[i]} ${unit}; chart maximum ${peak}`);row.append(name,count,bar);root.append(row);});
  }
  function render(data){
    el('snapshot-events').textContent=data?String(data.events):'—';el('snapshot-findings').textContent=data?String(data.findings):'—';
    el('snapshot-bytes').textContent=data?data.reported_bytes:'—';el('snapshot-sources').textContent=data?String(data.sources.filter(n=>n>0).length):'—';
    el('snapshot-range').textContent=data?`${data.start} → ${data.end} · ${data.limited?'limited candidate window':'bounded returned set'} · quality ${data.quality}`:'No summary loaded. Charts show only imported, qualified metadata.';
    for(const name of ['protocols','sources','severities','detectors','lanes'])chart('snapshot-'+name+'-chart',name==='detectors'&&data?snapshotDetectorLabels(data.detectors.length):snapshotLabels[name],data?.[name],['severities','detectors'].includes(name)?'findings':'records');
    const timeline=el('snapshot-timeline');timeline.replaceChildren();
    if(data){const peak=Math.max(1,...data.timeline);data.timeline.forEach((value,index)=>{const column=document.createElement('div');const bar=document.createElement('span');bar.style.height=`${value/peak*120}px`;const label=document.createElement('small');label.textContent=String(index+1);column.setAttribute('aria-label',`Interval ${index+1}: ${value} records`);column.title=`Interval ${index+1}: ${value} records`;const count=document.createElement('b');count.textContent=String(value);column.append(count,bar,label);timeline.append(column);});}
    else timeline.textContent='No saved time series loaded.';
    el('snapshot-clear').disabled=!data;
  }
  el('snapshot-file').addEventListener('change',async event=>{const current=++generation,file=event.target.files?.[0];event.target.value='';if(!file)return;
    try{if(file.size>16384)throw new Error('Choose a summary smaller than 16 KiB.');const buffer=await file.arrayBuffer();if(buffer.byteLength>16384)throw new Error('Summary is too large.');const data=validateHudSnapshot(new TextDecoder('utf-8',{fatal:true}).decode(buffer));if(current!==generation)return;render(data);el('snapshot-status').textContent=`Saved snapshot · exported ${data.generated_at}. Not live. Self-reported source authenticity is unverified.`;}
    catch(error){if(current===generation)el('snapshot-status').textContent=`Import rejected. ${error.message} Previous summary preserved.`;}
  });
  el('snapshot-clear').addEventListener('click',()=>{generation++;render(null);el('snapshot-status').textContent='Summary cleared from this page. No upload was performed.';});
  render(null);
}
'''

SNAPSHOT_LOCAL_HTML = r'''
<section class="telemetry-coverage" aria-labelledby="hud-export-title">
  <h3 id="hud-export-title" tabindex="-1">Address-free hosted summary</h3>
  <p>Optional compatibility export of the newest bounded metadata window, independent of the report dates. Contains no addresses, ports, or raw records. Nothing is uploaded.</p>
  <button type="button" id="hud-export-download">Download hosted summary JSON</button>
  <p id="hud-export-status" role="status" aria-live="polite">For the hosted reference console only. Use Save report above for your visual report.</p>
</section>
'''

SNAPSHOT_LOCAL_JS = r'''
const hudExportState = {busy:false};
async function downloadHudExport() {
  if(hudExportState.busy)return;
  hudExportState.busy=true;byId('hud-export-download').disabled=true;
  byId('hud-export-status').textContent='Preparing the newest address-free summary…';
  let url;
  try {
    // Preserve duplicate keys for the snapshot validator to reject.
    const summary=validateHudSnapshot(await requestBoundedText('/api/hud-snapshot',16384));
    url=URL.createObjectURL(new Blob([JSON.stringify(summary,null,2)+'\n'],{type:'application/json'}));
    const anchor=document.createElement('a');anchor.href=url;anchor.download='megalodon-hud-summary.json';anchor.click();
    byId('hud-export-status').textContent=`Summary downloaded: ${summary.events} records and ${summary.findings} findings from ${summary.start} to ${summary.end}. No upload was performed.`;
  } catch(_) {byId('hud-export-status').textContent='Summary unavailable. Qualified metadata may be missing; no empty summary was invented.';}
  finally {hudExportState.busy=false;byId('hud-export-download').disabled=false;if(url)setTimeout(()=>URL.revokeObjectURL(url),1000);}
}
byId('hud-export-download').addEventListener('click',downloadHudExport);
'''

TELEMETRY_CONNECTIONS_JS = r'''
function renderTelemetryConnections() {
  const traffic=typeof roomState==='undefined'?null:roomState.snapshot;
  const paused=typeof state!=='undefined'&&state.paused;
  const hidden=typeof document!=='undefined'&&document.hidden;
  const failed=typeof roomState!=='undefined'&&roomState.failed;
  const has=Boolean(traffic&&traffic.events.length);
  const fresh=traffic&&Date.now()-Date.parse(traffic.generated_at)<=300000;
  byId('telemetry-traffic-state').textContent=failed?'Refresh failed':!has?'No qualified records':!fresh?'Stale stored view':paused||hidden?'Refresh paused':'Stored metadata available';
  byId('telemetry-traffic-time').textContent=traffic?`Snapshot: ${traffic.generated_at} · sensor health unknown`:'No accepted traffic snapshot';
  const hb=typeof heartbeatState==='undefined'?null:heartbeatState;
  byId('telemetry-tools-state').textContent=!hb?.report?'No observation':heartbeatStale()?'Stale tool observation':'Tool presence observed';
  byId('telemetry-tools-time').textContent=hb?.report?`Checked: ${hb.report.checked_at} · not sensor health`:'Waiting for the local heartbeat';
  byId('telemetry-management-state').textContent=hb?.catalogFailed?'Status unavailable':hb?.catalog?hb.job?`Job: ${hb.job.state}`:'No active job':'Not checked';
  byId('telemetry-management-time').textContent=hb?.catalogFailed?'Tool observations remain independent':hb?.managementEnabled?'Management enabled for this launch':'Observation mode; management disabled';
}
'''

# Kept for compatibility tests and historical hosted-export consumers.
SNAPSHOT_LOCAL_JS += TELEMETRY_CONNECTIONS_JS
