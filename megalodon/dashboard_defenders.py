"""Explicit defender checks. No timer, startup call or connection to the approval board."""

DEFENDERS_HTML = """
<div id="defenders" aria-labelledby="defender-title" role="group">
  <div class="df-head"><strong id="defender-title">Defense review</strong><span>Read only · Rules first</span></div>
  <p>Check saved evidence, or practice with a fictional incident. Neither check starts a sensor or calls AI.</p>
  <div class="setup-check-actions">
    <button type="button" id="df-check" class="setup-primary" aria-controls="df-review">Check my defenses</button>
    <button type="button" id="df-run" aria-controls="df-practice">Run a practice incident</button>
  </div>
  <div id="df-status" role="status"></div>
  <div id="df-practice" hidden></div>
  <div id="df-review" hidden></div>
</div>
"""

DEFENDERS_CSS = """
#defenders { margin:14px 0 20px; padding:16px; border:1px solid #375574; border-radius:14px;
  background:#0d1d30; color:#dce8f6; line-height:1.5; overflow-wrap:anywhere; font-size:.9rem }
#defenders .df-head { display:flex; justify-content:space-between; flex-wrap:wrap; gap:5px }
#defenders .df-head span,#defenders a { color:#88ebd5 }
#defenders p { color:#c0d3e6; margin:6px 0 }
#defenders :is(a,button,summary):focus-visible { outline:3px solid #ffe599; outline-offset:3px }
#defenders :is(button,summary,a) { min-height:44px; cursor:pointer }
#defenders a { display:inline-flex; align-items:center; text-decoration:underline }
#defenders .df-card { border-top:1px solid #344c67; padding-top:12px; margin-top:12px }
#defenders .df-alert { color:#ffd198 }
#defenders details { padding:6px 0 }
#defenders summary { padding:10px 0; color:#9ed8ff }
#defenders li { margin:4px 0 }
#defenders #df-practice:not([hidden]) { padding:12px; margin:12px 0; border-left:4px solid #f1b261; background:#182a40 }
@media(max-width:560px){#defenders { padding:12px } #defenders button { width:100%; white-space:normal }}
"""

DEFENDERS_JS = r"""
(function(){
  const check=byId('df-check'), run=byId('df-run'), status=byId('df-status');
  if(!check||!run)return;
  const p=(s)=>textNode('p',s), stamp=s=>s||'unknown';
  const card=(title,alert=false)=>{
    const node=textNode('div','','df-card');
    node.append(textNode('strong',title,alert?'df-alert':''));
    return node;
  };
  function link(label,hash){
    const a=textNode('a',label);a.href=hash;return a;
  }
  function practice(v){
    if(v?.schema!=='megalodon-defender-practice-v1'||v.synthetic!==true||v.status!=='passed'||
       v.action_status!=='not_attempted'||v.model_calls!==0||v.restarted!==true||v.incident_count!==1||
       v.duplicate_count!==1||v.evidence_count!==1||v.rule!=='CANARY_MODIFIED'||v.severity!=='CRITICAL'||
       v.urgency!=='act_now'||v.evidence_id!=='practice:canary:1'||!/^[a-f0-9]{12}$/.test(v.incident_id)||
       ![v.observed_at,v.gap_start,v.gap_end].every(hudReviewStamp)||v.gap_start!==v.observed_at||
       Date.parse(v.gap_end)-Date.parse(v.gap_start)!==1200000||
       ![v.reason,v.benign,v.next_step,v.gap_reason,v.fallback].every(s=>hudReviewText(s,500)))throw Error();
    const box=textNode('div');
    box.append(textNode('strong','Practice only · CRITICAL · Check now','df-alert'),
      p(v.reason+' '+v.benign),p('Next check · '+v.next_step),
      p('Gap · '+v.gap_start+' to '+v.gap_end+'. '+v.gap_reason),
      p(v.fallback+' 0 model calls. No action taken.'),
      p('After restart · 1 incident · 1 original finding · 1 duplicate ignored.'));
    const evidence=textNode('details');
    evidence.append(textNode('summary','View synthetic evidence'),p(v.observed_at+' · '+v.rule),
      p(v.evidence_id+' · Incident '+v.incident_id+' · '+v.action_status));
    box.append(evidence);return box;
  }
  function review(v){
    if(v?.schema!=='megalodon-defenders-v1'||!hudReviewStamp(v.checked)||
        !['observed','failed','unavailable'].includes(v.status))throw Error();
    const body=textNode('div'), c=v.coverage, e=v.window;
    const coverage=card('Coverage · '+(v.status==='observed'?'Saved evidence':'Unknown'));
    const label={pending:'Interrupted ledger write. Review is unconfirmed.',unreadable:'Review state unreadable or too large.',
      unavailable:'Managed review needs an ordinary Linux HUD with local evidence.',missing:'No response pass recorded.',
      available:'Response history available.'}[v.review];
    if(!label||!!e!==(v.status==='observed'))throw Error();
    coverage.append(p(label+' Snapshot · '+v.checked));
    if(v.status==='failed')coverage.append(p('Evidence read failed. Retry after checking storage. Coverage unknown.'));
    if(c){
      const health=c.clock_conflict?'Clock conflict':c.running===null?'Missing pass history':
        !c.running?'Stale review':c.gap_count?'Review resumed after a gap':'Recent pass';
      coverage.append(p(health+' · Last pass '+stamp(c.last_pass)+' · '+(c.last_pass?c.unread:'unknown')+' unread sources · '+(c.deferred??'unknown')+' deferred.'));
      for(const gap of c.gaps)coverage.append(p('No pass · '+gap.from+' to '+gap.to));
      if(c.gap_count>c.gaps.length)coverage.append(p('Earlier gaps omitted · '+(c.gap_count-c.gaps.length)));
      if(c.sources.length){
        const d=textNode('details');d.append(textNode('summary','Source coverage history'));
        for(const s of c.sources)d.append(p(s.name+' · Last coverage span ends '+stamp(s.last)+(s.since?' · Unread since '+s.since:'')));
        coverage.append(d);
      }
    }
    if(state.lastSuccessfulRefresh && state.summary){
      coverage.append(p('Dashboard · '+state.summary.detections+' observed findings as of '+state.lastSuccessfulRefresh.toISOString()+
        (state.lastRefreshFailed?' · Stale after a failed refresh':state.paused?' · Refresh paused':' · Selected store only')));
    }
    if(e){
      if(e.segments.length>2||e.findings.length>100)throw Error();
      if(!e.segments.length)coverage.append(p('No managed packet segment in view. Reporting unknown.'));
      for(const s of e.segments){
        const loss=s.dropped||s.skipped?'Session loss reported · dropped '+(s.dropped??'unknown')+' · skipped '+(s.skipped??'unknown'):
          s.dropped===null?'Drop count unknown':'No drops reported';
        const warning={identity_conflict:'Ambiguous segment identity',clock:'Conflicting or missing segment clock',
          interrupted:'Interrupted segment excluded',outside_window:'Outside the 24-hour reader window',incomplete:'Recovered records only'}[s.gap];
        if(warning)coverage.append(p('Gap · '+warning+'. Full coverage unknown.'));
        coverage.append(p('Packet records · '+stamp(s.start)+' to '+stamp(s.end)+' · '+s.phase+' · '+loss+
          (s.read?' · Sealed segment read':'')+(s.limited?' · Newest 50 findings shown':'')));
      }
      if(e.older_segments)coverage.append(p(e.older_segments+' older segments outside this check.'));
    }
    coverage.append(p('A heartbeat or timer cannot prove complete coverage.'),link('Review sensor evidence','#telemetry-coverage-title'));
    const incident=card('Incident review'), guardian=card('Guardian · Fixed advice');
    const f=e?.findings, a=e?.advice;
    if(f){
      const count=s=>f.filter(x=>x.status===s).length;
      incident.append(p('Observed '+f.length+' · Awaiting review '+count('awaiting')+' · Reviewed '+count('reviewed')+
        ' · Unconfirmed '+count('unconfirmed')+' · Suppressed '+count('suppressed')+' · Linked incidents '+e.incidents));
      if(!f.length&&e.segments.length&&e.segments.every(s=>s.phase!=='interrupted'))incident.append(p('Quiet detection window. Traffic outside it remains unknown.'));
      const waiting=f.filter(r=>r.status==='awaiting'&&r.age_seconds!==null);
      if(waiting.length)incident.append(p('Oldest waiting observation · '+Math.max(...waiting.map(r=>r.age_seconds))+' seconds ago. This includes any import delay.'));
      if(f.some(r=>r.age_seconds===null))incident.append(p('Conflicting or missing event times. Delay unknown for these rows.'));
      if(count('awaiting'))incident.append(p('Open segments wait for sealing. Recheck after the next reader pass.'));
      if(f.length){
        const details=textNode('details'),list=textNode('ol');
        details.append(textNode('summary','Trace findings and incident IDs'),list);
        for(const row of f){
          if(!/^[a-f0-9]{32}:[1-9][0-9]{0,18}$/.test(row.reference)||!['reviewed','awaiting','unconfirmed','suppressed'].includes(row.status)
             ||(row.status==='reviewed'&&(!/^[a-f0-9]{12}$/.test(row.incident)||!e.segments.some(s=>s.read===true&&s.phase==='sealed'&&row.reference.startsWith(s.segment+':')))))throw Error();
          list.append(textNode('li',row.severity+' · '+row.rule+' · '+stamp(row.observed)+' · '+row.status+
            (row.incident?' · Incident '+row.incident:'')+' · '+row.reference+
            (row.age_seconds===null?' · Clock conflict or unknown time':' · Age '+row.age_seconds+' s')));
        }
        incident.append(details);
      }
    }else incident.append(p('No verified incident count. Use stored findings for the current dashboard source.'));
    incident.append(link('Open stored findings','#detections-title'));
    if(a){
      const row=f.find(r=>r.reference===a.reference&&r.status!=='suppressed');
      if(!row||![a.reason,a.alternative,a.step].every(s=>hudReviewText(s,1000)))throw Error();
      guardian.append(p(row.severity+' · '+row.rule+' · '+row.status+' · '+stamp(row.observed)),
        p(a.reason),p(a.alternative),p('Next check · '+a.step),p('Evidence · '+a.reference));
    }else guardian.append(p('No eligible finding in this check. Advice is available on demand.'));
    guardian.append(p('No action requested or taken by this check. Prior actions require their own receipts. General AI stays UNBOUND.'));
    const patch=card('Patch review · Manual');
    const maintenance=byId('maint-log');
    if(maintenance&&!maintenance.hidden&&byId('maint-count')?.textContent){
      patch.append(p('Current session filter · '+byId('maint-count').textContent));
    }
    patch.append(p('Fix unconfirmed. Match the supplier notice to the installed product and build. Verify again with a fresh version after any update.'),
      link('Compare saved supplier notices','#workspace-intel'));
    const resource=card('Resource health · '+(byId('pc-status')?.textContent||'Unknown'));
    const metric=id=>byId(id)?.textContent||'unknown';
    resource.append(p('Last display · CPU '+metric('pc-suite-cpu')+' · Memory '+metric('pc-suite-memory')+
      ' · Apps reporting disk rates '+metric('pc-disk-coverage')),
      p('Pending writes '+(e?.pending??'unknown')+' · Write failures '+(e?.failures??'unknown')+
        ' · Check time '+(v.duration_ms===undefined?'unknown':v.duration_ms+' ms')),
      p(metric('pc-freshness')),link('View cost by component','#pc-live-title'));
    if(a)body.append(guardian);
    body.append(coverage,incident);
    if(!a)body.append(guardian);
    body.append(patch,resource,
      p('Snapshot only. Check again to retry. Unreported successes, failures, backlog, service activation and freshness remain unknown.'));
    return body;
  }
  async function request(simulated){
    const out=byId(simulated?'df-practice':'df-review');
    if(check.getAttribute('aria-disabled')==='true'||run.getAttribute('aria-disabled')==='true')return;
    for(const control of [check,run])control.setAttribute('aria-disabled','true');
    out.setAttribute('aria-busy','true');
    status.textContent=simulated?'Running fictional incident…':'Reading saved evidence…';
    try{
      const payload=await requestBoundedJSON(simulated?'/api/defenders/practice':'/api/defenders',65536,{'headers':{'X-Megalodon-Check':'1'}});
      if(payload?.status==='busy'){status.textContent='Another check is running. Retry shortly.';out.hidden=true;return;}
      out.replaceChildren(simulated?practice(payload):review(payload));out.hidden=false;
      status.textContent=simulated?'Practice passed · Fictional evidence only.':'Snapshot as of '+payload.checked+' · Recheck for changes.';
    }catch(_){
      out.hidden=true;out.replaceChildren();
      status.textContent=simulated?'Practice could not be verified. Try again.':'Check failed. Coverage unknown. Try again.';
    }finally{for(const control of [check,run])control.removeAttribute('aria-disabled');out.removeAttribute('aria-busy');}
  }
  check.addEventListener('click',()=>request(false));
  run.addEventListener('click',()=>request(true));
})();
"""
