"""Findings workbench panel: the scheduled host checks, as `megalodon report` sees them.

Beacon rhythms, persistence, logins, clock, TPM and every other kept check result reach the HUD here, read
from GET /api/host-checks (megalodon.host_checks_view). Read-only: commands are shown as text to copy, and
nothing in this panel runs, accepts or changes anything.
"""
import json

from .attack_stage import STAGES
from .host_checks_view import (CLOCK_QUALITIES, EXPOSURE_SOURCES, FIX_OUTCOMES, MAX_CHECKS, MAX_EXPOSURE, MAX_FINDINGS, MAX_FIXES, MAX_INCIDENTS,
                               MAX_MISSING, MAX_REASONS, MAX_STAGE_TEXT, RANK, SCHEMA, STATUSES, VERDICTS, WEAKNESS)

HOST_CHECKS_HTML = r'''
<section id="fw-host-checks" class="fw-host-checks" aria-labelledby="fw-host-checks-title">
 <header><div><p class="eyebrow">THIS PC / SCHEDULED CHECKS</p><h3 id="fw-host-checks-title" tabindex="-1">Host checks</h3></div><span id="fw-host-checks-state" class="fw-host-checks-state" data-verdict="pending" role="status">Reading</span></header>
 <p class="fw-meta">The latest result of each scheduled check on this PC: steady call-home rhythms, things set to start by themselves, logins, clock, boot measurements and more. Read-only. A finding is a reason to look, not proof of an intrusion.</p>
 <div id="fw-host-checks-body" aria-live="polite"><p>Host check results have not been read yet.</p></div>
</section>
'''

HOST_CHECKS_CSS = r'''
#fw-host-checks { border:1px solid #28424e; border-left:3px solid #9aedde; border-radius:8px; padding:14px 16px; margin:0 0 18px; min-width:0; overflow-wrap:anywhere; }
#fw-host-checks > header { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap; margin-bottom:6px; }
#fw-host-checks .fw-host-checks-state { font-size:.8rem; font-weight:700; padding:.35rem .6rem; border:1px solid #647888; border-radius:4px; color:#cfdae3; }
#fw-host-checks .fw-host-checks-state[data-verdict="act"] { border-color:#b0544a; color:#ffb3a7; }
#fw-host-checks .fw-host-checks-state[data-verdict="review"],#fw-host-checks .fw-host-checks-state[data-verdict="gaps"] { border-color:#90743f; color:#f2ce8b; }
#fw-host-checks .fw-host-checks-state[data-verdict="clear"] { border-color:#427c71; color:#a6f4d7; }
#fw-host-checks-body > p { margin:.5rem 0; }
#fw-host-checks details { border-top:1px solid #28424e; padding:.4rem 0; }
#fw-host-checks summary { cursor:pointer; min-height:44px; line-height:1.6; padding:.5rem 0; }
#fw-host-checks summary:focus-visible,#fw-host-checks h3:focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; }
#fw-host-checks [data-status="findings"] > summary { color:#f2ce8b; font-weight:650; }
#fw-host-checks [data-worst="CRITICAL"] > summary,#fw-host-checks [data-worst="HIGH"] > summary { color:#ffb3a7; }
#fw-host-checks [data-status="error"] > summary { color:#ffb3a7; }
#fw-host-checks ul { list-style:none; margin:.3rem 0; padding:0; }
#fw-host-checks li { margin:.6rem 0; line-height:1.6; }
#fw-host-checks li strong { display:block; }
#fw-host-checks code { display:inline-block; white-space:normal; overflow-wrap:anywhere; font-size:.82rem; padding:.1rem .35rem; border:1px solid #3d5965; border-radius:4px; }
#fw-host-checks .fw-host-checks-incidents { border-top:1px solid #28424e; padding:.4rem 0; }
#fw-host-checks .fw-host-checks-incidents h4 { margin:.5rem 0; }
#fw-host-checks .fw-host-checks-weak { border-left:3px solid #b0544a; padding-left:.6rem; color:#ffb3a7; }
#fw-host-checks .fw-host-checks-fixes li { border-left:3px solid #647888; padding-left:.6rem; }
#fw-host-checks .fw-host-checks-fixes li[data-outcome="still_present"] { border-left-color:#b0544a; }
#fw-host-checks .fw-host-checks-fixes li[data-outcome="fixed"] { border-left-color:#427c71; }
#fw-host-checks .fw-host-checks-clock { color:#f2ce8b; }
#fw-host-checks .fw-host-checks-exposure { border-top:1px solid #28424e; padding:.4rem 0; }
#fw-host-checks .fw-host-checks-exposure h4 { margin:.5rem 0; }
#fw-host-checks .fw-host-checks-exposure li { border-left:3px solid #647888; padding-left:.6rem; }
#fw-host-checks .fw-host-checks-exposure li[data-severity="CRITICAL"],#fw-host-checks .fw-host-checks-exposure li[data-severity="HIGH"] { border-left-color:#b0544a; }
#fw-host-checks .fw-host-checks-exposure li[data-targeted="true"] { border-left-color:#f2ce8b; }
#fw-host-checks .fw-host-checks-quiet > summary { color:#b0c5cf; font-weight:400; }
'''

HOST_CHECKS_JS = r'''
function hostChecksPending(p) {
  return !!p&&typeof p==='object'&&!Array.isArray(p)&&Object.keys(p).sort().join()==='action_authority,schema,state'
    &&p.schema===__SCHEMA__&&['pending','unavailable'].includes(p.state)&&p.action_authority==='none';
}
function validHostChecks(p) {
  const text=(s,max)=>typeof s==='string'&&s.length>0&&s.length<=max&&!/[\x00-\x1f\x7f\u2028\u2029]/.test(s);
  const maybe=(s,max)=>s===null||text(s,max);
  const stamp=hudReviewStamp, count=hudReviewCount, keys=hudReviewKeys;
  const rank=__RANK__,statuses=__STATUSES__,verdicts=__VERDICTS__,clocks=__CLOCKS__;
  const clock=q=>q===null||clocks.includes(q);
  const levels=o=>keys(o,rank)&&rank.every(k=>count(o[k]));
  const finding=f=>keys(f,['rule_id','severity','where','detail','meaning','command','repeats','recorded_at','clock_quality'])
    &&typeof f.rule_id==='string'&&/^[A-Za-z0-9_.:-]{1,80}$/.test(f.rule_id)&&rank.includes(f.severity)
    &&maybe(f.where,256)&&maybe(f.detail,400)&&maybe(f.meaning,300)&&maybe(f.command,300)&&count(f.repeats)&&f.repeats>=1
    &&(f.recorded_at===null||stamp(f.recorded_at))&&clock(f.clock_quality);
  const outcomes=__FIX_OUTCOMES__;
  const fix=f=>keys(f,['outcome','name','cves','reason','before','after'])&&outcomes.includes(f.outcome)
    &&text(f.name,100)&&maybe(f.cves,200)&&text(f.reason,600)&&text(f.before,300)&&text(f.after,300);
  const fixes=o=>keys(o,['counts','items','more','waiting'])&&keys(o.counts,outcomes)&&outcomes.every(k=>count(o.counts[k]))
    &&Array.isArray(o.items)&&maybe(o.waiting,700)&&(o.items.length>0||o.waiting!==null)&&o.items.length<=__MAX_FIXES__&&o.items.every(fix)&&count(o.more);
  const check=c=>keys(c,['check','title','group','status','status_text','last_run','stale','live','clock_quality','finding_count','severities','findings','fixes','next'])
    &&typeof c.check==='string'&&/^[a-z][a-z0-9-]{0,31}$/.test(c.check)&&text(c.title,80)&&text(c.group,80)
    &&statuses.includes(c.status)&&text(c.status_text,400)&&(c.last_run===null||stamp(c.last_run))
    &&typeof c.stale==='boolean'&&typeof c.live==='boolean'&&clock(c.clock_quality)&&count(c.finding_count)&&levels(c.severities)
    &&Array.isArray(c.findings)&&c.findings.length<=__MAX_FINDINGS__&&c.findings.every(finding)
    &&(c.status==='findings')===(c.findings.length>0)&&c.finding_count>=c.findings.length&&(c.fixes===null||fixes(c.fixes))&&maybe(c.next,300);
  const incident=i=>keys(i,['incident','severity','rules','last','weakness','weakness_text','stage','stage_text','command'])
    &&typeof i.incident==='string'&&/^[0-9a-f]{4,40}$/.test(i.incident)&&rank.includes(i.severity)
    &&Array.isArray(i.rules)&&i.rules.length<=6&&i.rules.every(r=>typeof r==='string'&&/^[A-Za-z0-9_.:-]{1,80}$/.test(r))
    &&(i.last===null||stamp(i.last))&&__WEAKNESS__.includes(i.weakness)
    &&(i.weakness==='not_named'?i.weakness_text===null:text(i.weakness_text,700))
    &&(i.stage===null||(__STAGES__.includes(i.stage)&&i.stage_text!==null))&&maybe(i.stage_text,__MAX_STAGE_TEXT__)&&maybe(i.command,300);
  const coverage=o=>keys(o,['checks','ran','never_run','errors','stale'])&&Object.values(o).every(count);
  const sources=__EXPOSURE_SOURCES__;
  const expoService=s=>keys(s,['service','port','severity','sources','targeted','close','reasons'])
    &&text(s.service,128)&&(s.port===null||(count(s.port)&&s.port<=65535))&&rank.includes(s.severity)
    &&Array.isArray(s.sources)&&s.sources.every(x=>sources.includes(x))&&typeof s.targeted==='boolean'
    &&maybe(s.close,300)&&Array.isArray(s.reasons)&&s.reasons.length<=__MAX_REASONS__&&s.reasons.every(r=>text(r,200));
  const exposure=o=>o===null||(keys(o,['services','more','partial','missing','note'])
    &&Array.isArray(o.services)&&o.services.length<=__MAX_EXPOSURE__&&o.services.every(expoService)&&count(o.more)
    &&typeof o.partial==='boolean'&&Array.isArray(o.missing)&&o.missing.length<=__MAX_MISSING__&&o.missing.every(m=>text(m,200))&&maybe(o.note,400));
  return keys(p,['schema','state','action_authority','generated_at','verdict','headline','counts','coverage','clock_quality','checks','more_checks','incidents','more_incidents','incident_gap','full_report','root_report','exposure'])
    &&p.schema===__SCHEMA__&&p.state==='ready'&&p.action_authority==='none'&&stamp(p.generated_at)
    &&verdicts.includes(p.verdict)&&text(p.headline,300)&&levels(p.counts)&&coverage(p.coverage)
    &&(p.clock_quality===null||(keys(p.clock_quality,clocks)&&clocks.every(k=>count(p.clock_quality[k]))))
    &&Array.isArray(p.checks)&&p.checks.length<=__MAX_CHECKS__&&p.checks.every(check)
    &&new Set(p.checks.map(c=>c.check)).size===p.checks.length&&count(p.more_checks)
    &&Array.isArray(p.incidents)&&p.incidents.length<=__MAX_INCIDENTS__&&p.incidents.every(incident)&&count(p.more_incidents)&&maybe(p.incident_gap,300)
    &&p.full_report==='megalodon report'&&exposure(p.exposure)&&(p.root_report===null||p.exposure===null)
    &&(p.root_report===null?p.verdict!=='elsewhere':(p.verdict==='elsewhere'&&p.checks.length===0&&p.incidents.length===0&&text(p.root_report,400)&&/^(sudo )?\S*megalodon report$/.test(p.root_report)));
}
function renderHostChecks(panel, state, payload) {
  if(!panel)return;
  const node=hudTextNode;
  const when=s=>s.replace('T',' ').replace('Z',' UTC');
  // Only an uncertain time is marked, as `megalodon report` does; the label changes no severity, count or verdict.
  const unsure=q=>q!==null&&q!=='synchronized';
  const marked=t=>{const n=node('span',t);n.className='fw-host-checks-clock';return n;};
  const chip=(label,verdict)=>{if(state){state.textContent=label;state.dataset.verdict=verdict;}};
  if(hostChecksPending(payload)&&payload.state==='pending'){chip('Reading','pending');panel.replaceChildren(node('p','Reading the latest host check results…'));return;}
  if(payload&&payload.local_only===true){chip('Local HUD only','gaps');panel.replaceChildren(node('p','Host check results are shown in the local HUD on this PC. Run megalodon report in a terminal.'));return;}
  if(!validHostChecks(payload)){chip('Unavailable','gaps');panel.replaceChildren(node('p','Host check results could not be read. Run megalodon report in a terminal.'));return;}
  const labels={act:'Act now',review:'Review',gaps:'Gaps',clear:'All clear',elsewhere:'Root runs checks'};
  chip(labels[payload.verdict],payload.verdict);
  if(payload.root_report!==null){
    const p=node('p','Run root\'s report in a terminal: ');p.append(node('code',payload.root_report));
    panel.replaceChildren(node('p',payload.headline),p);return;
  }
  const c=payload.coverage,children=[node('p',payload.headline)];
  children.push(node('p',`${c.ran} of ${c.checks} checks ran · ${c.never_run} never ran · ${c.errors} with problems · ${c.stale} out of date · read ${when(payload.generated_at)}.`));
  const doubts=payload.clock_quality===null?[]:Object.entries(payload.clock_quality).filter(([q,n])=>unsure(q)&&n>0);
  if(doubts.length){
    const total=doubts.reduce((sum,[,n])=>sum+n,0),p=document.createElement('p');
    p.append(marked(`${total} ${total===1?'finding was':'findings were'} recorded when the clock could not be trusted (${doubts.map(([q,n])=>`${n} clock ${q}`).join(', ')}). Treat ${total===1?'its time':'their times'} as uncertain.`));children.push(p);
  }
  if(payload.incidents.length||payload.incident_gap!==null){
    const box=document.createElement('section');box.className='fw-host-checks-incidents';box.dataset.refreshKey='incidents';
    box.append(node('h4','Incidents: findings joined into one story, last week'));
    if(payload.incident_gap!==null)box.append(node('p',payload.incident_gap));
    const list=document.createElement('ul');
    for(const i of payload.incidents){
      const row=document.createElement('li');row.dataset.weakness=i.weakness;
      row.append(node('strong',`${i.severity} · ${i.rules.join(', ')||'incident'} · ${i.incident}`));
      if(i.last)row.append(node('span',`Last seen ${when(i.last)}.`));
      if(i.stage_text!==null){const p=node('p',i.stage_text);p.className='fw-host-checks-stage';if(i.stage!==null)p.dataset.stage=i.stage;row.append(p);}
      if(i.weakness_text!==null){const p=node('p',i.weakness_text);if(i.weakness==='fix_waiting')p.className='fw-host-checks-weak';row.append(p);}
      if(i.command){const p=node('p','To look: ');p.append(node('code',i.command));row.append(p);}
      list.append(row);
    }
    box.append(list);
    if(payload.more_incidents)box.append(node('p',`${payload.more_incidents} more: run megalodon report.`));
    children.push(box);
  }
  if(payload.exposure!==null){
    // Context only: a read-only "what to close first", ranked from the doors and vulns the checks already found.
    const e=payload.exposure,box=document.createElement('section');box.className='fw-host-checks-exposure';box.dataset.refreshKey='exposure';
    box.append(node('h4','Close these first: internet-facing services, worst first'));
    if(e.note)box.append(node('p',e.note));
    if(e.partial&&e.missing.length)box.append(node('p',`Partial — run to complete the rank: ${e.missing.join('; ')}.`));
    if(e.services.length){
      const list=document.createElement('ul');
      for(const s of e.services){
        const row=document.createElement('li');row.dataset.severity=s.severity;if(s.targeted)row.dataset.targeted='true';
        row.append(node('strong',`${s.severity} · ${s.service}${s.port===null?'':':'+s.port}${s.targeted?' · attacked recently':''}`));
        if(s.sources.length)row.append(node('span',`seen by: ${s.sources.join(', ')}`));
        for(const r of s.reasons)row.append(node('p',r));
        if(s.close){const p=node('p','Close it: ');p.append(node('span',s.close));row.append(p);}
        list.append(row);
      }
      box.append(list);
      if(e.more)box.append(node('p',`${e.more} more: run megalodon exposure rank.`));
    }else if(!e.partial){
      box.append(node('p','No internet-facing services to close were found, and every feed was read.'));
    }
    children.push(box);
  }
  const never=payload.checks.filter(item=>item.status==='never_run');
  for(const item of payload.checks){
    if(never.includes(item))continue;
    const card=document.createElement('details');card.dataset.check=item.check;card.dataset.status=item.status;card.dataset.refreshKey=item.check;
    const worst=item.findings.length?item.findings[0].severity:null;if(worst)card.dataset.worst=worst;
    if(item.status==='clean'||item.status==='watching')card.className='fw-host-checks-quiet';
    card.open=item.status==='findings'&&(worst==='CRITICAL'||worst==='HIGH');
    card.append(node('summary',`${item.title} · ${item.status_text}${item.stale?' (out of date)':''}`));
    const run=node('p',`${item.group}${item.live?' · watches all the time':''} · ${item.last_run?'last run '+when(item.last_run):'no run recorded'}.`);
    if(unsure(item.clock_quality))run.append(marked(` [clock ${item.clock_quality}]`));
    card.append(run);
    if(item.fixes!==null){
      const words={still_present:'still present',cannot_tell:'cannot tell',fixed:'fixed'};
      const said=Object.entries(words).filter(([k])=>item.fixes.counts[k]>0).map(([k,w])=>`${item.fixes.counts[k]} ${w}`);
      const list=document.createElement('ul');list.className='fw-host-checks-fixes';
      for(const f of item.fixes.items){
        const row=document.createElement('li');row.dataset.outcome=f.outcome;
        row.append(node('strong',`${words[f.outcome][0].toUpperCase()}${words[f.outcome].slice(1)} · ${f.name}${f.cves?' · '+f.cves:''}`),
          node('span',f.reason),node('p',`Before: ${f.before}. Now: ${f.after}.`));
        list.append(row);
      }
      card.append(node('p',`Fixes followed: ${said.join(', ')}.`));
      if(item.fixes.items.length)card.append(list);
      if(item.fixes.waiting!==null)card.append(node('p',item.fixes.waiting));
      if(item.fixes.more)card.append(node('p',`${item.fixes.more} more: run megalodon report.`));
    }
    if(item.findings.length){
      const list=document.createElement('ul');
      for(const f of item.findings){
        const row=document.createElement('li');
        row.append(node('strong',`${f.severity} · ${f.rule_id}${f.where?' · '+f.where:''}${f.repeats>1?' ('+f.repeats+' times)':''}`));
        if(unsure(f.clock_quality))row.append(marked(`Recorded ${f.recorded_at?when(f.recorded_at):'at an unreadable time'} [clock ${f.clock_quality}] `));
        if(f.detail)row.append(node('span',f.detail));
        if(f.meaning)row.append(node('p',f.meaning));
        if(f.command){const p=node('p','To look: ');p.append(node('code',f.command));row.append(p);}
        list.append(row);
      }
      card.append(list);
      if(item.finding_count>item.findings.length)card.append(node('p',`${item.finding_count-item.findings.length} more: run megalodon report.`));
    }
    if(item.next){const p=node('p','Next: ');p.append(node('code',item.next));card.append(p);}
    children.push(card);
  }
  if(never.length){
    const card=document.createElement('details');card.dataset.check='never-run';card.dataset.refreshKey='never-run';card.dataset.status='never_run';card.className='fw-host-checks-quiet';
    card.append(node('summary',`${never.length} ${never.length===1?'check has':'checks have'} not run yet`));
    const list=document.createElement('ul');for(const item of never){const row=node('li',`${item.title} · ${item.group}`);if(item.next){row.append(node('span',' · run by hand: '),node('code',item.next));}list.append(row);}
    const p=node('p','Run megalodon report in a terminal for the command that schedules them on this PC.');
    card.append(list,p);children.push(card);
  }
  if(payload.more_checks)children.push(node('p',`${payload.more_checks} more checks: run megalodon report.`));
  panel.replaceChildren(...children);
}
(function hostChecksPanel(){
  // Only in a real page: the Findings workbench owns its markup there, and timers and observers exist.
  if(typeof document==='undefined'||typeof fetch!=='function'||typeof setTimeout!=='function'||typeof MutationObserver!=='function')return;
  const root=document.getElementById('findings-workbench');
  if(root?.getAttribute?.('data-findings-owned')!=='true'||typeof root.querySelectorAll!=='function')return;
  const body=document.getElementById('fw-host-checks-body'),state=document.getElementById('fw-host-checks-state');
  const view=document.getElementById('workspace-findings');
  if(!body||!view)return;
  // Keyed reconciliation keeps each card's open or closed state and the focused summary across polls.
  const render=typeof stableReview==='function'?stableReview(renderHostChecks):renderHostChecks;
  let timer=null,reading=false,nextRead=0,stopped=false;
  const visible=()=>!document.hidden&&!view.hidden;
  async function read(){
    if(reading||stopped||!visible())return;reading=true;
    const controller=new AbortController(),abort=setTimeout(()=>controller.abort(),12000);
    let delay=60000;
    try{
      const r=await fetch('/api/host-checks',{method:'GET',headers:{'X-Megalodon-Check':'1'},credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store',signal:controller.signal});
      if(r.status===403){stopped=true;render(body,state,{local_only:true});return;}
      const raw=await r.text();if(!r.ok||raw.length>262144)throw Error('host checks');
      const value=JSON.parse(raw);render(body,state,value);
      if(hostChecksPending(value)&&value.state==='pending')delay=3000;
    }catch(e){render(body,state,null);delay=30000;}
    finally{
      clearTimeout(abort);reading=false;
      nextRead=performance.now()+delay;
      wake();
    }
  }
  // Keep the pending, retry or ordinary deadline while the tab or Findings is hidden.
  function wake(){
    clearTimeout(timer);
    if(!visible()||reading||stopped)return;
    const remaining=nextRead-performance.now();
    if(remaining<=0)read();
    else timer=setTimeout(read,Math.ceil(remaining));
  }
  document.addEventListener('visibilitychange',wake);
  new MutationObserver(wake).observe(view,{attributes:true,attributeFilter:['hidden']});
  read();
})();
'''
for _name, _value in (('__SCHEMA__', SCHEMA), ('__RANK__', list(RANK)), ('__STATUSES__', list(STATUSES)),
                      ('__VERDICTS__', list(VERDICTS)), ('__MAX_FINDINGS__', MAX_FINDINGS),
                      ('__MAX_CHECKS__', MAX_CHECKS), ('__MAX_INCIDENTS__', MAX_INCIDENTS),
                      ('__MAX_FIXES__', MAX_FIXES), ('__FIX_OUTCOMES__', list(FIX_OUTCOMES)),
                      ('__WEAKNESS__', list(WEAKNESS)), ('__STAGES__', list(STAGES)),
                      ('__MAX_STAGE_TEXT__', MAX_STAGE_TEXT), ('__CLOCKS__', list(CLOCK_QUALITIES)),
                      ('__EXPOSURE_SOURCES__', list(EXPOSURE_SOURCES)), ('__MAX_EXPOSURE__', MAX_EXPOSURE),
                      ('__MAX_REASONS__', MAX_REASONS), ('__MAX_MISSING__', MAX_MISSING)):
    HOST_CHECKS_JS = HOST_CHECKS_JS.replace(_name, json.dumps(_value))
