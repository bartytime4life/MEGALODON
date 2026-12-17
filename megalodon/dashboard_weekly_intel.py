"""Aggregate already-read review metadata. No service calls or saved preferences."""

WEEK_HTML = r'''
    <details class="reports-details" id="weekly-intel">
      <summary>Weekly INTEL digest <span id="week-head" role="status">No current review snapshot</span></summary>
      <p id="week-period"></p>
      <ol id="week-days" aria-label="Returned reviews by first source date in UTC"></ol>
      <p id="week-coverage"></p>
      <p id="week-stories" hidden></p>
      <p id="week-privacy">Includes exact UTC times, review counts and coverage details. Check before sharing.</p>
      <div class="reports-page"><button type="button" id="week-save" disabled aria-describedby="week-privacy">Save totals · JSON</button>
        <a href="#room-findings-title">Open Findings →</a></div>
      <span id="week-result" role="status"></span>
      <details><summary>What this can’t tell you</summary>
        <p>Up to 64 saved reviews, grouped by earliest source date. A dash means no review returned for that day.
        Collection gaps, older evidence and paused learning can hide activity. Review counts cannot establish safety or attacks.
        Optional story totals include their own time window. For a file without exact times, choose a saved
        report and use Save report summary instead.</p></details>
    </details>
'''

WEEK_CSS = r'''
#weekly-intel{border:1px solid #395964;border-radius:10px;padding:.45rem 1rem;background:#0a232e}
#weekly-intel summary,#weekly-intel a{min-height:44px;cursor:pointer;padding-block:.7rem;display:list-item}
#weekly-intel a{display:inline-block;color:#8feedc}
#week-days{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));list-style:none;padding:0;gap:3px;margin:.6rem 0}
#week-days li{display:grid;text-align:center;padding:.6rem .08rem;gap:.45rem;border-radius:4px;
  color:#9bb4c5;font-variant-numeric:tabular-nums;background:repeating-linear-gradient(135deg,#152f3d 0 4px,#112733 4px 8px)}
#week-days li.observed{background:#164448;color:#a3f6e7}
#week-days strong{font-size:1.3rem}#week-days time{font-size:clamp(.65rem,2.75vw,.9rem)}
#week-days meter{width:85%;margin:auto;min-width:0;display:block}
#week-period,#week-coverage,#week-stories{margin:.4rem 0}
'''

WEEK_JS = r'''
function weeklyReviewTotals(data, now) {
  const day=86400000, iso=t=>new Date(t).toISOString();
  const stamp=value=>{
    if(typeof value!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z$/.test(value))return NaN;
    const n=Date.parse(value);
    return Number.isFinite(n)&&iso(n).slice(0,19)===value.slice(0,19)?n:NaN;
  };
  if(data?.schema!=='megalodon-intelligence-v1'||data.error||!Array.isArray(data.reviews)||
     data.reviews.length>64||!Array.isArray(data.gaps)||!data.gaps.every(x=>typeof x==='string')||
     typeof data.truncated!=='boolean'||typeof data.enabled!=='boolean')return null;
  const start=Math.floor(now/day)*day-6*day;
  const days=Array.from({length:7},(_,i)=>({date:iso(start+i*day).slice(0,10),reviews:null}));
  const seen=new Set();
  let returned=0, pending=0, earlier=0;
  for(const row of data.reviews){
    const t=stamp(row?.source_start), end=stamp(row?.end);
    if(!Number.isFinite(t)||!Number.isFinite(end)||t>end||end>now||
       typeof row.id!=='string'||!row.id||row.id.length>128||seen.has(row.id)||
       ![null,'Investigate','Expected activity','Incorrect match'].includes(row.feedback))return null;
    seen.add(row.id);
    if(t<start){earlier++;continue;}
    const bucket=days[Math.floor((t-start)/day)];
    bucket.reviews=(bucket.reviews??0)+1;
    returned++;
    if(row.feedback===null||row.feedback==='Investigate')pending++;
  }
  return {schema:'megalodon-weekly-intel-v1',from:iso(start),through:iso(now),days,returned,pending,earlier,
    truncated:data.truncated,learning:data.enabled,gapMessages:data.gaps.length,
    basis:'Up to 64 reviews by earliest source date. Null means no review returned. Coverage is incomplete.'};
}

function weeklyStoryTotals(detail, now){
  const keys=['start','end','flows','names','changes','gaps'];
  if(!detail||typeof detail!=='object'||Array.isArray(detail)||Object.keys(detail).length!==keys.length||
     !keys.every(k=>Object.hasOwn(detail,k)&&Number.isSafeInteger(detail[k])&&detail[k]>=0)||
     detail.end>Math.floor(now/1000)||now-detail.end*1000>=300000||
     detail.start!==(Math.floor(detail.end/3600)-167)*3600)return null;
  return Object.fromEntries(keys.map(k=>[k,detail[k]]));
}

var weeklyIntelUpdate = (() => {
  'use strict';
  if(typeof document==='undefined'||document.getElementById('week-save')?.tagName!=='BUTTON')return;
  const el=k=>document.getElementById('week-'+k), save=el('save');
  const workspace=document.getElementById('workspace-reports'), result=el('result');
  let reviews=null, story=null, expiry;
  const node=(name,text)=>{const n=document.createElement(name);n.textContent=text;return n;};
  function render(){
    clearTimeout(expiry);
    const now=Date.now();
    story=weeklyStoryTotals(story,now);
    if(reviews){
      const age=now-Date.parse(reviews.through);
      if(age<0||age>=300000||reviews.through.slice(0,10)!==new Date(now).toISOString().slice(0,10))reviews=null;
    }
    save.disabled=!reviews||document.hidden||!workspace||workspace.hidden;
    if(save.disabled)result.textContent='';
    el('days').replaceChildren();
    el('stories').hidden=!reviews;
    el('stories').textContent=reviews?'No current story sample. The weekly file omits story counts.':'';
    el('coverage').textContent='';
    el('period').textContent='';
    if(!reviews){el('head').textContent='No current review snapshot';return;}
    const r=reviews, peak=Math.max(1,...r.days.map(d=>d.reviews||0));
    el('head').textContent=r.returned?r.returned+' reviews · '+r.pending+' to consider':'No reviews returned for these days';
    el('period').textContent=r.days[0].date+' – '+r.through.slice(0,16).replace('T',' ')+' UTC · Today is partial';
    for(const item of r.days){
      const cell=node('li',''),date=node('time',item.date.slice(5).replace('-','/'));
      date.dateTime=item.date;
      cell.append(date,node('strong',item.reviews===null?'—':String(item.reviews)));
      cell.setAttribute('aria-label',item.date+' · '+(item.reviews===null?'No review returned':item.reviews+' reviews'));
      if(item.reviews!==null){
        const bar=node('meter','');
        bar.max=peak;bar.value=item.reviews;bar.setAttribute('aria-hidden','true');
        cell.className='observed';cell.append(bar);
      }
      el('days').append(cell);
    }
    el('coverage').textContent=(r.learning?'Learning on':'Learning paused')+' · '+r.gapMessages+
      ' gap messages · '+r.earlier+' earlier · '+(r.truncated?'Truncated at 64 · ':'')+'— means no review returned';
    if(story){
      const time=t=>new Date(t*1000).toISOString().slice(0,16).replace('T',' ');
      el('stories').textContent='INTEL sample · '+time(story.start)+' – '+time(story.end)+' UTC · '+
        story.flows+' flows · '+story.names+' flagged name rows · '+story.changes+' changes · '+story.gaps+' gap messages';
    }
    const until=Math.min(Date.parse(r.through)+300000,story?story.end*1000+300000:Infinity,
                         Date.parse(r.days[6].date)+86400000);
    expiry=setTimeout(render,Math.max(1,until-now));
  }
  document.addEventListener('megalodon:story-totals',event=>{story=weeklyStoryTotals(event.detail,Date.now());render();});
  document.addEventListener('visibilitychange',render);
  if(workspace&&typeof MutationObserver!=='undefined')
    new MutationObserver(render).observe(workspace,{attributes:true,attributeFilter:['hidden']});
  save.addEventListener('click',()=>{
    render();
    if(save.disabled)return;
    let url;
    try{
      const content=JSON.stringify({...reviews,storySample:story},null,2);
      url=URL.createObjectURL(new Blob([content],{type:'application/json'}));
      const link=node('a','');link.download='megalodon-intel-'+reviews.days[6].date+'.json';link.href=url;
      document.body.append(link);
      try{link.click();}finally{link.remove();}
      result.textContent='Weekly download requested. Check the time window before sharing.';
    }catch(_){
      result.textContent='Weekly download failed. No full report was requested.';
    }finally{if(url)setTimeout(()=>URL.revokeObjectURL(url),1000);}
  });
  return data=>{reviews=weeklyReviewTotals(data,Date.now());if(!reviews)story=null;render();};
})();
'''
