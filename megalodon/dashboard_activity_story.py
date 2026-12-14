"""Read-only HUD views over the operations snapshot. No extra sampling or model calls."""


def story_panel(prefix: str) -> str:
    return f'''
    <section class="activity-story" id="{prefix}-story" aria-label="Recent network activity" hidden>
      <div class="story-read">
        <div class="story-kicker"><span data-story="mode"></span> · <span data-story="stamp"></span></div>
        <h4 data-story="lead"></h4>
        <p data-story="change"></p>
        <div class="story-mix" data-story="mix"></div>
      </div>
      <div class="story-chart">
        <div class="story-top">
          <span data-story="basis"></span>
          <div role="group" aria-label="Compare by">
            <button type="button" data-story="bytes" aria-pressed="true">Bytes</button>
            <button type="button" data-story="packets" aria-pressed="false">Packets</button>
          </div>
        </div>
        <div data-story="bars" class="story-bars" role="group" aria-label="Five-second intervals"
             aria-describedby="{prefix}-hint"></div>
        <div class="story-axis"><span data-story="first"></span><span data-story="holes"></span><span data-story="last"></span></div>
        <div class="story-bottom">
          <span id="{prefix}-hint" data-story="hint">Select an interval to hold this chart.</span>
          <button type="button" data-story="resume" hidden>Follow peak</button>
        </div>
        <span class="sr-only" role="status" data-story="spoken"></span>
      </div>
    </section>'''


STORY_CSS = """
.activity-story{--in:#66eed7;--out:#c8a5ff;--other:#ffca77;--sub:#b1c8d6;--edge:#294854;
  color:#f0fbff;display:grid;grid-template-columns:minmax(250px,0.8fr) minmax(550px,1.8fr);
  border:1px solid var(--edge);border-radius:14px;margin:1rem 0;background:radial-gradient(ellipse at 12% 12%,#123344,transparent 57%),#091b26;
  font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.activity-story[hidden],.activity-story [hidden]{display:none!important}
.story-read,.story-chart{min-width:0;align-content:center;padding:1rem 1.3rem;display:grid}
.story-read{gap:.5rem;border-right:1px solid var(--edge)}
.story-kicker,.story-top,.story-bottom,.story-axis,.story-read p{color:var(--sub);font-size:.84rem;line-height:1.5}
.story-kicker{font-size:.76rem;font-weight:650;letter-spacing:.05em;text-transform:uppercase}
.story-kicker [data-story=mode]{color:var(--in)}
.activity-story[data-held=true] .story-kicker [data-story=mode]{color:var(--other)}
.story-read h4,.story-read p{margin:0}
.story-read h4{font-size:clamp(1.2rem,1.8vw,1.8rem);letter-spacing:-.03em;color:inherit;line-height:1.2}
.story-mix{display:flex;flex-wrap:wrap;gap:.5rem 1.2rem;margin-top:.35rem}
.story-mix span{display:grid;font-size:.78rem;gap:.15rem;color:var(--in)}
.story-mix span:nth-child(2){color:var(--out)}.story-mix span:nth-child(3){color:var(--other)}
.story-mix b{font-size:1.02rem}
.story-top,.story-bottom,.story-axis{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.story-axis{font-size:.76rem;margin:.35rem 0 0}
.story-top [role=group]{display:flex;gap:4px}
.activity-story button{font:inherit;line-height:1.2;min-height:44px;background:#102b39;color:#c8deeb;
  border:1px solid #365061;border-radius:8px;cursor:pointer;padding:.5rem .78rem;margin:0;box-shadow:none}
.activity-story button[aria-pressed=true]{border-color:var(--in);background:#16433f;color:#d6fffa}
.story-bottom{min-height:46px;font-size:.8rem}
.story-bars{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:4px;margin-top:.5rem;
  background:repeating-linear-gradient(to top,#36556665 0 1px,transparent 1px 25%)}
.activity-story .story-bars button{display:flex;gap:0;min-width:0;flex-direction:column-reverse;align-items:stretch;justify-content:flex-start;position:relative;
  padding:5px 12%;background:transparent;height:106px;border:1px solid transparent;border-radius:6px}
.activity-story .story-bars button[aria-pressed=true]{background:#b1eaf410;border-color:#d6fbff;box-shadow:0 0 15px #67e2e61a}
.story-bars i{display:block;background:linear-gradient(0deg,#278e92,var(--in));flex:none}
.story-bars i:nth-child(2){background:linear-gradient(0deg,#8962c5,var(--out))}
.story-bars i:nth-child(3){background:repeating-linear-gradient(-45deg,var(--other) 0 3px,#ce8a43 3px 5px)}
.story-bars i:last-child{border-radius:3px 3px 0 0}
.activity-story .story-bars button[data-mark=missing]{background:repeating-linear-gradient(-45deg,#6d9cb719 0 2px,transparent 2px 6px)}
.activity-story .story-bars button:not([data-mark=""])::after{content:"–";position:absolute;inset:0;display:grid;place-items:center;color:#b6cad5}
.activity-story .story-bars button[data-mark=zero]::after{content:"0";align-items:end;padding-bottom:4px;font-size:.8rem}
.activity-story button:hover{background-color:#20405a;border-color:#9de4f9}
.activity-story button:focus-visible{outline:3px solid #ffdc97;outline-offset:2px;z-index:1}
@media(max-width:1000px){
  .activity-story{grid-template-columns:1fr}
  .story-read{border:0;padding-bottom:.2rem}
  .story-chart{padding-top:.55rem;padding-bottom:.45rem}
}
@media(max-width:640px){
  .story-chart,.story-read{padding-inline:.8rem}
  .story-bars{gap:1px;grid-template-columns:repeat(12,minmax(24px,1fr));overflow-x:auto;padding-block:5px}.activity-story .story-bars button{padding-inline:10%;height:94px}
  .activity-story .story-bars button:focus-visible{outline-offset:-3px}
  .story-bottom{gap:.3rem;padding-block:.3rem}.story-axis{font-size:.7rem;gap:3px}
  .story-top [data-story=basis]{flex:1}
  .story-top button,.story-bottom button{padding:.4rem .5rem}
  .story-mix{gap:.5rem .75rem}.story-mix b{font-size:.9rem}
}
"""


STORY_JS = r'''
  // A rolling display of five-second bucket starts. Missing is not a measured zero.
  function storyFrame(p){
    const end=Math.floor(Date.parse(p.observed_at)/5000)*5000, start=end-55000;
    const rows=Array(12).fill(null),seen=new Set();
    for(const t of p.timeline){
      const i=(Date.parse(t.at)-start)/5000;
      if(!Number.isInteger(i)||i<0||i>=rows.length)continue;
      const lanes=[t.received_bytes,t.sent_bytes,t.unattributed_bytes];
      const total=lanes.reduce((a,b)=>a+b,0);
      // Never combine ambiguous buckets or round beyond safe integer precision.
      rows[i]=seen.has(i)||!count(total)?null:{lanes,total,packets:t.packets};
      seen.add(i);
    }
    return {start,rows,flow:p.recording_mode==='connection_summaries',at:p.observed_at};
  }

  function storyReading(frame,metric,index){
    const {rows,start}=frame;
    const values=rows.map(r=>r?r[metric]:-1), max=Math.max(...values);
    const i=index??values.lastIndexOf(max), row=rows[i], previous=rows[i-1];
    const clock=j=>new Date(start+j*5000).toISOString().slice(11,19);
    const unit=n=>metric==='total'?bytes(n):number(n)+(n===1?' packet':' packets');
    const previousDay=new Date(start+i*5000).getUTCDate()!==new Date(frame.at).getUTCDate();
    const time=clock(i)+(previousDay?' (previous day)':'');
    const lead=row?unit(values[i])+' at '+time:'No reading at '+time;
    let change='No record was returned for this interval. That does not mean it was quiet.';
    if(row){
      if(i===11)change='This interval may still be filling.';
      else if(!i)change='First interval shown. No earlier comparison here.';
      else if(!previous)change='No reading in the previous interval to compare.';
      else{
        const delta=values[i]-values[i-1];
        change=delta===0?'Unchanged from the previous interval.':
          unit(Math.abs(delta))+(delta>0?' more':' less')+' than at '+clock(i-1)+'.';
      }
    }
    if(row&&row.total>0){
      const biggest=Math.max(...row.lanes);
      if(biggest>row.total/2){
        const share=biggest===row.total?'All':Math.min(99,Math.round(biggest/row.total*100))+'% of';
        const direction=['were received','were sent','had no known direction'][row.lanes.indexOf(biggest)];
        change=share+' the bytes '+direction+'. '+change;
      }
    }
    return {clock,unit,i,row,max,values,lead,change};
  }

  function mountStory(id,archive){
    const root=el(id);
    if(!root||typeof root.querySelector!=='function'||!root.querySelector('[data-story="bars"]'))return ()=>{};
    const field=name=>root.querySelector('[data-story="'+name+'"]');
    const write=(name,s)=>{const target=field(name);if(target.textContent!==s)target.textContent=s;};
    const lanes=['↓ Received','↑ Sent','? Direction unknown'];
    let latest=null,held=null,metric='total',index=null,source='',status='',lastPayload;
    // A press spanning a poll belongs to the visible snapshot at pointer-down.
    let pressed=null;
    const bars=Array.from({length:12},(_,j)=>{
      const button=node('button');
      button.type='button';
      button.append(node('i'),node('i'),node('i'));
      button.addEventListener('pointerdown',()=>{pressed={j,frame:held||latest};});
      button.addEventListener('pointercancel',()=>{pressed=null;});
      button.addEventListener('click',event=>{
        if(event?.detail&&pressed?.j===j)held=pressed.frame;
        pressed=null;select(j);
      });
      button.addEventListener('keydown',event=>{
        if(event.key==='Escape'&&held){resume();return;}
        const dest={ArrowRight:Math.min(11,j+1),ArrowLeft:Math.max(0,j-1),Home:0,End:11}[event.key];
        if(Number.isInteger(dest)){event.preventDefault();select(dest);bars[dest].focus();}
      });
      return button;
    });
    field('bars').replaceChildren(...bars);
    function select(j){
      if(!held&&!latest)return;
      held=held||latest;index=j;draw(true);
    }
    function resume(){
      held=null;index=null;pressed=null;draw(true);
      if(!root.hidden)bars.find(b=>b.tabIndex===0)?.focus();
    }
    field('resume').addEventListener('click',resume);
    for(const name of ['bytes','packets'])field(name).addEventListener('click',()=>{
      metric=name==='bytes'?'total':'packets';draw(true);
    });

    function draw(announce){
      const frame=held||latest;
      root.hidden=!frame||!frame.rows.some(Boolean);
      if(root.hidden){pressed=null;return;}
      const {clock,unit,i,row,max,values,lead,change}=storyReading(frame,metric,index);
      const packets=metric==='packets';
      root.dataset.held=String(Boolean(held));
      write('mode',held?'Held interval':(archive?'Last snapshot':status)+' · Peak');
      write('stamp',date(frame.at));
      write('lead',lead);
      write('change',change);
      write('basis',frame.flow?'5s summary updates · not arrival times':'5-second intervals · UTC');
      write('first',clock(0));
      write('last',clock(11));
      const gaps=frame.rows.filter(t=>!t).length;
      write('holes',gaps?gaps+(gaps===1?' gap':' gaps')+' · no reading':'12 readings');
      write('hint',held?'Chart held · '+(archive?'last snapshot':status.toLowerCase()):
        'Select a bar to hold this chart. The newest interval may be partial.');
      field('resume').hidden=!held;
      field('bytes').setAttribute('aria-pressed',String(!packets));
      field('packets').setAttribute('aria-pressed',String(packets));
      const details=row?lanes.map((label,j)=>{
        const span=node('span',label);
        span.append(node('b',bytes(row.lanes[j])));return span;
      }):[];
      field('mix').replaceChildren(...details);
      bars.forEach((button,j)=>{
        const r=frame.rows[j],value=values[j];
        const label=date(new Date(frame.start+j*5000).toISOString())+' · '+(!r?'No reading':unit(value)+(packets?'':', '+
          lanes.map((name,k)=>name+' '+number(r.lanes[k])+' B').join(', ')))+(j===11?' · may be partial':'');
        button.title=label;button.setAttribute('aria-label',label);
        button.setAttribute('aria-pressed',String(j===i));
        button.tabIndex=j===i?0:-1;
        button.dataset.mark=!r?'missing':value===0?'zero':'';
        const parts=!r?[0,0,0]:packets?[r.packets,0,0]:r.lanes;
        parts.forEach((n,k)=>{button.children[k].style.height=(100*n/Math.max(max,1))+'%';});
      });
      const rail=field('bars');
      if(rail.scrollWidth>rail.clientWidth&&(!held||announce)){
        const target=bars[i],x=target.getBoundingClientRect().left-rail.getBoundingClientRect().left;
        if(x<0||x+target.offsetWidth>rail.clientWidth)rail.scrollLeft+=x-rail.clientWidth/2;
      }
      if(announce)write('spoken',(held?'Held. ':'Peak. ')+lead+'. '+change);
    }
    return (p,state)=>{
      if(p===lastPayload&&status===state)return;
      status=state;
      if(p!==lastPayload){
        lastPayload=p;
        if(source!==p?.recording_mode){held=null;index=null;pressed=null;}
        source=p?.recording_mode;latest=p?storyFrame(p):null;
      }
      draw(false);
    };
  }
  const currentStory=mountStory('ops-story',false),previousStory=mountStory('ai-story',true);
'''
