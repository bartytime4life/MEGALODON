"""Small, interactive projections of each workspace's already-qualified view.

No readers or authority. A selection opens the corresponding existing display.
"""


def compose_lenses(html):
    for marker, key in (
        ('<section id="fw-brief"', 'findings'),
        ('<p id="workflows-overview-note"', 'sensors'),
        ('<div class="reports-context"', 'reports'),
        ('<div class="storage-overview"', 'retention'),
    ):
        html = html.replace(marker, f'<div id="desk-{key}" class="ml" hidden></div>' + marker, 1)
    return html


LENSES_JS = r'''
const deskLenses=(()=>{
  const el=id=>document.getElementById(id);
  const make=(name,cls='',text='')=>{
    const node=document.createElement(name);
    node.className=cls;node.textContent=text;return node;
  };
  function button(cls,label,onClick){
    const b=make('button',cls);b.type='button';b.title=label;b.setAttribute('aria-label',label);
    b.onclick=onClick;return b;
  }
  const value=n=>Number.isSafeInteger(n)&&n>=0?n.toLocaleString():'—';
  const clock=s=>Number.isFinite(Date.parse(s))?new Date(s).toLocaleTimeString([],{hour:'numeric',minute:'2-digit'}):'Unknown time';
  const short=s=>Number.isFinite(Date.parse(s))?new Date(s).toLocaleDateString([],{month:'short',day:'numeric'}):'Unknown date';
  const theme={high:'#ffb572',critical:'#ff8e9e',medium:'#92adff',low:'#59ebd1',unknown:'#90a6bd'};
  const ink=(n,color)=>{n.style.setProperty('--ink',color);return n;};
  function scale(ratio){
    const t=make('span','ml-track'),x=make('i');
    x.style.width=Math.max(0,Math.min(100,ratio*100))+'%';t.append(x);return t;
  }
  function title(name,context){
    const h=make('div','ml-head');h.append(make('strong','',name),make('span','',context));return h;
  }
  const keys=new WeakMap();
  function surface(id,items,draw){
    const root=el('desk-'+id);if(!root)return;
    if(!items){
      keys.delete(root);
      if(!root.hidden)root.hidden=true;
      if(root.firstChild)root.replaceChildren();
      return;
    }
    const key=JSON.stringify(items);
    if(keys.get(root)===key)return;
    const active=document.activeElement;
    const before=active&&root.contains(active)?active.dataset?.ml:null;
    const group=make('div','ml-'+id);draw(group);
    root.replaceChildren(group);root.hidden=false;keys.set(root,key);
    if(before)Array.from(root.querySelectorAll('[data-ml]')).find(b=>b.dataset.ml===before)?.focus({preventScroll:true});
  }
  function findings(items,selected,busy,onSelect){
    const rows=items.map(({id,title,severity,observed_at,review_state})=>({id,title,severity,observed_at,review_state}))
      .sort((a,b)=>Date.parse(a.observed_at)-Date.parse(b.observed_at));
    surface('findings',rows.length?[rows,selected,busy]:null,root=>{
      const urgent=rows.filter(r=>['high','critical'].includes(r.severity)).length;
      root.append(title('Findings by time',urgent+' high or critical · '+rows.length+' shown'));
      const track=make('div','ml-events');
      for(const row of rows){
        const time=short(row.observed_at)+' · '+clock(row.observed_at);
        const b=ink(button('ml-event',time+' · '+row.severity+' · '+row.title,()=>onSelect(row.id)),theme[row.severity]||theme.unknown);
        b.dataset.ml=row.id;b.disabled=busy;b.setAttribute('aria-pressed',String(row.id===selected));
        const stem=make('span','ml-stem');
        stem.style.setProperty('--rise',({critical:89,high:75,medium:53,low:30}[row.severity]||14)+'%');
        b.append(make('small','',row.severity),stem,make('time','',clock(row.observed_at)),make('small','ml-date',short(row.observed_at)));
        track.append(b);
      }
      root.append(track);
      const current=track.querySelector('[aria-pressed=true]');
      if(current)requestAnimationFrame(()=>{
        if(current.isConnected)track.scrollLeft=current.offsetLeft-(track.clientWidth-current.clientWidth)/2;
      });
      const item=rows.find(r=>r.id===selected);
      const caption=make('div','ml-caption');
      caption.append(make('span','',item?.title||'Select a finding to see its source.'),make('small','','In time order · spacing is not duration'));
      root.append(caption);
    });
  }
  function sensors(rows,open){
    surface('sensors',rows.length?rows:null,root=>{
      const attention=rows.filter(x=>x.attention).length;
      root.append(title('Tool activity',attention+' to review · '+rows.length+' shown'));
      const grid=make('div','ml-nodes');
      for(const row of rows){
        const b=ink(button('ml-node',row.name+' · '+row.label,()=>open(row.id)),
          row.attention?theme.high:row.state==='collecting'?theme.low:
          ['ready','connected','saved_result'].includes(row.state)?theme.medium:theme.unknown);
        b.dataset.ml=row.id;
        b.append(make('i'),make('strong','',row.name),make('span','',row.label+(row.attention?' · Review':'')));
        grid.append(b);
      }
      root.append(grid);
    });
  }
  function reports(list,selected,onPick){
    const all=list.filter(r=>r.state!=='expired').map(r=>({
      id:r.id,created:r.created_at,start:r.start,end:r.end,
      packets:r.summary.packet_records,findings:r.summary.finding_count,
      partial:r.coverage.partial||r.state==='incomplete'
    })).sort((a,b)=>Date.parse(a.created)-Date.parse(b.created));
    const rows=all.slice(-8),chosen=all.find(r=>r.id===selected);
    if(chosen&&!rows.includes(chosen))rows[0]=chosen;
    surface('reports',rows.length?[rows,selected]:null,root=>{
      root.append(title('Saved reports','Totals per report · periods may differ'));
      const board=make('div','ml-reports-grid');
      const max=k=>Math.max(1,...rows.map(r=>Number.isSafeInteger(r[k])?r[k]:0));
      for(const r of rows){
        const stamp=short(r.created)+' · '+clock(r.created);
        const b=button('ml-report',stamp+' · '+value(r.packets)+' packet records, '+value(r.findings)+' findings'+(r.partial?' · partial':''),()=>onPick(r.id));
        b.setAttribute('aria-pressed',String(selected===r.id));b.dataset.ml=r.id;
        b.append(make('strong','',short(r.created)),make('small','',clock(r.created)+(r.partial?' · Partial':'')));
        for(const [k,label,color] of [['packets','packet records',theme.low],['findings','findings',theme.high]]){
          b.append(ink(scale(Number.isSafeInteger(r[k])?r[k]/max(k):0),color),make('span','',value(r[k])+' '+label));
        }
        board.append(b);
      }
      root.append(board);
      requestAnimationFrame(()=>{
        const active=board.querySelector('[aria-pressed=true]');
        if(active?.isConnected)board.scrollLeft=active.offsetLeft-(board.clientWidth-active.clientWidth)/2;
      });
    });
  }
  let category='';
  function retention(data,fmt,open){
    const rows=(data?.categories||[])
      .map(({id,label,bytes,records,oldest_at,newest_at})=>({id,label,bytes,records,oldest_at,newest_at}))
      .sort((a,b)=>(b.bytes??-1)-(a.bytes??-1));
    const cap=data?.policy?.cap_bytes,used=data?.used_bytes;
    if(!rows.some(r=>r.id===category))category=rows[0]?.id||'';
    const selected=rows.find(r=>r.id===category);
    surface('retention',rows.length?[rows,cap,used,category]:null,root=>{
      const pct=cap>0&&Number.isFinite(used)&&used>=0?used/cap*100:null;
      const dial=make('div','ml-gauge');
      const circle=ink(make('div','ml-ring'),pct===null?theme.unknown:pct>=90?theme.high:theme.low);
      circle.style.setProperty('--pct',Math.min(100,pct||0)+'%');
      circle.append(make('strong','',pct===null?'—':Number(pct.toFixed(1))+'%'),make('small','','of budget'));
      dial.append(circle,make('strong','',(pct===null?'Unknown':fmt(used))+' / '+fmt(cap)));
      const list=make('div','ml-categories');list.append(title('Space by category',rows.length+' categories'));
      const items=make('div','ml-bars');
      rows.forEach((r,i)=>{
        const b=ink(button('ml-cat',r.label+' · '+fmt(r.bytes),()=>{category=r.id;retention(data,fmt,open);}),
          [theme.low,theme.medium,'#bf9bf7',theme.high,'#5ed2ef'][i%5]);
        b.dataset.ml=r.id;b.setAttribute('aria-pressed',String(r===selected));
        b.append(make('span','',r.label),scale(r.bytes/Math.max(rows[0].bytes,1)),make('b','',r.bytes===null?'Unknown':fmt(r.bytes)));items.append(b);
      });
      list.append(items);
      const desc=make('div','ml-detail');
      const records=value(selected.records);
      const go=button('ml-go','Browse '+selected.label,()=>open(selected.id));go.textContent='View records →';
      desc.append(make('span','',selected.label),make('strong','',records==='—'?'Count unknown':records+' records'),
        make('small','',selected.oldest_at&&selected.newest_at?short(selected.oldest_at)+' – '+short(selected.newest_at)+' · bounds only':'No date range available'),go);
      root.append(dial,list,desc);
    });
  }
  return {findings,sensors,reports,retention};
})();
'''

LENSES_CSS = r'''

#workspace-setup .hz-prefhead{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:16px;font-size:15px;color:#ccdaee}
#workspace-setup .hz-prefhead a{color:#74efdc;padding:12px 0}
#workspace-setup .hz-display{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:2px 0 18px}
#workspace-setup .hz-display>div{background:#101f33;border:1px solid #30445c;border-radius:13px;padding:15px;display:grid;grid-template-columns:1fr 1fr;gap:6px}
#workspace-setup .hz-display strong{display:flex;align-items:center;gap:9px;grid-column:1/-1;color:#dbe7fa;font-size:15px;margin-bottom:6px}
#workspace-setup .hz-display :is(i,svg){width:22px;height:22px;color:#86ceff}
#workspace-setup .hz-display button{padding:8px 4px;border-radius:9px;border:1px solid transparent;min-height:41px;background:#091321;font-size:14px;color:#b9cce3}
#workspace-setup .hz-display button[aria-pressed=true]{border-color:#407576;background:#173c45;color:#7af4e2}
#workspace-setup .hz-display button:hover{border-color:#7af4e2}
@media(max-width:960px){#workspace-setup .hz-display{grid-template-columns:1fr;gap:7px}
 #workspace-setup .hz-display>div{grid-template-columns:1fr auto auto;align-items:center;padding:10px}
 #workspace-setup .hz-display strong{grid-column:1;font-size:13px;margin:0}
 #workspace-setup .hz-display button{min-width:68px}
}
@media(max-width:395px){#workspace-setup .hz-display :is(i,svg){display:none}
 #workspace-setup .hz-display button{min-width:57px;font-size:12px}}
#workspace-findings #desk-findings button.ml-event{border:1px solid transparent;background:transparent;box-shadow:none;border-radius:12px;padding:8px 2px}
#workspace-findings #desk-findings button.ml-event:is([aria-pressed=true],:hover,:focus-visible){border-color:var(--ink);background:#1b354b}
.shell #workspace-reports .reports-heading{padding-bottom:10px;margin:0 0 8px;border:none}
.shell #workspace-reports .reports-heading h2{margin:0 0 8px}
.shell #workspace-reports .reports-heading .eyebrow,.shell #workspace-setup .settings-heading .eyebrow{display:none}
.shell #workspace-reports .reports-heading p{margin:0}
.shell #workspace-reports .reports-context{padding:12px 15px}
.shell #workspace-reports .reports-desk{padding:10px 0}
.shell #workspace-reports :is(.reports-toolbar,.reports-feedback){margin:7px 0}
.shell #workspace-interfaces #integrations-title{font-size:24px;color:#edf6ff;letter-spacing:-.02em}
.shell #workspace-interfaces .workflow-overview{margin-top:12px}
.ml button.ml-node,.ml button.ml-report{border-color:#294158;background:#102136}
.ml .ml-reports-grid{position:relative}
@media(min-width:1200px){
 .shell #workspace-interfaces .ml-nodes{grid-template-columns:repeat(5,minmax(0,1fr))}
}
@media(max-width:550px){.ml .ml-nodes{grid-template-columns:1fr}}

.ml{--ink:#66ead8;--base:#101e31;--border:#293f57;--mute:#afc0d6;--white:#f1f7ff;
  box-sizing:border-box;min-width:0;max-width:100%;color:var(--white);background:radial-gradient(ellipse at 12% -100%,#1b466c,transparent 75%),linear-gradient(118deg,#0d2032,#0a1322);
  border:1px solid var(--border);border-radius:17px;margin:14px 0;padding:20px 23px;font:14px/1.4 Inter,"Segoe UI",Arial,sans-serif;font-variant-numeric:tabular-nums}
.ml[hidden]{display:none!important}
.ml *{min-width:0;box-sizing:border-box}
.ml .ml-head,.ml .ml-caption{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:5px 16px}
.ml .ml-head strong{font-size:17px;font-weight:600;letter-spacing:-.018em;color:var(--white)}
.ml .ml-head span,.ml .ml-caption small,.ml small{color:var(--mute);font-size:12px}
.ml .ml-caption{margin-top:10px;overflow-wrap:anywhere;color:#c5d7f4}
.ml button[class]{cursor:pointer;font:inherit;box-shadow:none;border:1px solid transparent;border-radius:11px;color:var(--white);background:transparent;min-height:42px;transition:background .13s,border-color .13s}
.ml button[class]:is(:hover,:focus-visible),.ml button[class][aria-pressed=true]{background:#1b354b;border-color:var(--ink);color:white}
.ml button[class]:focus-visible{outline:2px solid white;outline-offset:-4px}
.ml .ml-events{display:grid;position:relative;grid-auto-flow:column;grid-auto-columns:minmax(87px,1fr);overflow-x:auto;gap:4px;margin-top:11px;scrollbar-color:#3c6784 transparent;scrollbar-width:thin;
 background:repeating-linear-gradient(0deg,transparent 0 21px,#6ca2cd1a 21px 22px) center 33px/100% 88px no-repeat}
.ml .ml-event{display:grid;grid-template-rows:23px 88px 24px 18px;justify-items:center;align-items:center;gap:0;padding:8px 2px}
.ml .ml-event small:first-child{color:var(--ink);text-transform:capitalize}
.ml .ml-stem{display:grid;position:relative;justify-items:center;align-items:end;align-self:end;width:100%;height:100%;border-bottom:1px solid #52728b}
.ml .ml-stem:after{content:'';border-radius:50%;width:12px;height:12px;position:absolute;bottom:calc(var(--rise) - 6px);background:var(--ink);box-shadow:0 0 0 5px color-mix(in srgb,var(--ink) 18%,transparent),0 0 14px color-mix(in srgb,var(--ink) 42%,transparent)}
.ml .ml-stem:before{content:'';width:5px;height:var(--rise);background:linear-gradient(0deg,transparent,var(--ink))}
.ml .ml-event time{font-size:12px;white-space:nowrap;padding-top:6px}
.ml .ml-nodes,.ml .ml-reports-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,175px),1fr));gap:9px;margin-top:14px}
.ml .ml-node,.ml .ml-report{display:grid;align-content:center;justify-items:start;text-align:left;gap:4px;background:#102136;border-color:var(--border);padding:14px;overflow-wrap:anywhere}
.ml .ml-node{grid-template-columns:20px 1fr;gap:4px 9px}
.ml .ml-node i{display:block;grid-row:1/3;align-self:center;justify-self:center;border:2px solid var(--ink);width:11px;height:11px;border-radius:50%;background:color-mix(in srgb,var(--ink) 28%,#091420);box-shadow:0 0 0 4px color-mix(in srgb,var(--ink) 13%,transparent),0 0 10px color-mix(in srgb,var(--ink) 17%,transparent)}
.ml .ml-node span{color:var(--ink);font-size:12px}
.ml .ml-reports-grid{display:flex;overflow:auto;scrollbar-width:thin}
.ml .ml-report{flex:1 0 min(155px,82%);max-width:340px;grid-template-columns:1fr;font-size:13px;gap:3px}
.ml .ml-report .ml-track{margin-top:8px}
.ml .ml-track{width:100%;display:block;height:6px;border-radius:9px;background:#23374d}
.ml .ml-track>i{display:block;border-radius:9px;height:100%;background:var(--ink)}
.ml .ml-retention{display:grid;grid-template-columns:minmax(150px,1fr) minmax(300px,3fr) minmax(160px,1.1fr);gap:28px;align-items:center}
.ml .ml-gauge,.ml .ml-detail{display:grid;justify-items:center;gap:12px;text-align:center;overflow-wrap:anywhere}
.ml .ml-gauge>strong{font-size:13px;color:#c3d9e9}
.ml .ml-ring{position:relative;width:138px;height:138px;border-radius:100%;background:conic-gradient(var(--ink) var(--pct),#25394f 0);display:grid;place-content:center;gap:1px}
.ml .ml-ring:before{content:'';position:absolute;inset:9px;background:#0c1928;border-radius:50%;box-shadow:0 0 0 2px #101c2a}
.ml .ml-ring>*{position:relative}
.ml .ml-ring strong{font-size:26px;line-height:1.25;letter-spacing:-.05em}
.ml .ml-detail{justify-items:start;text-align:left;gap:6px;color:#c3d5ea}
.ml .ml-detail strong{font-size:21px;color:#eaf5ff;letter-spacing:-.03em}
.ml .ml-go{margin-top:8px;padding:9px 16px;background:#79ebd8!important;font-weight:650!important;color:#001f27!important}
.ml .ml-go:hover{background:#a0f8e9!important}
.ml .ml-bars{display:grid;gap:2px;max-height:232px;overflow:auto;margin-top:8px;scrollbar-width:thin;scrollbar-color:#34567a transparent}
.ml .ml-cat{display:grid;grid-template-columns:1.4fr 1fr auto;text-align:left;padding:9px 12px;align-items:center;gap:14px;overflow-wrap:anywhere}
.ml .ml-cat span,.ml .ml-cat b{font-size:13px}.ml .ml-cat b{min-width:75px;text-align:right}
.shell .workspace-view :is(.reports-heading,.fw-heading,.storage-head,.settings-heading,.integrations-heading) h2{
 color:#f0f7ff;letter-spacing:-.035em;font:600 clamp(24px,2.1vw,33px)/1.2 Inter,"Segoe UI",Arial,sans-serif}
.shell #workspace-setup .settings-console,.shell #workspace-interfaces .integrations-panel,.shell #storage-evidence{background:#0a1625;border:1px solid #25384d;border-radius:17px}
.shell #workspace-setup .settings-overview{background:none;border:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.shell #workspace-setup .settings-overview>a,.shell #workspace-interfaces .workflow-overview-item{
  --icon:#72ead7;position:relative;border:1px solid #294358;border-radius:14px;
  background:radial-gradient(ellipse at 0% -90%,color-mix(in srgb,var(--icon) 29%,transparent),transparent 81%),#101e31;padding:18px}
.shell #workspace-setup .settings-overview>a:nth-child(2){--icon:#baa9ff}
.shell #workspace-setup .settings-overview>a:nth-child(3){--icon:#88baff}
.shell #workspace-setup .settings-overview>a:hover,.shell #workspace-interfaces .workflow-overview-item:is(:hover,[aria-pressed=true]){
  border-color:var(--icon);box-shadow:inset 0 -2px var(--icon)}
.shell #workspace-setup .settings-overview>a span{color:var(--icon);font-size:14px;font-weight:600}
.shell #workspace-setup .settings-overview>a strong{font-size:18px;color:#f0f7ff;letter-spacing:-.02em}
.shell #workspace-setup .settings-nav a{border-radius:11px;min-height:46px}
.shell #workspace-setup .settings-nav a[aria-selected=true]{background:#133a44;color:#86f7e5}
.shell #workspace-setup .settings-nav-number{display:none}
.shell #workspace-setup .settings-nav a{grid-template-columns:minmax(0,1fr) auto}
.shell #workspace-setup .settings-overview svg{width:28px;height:28px;color:var(--icon);margin-bottom:9px}
.shell #workspace-interfaces .workflow-overview{gap:10px;background:none;overflow:visible;border:none}
.shell #workspace-interfaces .workflow-overview-item{padding:15px;gap:6px}
.shell #workspace-interfaces .workflow-overview-item>strong{font-size:28px;color:var(--icon)}
.shell #workflows-show-attention{--icon:#ffc079!important}
.shell #workflows-show-saved_result{--icon:#b9a8fd!important}
.shell #workflows-show-ALL{--icon:#89bdfe!important}
.shell #workspace-interfaces .integration-card,.shell #workspace-findings #fw-brief,.shell .reports-context,
.shell #workspace-setup .settings-category>.settings-check{border:1px solid #27405a;background:#0e1f30;border-radius:13px}
@media(max-width:960px){
 .ml .ml-retention{grid-template-columns:1fr 2fr;gap:16px}
 .ml .ml-detail{grid-column:1/-1;grid-template-columns:1fr auto;align-items:center}.ml .ml-detail small{grid-column:1/2}
 .ml .ml-go{grid-column:2;grid-row:1/4}
}
@media(max-width:680px){
 .ml{padding:14px;margin:10px 0}.ml .ml-head strong{font-size:16px}
 .ml .ml-retention{display:flex;flex-direction:column;align-items:stretch}
 .ml .ml-gauge{grid-template-columns:90px 1fr;align-items:center}
 .ml .ml-ring{width:88px;height:88px}.ml .ml-ring strong{font-size:18px}.ml .ml-ring:before{inset:6px}
 .ml .ml-cat{grid-template-columns:1fr auto;gap:6px 9px}.ml .ml-cat .ml-track{grid-area:2/1/3/-1}
 .ml .ml-detail strong{font-size:17px}.ml .ml-go{font-size:13px!important;padding:9px}
 .ml .ml-nodes{grid-template-columns:1fr 1fr}.ml .ml-node{grid-template-columns:auto 1fr;padding:12px;gap:3px 8px}
 .ml .ml-node>span{grid-column:1/-1}
 .shell #workspace-setup .settings-overview{grid-template-columns:1fr;gap:9px}
 .shell #workspace-setup .settings-overview>a{padding:14px;display:grid;grid-template-columns:34px 1fr;gap:4px 10px}
 .shell #workspace-setup .settings-overview svg{grid-row:1/4;align-self:center}
 .shell #workspace-setup .settings-overview>a :is(span,strong,small){grid-column:2}
 .shell #workspace-interfaces .workflow-overview{grid-template-columns:repeat(2,minmax(0,1fr))}
}
'''
