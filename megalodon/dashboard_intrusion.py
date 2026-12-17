"""Read-only station view of the already validated Findings page."""


def _station(x, y, label, color):
    slots = ''.join(
        f'<path d="M4 {i}l32 10" stroke="#345569" stroke-width="5"/>'
        f'<path d="M6 {i}l5 1.5m3 1l2 .6" stroke="{color}" stroke-width="2"/>'
        for i in range(9, 58, 8)
    )
    return f'''<g transform="translate({x} {y})">
    <path fill="#0d2030" stroke="{color}" d="M0 0l40 13v65L0 65Z"/>
    <path fill="#142f42" stroke="#547183" d="M40 13L70 0v65L40 78Z"/>
    <path fill="#315064" stroke="{color}" d="M0 0l30 -13L70 0L40 13Z"/>
    {slots}<text x="35" y="-26" text-anchor="middle" fill="{color}">{label}</text></g>'''


_RACKS = ''.join(_station(*args) for args in (
    (65, 82, '01 / TRAFFIC', '#64e6f1'), (236, 48, '02 / SENSORS', '#74edbb'),
    (494, 48, '03 / LIBRARY', '#c2afff'), (665, 82, '04 / RESPONSE', '#ffbf79'),
))

# Static projection so importing the HUD never runs a detector. The parity test
# compares every case and the result digest with the bundled offline replay.
_IMPACT_DIGEST = "90223c821d8d1f70777147829d53f7a16713f8978f3ce4fb19f162916e926e23"
_IMPACT = {
    "preserve": {
        "matched": [
            "scan-authorized-inventory",
            "ftp-passive-data",
            "service-repeat-one-port",
            "dns-long-legitimate"
        ],
        "quiet": [
            "web-handshakes-routine",
            "dns-routine-short"
        ]
    },
    "labelled_behavior": {
        "matched": [
            "syn-burst-single-source",
            "scan-fast-tcp",
            "dns-tunnel-long-labels"
        ],
        "quiet": [
            "syn-flood-distributed",
            "syn-flood-slow",
            "scan-slow",
            "scan-distributed",
            "dns-tunnel-short-labels"
        ]
    },
    "uncertain": {
        "matched": [
            "browser-many-connections",
            "dns-single-long"
        ],
        "quiet": [
            "mixed-background-unlabelled"
        ]
    },
    "incomplete": {
        "matched": [
            "scan-with-damaged-rows"
        ],
        "quiet": []
    }
}


def _impact_preview():
    rows = []
    matched = total = 0
    for group, title, explanation in (
        ('preserve', 'Keep running', 'An authorized inventory scan can correctly trigger an alert. Interrupting it could still disrupt work.'),
        ('labelled_behavior', 'Other positive labels', 'A quiet case had no finding from any rule. A match does not prove prevention.'),
        ('uncertain', 'Uncertain labels', 'Excluded from scoring because labels are missing or indeterminate.'),
        ('incomplete', 'Incomplete replay', 'Excluded from scoring because three records were refused.'),
    ):
        hits, quiet = _IMPACT[group]['matched'], _IMPACT[group]['quiet']
        count = len(hits) + len(quiet)
        matched += len(hits)
        total += count
        marks = '<i></i>' * len(hits) + '<i class="quiet"></i>' * len(quiet)
        items = ''.join(
            f'<li><span>{status}</span> {case}</li>'
            for status, cases in (('Matched', hits), ('Quiet', quiet)) for case in cases
        )
        rows.append(f"""<details class="impact-{group}">
          <summary>{title}<span>{len(hits)} of {count} matched</span>
          <b aria-hidden="true">{marks}</b></summary>
          <p>{explanation}</p><ul>{items}</ul></details>""")
    return f"""<details id="ids-impact">
      <summary>Protection simulator · {total} synthetic cases</summary>
      <p>Offline example only. Changing the selected finding has no effect here.
      No firewall action is available in this preview.</p>
      <div class="impact-pair">
        <div>Observe only<strong>0 of {total}</strong>cases interrupted</div>
        <div>Interrupt on any alert<strong>{matched} of {total}</strong>hypothetical interruptions</div>
      </div>
      <p>Each mark represents one case. Filled marks show at least one alert.
      Expand a row to inspect the case IDs. Three of the ten matches are excluded from scoring.</p>
      {''.join(rows)}
      <p>synthetic-labelled-v1 · Fixed replay snapshot · Actual impact unknown</p>
    </details>"""


INTRUSION_HTML = '''
<button type="button" id="ids-toggle" aria-controls="ids-room" aria-expanded="false">Intrusion Detection</button>
<section id="ids-room" aria-label="Intrusion detection" hidden>
 <header><div><small>OPERATIONS ROOM　 /　 READ ONLY</small><h3 id="ids-title">Intrusion Detection</h3></div>
 <label>Observation on this page<select id="ids-case"></select></label></header>
 <p id="ids-status" role="status"></p>
 ''' + _impact_preview() + '''
 <details id="ids-workspace">
  <summary>Synthetic replay · Temporary workspace share</summary>
  <p>Training example only · Independent of your selected observation. No model or host action runs.</p>
  <ol>
   <li><b>−6 s</b> Child process started</li>
   <li><b>0 s</b> AI workspace shared on all interfaces · ELEVATED</li>
   <li><b>+9 s</b> Workspace root changed</li>
   <li><b>+24 s</b> Listener closed · CLOSED</li>
  </ol>
  <details><summary>Review 3 simulated AI decisions</summary>
   <p><b>0 s · DENY</b> No owner binding recorded. No request sent.</p>
   <p><b>+9 s · ERROR</b> Request sent. Whether a response arrived is unknown.</p>
   <p><b>+24 s · ABSTAIN</b> No approved material. No request sent.</p>
  </details>
  <details><summary>What remains unknown?</summary>
   <p>One duplicate observation collapsed. One observation excluded after closure.
   The receipts provide no independent corroboration. Network reach, disclosure and AI involvement remain unknown.
   Closure does not establish who changed the workspace or why.</p>
  </details>
 </details>
 <div id="ids-display" hidden>
 <div class="ids-stage">
 <svg viewBox="0 0 800 236" aria-hidden="true" focusable="false">
 <path d="M0 134L400 33L800 134L400 235Z" fill="#0d2637" stroke="#345866"/>
 <path d="M0 158L400 57L800 158M0 184L400 83L800 184M0 210L400 109L800 210M100 108L500 210M200 83L600 184M300 58L700 159M700 108L300 210M600 83L200 184M500 58L100 159" fill="none" stroke="#1b4054"/>
 <path class="ids-lines" d="M100 140L258 184L400 145M270 110L400 145M530 110L400 145M700 140L542 184L400 145" fill="none" stroke="#6bdce1" stroke-width="2"/>
 ''' + _RACKS + '''
 <path d="M326 152l74 -28 74 28v16l-74 28 -74 -28Z" fill="#18394b" stroke="#7de2ef"/>
 <ellipse cx="400" cy="151" rx="74" ry="26" fill="#081c2c" stroke="#76ecdc"/>
 <ellipse cx="400" cy="151" rx="56" ry="19" fill="#11434b" stroke="#76ecdc"/>
 <path d="M348 88h104v47H348Z" fill="#0b1c30" stroke="#70dede" stroke-width="2"/>
 <text id="ids-level" x="400" y="117" text-anchor="middle" fill="#fff"></text>
 </svg>
 <div id="ids-band" aria-hidden="true"></div>
 <div id="ids-counts"></div></div>
 <div id="ids-switch" role="group" aria-label="Inspection stations">
 <button type="button" id="ids-traffic">01　Traffic</button>
 <button type="button" id="ids-sensors">02　Sensors</button>
 <button type="button" id="ids-library">03　Known exploits</button>
 <button type="button" id="ids-response">04　Protections &amp; tests</button>
 </div>
 <section id="ids-replay" aria-label="Recorded packet timeline" hidden>
  <div class="ids-replay-head"><strong>Packet replay</strong><span id="ids-position"></span></div>
  <div id="ids-ticks" aria-hidden="true"></div>
  <input type="range" id="ids-step" min="0" step="1" aria-label="Recorded packet" />
  <div class="ids-replay-head"><button type="button" id="ids-back">← Earlier</button>
   <button type="button" id="ids-anchor">Linked packet</button>
   <button type="button" id="ids-next">Later →</button></div>
  <p id="ids-frame" role="status"></p>
  <small>Each mark is one returned packet, spaced by record order. Teal goes from source to destination, violet returns. Equal timestamps use record ID order. Nearby packets can belong to other exchanges.</small>
 </section>
 <div id="ids-readout"></div>
 <footer>One dot per page observation. Red means high or critical, amber medium, green low and gray unknown. The ring marks your selection. Lines illustrate review, not live traffic. A finding alone cannot confirm an intrusion.
 <a href="#fw-case-title">Inspect evidence ↓</a>　<a href="#security-lab-title">Security lab ↗</a></footer>
 </div>
</section>
'''

INTRUSION_CSS = '''
#ids-workspace{margin:0 16px 14px;padding:0 14px;background:#102438;border:1px solid #36596c;border-radius:8px;overflow-wrap:anywhere;color:#deecfa}
#ids-workspace summary{display:list-item;cursor:pointer;padding:12px 0;color:#99eee3;font-weight:600}
#ids-workspace ol{list-style:none;padding:0 0 0 12px;border-left:2px solid #548aa9}
#ids-workspace li{padding:6px 0}
#ids-workspace b{display:inline-block;min-width:5em;color:#ffd18b}
#ids-workspace details{border-top:1px solid #36596c}
#ids-impact{margin:0 16px 14px;background:#102438;border:1px solid #36596c;border-radius:8px;padding:0 14px}
#ids-impact summary{display:list-item;cursor:pointer;padding:13px 0;color:#99eee3;font-weight:600;line-height:1.5}
#ids-impact p,#ids-impact li{color:#c3d9e5;line-height:1.55;font-size:.92rem;margin:6px 0 12px}
#ids-impact .impact-pair{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(200px,100%),1fr));gap:8px;margin:12px 0}
.impact-pair div{background:#081725;padding:14px;border-radius:6px;color:#d5e7f2}
.impact-pair strong{display:block;color:#7ce6c0;font:700 1.6rem/1.5 monospace}
.impact-pair div+div strong{color:#ffc37d}
#ids-impact details{border-top:1px solid #36596c;--ink:#b0c2d1}
#ids-impact .impact-preserve{--ink:#ffc37d}
#ids-impact .impact-labelled_behavior{--ink:#ff929b}
#ids-impact details summary{color:var(--ink)}
#ids-impact summary span{display:inline-block;margin-left:12px;color:#eefaff;font:500 .9rem monospace}
#ids-impact b{display:grid;grid-template-columns:repeat(8,1fr);gap:5px;margin-top:8px}
#ids-impact i{background:var(--ink);height:9px;border-radius:2px}
#ids-impact i.quiet{background:transparent;border:1px solid var(--ink)}
#ids-impact ul{padding:0;list-style:none}
#ids-impact li span{display:inline-block;min-width:5em;color:var(--ink);font-weight:bold}
#ids-toggle{margin:10px 0;background:#102c3d;color:#95f6eb;border:1px solid #427784;border-radius:6px;padding:10px 18px}
#ids-room{background:#081725;color:#e6f6ff;border:1px solid #345568;border-radius:12px;overflow:hidden;margin-bottom:20px;overflow-wrap:anywhere}
#ids-room header,#ids-room footer,#ids-status,#ids-readout{padding:14px 18px}
#ids-room header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px}
#ids-room small,#ids-room dt,#ids-room footer,#ids-status{color:#b1cbd9;font-size:.88rem;line-height:1.55}
#ids-room small{color:#80efdb;letter-spacing:.12em;font:600 .78rem monospace}
#ids-room h3{font-size:1.5rem}
#ids-room label{width:min(100%,360px);min-width:0}
#ids-case{display:block;width:100%;margin-top:5px;background:#122d40;color:white;padding:9px}
#ids-status{padding-top:0}
.ids-stage{background:radial-gradient(ellipse at center,#164051,#07121f 76%);border-block:1px solid #274356}
.ids-stage svg{width:100%;max-width:960px;display:block;margin:14px auto 0;font:bold 14px monospace;letter-spacing:.06em}
#ids-switch,#ids-counts,#ids-readout dl{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1px}
#ids-band{display:flex;justify-content:center;gap:5px;padding:8px;flex-wrap:wrap}
#ids-band i{border-radius:50%;background:#91a4b8;width:9px;height:9px}
#ids-band .medium{background:#ffce7d}
#ids-band .low{background:#74edbb}
#ids-band .high,#ids-band .critical{background:#ff827a}
#ids-band .chosen{outline:1px solid white;outline-offset:2px}
#ids-counts span{padding:12px;text-align:center;font:600 .9rem monospace;color:#92efe0}
#ids-switch button{border:none;border-bottom:3px solid transparent;border-radius:0;background:#12283a;color:#c6dcea;padding:12px 5px;white-space:normal;min-width:0}
#ids-switch button[aria-pressed=true]{background:#16444d;color:white;border-color:#75edde}
#ids-replay{margin:14px 18px 0;padding:14px;background:#0e2132;border:1px solid #355365;border-radius:8px}
.ids-replay-head{display:flex;flex-wrap:wrap;justify-content:space-between;gap:6px}
#ids-replay button{background:#19394a;color:#dffaff;border:1px solid #427084;border-radius:6px;padding:9px}
#ids-replay button:disabled{opacity:.55}
#ids-replay small{font:inherit;font-size:.84rem;color:#b5cbd9;letter-spacing:normal}
#ids-frame{padding:12px 0;color:#ecfcff;font:600 .94rem/1.6 monospace}
#ids-ticks{display:flex;gap:4px;margin:16px 0 0}
#ids-ticks i{flex:1;min-width:0;height:12px;border-radius:2px;background:#67e6cc}
#ids-ticks .reverse{background:#b49cff}
#ids-ticks .current{outline:2px solid white;outline-offset:1px}
#ids-step{width:100%;margin:0 0 6px;min-height:32px;padding:0;accent-color:#8be7ed}
#ids-readout dl{margin:8px 0;gap:8px}
#ids-readout dl div{background:#102739;padding:12px;border-radius:6px}
#ids-readout dd{margin:4px 0;font:600 .96rem/1.45 monospace;color:#ecfcff}
#ids-readout p{color:#c6dbea}
#ids-room footer{border-top:1px solid #274356}
#ids-room a{color:#86efe3}
#ids-room :focus-visible{outline:2px solid #fff;outline-offset:-3px}
@media(prefers-reduced-motion:no-preference){
.ids-lines{stroke-dasharray:6 6;animation:ids-trace 1.6s linear 2}
@keyframes ids-trace{to{stroke-dashoffset:-48}}
}
@container(max-width:760px){
#ids-switch,#ids-counts,#ids-readout dl{grid-template-columns:repeat(2,minmax(0,1fr))}
.ids-stage svg{font-size:17px;letter-spacing:0}
}
'''

INTRUSION_JS = r'''
 let station='traffic', optionsKey=null;
 const stations=['traffic','sensors','library','response'];
 const room=el('ids-room'), picker=el('ids-case'), toggle=el('ids-toggle');
 const step=el('ids-step'),replay=el('ids-replay');
 let replayKey=null,frame=0;
 function renderReplay(d){
   const p=d?.linked_packet,c=d?.conversation;
   const key=p&&c&&c.records.length?JSON.stringify([d.finding.id,p,c]):null;
   replay.hidden=key===null||station!=='traffic';
   if(key===null){
     replayKey=null;
     el('ids-frame').textContent='';
     el('ids-position').textContent='';
     el('ids-ticks').replaceChildren();
     step.setAttribute('aria-valuetext','');
     step.max='0';
     step.value='0';
     return;
   }
   const rows=orderedPackets(p,c);
   if(key!==replayKey){
     replayKey=key;
     frame=rows.indexOf(p);
   }
   if(replay.hidden)return;
   const row=rows[frame],reverse=row.direction==='reverse';
   const position=(frame+1)+' / '+rows.length+(c.truncated?' · Truncated':'');
   const info=[row.observed_at,conversationOffset(row.observed_at,p.observed_at),
     row===p?'Linked packet':'Nearby packet', 'Record '+row.id,
     reverse?'Destination → source':'Source → destination',
     row.byte_count+' bytes',row.tcp_flags.join(', ')].filter(Boolean).join(' · ');
   step.max=String(rows.length-1);
   step.value=String(frame);
   step.setAttribute('aria-valuetext',position+' · '+info);
   el('ids-back').disabled=frame===0;
   el('ids-next').disabled=frame===rows.length-1;
   el('ids-position').textContent=position;
   el('ids-ticks').replaceChildren(...rows.map((r,i)=>node('i',undefined,
     (r.direction==='reverse'?'reverse':'forward')+(i===frame?' current':''))));
   if(el('ids-frame').textContent!==info)el('ids-frame').textContent=info;
 }
 function moveFrame(index){
   if(replay.hidden||!Number.isInteger(index)||index<0||index>Number(step.max))return;
   frame=index;
   intrusion();
 }
 step.addEventListener('input',()=>moveFrame(Number(step.value)));
 el('ids-back').addEventListener('click',()=>moveFrame(frame-1));
 el('ids-next').addEventListener('click',()=>moveFrame(frame+1));
 el('ids-anchor').addEventListener('click',()=>{replayKey=null;intrusion();});
 function intrusion(){
   if(toggle.getAttribute('aria-expanded')!=='true')return;
   const ready=Boolean(fresh()&&visible()&&!S.navigating&&!S.pending&&
     ['available','partial'].includes(S.feed.state));
   const rows=ready?S.feed.items:[];
   const d=ready&&S.detail?.finding.id===S.selected?S.detail:null;
   renderReplay(d);
   const f=d?.finding;
   const key=JSON.stringify(rows.map(r=>[r.id,r.title,r.severity]));
   if(optionsKey!==key){
     optionsKey=key;
     picker.replaceChildren(...rows.map(r=>{
       const option=node('option',r.severity.toUpperCase()+' · '+r.title);
       option.value=r.id;
       return option;
     }));
   }
   if(picker.value!==(f?.id||''))picker.value=f?.id||'';
   picker.disabled=!rows.length;
   const display=el('ids-display'), output=el('ids-readout');
   display.hidden=!d;
   const status=!ready?'No current page to display. Check the range and coverage above.':
     !d?'Choose a finding to inspect its recorded evidence.':
     [f.title,utc(f.observed_at),S.feed.state==='partial'?'Partial page':'Returned page',
      rows.some(r=>r.id===f.id)?'':'Selection outside this page'].filter(Boolean).join(' · ');
   if(el('ids-status').textContent!==status)el('ids-status').textContent=status;
   if(!d){
     output.replaceChildren();
     el('ids-counts').replaceChildren();
     el('ids-band').replaceChildren();
     el('ids-level').textContent='';
     return;
   }
   el('ids-band').replaceChildren(...rows.map(r=>node('i',undefined,r.severity+(r.id===f.id?' chosen':''))));
   el('ids-level').textContent=f.severity.toUpperCase();
   el('ids-counts').replaceChildren(...['detector','sensor','pattern'].map((kind,i)=>
     node('span',rows.filter(r=>r.kind===kind).length+' '+['detector findings','sensor alerts','patterns'][i])),
     node('span',rows.filter(r=>['critical','high'].includes(r.severity)).length+' high / critical'));
   const grid=node('dl');
   function fact(label,value){
     const box=node('div');
     box.append(node('dt',label),node('dd',value??'Unknown'));
     grid.append(box);
   }
   const p=d.linked_packet, c=d.conversation, a=d.capture, ref=d.reference_context?.reference;
   let note;
   if(station==='traffic'){
     if(p){
       fact('From',roomEndpoint(p.src_ip,p.src_port));
       fact('To',roomEndpoint(p.dst_ip,p.dst_port));
       fact('Protocol / flags',[p.protocol,...p.tcp_flags].join(' · '));
       fact('Reported bytes',p.byte_count);
       fact('Event / run',p.id+' / '+p.run_id);
       fact('Recorded source',p.source+' · '+p.run_status);
       fact('Nearby forward',c?.records.filter(r=>r.direction==='forward').length);
       fact('Nearby reverse',c?.records.filter(r=>r.direction==='reverse').length);
       note=c?'Nearby metadata only · '+utc(c.start)+' to '+utc(c.end)+(c.truncated?' · Truncated':''):
         'No conversation window supplied. Direction and port labels cannot establish intent.';
     }else{
       fact('Subject',f.subject);
       fact('Source',f.source);
       fact('Kind',kinds[f.kind]);
       fact('References',d.evidence_refs.length);
       note='No qualified packet link. Nearby activity has not been attributed to this observation.';
     }
   }else if(station==='sensors'){
     fact('Source',f.source);
     fact('Recorded label',f.severity);
     const rule=d.facts.rule??d.facts.sensor;
     fact('Rule / sensor',text(rule,256)?rule:null);
     fact('Assessment',reviewLabels[f.review_state]);
     if(a){
       fact('Interface',a.interface);
       fact('Received',a.interface_received);
       fact('Dropped',a.dropped);
       fact('Skipped',a.skipped);
     }
     const measurements=d.facts.recorded_evidence;
     if(object(measurements)){
       for(const [label,value] of Object.entries(measurements).filter(([,v])=>
         typeof v==='number'||typeof v==='boolean').slice(0,8))fact(label,factValue(value));
     }
     note=[f.summary,f.severity_basis,d.gaps[0]].filter(Boolean).join(' · ');
   }else if(station==='library'){
     fact('Known Exploited Vulnerabilities',ref?.source==='kev'?ref.identifier:'No KEV reference supplied');
     fact('Reference source',ref?.source.toUpperCase());
     fact('Edition',ref?.edition);
     fact('Identifier',ref?.identifier);
     note=(ref?ref.title:'Local reference status · '+(d.reference_context?.state||'unavailable'))+
       '. Catalog context alone cannot establish an affected version, an exploit attempt or a successful intrusion.';
   }else{
     const defense=S.feed.defense;
     fact('Audit ready',defense.audit_ready?'Yes':'No');
     fact('Response job',defense.job.state);
     fact('Managed entries',defense.active.length);
     fact('Needs review',defense.active.filter(r=>r.state==='needs_review').length);
     fact('Recorded applied',defense.active.filter(r=>r.state==='applied').length);
     fact('Expiry elapsed',defense.active.filter(r=>r.state==='expiry_elapsed').length);
     fact('Finding review',reviewLabels[f.review_state]);
     fact('Linked test result','Unavailable');
     fact('Packet reference check',p?'Linked':'No link supplied');
     fact('Capture receipt check',a?'Matched':'No receipt supplied');
     fact('Conversation check',c?(c.truncated?'Partial window':'Window linked'):'No window supplied');
     fact('Evidence gaps',d.gaps.length);
     note='Response totals describe the returned system records. They do not verify current protection or a response to this finding. The security lab uses hypothetical outcomes.';
   }
   output.replaceChildren(grid,node('p',note));
 }
 toggle.addEventListener('click',()=>{
   room.hidden=toggle.getAttribute('aria-expanded')==='true';
   toggle.setAttribute('aria-expanded',String(!room.hidden));
   if(room.hidden)renderReplay(null);
   intrusion();
 });
 for(const name of stations){
   const button=el('ids-'+name);
   button.setAttribute('aria-pressed',String(name===station));
   button.addEventListener('click',()=>{
     el('ids-'+station).setAttribute('aria-pressed','false');
     station=name;
     button.setAttribute('aria-pressed','true');
     intrusion();
   });
 }
 picker.addEventListener('change',()=>{
   if(fresh()&&!S.pending&&!S.navigating&&S.feed.items.some(r=>r.id===picker.value))select(picker.value);
 });
'''
