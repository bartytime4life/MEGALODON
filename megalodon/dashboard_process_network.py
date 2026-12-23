"""Review-only presentation for this account's programs that hold network sockets."""
import json

from .process_network import HASH_STATUSES, MAX_GAPS, MAX_HASH_FILE, MAX_PROGRAMS, MAX_REMOTES, RULES, SCHEMA

PROCESS_NETWORK_HTML = r'''
    <h6 id="process-network-title">Programs on the network</h6>
    <p class="support-config-note">Read-only map of this account's TCP and UDP sockets to the programs holding them, grouped by executable. Socket counts do not measure traffic volume. Command lines are never read, and nothing is stopped or changed. Processes of other accounts and of root are not visible, and loopback-only sockets are left out. Flags describe the program group, not a specific remote peer. Updates can replace running programs, and installers can run from temporary folders.</p>
    <div id="process-network-review" aria-labelledby="process-network-title"><p>Programs on the network have not been checked.</p></div>
'''

PROCESS_NETWORK_CSS = r'''
#process-network-review { min-width:0; overflow-wrap:anywhere; }
#process-network-review > details { border-top:1px solid #3e6877; padding:.8rem 0; }
#process-network-review summary { cursor:pointer; min-height:44px; line-height:1.6; color:#edf7fa; }
#process-network-review .program-reason, #process-network-review .program-gap { display:block; color:#ffcf8d; }
#process-network-review .program-weight { display:block; color:#acbeff; font-size:.82rem; font-variant-numeric:tabular-nums }
#process-network-review summary progress { display:block; margin-top:6px; height:6px }
#process-network-review summary progress::-webkit-progress-value { background:linear-gradient(90deg,#898bfa,#b8ceff) }
#process-network-review summary progress::-moz-progress-bar { background:#acbeff }
#process-network-review summary:focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; }
#process-network-review .socket-share { display:grid; grid-template-columns:5.5rem minmax(0,1fr) min(40%,9rem); align-items:center; gap:.7rem; margin:.6rem 0; font-size:.84rem; font-variant-numeric:tabular-nums; }
#process-network-review .socket-share progress { min-width:0; appearance:none; }
#process-network-review .socket-share b { color:#96eadc; text-align:right; overflow-wrap:anywhere; }
#process-network-review dl { margin:.4rem 0; }
#process-network-review dt { font-weight:700; margin-top:.4rem; }
#process-network-review dd { margin:0; line-height:1.6; }
#process-network-review li { margin:.4rem 0; line-height:1.6; }
'''

PROCESS_NETWORK_JS = r'''
function processPending(p){return !!p&&typeof p==='object'&&!Array.isArray(p)&&Object.keys(p).sort().join()==='action_authority,schema,state'
  &&p.schema===__SCHEMA__&&p.state==='pending'&&p.action_authority==='none';}
function validProcessNetwork(p) {
  const text=hudReviewText, stamp=hudReviewStamp, count=hudReviewCount, keys=hudReviewKeys;
  const endpoint=s=>typeof s==='string'&&s.length<=64&&/^((\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:.]+\]):\d{1,5}$/.test(s);
  const rules=__RULES__;
  const program=r=>keys(r,['program','executable','parent','processes','established','listening','other','remotes','remotes_total','flags','sha256','hash_status'])
    &&__HASH_STATUSES__.includes(r.hash_status)&&(r.hash_status==='hashed'?/^[0-9a-f]{64}$/.test(r.sha256):r.sha256===null)
    &&text(r.program,256)&&text(r.executable,256)&&text(r.parent,256)&&count(r.processes)&&r.processes>0
    &&count(r.established)&&count(r.listening)&&count(r.other)&&r.established+r.listening+r.other>0
    &&Array.isArray(r.remotes)&&r.remotes.length<=__REMOTES__&&r.remotes.every(endpoint)&&new Set(r.remotes).size===r.remotes.length
    &&count(r.remotes_total)&&r.remotes_total>=r.remotes.length
    &&Array.isArray(r.flags)&&r.flags.length<=Object.keys(rules).length&&r.flags.every(f=>Object.hasOwn(rules,f))&&new Set(r.flags).size===r.flags.length;
  return keys(p,['schema','reviewed_at','programs','programs_total','flagged_total','processes_reviewed','tables_complete','scan_complete','gaps','action_status','action_authority'])
    &&p.schema===__SCHEMA__&&p.action_authority==='none'&&p.action_status==='not_attempted'&&stamp(p.reviewed_at)
    &&Array.isArray(p.programs)&&p.programs.length<=__PROGRAMS__&&p.programs.every(program)
    &&count(p.programs_total)&&p.programs_total>=p.programs.length&&count(p.flagged_total)&&p.flagged_total<=p.programs_total
    &&p.flagged_total>=p.programs.filter(r=>r.flags.length).length&&count(p.processes_reviewed)
    &&typeof p.tables_complete==='boolean'&&typeof p.scan_complete==='boolean'
    &&Array.isArray(p.gaps)&&p.gaps.length<=__GAPS__&&p.gaps.every(g=>text(g,256));
}
function renderProcessNetwork(panel, payload) {
  if(!panel)return;
  const node=hudTextNode;
  const time=s=>s.replace('T',' ').replace('Z',' UTC');
  if(!payload||payload.schema!==__SCHEMA__||payload.action_authority!=='none'){
    panel.replaceChildren(node('p','Programs on the network are unavailable.'));return;
  }
  if(processPending(payload)){
    panel.replaceChildren(node('p','Reviewing programs on the network. Results appear at the next status check.'));return;
  }
  if(!validProcessNetwork(payload)){
    panel.replaceChildren(node('p','Programs on the network could not be read on this PC.'));return;
  }
  const rules=__RULES__,labels={EXECUTABLE_DELETED:'Program file deleted',EXECUTABLE_IN_MEMORY:'Program runs from memory',EXECUTABLE_IN_TEMPORARY:'Program in a temporary folder',STDIO_SHELL_ON_NETWORK:'Possible reverse shell: shell input/output on the network',PIPED_TO_SHELL:'Network connection piped into a shell',SHELL_HOLDS_SOCKET:'Shell holds a network connection',STDIO_ON_NETWORK:'Program input/output on the network'};
  const children=[node('p',`${payload.programs_total} ${payload.programs_total===1?'program':'programs'} observed with network sockets · ${payload.flagged_total} ${payload.flagged_total===1?'needs':'need'} review · ${payload.processes_reviewed} of this account's processes reviewed · checked ${time(payload.reviewed_at)}`)];
  if(!payload.tables_complete||!payload.scan_complete){
    const gap=node('p','Partial review · '+[
      !payload.tables_complete?'Socket tables incomplete.':'',
      !payload.scan_complete?'Process scan incomplete.':'',
      'Other programs or connections may be missing.'
    ].filter(Boolean).join(' '));
    gap.className='program-gap';children.push(gap);
  }
  if(!payload.programs_total)children.push(node('p','No non-loopback sockets were observed for this account during this check.'));
  else if(!payload.programs.length)children.push(node('p','Program details are unavailable for this check.'));
  const percent=new Intl.NumberFormat(undefined,{style:'percent',maximumFractionDigits:1});
  const shareOf=(n,total)=>{
    const share=Number(n)/Number(total);
    return n>0n&&share<0.001?'<0.1%':n<total&&share>0.999?'>99.9%':percent.format(share);
  };
  let total=0n;
  if(payload.programs.length){
    const states=[['established','Connected'],['listening','Listening'],['other','Other']];
    const counts=states.map(([key])=>payload.programs.reduce((sum,r)=>sum+BigInt(r[key]),0n));
    total=counts.reduce((sum,n)=>sum+n,0n);
    children.push(node('p','Socket counts across the programs shown · '+total.toLocaleString()+' total'));
    states.forEach(([,label],i)=>{
      const row=document.createElement('div'),bar=document.createElement('progress');
      row.className='socket-share';
      bar.max=Number(total);bar.value=Number(counts[i]);
      const value=shareOf(counts[i],total);
      bar.setAttribute('aria-label',label+' sockets');
      row.append(node('span',label),bar,node('b',counts[i].toLocaleString()+' · '+value));
      children.push(row);
    });
  }
  for(const r of payload.programs){
    const item=document.createElement('details');item.dataset.refreshKey=JSON.stringify([r.program,r.executable,r.parent]);if(r.flags.length)item.dataset.review='true';
    const sockets=BigInt(r.established)+BigInt(r.listening)+BigInt(r.other);
    item.append(node('summary',(r.flags.length?'Review · ':'')+`${r.program} · ${r.executable} · ${sockets.toLocaleString()} ${sockets===1n?"socket":"sockets"}`));
    const summary=item.children[0],bar=document.createElement('progress');
    bar.max=Number(total);bar.value=Number(sockets);bar.setAttribute('aria-hidden','true');
    const label=node('span',shareOf(sockets,total)+' of shown sockets');
    label.className='program-weight';summary.append(label,bar);
    if(r.flags.length){
      const reason=node('span',labels[r.flags[0]]+(r.flags.length>1?' · '+(r.flags.length-1)+' more':''));
      reason.className='program-reason';summary.append(reason);
    }
    if(r.processes>1)item.append(node('p','The name and parent come from one process in this executable group.'));
    const facts=document.createElement('dl');
    const remotes=r.remotes.length?r.remotes.join(', ')+(r.remotes_total>r.remotes.length?` and ${r.remotes_total-r.remotes.length} more`:''):r.remotes_total?'Peer details unavailable':'None observed in this check';
    const hashes={hashed:r.sha256,too_large:'not hashed: larger than __HASH_MIB__ MiB',unreadable:'not hashed: the file could not be read',deferred:'not hashed yet: this review reached its read or time limit',changed:'not hashed: the file changed while it was read'};
    for(const [label,value] of [['Executable',r.executable],['SHA-256',hashes[r.hash_status]],['Parent process',r.parent],['Processes',String(r.processes)],
      ['Sockets',`${r.established} connected · ${r.listening} listening · ${r.other} other`],['Remote peers',remotes]])facts.append(node('dt',label),node('dd',value));
    for(const flag of r.flags)facts.append(node('dt',`${labels[flag]} · ATT&CK ${rules[flag][0]}`),node('dd',rules[flag][1]));
    item.append(facts);children.push(item);
  }
  if(payload.programs_total>payload.programs.length)children.push(node('p',`Showing the first ${payload.programs.length} of ${payload.programs_total} programs, those needing review first. python -m megalodon.process_network lists the same first ${__PROGRAMS__}.`));
  if(payload.gaps.length){
    const item=document.createElement('details');item.dataset.refreshKey='gaps';item.append(node('summary',`Coverage gaps (${payload.gaps.length})`));
    const list=document.createElement('ul');for(const gap of payload.gaps)list.append(node('li',gap));
    item.append(list);children.push(item);
  }
  panel.replaceChildren(...children);
}
'''
for _name, _value in (('__GAPS__', MAX_GAPS), ('__HASH_MIB__', MAX_HASH_FILE // 1048576), ('__HASH_STATUSES__', list(HASH_STATUSES)), ('__RULES__', RULES), ('__SCHEMA__', SCHEMA), ('__PROGRAMS__', MAX_PROGRAMS), ('__REMOTES__', MAX_REMOTES)):
    PROCESS_NETWORK_JS = PROCESS_NETWORK_JS.replace(_name, json.dumps(_value))
