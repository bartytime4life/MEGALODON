"""Read-only, browser-local preview of a release comparison, separate from saved reports."""

RELEASE_REVIEW_HTML = r'''
    <details class="reports-details" id="release-review">
      <summary>Release inventory <span>Compare bundled software and data</span></summary>
      <p>Open the JSON from the offline compare command. Only this tab reads the file.
      The preview cannot verify the packets, authenticate the publisher or approve a release.</p>
      <div class="release-actions">
        <label for="release-pick">Comparison JSON · up to 256 KiB</label>
        <input id="release-pick" type="file" accept=".json,application/json" autocomplete="off">
        <button type="button" id="release-clear">Clear preview</button>
      </div>
      <p id="release-status" role="status" aria-live="polite">No comparison selected. Coverage unknown.</p>
      <div id="release-output"></div>
      <p><strong>Outside this comparison</strong> · First-party code, optional packages, build tools,
      installed apps, models and platform acceptance remain unknown.</p>
    </details>
'''

RELEASE_REVIEW_CSS = r'''
#release-review{overflow-wrap:anywhere;color:#c8dee5;line-height:1.5}
#release-review summary{color:#eefaff;cursor:pointer;padding:.65rem 0;min-height:44px}
.release-actions{display:flex;align-items:center;flex-wrap:wrap;gap:.7rem}
#release-pick{min-width:0;max-width:100%;box-sizing:border-box}
#release-pick::file-selector-button{color:#032122;background:#8be3d8;border:0;border-radius:4px;padding:.45rem .7rem;font:inherit;cursor:pointer}
#release-status{color:#8be3d8;font-weight:700}
#release-output>strong{display:block;padding:.85rem 1rem;border-left:3px solid #edbd73;background:#292524;color:#ffda9e}
.release-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,15rem),1fr));gap:.75rem;margin:1rem 0}
.release-grid>div{min-width:0;background:#0c202c;border:1px solid #345262;border-radius:9px;padding:1rem}
.release-grid b{display:block;font-size:1.4rem;color:#a2eee4;font-variant-numeric:tabular-nums}
.release-grid p{margin:.3rem 0}
#release-output li{margin:.4rem 0}
#release-output code{white-space:normal;overflow-wrap:anywhere;color:#c3dbe7}
'''

RELEASE_REVIEW_JS = r'''
(() => {
  'use strict';
  const el=id=>document.getElementById(id), pick=el('release-pick');
  if(!pick || pick.type!=='file') return;
  const output=el('release-output'), status=el('release-status');
  const sections={groups:'Component groups',files:'Bundled files',sources:'Reference sources'};
  const fields=['components','description','externalReferences','hashes','licenses','name','parent',
                'properties','type','version','purl'];
  const check=ok=>{if(!ok) throw Error('Invalid comparison');};
  const record=o=>o!==null && typeof o==='object' && !Array.isArray(o);
  function shape(o,names){
    const keys=names.split(' ');
    check(record(o) && Object.keys(o).length===keys.length && keys.every(k=>Object.hasOwn(o,k)));
  }
  const count=n=>check(Number.isSafeInteger(n) && n>=0 && n<=2048);
  const hex=(v,n)=>typeof v==='string' && v.length===n && /^[a-f0-9]+$/.test(v);
  const digest=v=>typeof v==='string' && v.startsWith('sha256:') && hex(v.slice(7),64);
  function validate(p){
    shape(p,'after authentication before changes sbom_changed schema_version scope vex');
    check(p.schema_version==='megalodon-bundled-comparison-v1' &&
          p.scope==='bundled-wheel-components-only' && p.authentication==='not_performed' && p.vex==='not_evaluated');
    for(const side of [p.before,p.after]){
      const dated=Object.hasOwn(side,'generated_at');
      shape(side,dated?'counts generated_at packet_manifest_sha256 runtime_entries sbom_sha256 source':
                       'counts packet_manifest_sha256 sbom_sha256 source');
      shape(side.source,'commit tree');
      check(hex(side.source.commit,40) && hex(side.source.tree,40) &&
            digest(side.packet_manifest_sha256) && digest(side.sbom_sha256));
      if(dated){
        const at=side.generated_at;
        check(typeof at==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(at) &&
              new Date(at).toISOString()===at.slice(0,-1)+'.000Z');
        count(side.runtime_entries);
      }
      shape(side.counts,'files groups sources');
      Object.values(side.counts).forEach(count);
      check(side.counts.groups>0);
    }
    check(p.sbom_changed===(p.before.sbom_sha256!==p.after.sbom_sha256));
    check(Object.hasOwn(p.before,'generated_at')===Object.hasOwn(p.after,'generated_at'));
    if(!p.sbom_changed){
      check(p.before.generated_at===p.after.generated_at && p.before.runtime_entries===p.after.runtime_entries &&
            p.before.source.commit===p.after.source.commit && p.before.source.tree===p.after.source.tree);
    }
    shape(p.changes,'files groups sources');
    const seen=new Set();
    for(const key of Object.keys(sections)){
      const row=p.changes[key];
      shape(row,'added changed removed unchanged_count');
      const {added,changed,removed,unchanged_count:same}=row;
      count(same);
      check(Array.isArray(added) && Array.isArray(removed) && record(changed));
      const common=same+Object.keys(changed).length;
      check(common+removed.length===p.before.counts[key] && common+added.length===p.after.counts[key]);
      for(const ref of [...added,...removed,...Object.keys(changed)]){
        check(p.sbom_changed && typeof ref==='string' && ref.length<=512 && !seen.has(ref));
        check(key==='files' ? /^bundled-file:megalodon\/[A-Za-z0-9_./-]+$/.test(ref) :
              key==='sources' ? /^bundled:security-v1:[A-Za-z0-9_.-]+$/.test(ref) : /^bundled:[A-Za-z0-9_.-]+$/.test(ref));
        check(!ref.split('/').some(part=>part==='..' || part==='.' || !part));
        seen.add(ref);
      }
      for(const names of Object.values(changed)){
        check(Array.isArray(names) && names.length && names.length===new Set(names).size &&
              names.every(name=>fields.includes(name)));
      }
    }
  }

  function add(parent,tag,text){
    const node=document.createElement(tag);
    if(text!==undefined) node.textContent=text;
    parent.append(node);
    return node;
  }
  function render(p){
    const view=document.createDocumentFragment();
    add(view,'strong',p.sbom_changed?'SBOM changed. Keep earlier VEX statements with their original SBOM.':
        'Same SBOM digest reported. VEX applicability remains unassessed.');
    const grid=add(view,'div');
    grid.className='release-grid';
    for(const [key,title] of Object.entries(sections)){
      const row=p.changes[key], changed=Object.keys(row.changed);
      const card=add(grid,'div');
      add(card,'strong',title);
      add(card,'b',p.before.counts[key]+' → '+p.after.counts[key]);
      add(card,'p',row.unchanged_count+' unchanged');
      add(card,'p',row.added.length+' added · '+row.removed.length+' removed · '+changed.length+' changed');
      if(!row.added.length && !row.removed.length && !changed.length) continue;
      const details=add(card,'details');
      add(details,'summary','Inspect '+title.toLowerCase());
      const list=add(details,'ul');
      for(const [label,refs] of [['Added',row.added],['Removed',row.removed],['Changed',changed]]){
        for(const ref of refs){
          const item=add(list,'li',label+' ');
          add(item,'code',ref);
          if(label==='Changed') add(item,'p','Fields · '+row.changed[ref].join(', '));
        }
      }
    }
    add(view,'p','Core runtime entries in SBOM · '+(p.before.runtime_entries??'Unknown')+' → '+
        (p.after.runtime_entries??'Unknown')+'. This counts declarations only.');
    const ids=add(view,'details');
    add(ids,'summary','Inspect source revisions and evidence dates');
    for(const [label,side] of [['Before',p.before],['After',p.after]]){
      add(ids,'strong',label+' · '+(side.generated_at??'Date unknown'));
      for(const [k,v] of [['Commit',side.source.commit],['Tree',side.source.tree],
          ['Packet',side.packet_manifest_sha256],['SBOM',side.sbom_sha256]]){
        add(add(ids,'p',k+' '),'code',v);
      }
    }
    output.replaceChildren(view);
  }

  let generation=0;
  function reset(){
    generation++;
    pick.value='';
    output.replaceChildren();
    status.textContent='No comparison selected. Coverage unknown.';
  }
  el('release-clear').addEventListener('click',reset);
  window.addEventListener('pagehide',reset);
  pick.addEventListener('change',async()=>{
    const file=pick.files[0];
    reset();
    if(!file) return;
    const current=generation;
    status.textContent='Reading local comparison…';
    try{
      check(file.size>0 && file.size<=262144);
      const bytes=await file.arrayBuffer();
      if(current!==generation) return;
      check(bytes.byteLength===file.size);
      const raw=new TextDecoder('utf-8',{fatal:true}).decode(bytes), p=JSON.parse(raw);
      validate(p);
      // The CLI writes compact JSON. Round-trip before display to reject duplicate keys.
      check(raw.trim()===JSON.stringify(p));
      render(p);
      status.textContent='Local preview · Bundled wheel contents only · Evidence has not been reverified';
    }catch(_){
      if(current!==generation) return;
      output.replaceChildren();
      status.textContent='Coverage unknown. Choose an unedited comparison JSON up to 256 KiB.';
    }
  });
})();
'''
