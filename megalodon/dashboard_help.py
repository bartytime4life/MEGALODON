"""Local Help. All lookups are bounded, read-only and initiated by the operator."""

HELP_CSS = r"""
#workspace-help .help-reading { border-left:3px solid #79efdc; padding:12px 16px; background:#102934; }
#workspace-help .help-reading summary { cursor:pointer; color:#9aefda; font-weight:700; }
#workspace-help .help-reading summary:focus-visible { outline:2px solid #ffdc91; outline-offset:4px; }
#workspace-help .help-reading p { max-width:68ch; line-height:1.55; overflow-wrap:anywhere; }
#workspace-help .help-heading { max-width:none; margin:0 0 18px; }
#workspace-help .help-lookup { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:8px; max-width:56rem; }
#workspace-help .help-lookup label { grid-column:1/-1; color:#b5cdda; font-size:.9rem; }
#workspace-help .help-lookup input { min-width:0; width:100%; border:1px solid #557786; background:#071922;
  color:#e4f5f4; padding:10px 12px; min-height:44px; border-radius:7px; font-size:1rem; }
#workspace-help .help-lookup input::placeholder { color:#a7bdc5; }
#workspace-help .help-lookup button { min-height:44px; padding:8px 15px; background:#9aefda; color:#07252c; font-weight:700; }
#workspace-help .help-lookup button:disabled { background:#254553; color:#b6cad4; opacity:1; }
#workspace-help .help-guide { grid-template-columns:minmax(0,1fr); gap:10px; }
#workspace-help .help-task-list { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:10px; border:0; }
#workspace-help .help-tasks h3 { margin-bottom:4px; }
#workspace-help .help-scope { margin:0 0 10px; font-size:.9rem; color:#b5cdda; }
@media(max-width:1000px) { #workspace-help .help-task-list { grid-template-columns:repeat(2,minmax(0,1fr)); } }
@media(max-width:660px) { #workspace-help .help-task-list { grid-template-columns:minmax(0,1fr); } }
#workspace-help .help-task-list li { display:flex; border:1px solid #345764; background:#0e2733; border-radius:9px; }
#workspace-help .help-task-list li a { width:100%; gap:8px; border-radius:9px; padding:12px 16px; }
#workspace-help .help-task-list small[id] { color:#89e1ce; font-weight:600; }
#workspace-help .help-tasks > details { margin-top:12px; }
#workspace-help .help-guide > .help-troubleshoot { padding:0 16px; border:1px solid #705e3c; }
#workspace-help .help-guide > .help-status { padding-top:14px; }
#workspace-help .help-guide > .help-status h3 { margin:0 0 5px; }
#workspace-help .help-guide summary { cursor:pointer; min-height:44px; padding-block:12px; }
#workspace-help .help-reference-links { display:flex; flex-wrap:wrap; gap:4px 16px; }
#workspace-help .help-reference-links a { display:inline-flex; align-items:center; min-height:44px; }
#workspace-help .help-reference { border-top:1px solid #365765; }
#workspace-help #help-results { max-width:56rem; overflow-wrap:anywhere; }
#help-matches:empty { display:none; }
#help-results a,#help-results article { display:block; padding:10px; min-height:44px; border-bottom:1px solid #335563; }
#help-results small { display:block; color:#b3ceda; line-height:1.45; }
#help-results strong { color:#c9f3eb; }
#workspace-help :focus-visible,.workspace-view .help-context:focus-visible { outline:3px solid #a6f4df; outline-offset:2px; }
.workspace-view a.help-context { display:inline-flex; justify-content:center; align-items:center; margin-inline-start:.5em;
  vertical-align:middle; color:#a5efdf; background:#122d37; border:1px solid #578290; width:1.7rem; min-width:1.7rem;
  height:1.7rem; min-height:1.7rem; padding:0; border-radius:50%; text-decoration:none; font:600 .9rem/1 system-ui; }
.workspace-view a.help-context:hover { background:#21545d; }
@media (pointer:coarse) { .workspace-view a.help-context { width:2.75rem; height:2.75rem; } }
"""

HELP_JS = r"""
function updateHelpPresence(stale) {
  const node = document.getElementById('help-zeek-state');
  if (!node) return;
  const tool = heartbeatState.report && !stale && heartbeatState.byId.get('zeek');
  node.textContent = stale ? 'Zeek check stale or unavailable' :
    tool?.light === 'red' ? 'Zeek not found · optional' :
    tool?.installed === 'yes' ? 'Zeek present · collection unverified' : 'Zeek status unknown';
}

function helpReferenceRows(value) {
  const fields = ['id','source','edition','identifier','title','url','excerpt'];
  if (!value || !Array.isArray(value.results) || value.results.length > 6 ||
      Object.keys(value).length !== 1) throw Error('Invalid references');
  return value.results.map(row => {
    if (row?.context_only !== true || Object.keys(row).length !== fields.length + 1 ||
        !fields.every(key => typeof row[key] === 'string' && row[key].length <= 2048) ||
        !row.title || !row.identifier || !row.source || !row.edition) throw Error('Invalid entry');
    return [row.title.slice(0,180), row.source + ' · ' + row.identifier + ' · ' +
            row.edition + ' · ' + row.excerpt.slice(0,220)];
  });
}

async function helpLookup(term) {
  // Look up registrations only for exact typed protocol or transport/port queries.
  const key = /^(tcp|udp|sctp|dccp|protocol)[ /]([0-9]+)$/i.exec(term);
  if (!key) {
    const value = await requestBoundedJSON('/api/knowledge/search?q=' + encodeURIComponent(term),
        65536, {headers:{'X-Megalodon-Check':'1'}});
    return {rows:helpReferenceRows(value), caption:'Security library · up to 6 entries · context only'};
  }
  const protocol = key[1].toLowerCase() === 'protocol';
  const n = decimalReferenceInput(key[2], protocol ? 255 : 65535);
  const kind = protocol ? 'protocol' : 'port';
  const query = protocol ? {number:n} : {transport:key[1].toLowerCase(),port:n};
  const bundle = referenceState.snapshot;
  if (!referenceState.available || !bundle || referenceState.statusLoading) throw Error('Snapshot unavailable');
  const params = protocol ? 'number=' + n : 'transport=' + query.transport + '&port=' + n;
  const raw = await requestBoundedJSON('/api/reference/' + kind + '?' + params,65536);
  if (bundle !== referenceState.snapshot || !referenceState.available || referenceState.statusLoading)
    throw Error('Snapshot changed');
  const result = validatedReferenceResult(raw,kind,query,bundle);
  return {caption:'IANA · ' + result.bundle_id + ' · ' + result.bundle_version + ' · ' +
          result.match_count + ' registrations · up to 8 shown · ' + result.warning,
          rows:result.matches.map(r => [r.service_name || r.keyword || 'Unnamed registration',
                 r.description || r.protocol_name || referenceQueryLabel(kind,query)])};
}

// The two authored references may live in another tab. Route to the focusable
// heading so the workspace router opens its current owner and any disclosures.
function indexHelpReferences(add, get) {
  for (const [panel,heading] of [['help-matrix-details','defense-matrix'],
                                 ['help-lab-details','security-lab-title']]) {
    const block = get(panel), target = get(heading);
    if (block && target && block.contains(target)) add(target,target.textContent.trim(),block.textContent);
  }
}

// Each edit, submission or departure cancels the previous view, including A → B → A.
function bindHelpLookup(input, submit, hint, results, index, lookup = helpLookup) {
  let revision = 0;
  function reset() {
    revision++;
    results.replaceChildren();
    results.hidden = true;
    results.setAttribute('aria-busy','false');
    hint.textContent = '';
    submit.disabled = !input.value.trim() || input.value.length > 96;
  }
  async function search() {
    reset();
    if (submit.disabled) return;
    const ticket = revision, raw = input.value, term = raw.trim(), q = term.toLowerCase();
    const current = () => ticket === revision && raw === input.value;
    const hits = index.filter(item => item.key.includes(q)).sort((a,b) =>
      Number(b.title.toLowerCase().includes(q)) - Number(a.title.toLowerCase().includes(q)));
    const shown = hits.slice(0,8);
    for (const item of shown) {
      const link = document.createElement('a');
      link.href = '#' + item.id;
      link.textContent = item.title;
      results.append(link);
    }
    const count = shown.length + ' of ' + hits.length + ' Help and glossary matches';
    hint.textContent = count + ' · Reading local references…';
    results.hidden = false;
    results.setAttribute('aria-busy','true');
    try {
      const {caption,rows} = await lookup(term);
      if (!current()) return;
      hint.textContent = count + ' · ' + caption + (rows.length ? '' : ' · No matches');
      for (const [name,detail] of rows) {
        const card = document.createElement('article');
        const title = document.createElement('strong'), note = document.createElement('small');
        title.textContent = name;
        note.textContent = detail;
        card.append(title,note);
        results.append(card);
      }
    } catch {
      if (current()) hint.textContent = count + ' · Local lookup unavailable. Check the term and retry.';
    } finally {
      if (current()) results.setAttribute('aria-busy','false');
    }
  }
  input.addEventListener('input',reset);
  input.addEventListener('keydown',e => {
    if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); search(); }
  });
  submit.addEventListener('click',search);
  reset();
  return reset;
}

(() => {
  if (typeof document === 'undefined' || typeof MutationObserver !== 'function' ||
      typeof HTMLInputElement === 'undefined') return;
  const el = id => document.getElementById(id);
  const input = el('help-search'), workspace = el('workspace-help');
  if (!(input instanceof HTMLInputElement) || !workspace) return;
  // Index authored text once before any local record, path or advisory is rendered.
  const index = [];
  function add(target,title,description) {
    if (!target.id) target.id = 'help-topic-' + index.length;
    index.push({id:target.id,title,key:(title + ' ' + description).toLowerCase()});
  }
  for (const link of workspace.querySelectorAll('.help-task-list a,.help-more-links a'))
    add(link,link.querySelector('strong')?.textContent || link.textContent,link.textContent);
  for (const row of workspace.querySelectorAll('.status-glossary-group dt')) {
    const heading = row.closest('.status-glossary-group').querySelector('h4').firstChild.textContent;
    add(row,row.textContent + ' · ' + heading,row.parentElement.textContent);
  }
  for (const block of workspace.querySelectorAll('.help-status details,.help-troubleshoot,.help-advanced,.help-topics details')) {
    const summary = block.querySelector('summary');
    if (summary.id !== 'help-glossary') add(summary,summary.textContent,block.textContent);
  }
  indexHelpReferences(add,el);
  const reset = bindHelpLookup(input,el('help-search-go'),el('help-matches'),el('help-results'),index);
  new MutationObserver(() => {
    if (workspace.hidden) reset();
    else updateHelpPresence(heartbeatStale());
  }).observe(workspace,{attributes:true,attributeFilter:['hidden']});

  const file = el('file-inspection-input'), signIn = el('file-inspection-sign-in');
  const updateFile = () => {
    el('help-file-state').textContent = !signIn.hidden ? 'Local sign-in required' :
      file.disabled ? 'Check inspector availability' : 'File selection available';
  };
  const monitor = new MutationObserver(updateFile);
  monitor.observe(file,{attributes:true,attributeFilter:['disabled']});
  monitor.observe(signIn,{attributes:true,attributeFilter:['hidden']});
  updateFile();
  window.addEventListener('megalodon-support-state',event => {
    const capture = event.detail?.capture;
    const names = {idle:'Idle',starting:'Starting',running:'Running',stopped:'Stopped',failed:'Failed'};
    const status = capture?.failure_reason === 'permission_required' ? 'Permission required' :
      Object.hasOwn(names,capture?.state) ? names[capture.state] : 'Unknown';
    el('help-capture-state').textContent = 'Last HUD check · ' + status;
  });

  // Links rely on the existing workspace router for disclosures, focus and Back.
  const map = document.querySelector('.hz-ask');
  if (map) {
    const help = document.createElement('a');
    help.className = 'help-context';
    help.href = '#help-map';
    help.textContent = '?';
    help.setAttribute('aria-label','Help for the activity map');
    map.before(help);
  }
  const routes = [
    [/file|clamav|scanner/i,'help-file'], [/globe|location|map|horizon/i,'help-map'],
    [/sensor|tool|zeek|suricata/i,'help-sources'], [/packet|traffic|capture|network|monitor|pulse/i,'help-data'],
    [/address|connection|peer|device/i,'help-peer'], [/evidence|finding|intrusion|attack|alert|fw-desk/i,'help-review'],
    [/launch|restart|setup-account/i,'help-reopen'], [/intel|incident|atlas|notice|reference|publisher|knowledge/i,'help-intel'],
    [/report|export/i,'help-reports'], [/\bai\b|model|qwen|advisory/i,'help-roles'],
    [/storage|apps|setting|setup/i,'help-here']
  ];
  // The panel owns navigation. Keep selected records and evidence subheadings intact.
  for (const heading of document.querySelectorAll('.workspace-view :is(h1,h2,h3)[id]')) {
    if (['fw-case-title','ops-inspector-title','app-viewer-title','analysis-window-title'].includes(heading.id)) continue;
    if (workspace.contains(heading) || heading.closest('summary,button,a,.sr-only,[aria-hidden="true"],.router-guide-panel') ||
        heading.querySelector('a,button') || !heading.textContent.trim() || heading.hasAttribute('data-hv')) continue;
    const title = heading.textContent.trim().slice(0,96);
    const target = routes.find(([pattern]) => pattern.test(title + ' ' + heading.id))?.[1] || 'help-language';
    if (!el(target)) continue;
    const link = document.createElement('a');
    link.className = 'help-context';
    link.href = '#' + target;
    link.textContent = '?';
    link.setAttribute('aria-label','Help for ' + title);
    heading.append(link);
  }
})();
"""
