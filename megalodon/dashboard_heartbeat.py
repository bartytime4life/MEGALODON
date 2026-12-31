"""Status lights and one-click installs for the local HUD.

The visible page polls at launch, then every minute or every two seconds
during installation. A failed read backs off. Returning to the tab resumes
the remaining delay or checks once if overdue. The server caches observations.
"""

HEARTBEAT_CSS = r"""
.hb-light { display:inline-block; flex:none; width:.7rem; height:.7rem; margin-right:.45rem; border-radius:50%; vertical-align:middle; background:#5d6f7a; box-shadow:0 0 0 2px rgba(0,0,0,.35); }
.hb-light.hb-green { background:#3ddc84; box-shadow:0 0 .45rem rgba(61,220,132,.8); }
.hb-light.hb-amber { background:#f5b642; box-shadow:0 0 .45rem rgba(245,182,66,.7); }
.hb-light.hb-red { background:#ff5c5c; box-shadow:0 0 .45rem rgba(255,92,92,.7); }
.hb-light.hb-pending { animation:hb-pulse 1s ease-in-out infinite; }
@keyframes hb-pulse { 50% { opacity:.35; } }
@media (prefers-reduced-motion: reduce) { .hb-light.hb-pending { animation:none; } }
.hb-detail { display:block; color:#adc1d0; font-size:.75rem; margin-top:.15rem; }
.hb-install { min-height:44px; padding:.6rem .9rem; border-radius:.5rem; border:1px solid #2f8f63; background:#123a2a; color:#c9ffe2; font:inherit; font-weight:700; cursor:pointer; }
.hb-install:disabled { opacity:.6; cursor:progress; }
.hb-install-log { margin:.4rem 0 0; padding:.5rem .6rem; max-height:9rem; overflow:auto; white-space:pre-wrap; overflow-wrap:anywhere; border-radius:.4rem; background:#06121c; color:#cfe9f3; font-size:.72rem; }
.hb-summary { display:flex; flex-wrap:wrap; gap:.8rem; align-items:center; margin:.4rem 0 .8rem; font-size:.8rem; color:#bfd1dc; }
.hb-summary span { display:inline-flex; align-items:center; }
.hb-removal { margin:.5rem 0; padding:.35rem .6rem; border:1px solid #456071; border-radius:.5rem; }
.hb-removal summary { cursor:pointer; min-height:44px; padding:.6rem 0; }
.hb-removal code { display:block; white-space:pre-wrap; overflow-wrap:anywhere; margin:.4rem 0; }
.hb-removal button { min-height:44px; font:inherit; padding:.5rem .7rem; background:#193243; color:#def4fb; border:1px solid #658398; border-radius:.4rem; cursor:pointer; }
.hb-removal :focus-visible, #tool-check-now:focus-visible { outline:3px solid #7be7f0; outline-offset:3px; }
"""

HEARTBEAT_JS = r"""
const heartbeatState = {report: null, byId: new Map(), catalog: null, supportApps: null, supportAppsFailed: false, launchingApps: new Set(), job: null, timer: 0, lastAt: 0, failed: false, failures: 0, polling: false, managementEnabled: false, catalogFailed: false, sessionToken: '', sessionFailed: false, sessionDismissed: false, submitting: false};
const heartbeatLabels = {green: 'Presence observed', amber: 'Setup incomplete', red: 'Not found', grey: 'Status unknown'};
function heartbeatStale() {
  return heartbeatState.failed || Boolean(heartbeatState.report &&
    Date.now() - Date.parse(heartbeatState.report.checked_at) > 90000);
}
const heartbeatShelfIds = {python: 'core'};
function heartbeatToolId(id) { return Object.prototype.hasOwnProperty.call(heartbeatShelfIds, id) ? heartbeatShelfIds[id] : id; }
function heartbeatAge(iso) {
  const seconds = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (!Number.isFinite(seconds)) return '';
  const d = Math.floor(seconds / 86400), h = Math.floor(seconds % 86400 / 3600), m = Math.floor(seconds % 3600 / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}
function heartbeatText(tool) {
  if (heartbeatStale()) return heartbeatState.report ? 'Previous observation is stale · retrying while this tab is visible' : 'Heartbeat unavailable · retrying while this tab is visible';
  if (!tool) return heartbeatState.failed ? 'Heartbeat unavailable' : 'Checking…';
  if(tool.selected_model){
    const selected=tool.selected_model;
    const connection={reachable:'Local runtime reached. ',unavailable:'Local runtime unavailable. ',error:'Connection check failed. '}[selected.connection_state]||'';
    const state=selected.drift?'Check the saved version in Setup.':selected.binding_status==='UNBOUND'?'Analysis paused.':'Review model status in Setup.';
    return connection+state+
      (selected.updated_at?' · installed list checked '+new Date(selected.updated_at).toLocaleTimeString():'');
  }
  const modelOnly = tool.light === 'amber' && tool.service !== 'stopped' && tool.model === 'missing';
  const parts = [modelOnly ? 'Ollama observed · example model not found'
    : tool.light === 'amber' && tool.service === 'stopped' ? 'Installed · expected process not observed'
    : tool.light === 'green' && tool.expects_service ? 'Installed · expected process observed'
    : heartbeatLabels[tool.light]];
  if (tool.expects_service && tool.service === 'unknown') parts.push('service observation incomplete');
  if (tool.service === 'running' && tool.running_since) parts.push(`up ${heartbeatAge(tool.running_since)}`);
  if (tool.model === 'missing') parts.push('example qwen2.5:7b manifest not found');
  else if (tool.model === 'present') parts.push('example qwen2.5:7b manifest observed');
  else if (tool.model === 'unknown') parts.push('example qwen2.5:7b presence unknown');
  if (tool.id === 'qwen') parts.push('not configured AI readiness');
  if (tool.installed === 'yes' && tool.installed_since) parts.push(`file metadata changed ${new Date(tool.installed_since).toLocaleDateString()}`);
  const history = heartbeatHistory(tool.id);
  if (history) {
    const {healthy_percent: percent, observed_seconds: duration, changes} = history;
    if (tool.installed === 'yes' && Number.isInteger(duration) && duration >= 60
        && Number.isFinite(percent) && percent >= 0 && percent <= 100) {
      parts.push(`green in ${percent}% of recorded observation time`);
    }
    if (changes.length > 1) {
      const last = changes[changes.length - 1], before = changes[changes.length - 2];
      parts.push(`${before.light} → ${last.light} at ${new Date(last.at).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'})}`);
    }
  }
  return parts.join(' · ');
}
function heartbeatStamp(value) {
  if (typeof value !== 'string' || value.length !== 20) return NaN;
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return NaN;
  return new Date(time).toISOString().replace('.000Z', 'Z') === value ? time : NaN;
}
function heartbeatHistory(toolId) {
  const history = heartbeatState.report?.history;
  const entry = history?.tools && Object.hasOwn(history.tools, toolId) ? history.tools[toolId] : null;
  const changes = entry?.changes;
  // Match the bounded history retained by HeartbeatHistory on the server.
  if (!Array.isArray(changes) || !changes.length || changes.length > 6) return null;
  let previous = heartbeatStamp(history.since);
  const latest = Math.min(Date.now(), Date.parse(heartbeatState.report.checked_at)) + 5000;
  for (const [index, point] of changes.entries()) {
    const at = heartbeatStamp(point?.at);
    if (!(previous <= at && at <= latest) || typeof point.light !== 'string'
        || !Object.hasOwn(heartbeatLabels, point.light) || point.light === changes[index - 1]?.light) return null;
    previous = at;
  }
  return changes.at(-1).light === heartbeatState.byId.get(toolId)?.light ? entry : null;
}
// A first observation establishes a baseline. Null means we cannot compare
// the complete set, whereas an empty array means no transitions were recorded.
function recentAppChanges(ids) {
  if (!heartbeatState.report || heartbeatStale()) return null;
  const rows = [];
  for (const id of ids) {
    const history = heartbeatHistory(id);
    if (!history) return null;
    const changes = history.changes;
    if (changes.length < 2) continue;
    const {at, light} = changes.at(-1);
    rows.push({id, at, from: changes.at(-2).light, to: light});
  }
  return rows.sort((a, b) => b.at.localeCompare(a.at));
}
function heartbeatLight(id) {
  const toolId = heartbeatToolId(id);
  const light = document.createElement('i');
  light.setAttribute('data-heartbeat-tool', toolId); light.heartbeatTool = toolId;
  light.setAttribute('role', 'img');
  paintHeartbeatLight(light);
  return light;
}
function paintHeartbeatLight(light) {
  const toolId = light.heartbeatTool;
  const tool = heartbeatState.byId.get(toolId);
  const stale = heartbeatStale();
  const installing = !stale && heartbeatState.job && heartbeatState.job.state === 'running' && heartbeatState.job.tool === toolId;
  light.className = `hb-light hb-${tool && !stale ? tool.light : 'grey'}${installing || (!tool && !heartbeatState.failed) ? ' hb-pending' : ''}`;
  const text = installing ? (heartbeatState.job.action === 'start' ? 'Starting…' : 'Installing…') : heartbeatText(tool);
  light.setAttribute('aria-label', text); light.title = text;
}
function heartbeatDetail(id) {
  const detail = document.createElement('span'); detail.className = 'hb-detail';
  detail.setAttribute('data-heartbeat-detail', heartbeatToolId(id)); detail.heartbeatTool = heartbeatToolId(id);
  detail.textContent = heartbeatText(heartbeatState.byId.get(heartbeatToolId(id)));
  return detail;
}
function installDisabledReason(mine, running) {
  // A button disabled because it is itself the running job already says so
  // in its own text ("Installing…"/"Starting…"); no separate reason needed.
  if (mine && running) return null;
  if (heartbeatState.submitting) return 'Submitting your request…';
  if (running) return 'Another install or service start is already running on this computer; wait for it to finish.';
  if (heartbeatStale()) return 'Tool observations are stale; wait for the next check.';
  if (!heartbeatState.managementEnabled) return 'Installation is disabled for this HUD session. Open Installation session and terminal options below.';
  if (!toolManagementToken()) return heartbeatState.sessionFailed?'Local installation session could not be refreshed. Check again to reconnect.':'Connecting to the local installation session…';
  return null;
}
function installControl(id, name) {
  const toolId = heartbeatToolId(id);
  const wrap = document.createElement('div'); wrap.setAttribute('data-heartbeat-install', toolId); wrap.heartbeatTool = toolId; wrap.toolName = name;
  paintInstallControl(wrap);
  return wrap;
}
function toolManagementToken() {
  if (heartbeatState.sessionToken) return heartbeatState.sessionToken;
  const input = byId('tool-management-token');
  return input && typeof input.value === 'string' && /^[A-Za-z0-9_-]{32}$/.test(input.value) ? input.value : '';
}
async function refreshInstallSession(force = false) {
  if (!heartbeatState.managementEnabled || heartbeatState.sessionDismissed) return '';
  if (!force && heartbeatState.sessionToken) return heartbeatState.sessionToken;
  const value = await heartbeatFetch('/api/install/token');
  if (!value || value.schema !== 'megalodon-tool-session-v1' || typeof value.enabled !== 'boolean'
      || !(value.token === null || /^[A-Za-z0-9_-]{32}$/.test(value.token))) throw Error('Invalid local installation session');
  heartbeatState.sessionToken = value.enabled ? value.token || '' : '';
  heartbeatState.sessionFailed = !heartbeatState.sessionToken;
  return heartbeatState.sessionToken;
}
function paintToolManagement() {
  const input = byId('tool-management-token'), status = byId('tool-management-status');
  if (input) { input.disabled = !heartbeatState.managementEnabled; if (!heartbeatState.managementEnabled) input.value = ''; }
  if (status) status.textContent = heartbeatState.catalogFailed ? 'Install status unavailable. Check again to reconnect.'
    : heartbeatState.managementEnabled && toolManagementToken() ? 'Local installation is ready. Click Install for an Ubuntu package, then approve the system prompt if asked. System passwords stay in the operating-system prompt.'
    : heartbeatState.managementEnabled ? 'Connecting to the local installation session. Check tool presence to retry; terminal options remain available.'
    : 'Installation is disabled in this launch. Use the restart command below, or run the reviewed terminal recipe.';
}
function rememberInstallControl(wrap, control, action, command = null) {
  const key = JSON.stringify([wrap.heartbeatTool, action, command]);
  control.heartbeatControlKey = key; wrap.heartbeatControls.set(key, control);
  return control;
}
function restoreInstallControlFocus(wrap, key) {
  const control = key && wrap.heartbeatControls.get(key);
  if (!control || control.disabled || document.hidden || typeof control.focus !== 'function') return;
  let child = control;
  for (let ancestor = control; ancestor; child = ancestor, ancestor = ancestor.parentElement) {
    if (ancestor.hidden || (ancestor.tagName === 'DETAILS' && !ancestor.open && child.tagName !== 'SUMMARY')) return;
  }
  control.focus({preventScroll: true});
}
function appendRemovalPlan(wrap, entry, tool, name, previous) {
  if (!entry.uninstall_terminal || !tool || tool.installed !== 'yes' || heartbeatStale() || heartbeatState.catalogFailed
      || (entry.method === 'ollama' && tool.model !== 'present')) return;
  const details = document.createElement('details'); details.className = 'hb-removal';
  details.heartbeatRemovalKey = JSON.stringify([wrap.heartbeatTool, entry.uninstall_terminal]);
  details.open = Boolean(previous && previous.key === details.heartbeatRemovalKey && previous.open);
  details.append(rememberInstallControl(wrap, textNode('summary', `Review removal of ${name}`), 'removal-review', entry.uninstall_terminal));
  details.append(textNode('p', 'This command is for the specific installed method shown below. Package removal can stop services or affect dependents. Review it in a terminal; this page does not execute removal.', 'hb-detail'));
  details.append(textNode('code', entry.uninstall_terminal));
  const copy = document.createElement('button'); copy.type = 'button'; copy.textContent = 'Copy removal command';
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(entry.uninstall_terminal); toolManagementFeedback('Removal command copied. Review the package plan in your terminal before proceeding.'); }
    catch (_) { toolManagementFeedback('Clipboard unavailable. Select and copy the displayed removal command.'); }
  });
  details.append(rememberInstallControl(wrap, copy, 'removal-copy', entry.uninstall_terminal));
  wrap.heartbeatRemoval = details; wrap.append(details);
}
function paintInstallControl(wrap) {
  const toolId = wrap.heartbeatTool, name = wrap.toolName;
  const entry = heartbeatState.catalog && heartbeatState.catalog.find(item => item.id === toolId);
  const tool = heartbeatState.byId.get(toolId);
  const job = heartbeatState.job;
  const renderKey = JSON.stringify([entry,tool && [tool.installed,tool.service,tool.model,tool.expects_service,tool.selected_model?.model],job,heartbeatState.managementEnabled,Boolean(toolManagementToken()),heartbeatState.catalogFailed,heartbeatState.sessionFailed,heartbeatState.submitting,heartbeatStale()]);
  if(wrap.heartbeatRenderKey===renderKey)return;
  const active = document.activeElement;
  const focusKey = active && wrap.heartbeatControls?.get(active.heartbeatControlKey) === active ? active.heartbeatControlKey : null;
  const previousRemoval = wrap.heartbeatRemoval ? {key: wrap.heartbeatRemoval.heartbeatRemovalKey, open: wrap.heartbeatRemoval.open} : null;
  const hidden = wrap.heartbeatRenderFailed ? wrap.heartbeatHiddenBeforeFailure : wrap.hidden;
  try {
    renderInstallControl(wrap, entry, tool, job, previousRemoval);
    wrap.hidden = hidden;
    wrap.heartbeatRenderFailed = false;
    wrap.heartbeatRenderKey = renderKey;
    restoreInstallControlFocus(wrap, focusKey);
  } catch (error) {
    // An interrupted render is not a cached observation. Hide and disable any
    // surviving controls until the same evidence can be rendered successfully.
    wrap.heartbeatRenderKey = null;
    wrap.heartbeatHiddenBeforeFailure = hidden;
    wrap.heartbeatRenderFailed = true;
    wrap.hidden = true;
    wrap.querySelectorAll('button').forEach(control => { control.disabled = true; });
    wrap.heartbeatRemoval = null; wrap.heartbeatControls = new Map();
    throw error;
  }
}
function renderInstallControl(wrap, entry, tool, job, previousRemoval) {
  const toolId = wrap.heartbeatTool, name = wrap.toolName;
  // State belongs to the currently visible, qualified plan only. An omitted
  // or stale plan must not reopen automatically when observations recover.
  wrap.heartbeatRemoval = null; wrap.heartbeatControls = new Map();
  if (typeof wrap.replaceChildren === 'function') wrap.replaceChildren();
  if (!entry || toolId === 'core') return;
  const mine = job && job.tool === toolId;
  const model = entry.method === 'ollama';
  if(model && tool?.selected_model){
    const selected=textNode('p','Choose or verify installed models in Setup.','hb-detail');wrap.append(selected);
    const link=textNode('a','Choose local AI model →','hb-detail');link.href='#support-model-title';wrap.append(rememberInstallControl(wrap, link, 'choose-model'));
    return;
  }
  // `ollama pull` needs the server, so Qwen offers Start first when it is stopped.
  const needsModel = model && (!tool || (tool.model !== 'present' && tool.service !== 'stopped'));
  const installing = mine && job.state === 'running' && job.action !== 'start';
  if (!heartbeatState.managementEnabled) {
    const starting = tool && tool.installed === 'yes' && tool.expects_service && tool.service === 'stopped';
    const command = starting ? entry.start_terminal : needsModel || !tool || tool.installed !== 'yes' ? entry.terminal : null;
    if (model && !entry.one_click && (!tool || tool.installed !== 'yes')) wrap.append(textNode('p', 'Install Ollama from its download page first.', 'hb-detail'));
    else if (command) wrap.append(textNode('p', `Observation mode. Run separately in a terminal: ${command}`, 'hb-detail'));
    if (command) { const authorize = textNode('a', 'Authorize installation and service starts →', 'hb-detail'); authorize.href = '#tool-management-controls'; wrap.append(rememberInstallControl(wrap, authorize, 'authorize')); }
  }
  if (toolId === 'zeek' && entry.one_click) {
    if (installing) wrap.append(textNode('p', 'Building Zeek · Keep the HUD running. You can use other views during compilation.', 'hb-detail'));
    else if (tool?.installed === 'yes') wrap.append(textNode('p', 'Zeek found. Choose Configure Zeek sampler to verify it. No service is required.', 'hb-detail'));
    else if (!mine || job.state !== 'failed') wrap.append(textNode('p', 'Signed source build · Allow 12 GiB of free space. Ubuntu may ask to install build packages.', 'hb-detail'));
  }
  if (entry.one_click && (needsModel || (!model && (!tool || tool.installed !== 'yes')) || installing)) {
    const button = document.createElement('button'); button.type = 'button'; button.className = 'hb-install';
    const running = job && job.state === 'running';
    button.setAttribute('data-setup-action', model ? 'download' : 'install');
    const target = toolId === 'tshark' ? 'TShark' : name;
    button.textContent = mine && running ? (model ? 'Downloading…' : 'Installing…')
      : model ? 'Download Qwen model' : `Install ${target}`;
    button.disabled = Boolean(heartbeatState.submitting || running || heartbeatStale() || !heartbeatState.managementEnabled || !toolManagementToken());
    const reason = installDisabledReason(mine, running);
    button.title = reason || entry.summary;
    button.addEventListener('click', () => startInstall(toolId, name, entry));
    wrap.append(rememberInstallControl(wrap, button, 'install', entry.terminal));
    if (entry.method === 'apt' && entry.summary) {
      wrap.append(textNode('p', entry.summary + ' Enter your password only in the system dialog.', 'hb-detail'));
    }
    // A disabled button has no focus/hover a keyboard or touch user can read
    // its title from; the reason must also be visible sibling text.
    if (reason) wrap.append(textNode('p', reason, 'hb-detail'));
  } else if (tool && tool.installed === 'yes' && tool.expects_service && (tool.service === 'stopped' || (mine && job.action === 'start' && job.state === 'running'))) {
    if (entry.startable) {
      const button = document.createElement('button'); button.type = 'button'; button.className = 'hb-install';
      const running = job && job.state === 'running';
      button.setAttribute('data-setup-action', 'start');
      button.textContent = mine && running ? 'Starting…' : 'Start service';
      button.disabled = Boolean(heartbeatState.submitting || running || heartbeatStale() || !heartbeatState.managementEnabled || !toolManagementToken());
      const reason = installDisabledReason(mine, running);
      button.title = reason || `Starts the ${name} system service. A process observation does not establish health or integration.`;
      button.addEventListener('click', () => startInstall(toolId, name, entry, 'start'));
      wrap.append(rememberInstallControl(wrap, button, 'start', entry.start_terminal));
      if (reason) wrap.append(textNode('p', reason, 'hb-detail'));
    } else if (entry.start_terminal) {
      wrap.append(textNode('p', `Start the service in a terminal: ${entry.start_terminal}`, 'hb-detail'));
    }
  } else if (!entry.one_click && entry.method === 'ollama' && (!tool || tool.installed !== 'yes')) {
    wrap.append(textNode('p', 'Install Ollama from its download page first; then check again for the model download.', 'hb-detail'));
  } else if (entry.method === 'guided' && (!tool || tool.installed !== 'yes')) {
    wrap.append(textNode('p', `Guided installation: ${entry.summary} Use the publisher or setup link below.`, 'hb-detail'));
  } else if (!entry.one_click && entry.method !== 'guided' && entry.terminal && (!tool || tool.installed !== 'yes')) {
    wrap.append(textNode('p', `One-click install needs a system password prompt (pkexec), which this computer lacks. Run in a terminal: ${entry.terminal}`, 'hb-detail'));
  }
  if (mine && job.output.length) {
    const log = textNode('pre', job.output.slice(-12).join('\n'), 'hb-install-log');
    log.setAttribute('aria-live', 'polite'); wrap.append(log);
  }
  const starting = mine && job.action === 'start';
  const alternative = starting ? entry.start_terminal : entry.terminal;
  if (mine && job.state === 'failed') wrap.append(textNode('p', `${starting ? 'Service start' : 'Install'} failed.${alternative ? ` Terminal alternative: ${alternative}` : ''}`, 'hb-detail'));
  if (mine && job.state === 'succeeded') wrap.append(textNode('p', `${starting ? 'Service-start command' : 'Installation command'} finished. Status is checked separately.`, 'hb-detail'));
  appendRemovalPlan(wrap, entry, tool, name, previousRemoval);
}
function repaintHeartbeat() {
  paintToolManagement();
  if (typeof document.querySelectorAll !== 'function') return;
  document.querySelectorAll('[data-heartbeat-tool]').forEach(paintHeartbeatLight);
  document.querySelectorAll('[data-heartbeat-detail]').forEach(node => { node.textContent = heartbeatText(heartbeatState.byId.get(node.heartbeatTool)); });
  document.querySelectorAll('[data-heartbeat-install]').forEach(paintInstallControl);
  if (typeof renderAppServiceStarts === 'function') renderAppServiceStarts();
  if (typeof renderSupportApps === 'function') renderSupportApps();
  if (typeof renderAppStatusRail === 'function') renderAppStatusRail();
  // The live light supersedes the launch-time PATH line and per-tool check buttons.
  const live = heartbeatState.byId.size > 0;
  document.querySelectorAll('.software-presence, .software-check').forEach(node => { if (!node.id || node.id !== 'software-check-python') node.hidden = live; });
  const summary = byId('hb-summary');
  if (summary && heartbeatStale()) {
    summary.replaceChildren(textNode('span', heartbeatText(null)));
    return;
  }
  if (summary && heartbeatState.report) {
    const count = light => heartbeatState.report.tools.filter(tool => tool.light === light).length;
    summary.replaceChildren(...['green', 'amber', 'red', 'grey'].map(light => {
      const item = document.createElement('span'); const dot = document.createElement('i'); dot.className = `hb-light hb-${light}`; dot.setAttribute('aria-hidden', 'true');
      item.append(dot, textNode('span', `${count(light)} ${heartbeatLabels[light].toLowerCase()}`)); return item;
    }), textNode('span', `Observed ${formatRefreshTime(new Date(heartbeatState.report.checked_at))} · presence checks do not verify health or integration`));
  }
}
async function heartbeatFetch(path, options = {}) {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch(path, {cache: 'no-store', mode: 'same-origin', redirect: 'error', signal: controller.signal, ...options, credentials: 'same-origin',
      headers: {'Accept': 'application/json', 'X-Megalodon-Check': '1', ...(options.headers || {})}});
    const value = await response.json();
    if (!response.ok) { const error = new Error(value && value.error || 'Request failed'); error.status = response.status; throw error; }
    return value;
  } finally { window.clearTimeout(timeout); }
}
function validHeartbeat(value) {
  if (!value || value.schema !== 'megalodon-tool-heartbeat-v1' || !Array.isArray(value.tools) || value.tools.length !== workflowToolIds.length) throw new Error('Invalid heartbeat');
  const checkedAt = typeof value.checked_at === 'string' ? Date.parse(value.checked_at) : NaN;
  if (!Number.isFinite(checkedAt) || Date.now() - checkedAt > 90000 || checkedAt - Date.now() > 5000) throw new Error('Expired heartbeat');
  value.tools.forEach((tool, index) => {
    if (!tool || tool.id !== workflowToolIds[index] || !['green', 'amber', 'red', 'grey'].includes(tool.light)) throw new Error('Invalid heartbeat');
  });
  return value;
}
function showInstallCompletion(job) {
  if (!job || !['succeeded', 'failed'].includes(job.state)) return false;
  const command = job.action === 'start' ? 'Service-start command' : 'Installation command';
  toolManagementFeedback(job.state === 'succeeded'
    ? `${command} finished. Status is checked separately.`
    : `${command} failed. See the tool for details.`);
  return true;
}
function toolManagementFeedback(message) {
  byId('setup-check-status').textContent = message;
  const appStatus = byId('app-service-start-feedback');
  if (appStatus) appStatus.textContent = message;
}
async function pollHeartbeat(force = false) {
  if (heartbeatState.polling) return;
  window.clearTimeout(heartbeatState.timer);
  if (document.visibilityState === 'hidden') return;
  heartbeatState.polling = true;
  // An install started while this poll was in flight is newer than its
  // /api/install answer; that answer must not erase the running job.
  const jobSeq = heartbeatState.jobSeq || 0;
  const [reportResult, installResult, supportAppsResult] = await Promise.allSettled([
    heartbeatFetch('/api/heartbeat', force === true ? {headers: {'X-Megalodon-Refresh': '1'}} : {}),
    heartbeatFetch('/api/install'), heartbeatFetch('/api/support-apps')]);
  try {
    if (reportResult.status !== 'fulfilled') throw new Error('Heartbeat unavailable');
    const report = validHeartbeat(reportResult.value);
    heartbeatState.report = report;
    heartbeatState.byId = new Map(report.tools.map(tool => [tool.id, tool]));
    heartbeatState.failed = false; heartbeatState.failures = 0;
  } catch (_) {
    heartbeatState.failed = true;
    heartbeatState.failures = Math.min(heartbeatState.failures + 1, 5);
  }
  try {
    if (installResult.status !== 'fulfilled') throw new Error('Catalog unavailable');
    const install = installResult.value;
    if (!install || !Array.isArray(install.tools)) throw new Error('Invalid catalog');
    heartbeatState.catalog = install.tools;
    heartbeatState.managementEnabled = Boolean(install.management && install.management.enabled === true);
    if ((heartbeatState.jobSeq || 0) === jobSeq) {
      const previous = heartbeatState.job;
      heartbeatState.job = install.job && install.job.state !== 'idle' ? install.job : null;
      if (previous && previous.state === 'running') showInstallCompletion(heartbeatState.job);
    }
    heartbeatState.catalogFailed = false;
  } catch (_) {
    heartbeatState.catalogFailed = true;
    heartbeatState.managementEnabled = false;
    heartbeatState.catalog = null;
    if ((heartbeatState.jobSeq || 0) === jobSeq) heartbeatState.job = null;
  }
  try {
    if (supportAppsResult.status !== 'fulfilled') throw new Error('Support-app status unavailable');
    const supportApps = supportAppsResult.value;
    const expected = [['wireshark','Wireshark'],['zenmap','Zenmap'],['clamtk','ClamTk']];
    if (!supportApps || supportApps.schema !== 'megalodon-support-apps-v1'
        || !Array.isArray(supportApps.apps) || supportApps.apps.length !== expected.length) throw new Error('Invalid support-app catalog');
    supportApps.apps.forEach((app, index) => {
      if (!app || app.id !== expected[index][0] || app.name !== expected[index][1]
          || typeof app.available !== 'boolean'
          || !['available','unsupported_platform','no_desktop_session','not_found'].includes(app.reason)
          || app.available !== (app.reason === 'available')) throw new Error('Invalid support-app entry');
    });
    heartbeatState.supportApps = supportApps;
    heartbeatState.supportAppsFailed = false;
  } catch (_) {
    heartbeatState.supportApps = null;
    heartbeatState.supportAppsFailed = true;
  }
  if(heartbeatState.managementEnabled&&!heartbeatState.sessionToken&&!heartbeatState.sessionDismissed){try{await refreshInstallSession();}catch(_){heartbeatState.sessionFailed=true;}}
  if(!heartbeatState.managementEnabled)heartbeatState.sessionToken='';
  heartbeatState.polling = false;
  // Every completed poll starts a delay. Only report.checked_at dates the observation.
  heartbeatState.lastAt = Date.now();
  repaintHeartbeat();
  if (typeof renderTelemetryConnections === 'function') renderTelemetryConnections();
  if (document.visibilityState !== 'hidden') heartbeatState.timer = window.setTimeout(pollHeartbeat, heartbeatDelay());
}
function heartbeatDelay() {
  if (heartbeatState.job?.state === 'running') return 2000;
  if (heartbeatState.failed) return Math.min(60000, 5000 * 2 ** (heartbeatState.failures - 1));
  return heartbeatState.catalogFailed || heartbeatState.sessionFailed ? 5000 : 60000;
}
async function startInstall(toolId, name, entry, action = 'install') {
  let token = toolManagementToken();
  if(heartbeatState.submitting)return;
  if (!heartbeatState.managementEnabled || !token || heartbeatStale()) {
    toolManagementFeedback('Tool management needs an enabled launch, its operator token, and current tool observations.');
    return;
  }
  const starting = action === 'start';
  const question = starting ? `Start the ${name} service?\n\nIt keeps running until you stop it or restart the computer, and may start automatically at boot if its package enabled that.`
    : `Install ${name}?\n\n${entry.summary}`;
  // The labeled button and visible package notice precede OS authorization.
  const systemInstall = action === 'install' && entry.method === 'apt' && entry.one_click && entry.summary;
  if (!systemInstall && !window.confirm(`${question}\n\nYour computer may ask for your password. MEGALODON never sees it.`)) return;
  heartbeatState.submitting=true;repaintHeartbeat();
  try {
    const submit=()=>heartbeatFetch('/api/install', {method:'POST',body:JSON.stringify({tool:toolId,action}),headers:{'Content-Type':'application/json','X-Megalodon-Install':'1','X-Megalodon-Install-Token':token}});
    let job;try{job=await submit();}catch(error){if(error.status!==403)throw error;heartbeatState.sessionToken='';byId('tool-management-token').value='';try{token=await refreshInstallSession(true);}catch(_){heartbeatState.sessionFailed=true;throw error;}if(!token)throw error;job=await submit();}
    heartbeatState.job = job;
    heartbeatState.jobSeq = (heartbeatState.jobSeq || 0) + 1;
    if (!showInstallCompletion(job)) toolManagementFeedback(`${starting ? 'Starting' : 'Installing'} ${name}… Approve the password prompt if one appears.`);
  } catch (error) {
    if (error.status === 403) {heartbeatState.sessionToken='';byId('tool-management-token').value='';}
    toolManagementFeedback(`${name} could not be ${starting ? 'started' : 'installed'}: ${error.message}.`);
  }
  heartbeatState.submitting=false;repaintHeartbeat(); pollHeartbeat();
}
const managementInput = byId('tool-management-token'), managementForget = byId('tool-management-forget');
const toolCheckNow = byId('tool-check-now');
if (toolCheckNow) toolCheckNow.addEventListener('click', async () => {
  if (heartbeatState.polling) { byId('tool-check-now-status').textContent = 'A local check is already running.'; return; }
  toolCheckNow.disabled = true;
  byId('tool-check-now-status').textContent = 'Checking local tool presence…';
  try {
    await pollHeartbeat(true);
    byId('tool-check-now-status').textContent = heartbeatState.failed
      ? 'Local tool check failed; prior observations are stale.'
      : `Local presence observed ${formatRefreshTime(new Date(heartbeatState.report.checked_at))}. This does not verify tool health or configuration.`;
  } finally { toolCheckNow.disabled = false; }
});
if (managementInput) managementInput.addEventListener('input', repaintHeartbeat);
if (managementForget) managementForget.addEventListener('click', () => {
  heartbeatState.sessionToken='';heartbeatState.sessionDismissed=true;
  if (managementInput) managementInput.value = '';
  repaintHeartbeat();
});
if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') document.addEventListener('visibilitychange', () => {
  window.clearTimeout(heartbeatState.timer);
  if (document.visibilityState === 'hidden') return;
  repaintHeartbeat();
  // The in-flight poll owns the next timer, including after a hide/show cycle.
  if (heartbeatState.polling) return;
  const age = Date.now() - heartbeatState.lastAt;
  const delay = heartbeatDelay();
  if (age < 0 || age >= delay) pollHeartbeat();
  else heartbeatState.timer = window.setTimeout(pollHeartbeat, delay - age);
});
"""
