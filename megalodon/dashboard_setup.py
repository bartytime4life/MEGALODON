"""First-launch presentation and bounded startup receipt rendering."""

from .dashboard_heartbeat import HEARTBEAT_JS

SETUP_HTML = """
  <section class="hud-start" aria-labelledby="setup-title">
    <header class="setup-heading">
      <div><p class="eyebrow">Set up with confidence</p><h2 id="setup-title" tabindex="-1">Data and tools</h2>
      <p>Check this computer, then prepare the tools you need. Core telemetry runs locally.</p>
      <p><a href="#apps-connections-title">Install or configure an app →</a> · <a href="#support-config-title">Capture and collector settings →</a></p></div>
      <a class="setup-help-link" href="#room-help-title">How this works <span aria-hidden="true">↗</span></a>
    </header>
    <div class="setup-main">
      <section class="setup-health" aria-labelledby="setup-check-title">
        <p class="setup-step">01 / CHECK YOUR COMPUTER</p>
        <h3 id="setup-check-title">System Health Center</h3>
        <p id="setup-check-guide">Python and SQLite run the HUD. Check their versions and whether the selected data store can be read.</p>
        <div class="setup-check-actions"><button id="setup-check" class="setup-primary" type="button">Check this computer <span aria-hidden="true">→</span></button>
          <button id="setup-download-report" class="setup-report-button" type="button" disabled>Save check report</button></div>
        <p id="setup-check-status" class="setup-check-status" role="status" aria-live="polite">Ready when you are. Checks run only when you click.</p>
        <a id="setup-check-next" hidden></a>
        <div id="setup-check-breakdown" role="group" aria-labelledby="setup-check-breakdown-title" hidden>
          <p id="setup-check-breakdown-title"></p>
          <div id="setup-check-results" class="setup-check-results" aria-busy="false"></div>
        </div>
        <p id="setup-source" role="status">Reading the selected data source…</p>
        <div id="hb-summary" class="hb-summary" role="status" aria-live="polite">Reading tool heartbeat…</div>
        <div class="setup-status-grid" aria-label="Tool observations">
          <div><span>Executables</span><b id="setup-installed-count">Not checked</b></div>
          <div><span>Process names</span><b id="setup-running-count">Not checked</b></div>
        </div>
        <p id="setup-readiness" role="status">Reading startup information…</p>
        <details class="tool-status-details"><summary>See every tool observation</summary>
          <p class="setup-boundary">Found means an executable is in a checked PATH or known installation prefix. A process name is only a point-in-time observation. Neither proves health, installation quality, or a data connection.</p>
          <div id="setup-tool-status" class="tool-status-list" tabindex="0" role="region"
               aria-label="Tool status"></div>
        </details>
        <p class="setup-check-boundary">Status lights show recent presence observations: green found, amber setup incomplete, red not found, grey unknown or stale. A matching process or model file does not prove health, a data connection, or AI readiness. Checks never scan, capture, or change configuration. Tool management requires an explicitly enabled launch, its operator token, and your confirmation.</p>
        <button id="tool-check-now" type="button">Check tool presence now</button><p id="tool-check-now-status" role="status">Waiting for a local observation.</p>
      </section>
      <section class="setup-software" aria-labelledby="setup-software-title">
        <p class="setup-step">02 / CHOOSE YOUR WORKFLOW</p>
        <h3 id="setup-software-title" tabindex="-1">Software, without the guesswork</h3>
        <p>Python runs the HUD. Everything else supports a specific workflow; you do not need to download every tool.</p>
        <details class="tool-status-details" id="tool-management-controls">
          <summary>Authorize Install, Start and Open</summary>
          <p id="tool-management-status" role="status">Observation mode. To use Install, Start and Open, restart the HUD with --enable-tool-management as your ordinary Linux user.</p>
          <div class="tool-management-launch">
            <p>Copy the restart command for Install/Start/Open from this exact HUD launcher. Copying prepares the command only. Stop the current HUD before running it; a different port does not release its managed evidence store. See Reopen or stop MEGALODON below for the background-service command.</p>
            <code id="tool-management-command">Restart command for Install/Start/Open unavailable</code>
            <button id="tool-management-copy" class="setup-primary" type="button" disabled>Copy restart command for Install/Start/Open</button>
            <p id="tool-management-copy-status" role="status" aria-live="polite">Reading this HUD's launch method…</p>
          </div>
          <label class="field" for="tool-management-token">Tool management token from the HUD terminal<input id="tool-management-token" type="password" autocomplete="off" spellcheck="false" maxlength="32" disabled></label>
          <button id="tool-management-forget" type="button">Forget token</button>
          <p>The token stays in this page's memory and expires when the HUD stops. It is separate from your system password and the AI token. Reloading the page clears it.</p>
        </details>
        <div class="setup-software-filters">
          <label for="setup-software-workflow">I want to…<select id="setup-software-workflow"><option value="start">Prepare the basics</option><option value="network">Review network evidence</option><option value="host">Explore host and security tools</option><option value="monitor">Explore monitoring tools</option><option value="ai">Explore local AI</option><option value="all">See all software</option></select></label>
          <label for="setup-software-search">Find software<input id="setup-software-search" type="search" placeholder="Search all software…" maxlength="80" autocomplete="off"></label>
        </div>
        <p id="setup-software-count" class="setup-software-count" role="status"></p>
        <div id="setup-software-list" class="setup-software-list"></div>
        <p class="setup-download-note">After authorization, Install runs a fixed Ubuntu or Python package or downloads the example Qwen model; system packages and service starts use your computer's password prompt. Packages can start services. <a href="#apps-connections-title">Open app installation controls →</a></p>
      </section>
    </div>
    <div class="setup-bottom">
      <section class="setup-account" aria-labelledby="setup-account-title">
        <h3 id="setup-account-title" tabindex="-1">Local sign-in</h3>
        <p>The HUD opens without sign-in by default. You can set a reusable password for the installed desktop HUD. Source launches use a random password shown in their terminal. These buttons prepare commands; they do not change a running HUD or create an online account.</p>
        <div class="setup-account-actions">
          <button id="account-password-set-copy" type="button" disabled>Copy password setup command</button>
          <button id="account-password-status-copy" type="button" disabled>Copy password status command</button>
        </div>
        <code id="account-password-command">Password command unavailable</code>
        <p id="account-password-feedback" role="status" aria-live="polite">Reading this HUD's Python environment…</p>
        <label class="field" for="account-port">Protected session port (optional)<input id="account-port" inputmode="numeric" placeholder="8798" maxlength="5" autocomplete="off"></label>
        <p>The prepared command adds <code>--require-sign-in</code>. Stop the current HUD first; a different port does not release its managed evidence store. A protected launch requires a new session. Setting a password alone does not protect this one.</p>
        <div class="setup-account-actions">
          <button id="account-launch-build" type="button" disabled>Prepare protected launch</button>
          <button id="account-launch-copy" type="button" disabled>Copy protected launch</button>
        </div>
        <code id="account-launch-command">Protected launch unavailable</code>
        <p id="account-launch-feedback" role="status" aria-live="polite">A new session will require your saved password, or show a random password in its terminal.</p>
      </section>
      <details class="setup-launch-help">
        <summary id="setup-reopen">Reopen or stop MEGALODON</summary>
        <p id="setup-launch-intro">Reading the launch method for this HUD…</p>
        <code id="setup-reopen-command">Launch command unavailable</code>
        <button id="setup-reopen-copy" type="button" disabled>Copy reopen command</button>
        <p id="setup-launch-context">For a foreground HUD, Ctrl+C in its launch terminal stops that session. For the installed background HUD, run <code>systemctl --user stop megalodon-hud.service</code> in a terminal before running the prepared command. Stopping the HUD stops its in-process collection and releases its managed evidence store; it leaves the login-startup preference unchanged. Separately managed companion services keep their own lifecycle. Keep the new launch terminal open.</p>
        <p id="setup-reopen-feedback" role="status"></p>
        <div id="setup-source-launch" hidden><p>From the reviewed repository folder, you can also check and launch the checkout:</p><code>./scripts/start-local.sh --check</code><code>./scripts/start-local.sh</code><p>The source launcher selects a compatible Python environment; it does not install packages or create sample data.</p></div>
        <p><a href="https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-pc-setup.md" target="_blank" rel="noopener noreferrer">Open the local PC setup guide ↗</a> · <a href="#room-help-title">Get help in the HUD</a></p>
      </details>
      <details class="setup-actions-card">
        <summary id="setup-next-session">Change data for the next launch</summary>
        <div class="setup-form">
          <p>Prepare and copy a relaunch command for an existing data source. Empty fields keep this launcher's defaults. This form does not open or change files.</p>
          <label class="field">Settings file override<input id="setup-config" placeholder="/absolute/private/settings.toml" maxlength="512" aria-describedby="setup-config-note"></label>
          <p id="setup-config-note">An explicit settings file overrides the launcher's default settings for this launch only.</p>
          <label class="field">Completed offline run<input id="setup-offline" placeholder="/absolute/private/completed-run" maxlength="512"></label>
          <label class="field">Suricata store<input id="setup-suricata" placeholder="/absolute/private/suricata.db" maxlength="512"></label>
          <label class="field">Local port (optional)<input id="setup-port" inputmode="numeric" placeholder="8798" maxlength="5" aria-describedby="setup-port-note"></label>
          <p id="setup-port-note">Leave blank to use the configured port, or choose an unused port from 1 to 65535. Stop the current HUD first; changing the port does not release its managed evidence store.</p>
          <p>Launch options affect only the new session. For example, <code>--no-auto-companions</code> disables collection only in that session. They do not change the saved background-service settings.</p>
          <button id="setup-build" type="button">Prepare launch command</button>
          <code id="setup-command">Launch command unavailable</code><button id="setup-copy" type="button" disabled>Copy launch command</button>
          <p id="setup-feedback" role="status">Run the prepared command in your MEGALODON terminal.</p>
        </div>
      </details>
    </div>
  </section>
"""

SETUP_JS = r"""
const setupState = {readiness: null, runtime: null, sourceStatus: null, loadFailed: false};
const workflowToolIds = ['core', 'tshark', 'zeek', 'suricata', 'scapy', 'nftables', 'clamav', 'osquery', 'qwen', 'nmap', 'lynis', 'aide'];
const startupToolIds = ['python-sqlite', 'wireshark-tshark', 'zeek', 'suricata', 'scapy', 'nftables', 'clamav', 'osquery', 'qwen-ollama', 'nmap', 'lynis', 'aide'];
function toolPresenceText(index) {
  const report = setupState.readiness;
  if (!report) return 'Tool presence not checked';
  const labels = {executable_found: 'Executable found', not_found: 'Not found in checked locations', not_checked: 'Not checked by executable discovery'};
  return labels[report.tools[index].status];
}
// Apps & integrations intentionally keeps the one-shot HUD-launch presence
// snapshot rather than following a fresher Check this computer result on
// Setup (see the "Read the status with confidence" Help section) so its map
// stays stable regardless of what the operator checks elsewhere. That
// boundary used to be implicit and untimestamped; this makes it visible
// instead of pretending the two views share one always-current answer.
function appsPresenceFreshnessNote() {
  if (setupState.loadFailed) return 'Startup observations are unavailable; the HUD-launch check could not be retrieved. Choose Check this computer in Setup for a fresh read.';
  if (!setupState.readiness) return 'Not checked at HUD launch.';
  const when = formatRefreshTime(new Date(setupState.readiness.checked_at));
  return `Checked at HUD launch, ${when}. This does not change after Check this computer in Setup; reopen the HUD for a fresh Apps presence check.`;
}
const runtimeStatuses = new Set(['running', 'not_running', 'not_applicable', 'not_checked']);
function validatedRuntimeReport(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || !referenceExactKeys(value, ['schema', 'checked_at', 'platform', 'probe_mode', 'boundaries', 'tools'])
      || value.schema !== 'megalodon-tool-runtime-v1'
      || value.probe_mode !== 'process_name_presence_only'
      || typeof value.checked_at !== 'string' || typeof value.platform !== 'string'
      || !Array.isArray(value.boundaries) || value.boundaries.length !== 4
      || !value.boundaries.every(item => typeof item === 'string' && item.length > 0 && item.length <= 240)
      || !Array.isArray(value.tools) || ![10,startupToolIds.length].includes(value.tools.length)) throw new Error('Invalid runtime receipt');
  if(value.tools.length===10)value.tools.push({id:'lynis',status:'not_checked'},{id:'aide',status:'not_checked'});
  value.tools.forEach((tool, index) => {
    if (!tool || typeof tool !== 'object' || Array.isArray(tool)
        || !referenceExactKeys(tool, ['id', 'status']) || tool.id !== startupToolIds[index]
        || !runtimeStatuses.has(tool.status)) throw new Error('Invalid runtime receipt');
  });
  return value;
}
const setupToolNames = {
  'python-sqlite': 'MEGALODON core', 'wireshark-tshark': 'Wireshark / TShark', zeek: 'Zeek', suricata: 'Suricata',
  scapy: 'Scapy', nftables: 'nftables', clamav: 'ClamAV', osquery: 'osquery', 'qwen-ollama': 'Local AI / Ollama',
  nmap: 'Nmap', lynis:'Lynis', aide:'AIDE'
};
function renderToolStatus() {
  const evidence = latestToolEvidence();
  const readiness = evidence.readiness;
  const runtime = evidence.runtime;
  const installedCount = readiness ? readiness.tools.filter(tool => tool.status === 'executable_found').length : null;
  const runningCount = runtime ? runtime.tools.filter(tool => tool.status === 'running').length : null;
  byId('setup-installed-count').textContent = installedCount === null ? 'Not checked'
    : readiness.tools.every(tool => tool.status === 'not_checked') ? 'Unable to check' : `${installedCount} found`;
  byId('setup-running-count').textContent = runningCount === null || !runtime.tools.some(tool => ['running', 'not_running'].includes(tool.status))
    ? 'Not checked' : `${runningCount} observed`;
  const presenceLabels = {executable_found: 'Executable found', not_found: 'Not found', not_checked: 'Not checked'};
  const runtimeLabels = {running: 'Process observed', not_running: 'Process not observed', not_applicable: 'Runtime not applicable', not_checked: 'Runtime not checked'};
  byId('setup-tool-status').replaceChildren(...startupToolIds.map((id, index) => {
    const row = document.createElement('div'); row.className = 'tool-status-row';
    const name = document.createElement('strong'); name.textContent = setupToolNames[id] || id;
    const badges = document.createElement('div'); badges.className = 'tool-status-badges';
    const presenceStatus = readiness ? readiness.tools[index].status : 'not_checked';
    const runtimeStatus = runtime ? runtime.tools[index].status : 'not_checked';
    const presence = document.createElement('span'); presence.className = `status-badge ${presenceStatus}`; presence.textContent = presenceLabels[presenceStatus];
    const process = document.createElement('span'); process.className = `status-badge ${runtimeStatus}`; process.textContent = runtimeLabels[runtimeStatus];
    badges.append(presence, process); row.append(name, badges); return row;
  }));
}
async function loadSetup() {
  setupState.sourceStatus = null;
  try {
    const value = await requestJSON('/api/setup');
    if (!referenceExactKeys(value, ['schema', 'source_status', 'readiness', 'runtime']) || value.schema !== 'dashboard-setup-v2'
        || !['connected', 'not_configured'].includes(value.source_status)) throw new Error('Invalid setup receipt');
    const report = value.readiness === null ? null : validateReadinessReport(JSON.stringify(value.readiness));
    const runtime = value.runtime === null ? null : validatedRuntimeReport(value.runtime);
    setupState.readiness = report;
    setupState.runtime = runtime;
    setupState.sourceStatus = value.source_status;
    setupState.loadFailed = false;
    byId('setup-source').textContent = value.source_status === 'connected'
      ? 'A local data source was selected at startup. Use Check this computer to verify current access; capture status and traffic counts are checked separately.'
      : 'No local data file was available at startup. Tool checks still work. After importing into the configured location, refresh the HUD to check again. A different data source needs a new session.';
    byId('setup-readiness').textContent = report
      ? `Startup observations from ${formatRefreshTime(new Date(report.checked_at))}. Use Check this computer to update them.`
      : 'Choose Check this computer to read current local observations.';
    renderToolStatus();
    // loadIntegrationMap()'s own finally block already calls
    // renderIntegrationMap() once whether it succeeds or fails, so a failed
    // attempt (snapshot still null, failed true) has already rendered this
    // panel and must stay in sync here too - snapshot alone is too narrow.
    if (typeof integrationState !== 'undefined' && (integrationState.snapshot || integrationState.failed)) renderIntegrationMap();
  } catch (_) {
    setupState.sourceStatus = null;
    setupState.readiness = null;
    setupState.runtime = null;
    // Distinct from a genuinely absent/not-yet-checked readiness: the check
    // may well have run at launch, it just could not be retrieved here.
    // appsPresenceFreshnessNote() must not report this as "not checked".
    setupState.loadFailed = true;
    byId('setup-source').textContent = 'Setup information unavailable. Existing telemetry controls remain independent.';
    byId('setup-readiness').textContent = 'Startup observations are unavailable. Choose Check this computer to try a fresh read.';
    renderToolStatus();
    // Matches the success path above, including a failed (snapshot-less)
    // Apps load: if Apps already rendered before this request failed, its
    // Presence rows and freshness line would otherwise stay on their prior
    // text until an unrelated filter or control triggered another render.
    if (typeof integrationState !== 'undefined' && (integrationState.snapshot || integrationState.failed)) renderIntegrationMap();
  }
  renderSoftwareShelf();
}
const localCheckState = {snapshot: null, busy: false, failed: false, focusTool: null, retryAt: 0};
const softwareCatalog = [
  {url:'https://cisofy.com/lynis/',link:'Lynis publisher guide',id:'lynis',name:'Lynis',mark:'Ly',group:'host',requirement:'Optional · free local audit',purpose:'Review Linux configuration weaknesses.',note:'Run a bounded unprivileged audit in Host security. It reports suggestions and does not apply hardening changes.'},
  {url:'https://aide.github.io/',link:'AIDE publisher guide',id:'aide',name:'AIDE',mark:'Ai',group:'host',requirement:'Optional · free file integrity',purpose:'Compare critical files with a recorded initial baseline.',note:'Record an observed baseline and explicitly check for changes. The baseline does not certify a clean system and is never replaced automatically.'},
  {id: 'python', name: 'Python', mark: 'Py', group: 'start', requirement: 'Required · 3.11+', purpose: 'The runtime that powers MEGALODON.', note: 'This HUD already runs in Python. Check its version here before installing another copy.', url: 'https://www.python.org/downloads/', link: 'Python downloads'},
  {id: 'git', name: 'Git', mark: 'Git', group: 'start', requirement: 'Optional · source checkout', purpose: 'Download and update a copy of the repository.', note: 'Needed for the clone workflow. A packaged installation or downloaded source archive does not require Git. Git presence is not included in these checks.', url: 'https://git-scm.com/install/', link: 'Git downloads'},
  {id: 'tshark', name: 'Wireshark / TShark', mark: 'Ws', group: 'network', requirement: 'Optional · packet metadata', purpose: 'Inspect packet captures and extract metadata.', note: 'Configure capture access and select an interface here. Start background tools runs TShark without opening Wireshark; accepted packet metadata feeds the HUD.', url: 'https://www.wireshark.org/download.html', link: 'Wireshark downloads'},
  {id: 'zeek', name: 'Zeek', mark: 'Z', group: 'network', requirement: 'Optional · connection metadata', purpose: 'Turn network activity into structured connection logs.', note: 'Background monitoring schedules bounded Zeek samples on the selected interface after capture access is configured. Review Sensors for the latest sample; executable presence alone is not a data feed.', url: 'https://zeek.org/get-zeek/', link: 'Zeek downloads'},
  {id: 'suricata', name: 'Suricata', mark: 'Su', group: 'network', requirement: 'Optional · sensor observations', purpose: 'Produce security alerts for later review.', note: 'Configure the fixed local service and EVE source here. Background tools can start the configured sensor; accepted source timestamps confirm which observations reached the HUD.'},
  {id: 'scapy', name: 'Scapy', mark: 'Sc', group: 'network', requirement: 'Optional · capture extra', purpose: 'Provide Python packet handling for approved capture workflows.', note: 'Install in the MEGALODON Python environment. These checks do not inspect Python packages or grant capture permissions.', link: 'Scapy install guide'},
  {id: 'nftables', name: 'nftables', mark: 'nf', group: 'host', requirement: 'Optional · Linux only', purpose: 'Linux firewall tooling for reviewing response plans.', note: 'Installing nftables changes no rules. The local defense workflow can preview and, after separate approval, apply a five-minute block for an observed remote address on this PC.', url: 'https://netfilter.org/projects/nftables/index.html', link: 'nftables install guide'},
  {id: 'clamav', name: 'ClamAV', mark: 'Cl', group: 'host', requirement: 'Optional · scoped local collection', purpose: 'Scan the local Downloads folder daily and review aggregate counts.', note: 'The local HUD automatically runs fixed scans and watches completed reports when ClamAV and Downloads are available. Use the signature update control in Setup when needed. Collection does not quarantine or upload files.'},
  {id: 'osquery', name: 'osquery', mark: 'oq', group: 'host', requirement: 'Optional · local package count', purpose: 'Review a fixed DEB package-count query.', note: 'The local HUD automatically runs the fixed read-only count hourly and watches completed results when osquery is available. It never imports package names.'},
  {id: 'qwen', name: 'Local AI + Ollama', mark: 'AI', group: 'ai', requirement: 'Optional · local advisory', purpose: 'Host an optional local language model for bounded explanations.', note: 'Ollama runs installed models locally. Choose a model in Local AI; availability and completed responses are checked separately.', link: 'Ollama downloads'},
  {id: 'nmap', name: 'Nmap', mark: 'Nm', group: 'network', requirement: 'Optional · scoped local collection', purpose: 'Review a completed authorized network inventory.', note: 'The local HUD runs hourly inventory and watches completed XML reports. Configure an authorized target here; inventory supplies aggregate counts. Separate bounded host discovery populates the local-network map for a scope selected in Setup.'}
];
// Keep reading context across check updates and filter changes; keys are the fixed catalog.
const softwareGuidanceOpen = new Map(softwareCatalog.map(item => [item.id, false]));
let softwareShelfGeneration = 0;
function checkTimestamp(value) {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && Date.parse(value) <= Date.now() + 300000
    && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
}
function validateLocalCheckReport(value) {
  const version = value => typeof value === 'string' && /^\d{1,3}(?:\.\d{1,3}){1,3}(?:[a-z0-9.+-]{0,24})?$/.test(value);
  if (!referenceExactKeys(value, ['schema', 'checked_at', 'environment', 'source', 'readiness', 'runtime'])
      || value.schema !== 'dashboard-local-checks-v1' || !checkTimestamp(value.checked_at)
      || !referenceExactKeys(value.environment, ['python_version', 'sqlite_version', 'platform'])
      || !version(value.environment.python_version) || !version(value.environment.sqlite_version)
      || !['linux', 'windows', 'other'].includes(value.environment.platform)
      || !referenceExactKeys(value.source, ['status'])
      || !['available', 'not_configured', 'unavailable'].includes(value.source.status)) throw new Error('Invalid local check report');
  const readiness = validateReadinessReport(JSON.stringify(value.readiness));
  const runtime = validatedRuntimeReport(value.runtime);
  if (!checkTimestamp(runtime.checked_at) || !['linux', 'windows', 'other'].includes(runtime.platform)
      || runtime.platform !== value.environment.platform || readiness.platform !== value.environment.platform) throw new Error('Invalid local check platform');
  return {...value, readiness, runtime};
}
async function requestLocalCheck() {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 5000);
  let reader = null;
  try {
    const response = await fetch('/api/local-checks', {headers: {'Accept': 'application/json', 'X-Megalodon-Check': '1'}, cache: 'no-store', mode: 'same-origin', credentials: 'same-origin', redirect: 'error', signal: controller.signal});
    if (!response.ok) { const error = new Error('Check unavailable'); error.status = response.status; throw error; }
    const declared = response.headers.get('Content-Length');
    if (declared !== null && (!/^(0|[1-9][0-9]*)$/.test(declared) || !Number.isSafeInteger(Number(declared)) || Number(declared) > 20480)) throw new Error('Invalid check length');
    reader = response.body.getReader();
    const chunks = []; let size = 0;
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      if (!(part.value instanceof Uint8Array)) throw new Error('Invalid check body');
      size += part.value.byteLength;
      if (size > 20480) throw new Error('Check too large');
      chunks.push(part.value);
    }
    if (declared !== null && Number(declared) !== size) throw new Error('Incomplete check');
    const bytes = new Uint8Array(size); let offset = 0;
    chunks.forEach(chunk => { bytes.set(chunk, offset); offset += chunk.byteLength; });
    return validateLocalCheckReport(JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes)));
  } finally {
    if (reader) { try { await reader.cancel(); } catch (_) {} }
    window.clearTimeout(timeout);
  }
}
function latestToolEvidence() { return localCheckState.snapshot || setupState; }
function optionalToolSummary(readiness) {
  const tools = readiness.tools.filter(tool => tool.id !== 'python-sqlite');
  const eligible = tools.filter(tool => tool.id !== 'scapy');
  const found = tools.filter(tool => tool.status === 'executable_found').length;
  const missing = tools.filter(tool => tool.status === 'not_found').length;
  const unchecked = tools.filter(tool => tool.status === 'not_checked').length;
  const eligibleUnchecked = eligible.filter(tool => tool.status === 'not_checked').length;
  const counts = `${found} found · ${missing} not found · ${unchecked} not checked`;
  const none = eligibleUnchecked === eligible.length;
  return {
    result: none ? 'Unable to check' : counts,
    state: eligibleUnchecked ? 'neutral' : missing ? 'attention' : 'ready',
    detail: none ? `${counts}. Executable discovery could not check any eligible tools.`
      : eligibleUnchecked ? 'Partial observation: some eligible tools could not be checked.'
      : 'Executable discovery completed. Missing optional software does not block the HUD.',
    eligible
  };
}
function appendDependencyGuidance(body, eligible) {
  const list = textNode('div', '', 'health-dependencies');
  const labels = [
    ['not_found', 'Not found in checked locations'],
    ['not_checked', 'Not checked'],
    ['executable_found', 'Executable found']
  ];
  const directoryTools = new Set(Array.from(byId('support-config-tool-id').options || [], option => option.value));
  for (const [status, title] of labels) {
    const tools = eligible.filter(tool => tool.status === status);
    if (!tools.length) continue;
    const group = textNode('div', '', 'dependency-' + status);
    group.append(textNode('strong', title), textNode('span', tools.map(tool => setupToolNames[tool.id]).join(' · ')));
    if (status === 'not_found') {
      const configurable = tools.filter(tool => directoryTools.has(workflowToolIds[startupToolIds.indexOf(tool.id)]));
      if (configurable.length) {
        const link = textNode('a', 'Review installed tool directories →');
        link.setAttribute('href', '#setup-tool-directories');
        group.append(textNode('p', 'Already installed? Check the directory for ' +
          configurable.map(tool => setupToolNames[tool.id]).join(', ') + ', then select Check now again.'), link);
      }
    } else if (status === 'not_checked') {
      group.append(textNode('p', 'Availability is unknown. Retry Check now before deciding whether to install anything.'));
    }
    list.append(group);
  }
  list.append(textNode('p', 'Scapy is a Python package. It counts as not checked and needs separate verification.'));
  body.append(list);
}
function softwarePresence(item) {
  const receipt = localCheckState.snapshot;
  const stale = localCheckState.failed ? 'Previous observation · ' : '';
  if (item.id === 'python') return receipt ? `${stale}Python ${receipt.environment.python_version} in this service` : 'Check to see the active runtime';
  if (item.id === 'git') return 'Git is not included in local checks';
  const index = workflowToolIds.indexOf(item.id);
  const evidence = latestToolEvidence();
  if (!evidence.readiness || index < 0) return 'Availability not checked';
  const labels = {executable_found: 'Executable found', not_found: 'Not found in checked locations', not_checked: 'Not checked by executable discovery'};
  const stamp = receipt ? 'at last check' : 'at HUD launch';
  return `${stale}${labels[evidence.readiness.tools[index].status]} · ${stamp}`;
}
function renderSoftwareShelf() {
  const generation = ++softwareShelfGeneration;
  const query = String(byId('setup-software-search').value || '').trim().toLowerCase();
  const workflow = byId('setup-software-workflow').value || 'start';
  const items = softwareCatalog.filter(item => query
    ? `${item.name} ${item.purpose} ${item.requirement}`.toLowerCase().includes(query)
    : workflow === 'all' || item.group === workflow);
  byId('setup-software-count').textContent = query ? `${items.length} matching ${items.length === 1 ? 'tool' : 'tools'} across all workflows` : `${items.length} ${items.length === 1 ? 'tool' : 'tools'} in this workflow`;
  const rows = items.map(item => {
    const row = textNode('article', '', 'software-row'); row.id = `software-${item.id}`;
    if (localCheckState.focusTool === item.id && localCheckState.snapshot && !localCheckState.failed) row.className += ' software-checked';
    const heading = textNode('div', '', 'software-heading');
    const mark = textNode('span', item.mark, 'software-mark'); mark.setAttribute('aria-hidden', 'true');
    const title = textNode('h4', ''); if (item.id !== 'git') title.append(heartbeatLight(item.id)); title.append(textNode('span', item.name));
    const identity = textNode('div', '', 'software-identity'); identity.append(title, textNode('span', item.requirement, 'software-requirement'));
    if (item.id !== 'git') identity.append(heartbeatDetail(item.id));
    heading.append(mark, identity); row.append(heading, textNode('p', item.purpose, 'software-purpose'));
    const presence = textNode('p', softwarePresence(item), 'software-presence'); presence.id = `software-status-${item.id}`;
    presence.hidden = heartbeatState.byId.size > 0;
    const actions = textNode('div', '', 'software-actions');
    if (item.id !== 'git' && item.id !== 'python') {
      const configure = textNode('a', 'Configure '+item.name+' →', 'software-download');
      configure.id=`software-primary-${item.id}`;configure.href='#setup-app-'+item.id;actions.append(configure);
    } else {
      const link=textNode('a',`${item.link || item.name+' downloads'} ↗`,'software-download');link.id=`software-primary-${item.id}`;link.href=item.url;link.target='_blank';link.rel='noopener noreferrer';actions.append(link);
      if(item.id==='python'){const check=textNode('button',localCheckState.busy?'Checking…':'Check runtime','software-check');check.type='button';check.id='software-check-python';check.disabled=localCheckState.busy;check.addEventListener('click',()=>runLocalChecks('python'));actions.append(check);}
    }
    const more = textNode('details', '', 'software-details'); more.id = `software-guidance-${item.id}`;
    more.open = softwareGuidanceOpen.get(item.id);
    more.addEventListener('toggle', () => {
      // Ignore queued events from nodes removed by a newer search or check render.
      if (generation === softwareShelfGeneration) softwareGuidanceOpen.set(item.id, more.open);
    });
    const summary = textNode('summary', 'What to know before installing'); summary.id = `software-summary-${item.id}`;
    more.append(summary, textNode('p', item.note));
    if (item.id === 'qwen') { const model = textNode('a', 'Browse Ollama models ↗'); model.id = 'software-models-qwen'; model.href = 'https://ollama.com/library'; model.target = '_blank'; model.rel = 'noopener noreferrer'; more.append(model); }
    if (['tshark', 'zeek', 'nftables'].includes(item.id)) { const guide = textNode('a', 'MEGALODON setup guidance ↗'); guide.id = `software-guide-${item.id}`; guide.href = toolAcquisition[item.id].url; guide.target = '_blank'; guide.rel = 'noopener noreferrer'; more.append(guide); }
    row.append(presence, actions, more); return row;
  });
  byId('setup-software-list').replaceChildren(...(rows.length ? rows : [textNode('p', 'No software matches. Try a product name such as Python, Zeek, or Ollama.', 'setup-check-empty')]));
}
function renderHealthCards(report) {
  const stale = localCheckState.failed;
  const grid = byId('setup-check-results');
  const optional = optionalToolSummary(report.readiness);
  const store = {
    available: ['Ready', 'Readable', 'The selected store passed a bounded read. Open Evidence to review the records.', 'ready'],
    not_configured: ['Attention', 'No data file yet', 'You can use setup without data. After importing into the configured location, refresh the HUD. A different data source needs a new session.', 'attention'],
    unavailable: ['Failed', 'Read unavailable', 'The HUD could not confirm a readable store. Review launch settings and access before retrying.', 'failed']
  }[report.source.status];
  const checks = [
    ['Local service', 'Ready', 'Responded', 'The local HUD answered this request. Check again after restarting the service.', 'ready'],
    ['Active runtime', 'Ready', `Python ${report.environment.python_version} · SQLite ${report.environment.sqlite_version}`,
      'Versions reported by the running service. Compare them with your installation requirements.', 'ready'],
    ['Selected data store', ...store],
    ['Optional tools', optional.state === 'neutral' ? 'Unknown' : optional.state === 'attention' ? 'Attention' : 'Checked',
      optional.result, optional.detail + ' Presence alone cannot confirm operation.', optional.state, optional.eligible]
  ];
  byId('setup-check-breakdown-title').textContent = (stale ? 'Previous checks · stale' : 'Local check')
    + ' · ' + report.environment.platform + ' · ' + report.checked_at;
  const expanded = Array.from(grid.children, row => row.children[1].open);
  grid.replaceChildren(...checks.map(([title, label, value, detail, observation, eligible], index) => {
    const state = stale ? 'neutral' : observation;
    const row = textNode('div', '', 'setup-check-row check-' + state);
    const indicator = textNode('span', state === 'ready' ? '✓' : state === 'neutral' ? '—' : '!', 'setup-check-indicator is-' + state);
    indicator.setAttribute('aria-hidden', 'true');
    const body = textNode('details'), summary = textNode('summary');
    body.open = !!expanded[index];
    summary.append(textNode('strong', title), textNode('span', stale ? 'Stale' : label, 'health-label'),
      textNode('b', (stale ? 'Previous: ' : '') + value));
    body.append(summary, textNode('p', stale ? 'Last check failed. Retry before relying on this result.' : detail));
    if (!stale && eligible && report.environment.platform === 'linux') appendDependencyGuidance(body, eligible);
    row.append(indicator, body);
    return row;
  }));
}
function renderLocalCheckResults() {
  const report = localCheckState.snapshot;
  byId('setup-download-report').disabled = !report || localCheckState.busy || localCheckState.failed;
  const nextStep = byId('setup-check-next');
  nextStep.hidden = !report || localCheckState.failed;
  byId('setup-check-breakdown').hidden = !report;
  if (localCheckState.failed) byId('setup-check-guide').textContent = 'Runtime and data store access could not be verified.';
  if (!report) {
    if (localCheckState.failed) byId('setup-readiness').textContent = 'Current checks are unavailable. Any startup observations shown below are stale.';
    return;
  }
  if (!localCheckState.failed) {
    const [label, target] = {
      available: ['Review evidence', '#workspace-analysis'],
      not_configured: ['Open import help', '#room-help-title'],
      unavailable: ['Review launch settings', '#setup-category-advanced']
    }[report.source.status];
    byId('setup-check-guide').textContent = 'Expand a check for its evidence and next step. Results describe this observation only.';
    nextStep.textContent = label + ' →';
    nextStep.setAttribute('href', target);
  }
  renderHealthCards(report);
  byId('setup-source').hidden = true;
  byId('setup-readiness').textContent = `${localCheckState.failed ? 'Previous observations — stale' : 'Observed'} ${formatRefreshTime(new Date(report.checked_at))}. Check again after changing tools. Results may be reused for five seconds.`;
  renderToolStatus();
  // Apps & integrations deliberately does not re-render here: it stays on
  // the HUD-launch snapshot by design (see appsPresenceFreshnessNote).
}
function localCheckFocusTargetAvailable(control) {
  if (!control || control.disabled || typeof control.focus !== 'function') return false;
  let child = control;
  for (let ancestor = control; ancestor; child = ancestor, ancestor = ancestor.parentElement) {
    if (ancestor.hidden) return false;
    if (ancestor.tagName === 'DETAILS' && !ancestor.open && child.tagName !== 'SUMMARY') return false;
  }
  return true;
}
async function runLocalChecks(focusTool = null) {
  if (localCheckState.busy) return {ok: false, message: 'A check is already running. Wait for it to finish.'};
  if (Date.now() < localCheckState.retryAt) { const message = 'A check is already running. Wait five seconds, then try again.'; byId('setup-check-status').textContent = message; return {ok: false, message}; }
  const initiatingControl = document.activeElement;
  const initiatingControlId = initiatingControl && initiatingControl.id;
  const initiatingWorkspace = initiatingControl?.closest?.('.workspace-view');
  localCheckState.busy = true; localCheckState.focusTool = focusTool;
  const nextStep = byId('setup-check-next');
  nextStep.hidden = true;
  nextStep.removeAttribute('href');
  byId('setup-check-guide').textContent = 'Checking the runtime and data store…';
  byId('setup-check-breakdown').hidden = true;
  byId('setup-check').disabled = true; byId('setup-check').textContent = 'Checking this computer…';
  byId('setup-check-results').setAttribute('aria-busy', 'true'); byId('setup-download-report').disabled = true;
  byId('setup-check-status').textContent = 'Reading local versions, the selected store, and tool observations…';
  renderSoftwareShelf();
  try {
    const report = await requestLocalCheck();
    localCheckState.snapshot = report; localCheckState.failed = false; localCheckState.retryAt = 0;
    const item = softwareCatalog.find(entry => entry.id === focusTool);
    byId('setup-check-status').textContent = item ? `${item.name}: ${softwarePresence(item)}. All local checks updated.` : `Check complete. Review the four checks below.`;
    return {ok: true, message: byId('setup-check-status').textContent};
  } catch (error) {
    localCheckState.failed = true;
    const message = error.status === 429 ? 'A local check is already running. Wait five seconds, then try again.'
      : error.status === 403 ? 'Local checks are available in HUD mode. Open Help for the launch command.'
      : error.name === 'AbortError' ? 'The check timed out. Confirm the HUD terminal is still open, then try again.'
      : 'The check could not be completed. Confirm the HUD terminal is still open, then try again.';
    if (error.status === 429) localCheckState.retryAt = Date.now() + 5000;
    byId('setup-check-status').textContent = message + (localCheckState.snapshot ? ' Previous results are stale.' : ' No current result is available.');
    return {ok: false, message: byId('setup-check-status').textContent};
  } finally {
    // A check can finish after the operator has moved on. Restore focus only
    // when disabling or replacing its initiating button left it without a
    // usable focus target, and never bring focus back into a hidden workspace.
    const currentFocus = document.activeElement;
    const shelfFocusId = currentFocus?.id && byId('setup-software-list').contains(currentFocus) ? currentFocus.id : null;
    const restoreFocus = !document.hidden && !initiatingWorkspace?.hidden
      && (!currentFocus || currentFocus === document.body || currentFocus === initiatingControl);
    localCheckState.busy = false;
    byId('setup-check').disabled = false; byId('setup-check').textContent = localCheckState.failed ? 'Try checking again' : 'Check now';
    byId('setup-check-results').setAttribute('aria-busy', 'false');
    renderLocalCheckResults(); renderSoftwareShelf();
    // Rendering replaces shelf controls too. Keep the operator's newer target
    // when its equivalent remains visible; a filtered/collapsed target can use
    // the search field, without overriding focus moved outside the shelf.
    const focusLost = !document.activeElement || document.activeElement === document.body || document.activeElement === currentFocus;
    let control = null;
    if (!document.hidden && shelfFocusId && focusLost) {
      control = [byId(shelfFocusId), byId('setup-software-search')].find(localCheckFocusTargetAvailable);
    } else if (restoreFocus && focusLost && initiatingControlId && (initiatingControlId === 'setup-check' || initiatingControlId.startsWith('software-check-'))) {
      control = byId(initiatingControlId) || byId('setup-check');
    }
    if (localCheckFocusTargetAvailable(control)) control.focus({preventScroll: true});
  }
}
byId('setup-check').addEventListener('click', () => runLocalChecks());
byId('setup-software-search').addEventListener('input', renderSoftwareShelf);
byId('setup-software-workflow').addEventListener('change', () => { byId('setup-software-search').value = ''; renderSoftwareShelf(); });
byId('setup-download-report').addEventListener('click', () => {
  if (!localCheckState.snapshot || localCheckState.busy || localCheckState.failed) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(localCheckState.snapshot, null, 2) + '\n'], {type: 'application/json'}));
  const link = document.createElement('a'); link.href = url; link.download = 'megalodon-local-checks.json'; link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  byId('setup-check-status').textContent = 'Check report download prepared. It contains the displayed observations, without local file paths.';
});

function hudLaunchCommand(values) {
  let command = validatedHudLaunch(typeof localHudLaunch === 'undefined' ? null : localHudLaunch).command;
  [['config', '--config'], ['offline', '--offline-run'], ['suricata', '--suricata-db']].forEach(([key, flag]) => {
    const value = values[key];
    if (!value) return;
    if (typeof value !== 'string' || value.length > 512 || !value.startsWith('/') || /[\x00-\x1f\x7f]/.test(value)) throw new Error('Use absolute Linux paths without control characters.');
    command += ` ${flag} '${value.replace(/'/g, "'\"'\"'")}'`;
  });
  if (values.port !== undefined && values.port !== '') {
    if (typeof values.port !== 'string' || !/^[0-9]{1,5}$/.test(values.port) || Number(values.port) < 1 || Number(values.port) > 65535) {
      throw new Error('Use a local port from 1 to 65535, or leave it blank.');
    }
    command += ` --port ${Number(values.port)}`;
  }
  return command;
}
function validatedHudLaunch(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).length !== 2 || !Object.hasOwn(value, 'mode') || !Object.hasOwn(value, 'command')
      || !['desktop', 'source'].includes(value.mode) || typeof value.command !== 'string'
      || !value.command.trim() || value.command.length > 4096 || /[\x00-\x1f\x7f]/.test(value.command)) {
    throw new Error('Launch guidance is unavailable. Reopen MEGALODON using your original launcher.');
  }
  return value;
}
function toolManagementLaunchCommand() {
  const command = validatedHudLaunch(typeof localHudLaunch === 'undefined' ? null : localHudLaunch).command;
  const flags = command.match(/(^|\s)--enable-tool-management(?=\s|$)/g) || [];
  if (flags.length > 1) throw new Error('Launch guidance is unavailable because tool management is already listed more than once.');
  return flags.length === 1 ? command : `${command} --enable-tool-management`;
}
function accountPasswordCommand(action) {
  const commands = typeof localAccountCommands === 'undefined' ? null : localAccountCommands;
  if (!commands || typeof commands !== 'object' || Array.isArray(commands)
      || !referenceExactKeys(commands, ['set', 'status']) || !['set', 'status'].includes(action)
      || !Object.values(commands).every(value => typeof value === 'string' && value.length > 0
          && value.length <= 4096 && !/[\x00-\x1f\x7f]/.test(value))) {
    throw new Error('Reusable password commands are available from an installed desktop HUD. Source launches use a random password.');
  }
  return commands[action];
}
function protectedHudLaunchCommand(port) {
  const command = hudLaunchCommand({port});
  const flags = command.match(/(^|\s)--require-sign-in(?=\s|$)/g) || [];
  if (flags.length > 1) throw new Error('Protected launch guidance is unavailable.');
  return flags.length ? command : `${command} --require-sign-in`;
}
function renderAccountHelp() {
  try {
    byId('account-password-command').textContent = accountPasswordCommand('set');
    ['account-password-set-copy', 'account-password-status-copy'].forEach(id => { byId(id).disabled = false; });
    byId('account-password-feedback').textContent = 'Commands are ready to copy. Enter a new password only in your terminal.';
  } catch (error) {
    byId('account-password-command').textContent = 'Password command unavailable';
    ['account-password-set-copy', 'account-password-status-copy'].forEach(id => { byId(id).disabled = true; });
    byId('account-password-feedback').textContent = error.message;
  }
  try {
    validatedHudLaunch(typeof localHudLaunch === 'undefined' ? null : localHudLaunch);
    byId('account-launch-build').disabled = false;
    byId('account-launch-feedback').textContent = 'Choose Prepare protected launch. This will not change the running HUD.';
  } catch (error) {
    byId('account-launch-build').disabled = true;
    byId('account-launch-copy').disabled = true;
    byId('account-launch-command').textContent = 'Protected launch unavailable';
    byId('account-launch-feedback').textContent = error.message;
  }
}
function renderLaunchHelp() {
  try {
    const launch = validatedHudLaunch(typeof localHudLaunch === 'undefined' ? null : localHudLaunch);
    const desktop = launch.mode === 'desktop';
    const intro = desktop
      ? 'Reopen MEGALODON from your application menu, or use this stable launcher without options. An active background HUD keeps its existing settings. Explicit options start a separate foreground session. Stop the current HUD first: a different port does not release its managed evidence store.'
      : 'This HUD is running from a source environment. Stop the current HUD before starting the next one, then use this command or the source launcher from your reviewed checkout. A different port does not release the current managed evidence store.';
    ['setup-launch-intro', 'help-launch-intro'].forEach(id => { byId(id).textContent = intro; });
    ['setup-reopen-command', 'help-reopen-command', 'setup-command'].forEach(id => { byId(id).textContent = launch.command; });
    ['setup-source-launch', 'help-source-launch'].forEach(id => { byId(id).hidden = desktop; });
    byId('setup-config-note').textContent = desktop
      ? 'Leave empty to keep the installed settings. A settings file entered here overrides that default for this launch only.'
      : 'An explicit settings file overrides the launcher defaults for this launch only.';
    byId('setup-reopen-copy').disabled = false;
    byId('setup-copy').disabled = false;
    byId('setup-build').disabled = false;
    byId('tool-management-command').textContent = toolManagementLaunchCommand();
    byId('tool-management-copy').disabled = false;
    byId('tool-management-copy-status').textContent = 'Command prepared for copying. It has not been run.';
  } catch (error) {
    ['setup-launch-intro', 'help-launch-intro'].forEach(id => { byId(id).textContent = error.message; });
    ['setup-reopen-command', 'help-reopen-command', 'setup-command'].forEach(id => { byId(id).textContent = 'Launch command unavailable'; });
    ['setup-source-launch', 'help-source-launch'].forEach(id => { byId(id).hidden = true; });
    ['setup-reopen-copy', 'setup-copy', 'setup-build'].forEach(id => { byId(id).disabled = true; });
    byId('tool-management-command').textContent = 'Restart command for Install/Start/Open unavailable';
    byId('tool-management-copy').disabled = true;
    byId('tool-management-copy-status').textContent = 'Use the launcher that opened this HUD; no restart command for Install/Start/Open was prepared.';
  }
}
byId('setup-build').addEventListener('click', () => {
  try {
    byId('setup-command').textContent = hudLaunchCommand({config: byId('setup-config').value, offline: byId('setup-offline').value, suricata: byId('setup-suricata').value, port: byId('setup-port').value});
    byId('setup-copy').disabled = false;
    byId('setup-feedback').textContent = 'Command prepared, not run. Stop the current HUD first; a different port does not release its managed evidence store. See Reopen or stop MEGALODON for the background-service command. Open the address printed by the new session.';
  } catch (error) { byId('setup-copy').disabled = true; byId('setup-feedback').textContent = error.message; }
});
['setup-config', 'setup-offline', 'setup-suricata', 'setup-port'].forEach(id => byId(id).addEventListener('input', () => {
  byId('setup-copy').disabled = true; byId('setup-feedback').textContent = 'Choose Prepare launch command to apply these changes.';
}));
byId('setup-copy').addEventListener('click', async () => {
  if (byId('setup-copy').disabled) return;
  try { await navigator.clipboard.writeText(byId('setup-command').textContent); byId('setup-feedback').textContent = 'Launch command copied.'; }
  catch (_) { byId('setup-feedback').textContent = 'Select and copy the displayed command; clipboard unavailable.'; }
});
byId('setup-reopen-copy').addEventListener('click', async () => {
  if (byId('setup-reopen-copy').disabled) return;
  try { await navigator.clipboard.writeText(validatedHudLaunch(localHudLaunch).command); byId('setup-reopen-feedback').textContent = 'Reopen command copied.'; }
  catch (_) { byId('setup-reopen-feedback').textContent = 'Select and copy the displayed command; clipboard unavailable.'; }
});
byId('tool-management-copy').addEventListener('click', async () => {
  if (byId('tool-management-copy').disabled) return;
  try {
    await navigator.clipboard.writeText(toolManagementLaunchCommand());
    byId('tool-management-copy-status').textContent = 'Restart command for Install/Start/Open copied. It was not run.';
  } catch (_) {
    byId('tool-management-copy-status').textContent = 'Clipboard unavailable. Select and copy the displayed command. It was not run.';
  }
});
for (const action of ['set', 'status']) {
  byId(`account-password-${action}-copy`).addEventListener('click', async () => {
    try {
      const command = accountPasswordCommand(action);
      byId('account-password-command').textContent = command;
      await navigator.clipboard.writeText(command);
      byId('account-password-feedback').textContent = action === 'set'
        ? 'Password setup command copied. Run it in your terminal; enter the password there.'
        : 'Password status command copied. Run it in your terminal; no password was changed.';
    } catch (_) {
      byId('account-password-feedback').textContent = 'Clipboard unavailable. Select and copy the displayed command; no password was changed.';
    }
  });
}
byId('account-port').addEventListener('input', () => {
  byId('account-launch-copy').disabled = true;
  byId('account-launch-feedback').textContent = 'Choose Prepare protected launch to apply this port.';
});
byId('account-launch-build').addEventListener('click', () => {
  try {
    byId('account-launch-command').textContent = protectedHudLaunchCommand(byId('account-port').value);
    byId('account-launch-copy').disabled = false;
    byId('account-launch-feedback').textContent = 'Protected launch prepared, not run. Stop the current HUD first; a different port does not release its managed evidence store. See Reopen or stop MEGALODON for the background-service command.';
  } catch (error) {
    byId('account-launch-command').textContent = 'Protected launch unavailable';
    byId('account-launch-copy').disabled = true;
    byId('account-launch-feedback').textContent = error.message;
  }
});
byId('account-launch-copy').addEventListener('click', async () => {
  if (byId('account-launch-copy').disabled) return;
  try {
    await navigator.clipboard.writeText(byId('account-launch-command').textContent);
    byId('account-launch-feedback').textContent = 'Protected launch copied. Stop the current HUD first, then run it in your terminal. Keep that terminal open and sign in at its printed address.';
  } catch (_) {
    byId('account-launch-feedback').textContent = 'Clipboard unavailable. Select and copy the displayed command; this HUD remains unchanged.';
  }
});
renderLaunchHelp();
renderAccountHelp();
"""
SETUP_JS += HEARTBEAT_JS
