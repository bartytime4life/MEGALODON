"""Local HUD poller for aggregate companion automation."""

COMPANION_JS = r'''
if (typeof localHudLaunch !== 'undefined' && typeof document !== 'undefined') {
  const ids = ['nmap', 'clamav', 'osquery'];
  const prefix = {nmap: 'inventory', clamav: 'clamav', osquery: 'osquery'};
  const display = {nmap: 'Nmap', clamav: 'ClamAV', osquery: 'osquery'};
  const seen = {};
  const CHECKING = 'Checking local collection…';
  // A warning must not keep the initial "Checking" wording; a rendered result keeps its own text.
  const settle = (state, text) => { if (state && state.textContent === CHECKING) state.textContent = text; };
  let inFlight = false, superseded = false, timer = null;
  const workspace=document.getElementById('workspace-analysis'),history=document.getElementById('operations-history');
  const visible=()=>!document.hidden&&!(workspace&&workspace.hidden)&&!(history&&history.open===false);
  for (const id of ids) {
    const state = document.getElementById(prefix[id] + '-status');
    if (state) {
      state.textContent = CHECKING;
      state.setAttribute('data-state', 'checking');
    }
  }
  async function refreshCompanions() {
    if (!visible() || inFlight) return;
    inFlight = true;
    superseded = false;
    try {
      const response = await fetch('/api/companions', {cache: 'no-store'});
      if (!response.ok) throw new Error('companion feed unavailable');
      const body = await response.text();
      if (superseded) return;
      if (new TextEncoder().encode(body).byteLength > 16384) throw new Error('companion feed too large');
      const payload = JSON.parse(body);
      if (!payload || payload.schema !== 'megalodon-companion-automation-v1' ||
          !payload.results || !payload.status || !payload.advisory) throw new Error('invalid companion feed');
      for (const id of ids) {
        const label = document.getElementById(prefix[id] + '-automation');
        if (!label) continue;
        const state = document.getElementById(prefix[id] + '-status');
        const status = typeof payload.status[id] === 'string' ? payload.status[id].slice(0, 160) : 'unavailable';
        const advice = payload.advisory[id];
        label.textContent = 'Collector · ' + status;
        const adviceWrap = document.getElementById(prefix[id] + '-advisory-wrap');
        const adviceText = document.getElementById(prefix[id] + '-advisory');
        if (adviceWrap && adviceText) {
          adviceText.textContent = typeof advice === 'string' ? advice.slice(0, 1024) : '';
          adviceWrap.hidden = !adviceText.textContent;
        }
        const result = payload.results[id];
        if (result && globalThis.megalodonCompanionRender?.[id]) {
          const key = JSON.stringify(result);
          if (seen[id] !== key || document.getElementById(prefix[id] + '-results')?.hidden) {
            try {
              globalThis.megalodonCompanionRender[id](result, 'Automatic ' + display[id] + ' aggregate');
              seen[id] = key;
            } catch (_) {
              label.textContent = 'Collector · aggregate rejected; previous result, if any, remains saved.';
              settle(state, 'Saved aggregate rejected.');
              if (state) state.setAttribute('data-state', 'warning');
              continue;
            }
          }
          if (state) {
            const completed = / · completed; saved aggregate$/.test(status);
            const collecting = /^Collecting local aggregate;|^Scanning configured files;|^waiting$/.test(status);
            state.setAttribute('data-state', completed ? 'ready' : collecting ? 'checking' : 'warning');
          }
        } else if (state) {
          state.textContent = status === 'waiting' ? 'Collection queued.' : status;
          state.setAttribute('data-state', status === 'waiting' ? 'checking' : 'warning');
        }
      }
    } catch (_) {
      if (superseded) return;
      for (const id of ids) {
        const label = document.getElementById(prefix[id] + '-automation');
        const state = document.getElementById(prefix[id] + '-status');
        if (label) label.textContent = 'Collector · local feed unavailable; any prior result remains saved.';
        settle(state, 'Local collection status unavailable.');
        if (state) state.setAttribute('data-state', 'warning');
      }
    } finally {
      inFlight = false;
      if (visible()) {
        if (superseded) refreshCompanions();
        else timer = setTimeout(() => { timer = null; refreshCompanions(); }, 15000);
      }
    }
  }
  function syncCompanions() {
    if (!visible()) {
      if (timer != null) clearTimeout(timer);
      timer = null;
      // Discard an old response. If reopened while it drains, finally reads once.
      if (inFlight) superseded = true;
      return;
    }
    // One transition may deliver both a workspace mutation and a details toggle.
    if (timer == null) refreshCompanions();
  }
  document.addEventListener('visibilitychange', syncCompanions);
  if (history?.addEventListener) history.addEventListener('toggle', syncCompanions);
  if (typeof MutationObserver !== 'undefined' && workspace) {
    new MutationObserver(syncCompanions).observe(workspace, {attributes:true, attributeFilter:['hidden']});
  }
  syncCompanions();
}
'''
