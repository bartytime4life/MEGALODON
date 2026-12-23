"""Explicit local support-tool setup and bounded capture controls."""
from .dashboard_hardening import HARDENING_HTML, HARDENING_CSS, HARDENING_JS
from .dashboard_host_findings import HOST_FINDINGS_HTML, HOST_FINDINGS_CSS, HOST_FINDINGS_JS
from .dashboard_persistence import PERSISTENCE_HTML, PERSISTENCE_CSS, PERSISTENCE_JS
from .dashboard_gateway import GATEWAY_HTML, GATEWAY_CSS, GATEWAY_JS
from .dashboard_process_network import PROCESS_NETWORK_HTML, PROCESS_NETWORK_CSS, PROCESS_NETWORK_JS
from .dashboard_host_tripwires import HOST_TRIPWIRES_HTML, HOST_TRIPWIRES_CSS, HOST_TRIPWIRES_JS
from .dashboard_recovery_readiness import RECOVERY_READINESS_HTML, RECOVERY_READINESS_CSS, RECOVERY_READINESS_JS
from .dashboard_refresh import REFRESH_JS
from .dashboard_startup import STARTUP_HTML, STARTUP_CSS, STARTUP_JS
from .dashboard_model_library import MODEL_LIBRARY_HTML, MODEL_LIBRARY_CSS, MODEL_LIBRARY_JS
from .dashboard_model_roles import MODEL_ROLES_HTML, MODEL_ROLES_CSS, MODEL_ROLES_JS

SUPPORT_CONFIG_HTML = r'''
<section class="support-config" id="support-config" aria-labelledby="support-config-title" hidden>
  <div class="support-config-head"><div><p class="eyebrow">CONFIGURE THIS PC</p><h4 id="support-config-title" tabindex="-1">Configure local tools</h4><p>Set up capture and collectors, or check the tools you use. Settings stay on this computer.</p></div><button type="button" id="support-config-close" class="button-secondary">Close configuration</button></div>
  <div class="support-config-feedback"><p id="support-config-status" role="status" aria-live="polite" aria-atomic="true">Checking available tools and capture settings…</p><button type="button" id="support-config-retry" hidden>Check again</button></div>
  <!-- STARTUP -->
  <section class="support-capture" aria-labelledby="support-capture-title">
    <div class="support-config-section-head"><h5 id="support-capture-title" tabindex="-1">Traffic and Wireshark</h5></div>
    <div class="support-capture-destinations">
      <section aria-labelledby="support-hud-capture-title">
        <div class="support-config-section-head"><h6 id="support-hud-capture-title">Monitor traffic in MEGALODON</h6><span id="support-capture-state" class="support-config-badge">Checking status</span></div>
        <p>Feed traffic charts and detections with packet metadata from your selected interface.</p>
        <div class="support-capture-steps">
          <div><label for="support-config-interface">Network interface</label><select id="support-config-interface" disabled><option value="">Checking interfaces…</option></select><p id="support-config-interface-note" class="support-config-note">Your active default interface is suggested when available.</p></div>
          <details class="support-desktop-options" id="support-capture-access"><summary>Capture permissions</summary><p class="support-config-note">Set this up once if MEGALODON reports a permission error. Your operating system may ask for approval.</p><button type="button" id="support-config-permissions" disabled>Configure capture access</button></details>
        </div>
        <div class="support-config-actions"><button type="button" id="support-config-capture-start" class="support-config-primary" disabled>Start HUD traffic</button><button type="button" id="support-config-capture-stop" disabled>Stop HUD capture</button></div>
        <p class="support-config-note">Each session ends after 15 minutes or 50,000 packets. The HUD keeps metadata. <a href="#room-traffic-title">View traffic charts</a></p>
        <div class="support-capture-reading">
          <p id="support-capture-message">Checking capture status…</p>
          <dl><div><dt>Received packets</dt><dd id="support-capture-received">—</dd></div><div><dt>Accepted records</dt><dd id="support-capture-accepted">—</dd></div><div><dt>Skipped packets</dt><dd id="support-capture-skipped">—</dd></div><div id="support-capture-drop-count" hidden><dt>Reported drops</dt><dd id="support-capture-dropped">—</dd></div></dl>
          <p id="support-capture-time" class="support-config-note">Capture time unavailable.</p>
        </div>
      </section>
      <section aria-labelledby="support-wireshark-title">
        <h6 id="support-wireshark-title">Review a capture in Wireshark</h6>
        <p>Open a saved file on this PC to inspect individual packets. MEGALODON’s profile adds colors and shortcuts for connection attempts, DNS, TLS and local network traffic.</p>
        <div class="support-config-actions"><button type="button" id="support-config-wireshark-inspect" disabled aria-describedby="support-wireshark-status">Open Wireshark for saved captures</button><button type="button" id="support-config-wireshark-stop" disabled>Close managed Wireshark</button></div>
        <p id="support-wireshark-status" class="support-config-note">Checking for Wireshark Desktop…</p>
        <p id="support-wireshark-result" class="support-config-note" role="status" hidden></p>
        <details class="support-desktop-options"><summary>Capture live in Wireshark</summary><p class="support-config-note">Use the interface selected for MEGALODON. Wireshark holds a separate packet buffer for up to 15 minutes or 50,000 packets. Save any capture you want to keep before closing.</p><button type="button" id="support-config-wireshark-open" disabled>Open live Wireshark</button></details>
      </section>
    </div>
  </section>
  <section id="support-network-defense" class="support-capture" aria-labelledby="support-network-defense-title">
    <h5 id="support-network-defense-title">Network detection and alerts</h5>
    <p>A PC can review traffic delivered to its capture interface. Broader visibility needs suitable network placement and a prepared sensor; local switched or mesh traffic may remain unseen. Monitoring pauses when this PC sleeps or the HUD stops.</p>
    <p id="support-notifications-status" role="status">Desktop notification preference unavailable.</p>
    <button type="button" id="support-notifications-toggle" disabled>Enable desktop hints</button>
    <p class="support-config-note">Generic local hints for new detector findings and priority 1–2 Suricata alerts, at most once per minute. Review evidence in the HUD before responding. Desktop delivery is not verified.</p>
    <details><summary>Suricata detection rules</summary>
      <p>Stage ET Open rules from the official update service, then review and activate that exact generation. Existing custom rules are preserved; ambiguous configurations require manual review. Activation restarts the passive sensor and may request your system password.</p>
      <label for="support-rules-home-net">Protected network (CIDR)</label><input id="support-rules-home-net" type="text" maxlength="64" spellcheck="false" placeholder="192.168.1.0/24" disabled>
      <p class="support-config-note">Use the network actually visible on the selected capture interface above. A WAN tap needs a separate addressing review; the LAN subnet does not identify clients after IPv4 NAT.</p>
      <p id="support-rules-status" role="status">Rules status unavailable.</p>
      <div class="support-config-actions"><button type="button" id="support-rules-stage" disabled>Download and stage ET Open</button><button type="button" id="support-rules-activate" disabled>Activate reviewed generation</button><button type="button" id="support-rules-check" disabled>Recheck installed rules</button><button type="button" id="support-rules-rollback" disabled>Roll back last activation</button></div>
      <p class="support-config-note">Dated validation and service status do not prove event delivery, detection accuracy or whole-home visibility. Recheck after changing configuration. Sleep and sensor outages leave monitoring gaps.</p>
    </details>
  </section>
  <details class="support-collector-settings"><summary>Inventory and file-scan settings</summary><div class="support-tool-settings">
    <section aria-labelledby="support-config-nmap-title"><h5 id="support-config-nmap-title">Nmap</h5><p>Choose a private IPv4 address or network you manage, up to 256 addresses.</p><label for="support-config-nmap-target">Inventory target</label><input id="support-config-nmap-target" type="text" value="127.0.0.1/32" maxlength="18" spellcheck="false" disabled aria-describedby="support-nmap-help"><p id="support-nmap-help" class="support-config-note">Use /24–/32, such as 192.168.1.0/24. A single address uses /32.</p><button type="button" id="support-config-nmap-save" disabled>Save and collect inventory</button></section>
    <section aria-labelledby="support-config-clamav-title"><h5 id="support-config-clamav-title" tabindex="-1">ClamAV</h5><p>Scan a folder in your home directory and update the HUD result.</p><label for="support-config-scan-folder">Folder to scan</label><select id="support-config-scan-folder" disabled><option value="Downloads">Downloads</option><option value="Documents">Documents</option></select><div class="support-config-actions"><button type="button" id="support-config-clamav-save" disabled>Save and scan folder</button><button type="button" id="support-config-signatures" disabled>Update virus signatures</button></div><p class="support-config-note">The installed signature updater may request operating-system authorization.</p></section>
    <section aria-labelledby="support-config-osquery-title"><h5 id="support-config-osquery-title">osquery</h5><p>Enable the fixed package inventory and send its count to the HUD.</p><button type="button" id="support-config-osquery" disabled>Enable package inventory</button></section>
  </div></details>
  <details class="support-service-settings"><summary>Local AI and background sensors</summary><div class="support-tool-settings">
    <section aria-labelledby="support-model-title" class="settings-model">
      <div class="model-hero">
        <h5 id="support-model-title" tabindex="-1">Your local AI</h5>
        <div class="model-privacy">
          <button type="button" id="support-model-privacy" aria-describedby="support-model-privacy-note" disabled>Show model names</button>
          <span id="support-model-privacy-note">Names and local versions are hidden. Reveal them to check your choice.</span>
        </div>
        <p id="support-model-saved" class="support-config-note">Reading saved model…</p>
        <dl class="model-signals" aria-label="Local AI status">
          <div><dt>Profile</dt><dd id="model-signal-profile" class="setup-indicator">Not checked</dd></div>
          <div><dt>Last Ollama check</dt><dd id="model-signal-ollama" class="setup-indicator">Not checked</dd></div>
          <div><dt>Response test</dt><dd id="model-signal-test" class="setup-indicator">Not checked</dd></div>
          <div><dt>Live analysis</dt><dd id="model-signal-analysis" class="setup-indicator">Not checked</dd></div>
        </dl>
      </div>
      <p id="support-model-next" class="support-config-feedback" role="status" aria-live="polite">Checking your saved model…</p>
      <details id="support-model-authorization" class="support-config-feedback" hidden><summary>Live-analysis AI is paused in this build</summary><p>Choosing and testing a model works independently. Automatic loading and network analysis use the release acceptance record.</p><a href="https://github.com/bartytime4life/MEGALODON/issues/446" target="_blank" rel="noopener noreferrer">View acceptance record (#446)</a></details>
      <div class="model-step"><h6>Model settings</h6><div class="settings-model-fields"><div><label for="support-model-select">Installed model</label><select id="support-model-select" disabled><option value="">Checking installed models…</option></select></div><div><label for="support-model-compute">Compute</label><select id="support-model-compute" disabled><option value="cpu">CPU · keep GPU available</option><option value="auto">Ollama automatic · may use GPU</option></select></div></div>
      <div class="support-config-actions"><button type="button" id="support-model-save" class="support-config-primary" disabled>Save model</button><button type="button" id="support-model-refresh" disabled>Refresh list</button><button type="button" id="support-model-adopt" hidden>Use installed version</button></div>
      <p id="support-model-draft" class="support-config-note" role="status"></p></div>
      <div class="model-step"><h6>Optional response test</h6>
      <div class="support-config-actions"><button type="button" id="support-model-test" disabled>Test selected model</button><button type="button" id="support-model-test-cancel" disabled>Cancel model test</button></div>
      <p class="support-config-note">Asks local Ollama to reply READY. This may load the model for 60 seconds. No personal data or network observations are sent.</p>
      <details id="model-check-details" class="settings-disclosure"><summary>Saved settings and test details</summary>
        <p id="support-model-persistence" class="support-config-note">Reading preference…</p>
        <p id="support-ollama-connection" class="support-config-note">Not checked.</p>
        <p id="support-model-test-status" role="status" aria-live="polite" class="support-config-note"></p>
        <p class="support-config-note">The test uses a 512-token context and a 60-second idle lease. Passing does not authorize live analysis.</p>
      </details>
      </div><details class="settings-disclosure" id="support-model-loading-options"><summary>Advanced: automatic loading preferences</summary><div class="model-step"><h6>Loading preference</h6><div class="settings-switch-row"><label class="settings-switch-copy" for="support-model-ready"><strong>Keep model ready while HUD is running</strong><small>Load the saved model at startup and retry after a lost connection.</small></label><input id="support-model-ready" class="settings-switch" type="checkbox" role="switch" disabled></div>
      <div id="support-model-loaded-state" class="settings-model-state" role="status" aria-live="polite"><strong id="support-model-loaded">Checking loaded state…</strong><button type="button" id="support-model-load" disabled>Load now</button></div>
      <p id="support-model-lifecycle" class="support-config-note">Checking automatic loading…</p>
      <p id="support-model-status" role="status" class="support-config-note">Checking the selected model…</p>
      </div>
      </details>
      <!-- MODEL_ROLES -->
      <!-- MODEL_LIBRARY -->
      <details class="settings-disclosure"><summary>Response checks and connection options</summary>
        <label for="support-model-timeout">AI response limit (seconds)</label><input id="support-model-timeout" type="number" min="1" max="1800" step="1" value="300" disabled><p class="support-config-note">Default: 5 minutes. Up to 30 minutes for large models. Collection continues while AI works.</p>
        <p id="support-model-metrics" class="support-config-note"></p>
        <div class="support-config-actions"><button type="button" id="support-config-qwen" disabled>Verify a response</button><button type="button" id="support-model-cancel" disabled>Cancel AI request</button><button type="button" id="support-config-qwen-setup" disabled>Configure Ollama access</button></div>
        <p class="support-config-note">Saving pins the version reported by local Ollama. It does not establish publisher provenance or model acceptance. When execution is accepted, response verification and loaded memory remain separate observations. Keep-ready preferences apply only after acceptance. No downloads or cloud inference occur here. Ollama configuration may request system authorization.</p>
      </details>
    </section>
    <section><h5>Zeek</h5><p>Verify the selected Zeek executable and prepare its private folder. Setup detects ~/.local/zeek-8.0.12/bin automatically unless a custom directory takes priority. Enable background monitoring separately to collect samples.</p><button type="button" id="support-config-zeek" disabled>Prepare Zeek sampler</button><p class="support-config-note">Source summaries appear in Actions; they are separate from HUD packet totals and detector findings.</p></section>
    <section><h5>Suricata</h5><p>Configure the passive sensor on the selected network interface.</p><div class="support-config-actions"><button type="button" id="support-config-suricata-setup" disabled>Configure background Suricata</button><button type="button" id="support-config-suricata" disabled>Check configuration</button></div><p class="support-config-note">A one-time system prompt configures the service and access to its local logs.</p></section>
  </div></details>
  <section id="support-host-security" class="support-capture" aria-labelledby="host-security-title" tabindex="-1">
    <h5 id="host-security-title">Host security and threat context</h5>
    <p>Audit Linux configuration, compare critical files with an initial AIDE baseline, and match observed IPs against dated public references.</p>
    <div class="support-config-actions"><button type="button" id="host-security-audit" disabled>Run Lynis audit</button><button type="button" id="host-security-baseline" disabled>Create initial AIDE baseline</button><button type="button" id="host-security-check" disabled>Check file changes</button><button type="button" id="host-security-refresh" disabled>Refresh threat references</button></div>
    <p id="host-security-status" role="status">Host security results have not been checked.</p><ul id="host-security-results"></ul>
    <!-- HOST_FINDINGS -->
    <!-- RECOVERY_READINESS -->
    <!-- HARDENING -->
    <!-- PERSISTENCE -->
    <!-- GATEWAY -->
    <!-- PROCESS_NETWORK -->
    <!-- HOST_TRIPWIRES -->
    <p class="support-config-note">Audits run as your user and cover readable files only. The initial baseline is an observation, not a clean-system certificate. Checks preserve that baseline. Refresh downloads fixed Spamhaus DROP and IPsum references at most once per day; IP observations stay on this PC. Stale references stop matching. A match supplies context and never authorizes blocking or identifies an attacker.</p>
  </section>
  <details class="support-config-locations"><summary>Installed tool directories</summary>
    <p>When a tool is outside the HUD service's PATH, select its executable directory here. Only the fixed executable name for that tool is checked. Saving a directory does not start a program. Other service and adapter workflows may still need their packaged location.</p>
    <label for="support-config-tool-id">Tool</label><select id="support-config-tool-id" disabled><option value="zeek">Zeek</option><option value="tshark">TShark</option><option value="suricata">Suricata</option><option value="nftables">nftables</option><option value="clamav">ClamAV</option><option value="osquery">osquery</option><option value="qwen">Ollama</option><option value="nmap">Nmap</option></select>
    <label for="support-config-tool-directory">Directory containing the executable</label><input id="support-config-tool-directory" type="text" maxlength="1024" spellcheck="false" autocomplete="off" placeholder="/absolute/path/to/bin" disabled>
    <button type="button" id="support-config-tool-directory-save" disabled>Save tool directory</button>
    <p id="support-config-tool-directory-status" role="status" class="support-config-note">Saved tool locations have not been checked.</p>
    <p class="support-config-note">Clear the field and save to return to automatic search. Check this computer again after saving. Zeek sampling runs only while background monitoring is enabled.</p>
  </details>
  <details class="support-config-results"><summary>Latest tool results</summary><p class="support-config-note">Each result keeps its own check time. Setup and availability do not prove a tool is feeding the HUD.</p><ul id="support-config-tools"><li>No tool checks returned yet.</li></ul></details>
</section>
'''.replace('  <!-- STARTUP -->', STARTUP_HTML).replace('      <!-- MODEL_ROLES -->', MODEL_ROLES_HTML).replace('      <!-- MODEL_LIBRARY -->', MODEL_LIBRARY_HTML).replace('    <!-- HOST_FINDINGS -->', HOST_FINDINGS_HTML).replace('    <!-- RECOVERY_READINESS -->', RECOVERY_READINESS_HTML).replace('    <!-- HARDENING -->', HARDENING_HTML).replace('    <!-- PERSISTENCE -->', PERSISTENCE_HTML).replace('    <!-- GATEWAY -->', GATEWAY_HTML).replace('    <!-- PROCESS_NETWORK -->', PROCESS_NETWORK_HTML).replace('    <!-- HOST_TRIPWIRES -->', HOST_TRIPWIRES_HTML)

SUPPORT_CONFIG_CSS = STARTUP_CSS + MODEL_LIBRARY_CSS + MODEL_ROLES_CSS + HOST_FINDINGS_CSS + RECOVERY_READINESS_CSS + HARDENING_CSS + PERSISTENCE_CSS + GATEWAY_CSS + PROCESS_NETWORK_CSS + HOST_TRIPWIRES_CSS + r'''
.support-apps #support-apps-configure { border-color:#75e6e1; box-shadow:inset 0 0 0 1px #75e6e1; }
.support-apps #support-apps-configure[aria-expanded="true"] { background:#244955; }
.support-config { border-top:1px solid #4b6b79; margin-top:1rem; padding-top:1.25rem; }
.support-config-head,.support-config-section-head,.support-config-feedback { display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:.8rem; }
.support-config h4 { margin:.3rem 0 .5rem; font-size:1.3rem; } .support-config h5 { font-size:1.05rem; margin:0 0 .65rem; } .support-config h6 { font-size:1rem; margin:0 0 .8rem; line-height:1.6; }
.support-config p { margin:.5rem 0 .8rem; max-width:78ch; font-size:1rem; line-height:1.6; color:#c6d8e2; }
.support-config-feedback { margin:.75rem 0 1.25rem; align-items:center; padding:.8rem 1rem; border-left:3px solid #64858c; background:#0a1b27; }
.support-config-feedback p { margin:0; } .support-config[data-state="failed"] .support-config-feedback,.support-config[data-state="stale"] .support-config-feedback { border-color:#e9bc6b; }
.support-config[data-state="failed"] #support-config-status,.support-config[data-state="stale"] #support-config-status { color:#f2ce8b; }
.support-config select,.support-config input { box-sizing:border-box; width:100%; max-width:26rem; min-height:44px; border:1px solid #6f8b9b; border-radius:4px; padding:.6rem .75rem; color:#e3f2f5; background:#071722; font:inherit; }
.support-config :is(select,input,button):focus-visible { outline:3px solid #e9bc6b; outline-offset:3px; }
.support-config select:disabled,.support-config input:disabled { opacity:.6; } .support-config label { display:block; margin:.75rem 0 .35rem; font-size:1rem; font-weight:600; line-height:1.6; }
.support-capture { border:1px solid #3e6877; padding:1.1rem; background:#0d202c; border-radius:4px; }
.support-capture-steps { display:grid; gap:.6rem; margin:.9rem 0; }
.support-capture-destinations { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); align-items:start; gap:1rem; margin-top:.75rem; }
.support-capture-destinations > section { min-width:0; padding:1rem; border:1px solid #355464; border-radius:8px; background:#0a202c; }
.support-capture-destinations a { color:#a6f4df; text-underline-offset:.2em; }
.support-desktop-options { border-top:1px solid #355464; padding-top:.45rem; }
.support-desktop-options > summary { color:#d7e9ef; min-height:44px; align-content:center; cursor:pointer; }
.support-step { display:inline-grid; place-items:center; width:1.6rem; height:1.6rem; font-size:.875rem; margin-right:.4rem; color:#b8f8ed; background:#234a54; border-radius:3px; }
.support-config .support-config-note { font-size:.875rem; line-height:1.6; color:#b7ccd8; }
.support-config-actions { display:flex; flex-wrap:wrap; gap:.65rem; margin:.8rem 0; }
.support-apps .support-config-primary { background:#75e6e1; color:#071d27; border-color:#75e6e1; } .support-apps .support-config-primary:hover { background:#a2f1ec; }
.support-config-badge { display:inline-block; color:#d7e9ef; border:1px solid #678591; border-radius:3px; padding:.3rem .55rem; font-size:.875rem; line-height:1.6; }
.support-config-badge[data-state="running"] { color:#acf2d8; border-color:#65a58d; } .support-config-badge[data-state="failed"] { color:#f2ce8b; border-color:#a3864b; }
.support-capture-reading { margin-top:1.2rem; border-top:1px solid #355464; padding-top:.75rem; }
.support-capture-reading dl { display:flex; flex-wrap:wrap; gap:1.5rem; margin:.9rem 0; } .support-capture-reading dt { color:#bdd1dd; font-size:.875rem; } .support-capture-reading dd { color:#edf7fa; font-size:1.3rem; margin:.25rem 0 0; font-variant-numeric:tabular-nums; }
.support-tool-settings { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:1.5rem; padding:.5rem 0 1rem; } .support-tool-settings section { min-width:0; } .support-tool-settings p { font-size:.875rem; }
.support-tool-settings input,.support-tool-settings select { margin-bottom:.8rem; } .support-config-locations input { max-width:40rem; margin-bottom:.8rem; } .support-tool-settings .support-config-actions { margin:0; }
.support-config-results li { grid-template-columns:minmax(8rem,1fr) minmax(6rem,.7fr) minmax(0,2fr); } .support-config-results time { display:block; color:#aac1d0; font-size:.875rem; }
@media(max-width:900px) { .support-tool-settings { grid-template-columns:1fr; gap:1.2rem; } .support-tool-settings section+section { border-top:1px solid #355464; padding-top:1.2rem; } }
@media(max-width:760px) { .support-capture-destinations { grid-template-columns:1fr; } }
@media(max-width:640px) { .support-capture { padding:.9rem; } .support-config-actions button { flex:1 1 12rem; } .support-config select,.support-config input { max-width:none; } .support-config-results li { grid-template-columns:minmax(0,1fr) auto; } }
'''

SUPPORT_CONFIG_JS = REFRESH_JS + HOST_FINDINGS_JS + RECOVERY_READINESS_JS + HARDENING_JS + PERSISTENCE_JS + GATEWAY_JS + PROCESS_NETWORK_JS + HOST_TRIPWIRES_JS + r'''
renderHostFindings = stableReview(renderHostFindings);
renderRecoveryReadiness = stableReview(renderRecoveryReadiness);
renderHardening = stableReview(renderHardening);
renderPersistence = stableReview(renderPersistence);
renderGateway = stableReview(renderGateway);
renderProcessNetwork = stableReview(renderProcessNetwork);
renderHostTripwires = stableReview(renderHostTripwires);
(() => {
  const el=id=>document.getElementById(id);
  if(typeof localHudLaunch==='undefined' || !el('support-config') || !el('support-apps-configure'))return;
  // Local HUD catalog copy; the hosted/offline shelf keeps its own boundaries.
  if(typeof softwareCatalog!=='undefined'){
    const localNotes={tshark:{requirement:'Optional · saved or live packets',note:'The offline TShark adapter reads saved captures. Use Configure apps on the HUD for capture permissions, bounded live HUD traffic or a separate Wireshark window.'},clamav:{purpose:'Scan a configured home folder and review aggregate counts.',note:'The local HUD runs configured scans and watches completed reports. Configure apps selects Downloads or Documents and can start the installed signature updater. No quarantine or uploads occur.'},suricata:{note:'Start background tools starts the installed sensor service. Configure apps prepares its passive interface and local log access. Actions shows current source summaries separately from admitted findings.'}};
    for(const item of softwareCatalog)if(Object.hasOwn(localNotes,item.id))Object.assign(item,localNotes[item.id]);
  }
  if(!el('support-config-tool-id').value)el('support-config-tool-id').value='zeek';
  const state={configVisible:false,globeVisible:false,liveAction:false,open:false,pending:false,valid:false,token:null,payload:null,timer:null,dirty:new Set(),hydrated:false,submitted:null};
  const actions={
    'support-notifications-toggle':'desktop_notifications',
    'support-rules-stage':'suricata_rules_stage','support-rules-activate':'suricata_rules_activate',
    'support-rules-check':'suricata_rules_check','support-rules-rollback':'suricata_rules_rollback',
    'startup-check':'startup_check','startup-enable':'startup_enable','startup-disable':'startup_disable','startup-services-enable':'startup_services',
    'host-security-audit':'security_audit','host-security-baseline':'security_baseline','host-security-check':'security_check','host-security-refresh':'security_refresh','persistence-baseline':'persistence_baseline',
    'support-model-cancel':'model_cancel','support-model-save':'model_select','support-model-refresh':'model_refresh','support-model-load':'model_load','support-model-ready':'model_policy',
    'support-model-test':'model_test','support-model-test-cancel':'model_test_cancel',
    'model-library-download':'model_stage_download','model-library-check':'model_library_check','model-library-cancel':'model_stage_cancel',
    'model-library-reuse':'model_library_reuse','model-role-save':'model_role_set',
    'support-config-permissions':'capture_permissions','support-config-capture-start':'capture_start','support-config-capture-stop':'capture_stop',
    'support-config-wireshark-inspect':'wireshark_inspect','support-config-wireshark-open':'wireshark_open','support-config-wireshark-stop':'wireshark_stop','support-config-nmap-save':'nmap_configure',
    'support-config-clamav-save':'clamav_configure','support-config-signatures':'signature_update','support-config-osquery':'osquery_configure',
    'support-config-tool-directory-save':'tool_directory_set','support-config-qwen-setup':'qwen_configure','support-config-suricata-setup':'suricata_configure','support-config-qwen':'qwen_check','support-config-zeek':'zeek_check','support-config-suricata':'suricata_check',
    'live-background-start':'background_start','live-background-stop':'background_stop','live-geography-refresh':'geography_refresh','live-geography-disable':'geography_disable'};
  const actionNames={security_audit:'Auditing host configuration',security_baseline:'Recording initial file baseline',security_check:'Checking file changes',security_refresh:'Refreshing threat references',persistence_baseline:'Recording initial persistence baseline',tool_directory_set:'Saving tool directory',model_policy:'Saving model loading preference',model_load:'Loading the saved model',model_select:'Selecting and verifying local model',model_refresh:'Refreshing installed models',capture_permissions:'Configuring capture access',capture_start:'Starting HUD traffic',capture_stop:'Stopping HUD capture',wireshark_inspect:'Opening Wireshark for saved captures',wireshark_open:'Opening live Wireshark',wireshark_stop:'Closing managed Wireshark',nmap_configure:'Saving and collecting inventory',clamav_configure:'Saving and scanning folder',signature_update:'Updating virus signatures',osquery_configure:'Enabling package inventory',qwen_configure:'Configuring Ollama access',suricata_configure:'Configuring background Suricata',qwen_check:'Verifying selected model',zeek_check:'Preparing Zeek sampler',suricata_check:'Checking Suricata configuration',background_start:'Enabling background monitoring',background_stop:'Stopping background monitoring',geography_refresh:'Updating location data',geography_disable:'Disabling automatic location updates'};
  // Sensors owns the scanner self-check; its job can still appear in this shared status.
  Object.assign(actionNames,{model_stage_download:'Downloading and staging model',model_library_check:'Checking staged files',model_stage_cancel:'Cancelling model staging',model_library_reuse:'Checking existing local model files'});
  Object.assign(actionNames,{model_test:'Testing the saved local model',model_test_cancel:'Cancelling the local model test'});
  Object.assign(actionNames,{model_role_set:'Saving the role choice',model_role_clear:'Saving the role choice'});
  Object.assign(actionNames,{startup_check:'Checking startup settings',startup_enable:'Enabling HUD at sign-in',startup_disable:'Turning off HUD sign-in startup',startup_services:'Enabling installed services at boot'});
  Object.assign(actionNames,{desktop_notifications:'Saving desktop notification preference'});
  Object.assign(actionNames,{suricata_rules_stage:'Downloading and validating detection rules',suricata_rules_activate:'Activating reviewed rules',suricata_rules_check:'Rechecking installed rules',suricata_rules_rollback:'Restoring previous rules configuration'});
  const jobActions=new Set([...Object.keys(actionNames),'clamav_self_check']);
  const modelActions=new Set(['model_select','model_refresh','model_cancel','model_policy','model_load','qwen_check','qwen_configure']);
  const modelRunActions=new Set(['model_cancel','model_load','qwen_check','qwen_configure']);
  const modelUnbound=(model=state.payload?.model)=>model?.binding_status==='UNBOUND'||model?.model_state==='unbound'||model?.lifecycle?.state==='unbound'||model?.error_code==='OWNER_MODEL_BINDING_NOT_RECORDED';
  const inputIds=['support-config-interface','support-config-nmap-target','support-config-scan-folder','support-model-select','support-model-compute','support-model-timeout','support-config-tool-id','support-config-tool-directory'];
  const interfaceActions=['capture_permissions','capture_start','wireshark_open','background_start','suricata_configure','suricata_rules_stage'];
  const object=v=>v && typeof v==='object' && !Array.isArray(v);
  const text=(v,max=512)=>typeof v==='string' && v.length<=max && !/[\x00-\x1f\x7f]/.test(v);
  const stamp=v=>v===null || (text(v,40) && /Z$/.test(v) && Number.isFinite(Date.parse(v)));
  const count=v=>Number.isSafeInteger(v) && v>=0;
  // STARTUP
  // Only change labels. Rebuilding a picker on reveal would discard a draft.
  const privacyButton=el('support-model-privacy'),modelPanel=el('setup-category-ai');
  const privateLabels=new WeakMap();
  let namesVisible=false;
  function modelLabel(node,masked,full){
    privateLabels.set(node,{masked,full});
    node.textContent=namesVisible?full:masked;
  }
  function showNames(show){
    if(show===namesVisible)return;
    namesVisible=show;
    privacyButton.textContent=show?'Hide model names':'Show model names';
    privacyButton.dataset.visible=String(show);
    el('support-model-privacy-note').textContent=show
      ?'Names are visible in Local AI. Hide them before sharing your screen.'
      :'Names and local versions are hidden. Reveal them to check your choice.';
    const nodes=[el('support-model-saved'),el('support-model-status')];
    for(const id of ['support-model-select','model-role-model','model-role-list','model-library-local'])
      nodes.push(...el(id).children);
    for(const node of nodes){
      const label=privateLabels.get(node);
      if(label)node.textContent=show?label.full:label.masked;
    }
    modelTestStatus();
  }
  privacyButton.addEventListener('click',()=>{
    if(state.valid&&state.payload?.model&&!document.hidden&&!setupWorkspace?.hidden&&!modelPanel?.hidden)
      showNames(!namesVisible);
  });
  if(typeof window!=='undefined')window.addEventListener?.('pagehide',()=>showNames(false));
  if(typeof MutationObserver!=='undefined'&&modelPanel)
    new MutationObserver(()=>{if(modelPanel.hidden)showNames(false);}).observe(modelPanel,{attributes:true,attributeFilter:['hidden']});
  // MODEL_LIBRARY
  // MODEL_ROLES
  const time=v=>v ? new Date(v).toISOString().replace('T',' ').replace('.000Z',' UTC') : 'Time unavailable';
  function checked(v,needToken) {
    if(!object(v) || v.schema!=='megalodon-support-config-v1' || !Array.isArray(v.interfaces) || v.interfaces.length>32
      || !v.interfaces.every(i=>object(i)&&text(i.name,64)&&i.name.length>0&&typeof i.default==='boolean'&&typeof i.up==='boolean')
      || !object(v.settings) || !text(v.settings.interface,64) || !text(v.settings.nmap_target,64) || !['Downloads','Documents'].includes(v.settings.scan_folder)
      || !object(v.tool_directories) || Object.keys(v.tool_directories).length>8 || !['ready','unavailable'].includes(v.tool_directories_status)
      || !Object.entries(v.tool_directories).every(([id,directory])=>['tshark','zeek','suricata','nftables','clamav','osquery','qwen','nmap'].includes(id)&&text(directory,1024)&&directory.startsWith('/'))
      || !object(v.job) || !['idle','running','finished','failed'].includes(v.job.state) || !(v.job.action===null || jobActions.has(v.job.action))
      || !text(v.job.message) || !stamp(v.job.started_at) || !stamp(v.job.finished_at)
      || !object(v.capture) || !['idle','starting','running','stopped','failed'].includes(v.capture.state) || !['received','accepted','skipped'].every(k=>count(v.capture[k]))
      || !(v.capture.failure_reason===undefined || v.capture.failure_reason===null || (v.capture.state==='failed' && v.capture.failure_reason==='permission_required'))
      || (v.capture.dropped!==undefined&&v.capture.dropped!==null&&!count(v.capture.dropped))
      || (v.wireshark_installed!==undefined&&typeof v.wireshark_installed!=='boolean')
      || !stamp(v.capture.started_at) || !stamp(v.capture.finished_at) || !text(v.capture.message) || !(v.capture.interface===undefined || text(v.capture.interface,64))
      || !Array.isArray(v.tools) || v.tools.length>16 || !v.tools.every(t=>object(t)&&text(t.id,64)&&text(t.name,80)&&text(t.state,40)&&text(t.message)&& (t.checked_at===undefined||stamp(t.checked_at)))
      || (v.background!==undefined&&(!object(v.background)||typeof v.background.enabled!=='boolean'||!['stopped','starting','running','waiting','failed'].includes(v.background.state)||!text(v.background.message)||!count(v.background.session_count)))
      || typeof v.geography_enabled!=='boolean'
      || !text(v.command,512) || (needToken&&!/^[A-Za-z0-9_-]{32}$/.test(v.token||'')) || (v.token!==undefined&&!/^[A-Za-z0-9_-]{32}$/.test(v.token)))throw Error('Invalid configuration response');
    if(v.model!==undefined){const m=v.model;if(!object(m)||!text(m.model,96)||!text(m.message,512)||!['cpu','auto'].includes(m.compute_mode)||!Array.isArray(m.options)||m.options.length>64||!m.options.every(row=>object(row)&&text(row.name,96)&&/^[a-f0-9]{64}$/.test(row.digest)&&count(row.size_bytes))||!stamp(m.updated_at)||!stamp(m.last_response_at)||!stamp(m.last_attempt_at)||!(m.response_ms===null||count(m.response_ms))||!(m.drift===undefined||m.drift===null||['digest_changed','missing'].includes(m.drift))||!(m.installed_digest===undefined||m.installed_digest===null||/^[a-f0-9]{64}$/.test(m.installed_digest))||!['loaded','memory_bytes','vram_bytes'].every(key=>key==='loaded'?(m[key]===null||typeof m[key]==='boolean'):(m[key]===null||count(m[key]))))throw Error('Invalid model telemetry');}
    if(v.model?.keep_ready!==undefined&&typeof v.model.keep_ready!=='boolean')throw Error('Invalid model policy');
    if(v.model?.selection_available!==undefined&&typeof v.model.selection_available!=='boolean')throw Error('Invalid model selection capability');
    if(v.model?.connection_state!==undefined&&!['reachable','unavailable','error','unchecked'].includes(v.model.connection_state))throw Error('Invalid Ollama connection state');
    if(v.model!==undefined&&(!(v.model.runtime===undefined||(text(v.model.runtime,40)&&v.model.runtime.length))||!(v.model.runtime_address===undefined||/^127[.]0[.]0[.]1(:[0-9]{1,5})?$/.test(v.model.runtime_address))))throw Error('Invalid local runtime');
    if(v.model?.response_test!==undefined){const t=v.model.response_test;if(!object(t)||!['idle','running','passed','failed','cancelled'].includes(t.state)||!text(t.model,96)||!text(t.message)||typeof t.selection_saved!=='boolean'||!['cpu','auto'].includes(t.compute_mode)||!stamp(t.started_at)||!stamp(t.finished_at)||!(t.duration_ms===null||count(t.duration_ms))||!(t.error_code===null||text(t.error_code,64))||!count(t.timeout_seconds)||t.timeout_seconds<1||t.timeout_seconds>300)throw Error('Invalid local model test');}
    if(v.model?.lifecycle!==undefined){const l=v.model.lifecycle;if(!object(l)||!['unbound','disabled','paused','checking','loading','ready','retrying','error'].includes(l.state)||!text(l.message,512)||!(l.error_code===null||text(l.error_code,80))||(l.state==='unbound'&&l.error_code!=='OWNER_MODEL_BINDING_NOT_RECORDED')||!(l.retry_in_seconds===null||count(l.retry_in_seconds))||!stamp(l.updated_at))throw Error('Invalid model lifecycle');}
    startupChecked(v.startup);
    if(v.configured_collectors!==undefined&&(!Array.isArray(v.configured_collectors)||v.configured_collectors.length>3||!v.configured_collectors.every(x=>['nmap','clamav','osquery'].includes(x))))throw Error('Invalid saved collectors');
    if(v.model?.selection_state!==undefined&&!['none','configured','restored','saved','invalid'].includes(v.model.selection_state))throw Error('Invalid model preference state');
    rolesChecked(v.model?.roles);
    libraryChecked(v.model_library);
    if(v.desktop_notifications!==undefined){const n=v.desktop_notifications;if(!object(n)||n.schema!=='megalodon-desktop-notifications-v1'||typeof n.enabled!=='boolean'||!['closed','unavailable','disabled','ready','starting'].includes(n.state)||!count(n.pending_count)||n.pending_count>1000||n.interval_seconds!==60||!['not_attempted','attempted','submitted','unavailable'].includes(n.last_result)||!(n.last_attempt_at===null||(typeof n.last_attempt_at==='number'&&Number.isFinite(n.last_attempt_at)&&n.last_attempt_at>=0&&n.last_attempt_at<=253402300799))||n.delivery_verified!==false||n.action_authority!=='none')throw Error('Invalid desktop notification status');}
    if(v.suricata_rules!==undefined){const r=v.suricata_rules;if(!object(r)||r.schema!=='megalodon-suricata-rules-v1'||!['unconfigured','staged','active','rolled_back','failed','needs_review'].includes(r.state)||!stamp(r.checked_at)||!(r.generation===null||/^[a-f0-9]{32}$/.test(r.generation))||!(r.interface===null||text(r.interface,15))||!(r.home_net===null||text(r.home_net,64))||!count(r.rule_count)||typeof r.native_test_passed!=='boolean'||!['active_at_check','inactive_at_check','not_checked','unknown'].includes(r.runtime_state)||!['available','restored','failed','none'].includes(r.rollback)||!text(r.message))throw Error('Invalid rules status');}
    return v;
  }
  const capturing=()=>state.payload && ['starting','running'].includes(state.payload.capture.state);
  const working=()=>state.payload && state.payload.job.state==='running';
  const workspace=el('workspace-live'),setupWorkspace=el('workspace-setup');
  const liveVisible=()=>!document.hidden&&!(workspace&&workspace.hidden);
  const setupVisible=()=>!!setupWorkspace&&!document.hidden&&!setupWorkspace.hidden;
  const workspaceVisible=()=>liveVisible()||setupVisible();
  const aiWorkspace=el('workspace-analysis'),desk=el('ai-control');
  const deskVisible=()=>!!desk?.open&&!!aiWorkspace&&!document.hidden&&!aiWorkspace.hidden&&desk.dataset?.bindingHeld==='true';
  const viewVisible=()=>deskVisible()||workspaceVisible()&&(setupVisible()||typeof IntersectionObserver==='undefined'||state.globeVisible||(state.open&&state.configVisible));
  function feedback(message,kind='ready'){if(state.liveAction && el('live-action-status'))el('live-action-status').textContent=message;el('support-config-status').textContent=message;el('support-config').dataset.state=kind;}
  function modelTestStatus(){
    if(!state.valid)return;
    const test=state.payload?.model?.response_test;
    const draft=['model','compute_mode','timeout_seconds'].some(key=>state.dirty.has(key));
    if(test?.state==='passed'&&!draft&&!testMatchesProfile(state.payload.model)){
      el('support-model-test-status').textContent='No verified result for this profile.';
      return;
    }
    el('support-model-test-status').textContent=draft?'Unsaved changes · save, then test this choice. Previous results apply to saved settings.':test?(test.state==='running'?'Testing '+(namesVisible?test.model:'saved model')+' · limit '+test.timeout_seconds+' s.':(namesVisible&&test.model?test.model+' · ':'')+test.message+(test.finished_at?' · '+time(test.finished_at):'')):'Model testing is unavailable in this service version.';
  }
  // Read only the already validated snapshot and current draft. Never probe or act here.
  function modelGuidance(){
    const model=state.payload?.model,test=model?.response_test;
    const draft=['model','compute_mode','timeout_seconds'].some(key=>state.dirty.has(key));
    const selected=model?.options.some(row=>row.name===el('support-model-select').value);
    let message,action='';
    if(!state.hydrated&&state.pending)message='Reading saved settings…';
    else if(!state.valid) { message='Model status is unavailable. Retry model status before continuing.';action='refresh'; }
    else if((state.pending&&(!state.readDone||!state.hydrated))||working()) message=test?.state==='running'?'Testing your saved model. You can cancel this test below.':'Updating local status. Wait for the current action to finish.';
    else if(!model) {message='Local AI status is unavailable. Retry model status to check again.';action='refresh';}
    else if(test?.state==='running') message='Testing your saved model. You can cancel this test below.';
    else if(model.selection_state==='invalid'){message='Saved settings could not be read. Refresh the list to choose a model.';action='refresh';}
    else if(model.drift) { message='The saved model is missing or its version changed. Refresh the list, choose the intended model and save it again.';action='refresh'; }
    else if(['unavailable','error'].includes(model.connection_state)) {message=(model.runtime||'Ollama')+' could not be reached. Check its local service, then refresh the installed list. No service is started here.';action='refresh';}
    else if(draft) { message=selected?'Your changes are not saved. Save model before testing.':'Refresh the installed list and choose a model before saving.';action=selected?'save':'refresh'; }
    else if(testMatchesProfile(model)){
      if(test.state==='passed') message='Local response test passed. Your choice is saved.';
      else if(['failed','cancelled'].includes(test.state)){message='Your model choice is saved, but the response test did not pass. Review the result below before retrying.';action='test';}
      else { message='Saved. Use Test selected model for an optional response check.';action='test'; }
    }
    else if(!model.options.length){message='Start with Refresh installed models. Then choose your existing model from the list; no model details to type.';action='refresh';}
    else if(!selected) message='Choose your existing model from the installed list. MEGALODON handles its exact version for you.';
    else {message='Save model to remember this choice on your computer.';action='save';}
    if(state.valid&&model&&modelUnbound(model))message+=' AI analysis remains paused in this build.';
    if(el('support-model-next').textContent!==message)el('support-model-next').textContent=message;
    for(const name of ['refresh','save','test']){
      const button=el('support-model-'+name);
      button.dataset.next=String(action===name&&!button.disabled);
    }
  }
  // Mirror the existing response diagnostic, not a second model client. No
  // Setup action other than the fixed reply check/cancel is available here.
  function deskControls(draft,changing){
    const run=el('ai-local-run'),stop=el('ai-local-stop');
    if(!run||!stop)return;
    const m=state.valid?state.payload?.model:null,t=m?.response_test;
    const running=t?.state==='running',saved=t?.selection_saved===true;
    const matches=!!m&&testMatchesProfile(m);
    const invalid=m?.drift||m?.selection_state==='invalid';
    const locked=changing||!deskVisible()||!state.valid||!state.token;
    run.hidden=running;stop.hidden=!running;
    run.disabled=locked||!!working()||!matches||draft||running;
    stop.disabled=locked||!running;
    setupSignal('ai-local-name',saved&&!invalid?'Saved model':'Local model');
    let line='Select and save a model in Model settings first.';
    if(!state.hydrated&&state.pending)line='Reading local settings…';
    else if(!m)line='Model status unavailable. Open Model settings to retry.';
    else if(running)line='Waiting for a reply from the saved model…';
    else if(draft)line='Save or discard the changes in Model settings before testing.';
    else if(invalid)line='Check the saved model and its version in Model settings.';
    else if(!t)line='This service has no response check.';
    else if(saved&&!matches)line='No matching check for this profile. Review Model settings.';
    else if(matches&&t.state==='passed')line='Ollama returned the expected reply.'+(t.finished_at?' Last check: '+time(t.finished_at):'');
    else if(matches&&['failed','cancelled'].includes(t.state))line=t.message;
    else if(matches)line='The model is saved. Check whether it can reply on this PC.';
    setupSignal('ai-local-result',line);
  }
  function controls(){
    const changing=state.pending && (!state.readDone || !state.hydrated);
    const blocked=changing || !state.valid || !workspaceVisible();
    const aiBlocked=blocked||modelUnbound();
    const choiceBlocked=blocked||!state.payload?.model||(modelUnbound()&&state.payload?.model?.selection_available!==true);
    for(const [id,action] of Object.entries(actions)){
      if(!el(id))continue;el(id).disabled=blocked || (working() && !['capture_stop','background_stop','model_cancel','model_test_cancel'].includes(action)) || (interfaceActions.includes(action)&&!el('support-config-interface').value)
        || (action==='capture_start'&&!!capturing()) || (action==='capture_stop'&&!capturing())
        || (action==='wireshark_inspect'&&state.payload?.wireshark_installed!==true)
        || (action==='wireshark_open'&&state.payload?.wireshark_installed===false)
        || (action==='desktop_notifications'&&(!state.payload?.desktop_notifications||['closed','unavailable'].includes(state.payload.desktop_notifications.state)))
        || (action.startsWith('suricata_rules_')&&!state.payload?.suricata_rules)
        || (action==='suricata_rules_activate'&&(state.payload?.suricata_rules?.state!=='staged'||state.payload.suricata_rules.native_test_passed!==true||!state.payload.suricata_rules.generation))
        || (action==='suricata_rules_stage'&&!el('support-rules-home-net')?.value.trim())
        || (action==='suricata_rules_rollback'&&!['available','failed'].includes(state.payload?.suricata_rules?.rollback)&&state.payload?.suricata_rules?.error!=='PENDING_RECOVERY')
        || (action==='background_start'&&!!state.payload?.background?.enabled&&state.payload.background.state!=='failed') || (action==='background_stop'&&!state.payload?.background?.enabled&&!capturing())
        || (action==='tool_directory_set'&&state.payload?.tool_directories_status!=='ready') || (action==='model_select'&&!state.payload?.model?.options.some(row=>row.name===el('support-model-select').value)) || (action==='model_cancel'&&!state.payload?.model?.running)
        || (modelRunActions.has(action)&&aiBlocked) || (modelActions.has(action)&&!modelRunActions.has(action)&&choiceBlocked) || (action==='geography_disable'&&!state.payload?.geography_enabled) || (action==='persistence_baseline'&&!persistenceAllowsBaseline(state.payload?.persistence));
    }
    el('support-model-adopt').disabled=choiceBlocked||!!working();
    el('support-model-load').disabled=aiBlocked||!!working()||!state.payload?.model?.model||state.payload?.model?.keep_ready!==true||['checking','loading'].includes(state.payload?.model?.lifecycle?.state);
    el('support-model-ready').disabled=choiceBlocked||!!working();
    el('support-model-test').disabled=blocked||!!working()||state.payload?.model?.response_test?.selection_saved!==true||['model','compute_mode','timeout_seconds'].some(key=>state.dirty.has(key));
    el('support-model-test-cancel').disabled=blocked||state.payload?.model?.response_test?.state!=='running';
    for(const id of inputIds)el(id).disabled=(id.startsWith('support-model-')?choiceBlocked:blocked)||!!working();
    if(el('support-rules-home-net'))el('support-rules-home-net').disabled=blocked||!!working();
    // A failed status read or an authorization hold must retain a read-only retry.
    const missingModel=!state.valid||!state.payload?.model;
    el('support-model-refresh').disabled=state.pending||!workspaceVisible()||(!missingModel&&(!!working()||choiceBlocked));
    el('support-model-refresh').textContent=missingModel?'Retry model status':'Refresh installed models';
    el('support-config-retry').disabled=state.pending;if(el('live-action-retry'))el('live-action-retry').disabled=state.pending;
    el('support-config').setAttribute('aria-busy',changing?'true':'false');
    const draft=['model','compute_mode','timeout_seconds'].some(key=>state.dirty.has(key));
    if(el('support-model-draft')){
      el('support-model-draft').hidden=!draft;
      el('support-model-draft').textContent=draft?'Unsaved changes · save to use these settings after restart.':'';
    }
    modelSignals(state.valid?state.payload?.model:null,draft);
    deskControls(draft,changing);
    modelTestStatus();
    modelGuidance();
    startupControls(blocked);
    libraryControls(blocked);
    rolesControls(blocked);
  }
  function render(v){
    const notice=v.desktop_notifications;
    if(el('support-notifications-status'))el('support-notifications-status').textContent=notice ? `Desktop hints ${notice.enabled?'enabled':'disabled'} · ${notice.state}. Last attempt: ${notice.last_result.replace(/_/g,' ')}${notice.last_attempt_at===null?'':', '+time(new Date(notice.last_attempt_at*1000).toISOString())}. Delivery is not verified.` : 'Desktop notification preference unavailable.';
    if(el('support-notifications-toggle'))el('support-notifications-toggle').textContent=notice?.enabled?'Disable desktop hints':'Enable desktop hints';
    const rules=v.suricata_rules;
    if(el('support-rules-status'))el('support-rules-status').textContent=rules ? `${rules.message} Checked: ${time(rules.checked_at)}. Rules: ${rules.rule_count}. Service: ${rules.runtime_state.replace(/_/g,' ')}.${rules.generation?' Generation '+rules.generation+'.':''}${rules.interface?' Interface '+rules.interface+'.':''}${rules.home_net?' Protected network '+rules.home_net+'.':''}` : 'Rules status unavailable.';
    startupRender(v);
    libraryRender(v.model_library);
    rolesRender(v.model);
    const h=v.host_security;
    renderHostFindings(el('host-findings'),h);
    renderRecoveryReadiness(el('recovery-readiness'),v.recovery_readiness,v.backup_evidence);
    renderHardening(el('hardening-review'),v.hardening);
    renderPersistence(el('persistence-review'),v.persistence);
    renderGateway(el('gateway-review'),v.gateway);
    renderProcessNetwork(el('process-network-review'),v.process_network);
    renderHostTripwires(el('host-tripwires-review'),v.host_tripwires);
    el('host-security-status').textContent='Host security status unavailable.';
    el('host-security-results').replaceChildren();
    if(h&&h.schema==='megalodon-host-security-v1'&&Array.isArray(h.feeds)&&h.feeds.length<=3){
      el('host-security-status').textContent=typeof h.message==='string'?h.message:'Host security unavailable.';
      const rows=[];
      for(const [key,name] of [['audit','Lynis'],['integrity','AIDE']])if(h[key]&&typeof h[key].message==='string'){
        const row=document.createElement('li');row.textContent=name+': '+h[key].message+' · '+time(h[key].checked_at);rows.push(row);
      }
      for(const feed of h.feeds){const row=document.createElement('li');const freshness=feed.state==='ready'||feed.state==='stale'?feed.state:'unavailable';row.textContent=feed.source+': '+feed.indicators+' indicators · publisher '+time(feed.publisher_at)+' · expires '+time(feed.expires_at)+' · '+freshness;rows.push(row);}
      el('host-security-results').replaceChildren(...rows);
    }

    if(v.model){
      const model=v.model,select=el('support-model-select'),chosen=state.dirty.has('model')||document.activeElement===select?select.value:model.model;
      const unbound=modelUnbound(model);
      const remembered=['saved','restored','configured'].includes(model.selection_state)||(model.selection_state===undefined&&model.response_test?.selection_saved===true);
      privacyButton.disabled=false;
      const preference=remembered?'Saved preference':model.selection_state==='invalid'?'Saved profile needs attention':'No model saved';
      modelLabel(el('support-model-saved'),preference,remembered?preference+' · '+model.model:preference);
      if(el('support-model-persistence'))el('support-model-persistence').textContent=model.selection_state==='restored'?'Restored from this computer · model, version, compute and response limit.':model.selection_state==='invalid'?'The private saved profile could not be read safely. Select and save a model again.':remembered?'Saved on this computer · restored at the next HUD start.':'Choose an installed model and save it once.';
      const runtime=model.runtime||'Ollama',runtimeAddress=model.runtime_address||'127.0.0.1:11434';
      el('support-ollama-connection').textContent={reachable:runtime+' connected · installed models were read successfully.',unavailable:runtime+' unavailable at '+runtimeAddress+'. Check its service, then refresh.',error:'The '+runtime+' connection check failed. Refresh to retry.',unchecked:runtime+' connection has not been checked in this session.'}[model.connection_state]||'Refresh installed models to check the '+runtime+' connection.';
      el('support-model-authorization').hidden=!unbound;
      const options=model.options.map((row,index)=>{
        const option=document.createElement('option');option.value=row.name;
        const size=row.size_bytes>0?(row.size_bytes/1024**3).toFixed(1)+' GiB':'size not reported';
        modelLabel(option,'Model '+(index+1)+(remembered&&row.name===model.model?' · saved':''),row.name+' · '+size);
        return option;
      });
      const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent=options.length?'Choose a model':unbound&&!model.updated_at?'Click Refresh installed models':model.running?'Model busy · refresh when finished':['checking','model_loading'].includes(model.model_state)?'Waiting for Ollama…':'No installed models returned';
      const savedOnly=remembered&&!model.options.some(row=>row.name===model.model);
      if(savedOnly){
        const saved=document.createElement('option');saved.value=model.model;
        const availability=model.updated_at?'not in last installed list':'availability not checked';
        modelLabel(saved,'Saved choice · '+availability,model.model+' · saved choice ('+availability+')');
        options.unshift(saved);
      }
      const key=JSON.stringify([placeholder.textContent,remembered?model.model:null,!!model.updated_at,model.options.map(row=>[row.name,row.size_bytes])]);
      if(select.dataset.optionsKey!==key){select.replaceChildren(placeholder,...options);select.dataset.optionsKey=key;}
      const choice=options.some(option=>option.value===chosen)?chosen:'';if(select.value!==choice)select.value=choice;
      if(!state.dirty.has('timeout_seconds'))el('support-model-timeout').value=String(model.timeout_seconds||300);
      if(!state.dirty.has('compute_mode'))el('support-model-compute').value=model.compute_mode;
      if(!state.dirty.has('keep_ready'))el('support-model-ready').checked=model.keep_ready===true;
      const lifecycle=model.lifecycle;
      el('support-model-loaded').textContent=unbound?'Automatic loading paused':model.loaded===true?'Loaded in memory':model.loaded===false?'Not loaded':'Loaded state unavailable';
      el('support-model-loaded-state').dataset.state=lifecycle?.state||'disabled';
      el('support-model-lifecycle').textContent=unbound?'Automatic loading is paused. Saved keep-ready preference: '+(model.keep_ready===true?'on.':'off.'):lifecycle?lifecycle.message+(model.keep_ready!==true?' Turn on Keep model ready to enable Load now.':'')+(lifecycle.retry_in_seconds>0?' Retrying in '+lifecycle.retry_in_seconds+' s.':''):'Automatic model loading is unavailable in this service version.';
      const limit=model.truncated?' First 64 installed artifacts shown.':'';
      const status=model.drift?'Review the installed model and version before continuing.':
        unbound?'Automatic analysis remains paused.':'Show model names to review the detailed status.';
      modelLabel(el('support-model-status'),status+limit,model.message+limit);
      // Ollama replaced the pinned model's files: re-pin the same name to the digest Ollama now reports.
      el('support-model-adopt').hidden=model.drift!=='digest_changed'||!model.options.some(row=>row.name===model.model);
      const metrics=[];metrics.push('Response limit '+(model.timeout_seconds||300)+' s');if(model.running&&model.started_at)metrics.push('Working since '+time(model.started_at));
      metrics.push(model.last_response_at?'Last accepted response '+time(model.last_response_at)+(model.inference_verified===true?' · recent':' · reverify for current readiness'):'No accepted response recorded for this model');
      if(model.last_attempt_at)metrics.push('Last attempt '+time(model.last_attempt_at));if(model.response_ms!==null)metrics.push('Last attempt duration '+(model.response_ms/1000).toFixed(2)+' s');
      if(model.loaded===false)metrics.push('Selected model is unloaded');else if(model.loaded===true&&model.memory_bytes!==null&&model.vram_bytes!==null)metrics.push('Loaded allocation '+(model.memory_bytes/1024**3).toFixed(1)+' GiB · GPU '+(model.vram_bytes/1024**3).toFixed(1)+' GiB');
      if(model.updated_at)metrics.push('Availability checked '+time(model.updated_at));el('support-model-metrics').textContent=unbound?(model.updated_at?'Installed list checked '+time(model.updated_at)+'. Model loading and responses remain unverified.':'Click Refresh installed models to read local choices. Model loading and responses remain unverified.'):metrics.join(' · ');
    }else modelUnavailable();
    const selected=state.dirty.has('interface')||document.activeElement===el('support-config-interface') ? el('support-config-interface').value : (v.settings.interface || (v.interfaces.find(i=>i.default&&i.up)||v.interfaces.find(i=>i.up)||{}).name || '');
    const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent=v.interfaces.length?'Select an interface':'No interfaces returned';
    const options=v.interfaces.map(i=>{const option=document.createElement('option');option.value=i.name;option.textContent=`${i.name}${i.default?' · default':''}${i.up?'':' · down'}`;return option;});
    const interfaceSelect=el('support-config-interface'),interfaceKey=JSON.stringify(v.interfaces);
    if(interfaceSelect.dataset.optionsKey!==interfaceKey){interfaceSelect.replaceChildren(placeholder,...options);interfaceSelect.dataset.optionsKey=interfaceKey;}
    const interfaceChoice=v.interfaces.some(i=>i.name===selected)?selected:'';if(interfaceSelect.value!==interfaceChoice)interfaceSelect.value=interfaceChoice;
    if(!state.dirty.has('nmap_target'))el('support-config-nmap-target').value=v.settings.nmap_target;
    if(!state.dirty.has('scan_folder'))el('support-config-scan-folder').value=v.settings.scan_folder;
    if(!state.dirty.has('tool_directory'))el('support-config-tool-directory').value=v.tool_directories[el('support-config-tool-id').value]||'';
    el('support-config-tool-directory-status').textContent=v.tool_directories_status==='ready'?'Saved directories available. Presence and live sample status still need separate checks.':'Saved tool directories could not be validated. Review the private tool directory profile before using this control.';
    const chosen=v.interfaces.find(i=>i.name===el('support-config-interface').value);
    if(el('live-background-start'))el('live-background-start').textContent=v.background?.state==='failed'?'Retry monitoring':'Enable background monitoring';
    if(el('live-geography-opt-in'))el('live-geography-opt-in').textContent=v.geography_enabled?'Automatic location updates enabled':'Automatic location updates off';
    if(el('live-interface-name'))el('live-interface-name').textContent='Saved interface · '+(v.settings.interface||'not selected');
    el('support-config-interface-note').textContent=chosen ? `${chosen.name}${chosen.up?' is up.':' is down; capture may fail.'} Used for live traffic and background sensors.` : 'Choose an interface to monitor live traffic.';
    const names={idle:'Not capturing',starting:'Starting',running:'HUD capture running',stopped:'Capture stopped',failed:'Capture failed'};
    el('support-capture-state').textContent=v.capture.failure_reason==='permission_required'?'Capture permission required':names[v.capture.state];el('support-capture-state').dataset.state=v.capture.state;
    el('support-capture-message').textContent=v.capture.message+(v.capture.state==='running'&&v.capture.accepted===0?' Awaiting usable metadata; no records have reached the HUD yet.':'');
    for(const field of ['received','accepted','skipped'])el('support-capture-'+field).textContent=String(v.capture[field]);
    el('support-capture-time').textContent=`TShark / dumpcap metadata${v.capture.interface?' · '+v.capture.interface:''}${v.capture.started_at?' · Started '+time(v.capture.started_at):''}${v.capture.finished_at?' · Finished '+time(v.capture.finished_at):''}`;
    const dropCount=v.capture.dropped;
    el('support-capture-drop-count').hidden=!Number.isSafeInteger(dropCount);
    el('support-capture-dropped').textContent=String(dropCount??'—');
    const permissions=el('support-capture-access');
    if(v.capture.failure_reason==='permission_required'&&!permissions.dataset.prompted){
      permissions.open=true;permissions.dataset.prompted='true';
    }else if(v.capture.failure_reason!=='permission_required')delete permissions.dataset.prompted;
    const desktopStatus=v.wireshark_installed===true?'Wireshark Desktop detected. In its window, choose File → Open.':
      v.wireshark_installed===false?'Install the Wireshark desktop package to open captures here. TShark can still feed MEGALODON.':'Wireshark Desktop availability is unknown.';
    el('support-wireshark-status').textContent=desktopStatus;
    const wireshark=v.tools.find(tool=>tool.id==='wireshark');
    const result=el('support-wireshark-result');
    result.hidden=!wireshark;
    const resultText=wireshark?`Last desktop action · ${time(wireshark.checked_at)}. ${wireshark.message}`:'';
    if(result.textContent!==resultText)result.textContent=resultText;
    const rows=v.tools.map(tool=>{const row=document.createElement('li'),name=document.createElement('strong'),status=document.createElement('span'),details=document.createElement('span'),when=document.createElement('time');
      name.textContent=tool.name;status.textContent=tool.state.replace(/_/g,' ');details.textContent=tool.message;when.textContent=tool.checked_at ? 'Checked '+time(tool.checked_at) : 'Check time unavailable';if(tool.checked_at)when.setAttribute('datetime',tool.checked_at);details.append(when);row.append(name,status,details);return row;});
    if(!rows.length){const empty=document.createElement('li');empty.textContent='No tool checks returned yet.';rows.push(empty);}el('support-config-tools').replaceChildren(...rows);
    if(v.job.state==='running')feedback(`${actionNames[v.job.action]||'Working'}… ${v.job.message}`,'working');
    else if(v.job.state==='finished'||v.job.state==='failed')feedback(`Last action ${v.job.state==='failed'?'failed':'finished'}${v.job.finished_at?' at '+time(v.job.finished_at):''}. ${v.job.message}`,v.job.state==='failed'?'failed':'ready');
    else feedback('Settings connected · changes stay on this computer.');
    if(typeof window!=='undefined'&&typeof window.dispatchEvent==='function')window.dispatchEvent(new CustomEvent('megalodon-support-state',{detail:{...v, analysisPaused:modelUnbound(v.model)}}));
    if(!viewVisible())feedback('Status updates paused while this view is hidden. Local actions and capture continue.','stale');
  }
  function cancel(){if(state.timer!==null)clearTimeout(state.timer);state.timer=null;}
  function schedule(){cancel();if(!viewVisible())return;if(!state.valid){state.timer=setTimeout(()=>read(true),5000);return;}const active=working()||capturing()||state.payload?.background?.enabled||persistencePending(state.payload?.persistence)||processPending(state.payload?.process_network)||hostTripwiresPending(state.payload?.host_tripwires);if(active||state.open||setupVisible()||deskVisible())state.timer=setTimeout(read,active?2000:10000);}
  async function body(response){
    if(Number(response.headers.get('content-length'))>65536)throw Error('Response too large');
    if(response.body&&response.body.getReader){const reader=response.body.getReader(),parts=[];let size=0;try{while(true){const part=await reader.read();if(part.done)break;size+=part.value.byteLength;if(size>65536)throw Error('Response too large');parts.push(part.value);}}catch(error){await reader.cancel();throw error;}
      const bytes=new Uint8Array(size);let offset=0;for(const part of parts){bytes.set(part,offset);offset+=part.byteLength;}return JSON.parse(new TextDecoder().decode(bytes));}
    const value=await response.text();if(new TextEncoder().encode(value).length>65536)throw Error('Response too large');return JSON.parse(value);
  }
  async function request(payload){
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);
    try{const options={method:payload?'POST':'GET',credentials:'same-origin',cache:'no-store',signal:controller.signal,headers:payload?{'Content-Type':'application/json','X-Megalodon-Config-Token':state.token}:{'X-Megalodon-Check':'1'}};
      if(payload)options.body=JSON.stringify(payload);const response=await fetch('/api/support-config',options);
      if(payload&&response.status===409)return null;
      if(!response.ok){const error=Error('Request rejected');error.status=response.status;throw error;}
      return checked(await body(response),!payload);
    }finally{clearTimeout(timer);}
  }
  function accept(v){if(state.submitted && v.job.action===state.submitted.action && ['finished','failed'].includes(v.job.state)){if(v.job.state==='finished'){const action=state.submitted.action;if(interfaceActions.includes(action))state.dirty.delete('interface');if(action==='nmap_configure')state.dirty.delete('nmap_target');if(action==='clamav_configure')state.dirty.delete('scan_folder');if(action==='tool_directory_set')state.dirty.delete('tool_directory');if(action==='model_policy')state.dirty.delete('keep_ready');if(action==='model_select'){state.dirty.delete('model');state.dirty.delete('compute_mode');state.dirty.delete('timeout_seconds');}}state.submitted=null;}state.payload=v;if(v.token)state.token=v.token;state.valid=true;state.hydrated=true;el('support-config-retry').hidden=true;if(el('live-action-retry'))el('live-action-retry').hidden=true;render(v);}
  function modelUnavailable(){
    showNames(false);
    privacyButton.disabled=true;
    privateLabels.delete(el('support-model-saved'));
    privateLabels.delete(el('support-model-status'));
    if(el('support-model-persistence'))el('support-model-persistence').textContent='Saved settings unavailable.';
    const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent='Model list unavailable · retry status';
    const select=el('support-model-select');select.replaceChildren(placeholder);delete select.dataset.optionsKey;
    el('support-model-authorization').hidden=true;
    el('support-model-saved').textContent='Saved model preference unavailable.';
    el('support-ollama-connection').textContent='Ollama connection status unavailable.';
    el('support-model-test-status').textContent='Local response test status unavailable; a previous pass is not current evidence.';
    el('support-model-loaded').textContent='Loaded state unavailable';
    el('support-model-loaded-state').dataset.state='error';
    el('support-model-lifecycle').textContent='Automatic loading status unavailable.';
    el('support-model-status').textContent='Unable to read Local AI status. Use Retry model status to check again.';
    el('support-model-metrics').textContent='';el('support-model-adopt').hidden=true;
  }
  function fail(error){
    startupRender({});
    if(el('support-notifications-status'))el('support-notifications-status').textContent='Desktop notification preference unavailable.';
    if(el('support-rules-status'))el('support-rules-status').textContent='Rules status unavailable. Recheck before using an earlier result.';
    modelUnavailable();renderRecoveryReadiness(el('recovery-readiness'),null);renderHostFindings(el('host-findings'),null);renderHardening(el('hardening-review'),null);renderPersistence(el('persistence-review'),null);renderGateway(el('gateway-review'),null);renderProcessNetwork(el('process-network-review'),null);renderHostTripwires(el('host-tripwires-review'),null);el('host-security-status').textContent='Host security status unavailable.';el('host-security-results').replaceChildren();state.valid=false;state.token=null;if(!state.payload){if(el('live-interface-name'))el('live-interface-name').textContent='Saved interface unavailable';if(el('live-geography-opt-in'))el('live-geography-opt-in').textContent='Location-update setting unavailable';}el('support-capture-state').textContent='Status unavailable';el('support-capture-state').dataset.state='failed';el('support-capture-drop-count').hidden=true;el('support-wireshark-status').textContent='Wireshark Desktop status unavailable.';el('support-wireshark-result').hidden=true;const prefix=error.status===400?'The settings were rejected. Check the target, folder and interface.':error.status===403?'The action could not pass its local permission or session check.':'Unable to confirm configuration status.';feedback(document.hidden?'Status updates paused while this tab is hidden. The last request failed; check again when you return.':prefix+' Check again before retrying.',document.hidden?'stale':'failed');el('support-config-retry').hidden=false;if(state.liveAction&&el('live-action-retry'))el('live-action-retry').hidden=false;if(typeof window!=='undefined'&&typeof window.dispatchEvent==='function')window.dispatchEvent(new CustomEvent('megalodon-support-state',{detail:{status:'unavailable'}}));}
  async function read(force=false){if(state.pending||(!workspaceVisible()&&!deskVisible())||(!force&&!viewVisible()))return;cancel();let finished;state.readDone=new Promise(resolve=>{finished=resolve;});state.pending=true;if(!state.hydrated)feedback('Checking available tools and capture settings…','checking');controls();try{accept(await request());}catch(error){fail(error);}finally{state.pending=false;state.readDone=null;controls();schedule();finished();}}
  function payloadFor(action){
    const value={action};
    if(action==='desktop_notifications')value.enabled=!state.payload.desktop_notifications.enabled;
    if(action==='suricata_rules_stage'){value.home_net=el('support-rules-home-net').value.trim();if(!value.home_net.includes('/')||value.home_net.length>64)throw Error('Enter the protected network in CIDR notation.');}
    if(action==='suricata_rules_activate')value.generation=state.payload.suricata_rules.generation;
    if(interfaceActions.includes(action)){value.interface=el('support-config-interface').value;if(!state.payload.interfaces.some(i=>i.name===value.interface))throw Error('Select an available capture interface.');}
    if(action==='nmap_configure'){
      let target=el('support-config-nmap-target').value.trim();if(!target.includes('/'))target+='/32';
      const match=target.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/),parts=match?match.slice(1).map(Number):[];
      if(!match||parts.slice(0,4).some(v=>v>255)||parts[4]<24||parts[4]>32||!(parts[0]===10||parts[0]===127||(parts[0]===192&&parts[1]===168)||(parts[0]===172&&parts[1]>=16&&parts[1]<=31)))throw Error('Use a private IPv4 target with /24–/32, or one local address.');
      value.nmap_target=target;
    }
    if(action==='model_policy')value.keep_ready=el('support-model-ready').checked;
    if(action==='model_role_set'){const choice=rolesChoice();if(!choice)throw Error('Choose a role and a different installed model, or Off.');return choice;}
    if(action==='model_library_reuse'){
      const m=state.payload.model;Object.assign(value,{store_id:el('model-library-store').value,model:m.model,model_digest:m.selected_digest,verification_profile:el('model-library-profile').value});
    }
    if(action==='model_stage_download'){
      if(!el('model-library-online').checked)throw Error('Confirm the download source first.');
      value.catalog_id=el('model-library-select').value;
      if(!state.payload.model_library?.catalog.some(row=>row.id===value.catalog_id))throw Error('Choose a catalog model.');
    }
    if(action==='model_select'){const row=state.payload.model?.options.find(row=>row.name===el('support-model-select').value);if(!row)throw Error('Refresh and choose an installed model.');Object.assign(value,{model:row.name,model_digest:row.digest,compute_mode:el('support-model-compute').value,timeout_seconds:Number(el('support-model-timeout').value)});}
    if(action==='clamav_configure'){value.scan_folder=el('support-config-scan-folder').value;if(!['Downloads','Documents'].includes(value.scan_folder))throw Error('Choose Downloads or Documents.');}
    if(action==='tool_directory_set'){
      value.tool_id=el('support-config-tool-id').value;value.directory=el('support-config-tool-directory').value;
      if(!['tshark','zeek','suricata','nftables','clamav','osquery','qwen','nmap'].includes(value.tool_id)||value.directory.length>1024||(value.directory&&!value.directory.startsWith('/')))throw Error('Choose a tool and an absolute executable directory.');
    }
    return value;
  }
  async function act(action,fromDesk=false){
    const profile=fromDesk?state.payload?.model:null;
    const reviewedGeneration=action==='suricata_rules_activate'?state.payload?.suricata_rules?.generation:null;
    if(state.readDone)await state.readDone;
    if(action==='suricata_rules_activate'&&reviewedGeneration!==state.payload?.suricata_rules?.generation){feedback('The staged rules changed. Review the displayed generation before activating.','stale');return;}
    if(state.pending||!state.valid||!state.token||(modelRunActions.has(action)&&modelUnbound()))return;
    if(fromDesk){
      const model=state.payload?.model;
      if(!profile||!model||profile.model!==model.model||profile.selected_digest!==model.selected_digest||
          profile.compute_mode!==model.compute_mode||profile.timeout_seconds!==model.timeout_seconds)return;
      const id=action==='model_test'?'ai-local-run':action==='model_test_cancel'?'ai-local-stop':null;
      if(!id||!deskVisible()||!el(id)||el(id).disabled||el(id).hidden)return;
    }else{
      const button=Object.entries(actions).find(([,value])=>value===action);
      if(!button||!el(button[0])||el(button[0]).disabled||!workspaceVisible())return;
    }
    let payload;try{payload=payloadFor(action);}catch(error){feedback(error.message,'failed');return;}
    const focusedControl=document.activeElement?.id;
    cancel();state.pending=true;state.liveAction=['background_start','background_stop','geography_refresh','geography_disable'].includes(action);feedback(`${actionNames[action]|| (action==='model_cancel'?'Cancelling AI request':'Saving local AI settings')}…${(['capture_permissions','signature_update','qwen_configure','suricata_configure','startup_services'].includes(action)||action.startsWith('suricata_rules_'))?' A system authorization prompt may appear.':''}`,'working');controls();
    try{let value;try{value=await request(payload);}catch(error){if(error.status!==403||fromDesk)throw error;if(action.startsWith('suricata_rules_')||action==='desktop_notifications')throw error;const refreshed=await request();accept(refreshed);if(action==='model_stage_download'){el('model-library-online').checked=false;feedback('Setup permission changed. Review the model source and confirm the download again.','stale');return;}value=await request(payload);}if(value){state.submitted=payload;accept(value);}else{accept(await request());feedback('Another support action is already running. Wait for it to finish, then try again.','working');}}
    catch(error){fail(error);}finally{state.pending=false;controls();schedule();if(focusedControl&&document.activeElement===document.body&&!el(focusedControl)?.disabled)el(focusedControl)?.focus({preventScroll:true});}
  }
  function open(value){state.open=value;el('support-config').hidden=setupWorkspace?false:!value;el('support-apps-configure').setAttribute('aria-expanded',value?'true':'false');
    if(setupWorkspace&&typeof navigateWorkspace==='function')navigateWorkspace(value?'setup':'live');
    if(value){if(typeof window!=='undefined')window.megalodonSettings?.select('traffic');el('support-config-title').focus();read(true);}else{el('support-apps-configure').focus();schedule();}}
  el('support-apps-configure').addEventListener('click',()=>open(!state.open));el('support-config-close').addEventListener('click',()=>open(false));el('support-config-retry').addEventListener('click',()=>read(true));if(el('live-action-retry'))el('live-action-retry').addEventListener('click',()=>read(true));
  for(const [id,action] of Object.entries(actions))if(el(id)&&!['support-model-ready','support-model-refresh'].includes(id))el(id).addEventListener('click',()=>act(action));
  el('support-model-refresh').addEventListener('click',()=>!state.valid||!state.payload?.model?read(true):act('model_refresh'));
  el('support-model-ready').addEventListener('change',()=>{if(el('support-model-ready').disabled)return;state.dirty.add('keep_ready');act('model_policy');});
  el('support-model-adopt').addEventListener('click',()=>{
    const model=state.payload?.model;if(!model||model.drift!=='digest_changed')return;
    el('support-model-select').value=model.model;state.dirty.delete('model');controls();act('model_select');
  });
  for(const [id,key] of [['support-model-timeout','timeout_seconds'],['support-model-select','model'],['support-model-compute','compute_mode'],['support-config-interface','interface'],['support-config-nmap-target','nmap_target'],['support-config-scan-folder','scan_folder']])el(id).addEventListener('change',()=>{state.dirty.add(key);controls();});
  if(el('support-rules-home-net'))el('support-rules-home-net').addEventListener('input',controls);
  el('support-model-timeout').addEventListener('input',()=>{state.dirty.add('timeout_seconds');controls();});
  el('support-config-nmap-target').addEventListener('input',()=>state.dirty.add('nmap_target'));
  el('support-config-tool-id').addEventListener('change',()=>{state.dirty.delete('tool_directory');el('support-config-tool-directory').value=state.payload?.tool_directories?.[el('support-config-tool-id').value]||'';controls();});
  for(const event of ['input','change'])el('support-config-tool-directory').addEventListener(event,()=>state.dirty.add('tool_directory'));
  if(typeof window!=='undefined')window.megalodonSupportConfiguration={refresh:read,open:()=>{open(true);el('support-config-interface').focus();}};
  function syncView(){if(document.hidden||setupWorkspace?.hidden)showNames(false);cancel();if(!viewVisible()){if(state.hydrated)feedback('Status updates paused while this view is hidden. Local actions and capture continue.','stale');controls();}else read();}
  el('ai-local-run')?.addEventListener('click',()=>act('model_test',true));
  el('ai-local-stop')?.addEventListener('click',()=>act('model_test_cancel',true));
  desk?.addEventListener('toggle',syncView);
  document.addEventListener('visibilitychange',syncView);
  if(typeof MutationObserver!=='undefined')for(const panel of [workspace,setupWorkspace,aiWorkspace])if(panel)new MutationObserver(syncView).observe(panel,{attributes:true,attributeFilter:['hidden']});
  if(typeof IntersectionObserver!=='undefined'){
    const observer=new IntersectionObserver(entries=>{for(const entry of entries){if(entry.target===el('support-config'))state.configVisible=entry.isIntersecting;if(entry.target===el('live-globe'))state.globeVisible=entry.isIntersecting;}syncView();},{root:el('workspace-content'),rootMargin:'80px'});
    observer.observe(el('support-config'));if(el('live-globe'))observer.observe(el('live-globe'));
  }
})();
'''.replace('  // STARTUP', STARTUP_JS).replace('  // MODEL_LIBRARY', MODEL_LIBRARY_JS).replace('  // MODEL_ROLES', MODEL_ROLES_JS)


def local_support_help(html: str) -> str:
    """Compose local operational help from the compatibility reference."""
    return html.replace(
        "Saved metadata in the shared time range. No capture starts here.",
        'Saved metadata for the selected time range. <a href="#support-capture-title">Set up traffic or open Wireshark</a>.',
    ).replace(
        "Installing software, starting or stopping the HUD, selecting a new data source, and importing metadata happen outside this page. Downloads open the official publisher instructions.",
        'Install software and reopen or stop the HUD using your desktop or terminal. Use <a href="#support-apps-title">Configure apps in the HUD</a> to choose a capture interface, prepare capture access, and start local traffic collection. Other saved-file imports use their adapter commands. Downloads open the official publisher instructions.',
    )


def local_support_script(script: str) -> str:
    """Compatibility hook; canonical local copy now owns administration help."""
    return script
