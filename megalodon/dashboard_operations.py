"""Visual local operations desk; bounded metadata and reviewed local defense."""
import re

from .dashboard_activity_story import STORY_CSS, STORY_JS, story_panel
from .dashboard_address_investigation import INVESTIGATION_HTML
from .dashboard_address_map import MAP_HTML
from .dashboard_ai_assets import GENERAL_AI_HELD


def _take(html: str, element_id: str) -> tuple[str, str]:
    """Extract one complete composed element without runtime DOM relocation."""
    match = re.search(r'<([a-z][a-z0-9-]*)\b[^>]*\bid="' + re.escape(element_id) + r'"[^>]*>', html)
    if not match:
        raise AssertionError(f'operations composition missing {element_id}')
    depth = 0
    for tag in re.finditer(r'</?' + match[1] + r'\b[^>]*>', html[match.start():]):
        depth += -1 if tag[0].startswith('</') else 1
        if depth == 0:
            end = match.start() + tag.end()
            return html[:match.start()] + html[end:], html[match.start():end]
    raise AssertionError(f'operations composition unclosed {element_id}')


DEFENSE_OVERVIEW_HTML = '''
<section class="defense-overview" aria-labelledby="page-title">
  <h1 id="page-title" tabindex="-1">Defense overview</h1>
  <nav class="defense-entry-grid" aria-label="Defense tasks">
    <a class="defense-entry" data-task="pc" href="#host-protection-title">
      <span class="defense-entry-icon" aria-hidden="true">▣</span><strong>Protect this PC</strong>
      <span id="defense-entry-pc">Protection check pending</span>
    </a>
    <a class="defense-entry" data-task="network" href="#operations-title">
      <span class="defense-entry-icon" aria-hidden="true">⌘</span><strong>Monitor network</strong>
      <span id="defense-entry-network">Checking local telemetry</span>
    </a>
    <a class="defense-entry" data-task="findings" href="#room-findings-title">
      <span class="defense-entry-icon" aria-hidden="true">≡</span><strong>Review findings</strong>
      <span>Saved observations</span>
    </a>
    <a class="defense-entry" data-task="ai" href="#ai-control-title">
      <span class="defense-entry-icon" aria-hidden="true">✦</span><strong>Local AI</strong>
      <span id="defense-entry-ai">__AI_OVERVIEW_STATE__</span>
    </a>
  </nav>
</section>
'''.replace('__AI_OVERVIEW_STATE__', 'General analysis paused' if GENERAL_AI_HELD else 'Model check needed')

OPERATIONS_HTML = r'''
<section class="ops-desk" aria-labelledby="operations-title">
  <header class="ops-heading"><h2 id="operations-title" tabindex="-1">Live network</h2><span id="ops-status" class="ops-status" role="status">Connecting to local telemetry</span></header>
  <section class="ops-guide" id="ops-guide" data-state="unavailable" aria-labelledby="ops-guide-title">
    <div class="guide-strip">
      <span class="eyebrow">Megalodon assistant</span>
      <span id="guide-signal">Connecting</span>
    </div>
    <div class="ops-guide-copy">
      <span id="guide-mark" aria-hidden="true"><span id="guide-symbol">…</span></span>
      <div>
        <h3 id="ops-guide-title">Reading local observations</h3>
        <p id="ops-guide-message">Waiting for the first reading.</p>
      </div>
      <div class="ops-guide-actions">
        <button id="ops-guide-refresh" type="button">Refresh observations</button>
        <a id="ops-guide-next" href="#room-findings-title">Review saved findings →</a>
      </div>
    </div>
    <section class="ops-assistant-brief" aria-labelledby="ops-assistant-title">
      <h4 class="sr-only" id="ops-assistant-title">What needs attention</h4>
      <ul id="ops-assistant-notices" hidden>
        <li id="brief-findings">
          <a href="#ops-lens-title">
            <span class="guide-caption">Sensor labels</span>
            <strong id="brief-findings-value"></strong>
            <span id="trail-findings" class="guide-trail" role="img" aria-label="No readings"></span>
          </a>
        </li>
        <li id="brief-coverage">
          <a href="#ops-sensor-coverage">
            <span class="guide-caption">Sensor coverage</span>
            <strong id="brief-coverage-value"></strong>
            <span id="trail-coverage" class="guide-trail" role="img" aria-label="No readings"></span>
          </a>
        </li>
        <li id="brief-storage">
          <a href="#storage-history-title">
            <span class="guide-caption">Evidence budget</span>
            <strong id="guide-usage"></strong>
            <span id="trail-storage" class="guide-trail" role="img" aria-label="No readings"></span>
          </a>
        </li>
      </ul>
      <div id="guide-key" hidden>
        <span>Recent readings → newest</span>
        <span><i data-level="0"></i>No flag</span>
        <span><i data-level="1"></i>Review</span>
        <span><i data-level="2"></i>At limit</span>
        <span><i data-level="unknown"></i>Unknown</span>
      </div>
      <details id="brief-checks" hidden>
        <summary>Follow-ups <span id="check-count"></span></summary>
        <p>For this view only. Reviewed means you looked, not that the issue is fixed. Links show current information.</p>
        <div id="check-capture" hidden>
          <div><a href="#support-capture-title">Recording</a><p id="check-capture-note"></p></div>
          <button type="button" id="check-capture-toggle" aria-pressed="false">Mark reviewed</button>
        </div>
        <div id="check-findings" hidden>
          <div><a href="#ops-lens-title">Sensor labels</a><p id="check-findings-note"></p></div>
          <button type="button" id="check-findings-toggle" aria-pressed="false">Mark reviewed</button>
        </div>
        <div id="check-storage" hidden>
          <div><a href="#storage-history-title">Evidence budget</a><p id="check-storage-note"></p></div>
          <button type="button" id="check-storage-toggle" aria-pressed="false">Mark reviewed</button>
        </div>
        <div id="check-coverage" hidden>
          <div><a href="#ops-sensor-coverage">Coverage</a><p id="check-coverage-note"></p></div>
          <button type="button" id="check-coverage-toggle" aria-pressed="false">Mark reviewed</button>
        </div>
      </details>
      <details id="brief-history" hidden>
        <summary id="brief-history-summary">What changed <span id="brief-history-count"></span></summary>
        <ol id="brief-entries"></ol>
        <p>Only the last five changes in this view are kept. Seen is a reminder for you, not a resolution. It never hides a warning or changes evidence.</p>
      </details>
      <details id="guide-details">
        <summary>Why this recommendation?</summary>
        <p id="ops-assistant-status">Waiting for current local observations.</p>
        <dl id="brief-executive" aria-label="Executive briefing" hidden>
          <div><dt>Last change</dt><dd id="brief-latest"></dd></div>
          <div id="brief-other-row" hidden><dt>Also review</dt><dd id="brief-other"></dd></div>
          <div><dt>Still unknown</dt><dd id="brief-limit"></dd></div>
        </dl>
        <div id="guide-evidence" hidden>
          <p><b>Sensor labels</b> <span id="ops-assistant-findings"></span></p>
          <p><b>Coverage</b> <span id="ops-assistant-coverage"></span></p>
          <p><b id="brief-storage-value"></b> <span id="ops-assistant-storage"></span></p>
          <meter min="0" max="100" id="brief-meter" aria-label="Share of evidence budget used, capped at 100 percent" hidden></meter>
        </div>
        <div class="brief-follow" id="brief-follow" hidden>
          <div class="brief-prompts" role="group" aria-label="Ask about this snapshot">
            <button type="button" id="brief-why" aria-controls="brief-response" aria-pressed="false">Why this first?</button>
            <button type="button" id="brief-proof" aria-controls="brief-response" aria-pressed="false">What supports it?</button>
            <button type="button" id="brief-unknown" aria-controls="brief-response" aria-pressed="false">What’s still unknown?</button>
          </div>
          <div id="brief-response" hidden>
            <p id="brief-answer"></p>
            <a id="brief-source" href="#ops-lens-title">Review connections</a>
          </div>
        </div>
        <section id="brief-session" aria-labelledby="session-title" hidden>
          <div class="brief-heading"><h5 id="session-title">Session briefing</h5><p id="brief-since"></p></div>
          <p id="brief-pattern"></p>
          <a id="session-review" href="#ops-lens-title"></a>
          <details id="session-breakdown">
            <summary>Review changes by area</summary>
            <p>A return means the warning disappeared from a reading and then came back. It does not count individual incidents.</p>
            <dl>
              <div id="session-capture" hidden><dt>Recording</dt><dd id="session-capture-text"></dd></div>
              <div id="session-findings" hidden><dt>Sensor labels</dt><dd id="session-findings-text"></dd></div>
              <div id="session-storage" hidden><dt>Evidence budget</dt><dd id="session-storage-text"></dd></div>
              <div id="session-coverage" hidden><dt>Coverage</dt><dd id="session-coverage-text"></dd></div>
            </dl>
          </details>
        </section>
        <nav class="ops-guide-routes" aria-label="Inspect local evidence">
          <a href="#room-findings-title"><strong>Review findings <span aria-hidden="true">→</span></strong></a>
          <a href="#ops-lens-title"><strong>Explore connections <span aria-hidden="true">→</span></strong></a>
          <a href="#room-packet-title"><strong>Inspect packets <span aria-hidden="true">→</span></strong></a>
          <a href="#room-reports-title"><strong>Open reports <span aria-hidden="true">→</span></strong></a>
        </nav>
        <p class="ops-guide-note">AI is optional. These checks use local rules. Review links do not change your system.</p>
      </details>
      <span class="brief-announce" id="brief-announce" aria-live="polite" aria-atomic="true"></span>
    </section>
  </section>
  <details class="ops-sensor-coverage" id="ops-sensor-coverage">
    <summary>Sensor coverage <span id="ops-sensor-status">Waiting for a snapshot</span></summary>
    <p id="ops-sensor-mode">Recording mode unknown</p>
    <p id="ops-sensor-reason">Waiting for intake evidence.</p>
    <h3>Last successful import this session</h3>
    <div class="import-summary" role="group" aria-label="Four import channels by age">
      <span>Within 2 min <b id="ops-sensor-total-recent">—</b></span>
      <span>Over 2 min <b id="ops-sensor-total-older">—</b></span>
      <span>No import <b id="ops-sensor-total-none">—</b></span>
      <span>Unknown <b id="ops-sensor-total-unknown">—</b></span>
    </div>
    <dl>
      <div><dt>Suricata flows <span class="import-state" id="ops-sensor-state-suricata_flows">Unknown</span></dt><dd id="ops-sensor-suricata_flows">Unknown</dd></div>
      <div><dt>Suricata alerts <span class="import-state" id="ops-sensor-state-suricata_alerts">Unknown</span></dt><dd id="ops-sensor-suricata_alerts">Unknown</dd></div>
      <div><dt>Zeek connection log <span class="import-state" id="ops-sensor-state-zeek_flows">Unknown</span></dt><dd id="ops-sensor-zeek_flows">Unknown</dd></div>
      <div><dt>Zeek samples <span class="import-state" id="ops-sensor-state-zeek_samples">Unknown</span></dt><dd id="ops-sensor-zeek_samples">Unknown</dd></div>
    </dl>
    <p id="ops-sensor-alerts">Alert intake unknown</p>
    <p id="ops-sensor-limits">Session counters unknown</p>
    <p>Times show when this computer saved records. Events may be older. Even a recent import cannot confirm sensor health or rule out missed activity.</p>
  </details>
  <div id="ops-capture-warning" class="ops-capture-warning" role="status" hidden><p>Packet capture needs permission. Complete the administrator prompt on this computer, then retry capture. Saved evidence remains available.</p><a href="#support-config-title">Configure capture access →</a></div>
  <!-- OPS_START -->
  <div class="ops-primary-strip" aria-label="Current local activity">
    <div class="ops-speed"><span>↓ Download</span><strong id="ops-download">—</strong><small id="ops-interface-label">Interface unavailable</small></div>
    <div class="ops-speed ops-speed-up"><span>↑ Upload</span><strong id="ops-upload">—</strong><label class="ops-unit-label">Units <select id="ops-speed-unit" aria-label="Upload and download speed units"><option value="mbps">Mbps</option><option value="bytes">Bytes / s</option></select></label></div>
    <div><span>Recent connections</span><strong id="ops-connections">—</strong><small><span id="ops-peers">—</span> observed addresses</small></div>
    <div><span>Sensor observations</span><strong id="ops-findings">—</strong><small>Returned alert context</small></div>
    <div class="ops-resource-brief"><span>MEGALODON + companions</span><strong><span id="ops-cpu">—</span><small> CPU</small></strong><small><span id="ops-memory">—</span> RAM · whole PC <span id="ops-pc-cpu">—</span> CPU</small><span id="ops-pc-memory" class="sr-only">—</span></div>
    <div class="ops-storage"><span>Evidence coverage</span><strong id="ops-storage-coverage">—</strong><small id="ops-storage-value">Checking managed storage</small><small id="ops-storage-alert" role="status"></small><meter id="ops-storage-meter" min="0" max="100" value="0" aria-label="Evidence store usage" aria-valuetext="Unavailable"></meter><a href="#storage-history-title">Storage settings →</a></div>
  </div>
  ''' + story_panel('ops') + r'''
  <div class="ops-visual-grid"><div class="ops-atlas"><!-- OPS_GLOBE --></div><!-- OPS_NETWORK --></div><div class="ops-analysis-grid"><div class="ops-speed-panel pc-live"><!-- OPS_SPEED --></div><section class="ops-pulse" aria-labelledby="ops-pulse-title"><header><div><p class="eyebrow" id="ops-pulse-source">CAPTURED EXCHANGE / PAST MINUTE</p><h3 id="ops-pulse-title">Traffic pulse</h3></div><button type="button" id="ops-refresh">Refresh</button></header><div class="ops-direction-totals"><div><span>↓ Received</span><strong id="ops-received">—</strong></div><div><span>↑ Sent</span><strong id="ops-sent">—</strong></div></div><details class="ops-coverage"><summary>Compare received and sent bytes</summary><div id="ops-timeline" class="ops-plot" role="img" aria-label="Waiting for captured traffic observations"><p class="ops-empty">Waiting for packet metadata.</p></div><p id="ops-scale" class="ops-note">Bytes per five-second bin</p><div class="ops-axis"><span>60 seconds ago</span><span>Latest snapshot</span></div></details><p id="ops-unattributed" class="ops-note">Traffic direction is established from local interface addresses.</p><h4>Transport mix <span id="ops-protocol-basis">observed packets</span></h4><div id="ops-protocols" class="ops-protocols"><p class="ops-empty">No transport observations yet.</p></div><details class="ops-coverage"><summary>Source and coverage</summary><p id="ops-observed">No successful snapshot yet.</p><p><span id="ops-packets">—</span> <span id="ops-packet-label">observed packets</span> · <span id="ops-bytes">—</span> retained bytes</p><ul id="ops-coverage-notes"><li>Counts cover retained packet metadata, not complete interface traffic.</li></ul><p>Transport and port hints do not prove an application or identify an attacker. Missing intervals are unobserved.</p></details></section></div>
  <!-- OPS_RESOURCES -->
  <nav class="ops-view-switcher" aria-label="Jump to connection section"><a href="#ops-lens-title">Connections</a><a href="#horizon">Map</a><a href="#live-globe">Monitoring</a><a href="#ops-pulse-title">Timeline</a><a href="#ops-endpoints-title">Roster</a></nav>
  <div class="ops-investigation"><section class="ops-lens" aria-labelledby="ops-lens-title"><header><div><p class="eyebrow">PASSIVE CONNECTION METADATA</p><h3 id="ops-lens-title" tabindex="-1">Connection lens</h3><p>Retained endpoint evidence. Unknown is not malicious.</p></div><button id="ops-pause" type="button" aria-pressed="false">Pause view</button></header><div class="ops-lens-controls" role="group" aria-label="Filter connection lens"><button type="button" id="ops-filter-all" data-filter="all" aria-pressed="true">All</button><button type="button" id="ops-filter-observed" data-filter="observed" aria-pressed="false">Observed</button><button type="button" id="ops-filter-review" data-filter="review" aria-pressed="false">Needs review</button><button type="button" id="ops-filter-unknown" data-filter="unknown" aria-pressed="false">Unknown</button></div><div class="ops-search-toolbar"><label>Find retained endpoints<input id="ops-search" type="search" placeholder="Address, name, port or finding" maxlength="253" autocomplete="off" aria-describedby="ops-roster-status"></label><p id="ops-roster-status" class="ops-note" role="status" aria-live="polite">Choose an address to inspect its activity.</p></div><div id="ops-lens" class="ops-lens-stage" role="group" aria-label="Waiting for retained connection metadata"><p class="ops-empty">Connections appear when passive metadata is available.</p></div><div class="ops-lens-legend" aria-label="Connection evidence legend"><span><i data-state="observed"></i>Observed <strong id="ops-lens-observed">0</strong></span><span><i data-state="unknown"></i>Unknown <strong id="ops-lens-unknown">0</strong></span><span><i data-state="review"></i>Review finding <strong id="ops-lens-review">0</strong></span><span><i data-state="unavailable"></i>Unavailable <strong id="ops-lens-unavailable">0</strong></span></div><p id="ops-lens-summary" class="ops-note">No current endpoint summary.</p></section><section class="ops-endpoints" aria-labelledby="ops-endpoints-title"><header><div><p class="eyebrow">OBSERVED PEERS</p><h3 id="ops-endpoints-title">Connection roster</h3></div><button type="button" id="ops-roster-search">Search connections</button></header><div id="ops-endpoint-list" class="ops-endpoint-list" aria-label="Observed endpoints"><p class="ops-empty">Endpoints appear when this PC accepts packet metadata.</p></div></section>
  <aside class="ops-inspector" aria-labelledby="ops-inspector-title"><div class="ops-inspector-heading"><p class="eyebrow">ENDPOINT INSPECTOR</p><h3 id="ops-inspector-title" tabindex="-1">Select an address</h3><p id="ops-inspector-summary">Inspect an observed peer to see its traffic, names and sensor context.</p><button type="button" id="ops-back-to-connections">Back to connections</button></div><div id="ops-endpoint-detail"></div>
  <!-- ADDRESS_INVESTIGATION --><section class="ops-retained-facts" aria-labelledby="ops-facts-title"><h4 id="ops-facts-title">Retained facts</h4><p>Read qualified observations from the past hour. No AI request is needed.</p><button id="ops-facts-read" type="button" disabled>Read retained facts</button><p id="ops-facts-status" role="status" aria-live="polite">Select an address to read its retained observations.</p><div id="ops-facts" hidden></div></section>
  <section class="ops-defense" aria-labelledby="ops-defense-title"><header><p class="eyebrow">LOCAL AI / RESPONSE</p><h4 id="ops-defense-title">Review. Contain. Recover.</h4></header><p>Your selected model explains local evidence and proposes a response. You choose the fixed workflow.</p><div class="ops-defense-actions"><button id="ops-analyze" type="button" disabled>Ask local AI about this IP</button><button id="ops-plan" type="button" disabled>Preview 5-minute containment</button></div><p id="ops-defense-status" role="status" aria-live="polite">Checking local response controls…</p><div id="ops-analysis" hidden></div><div id="ops-plan-detail" class="ops-plan-detail" hidden></div><button type="button" id="ops-apply" hidden disabled>Confirm containment on this PC</button><button type="button" id="ops-release" hidden disabled>Release this IP</button><p id="ops-block-status" role="status" aria-live="polite"></p><div id="ops-active-blocks"></div><details><summary>Local response workflows and audit</summary><p id="ops-defense-scope">Workflows use the saved inventory target and file-scan folder in Setup.</p><div class="ops-defense-actions"><button id="ops-inventory" type="button" disabled>Refresh configured inventory</button><button id="ops-scan" type="button" disabled>Scan configured folder</button></div><p>Containment affects communication to and from the selected public IP on this PC for five minutes. It may interrupt legitimate services. System authorization is required.</p><ol id="ops-defense-audit"><li>No response audit loaded.</li></ol></details></section></aside></div>
</section>
'''

SETUP_SHORTCUTS_HTML = r'''
<section class="ops-setup-shortcuts" aria-labelledby="setup-shortcuts-title">
  <h3 id="setup-shortcuts-title">Start here</h3>
  <p>Choose a task to open its controls. Review your choices before applying them. System permission prompts appear on this PC.</p>
  <nav aria-label="Common setup tasks">
    <a href="#support-capture-title"><strong>Network capture <span aria-hidden="true">→</span></strong><span>Choose an interface, allow capture, and start or stop recording.</span></a>
    <a href="#support-model-title"><strong>Local AI <span aria-hidden="true">→</span></strong><span>Choose an installed model, set its response limit, and verify a reply.</span></a>
    <a href="#support-config-clamav-title"><strong>Antivirus <span aria-hidden="true">→</span></strong><span>Choose a scan folder or update installed virus signatures.</span></a>
    <a href="#network-setup-title"><strong>Device discovery <span aria-hidden="true">→</span></strong><span>Select the local networks you manage and save discovery settings.</span></a>
    <a href="#storage-history-title"><strong>Storage &amp; history <span aria-hidden="true">→</span></strong><span>Preview how much evidence to keep and set a disk budget.</span></a>
    <a href="#support-host-security"><strong>Host security <span aria-hidden="true">→</span></strong><span>Review configuration checks, file changes, and available audit actions.</span></a>
  </nav>
</section>
'''


def compose_operations(html: str) -> str:
    """Compose the local visual desk while preserving all established handler IDs."""
    from .dashboard_network import NETWORK_HTML, NETWORK_SETUP_HTML
    from .dashboard_storage import STORAGE_SETUP_HTML, STORAGE_EVIDENCE_HTML
    html = re.sub(r'<section class="hero" aria-labelledby="page-title">.*?</section>', DEFENSE_OVERVIEW_HTML, html, count=1, flags=re.S)
    html, setup = _take(html, 'support-config')
    setup = setup.replace(' hidden>', '>', 1).replace('Close configuration', 'Return to HUD')
    html, software = _take(html, 'setup') if 'id="setup"' in html else (html, '')
    # SETUP_HTML has a section ID in current releases; retain its exact source otherwise.
    if not software:
        from .dashboard_setup import SETUP_HTML
        if SETUP_HTML not in html:
            raise AssertionError('setup shelf missing')
        software = SETUP_HTML
        html = html.replace(software, '', 1)
    html, start = _take(html, 'support-apps')
    start = start.replace('Configure apps</button>', 'Setup</button>').replace('<p class="eyebrow">BACKGROUND WORKSPACE</p>', '').replace('<h3 id="support-apps-title" tabindex="-1">Background tools</h3>', '<h3 id="support-apps-title" tabindex="-1">Background tools</h3>')
    html, resources = _take(html, 'pc-live')
    resources, speeds = _take(resources, 'pc-network-panel')
    resources, live_controls = _take(resources.replace('<div class="pc-live-controls">', '<div class="pc-live-controls" id="ops-live-controls">', 1), 'ops-live-controls')
    resources, freshness = _take(resources, 'pc-freshness')
    speeds += '<div class="ops-speed-footer">' + live_controls + freshness + '</div><p class="ops-note">Measured on the selected interface, including local-network traffic. VPNs and bridges can count the same exchange again.</p>'
    resources = '<details class="ops-resource-detail"><summary>Computer resources &amp; background app costs</summary>' + resources + '</details>'
    html, globe = _take(html, 'live-globe')
    geo_start = globe.index('<button id="live-geography-refresh"')
    geo_end = globe.index('<time id="live-globe-updated"', geo_start)
    geography = globe[geo_start:geo_end]
    globe = globe[:geo_start] + '<a class="ops-setup-link" href="#setup-location-title">Location setup →</a>' + globe[geo_end:]
    html, traffic = _take(html, 'workspace-traffic')
    traffic = re.sub(r'^<section[^>]*>', '<section class="ops-stored-events">', traffic).replace('<a class="hud-return" href="#room-home-title">Return to visual HUD →</a>', '')
    # Advanced commands, app launching and capability references belong with setup.
    advanced_match = re.search(r'<details class="workflow-advanced">', html)
    advanced = ''
    if advanced_match:
        html = html[:advanced_match.start()] + html[advanced_match.start():].replace('<details class="workflow-advanced">', '<details class="workflow-advanced" id="ops-advanced-setup">', 1)
        html, advanced = _take(html, 'ops-advanced-setup')
    home_start = html.index('<section class="room-home panel"')
    home_title_end = html.index('  <div class="hud-metrics"', home_start)
    intro = html[home_start:home_title_end]
    html = html.replace(intro, '<section class="room-home panel" aria-labelledby="room-home-title"><h2 id="room-home-title" class="sr-only" tabindex="-1">Visual HUD</h2>' + OPERATIONS_HTML.replace('<!-- OPS_START -->',start).replace('<!-- OPS_RESOURCES -->',resources).replace('<!-- OPS_GLOBE -->',globe).replace('<!-- OPS_SPEED -->',speeds).replace('<!-- OPS_NETWORK -->', NETWORK_HTML) + '<details class="ops-history" id="operations-history"><summary>Stored evidence, history and computer observations</summary><p id="room-home-summary">Stored evidence is checked separately from current activity.</p>', 1)
    # End history immediately before the original home section ends.
    home_end = html.index('\n</section>', html.index('<div class="room-actions"', home_start))
    html = html[:home_end] + traffic + '</details>' + html[home_end:]
    setup_tab = '<section class="workspace-view" id="workspace-setup" role="tabpanel" aria-labelledby="workspace-tab-setup" hidden><header class="ops-setup-head"><p class="eyebrow">CONFIGURE THIS PC</p><h2>Setup &amp; integrations</h2><p>Prepare tools here. Run and investigate from the HUD.</p></header>' + STORAGE_SETUP_HTML + NETWORK_SETUP_HTML + setup + '<section class="ops-location-setup" aria-labelledby="setup-location-title"><h3 id="setup-location-title" tabindex="-1">IP location data</h3>' + geography + '</section>' + software + advanced + '</section>'
    setup_tab = setup_tab.replace('</header>', '</header>' + SETUP_SHORTCUTS_HTML, 1)
    html = html.replace('  <noscript>', setup_tab + '  <noscript>', 1)
    marker = re.search(r'<section[^>]*id="workspace-analysis"[^>]*>', html)
    if not marker:
        raise AssertionError('evidence workspace missing')
    html = html[:marker.end()] + STORAGE_EVIDENCE_HTML + html[marker.end():]
    # Stored range controls are optional history controls, not the live window.
    start_range = html.index('<div class="room-range"')
    end_range = html.index('</div>\n', start_range)+len('</div>\n')
    html = html[:start_range] + '<details class="ops-range"><summary>Stored evidence time range</summary>' + html[start_range:end_range] + '</details>' + html[end_range:]
    return html.replace('<!-- ADDRESS_INVESTIGATION -->', INVESTIGATION_HTML + MAP_HTML, 1)


OPERATIONS_CSS = STORY_CSS + r'''
.defense-overview { margin:0 0 1.2rem; }
.defense-overview h1 { margin:.35rem 0 .85rem; font-size:clamp(1.8rem,3vw,2.65rem); letter-spacing:-.055em; line-height:1.15; }
.defense-entry-grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.65rem; }
.defense-entry { --entry-accent:#9be6da; position:relative; display:grid; grid-template-columns:minmax(0,1fr) auto; align-content:start; column-gap:.35rem; row-gap:.25rem; min-width:0; padding:.85rem; border:1px solid #3a5868; border-radius:8px; background:linear-gradient(145deg,#142d38,#0b1d28 65%); color:var(--text); text-decoration:none; }
.defense-entry[data-task="network"] { --entry-accent:#a7dcff; }
.defense-entry[data-task="findings"] { --entry-accent:#f1cf94; }
.defense-entry[data-task="ai"] { --entry-accent:#d9caff; }
.defense-entry::after { content:""; grid-column:2; grid-row:1; align-self:center; width:.45rem; height:.45rem; margin:.25rem; transform:rotate(-45deg); border-right:2px solid currentColor; border-bottom:2px solid currentColor; color:var(--entry-accent); }
.defense-entry-icon { grid-column:1; display:grid; place-items:center; width:2rem; height:2rem; border:1px solid currentColor; border-radius:6px; color:var(--entry-accent); background:#0a1b25; font-size:1.15rem; line-height:1; }
.defense-entry strong { grid-column:1/-1; margin-top:.2rem; font-size:1rem; line-height:1.25; }
.defense-entry > span:last-child { grid-column:1/-1; color:#bed0db; font-size:.8rem; line-height:1.4; overflow-wrap:anywhere; }
.defense-entry:hover { background:#193946; border-color:var(--entry-accent); }
.defense-entry:focus-visible { outline:3px solid var(--entry-accent); outline-offset:2px; }
@media(max-width:780px) { .defense-entry-grid { grid-template-columns:repeat(2,minmax(0,1fr)); } }
@media(max-width:400px) { .defense-entry { padding:.65rem; } .defense-entry strong { font-size:.92rem; } }
@media(forced-colors:active) { .defense-entry:focus-visible { outline-color:Highlight; } }
.ops-sensor-coverage { margin:0 0 .85rem; padding:0 1rem; background:#0c202b; border:1px solid var(--ops-line); border-radius:8px; overflow-wrap:anywhere; }
.ops-sensor-coverage summary { padding:.8rem 0; min-height:44px; cursor:pointer; font-weight:650; }
.ops-sensor-coverage summary span { margin-left:.65rem; font-weight:500; color:#b6dce3; }
.ops-sensor-coverage[data-gaps="true"] summary span { color:var(--ops-amber); }
.ops-sensor-coverage h3 { font-size:.96rem; margin:1rem 0 .5rem; }
.ops-sensor-coverage dl { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,15rem),1fr)); gap:.65rem; margin:.5rem 0 1rem; }
.ops-sensor-coverage .import-summary { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,9rem),1fr)); gap:.5rem; }
.ops-sensor-coverage .import-summary span { display:flex; align-items:center; justify-content:space-between; gap:.4rem; font-size:.82rem; color:#bed0db; background:#071b25; border-radius:8px; padding:.55rem .75rem; }
.ops-sensor-coverage .import-summary b { font-size:1.2rem; font-variant-numeric:tabular-nums; }
#ops-sensor-total-recent { color:#80efcf; }
#ops-sensor-total-older { color:#ffcb89; }
.ops-sensor-coverage dl div:has([data-age="recent"]) { border-color:#80efcf; background:linear-gradient(100deg,#103b3a,#112c39); }
.ops-sensor-coverage dl div:has([data-age="older"]) { border-color:#ffcb89; background:linear-gradient(100deg,#38312a,#112c39); }
.ops-sensor-coverage dl div { padding:.75rem; border-left:2px solid #688592; background:#112c39; }
.ops-sensor-coverage dt { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:.4rem; }
.ops-sensor-coverage .import-state { color:#ccdae2; background:#071b25; border-radius:5px; padding:.2rem .5rem; font-weight:650; }
.ops-sensor-coverage .import-state::before { content:""; display:inline-block; width:.55rem; height:.55rem; margin-right:.4rem; border-radius:50%; border:1px solid currentColor; }
.ops-sensor-coverage [data-age="recent"] { color:#80efcf; }
.ops-sensor-coverage [data-age="older"],.ops-sensor-coverage[data-gaps="true"] #ops-sensor-reason { color:#ffcb89; }
.ops-sensor-coverage [data-age="recent"]::before,.ops-sensor-coverage [data-age="older"]::before { background:currentColor; }
.ops-sensor-coverage p,.ops-sensor-coverage dt { font-size:.85rem; color:#bed0db; line-height:1.5; }
.ops-sensor-coverage dd { margin:.3rem 0 0; font-size:.91rem; font-variant-numeric:tabular-nums; }
.ops-guide{--guide-accent:var(--ops-teal);margin:.5rem 0 .9rem;padding:1rem 1.2rem .4rem;border:1px solid var(--ops-line);border-radius:12px;background:#0a1d29;overflow-wrap:anywhere}
.ops-guide [hidden]{display:none!important}
.ops-guide[data-priority="review"]{--guide-accent:var(--ops-amber)}
.ops-guide[data-priority="limit"]{--guide-accent:#ffab94}
.ops-guide[data-state="unavailable"]{--guide-accent:#bfceda}
.guide-strip,.ops-guide-copy,.ops-guide-actions,#guide-key{display:flex;align-items:center;gap:.65rem;flex-wrap:wrap}
.guide-strip{justify-content:space-between;color:var(--ops-muted);font-size:.8rem;font-variant-numeric:tabular-nums}
.ops-guide .eyebrow{margin:0;text-transform:uppercase;color:var(--ops-teal);font-weight:700;letter-spacing:.12em;font-size:.72rem}
#guide-signal{display:flex;align-items:center;gap:.5rem}
#guide-signal:before{content:"";width:.5rem;height:.5rem;border-radius:50%;background:currentColor}
.ops-guide[data-update="auto"] #guide-signal:before{background:var(--ops-teal);box-shadow:0 0 0 4px #70dbc221}
.ops-guide[data-update="retry"] #guide-signal:before{background:var(--ops-amber)}
.ops-guide-copy{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:1rem;margin:.95rem 0 1.15rem}
#guide-mark{display:grid;place-items:center;color:var(--guide-accent);width:3rem;height:3rem;font-weight:700;font-size:1.6rem;border:2px solid currentColor;border-radius:50%;background:color-mix(in srgb,currentColor 9%,transparent)}
#guide-mark[data-dial="true"]{border:0;font-size:.82rem;width:3.5rem;height:3.5rem;font-variant-numeric:tabular-nums}
#guide-mark[data-dial="true"] span{display:grid;place-items:center;background:#0a1d29;width:calc(100% - 8px);height:calc(100% - 8px);border-radius:50%}
.ops-guide h3{font-size:clamp(1.2rem,2.1vw,1.55rem);line-height:1.18;color:var(--text);letter-spacing:-.025em;margin:0}
#ops-guide-message{font-size:.91rem;color:var(--ops-muted);line-height:1.45;margin:.32rem 0 0;max-width:72ch}
.ops-guide-actions{max-width:19rem;justify-content:end}
.ops-guide-actions :is(a,button){display:inline-flex;box-sizing:border-box;text-align:center;align-items:center;justify-content:center;min-height:44px;line-height:1.35;font-size:.88rem;padding:.55rem .9rem;border:1px solid transparent;border-radius:7px;font-weight:650;cursor:pointer;background:#9de6d6;color:#06272a;text-decoration:none}
.ops-guide-actions :is(a,button):hover{background:#bff8ed;color:#08252c}
.ops-guide[data-state="unavailable"] .ops-guide-actions a{color:var(--ops-muted);background:none;text-decoration:underline;text-underline-offset:4px}
.ops-guide:not([data-update="paused"],[data-update="retry"]) #ops-guide-refresh:not(:focus){display:none}
.ops-guide button[aria-disabled="true"]{opacity:.7;cursor:wait}
.ops-guide :is(a,button,summary):focus-visible{outline:3px solid var(--ops-teal);outline-offset:3px}
.ops-guide-routes{display:flex;flex-wrap:wrap;gap:.25rem 1.2rem;margin:.55rem 0}
.ops-guide-routes a{color:#b4eddf;display:flex;align-items:center;font-size:.84rem;min-height:44px;text-underline-offset:4px}
.ops-assistant-brief{min-width:0;line-height:1.45}
#ops-assistant-notices{list-style:none;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.75rem;margin:0;padding:0}
#ops-assistant-notices li{--cue:var(--ops-teal);border-radius:9px;background:#102b39;border:1px solid #2f5162;min-width:0;padding:0}
#ops-assistant-notices li[data-attention="true"]{--cue:var(--ops-amber);background:#28292a;border-color:#736044}
#ops-assistant-notices li[data-tone="limit"]{--cue:#ffae97;background:#31272c;border-color:#905744}
#ops-assistant-notices li[data-tone="unknown"]{--cue:#ccd7e1;background:#1d2c39;border-color:#526577}
#ops-assistant-notices a{display:block;padding:.85rem 1rem;color:#c4d6df;text-decoration:none;border-radius:inherit}
#ops-assistant-notices a:hover{box-shadow:inset 0 0 0 1px var(--cue)}
.guide-caption{display:flex;justify-content:space-between;align-items:center;font-size:.84rem;font-weight:550;gap:.4rem}
.guide-caption:after{content:"↗";font-size:1.03rem;color:var(--cue)}
#ops-assistant-notices strong{font-variant-numeric:tabular-nums;display:block;color:var(--cue);font-size:clamp(1.02rem,1.6vw,1.25rem);letter-spacing:-.02em;line-height:1.3;margin:.14rem 0 .55rem}
.guide-trail{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));align-items:end;gap:4px;height:20px}
.guide-trail i,#guide-key i{box-sizing:border-box;border-radius:2px;background:#47606c;height:2px}
.guide-trail i[data-level="0"],#guide-key i[data-level="0"]{height:6px;background:var(--ops-teal)}
.guide-trail i[data-level="1"],#guide-key i[data-level="1"]{height:16px;background:var(--ops-amber)}
.guide-trail i[data-level="2"],#guide-key i[data-level="2"]{height:20px;background:#ffae97}
.guide-trail i[data-level="unknown"],#guide-key i[data-level="unknown"]{height:11px;background:repeating-linear-gradient(120deg,#a5b9c9 0 2px,transparent 2px 5px)}
#guide-key{font-size:.76rem;color:var(--ops-muted);gap:.35rem 1rem;margin:.6rem 0 .85rem}
#guide-key span{display:flex;align-items:center;gap:.35rem}
#guide-key span:first-child{margin-right:auto}
#guide-key i{display:inline-block;width:.8rem}
#guide-key i[data-level="1"]{height:.75rem}
#guide-key i[data-level="2"]{height:.95rem}
.ops-assistant-brief>details{border-top:1px solid var(--ops-line)}
.ops-assistant-brief>details>summary{display:flex;align-items:center;gap:.55rem;min-height:44px;padding:.45rem 0;box-sizing:border-box;list-style:none}
.ops-assistant-brief>details>summary::-webkit-details-marker{display:none}
.ops-assistant-brief>details>summary:after{content:"";margin:0 .4rem 0 auto;flex:none;width:.48rem;height:.48rem;border-right:2px solid currentColor;border-bottom:2px solid currentColor;transform:rotate(45deg)}
.ops-assistant-brief>details[open]>summary:after{transform:rotate(225deg)}
.ops-assistant-brief>details[open]{padding-bottom:.75rem}
#guide-evidence p,#ops-assistant-status{margin-bottom:.5rem}
#guide-evidence b{color:var(--text);margin-right:.35rem}
@media(max-width:850px){
  .ops-guide-copy{grid-template-columns:auto minmax(0,1fr);gap:.7rem}
  .ops-guide-actions{grid-column:2;justify-content:start;max-width:none}
  #ops-assistant-notices a{padding:.7rem}
}
@media(max-width:660px){
  .ops-guide{padding:.8rem .8rem .25rem}
  #guide-mark{width:2rem;height:2rem;font-size:1.1rem;align-self:start}
  #guide-mark[data-dial="true"]{width:2.9rem;height:2.9rem;font-size:.69rem}
  .ops-guide-actions{grid-column:1/-1}
  .ops-guide-actions :is(a,button){flex:1 1 100%}
  #ops-assistant-notices{grid-template-columns:1fr;gap:.45rem}
  #ops-assistant-notices a{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);align-items:center;gap:.1rem .6rem;padding:.6rem .75rem}
  #ops-assistant-notices strong{margin:0;grid-column:1}
  .guide-caption{justify-content:start;font-size:.79rem}
  .guide-trail{grid-column:2;grid-row:1/3;gap:3px}
  #guide-key{gap:.25rem .65rem}
  #guide-key span:first-child{flex-basis:100%}
}
@media(forced-colors:active){
  .guide-trail i[data-level],#guide-key i{border:1px solid CanvasText}
  .guide-trail i[data-level="unknown"],#guide-key i[data-level="unknown"]{border-style:dashed}
  .ops-guide-actions :is(a,button){border-color:CanvasText}
}
#brief-executive{margin:0 0 .85rem;font-size:.875rem;line-height:1.45;overflow-wrap:anywhere}
#brief-executive>div:not([hidden]){display:grid;grid-template-columns:7.6rem 1fr;gap:.6rem;padding:.45rem 0;border-top:1px solid var(--ops-line)}
#brief-executive dt{font-weight:650;color:var(--ops-teal)}
#brief-executive dd{margin:0;color:var(--text)}
#brief-other-row dt{color:var(--ops-amber)}
#brief-latest{font-variant-numeric:tabular-nums}
@media(max-width:540px){#brief-executive>div:not([hidden]){grid-template-columns:minmax(0,1fr);gap:.12rem}}
.ops-assistant-brief .brief-heading{display:flex;align-items:baseline;justify-content:space-between;gap:.25rem 1rem;flex-wrap:wrap;margin-bottom:.6rem}
.ops-assistant-brief h4,.ops-assistant-brief p{margin:0;color:var(--text);font-size:.95rem}
.ops-assistant-brief p,.ops-assistant-brief li{font-size:.825rem;color:var(--ops-muted)}
.ops-assistant-brief [hidden]{display:none}
.ops-assistant-brief meter{width:100%;height:.65rem;margin:.1rem 0 .4rem;display:block;background:#354953;border:none;border-radius:4px}
.ops-assistant-brief meter::-webkit-meter-bar{background:#354953;border:none}
.ops-assistant-brief meter::-webkit-meter-optimum-value{background:var(--cue)}
.ops-assistant-brief meter::-moz-meter-bar{background:var(--cue)}
.ops-assistant-brief summary{cursor:pointer;padding:.5rem 0;color:var(--text);font-size:.9rem;font-weight:650}
.ops-assistant-brief summary span{color:#b4eddf;margin-left:.6rem;font-weight:400;overflow-wrap:anywhere}
.ops-assistant-brief ol{margin:.1rem 0 .5rem;padding:0;list-style:none;border-left:2px solid var(--ops-line)}
.ops-assistant-brief ol li{display:grid;grid-template-columns:7rem 1fr;gap:.5rem;padding:.35rem .7rem}
.ops-assistant-brief ol strong{font-size:.825rem;color:var(--text);margin:0}
.ops-assistant-brief .brief-announce{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
@media(max-width:740px){.ops-assistant-brief ol li{grid-template-columns:1fr;gap:.1rem}.ops-assistant-brief summary span{display:block;margin:.25rem 0 0}}
#brief-checks>div:not([hidden]){display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.45rem 1rem;border-left:3px solid var(--ops-amber);background:#102b37;padding:.6rem .8rem;margin-top:.45rem}
#brief-checks>div[data-reviewed="true"]{border-color:var(--ops-muted);background:transparent}
#brief-checks>div>div{flex:1 1 18rem;min-width:0;overflow-wrap:anywhere}
#brief-checks a{display:inline-block;color:#b4eddf;text-underline-offset:4px;font-size:.9rem;padding:.15rem 0}
#brief-checks button{min-height:44px;min-width:9rem}
#brief-checks summary span[data-pending="true"]{color:var(--ops-amber)}
#brief-session{border-block:1px solid var(--ops-line);padding:.8rem 0 .3rem;margin-top:.75rem}
#brief-session .brief-heading{margin-bottom:.3rem}
#session-title{margin:0;color:var(--ops-teal);font-size:.95rem}
#brief-session #brief-pattern{max-width:82ch;font-size:.94rem;line-height:1.55;color:var(--text);overflow-wrap:anywhere}
#session-review{display:inline-block;color:#b4eddf;padding:.55rem 0;text-underline-offset:4px;font-size:.875rem}
#brief-session details{margin-top:0}
#brief-session summary{font-weight:500;font-size:.85rem}
#brief-session dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,15rem),1fr));gap:.65rem;margin:.6rem 0}
#brief-session dl>div{border-inline-start:3px solid var(--ops-teal);padding:.35rem .7rem;overflow-wrap:anywhere}
#brief-session [data-trend="review"]{border-color:var(--ops-amber)}
#brief-session [data-trend="unknown"]{border-color:var(--ops-muted)}
#brief-session dt{font-weight:650;color:var(--text);font-size:.875rem}
#brief-session dd{font-size:.825rem;line-height:1.5;color:var(--ops-muted);margin:.2rem 0 0}
.ops-assistant-brief .brief-prompts{display:flex;flex-wrap:wrap;gap:.45rem;margin:.8rem 0 .45rem}
.ops-assistant-brief button{background:#0c202b;color:#d6eaf1;font:inherit;font-size:.84rem;line-height:1.4;padding:.5rem .7rem;border:1px solid #466673;border-radius:6px;cursor:pointer;min-height:42px}
.ops-assistant-brief button:hover{border-color:var(--ops-teal)}
.ops-assistant-brief button[aria-pressed="true"]{background:#173d40;color:#bcf6e9;border-color:var(--ops-teal)}
.ops-assistant-brief #brief-response{border-left:3px solid var(--ops-teal);padding:.75rem 1rem;background:#0e2d37}
.ops-assistant-brief #brief-answer{font-size:.93rem;line-height:1.55;max-width:78ch;color:var(--text)}
.ops-assistant-brief #brief-source{display:inline-block;padding:.45rem 0;color:#b4eddf;text-underline-offset:4px;font-size:.86rem}
.ops-assistant-brief ol li{grid-template-columns:7rem minmax(0,1fr) auto;align-items:center}
.ops-assistant-brief .brief-seen{min-width:7rem}
@media(max-width:740px){.ops-assistant-brief ol li{grid-template-columns:minmax(0,1fr) auto;gap:.2rem .6rem}.ops-assistant-brief ol li span{grid-column:1/-1;grid-row:2}.ops-assistant-brief .brief-prompts button{flex:1 1 9rem}}
@media(forced-colors:active){.ops-assistant-brief button[aria-pressed="true"]{outline:2px solid Highlight}}
@media(forced-colors:active){.ops-assistant-brief ul li{border-color:CanvasText}}


.ops-setup-shortcuts{margin:0 0 1.5rem;padding:1rem;border:1px solid #426270;background:#0b202b;border-radius:4px}.ops-setup-shortcuts h3{margin:0 0 .5rem;font-size:1.15rem}.ops-setup-shortcuts p{max-width:80ch;line-height:1.6;color:#b7ccd8;font-size:.9rem}.ops-setup-shortcuts nav{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.7rem}.ops-setup-shortcuts a{display:grid;gap:.45rem;align-content:start;min-height:44px;padding:.9rem;border:1px solid #3e6877;border-radius:4px;background:#102b38;color:#e3f2f5;text-decoration:none;overflow-wrap:anywhere}.ops-setup-shortcuts a strong{display:flex;justify-content:space-between;gap:.5rem;color:#a6eee2}.ops-setup-shortcuts a>span{font-size:.875rem;line-height:1.5;color:#c6d8e2}.ops-setup-shortcuts a:hover{background:#183e4c;border-color:#87e8dc}.ops-setup-shortcuts a:focus-visible{outline:3px solid #edc883;outline-offset:3px}@media(max-width:900px){.ops-setup-shortcuts nav{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:640px){.ops-setup-shortcuts nav{grid-template-columns:1fr}}
.ops-reference-coverage{border:1px solid var(--ops-line);border-left:3px solid var(--ops-amber);padding:.75rem;margin:.8rem 0;overflow-wrap:anywhere}.ops-reference-coverage .ops-reference-status{font-weight:700}.ops-reference-coverage p,.ops-reference-coverage li{line-height:1.6}
.ops-name-review{border:1px solid var(--ops-line);border-left:3px solid var(--ops-teal);padding:.75rem;margin:.8rem 0;overflow-wrap:anywhere}.ops-name-signal[data-level=review]{border-left:3px solid var(--ops-amber);padding-left:.6rem}.ops-name-signal-title{font-weight:700}.ops-name-review p,.ops-name-review li{line-height:1.6}
:is(.ops-retained-facts,.ops-address-investigation){margin:1rem;padding:1rem;border:1px solid var(--ops-line);background:#0d2630;border-radius:4px}:is(.ops-retained-facts,.ops-address-investigation) h4{margin:0 0 .4rem;font-size:1rem}:is(.ops-retained-facts,.ops-address-investigation) p,:is(.ops-retained-facts,.ops-address-investigation) li{font-size:.78rem;line-height:1.65;overflow-wrap:anywhere}:is(.ops-retained-facts,.ops-address-investigation) summary{padding:.5rem 0;cursor:pointer}:is(.ops-retained-facts,.ops-address-investigation) .ops-endpoint-facts{margin:.6rem 0}:is(.ops-retained-facts,.ops-address-investigation) h5{margin:.8rem 0 .4rem}
:root{--ops-line:#294653;--ops-canvas:#07151e;--ops-teal:#87e8dc;--ops-amber:#edc883;--ops-muted:#b2c8d3}
.room-home.panel{padding:0;border:0;background:transparent;box-shadow:none}.ops-desk{font-family:system-ui,sans-serif;color:#eaf4f7}.ops-heading{display:flex;justify-content:space-between;align-items:center;gap:1rem;padding:1.25rem 0 .6rem}.ops-heading h2{font-size:clamp(1.65rem,2.7vw,2.35rem);letter-spacing:-.055em;margin:.2rem 0}.ops-heading p{margin:.3rem 0;font-size:.9rem}.ops-desk .eyebrow{font-size:.7rem;letter-spacing:.13em;color:var(--ops-teal);font-weight:750}.ops-status{border:1px solid #54717d;padding:.45rem .7rem;font-size:.8rem;max-width:26rem}.ops-status[data-state="live"]{color:#a1eed7;border-color:#438778}.ops-status[data-state="attention"]{color:var(--ops-amber);border-color:#876f46}
.ops-capture-warning{border-left:3px solid var(--ops-amber);padding:.75rem 1rem;margin:.5rem 0 1rem;background:#26302d}.ops-capture-warning p{margin:0 0 .5rem}.ops-capture-warning a{color:#b4ecdf}
.ops-desk .support-apps{margin:.7rem 0;padding:.75rem 1rem;border-left:3px solid var(--ops-teal);background:#0b222c}.ops-desk .support-apps-copy{flex:1 1 12rem}.ops-desk .support-apps h3{font-size:1rem;margin:0}.ops-desk .support-apps-copy>p,.ops-desk .support-apps>.support-apps-note{display:none}.ops-desk .support-apps-feedback{margin:.35rem 0 0;font-size:.78rem}.ops-desk .support-apps details{margin:.1rem 0 0}.ops-desk .support-apps summary{min-height:32px;padding:.4rem 0}.ops-desk .support-apps-actions{gap:.5rem}.ops-desk .support-apps-actions button{font-size:.85rem;min-height:40px;padding:.5rem .7rem}.ops-desk #support-apps-copy{display:none}
.ops-desk .pc-live{margin:.6rem 0;padding:.7rem 1rem;border:1px solid var(--ops-line);border-radius:3px;background:#091b25}.ops-desk .pc-live-head h3{font-size:.95rem;margin:0}.ops-desk .pc-live-head .eyebrow,.ops-desk .pc-live-head>div>p:last-child{display:none}.ops-desk .pc-live-controls{font-size:.75rem}.ops-desk .pc-live-controls button{min-height:32px;padding:.25rem .5rem;font-size:.75rem}.ops-desk .pc-status{font-size:.7rem;padding:.2rem .4rem}.ops-resource-strip{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1rem;padding:.65rem 0 .1rem}.ops-resource-strip>div{display:flex;align-items:baseline;gap:.65rem;flex-wrap:wrap}.ops-resource-strip span{color:var(--ops-muted);font-size:.72rem}.ops-resource-strip meter{flex-basis:100%;width:100%;height:6px}.ops-resource-strip strong{font-size:1.1rem;font-variant-numeric:tabular-nums}.ops-desk #pc-freshness{font-size:.72rem;margin:.4rem 0}.ops-resource-detail>summary{font-size:.78rem;padding:.45rem 0;min-height:34px}.ops-resource-detail .pc-gauge{max-width:125px}.ops-resource-detail .pc-main-grid{margin-top:1rem}
.ops-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr)) minmax(9rem,1.25fr);padding:1rem 0;gap:1.2rem}.ops-metrics>div{border-left:1px solid var(--ops-line);padding-left:1rem}.ops-metrics>div:first-child{border:0;padding:0}.ops-metrics span,.ops-metrics strong{display:block}.ops-metrics span{font-size:.73rem;color:var(--ops-muted)}.ops-metrics strong{font-size:1.6rem;letter-spacing:-.03em;font-variant-numeric:tabular-nums;margin-top:.2rem}.ops-metrics .ops-storage strong{font-size:.95rem;margin:.45rem 0}.ops-storage meter{width:100%;height:8px}
.ops-visual-grid{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(19rem,.85fr);border:1px solid var(--ops-line);background:var(--ops-canvas);border-radius:4px;overflow:hidden}.ops-atlas{min-width:0}.ops-desk .live-globe{padding:1rem;margin:0;border:0;border-radius:0;background:transparent}.ops-desk .live-globe h3{font-size:1.05rem;letter-spacing:-.02em;margin:.2rem 0}.ops-desk .live-globe-head .eyebrow,.ops-desk .live-globe-head>div>p:last-child{display:none}.ops-desk .live-globe-badge{font-size:.7rem;padding:.2rem .4rem}.ops-desk .live-monitor-controls{margin:.7rem 0 .1rem;gap:.4rem}.ops-desk .live-monitor-controls button{font-size:.75rem;min-height:34px;padding:.35rem .5rem}.ops-desk #live-background-start{display:none}.ops-desk #live-interface-name{font-size:.72rem}.ops-desk #live-background-status{font-size:.74rem;line-height:1.4}.ops-desk #live-coverage,.ops-desk #live-precision{font-size:.72rem;line-height:1.45;margin:.35rem 0}.ops-desk #live-anchor{display:inline;font-size:.75rem}.ops-desk .ops-setup-link{font-size:.75rem;margin-left:.7rem}.ops-desk #live-globe-updated{font-size:.68rem;margin:.35rem 0}.ops-desk .live-globe>details{font-size:.78rem;margin:.4rem 0 0}.ops-desk .live-globe>details>summary{font-size:.76rem;min-height:34px;padding:.4rem 0}
.ops-pulse{border-left:1px solid var(--ops-line);padding:1.2rem;min-width:0}.ops-pulse>header,.ops-endpoints>header{display:flex;align-items:center;justify-content:space-between;gap:1rem}.ops-pulse h3,.ops-endpoints h3{font-size:1.15rem;margin:.2rem 0}.ops-pulse h4{font-size:.85rem;margin:1.3rem 0 .7rem}.ops-pulse h4 span{font-weight:400;color:var(--ops-muted);font-size:.72rem;margin-left:.5rem}.ops-direction-totals{display:flex;gap:2.5rem;margin:1.5rem 0 .75rem}.ops-direction-totals span{display:block;font-size:.78rem;color:var(--ops-teal)}.ops-direction-totals>div+div span{color:#c7b0fc}.ops-direction-totals strong{display:block;font-variant-numeric:tabular-nums;font-size:1.55rem;margin-top:.2rem}.ops-plot{height:145px;min-width:0;border-bottom:1px solid #49616c;background:repeating-linear-gradient(to top,transparent 0,transparent 35px,#1c344040 36px)}.ops-plot svg{height:100%;width:100%;overflow:visible}.ops-axis{display:flex;justify-content:space-between;font-size:.68rem;color:#a7bfca;margin-top:.4rem}.ops-protocol{display:grid;grid-template-columns:5rem minmax(0,1fr) 4rem;align-items:center;gap:.6rem;font-size:.78rem;margin:.7rem 0}.ops-protocol>strong{text-align:right;font-variant-numeric:tabular-nums}.ops-protocol>div{height:7px;background:#213b47}.ops-protocol i{display:block;height:100%;background:var(--ops-teal)}.ops-note,.ops-desk .ops-note{font-size:.75rem;color:var(--ops-muted);line-height:1.5}.ops-empty{padding:1.2rem .7rem;color:#aec3cf;font-size:.85rem;line-height:1.6}.ops-coverage{margin-top:1rem;border-top:1px solid var(--ops-line);font-size:.76rem}.ops-coverage summary{min-height:36px;padding:.5rem 0}.ops-coverage p,.ops-coverage li{font-size:.75rem;line-height:1.6}
.ops-view-switcher{display:flex;justify-content:flex-end;gap:.25rem;margin:1rem 0 .6rem}.ops-view-switcher a{display:inline-flex;align-items:center;justify-content:center;min-height:38px;padding:.35rem .8rem;border:1px solid var(--ops-line);color:var(--ops-muted);font-size:.78rem;text-decoration:none}.ops-view-switcher a:hover,.ops-view-switcher a:focus-visible{color:#efffff;border-color:#62cfc3;background:#10333d}.ops-investigation{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(20rem,.8fr);grid-template-areas:"lens inspector" "endpoints inspector";align-items:start;gap:1rem;margin:0 0 1rem}.ops-lens{grid-area:lens;min-width:0;border:1px solid var(--ops-line);background:radial-gradient(circle at 50% 46%,#12303a 0,#0a1d27 38%,#07151e 74%);border-radius:4px;overflow:hidden}.ops-lens>header{display:flex;align-items:flex-start;justify-content:space-between;gap:1rem;padding:1rem 1rem .4rem}.ops-lens h3{font-size:1.2rem;margin:.2rem 0}.ops-lens>header p:last-child{font-size:.78rem;color:var(--ops-muted);margin:.25rem 0}.ops-lens-controls{display:flex;gap:.35rem;flex-wrap:wrap;padding:.35rem 1rem .65rem}.ops-lens-controls button{min-height:34px;padding:.3rem .65rem;font-size:.72rem;background:#0a202a;border-color:#31515e}.ops-lens-controls button[aria-pressed="true"]{background:#16434b;border-color:var(--ops-teal);color:#ecfffb}.ops-search-toolbar{padding:.25rem 1rem .65rem}.ops-search-toolbar label{display:grid;gap:.35rem;font-size:.78rem;color:var(--ops-muted)}.ops-desk .ops-search-toolbar input{width:100%;max-width:100%;min-width:0;min-height:44px;box-sizing:border-box;font-size:1rem!important}.ops-search-toolbar .ops-note{margin:.45rem 0 0}.ops-inspector-heading>button{margin:.4rem 0}.ops-lens-stage{min-height:430px;display:grid;place-items:center;padding:.35rem}.ops-lens-stage svg{width:100%;height:auto;max-height:520px;overflow:visible}.ops-lens-ring{fill:none;stroke:#305361;stroke-width:1;stroke-dasharray:5 8}.ops-lens-label-link{fill:none;stroke:#5f8190;stroke-width:1;opacity:.5}.ops-lens-link{fill:none;stroke:#5f8190;stroke-width:1.5;opacity:.75}.ops-lens-link[data-state="observed"]{stroke:#65ded1}.ops-lens-link[data-state="review"]{stroke:#edb34f;stroke-width:2.5}.ops-lens-link[data-state="unknown"]{stroke:#8ca7b3;stroke-dasharray:4 5}.ops-lens-link[data-state="unavailable"]{stroke:#65747b;stroke-dasharray:2 7}.ops-lens-node{cursor:pointer}.ops-lens-node:focus-visible circle{stroke:var(--ops-amber);stroke-width:5}.ops-lens-node circle{fill:#0c2731;stroke:#65ded1;stroke-width:2}.ops-lens-node[data-state="review"] circle{fill:#382d16;stroke:#edb34f;stroke-width:3}.ops-lens-node[data-state="unknown"] circle{stroke:#9eb3bd}.ops-lens-node[data-state="unavailable"] circle{stroke:#66767e;stroke-dasharray:3 3}.ops-lens-node[aria-pressed="true"] circle{stroke:#efffff;stroke-width:4}.ops-lens-node text{fill:#e7f2f5;font-size:12px;font-family:ui-monospace,monospace;pointer-events:auto}.ops-lens-node .ops-lens-name{fill:var(--ops-muted);font-size:10.5px}.ops-lens-center circle{fill:#123944;stroke:#87e8dc;stroke-width:3}.ops-lens-center text{fill:#efffff;font-weight:700;font-size:13px}.ops-lens-stage svg[data-layout="compact"] .ops-lens-center text{font-size:10.5px}.ops-lens-legend{display:flex;flex-wrap:wrap;gap:.8rem 1.1rem;padding:.7rem 1rem;border-top:1px solid var(--ops-line);font-size:.72rem;color:var(--ops-muted)}.ops-lens-legend span{display:flex;align-items:center;gap:.35rem}.ops-lens-legend i{width:.7rem;height:.7rem;border:2px solid #65ded1;border-radius:50%}.ops-lens-legend i[data-state="unknown"]{border-color:#9eb3bd}.ops-lens-legend i[data-state="review"]{border-color:#edb34f;background:#5a4318}.ops-lens-legend i[data-state="unavailable"]{border-color:#66767e}.ops-lens>#ops-lens-summary{padding:0 1rem .8rem;margin:.2rem 0}.ops-endpoints{grid-area:endpoints}.ops-inspector{grid-area:inspector;position:sticky;top:.5rem;max-height:calc(100vh - 1rem);overflow:auto}.ops-endpoints,.ops-inspector{min-width:0;border:1px solid var(--ops-line);background:#0a1c26;border-radius:4px}.ops-endpoints>header{padding:1rem;flex-wrap:wrap}.ops-endpoints label{font-size:.72rem;display:grid;gap:.3rem;color:var(--ops-muted)}.ops-endpoints input{font-size:.8rem;width:19rem;max-width:100%}.ops-endpoints>.ops-note{padding:0 1rem}.ops-endpoint-list{max-height:24rem;overflow:auto;padding:0 .5rem .5rem}.ops-endpoint{display:grid!important;grid-template-columns:minmax(0,1fr) auto;gap:.25rem .8rem;text-align:left;width:100%;padding:.8rem!important;border:0!important;border-bottom:1px solid var(--ops-line)!important;border-left:3px solid transparent!important;background:transparent!important;border-radius:0!important;color:#e7f2f5!important}.ops-endpoint:hover{background:#153340!important}.ops-endpoint[aria-pressed="true"]{border-left-color:var(--ops-teal)!important;background:#13323e!important}.ops-endpoint .ops-ip{font-family:ui-monospace,monospace;font-size:.85rem;overflow-wrap:anywhere}.ops-endpoint .ops-peer-meta{font-size:.73rem;color:var(--ops-muted);grid-column:1}.ops-endpoint .ops-peer-bytes{font-variant-numeric:tabular-nums;font-size:.85rem;grid-column:2;grid-row:1}.ops-endpoint .ops-peer-state{font-size:.7rem;color:#9de4d3;grid-column:2;grid-row:2;text-align:right}.ops-inspector-heading{padding:1rem 1rem .5rem}.ops-inspector h3{font-family:ui-monospace,monospace;font-size:1.2rem;margin:.3rem 0;overflow-wrap:anywhere}.ops-inspector-heading>p:last-child{font-size:.78rem}.ops-endpoint-facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.9rem;margin:.5rem 1rem 1rem}.ops-endpoint-facts>div{min-width:0}.ops-endpoint-facts dt{font-size:.7rem;color:var(--ops-muted);margin-bottom:.25rem}.ops-endpoint-facts dd{margin:0;font-size:.8rem;overflow-wrap:anywhere}.ops-observations{margin:.75rem 1rem;font-size:.78rem}.ops-observations h4{font-size:.8rem;margin:.7rem 0 .35rem}.ops-observations ul{padding-left:1.1rem;margin:.3rem 0}.ops-observations li{margin:.4rem 0;line-height:1.6;overflow-wrap:anywhere}.ops-finding{border-left:2px solid #ed9d83;padding-left:.6rem}.ops-defense{margin:1rem;padding-top:1rem;border-top:1px solid #476371}.ops-defense h4{font-size:1.1rem;margin:.35rem 0}.ops-defense p,.ops-defense li{font-size:.78rem;line-height:1.65}.ops-defense-actions{display:flex;gap:.5rem;flex-wrap:wrap}.ops-defense-actions button{font-size:.75rem!important}.ops-defense summary{font-size:.78rem;min-height:38px;padding:.5rem 0}.ops-defense #ops-defense-status{color:var(--ops-amber)}.ops-plan-detail{border:1px solid #947744;padding:.7rem;background:#2b2517;margin:.8rem 0}.ops-plan-detail h5{margin:.2rem 0;font-size:.9rem}.ops-plan-detail p{margin:.45rem 0}.ops-defense #ops-apply{background:#dfc18a;color:#1d211f;border-color:#dfc18a}.ops-defense #ops-release{margin:.5rem 0}.ops-analysis-recommendation{color:#b0e4e1}
.ops-desk button,.ops-desk input,.ops-location-setup button,.workspace-view .support-config button{font:inherit;min-height:40px;border:1px solid #597987;padding:.5rem .7rem;border-radius:3px;background:#142f3c;color:#eaf5f8}.ops-desk button{cursor:pointer}.ops-desk button:disabled{opacity:.5;cursor:default}.ops-desk :is(button,input,summary,a,[tabindex]):focus-visible{outline:3px solid var(--ops-amber);outline-offset:3px}.ops-desk [hidden]{display:none!important}.ops-history{border-top:1px solid #456171;margin:1.5rem 0}.ops-history>summary{font-size:1rem;padding:1rem 0;font-weight:650}.ops-history .hud-metrics{margin:1rem 0}.ops-history .room-globe-entry{display:none}.ops-range{font-size:.75rem;margin:.15rem 0}.ops-range>summary{min-height:30px;cursor:pointer;padding:.35rem 0}.ops-setup-head{padding:1rem 0}.ops-setup-head h2{font-size:1.8rem;margin:.3rem 0}.ops-location-setup{margin:1.5rem 0;padding:1rem;border:1px solid #426270}.ops-location-setup button{margin:.3rem .5rem .3rem 0}.ops-location-setup p{font-size:.85rem;max-width:85ch}.room-status{margin:.35rem 0}.room-status-headline{display:flex;max-width:none;align-items:center;gap:.7rem;padding:.35rem .6rem;border-radius:3px}.room-status-headline span,.room-status-headline strong{margin:0;font-size:.75rem}.room-status-details{margin:0}.room-status-details>summary{min-height:28px;padding:.25rem 0;font-size:.7rem}.room-notice{font-size:.72rem;margin:.2rem 0}.room-back{display:none}.ops-stored-events{margin:1rem 0}.ops-stored-events h2{font-size:1.2rem}
@media(max-width:1050px){.ops-visual-grid{grid-template-columns:1fr 1fr}.ops-investigation{grid-template-columns:1fr 1fr}.ops-resource-strip{grid-template-columns:repeat(2,minmax(0,1fr))}.ops-direction-totals{gap:1rem}.ops-heading{align-items:start;flex-wrap:wrap}}
@media(max-width:760px){.ops-visual-grid,.ops-investigation{grid-template-columns:1fr}.ops-investigation{grid-template-areas:"lens" "inspector" "endpoints"}.ops-inspector{position:static;max-height:none}.ops-lens-stage{min-height:330px}.ops-view-switcher{justify-content:stretch}.ops-view-switcher a{flex:1}.ops-pulse{border-left:0;border-top:1px solid var(--ops-line)}.ops-metrics{grid-template-columns:repeat(2,minmax(0,1fr));gap:.9rem}.ops-metrics .ops-storage{grid-column:1/-1;border:0;padding:0}.ops-endpoint-list{max-height:24rem}.ops-heading{padding-top:.6rem}.ops-desk .support-apps-main{gap:.5rem}.ops-desk .support-apps-actions{width:100%}.ops-desk #support-apps-start{flex:1}.ops-endpoints label,.ops-endpoints input{width:100%}.ops-desk .pc-live-head{gap:.6rem}.ops-resource-strip{gap:.6rem}.ops-metrics strong{font-size:1.4rem}}
@media(max-width:900px),(pointer:coarse){.ops-desk button,.ops-desk input,.ops-desk select,.ops-location-setup button,.ops-desk summary,.ops-range>summary,.room-status-details>summary,.ops-history>summary{min-height:44px!important;font-size:.875rem!important;line-height:1.45}.ops-desk #live-coverage,.ops-desk #live-precision,.ops-desk #live-globe-updated,.ops-desk #live-background-status,.ops-desk #live-interface-name,.ops-desk #pc-freshness,.ops-desk .pc-status,.ops-desk .live-globe-badge,.ops-desk .ops-note,.ops-desk .ops-coverage p,.ops-desk .ops-coverage li{font-size:.825rem;line-height:1.5}.ops-desk .ops-setup-link{display:inline-flex;align-items:center;min-height:44px;font-size:.875rem}.section-nav button{min-height:44px}.ops-defense-actions button{font-size:.875rem!important}}
@media(prefers-reduced-motion:reduce){.ops-desk *{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
@media(forced-colors:active){.ops-endpoint[aria-pressed="true"]{outline:2px solid Highlight}.ops-protocol i{background:Highlight}.ops-plot svg{forced-color-adjust:none}}
/* Expanded workspace: the live visuals own the first screen. */
.ops-heading{padding:.45rem 0 .3rem}.ops-heading h2{font-size:clamp(1.5rem,2vw,2.1rem);margin:0}.ops-heading .eyebrow{margin:0 0 .2rem}.ops-desk{font-family:inherit}.ops-desk .support-apps{padding:.55rem .85rem;margin:.5rem 0}.ops-desk .support-apps-feedback{max-width:100%;font-size:.75rem}.ops-primary-strip{display:grid;grid-template-columns:repeat(2,minmax(0,1.1fr)) repeat(2,minmax(0,.9fr)) minmax(0,1.2fr) minmax(0,1.3fr);gap:0;padding:.85rem 0 1rem}.ops-primary-strip>div{padding:0 1rem;border-left:1px solid var(--ops-line);min-width:0}.ops-primary-strip>div:first-child{padding-left:0;border:0}.ops-primary-strip>div>span{display:block;font-size:.75rem;color:var(--ops-muted)}.ops-primary-strip strong{display:block;margin:.3rem 0;font-size:clamp(1.3rem,1.8vw,1.85rem);font-variant-numeric:tabular-nums;letter-spacing:-.025em}.ops-primary-strip small{display:block;font-size:.71rem;line-height:1.5;color:var(--ops-muted);overflow-wrap:anywhere}.ops-primary-strip small span,.ops-resource-brief strong span{display:inline}.ops-resource-brief strong small{display:inline;font-weight:400}.ops-primary-strip .ops-speed>span{color:var(--ops-teal)}.ops-primary-strip .ops-speed-up>span{color:var(--ops-amber)}.ops-primary-strip .ops-storage strong{font-size:1.1rem}.ops-storage a{font-size:.72rem;color:var(--ops-teal)}.ops-storage[data-state="warning"] strong{color:var(--ops-amber)}.ops-storage[data-state="critical"] strong{color:#ffb9aa}.ops-unit-label{display:flex;align-items:center;gap:.4rem;font-size:.7rem;color:var(--ops-muted)}.ops-unit-label select{font:inherit;min-height:26px;padding:.1rem .25rem;max-width:7rem;background:#112b36;color:#e7f5f8;border:1px solid #3c606e;border-radius:3px}.ops-visual-grid{grid-template-columns:minmax(0,1fr);align-items:start;gap:1rem;border:0;background:none;overflow:visible}.ops-atlas{border:1px solid var(--ops-line);border-radius:5px;background:var(--ops-canvas)}.ops-desk .live-globe{padding:.9rem 1rem}.ops-desk .live-globe h3{font-size:1.1rem}.ops-desk .live-globe-head{gap:.5rem}.ops-desk .live-monitor-controls{margin:.4rem 0}.ops-desk #live-background-status{margin:.2rem 0}.ops-desk #live-coverage{grid-column:1/-1}.ops-desk #live-precision{max-width:90ch}.ops-analysis-grid{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:1rem;margin:1rem 0}.ops-analysis-grid .ops-pulse{border:1px solid var(--ops-line);border-radius:4px;background:#091b25;padding:1rem}.ops-desk .ops-speed-panel.pc-live{margin:0;padding:1rem}.ops-speed-panel .pc-network-rates{display:none}.ops-speed-panel .pc-network{min-width:0}.ops-speed-panel .pc-chart{margin-top:1rem}.ops-speed-footer{border-top:1px solid var(--ops-line);margin-top:.6rem;padding-top:.6rem;display:flex;gap:.7rem;align-items:center;flex-wrap:wrap}.ops-speed-footer .pc-caption{margin:0;flex:1;min-width:15rem}.ops-direction-totals{margin:.5rem 0}.ops-pulse .ops-plot{height:110px}.ops-pulse h4{margin:.6rem 0}.ops-pulse .ops-coverage{margin:.6rem 0}.ops-resource-detail{border:1px solid var(--ops-line);padding:0 .85rem;background:#081923;margin:.7rem 0;border-radius:4px}.ops-resource-detail>summary{font-size:.86rem;min-height:44px;padding:.65rem 0;cursor:pointer}.ops-resource-detail .pc-live{border:0;margin:0;padding:.5rem 0 1rem}.ops-resource-detail .pc-main-grid{grid-template-columns:1fr}.ops-resource-detail .pc-resources{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr) minmax(0,1fr);gap:.6rem 1rem;border:0;padding:0}.ops-resource-detail .pc-resources>h4{grid-column:1/-1}.ops-resource-detail .pc-gauges{margin:0;grid-row:2/5;max-width:260px;width:100%}.ops-resource-detail .pc-gauge{max-width:120px}.ops-resource-detail .pc-machine{grid-column:2;grid-row:2/4;border:0;padding:0;align-content:center}.ops-resource-detail .pc-resource-total{grid-column:1/-1;grid-row:5}.ops-resource-detail .pc-cpu-trend-head{grid-column:3;grid-row:2;margin:0}.ops-resource-detail .pc-chart-compact{grid-column:3;grid-row:3/5}.ops-desk #ops-live-controls{display:flex}.ops-desk :is(button,a,input,select,summary):focus-visible{outline:3px solid #86e8df;outline-offset:3px}.ops-analysis-grid .pc-caption{font-size:.76rem}.ops-analysis-grid .pc-network-rates strong{font-size:1.4rem}
@media(min-width:1700px){.ops-investigation{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr)}}
@media(max-width:1150px){.ops-primary-strip{grid-template-columns:repeat(3,minmax(0,1fr));gap:.8rem 0}.ops-primary-strip>div:nth-child(4){border-left:0;padding-left:0}.ops-visual-grid{grid-template-columns:1fr}.ops-analysis-grid{grid-template-columns:1fr 1fr}}
@media(max-width:760px){.ops-analysis-grid{grid-template-columns:1fr}.ops-heading{align-items:flex-start;flex-wrap:wrap}.ops-heading h2{font-size:1.6rem}.ops-primary-strip>div{padding:0 .65rem}.ops-primary-strip strong{font-size:1.4rem}.ops-primary-strip>div>span{font-size:.71rem}.ops-resource-detail .pc-resources{display:block}.ops-resource-detail .pc-gauges{margin:1rem auto}.ops-resource-detail .pc-cpu-trend-head{margin-top:1rem}.ops-speed-footer .pc-caption{min-width:0;flex-basis:100%}.ops-desk .ops-speed-panel.pc-live{padding:.8rem}.ops-desk .ops-storage strong{font-size:.95rem}}
@media(max-width:480px){.ops-primary-strip{grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem 0}.ops-primary-strip>div:nth-child(odd){padding-left:0;border-left:0}.ops-primary-strip>div:nth-child(even){padding-left:.65rem;border-left:1px solid var(--ops-line)}.ops-desk .live-globe{padding:.75rem}.ops-heading h2{font-size:1.5rem}.ops-desk .support-apps{padding:.5rem .65rem}.ops-primary-strip small{font-size:.7rem}}

@media(max-width:760px){.ops-primary-strip>div>span,.ops-primary-strip small,.ops-unit-label,.ops-storage a{font-size:.825rem;line-height:1.55}.ops-primary-strip>div{overflow-wrap:anywhere}.ops-primary-strip .ops-storage strong{font-size:1.05rem}.ops-primary-strip .ops-storage small{margin:.2rem 0}.ops-unit-label{flex-wrap:wrap}.ops-primary-strip small span{font-size:inherit}.ops-desk #ops-storage-alert{font-size:.825rem;line-height:1.55}.ops-primary-strip strong small{font-size:.825rem}}

/* Monitoring owns the controls and detailed rows, not another map. */

.ops-desk .live-globe-readout summary{color:#b6cadf}
.ops-desk .live-globe-readout[open]{padding-bottom:.6rem}
.ops-desk .live-globe-readout .live-globe-note{max-width:95ch}
'''

OPERATIONS_JS = r'''
(() => {
  const el=id=>document.getElementById(id);if(typeof localHudLaunch==='undefined'||!el('operations-title'))return;
  const workspace=el('workspace-live'),view={payload:null,selected:null,selectionGeneration:0,analysisRequest:null,discovery:null,pending:false,timer:null,refreshGeneration:0,paused:false,filter:'all',failed:false,defense:null,defensePending:false,defenseTimer:null,plan:null,query:'',facts:null,factsSubject:null,factsGeneration:null,factsSerial:0,factsController:null,factsPending:false,factsActive:false,factsTimer:null,factsWatch:null,factsChecked:0,factsError:''};
  const visible=()=>!document.hidden&&!workspace.hidden;
  const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v),text=(v,max=512)=>typeof v==='string'&&v.length<=max&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(v),count=v=>Number.isSafeInteger(v)&&v>=0,stamp=v=>typeof v==='string'&&v.length<=40&&/Z$/.test(v)&&Number.isFinite(Date.parse(v));
  const date=v=>stamp(v)?new Date(v).toISOString().replace('T',' ').replace(/\.\d+Z$/,' UTC').replace('Z',' UTC'):'Unavailable';
  const number=v=>count(v)?new Intl.NumberFormat().format(v):'—';
  function bytes(v){if(!count(v))return '—';const units=['B','KiB','MiB','GiB'];let n=v,i=0;while(n>=1024&&i<3){n/=1024;i++;}return (i?n.toFixed(n<10?1:0):String(n))+' '+units[i];}
  function node(tag,content='',cls=''){const n=document.createElement(tag);n.textContent=content;if(cls)n.className=cls;return n;}
''' + STORY_JS + r'''
  function checked(v){
    if(!object(v)||v.schema!=='megalodon-operations-v1'||!(v.recording_mode===undefined||['packet_metadata','connection_summaries'].includes(v.recording_mode))||!stamp(v.observed_at)||!object(v.capture)||!text(v.capture.state,32)||!(v.capture.failure_reason===undefined||v.capture.failure_reason===null||(v.capture.state==='failed'&&v.capture.failure_reason==='permission_required'))||!object(v.background)||!object(v.summary)||!['peers','active_connections','packets','bytes','sent_bytes','received_bytes','unattributed_bytes'].every(k=>count(v.summary[k]))||!Array.isArray(v.timeline)||v.timeline.length>120||!v.timeline.every(t=>object(t)&&stamp(t.at)&&['sent_bytes','received_bytes','unattributed_bytes','packets'].every(k=>count(t[k])))||!Array.isArray(v.protocols)||v.protocols.length>16||!v.protocols.every(p=>object(p)&&text(p.name,40)&&count(p.packets)&&count(p.bytes))||!Array.isArray(v.endpoints)||v.endpoints.length>64||!object(v.storage)||!text(v.storage.status,40)||!object(v.coverage)||!Array.isArray(v.coverage.notes)||v.coverage.notes.length>24||!v.coverage.notes.every(n=>text(n,1024)))throw Error('Invalid operations data');
    for(const e of v.endpoints)if(!object(e)||!text(e.ip,64)||!e.ip.length||!text(e.scope,40)||![4,6].includes(e.version)||typeof e.local!=='boolean'||e.location_role!==(e.local?'local_exit_anchor':'observed_network_endpoint')||!['connections','active_connections','packets','bytes','sent_bytes','received_bytes'].every(k=>count(e[k]))||!(e.local_connections===undefined||(count(e.local_connections)&&e.local_connections<=e.connections))||!stamp(e.first_seen)||!stamp(e.last_seen)||!Array.isArray(e.ports)||e.ports.length>64||!e.ports.every(p=>object(p)&&text(p.protocol,40)&&count(p.port)&&p.port<=65535&&(p.hint===null||text(p.hint,128)))||!Array.isArray(e.names)||e.names.length>32||!e.names.every(n=>object(n)&&text(n.name,253)&&text(n.source,128)&&stamp(n.observed_at))||!(e.services===undefined||(Array.isArray(e.services)&&e.services.length<=8&&e.services.every(s=>object(s)&&text(s.name,40)&&text(s.role,40)&&text(s.source,128)&&text(s.peer,64)&&stamp(s.observed_at))))||!(e.protocols===undefined||(Array.isArray(e.protocols)&&e.protocols.length<=16&&e.protocols.every(p=>text(p,40))))||!(e.measurement_sources===undefined||(Array.isArray(e.measurement_sources)&&e.measurement_sources.length<=8&&e.measurement_sources.every(s=>object(s)&&text(s.source,128)&&['reported_bytes','ip_bytes','payload_bytes','unknown'].includes(s.byte_basis))))||!Array.isArray(e.flags)||e.flags.length>32||!e.flags.every(f=>text(f,64))||!Array.isArray(e.findings)||e.findings.length>32||!e.findings.every(f=>object(f)&&text(f.signature,512)&&text(String(f.severity),32)&&stamp(f.observed_at)&&text(f.source,128))||!(e.location===null||(object(e.location)&&text(e.location.label,512)&&text(e.location.source,100))))throw Error('Invalid endpoint');
    return v;
  }
  function checkedDefense(v){if(!object(v)||v.schema!=='megalodon-defense-v1'||!text(v.token,128)||!/^[A-Za-z0-9_-]{32,128}$/.test(v.token)||!object(v.job)||!['idle','running','finished','failed'].includes(v.job.state)||!text(v.job.message,2048)||!Array.isArray(v.plans)||v.plans.length>64||!Array.isArray(v.recent)||v.recent.length>64||typeof v.audit_ready!=='boolean'||!Array.isArray(v.active)||v.active.length>64||!v.active.every(r=>object(r)&&text(r.ip,64)&&['applied','expiry_elapsed','needs_review'].includes(r.state)&&stamp(r.expires_at)&&typeof r.verified==='boolean')||!object(v.scope)||!(v.scope.nmap_target===null||text(v.scope.nmap_target,64))||!Array.isArray(v.scope.scan_folders)||v.scope.scan_folders.length>16||!v.scope.scan_folders.every(n=>text(n,128)))throw Error('Invalid response controls');return {...v,active:v.active.map(r=>r.state==='applied'&&r.verified!==true?{...r,state:'needs_review'}:r)};}
  async function body(response,limit){if(Number(response.headers.get('content-length'))>limit)throw Error('Response too large');if(response.body&&response.body.getReader){const reader=response.body.getReader(),parts=[];let size=0;try{while(true){const p=await reader.read();if(p.done)break;size+=p.value.byteLength;if(size>limit)throw Error('Response too large');parts.push(p.value);}}catch(error){await reader.cancel();throw error;}const joined=new Uint8Array(size);let offset=0;for(const p of parts){joined.set(p,offset);offset+=p.byteLength;}return JSON.parse(new TextDecoder().decode(joined));}const content=await response.text();if(new TextEncoder().encode(content).length>limit)throw Error('Response too large');return JSON.parse(content);}
  async function request(path,payload){const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),8000);try{const options={method:payload?'POST':'GET',credentials:'same-origin',cache:'no-store',headers:payload?{'Content-Type':'application/json','X-Megalodon-Defense-Token':view.defense.token}:{'X-Megalodon-Check':'1'},signal:controller.signal};if(payload)options.body=JSON.stringify(payload);const response=await fetch(path,options);if(!response.ok)throw Error(response.status===409?'Another response is already running.':'Local request unavailable.');return await body(response,262144);}finally{clearTimeout(timeout);}}
  const current=()=>view.payload&&!view.failed&&Date.now()-Date.parse(view.payload.observed_at)<=10000&&Date.now()-Date.parse(view.payload.observed_at)>=-5000;
  const sensorObservationCount=p=>new Set(p.endpoints.flatMap(e=>e.findings.map(f=>JSON.stringify([f.source,f.signature,f.observed_at])))).size;
  function sensorCoverage(){
    const panel=el('ops-sensor-coverage');if(!panel)return;
    const put=(key,value)=>{const field=el('ops-sensor-'+key);if(field.textContent!==value)field.textContent=value;};
    const p=view.payload,active=visible()&&!view.paused&&current();
    const s=active&&object(p.sensor_ingestion)?p.sensor_ingestion:null;
    const times=object(s?.last_admitted_at)?s.last_admitted_at:null;
    // Only the four fixed admission clocks can supply times. Never substitute a poll or event time.
    const instant=value=>{
      if(!stamp(value)||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(value))return null;
      const at=Date.parse(value);
      return new Date(at).toISOString().slice(0,19)===value.slice(0,19)&&at<=Date.parse(p.observed_at)+5000?at:null;
    };
    const now=Date.now();
    const old=at=>now-at>120000;
    const ages={recent:'Within 2 min',older:'Over 2 min',none:'No import',unknown:'Unknown'};
    const totals={recent:0,older:0,none:0,unknown:0};
    let latest=null,invalid=false;
    for(const key of ['suricata_flows','suricata_alerts','zeek_flows','zeek_samples']){
      const value=times?.[key],at=instant(value);
      if(at!==null)latest=Math.max(latest??at,at);
      else if(value!==null)invalid=true;
      const age=value===null?'none':at===null?'unknown':old(at)?'older':'recent';
      totals[age]++;
      const badge=el('ops-sensor-state-'+key);
      if(badge.dataset.age!==age)badge.dataset.age=age;
      put('state-'+key,ages[age]);
      put(key,value===null?'No import this session':at===null?'Unknown':
        (old(at)?'Over 2 min ago · ':'')+date(value));
    }
    for(const [age,total] of Object.entries(totals))put('total-'+age,String(total));
    const primary=s?.source==='suricata'&&s.source_detail==='file'?'suricata_flows':
      s?.source==='zeek'&&s.source_detail==='file'?'zeek_flows':
      s?.source==='zeek'&&s.source_detail==='sample'?'zeek_samples':null;
    const names={suricata_flows:'Suricata flows',zeek_flows:'Zeek connection log',zeek_samples:'Zeek samples'};
    const primaryTime=primary?instant(times?.[primary]):null;
    const states={waiting:'waiting',stopped:'stopped',stale:'stale',unavailable:'unavailable',connected:'input reported'};
    const label=(table,v)=>typeof v==='string'&&Object.hasOwn(table,v)?table[v]:'unknown';
    const flow=active&&p.recording_mode==='connection_summaries';
    put('mode',flow?'Connection summaries · '+(names[primary]||'source unknown')+' · '+label(states,s?.state):
      active&&p.recording_mode==='packet_metadata'?'Packet metadata mode · flow imports are separate from packet capture.':'Recording mode unknown');
    const intake=s?.suricata_intake;
    const alerts=label({checked:'checked',partial:'partial',stale:'stale',unavailable:'unavailable',not_checked:'not checked'},intake?.state);
    const checkedAt=instant(intake?.checked_at);
    const check=alerts==='checked'&&(checkedAt===null||old(checkedAt))?(checkedAt===null?'unknown':'stale'):alerts;
    put('alerts','Suricata alert intake · '+check+(checkedAt===null?'':' · last check '+date(intake.checked_at)));
    const counters=[s?.gaps,s?.sampling_gaps,s?.rejected,s?.backlog_bytes];
    const known=counters.every(count);
    put('limits',known?`This session · ${number(s.gaps)} input gaps · ${number(s.sampling_gaps)} sampling gaps · ${number(s.rejected)} rejected records · ${bytes(s.backlog_bytes)} largest current backlog`:'Session counters unknown');
    // Use the same reasons for the overview warning and its expanded explanation.
    const reasons=[];
    if(s){
      if(flow){
        if(!primary)reasons.push('Selected input unknown');
        else if(primaryTime===null)reasons.push('No confirmed import time for '+names[primary]);
        else if(old(primaryTime))reasons.push(names[primary]+' last imported over two minutes ago');
        if(s.state!=='connected')reasons.push('Input state: '+label(states,s.state));
        if(s.source_detail==='sample')reasons.push('Samples cover short intervals');
      }
      if(check!=='checked')reasons.push('Suricata alert check: '+check);
      if(invalid)reasons.push('Missing or invalid import time');
      if(!known)reasons.push('Session counters unknown');
      else{
        if(s.gaps||s.sampling_gaps)reasons.push('Session gaps recorded');
        if(s.rejected)reasons.push('Records rejected');
        if(s.backlog_bytes)reasons.push('Import backlog reported');
      }
    }
    const gaps=reasons.length>0;
    put('reason',gaps?reasons.join(' · '):s?'A successful check can return zero new records.':
      'No current intake evidence. Sensor health is unknown.');
    panel.dataset.gaps=String(gaps);
    const status=view.paused||!visible()?'Paused':view.failed?'Refresh failed':!p?'Waiting for a snapshot':
      !active?'Stale snapshot':!s?'No intake report':gaps?'Review gaps':latest===null?'No imports this session':
      old(latest)?'Last import over 2 min ago':'Recent import recorded';
    put('status',status);
    return status;
  }
  // One summary per category, independent of the five-entry change list.
  // Store only normalized statuses, fixed copy and bounded return counts.
  const sessionTopics={
    capture:{name:'Recording failures',target:'#support-capture-title',review:'Review capture settings →',levels:{running:0,failed:1}},
    findings:{name:'Sensor labels',target:'#ops-lens-title',review:'Inspect connection context →',levels:{none:0,present:1}},
    storage:{name:'Budget warnings',target:'#storage-history-title',review:'Review storage history →',levels:{below:0,near:1,limit:2}},
    coverage:{name:'Coverage warnings',target:'#ops-sensor-coverage',review:'Check sensor coverage →',levels:{recent:0,gaps:1}}
  };
  const sessionAreas=Object.keys(sessionTopics);
  let session=null;
  // A follow-up represents an area, never an individual event. Keep its
  // last trigger even if the warning leaves the window before review.
  const checkPrompts={
    capture:{failed:'Recording reports a failure. Some activity may be missing.',running:'Recording is running now. Earlier gaps may remain.',unknown:'Recording is not confirmed.'},
    findings:{present:'Labels are visible. Check the connections behind them.',none:'Labels left the window. That does not prove a fix.'},
    storage:{near:'Usage is at least 90% but below budget.',limit:'Usage is at or over budget. This is not a disk reading.',
      below:'Usage is now below 90%. The readings do not explain why.',unknown:'Budget usage is unknown, not zero.'},
    coverage:{gaps:'There may be gaps in coverage.',recent:'A recent import does not rule out earlier gaps.',unknown:'A recent import cannot be verified.'}
  };
  function paintChecks(){
    const pending=[];
    let total=0;
    for(const area of sessionAreas){
      const item=session?.areas[area],check=item?.check;
      const id='check-'+area,row=el(id),button=el(id+'-toggle');
      row.hidden=!check;
      const reviewed=!!check?.reviewed;
      row.dataset.reviewed=String(reviewed);
      button.setAttribute('aria-pressed',String(reviewed));
      briefSet(id+'-toggle',reviewed?'Reviewed · undo':'Mark reviewed');
      const name=sessionTopics[area].name;
      button.setAttribute('aria-label',button.textContent+' · '+name);
      if(!check){briefSet(id+'-note','');continue;}
      total++;
      if(!reviewed)pending.push(name);
      briefSet(id+'-note',check.reason+' at '+check.clock+' UTC. '+checkPrompts[area][item.key]);
    }
    const panel=el('brief-checks');
    panel.hidden=!total;
    if(!total)panel.open=false;
    el('check-count').dataset.pending=String(!!pending.length);
    briefSet('check-count',!total?'':pending.length?pending.length+' to review':'All reviewed · '+total);
    el('check-count').setAttribute('title',pending.join(', '));
  }
  function nextCheck(item,level,at){
    const prior=item?.level;
    const higher=level>0&&level>(prior??0);
    const lost=level===null&&prior>0;
    if(!higher&&!lost)return item?.check;
    let reason='Warning observed';
    if(lost)reason='Reading lost after a warning';
    else if(prior>0)reason='Budget reached';
    else if(prior===0&&item.raised)reason='Warning returned';
    else if(prior===null)reason='Warning after an unknown reading';
    return {reason,clock:new Date(at).toISOString().slice(11,19),reviewed:false};
  }
  for(const area of sessionAreas)el('check-'+area+'-toggle')?.addEventListener('click',()=>{
    if(!visible()||view.paused||brief.waiting||!current()){guidance();return;}
    const check=session?.areas[area]?.check;
    if(!check)return;
    check.reviewed=!check.reviewed;
    paintChecks();
  });
  // Read the same normalized categories as the session story. A slot is
  // one distinct observation, not elapsed time, alert volume, or risk.
  const trailAreas=['findings','coverage','storage'];
  const trailLength=12;
  function clearTrail(area){
    if(!trailAreas.includes(area))return;
    const strip=el('trail-'+area);
    strip.replaceChildren();
    strip.setAttribute('aria-label','No readings');
  }
  function addReading(area,level){
    if(!trailAreas.includes(area))return;
    const strip=el('trail-'+area);
    const bars=Array.from(strip.children);
    while(bars.length<trailLength)bars.push(node('i'));
    const next=level===null?'unknown':String(level);
    // Once full and steady there is no visible change to draw.
    if(bars.every(bar=>bar.dataset.level===next))return;
    const last=bars.shift();
    last.dataset.level=next;
    bars.push(last);
    strip.replaceChildren(...bars);
    const labels={0:'no flag',1:'review',2:'budget reached',unknown:'unknown'};
    const readings=bars.filter(b=>b.dataset.level).map(b=>labels[b.dataset.level]);
    strip.setAttribute('aria-label','Oldest to newest: '+readings.join(', '));
  }
  function guideStatus(checks,state,target){
    const panel=el('ops-guide'),paused=view.paused||!visible();
    const retry=!checks&&!paused&&(view.failed||(!brief.waiting&&view.payload));
    panel.dataset.update=paused?'paused':checks?'auto':retry?'retry':'waiting';
    let signal=paused?'Updates paused':retry?'Retrying automatically':'Connecting';
    const budget=target==='#storage-history-title';
    const attention=state==='capture'||state==='sensor'||budget||target==='#ops-sensor-coverage';
    const limit=budget&&checks?.storage.key==='limit';
    panel.dataset.priority=limit?'limit':attention?'review':'normal';
    el('guide-key').hidden=!checks;
    el('guide-evidence').hidden=!checks;
    let usage='',dialText='';
    const mark=el('guide-mark');
    const dial=budget&&checks&&checks.storage.key!=='unknown';
    mark.dataset.dial=String(!!dial);
    mark.style.backgroundImage=dial?
      'conic-gradient(var(--guide-accent) '+el('brief-meter').value+'%,#40515e 0)':'';
    if(checks){
      const p=view.payload,s=p.storage;
      const clock=new Date(p.observed_at).toISOString().slice(11,19);
      signal='Auto-updating · '+clock+' UTC';
      if(checks.storage.key==='unknown')usage='Not measured';
      else if(s.used_bytes>s.limit_bytes){usage='Over budget';dialText='100%+';}
      else if(s.used_bytes===s.limit_bytes){usage='100% used';dialText='100%';}
      else{
        const percent=Math.min(99,Math.floor(s.used_bytes*100/s.limit_bytes));
        dialText=(percent===0&&s.used_bytes>0?'<1':String(percent))+'%';
        usage=dialText+' used';
      }
    }
    const symbol=paused?'Ⅱ':!checks?(retry?'?':'…'):attention?'!':state==='waiting'?'…':'→';
    briefSet('guide-symbol',dial?dialText:symbol);
    briefSet('guide-signal',signal);
    briefSet('guide-usage',usage);
  }
  function hideSessionStory(){
    el('brief-session').hidden=true;
    briefSet('brief-pattern','');
    briefSet('session-review','');
    el('session-review').setAttribute('href','#ops-lens-title');
  }
  function clearSessionArea(area){
    clearTrail(area);
    el('session-'+area).hidden=true;
    briefSet('session-'+area+'-text','');
  }
  function clearSession(){
    session=null;
    if(!el('brief-session'))return;
    hideSessionStory();
    briefSet('brief-since','');
    paintChecks();
    sessionAreas.forEach(clearSessionArea);
  }
  function sessionChange(area,key,previous){
    if(area==='capture'){
      if(key==='unknown')return 'Capture is not reporting a running session.';
      if(key==='failed')return 'Recording reported a failure. Some activity may be missing.';
      return previous==='failed'?'Recording reports running again. Earlier gaps may remain.':'Recording now reports running.';
    }
    if(area==='findings')return key==='present'?'Labels are visible. They are not proof of harm.':
      'Labels left the window. That does not show the issue was resolved.';
    if(area==='coverage'){
      if(key==='unknown')return 'Recent intake cannot be verified.';
      if(key==='gaps')return 'Coverage needs review. Some activity may be missing.';
      return 'A recent import is visible. It does not prove continuous coverage.';
    }
    if(key==='unknown')return 'Budget usage is unknown. No comparison is possible.';
    if(previous==='unknown')return key==='limit'?'The new reading is at or over budget.':
      key==='near'?'The new reading is at least 90% but below budget.':'The new reading is below 90% of budget.';
    if(key==='limit')return 'Usage reached the evidence budget. This is not a disk reading.';
    if(key==='near')return previous==='limit'?'Usage is back under budget, but still at least 90%.':
      'Usage reached the 90% reminder threshold.';
    return 'Usage fell below 90% of the evidence budget.';
  }
  function sessionStory(area,item){
    const {key,previous,returns,sustained}=item;
    const times=returns===1?'once':returns===2?'twice':returns>=100?'at least 100 times':number(returns)+' times';
    const sentences=[];
    if(area==='storage'){
      if(key==='unknown')return 'The latest reading cannot tell us how much of the evidence budget is in use. An unreadable value is not zero.';
      if(previous==='unknown'){
        sentences.push('The budget reading is available again, but we cannot compare it across the gap.');
      }else if(item.hitLimit&&key!=='limit'){
        sentences.push('Usage reached the evidence budget earlier in this view.');
      }
      if(returns&&previous!=='unknown')sentences.push('The 90% warning returned '+times+'.');
      if(sustained)sentences.push('Every reading for at least 30 seconds showed usage of 90% or more.');
      if(key==='limit')sentences.push('Usage is now at or over the evidence budget. That does not mean the drive is full.');
      else if(key==='near'){
        sentences.push(sustained?'Usage is currently below the budget limit.':
          'Usage is at least 90% but below the budget limit.');
        sentences.push('Free disk space is a separate measurement.');
      }else sentences.push(previous==='unknown'?'Usage is now below 90%.':'Usage fell below 90%. The readings do not explain why.');
    }else if(area==='capture'){
      if(key==='unknown')return 'Recording is not confirmed. Saved records cannot fill in an unobserved interval.';
      if(returns&&previous!=='unknown')sentences.push('Recording failures returned '+times+'.');
      if(key==='running')sentences.push('Recording is running now. Earlier gaps may remain.');
      else{
        sentences.push(sustained?'Every reading for at least 30 seconds reported a recording failure.':
          previous==='running'?'Recording was running before the latest failure.':'Recording reports a failure.');
        sentences.push('We cannot tell what activity went unrecorded.');
      }
    }else if(area==='findings'){
      if(returns)sentences.push('Sensor labels returned '+times+'.');
      if(key==='none')sentences.push('No labels are visible now. That does not establish that the issue was resolved.');
      else{
        if(sustained)sentences.push('Labels appeared in every reading for at least 30 seconds.');
        else if(!returns)sentences.push(previous==='none'?'Labels appeared after a period with none.':
          'This window shows labeled connections.');
        sentences.push('Labels alone cannot establish harm or identify who was responsible.');
      }
    }else{
      if(key==='unknown')return 'A recent import cannot be verified. A quiet window may simply reflect missing observations.';
      if(returns&&previous!=='unknown')sentences.push('Coverage warnings returned '+times+'.');
      if(key==='recent')sentences.push('A recent import is now visible. It does not prove continuous coverage.');
      else{
        sentences.push(sustained?'Every reading for at least 30 seconds raised a coverage concern.':
          previous==='recent'?'A recent import was visible before the coverage warning.':'The latest reading flags possible gaps in coverage.');
        sentences.push('We cannot tell how much activity was missed, if any.');
      }
    }
    return sentences.join(' ');
  }
  function showSessionStory(){
    // A changed area may already have recovered. Prefer a current concern
    // (including one present at baseline), then the latest actual transition.
    const areas=session.areas;
    const changed=sessionAreas.filter(area=>areas[area].text);
    const latest=changed.reduce((a,b)=>areas[b].changedAt>areas[a].changedAt?b:a);
    const active=sessionAreas.filter(name=>areas[name].level>0);
    const area=active[0]||changed.find(name=>areas[name].level===null)||latest;
    const {target,review}=sessionTopics[area];
    const link=el('session-review');
    let story=sessionStory(area,areas[area]);
    // One secondary concern at most, never an inference about cause.
    if(active[1]==='findings')story+=' Sensor labels also need review.';
    else if(active[1]==='storage')story+=areas.storage.key==='limit'?
      ' The evidence budget is also at its limit or higher.':' Evidence usage is also near its limit.';
    else if(active[1]==='coverage')story+=' Coverage also needs review.';
    briefSet('brief-pattern',story);
    briefSet('session-review',review);
    link.setAttribute('href',target);
  }
  function summarizeSession(at,states){
    const panel=el('brief-session');
    if(!panel)return;
    const p=view.payload,mode=p.recording_mode==='connection_summaries'?'summaries':'packets';
    const capture=mode==='packets'&&['failed','running'].includes(p.capture.state)?p.capture.state:'unknown';
    const keyFor=area=>area==='capture'?capture:states[area].key;
    if(brief.last?.at===at){
      // A redraw can age coverage before the next observation. Do not infer
      // order from a shared timestamp or discard unrelated return counts.
      if(!session||session.mode!==mode){clearSession();return;}
      let conflict=false;
      for(const area of sessionAreas){
        const item=session.areas[area];
        if(!item||item.key===keyFor(area))continue;
        delete session.areas[area];
        conflict=true;
        clearSessionArea(area);
      }
      if(conflict){paintChecks();hideSessionStory();}
      return;
    }
    if(!session||session.mode!==mode){
      clearSession();
      session={mode,areas:{}};
      briefSet('brief-since','Since '+date(new Date(at).toISOString()));
    }
    let changed=false,repaint=false;
    for(const area of sessionAreas){
      const key=keyFor(area);
      const topic=sessionTopics[area],item=session.areas[area];
      const level=Object.hasOwn(topic.levels,key)?topic.levels[key]:null;
      addReading(area,level);
      if(!item){
        repaint=true;
        session.areas[area]={check:nextCheck(null,level,at),key,level,raised:level>0,returns:0,copy:'',
          since:level>0?at:null,sustained:false,previous:null,changedAt:at,hitLimit:key==='limit'};
        continue;
      }
      // Record one persistence milestone, not a running timer. Changing
      // a count or moving between near and full does not restart the span.
      item.since=level>0?(item.since??at):null;
      const sustained=item.since!==null&&at-item.since>=30000;
      if(item.key===key&&item.sustained===sustained)continue;
      if(item.key!==key){
        item.check=nextCheck(item,level,at);
        repaint=true;
      }
      // Only a known warning -> lower state -> warning is a return.
      // An unreadable measurement breaks the chain, never clears a warning.
      if(level===null)item.raised=false;
      if(level>0){
        if(item.level===0&&item.raised)item.returns=Math.min(100,item.returns+1);
        item.raised=true;
      }
      if(item.key!==key){
        item.copy=sessionChange(area,key,item.key);
        item.previous=item.key;item.changedAt=at;
        if(level===null)item.hitLimit=false;
        if(key==='limit')item.hitLimit=true;
      }
      item.key=key;item.level=level;item.sustained=sustained;
      const times=item.returns===1?'once':item.returns===100?'100+ times':number(item.returns)+' times';
      const lines=[];
      if(item.returns)lines.push(topic.name+' returned '+times+'.');
      if(item.copy)lines.push(item.copy);
      if(sustained)lines.push(topic.name+' appeared in every reading for at least 30 seconds.');
      item.text=lines.join(' ');
      const row=el('session-'+area);
      row.hidden=false;
      row.dataset.trend=level===null?'unknown':level>0?'review':'lower';
      briefSet('session-'+area+'-text',item.text);
      changed=true;
    }
    if(repaint)paintChecks();
    if(!changed&&(!panel.hidden||!sessionAreas.some(area=>session.areas[area].text)))return;
    showSessionStory();
    panel.hidden=false;
  }
  // Only categories and fixed copy survive between refreshes. Never keep an
  // endpoint, alert signature, or model output in the view's change history.
  const brief={last:null,entries:[],pending:new Set(),announcedAt:-Infinity,waiting:false,question:null,answers:null};
  const briefSet=(id,value)=>{const field=el(id);if(field&&field.textContent!==value)field.textContent=value;};
  const briefQuestions=['why','proof','unknown'];
  function showBriefAnswer(){
    if(!el('brief-follow'))return;
    const q=brief.question,answers=brief.answers;
    el('brief-follow').hidden=!answers;
    for(const key of briefQuestions)el('brief-'+key).setAttribute('aria-pressed',String(q===key));
    el('brief-response').hidden=!answers||!q;
    briefSet('brief-answer',answers&&q?answers[q]:'');
    briefSet('brief-source',answers&&q?answers.label:'');
    el('brief-source').setAttribute('href',answers&&q?answers.target:'#ops-lens-title');
  }
  for(const key of briefQuestions)el('brief-'+key)?.addEventListener('click',()=>{
    if(!visible()||view.paused||brief.waiting||!current()){guidance();return;}
    if(!brief.answers)return;
    brief.question=brief.question===key?null:key;
    showBriefAnswer();
  });
  // A timestamped change is historical. Build the other two lines only
  // from the current checks. Seen markers never remove an active concern.
  function executiveBrief(checks,state,target,n){
    const panel=el('brief-executive');
    if(!panel)return;
    panel.hidden=!checks;
    const other=[];
    if(checks){
      const storage=checks.storage.key,coverage=checks.coverage.key;
      const budget=target==='#storage-history-title';
      const intake=target==='#ops-sensor-coverage'||target==='#integrations-title';
      if(n&&state!=='sensor')other.push(number(n)+(n===1?' sensor label':' sensor labels'));
      if(!budget&&checks.storage.attention){
        other.push(storage==='unknown'?'budget usage unavailable':
          storage==='limit'?'evidence budget reached':'evidence budget near its limit');
      }
      if(!intake&&checks.coverage.attention){
        other.push(coverage==='gaps'?'possible gaps in coverage':'recent sensor intake not verified');
      }
      if(!brief.entries.length)briefSet('brief-latest','No change in review status since the first reading.');
    }else{
      briefSet('brief-latest','');
      briefSet('brief-history-count','');
    }
    el('brief-other-row').hidden=!other.length;
    briefSet('brief-other',other.join(' · '));
    briefSet('brief-limit',checks?brief.answers.limit:'');
  }
  // Derive every answer from the same bounded snapshot as the lead. A topic
  // switch changes the visible answer, not the user's selected question.
  function explainBrief(checks,state,target,label,n){
    if(!checks)return;
    const p=view.payload,s=p.storage;
    let why,proof,unknown,limit;
    if(state==='capture'){
      why='Check recording first. Without a running capture, an empty view could mean no new records are arriving.';
      proof=p.capture.failure_reason==='permission_required'?'The capture report says permission is required.':'The latest capture report does not show a running session.';
      limit='What, if anything, went unrecorded.';
      unknown='The report cannot tell you what happened while recording was unavailable. Saved records describe earlier activity.';
    }else if(state==='sensor'){
      why='Start with the connections the sensor flagged. The labels give you something specific to check, not a verdict.';
      proof=number(n)+(n===1?' distinct label appears':' distinct labels appear')+' in this window. Matching source, label and time count once, even when both ends of a connection show it.';
      limit='Whether the labeled activity was harmful or is still happening.';
      unknown='A label alone cannot tell you whether the activity was harmful, who was responsible, or whether it is still happening.';
    }else if(target==='#storage-history-title'&&checks.storage.key==='unknown'){
      why='Check storage history before estimating how much room is left for evidence.';
      proof='The latest snapshot does not provide a usable reading for both usage and the configured limit.';
      limit='How much of the evidence budget is in use.';
      unknown='You cannot tell whether the evidence budget is nearly full. A missing reading is not zero or a disk-space measurement.';
    }else if(target==='#storage-history-title'){
      const left=Math.max(0,s.limit_bytes-s.used_bytes);
      why='The history budget is close to its limit or already there. Check how much past activity you can still review.';
      proof=bytes(s.used_bytes)+' is reported against a '+bytes(s.limit_bytes)+' budget. '+(left?bytes(left)+' remains in that budget.':'No room remains within that budget.')+' The reminder starts at 90%.';
      limit='How much space is free on the drive or how many days of history remain.';
      unknown='This budget is not a disk-space reading. It does not tell you whether records were removed or how many days of history remain.';
    }else if(target==='#ops-sensor-coverage'||target==='#integrations-title'){
      why='Check the source before interpreting a quiet window. Missing records can look just like a quiet network.';
      proof=checks.coverage.key==='gaps'?'The intake check flagged a gap or uncertainty. Inspect the last import times and session counters to see which checks need review.':
        checks.coverage.key==='recent'?'An import was recorded recently, but the current window has no observed activity.':'The report does not establish a recent import from the selected source.';
      limit='Whether any activity was missed, and how much.';
      unknown='You cannot tell from this view alone how much activity was missed, if any. A recent import would not prove continuous coverage.';
    }else if(state==='waiting'){
      why='Start by checking that new records are arriving before interpreting an empty view.';
      proof='Capture reports running, but this window returned no observed activity.';
      limit='Whether the window is quiet or observations are missing.';
      unknown='The current view cannot distinguish a quiet period from missing observations.';
    }else{
      why='No alert labels were returned. Reviewing the connections shows what was actually observed, without assuming the network is safe.';
      proof='The latest snapshot lists '+number(p.endpoints.length)+(p.endpoints.length===1?' endpoint':' endpoints')+' and no sensor alert labels in the returned window.';
      limit='Whether every connection was observed.';
      unknown='This snapshot cannot establish that every connection was observed or that earlier activity was harmless.';
    }
    brief.answers={why,proof,unknown,limit,target,label};showBriefAnswer();
  }
  function briefHistoryLabel(){
    const latest=brief.entries[0],unseen=brief.entries.filter(e=>!e.seen).length;
    const countLabel=unseen?unseen+' unseen':'All seen';
    briefSet('brief-history-count',countLabel);
    briefSet('brief-latest',latest.clock+' · '+latest.message);
  }
  function resetBrief(){
    brief.answers=null;brief.question=null;showBriefAnswer();
    brief.last=null;brief.entries=[];brief.pending.clear();brief.announcedAt=-Infinity;
    el('brief-history').hidden=true;el('brief-entries').replaceChildren();
    clearSession();
    briefSet('brief-latest','');briefSet('brief-announce','');
  }
  function recordBrief(at,states){
    // Compare only successive observations in the same view. Re-rendering
    // controls or getting the same cached snapshot is not a new observation.
    const previous=brief.last;
    if(previous&&(at<previous.at||at-previous.at>10000))resetBrief();
    summarizeSession(at,states);
    if(previous&&previous.at===at)return;
    const changes=[];
    if(brief.last){
      for(const [area,entry] of Object.entries(states)){
        const before=brief.last.keys[area];
        if(before===entry.key)continue;
        changes.push(entry);
        // A retreat from the limit is useful history, not a fresh escalation.
        if(entry.attention&&!(area==='storage'&&before==='limit'&&entry.key==='near'))brief.pending.add(area);
        else brief.pending.delete(area);
      }
    }
    brief.last={at,keys:Object.fromEntries(Object.entries(states).map(([k,v])=>[k,v.key]))};
    // Keep only category names. Recheck the latest state on a distinct fresh
    // snapshot, even when no category changed on this particular refresh.
    const now=Date.now(),due=brief.pending.size&&now-brief.announcedAt>=30000;
    if(!changes.length&&!due)return;
    const clock=new Date(at).toISOString().slice(11,19)+' UTC';
    if(due){
      const currentAlerts=Object.entries(states)
        .filter(([area,item])=>brief.pending.has(area)&&item.attention)
        .map(([,item])=>item.notice);
      brief.pending.clear();
      if(currentAlerts.length){
        briefSet('brief-announce',clock+' · '+currentAlerts.join(' '));
        brief.announcedAt=now;
      }
    }
    if(!changes.length)return;
    const message=changes.map(item=>item.change).join(' ');
    // Acknowledgement belongs to a single transition, not a sensor, a
    // category or the current assessment. Keep existing controls in place.
    const row=node('li'),toggle=node('button','Mark seen','brief-seen');
    const entry={clock,message,row,seen:false};
    toggle.type='button';
    function paint(){
      toggle.setAttribute('aria-pressed',String(entry.seen));
      toggle.textContent=entry.seen?'Seen · undo':'Mark seen';
      toggle.setAttribute('aria-label',toggle.textContent+' · '+clock+' · '+message);
    }
    toggle.addEventListener('click',()=>{
      if(!visible()||view.paused||brief.waiting||!current()){guidance();return;}
      if(!brief.entries.includes(entry))return;
      entry.seen=!entry.seen;paint();briefHistoryLabel();
    });
    paint();row.append(node('strong',clock),node('span',message),toggle);
    brief.entries.unshift(entry);
    const expired=brief.entries.length>5?brief.entries.pop():null;
    const list=el('brief-entries');
    if(list.prepend){
      if(expired?.row.contains(document.activeElement))el('brief-history-summary').focus();
      expired?.row.remove();list.prepend(row);
    }else list.replaceChildren(...brief.entries.map(item=>item.row));
    briefHistoryLabel();
    el('brief-history').hidden=false;
  }
  function assistantBrief(coverageStatus,observations){
    const list=el('ops-assistant-notices');if(!list||!el('ops-assistant-status'))return null;
    const p=view.payload,fields=['coverage','findings','storage'],meter=el('brief-meter');
    const at=Date.parse(p?.observed_at);
    const validTime=Number.isFinite(at)&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(p.observed_at)
      &&new Date(at).toISOString().slice(0,19)===p.observed_at.slice(0,19);
    if(view.paused||!visible()||!current()||!validTime||brief.waiting){
      list.hidden=true;meter.hidden=true;meter.value=0;
      for(const key of fields){briefSet('ops-assistant-'+key,'');briefSet('brief-'+key+'-value','');}
      resetBrief();
      briefSet('ops-assistant-status',view.paused||!visible()?'Current briefing paused. Saved observations remain separate.':
        view.failed?'Current observations unavailable. No current assessment can be made.':
        !p||brief.waiting?'Waiting for current local observations.':'Current observations expired or have an invalid time. Refresh before relying on them.');
      return null;
    }
    // The lead already shows capture status. Track explicit failures only;
    // an idle capture or a switch to summaries is not a recording failure.
    const storage=p.storage,summaryMode=p.recording_mode==='connection_summaries';
    const failed=!summaryMode&&p.capture.state==='failed';
    const permission=failed&&p.capture.failure_reason==='permission_required';
    const captureChange=permission?'Recording needs permission. New activity may be missing.':
      failed?'Capture reported a failure. New activity may be missing.':
      summaryMode?'The view now uses connection summaries.':
      p.capture.state==='running'?'Capture now reports running. Earlier gaps may remain.':
      'Capture is not reporting a running session.';
    const states={capture:{key:permission?'permission':failed?'failed':'other',
      attention:failed,change:captureChange,notice:captureChange}};
    const put=(area,key,value,copy,change,attention,notice=change)=>{
      states[area]={key,attention,change,notice};
      const tile=el('brief-'+area);
      tile.dataset.attention=String(attention);tile.dataset.tone=key;
      briefSet('brief-'+area+'-value',value);briefSet('ops-assistant-'+area,copy);
    };
    put('findings',observations?'present':'none',observations?number(observations)+(observations===1?' label':' labels'):'No labels',
      observations?'Review the connections behind these labels. They are not confirmed attacks.':'None returned in this window. This is not an all-clear.',
      observations?'Sensor labels appeared in this window.':'The window no longer shows sensor labels.',observations>0,'Sensor labels need review. They do not prove harm.');
    if(coverageStatus==='Review gaps')put('coverage','gaps','Possible gaps','The latest report shows gaps or uncertain coverage. Some activity may be missing.','Sensor coverage needs review.',true);
    else if(coverageStatus==='Recent import recorded')put('coverage','recent','Recent import','A recent import was recorded. It does not prove continuous coverage.','A recent sensor import is visible.',false);
    else put('coverage','unknown','Not verified','Recent sensor intake is not established. Check when records last arrived.','Recent sensor intake is no longer verified.',true,'Recent sensor intake is not verified.');
    const known=storage.status==='ready'&&count(storage.used_bytes)&&count(storage.limit_bytes)&&storage.limit_bytes>0;
    const ratio=known?storage.used_bytes/storage.limit_bytes:0;
    meter.hidden=!known;meter.value=Math.min(100,ratio*100);
    const usage=bytes(storage.used_bytes)+' of '+bytes(storage.limit_bytes);
    if(!known)put('storage','unknown','Not measured','Usage is unavailable. Check storage history before estimating capacity.','Evidence budget usage is unavailable.',true);
    else if(storage.used_bytes>=storage.limit_bytes)put('storage','limit','Budget reached',usage+'. Usage is at or over the budget. This does not establish a full disk.','Evidence usage reached the configured budget.',true,'The evidence budget has been reached. This does not mean the disk is full.');
    else if(ratio>=0.9)put('storage','near','Near the limit',usage+'. At least 90% of the evidence budget is in use.','Evidence usage is near the limit (90% or more).',true);
    else put('storage','below',usage,'Usage is below 90% of the evidence budget. This measures stored records, not free disk space.','Evidence usage is below 90% of the budget.',false);
    const issues=Object.values(states).filter(item=>item.attention).length;
    briefSet('ops-assistant-status',(issues?number(issues)+(issues===1?' area merits':' areas merit')+' review':'No additional review flags')+' · '+date(p.observed_at));
    list.hidden=false;
    // Read combined notices in the same order as the lead recommendation.
    const {capture,findings,storage:budget,coverage}=states;
    recordBrief(at,{capture,findings,storage:budget,coverage});
    return states;
  }
  // Share only fixed display labels from the validated HUD briefing. Help
  // pauses polling, so expire the observation even without another render.
  let matrixExpiry;
  function matrixObservation(checks,networkStatus,coverageStatus){
    const note=el('dm-observation');
    if(!note)return;
    if(workspace.hidden&&!document.hidden)return;
    clearTimeout(matrixExpiry);
    const show=(message,recording='Unknown',intake='Unknown')=>{
      briefSet('dm-recording',recording);
      briefSet('dm-intake',intake);
      briefSet('dm-observation',message);
    };
    if(document.hidden||view.paused)return show('HUD observations paused.');
    if(view.failed)return show('HUD refresh failed.');
    if(!view.payload||brief.waiting)return show('Waiting for a HUD observation.');
    const stamp=view.payload.observed_at;
    const age=Date.now()-Date.parse(stamp);
    if(!checks||!Number.isFinite(age)||age<0||age>=10000){
      return show('HUD observation stale or unavailable.');
    }
    show('Last HUD observation · '+date(stamp),networkStatus,coverageStatus||'Unknown');
    matrixExpiry=setTimeout(()=>show('HUD observation expired.'),10000-age);
  }
  function guidance(){
    const reading=view.payload;
    const status=view.paused?'Paused':!current()||!visible()||brief.waiting||reading?.capture.state!=='running'?'Retained':'Recent';
    currentStory(reading,status);
    previousStory(reading,'Retained');
    const coverageStatus=sensorCoverage();
    const panel=el('ops-guide');if(!panel)return;
    const p=view.payload,sensor=p?.recording_mode==='connection_summaries',observations=p?sensorObservationCount(p):0;
    const checks=assistantBrief(coverageStatus,observations);
    if(p&&el('ai-recent-count')){
      const n=observations===1?'1 sensor label':number(observations)+' sensor labels';
      briefSet('ai-recent-count',n+' in the last snapshot · '+date(p.observed_at));
    }
    let state='unavailable',title='Waiting for current observations',message='The next check runs automatically.',label='Review saved findings →',target='#room-findings-title';
    if(view.paused){title='Resume current observations';message='The view is paused. Retained evidence remains available; capture has its own controls.';label='Explore retained connections →';target='#ops-lens-title';}
    else if(!current()||brief.waiting||!visible()||(!checks&&el('ops-assistant-notices'))){
      if(view.failed)message='Current activity could not be checked. Retrying automatically.';
      else if(brief.waiting||!visible())message='Waiting for a fresh observation before resuming the briefing.';
      else if(p)message='This snapshot is no longer current. Waiting for a fresh reading.';
      else if(view.pending){title='Reading local observations';message='Checking the current local snapshot. Saved evidence remains available separately.';}
    }else if(!sensor&&p.capture.state!=='running'){
      state='capture';target='#support-capture-title';label='Review capture settings →';
      title=p.capture.state==='failed'&&p.capture.failure_reason==='permission_required'?'Review capture access':'Choose what to observe';
      message=p.capture.state==='failed'&&p.capture.failure_reason==='permission_required'?'Recording needs permission. Saved records are still available.':'Recording is not confirmed. Check the settings before relying on this view.';
    }else if(observations){state='sensor';title='Review sensor observations';message=`This window shows ${number(observations)} ${observations===1?'sensor label':'sensor labels'}. Labels are separate from saved Findings and do not prove harm.`;label='Review connections →';target='#ops-lens-title';}
    else if(p.summary.packets>0||p.summary.bytes>0||p.endpoints.some(e=>e.packets>0||e.connections>0)){
      state='observed';title=sensor?'Explore sensor summaries':'Explore observed connections';message=sensor?'No sensor labels in this window. Coverage may be incomplete.':'No sensor alert labels returned. This view may not cover all activity.';label='Explore connections →';target='#ops-lens-title';
    }else{state='waiting';title=sensor?'Waiting for sensor observations':'Waiting for observations';message=sensor?'This sensor-summary window has no observed metadata yet. Review sensor status or inspect saved evidence.':'Capture reports running, but this live window has no observed metadata yet. Review capture settings or inspect saved evidence.';label=sensor?'Review sensor status →':'Review capture settings →';target=sensor?'#integrations-title':'#support-capture-title';}
    // One lead recommendation; simultaneous issues stay visible below.
    if(checks&&state!=='capture'&&state!=='sensor'){
      if(checks.storage.key==='limit'||checks.storage.key==='near'){
        title=checks.storage.key==='limit'?'Your evidence budget has been reached':'Your evidence budget is nearly full';
        message=bytes(p.storage.used_bytes)+' used against a '+bytes(p.storage.limit_bytes)+' budget for records, not the whole drive.';
        label='Check storage →';target='#storage-history-title';
      }else if(checks.coverage.key==='gaps'||(sensor&&checks.coverage.key==='unknown'&&state!=='waiting')){
        title='Your network view may be incomplete';
        message='Check when records last arrived. Some activity may be missing.';
        label='Check sensor coverage →';target='#ops-sensor-coverage';
      }else if(checks.storage.key==='unknown'&&state!=='waiting'){
        title='Evidence usage is unavailable';
        message='Check the storage reading before estimating how much history fits. A missing value does not mean the budget is full.';
        label='Check storage →';target='#storage-history-title';
      }
    }
    explainBrief(checks,state,target,label,observations);
    executiveBrief(checks,state,target,observations);
    guideStatus(checks,state,target);
    panel.dataset.state=state;
    // Keep the same controls and announce nothing on routine polling.
    for(const [id,value]of [['ops-guide-title',title],['ops-guide-message',message],['ops-guide-next',label],['ops-guide-refresh',view.paused?'Resume view':'Refresh observations']])if(el(id).textContent!==value)el(id).textContent=value;
    if(typeof horizonDesk!=='undefined'&&horizonDesk){
      horizonDesk.guide({title,message,action:label,target,answers:checks?brief.answers:null},
        p?storyFrame(p):null,status);
    }
    const networkCard=el('defense-entry-network');
    const captureLabels={running:'Packet capture running',stopped:'Packet capture stopped',idle:'Packet capture idle',
      failed:'Packet capture unavailable',unconfigured:'Capture setup needed'};
    const networkStatus=view.paused?'View paused':!current()?(view.pending&&!p&&!view.failed?'Checking local telemetry':'Current status unavailable'):
      sensor?'Sensor summary view':p.capture.failure_reason==='permission_required'?'Capture needs permission':
        Object.hasOwn(captureLabels,p.capture.state)?captureLabels[p.capture.state]:'Capture state unknown';
    matrixObservation(checks,networkStatus,coverageStatus);
    if(networkCard&&networkCard.textContent!==networkStatus)networkCard.textContent=networkStatus;
    el('ops-guide-next').setAttribute('href',target);el('ops-guide-refresh').setAttribute('aria-disabled',String(view.pending));
  }
  const selected=()=>view.payload?.endpoints.find(e=>e.ip===view.selected)||null;
  const inspected=()=>{const observed=selected();return observed&&view.discovery?{...observed,source:view.discovery.source,interface:view.discovery.interface,mac:view.discovery.mac,services:observed.services||view.discovery.services}:observed||view.discovery;};
  function endpointState(e){if(e.discovery_only)return'unavailable';if(e.findings?.length)return'review';if(e.names?.length||e.services?.length||e.location||e.ports?.some(p=>p.hint))return'observed';return'unknown';}
  function identity(e){if(e.names?.length)return[e.names[0].name,e.names[0].source];if(e.services?.length)return[e.services[0].name+' service hint',e.services[0].source];if(e.location_role==='local_exit_anchor')return['Internet exit anchor','Shared routing geometry'];const hint=e.ports?.find(p=>p.hint);return hint?[hint.hint+' port hint','IANA-style registry hint; not an application identity']:['Identity not observed','Address and transport metadata only'];}
  function searchText(e){return [e.ip,e.scope,e.location?.label||'',e.location?.source||'',e.location_role==='local_exit_anchor'?'internet exit anchor':'',...(e.names||[]).flatMap(n=>[n.name,n.source]),...(e.services||[]).flatMap(s=>[s.name,s.role,s.peer,s.source]),...(e.protocols||[]),...(e.ports||[]).flatMap(p=>[p.protocol,String(p.port),p.hint||'']),...(e.findings||[]).flatMap(f=>[f.signature,String(f.severity),f.source])].join(' ').toLowerCase();}
  function filteredEndpoints(){if(!view.payload)return[];return view.payload.endpoints.filter(e=>searchText(e).includes(view.query)&&(view.filter==='all'||endpointState(e)===view.filter));}
  function setFilter(value){if(!['all','observed','review','unknown'].includes(value))return;view.filter=value;for(const key of ['all','observed','review','unknown'])el('ops-filter-'+key).setAttribute('aria-pressed',String(key===value));roster();lens();}
  function selectEndpoint(ip){if(view.selected!==ip)view.selectionGeneration++;view.selected=ip;view.discovery=null;view.plan=null;roster();lens();inspector();if(typeof revealTargetDisclosure==='function')revealTargetDisclosure(el('ops-inspector-title'));el('ops-inspector-title').focus();}
  function lens(){
    const target=el('ops-lens'),focused=document.activeElement?.dataset?.lensIp;if(!view.payload){target.replaceChildren(node('p','Connections appear when passive metadata is available.','ops-empty'));return;}
    const remote=view.payload.endpoints.filter(e=>!e.local),counts={observed:0,unknown:0,review:0,unavailable:0};for(const e of remote)counts[endpointState(e)]++;
    for(const key of Object.keys(counts))el('ops-lens-'+key).textContent=number(counts[key]);
    const width=target.clientWidth?Math.max(240,target.clientWidth-12):760,compact=width<600||(typeof window.matchMedia==='function'&&window.matchMedia('(pointer:coarse)').matches),limit=compact?6:24,candidates=filteredEndpoints().filter(e=>!e.local),rows=candidates.slice(0,limit),keep=candidates.find(e=>e.ip===(focused||view.selected));
    if(keep&&!rows.some(e=>e.ip===keep.ip))rows[rows.length-1]=keep;
    el('ops-lens-summary').textContent=`${rows.length} of ${remote.length} retained endpoints shown · ${rows.filter(e=>e.local_connections>0).length} shown with an observed local counterpart; unlinked nodes have no established device relationship · bounded passive metadata only · ${view.failed?'refresh unavailable':view.paused?'view paused':'view updating'}.${candidates.length>limit?' Use search or the full connection roster for remaining endpoints.':''}`;
    if(!rows.length){const message=view.query||view.filter!=='all'?'No retained endpoints match these filters.':'No external endpoint metadata is retained.';target.replaceChildren(node('p',message,'ops-empty'));target.setAttribute('aria-label',message);return;}
    const w=compact?width:760,h=compact?450:500,cx=w/2,cy=h/2,svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox',`0 0 ${w} ${h}`);svg.setAttribute('role','group');svg.setAttribute('aria-label','Retained endpoint evidence. Lines indicate observed local counterparts.');svg.dataset.layout=compact?'compact':'radial';
    for(const radius of [95,165,225]){const ring=document.createElementNS('http://www.w3.org/2000/svg',compact?'ellipse':'circle');ring.setAttribute('cx',String(cx));ring.setAttribute('cy',String(cy));if(compact){ring.setAttribute('rx',String(w*.4*radius/225));ring.setAttribute('ry',String(190*radius/225));}else ring.setAttribute('r',String(radius));ring.setAttribute('class','ops-lens-ring');svg.append(ring);}
    const slots=[[.25,70,28],[.75,70,28],[.15,225,282],[.85,225,282],[.25,380,430],[.75,380,430]];
    const positions=rows.map((e,index)=>{if(compact){const [part,y,labelY]=slots[index];return{e,x:w*part,y,labelX:part<.5?12:w-12,labelY,anchor:part<.5?'start':'end'};}const angle=-Math.PI/2+index/rows.length*Math.PI*2,radius=rows.length>14?(index%2?215:170):205;return{e,x:cx+Math.cos(angle)*radius,y:cy+Math.sin(angle)*radius};});
    if(!compact)for(const left of [true,false]){const side=positions.filter(p=>(p.x<cx)===left).sort((a,b)=>a.y-b.y);side.forEach((p,index)=>{p.labelX=left?150:610;p.labelY=35+index*430/Math.max(1,side.length-1);p.anchor=left?'end':'start';});}
    for(const {e,x,y} of positions){if(!(e.local_connections>0))continue;const path=document.createElementNS('http://www.w3.org/2000/svg','path'),state=endpointState(e),bend=x<cx?-36:36;path.setAttribute('d',`M ${cx} ${cy} Q ${cx+bend} ${y} ${x} ${y}`);path.setAttribute('class','ops-lens-link');path.dataset.state=state;svg.append(path);}
    const center=document.createElementNS('http://www.w3.org/2000/svg','g');center.setAttribute('class','ops-lens-center');const core=document.createElementNS('http://www.w3.org/2000/svg','circle');core.setAttribute('cx',String(cx));core.setAttribute('cy',String(cy));core.setAttribute('r',compact?'39':'43');const label=document.createElementNS('http://www.w3.org/2000/svg','text');label.setAttribute('x',String(cx));label.setAttribute('y',String(cy+4));label.setAttribute('text-anchor','middle');label.textContent='THIS DEVICE';center.append(core,label);svg.append(center);
    for(const {e,x,y,labelX,labelY,anchor} of positions){const state=endpointState(e),g=document.createElementNS('http://www.w3.org/2000/svg','g');g.setAttribute('class','ops-lens-node');g.dataset.state=state;g.dataset.ip=e.ip;g.dataset.lensIp=e.ip;g.setAttribute('aria-label',`${e.ip} · ${identity(e).join(' · ')} · ${state==='review'?'Needs review':state} · ${e.local_connections>0?'Local counterpart observed':'Local relationship not established'}`);g.setAttribute('aria-controls','ops-endpoint-detail');g.setAttribute('role','button');g.setAttribute('tabindex','0');g.setAttribute('aria-pressed',String(view.selected===e.ip));const c=document.createElementNS('http://www.w3.org/2000/svg','circle');c.setAttribute('cx',String(x));c.setAttribute('cy',String(y));c.setAttribute('r',compact?'23':view.selected===e.ip?'18':'14');const t=document.createElementNS('http://www.w3.org/2000/svg','text');t.setAttribute('x',String(labelX));t.setAttribute('y',String(labelY));t.setAttribute('text-anchor',anchor);const full=e.names?.[0]?.name||e.ip,max=compact?Math.max(8,Math.floor((w/2-24)/7.3)):20;const shorten=value=>value.length>max?value.slice(0,Math.ceil((max-1)/2))+'…'+value.slice(-Math.floor((max-1)/2)):value;t.textContent=shorten(e.ip);if(e.names?.length){const name=document.createElementNS('http://www.w3.org/2000/svg','tspan');name.setAttribute('x',String(labelX));name.setAttribute('dy','12');name.setAttribute('class','ops-lens-name');name.textContent=shorten(full);t.append(name);}const title=document.createElementNS('http://www.w3.org/2000/svg','title');title.textContent=full+' · '+e.ip;g.append(title);if(!compact){const leader=document.createElementNS('http://www.w3.org/2000/svg','path');leader.setAttribute('d',`M ${x} ${y} L ${labelX+(anchor==='end'?7:-7)} ${labelY-4}`);leader.setAttribute('class','ops-lens-label-link');svg.append(leader);}const choose=()=>selectEndpoint(e.ip);g.addEventListener('click',choose);g.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();choose();}});g.append(c,t);svg.append(g);}
    target.replaceChildren(svg);if(focused)Array.from(svg.children).find(n=>n.dataset?.lensIp===focused)?.focus({preventScroll:true});target.setAttribute('aria-label',`${rows.length} retained network endpoints. ${counts.observed} observed, ${counts.unknown} unknown, ${counts.review} with review findings, ${counts.unavailable} unavailable. Select an endpoint for evidence.`);
  }
  function timeline(p){const bin=p.recording_mode==='connection_summaries'?'five-second summary-update bin':'five-second bin';const target=el('ops-timeline');if(!p.timeline.length){el('ops-scale').textContent='Bytes per '+bin+' · no returned bins';const empty=p.recording_mode==='connection_summaries'?'No sensor flow-summary updates in the retained minute.':'No packet observations in the retained minute.';target.replaceChildren(node('p',empty,'ops-empty'));target.setAttribute('aria-label',empty);return;}const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 600 145');svg.setAttribute('preserveAspectRatio','none');svg.setAttribute('aria-hidden','true');const max=Math.max(1,...p.timeline.map(t=>Math.max(t.sent_bytes,t.received_bytes))),end=Date.parse(p.observed_at),start=end-60000;
    for(const t of p.timeline){const x=(Date.parse(t.at)-start)/60000*600;if(x<0||x>600)continue;for(const [key,color,offset]of [['received_bytes','#87e8dc',-2],['sent_bytes','#c7b0fc',2]]){if(t[key]===0)continue;const line=document.createElementNS('http://www.w3.org/2000/svg','line');line.setAttribute('x1',Math.max(1,Math.min(599,x+offset)));line.setAttribute('x2',Math.max(1,Math.min(599,x+offset)));line.setAttribute('y1','145');line.setAttribute('y2',145-t[key]/max*132);line.setAttribute('stroke',color);line.setAttribute('stroke-width','3');svg.append(line);}}el('ops-scale').textContent=`Scale: 0–${bytes(max)} per ${bin}`;target.replaceChildren(svg);target.setAttribute('aria-label',`${current()?'':'Retained, not current. '}${p.recording_mode==='connection_summaries'?'Past minute of sensor-reported flow-summary updates, not a wire rate.':'Past minute of captured bytes.'} Received ${bytes(p.summary.received_bytes)}; sent ${bytes(p.summary.sent_bytes)}. Scale maximum ${bytes(max)} per ${bin}; empty intervals are unobserved.`);}
  function render(){const p=view.payload,isCurrent=current(),isFlow=p?.recording_mode==='connection_summaries';if(el('ops-pulse-source'))el('ops-pulse-source').textContent=(isFlow?'SENSOR FLOW UPDATES / ':'CAPTURED EXCHANGE / ')+(isCurrent?'PAST MINUTE':'RETAINED MINUTE · NOT CURRENT');if(el('ops-protocol-basis'))el('ops-protocol-basis').textContent=isFlow?'sensor-reported packet counts':'observed packets';if(el('ops-packet-label'))el('ops-packet-label').textContent=isFlow?'sensor-reported packets':'observed packets';const permissionRequired=isCurrent&&p?.capture.state==='failed'&&p.capture.failure_reason==='permission_required';el('ops-capture-warning').hidden=!permissionRequired;el('ops-status').textContent=view.failed?'Telemetry unavailable · last view retained':!isCurrent?'Retained snapshot · live status unavailable':permissionRequired?'Capture permission required':p.capture.state==='running'?(isFlow?'Sensor flow summaries · bounded live view':'Capture running · bounded live view'):`Capture ${p.capture.state} · observations retained`;el('ops-status').dataset.state=isCurrent&&p.capture.state==='running'?'live':'attention';if(!p){controls();return;}for(const [id,key]of [['ops-peers','peers'],['ops-connections','active_connections'],['ops-packets','packets']])el(id).textContent=isCurrent?number(p.summary[key]):'—';el('ops-bytes').textContent=isCurrent?bytes(p.summary.bytes):'—';el('ops-findings').textContent=isCurrent?number(sensorObservationCount(p)):'—';el('ops-sent').textContent=bytes(p.summary.sent_bytes);el('ops-received').textContent=bytes(p.summary.received_bytes);el('ops-unattributed').textContent=`${bytes(p.summary.unattributed_bytes)} without a local direction · unattributed to this PC · retained metadata, not full interface totals.`;el('ops-observed').textContent=`Snapshot ${date(p.observed_at)} · retained ${p.coverage.window_seconds||60}-second window.${isFlow?' Source: sensor connection-summary updates. Bin heights report updates received; they are not packet-capture wire rates.':''}`;if(!el('ops-storage-value').dataset.managed)el('ops-storage-value').textContent=count(p.storage.used_bytes)&&count(p.storage.limit_bytes)?`${bytes(p.storage.used_bytes)} / ${bytes(p.storage.limit_bytes)}`:'Usage unavailable';if(!el('ops-storage-value').dataset.managed)el('ops-storage-meter').value=typeof p.storage.percent==='number'&&Number.isFinite(p.storage.percent)?Math.min(100,Math.max(0,p.storage.percent)):0;el('ops-coverage-notes').replaceChildren(...p.coverage.notes.map(n=>node('li',n)));timeline(p);
    const total=p.protocols.reduce((n,t)=>n+t.packets,0);el('ops-protocols').replaceChildren(...(p.protocols.length?p.protocols.map(t=>{const row=node('div','','ops-protocol'),bar=node('div'),fill=node('i');fill.style.width=(total?t.packets/total*100:0)+'%';bar.append(fill);row.append(node('span',t.name),bar,node('strong',number(t.packets)));return row;}):[node('p','No transport observations in this window.','ops-empty')]));lens();roster();inspector();}
  function roster(){if(!view.payload)return;const rows=filteredEndpoints(),focused=document.activeElement?.dataset?.rosterIp;el('ops-roster-status').textContent=`${rows.length} of ${view.payload.endpoints.length} retained addresses · ${current()?'select to inspect':'retained snapshot; actions need a fresh check'}`;el('ops-endpoint-list').replaceChildren(...(rows.length?rows.map(e=>{const button=node('button','','ops-endpoint');button.type='button';button.dataset.ip=e.ip;button.dataset.rosterIp=e.ip;button.dataset.state=endpointState(e);button.setAttribute('aria-pressed',String(view.selected===e.ip));button.setAttribute('aria-controls','ops-endpoint-detail');const best=identity(e);button.append(node('strong',e.ip,'ops-ip'),node('span',best[0]+' · '+best[1],'ops-peer-meta'),node('span',bytes(e.bytes),'ops-peer-bytes'),node('span',e.findings.length?`${e.findings.length} review findings`:e.active_connections?`${e.active_connections} recent`:'Retained','ops-peer-state'));button.addEventListener('click',()=>selectEndpoint(e.ip));return button;}):[node('p',view.query||view.filter!=='all'?'No retained endpoints match these filters.':'No endpoints retained. Start background tools to collect local packet metadata.','ops-empty')]));if(focused){const match=Array.from(el('ops-endpoint-list').children).find(n=>n.dataset?.ip===focused);match?.focus({preventScroll:true});}}
  function fact(list,label,value){const div=node('div');div.append(node('dt',label),node('dd',value));list.append(div);}
  function referencePanel(target,endpoint){
    const panel=node('section','','ops-reference-coverage'),value=view.payload?.reference_context,ids=['drop-v4','drop-v6','ipsum'];
    let state='unavailable',feeds=[];
    const checkedAt=value?.checked_at,age=Date.now()-Date.parse(checkedAt);
    if(current()&&object(value)&&value.schema==='megalodon-reference-context-v1'&&stamp(checkedAt)&&age>=-5000&&age<=10000&&['missing','unavailable','ready','partial','stale'].includes(value.state)&&Array.isArray(value.feeds)){
      const valid=value.feeds.length===3&&new Set(value.feeds.map(f=>f?.source)).size===3&&value.feeds.every(f=>object(f)&&ids.includes(f.source)&&['ready','stale'].includes(f.state)&&count(f.indicators)&&f.indicators>0&&f.indicators<=200000&&stamp(f.publisher_at)&&stamp(f.expires_at)&&Date.parse(f.expires_at)>Date.parse(f.publisher_at));
      const declared=value.feeds.filter(f=>f?.state==='ready').length;
      const consistent=value.state===(declared===3?'ready':declared?'partial':'stale')&&value.feeds.every(f=>object(f)&&stamp(f.expires_at)&&((f.state==='ready')===(Date.parse(f.expires_at)>Date.parse(checkedAt))));
      if(valid&&consistent&&['ready','partial','stale'].includes(value.state)){
        feeds=value.feeds.map(f=>({...f,state:f.state==='ready'&&Date.parse(f.expires_at)>Date.now()?'ready':'stale'}));
        const active=feeds.filter(f=>f.state==='ready').length;
        state=active===3?'ready':active?'partial':'stale';
      }else if(value.feeds.length===0&&['missing','unavailable'].includes(value.state))state=value.state;
    }
    const checkedSelection=Array.isArray(value?.checked_addresses)&&value.checked_addresses.length<=64&&new Set(value.checked_addresses).size===value.checked_addresses.length&&value.checked_addresses.every(a=>text(a,64))&&value.checked_addresses.includes(endpoint.ip);
    if(endpoint.discovery_only||!selected()||selected().ip!==endpoint.ip||(['ready','partial','stale'].includes(state)&&!checkedSelection)){state='unavailable';feeds=[];}
    panel.dataset.state=state;
    const labels={ready:'Current cached references',partial:'Partial reference coverage',stale:'References expired',missing:'References not loaded',unavailable:'Reference coverage unavailable'};
    panel.append(node('h4','Threat reference coverage'),node('p',labels[state],'ops-reference-status'));
    if(feeds.length){
      panel.append(node('p','Cache checked '+date(checkedAt)+'. Scope: retained endpoint selections.'));
      const list=node('ul');for(const feed of feeds)list.append(node('li',`${feed.source} · ${feed.state==='ready'?'current':'expired'} · ${number(feed.indicators)} indicators · publisher ${date(feed.publisher_at)} · expires ${date(feed.expires_at)}`));panel.append(list);
    }
    let shown=0;
    for(const match of (Array.isArray(endpoint.threat_context)?endpoint.threat_context:[]).slice(0,3)){
      const feed=feeds.find(f=>f.state==='ready'&&f.source===match?.source);
      if(!feed||!object(match)||match.ip!==endpoint.ip||!text(match.indicator,64)||match.publisher_at!==feed.publisher_at||match.expires_at!==feed.expires_at||match.status!=='context_match'||match.action_status!=='not_attempted')continue;
      panel.append(node('p',`${match.source} match · ${match.indicator}. Context only; no action authorized.`));shown++;
    }
    if(!shown)panel.append(node('p',state==='ready'?'No match in current cached references. This does not establish safety.':state==='partial'?'No match in the available references. Coverage is incomplete; safety is unknown.':state==='missing'?'No cache is loaded, so no reference comparison is available.':state==='stale'?'Expired references are excluded from matching. Safety is unknown.':'Reference matching could not be verified for this selection. Safety is unknown.'));
    panel.append(node('p','Matching uses local reference files only. No live reputation lookup is performed. Sensor findings are separate.'));
    target.append(panel);
  }
  function nameReview(target,endpoint){
    const rows=(Array.isArray(endpoint.name_review)?endpoint.name_review:[]).filter(r=>object(r)&&r.schema==='megalodon-name-review-v1'&&text(r.name,253)&&['review','note'].includes(r.level)&&r.action_status==='not_attempted'&&Array.isArray(r.signals)&&r.signals.length>0&&r.signals.length<=8&&r.signals.every(s=>object(s)&&text(s.id,40)&&text(s.detail,512))&&Array.isArray(r.context)&&r.context.length<=4&&r.context.every(c=>text(c,512))).slice(0,5);
    if(!rows.length)return;
    const panel=node('section','','ops-name-review');panel.append(node('h4','Hostname naming signals'));
    for(const r of rows){const item=node('div','','ops-name-signal');item.dataset.level=r.level;item.append(node('p',`${r.level==='review'?'Review':'Note'} · ${r.name}`,'ops-name-signal-title'));const list=node('ul');for(const s of r.signals)list.append(node('li',s.detail));item.append(list);for(const c of r.context)item.append(node('p',c));panel.append(item);}
    panel.append(node('p','Spelling checks run locally on observed names. No name is resolved, looked up or blocked.'));
    target.append(panel);
  }
  function tlsReview(target,endpoint){
    const rows=(Array.isArray(endpoint.tls)?endpoint.tls:[]).filter(r=>object(r)&&r.schema==='megalodon-tls-review-v1'&&['review','note'].includes(r.level)&&r.action_status==='not_attempted'&&(r.version===null||text(r.version,16))&&stamp(r.observed_at)&&text(r.source,128)&&Array.isArray(r.signals)&&r.signals.length>0&&r.signals.length<=4&&r.signals.every(s=>object(s)&&text(s.id,40)&&text(s.detail,256))&&Array.isArray(r.context)&&r.context.length<=4&&r.context.every(c=>text(c,256))).slice(0,2);
    if(!rows.length)return;
    const panel=node('section','','ops-name-review');panel.append(node('h4','TLS handshake signals'));
    for(const r of rows){const item=node('div','','ops-name-signal');item.dataset.level=r.level;item.append(node('p',`${r.level==='review'?'Review':'Note'} · ${r.version||'version not reported'} · ${date(r.observed_at)}`,'ops-name-signal-title'));const list=node('ul');for(const s of r.signals)list.append(node('li',s.detail));item.append(list);for(const c of r.context)item.append(node('p',c));panel.append(item);}
    panel.append(node('p','Checks use handshake metadata the sensor already reported. Nothing is decrypted, looked up or blocked.'));
    target.append(panel);
  }
  function inspector(){syncFactsSelection();const e=inspected();if(typeof CustomEvent==='function')document.dispatchEvent(new CustomEvent('megalodon:endpoint-selected',{detail:e?.ip||null}));el('ops-inspector-title').textContent=e?e.ip:view.selected?'Address left the retained window':'Select an address';el('ops-inspector-summary').textContent=e?`${e.scope} · IPv${e.version}${e.local?' · this PC interface':''}${e.discovery_only?' · discovery / routing context':!current()?' · retained observation':''}`:view.selected?'The address is no longer in the latest retained sample. Select a current peer to continue.':'Inspect an observed peer to see its traffic, names and sensor context.';const target=el('ops-endpoint-detail');target.replaceChildren();if(e){const anchor=e.location_role==='local_exit_anchor',best=identity(e),protocols=(e.protocols||[]).filter(p=>text(p,40)).slice(0,16),sources=(e.measurement_sources||[]).filter(s=>object(s)&&text(s.source,128)&&text(s.byte_basis,64)).slice(0,8),metadataKinds=[e.names?.length,e.services?.length,e.ports?.length,e.flags?.length,e.findings?.length,e.location,protocols.length,sources.length].filter(Boolean).length,facts=node('dl','','ops-endpoint-facts');for(const [label,value]of [['Best available identity',best[0]],['Identity basis',best[1]],['Evidence state',endpointState(e).replace('_',' ')],['Location role',anchor?'Internet exit anchor':'Observed network endpoint'],['Relationship to this device',e.local?'Local interface address':e.local_connections>0?`${number(e.local_connections)} retained connection${e.local_connections===1?'':'s'} with an observed local counterpart`:'Local relationship not established'],['Received by this IP',bytes(e.received_bytes)],['Sent by this IP',bytes(e.sent_bytes)],[view.payload?.recording_mode==='connection_summaries'?'Sensor-reported packets':'Packets',number(e.packets)],['Connections',number(e.connections)],['First observed',date(e.first_seen)],['Last observed',date(e.last_seen)],['Transport protocols',protocols.join(', ')||'Not recorded'],['Measurement provenance',sources.map(s=>`${s.source} · ${s.byte_basis}`).join(' · ')||'Source detail unavailable'],['Metadata coverage',`${metadataKinds} passive evidence categories present`],[anchor?'Internet exit anchor':'Approximate location',e.location?e.location.label:'Unmapped'],[anchor?'Anchor source':'Location source',e.location?e.location.source:'No local location result']])fact(facts,label,value);if(anchor)fact(facts,'Location meaning','Shared routing geometry only; not a location for this address.');if(e.source){fact(facts,'Discovery source',e.source||'Unavailable');fact(facts,'Interface',e.interface||'Unknown');fact(facts,'MAC address',e.mac||'Unavailable');}if(e.discovery_only)fact(facts,'Traffic coverage',view.payload?.recording_mode==='connection_summaries'?'No current observed exchange; discovery does not establish traffic visibility.':'No current packet observation; discovery does not establish traffic visibility.');target.append(facts);const observations=node('div','','ops-observations');observations.append(node('p','Identity is synthesized only from retained passive evidence. MEGALODON performs no live DNS, WHOIS, reputation, service probe, payload inspection, or credential collection.','ops-identity-boundary'),node('h4','Observed names'));const names=node('ul');for(const n of e.names)names.append(node('li',`${n.name} · ${n.source} · ${date(n.observed_at)}`));if(!e.names.length)names.append(node('li','No hostname was observed.'));observations.append(names);nameReview(observations,e);tlsReview(observations,e);observations.append(node('h4','Observed application protocols'));const services=node('ul');for(const service of (e.services||[]).filter(s=>object(s)&&text(s.name,40)&&text(s.role,40)&&text(s.source,128)&&text(s.peer,64)&&stamp(s.observed_at)).slice(0,8))services.append(node('li',`${service.name} · ${service.role} · peer ${service.peer} · ${service.source} · ${date(service.observed_at)}`));if(!services.children.length)services.append(node('li','No application protocol was identified for this device.'));observations.append(services,node('p','Protocols and hostnames describe observed exchanges. Specific installed or running apps require telemetry from that device; encryption may hide details.'));observations.append(node('h4','Transport, ports and TCP indicators'),node('p',e.ports.length?e.ports.map(p=>`${p.protocol} / ${p.port}${p.hint?' · '+p.hint+' hint':''}`).join(' · '):'No ports recorded.'),node('p',e.flags.length?e.flags.join(' · '):'No TCP indicators recorded.'),node('h4','Sensor findings'));if(!e.findings.length)observations.append(node('p','No sensor finding returned for this IP. Safety is unknown.'));else for(const f of e.findings)observations.append(node('p',`${f.severity} · ${f.signature} · ${f.source} · ${date(f.observed_at)}`,'ops-finding'));referencePanel(observations,e);target.append(observations);}renderDefense();}
  function controls(){guidance();const e=selected(),busy=view.defensePending||!view.defense||!view.defense.audit_ready||view.defense.job.state==='running'||!visible(),valid=!!e&&current()&&view.payload.capture.state==='running'&&e.active_connections>0;el('ops-analyze').disabled=busy||!valid;el('ops-plan').disabled=busy||!valid||e.local||e.scope!=='Public';el('ops-inventory').disabled=busy;el('ops-scan').disabled=busy;el('ops-refresh').disabled=view.pending;el('ops-facts-read').disabled=!view.selected||view.factsPending||!visible();const plan=view.plan,ready=plan&&e&&plan.ip===e.ip&&stamp(plan.expires_at)&&Date.parse(plan.expires_at)>Date.now();el('ops-apply').hidden=!plan;el('ops-apply').disabled=busy||!valid||!ready;el('ops-release').disabled=busy;}
  function contextFacts(context,title='Facts used for this review'){
    const panel=node('details');panel.append(node('summary',title));
    if(!Array.isArray(context.groups)||context.groups.length>24||!object(context.window)||!object(context.coverage)){panel.append(node('p','Facts unavailable; request a fresh review.'));return panel;}
    panel.append(node('p',`Selected hour: ${date(new Date(context.window.start*1000).toISOString())} – ${date(new Date(context.window.end*1000).toISOString())}. ${context.coverage.truncated?'Selection was truncated by the record, scan or context limit.':'Bounded selection.'} Complete traffic coverage and safety are unknown.`));
    const labels={protocol:'Transport',src_port:'Source ports',dst_port:'Destination ports',tcp_flags:'TCP flags',findings:'Detector findings'},reasons={not_collected:'not collected',not_qualified:'not qualified',not_applicable:'not applicable'};
    for(const [index,g] of context.groups.entries()){
      if(!object(g)||!text(g.source,64)||!count(g.record_count)||!['packet_records','flow_records'].includes(g.measurement))continue;
      panel.append(node('h5',`${g.source} · collection group ${index+1}`));const facts=node('dl','','ops-endpoint-facts');fact(facts,g.measurement==='packet_records'?'Packet records':'Flow records (updates, not unique connections)',number(g.record_count));
      if(count(g.first_observed_at)&&count(g.last_observed_at))fact(facts,'Observed interval',`${date(new Date(g.first_observed_at*1000).toISOString())} – ${date(new Date(g.last_observed_at*1000).toISOString())}`);
      for(const [key,label] of [['protocol_counts','Transport records'],['tcp_flag_counts','TCP flag records']])if(object(g[key]))fact(facts,label,Object.entries(g[key]).slice(0,24).map(([k,n])=>`${k}: ${n}`).join(' · ')||'None in these qualified records');
      for(const key of ['src_port','dst_port'])if(Array.isArray(g[key+'_counts']))fact(facts,labels[key],g[key+'_counts'].slice(0,24).map(p=>`${p.protocol}/${p.port}: ${p.count} records`).join(' · '));
      if(Array.isArray(g.findings))fact(facts,'Detector findings',g.findings.slice(0,72).map(f=>`${f.rule} (${f.ref})`).join(' · ')||(g.missing?.findings?'Coverage unavailable':'None linked to these qualified records; safety is unknown'));
      if(object(g.missing))for(const [key,values] of Object.entries(g.missing))if(labels[key]&&Array.isArray(values))fact(facts,labels[key]+' coverage',values.map(v=>reasons[v]||'unknown').join(' · '));
      panel.append(facts);
    }
    if(!context.groups.length)panel.append(node('p','No qualified retained observations in this hour.'));
    panel.append(node('p','Hour-to-hour comparison unavailable. Ports do not identify applications, and an address does not establish device identity.'));
    return panel;
  }
  function clearFacts(message='Select Read retained facts to inspect this address.'){
    clearTimeout(view.factsTimer);clearTimeout(view.factsWatch);view.factsController?.abort();view.factsController=null;
    view.factsSerial++;view.facts=null;view.factsPending=false;view.factsActive=false;view.factsError=message;
    el('ops-facts').hidden=true;el('ops-facts').replaceChildren();
  }
  function syncFactsSelection(){
    if(view.factsSubject!==view.selected||view.factsGeneration!==view.selectionGeneration){
      clearFacts(view.selected?'Select Read retained facts to inspect this address.':'Select an address to read its retained observations.');
      view.factsSubject=view.selected;view.factsGeneration=view.selectionGeneration;
    }
    renderFacts();
  }
  function factsValid(c){
    return object(c)&&c.schema==='megalodon-ai-context-v1'&&c.subject===view.selected&&text(c.snapshot_sha256,64)&&/^[a-f0-9]{64}$/.test(c.snapshot_sha256)&&count(c.as_of)&&c.as_of<=Date.now()/1000+5&&c.as_of>=Date.now()/1000-10&&object(c.window)&&count(c.window.start)&&count(c.window.end)&&c.window.start<c.window.end&&c.window.end-c.window.start<=3600&&c.window.end<=c.as_of&&Array.isArray(c.groups)&&c.groups.length<=24&&object(c.coverage)&&typeof c.coverage.truncated==='boolean'&&Array.isArray(c.coverage.missing)&&c.coverage.missing.length<=4&&c.coverage.missing.every(r=>['source_gap','incomplete_window','sensor_disagreement','no_qualified_records'].includes(r))&&Array.isArray(c.dependencies)&&c.dependencies.length<=24&&c.dependencies.every(d=>object(d)&&count(d.expires_at)&&d.expires_at*1000>Date.now())&&Array.isArray(c.reference_ids)&&c.reference_ids.length<=3&&c.reference_ids.every(r=>text(r,180))&&object(c.comparison)&&c.comparison.state==='unavailable'&&['not_requested','no_baseline','incomplete_hours','incompatible_sources','source_expired','truncated'].includes(c.comparison.reason);
  }
  function renderFacts(){
    const target=el('ops-facts'),c=view.facts;
    if(c&&(!visible()||!factsValid(c)||Date.now()-view.factsChecked>10000||Date.now()<view.factsChecked))clearFacts('Facts need a fresh read. A source expired or its last check is no longer current.');
    target.hidden=!view.facts;
    el('ops-facts-status').textContent=view.factsPending?'Reading retained observations…':view.facts?`Facts checked ${date(new Date(view.factsChecked).toISOString())}. No AI request was made.`:view.factsError||'Select an address to read its retained observations.';
  }
  async function readFacts(){
    syncFactsSelection();if(!view.selected||view.factsPending||!visible())return;
    const subject=view.selected,generation=view.selectionGeneration,serial=++view.factsSerial,controller=new AbortController();
    view.factsController=controller;view.factsPending=true;view.factsActive=true;clearTimeout(view.factsTimer);renderFacts();controls();
    const timeout=setTimeout(()=>controller.abort(),8000);
    try{
      const response=await fetch('/api/intelligence/context?device='+encodeURIComponent(subject),{method:'GET',credentials:'same-origin',cache:'no-store',headers:{'X-Megalodon-Check':'1'},signal:controller.signal});
      if(!response.ok)throw Error('Facts unavailable');const packet=await body(response,3072);
      if(serial!==view.factsSerial||subject!==view.selected||generation!==view.selectionGeneration||!visible())return;
      if(!factsValid(packet))throw Error('Invalid facts');view.facts=packet;view.factsChecked=Date.now();view.factsError='';
      const details=contextFacts(packet,'Source observations and coverage');details.open=true;
      const coverage={source_gap:'Some source records were unavailable or unqualified.',incomplete_window:'The selected hour does not certify complete traffic coverage.',sensor_disagreement:'Sensors disagree; their observations remain separate.',no_qualified_records:'No qualified observations were retained for this address.'};
      details.append(node('p','Coverage: '+packet.coverage.missing.map(r=>coverage[r]).join(' ')));
      for(const g of packet.groups)if(count(g.last_observed_at))details.append(node('p',`${g.source}: latest selected observation ${Math.max(0,Math.floor(Date.now()/1000-g.last_observed_at))} seconds before this check.`));
      const comparison={not_requested:'comparison was not requested',no_baseline:'no qualified baseline is available',incomplete_hours:'source coverage is incomplete or sensors disagree',incompatible_sources:'learned counts use a different measurement basis',source_expired:'baseline source evidence has expired',truncated:'the observation selection was truncated'};
      details.append(node('p','Comparison unavailable: '+comparison[packet.comparison.reason]+'.'),node('p',packet.reference_ids.length?'Local reference identities: '+packet.reference_ids.join(' · ')+'. Membership is context, not proof of a threat.':'No local reference identity was selected.'));
      el('ops-facts').replaceChildren(details);
    }catch(_){if(serial===view.factsSerial){clearFacts('Retained facts unavailable. Retry the read; no AI or response action was requested.');renderFacts();controls();}}
    finally{
      clearTimeout(timeout);
      if(serial===view.factsSerial){view.factsController=null;view.factsPending=false;renderFacts();controls();
        if(view.factsActive&&visible())view.factsTimer=setTimeout(readFacts,5000);
        clearTimeout(view.factsWatch);if(view.factsActive&&visible())view.factsWatch=setTimeout(watchFacts,1000);}
    }
  }
  function watchFacts(){renderFacts();controls();if(view.factsActive&&visible())view.factsWatch=setTimeout(watchFacts,1000);}
  function renderDefense(){const focused=document.activeElement?.dataset?.defenseAction,focusedIp=document.activeElement?.dataset?.ip;const d=view.defense,e=selected();el('ops-analysis').hidden=true;el('ops-plan-detail').hidden=true;el('ops-release').hidden=true;el('ops-block-status').textContent='';if(d){el('ops-defense-scope').textContent=`Inventory: ${d.scope.nmap_target||'not configured'}. File scan: ${d.scope.scan_folders.join(', ')||'not configured'}.`;const result=d.job.result,analysisCurrent=(!result?.facts||Array.isArray(result.facts.dependencies)&&result.facts.dependencies.every(dep=>count(dep.expires_at)&&dep.expires_at*1000>Date.now()))&&view.analysisRequest&&view.analysisRequest.generation===view.selectionGeneration&&view.analysisRequest.id===d.job.request_id,unselected=!e&&d.audit_ready&&['idle','finished'].includes(d.job.state)&&!d.active.length,otherAnalysis=d.job.action==='analyze'&&d.job.state==='finished'&&(!analysisCurrent||result?.ip!==e?.ip);el('ops-defense-status').textContent=unselected?'Select an observed address for local AI analysis. Configured local workflows remain available below.':otherAnalysis?'Select Ask local AI to analyze this address. The previous explanation belongs to an earlier selection or request.':d.job.message||'Local response controls ready.';if(result&&analysisCurrent&&result.ip===e?.ip&&text(result.explanation,12000)){const panel=el('ops-analysis');panel.hidden=false;panel.replaceChildren(node('p',result.analysis_state==='unavailable'?'No AI explanation for this address; the status above says why. Showing retained facts.':result.analysis_state&&result.analysis_state!=='ready'?'AI explanation '+result.analysis_state.replaceAll('_',' ')+'. Showing retained facts.':'Local AI interpretation · advisory'),node('p',result.explanation),node('p',`Next review step: ${text(result.proposal,40)?result.proposal:'observe'}. Review the evidence before choosing a workflow.`,'ops-analysis-recommendation'));if(object(result.facts)&&result.facts.schema==='megalodon-ai-context-v1'&&result.facts.subject===e.ip&&result.facts.snapshot_sha256===result.snapshot_sha256){panel.append(contextFacts(result.facts));}if(['refresh_inventory','scan_files'].includes(result.proposal)){const workflow=node('button',result.proposal==='refresh_inventory'?'Run configured inventory workflow':'Run configured file-scan workflow');workflow.type='button';workflow.dataset.defenseAction=result.proposal;workflow.dataset.ip=result.ip;workflow.disabled=view.defensePending||d.job.state==='running'||!d.audit_ready;workflow.addEventListener('click',()=>{if(!workflow.disabled)action(result.proposal);});panel.append(workflow);}}
      if(result&&object(result.plan)&&result.plan.ip===e?.ip)view.plan=result.plan;else if(result&&text(result.id,128)&&result.ip===e?.ip&&stamp(result.expires_at))view.plan=result;
      if(view.plan&&view.plan.ip===e?.ip){const plan=view.plan,panel=el('ops-plan-detail');panel.hidden=false;panel.replaceChildren(node('h5','Containment preview · this PC only'),node('p',text(plan.effect,2048)?plan.effect:'Temporarily block communication with this IP.'),node('p',text(plan.impact,2048)?plan.impact:'Connections to services at this IP may be interrupted.'),node('p',`Duration: ${count(plan.duration_seconds)?plan.duration_seconds:300} seconds. Preview expires ${date(plan.expires_at)}.`));}
      const audit=d.recent.filter(r=>object(r));el('ops-defense-audit').replaceChildren(...(audit.length?audit.slice(-12).reverse().map(r=>node('li',[r.action,r.ip,r.state||r.status,r.message,r.timestamp||r.observed_at||r.at||r.finished_at].filter(v=>text(v,2048)).join(' · '))):[node('li','No local response actions recorded.')]));el('ops-active-blocks').replaceChildren(...d.active.filter(r=>r.ip!==e?.ip).map(r=>{const row=node('div'),button=node('button',`Release ${r.ip}`);button.type='button';button.dataset.defenseAction='release_containment';button.dataset.ip=r.ip;button.disabled=view.defensePending||d.job.state==='running'||!d.audit_ready;button.addEventListener('click',()=>{if(!button.disabled)action('release_containment',{ip:r.ip});});row.append(node('p',`${r.ip} · ${r.state==='needs_review'?'outcome needs review; use Release to verify absence':r.state==='expiry_elapsed'?'expiry elapsed; current absence not verified':'containment verified earlier; expiry '+date(r.expires_at)}`),button);return row;}));const blocked=d.active.find(r=>r.ip===e?.ip);if(blocked){el('ops-release').hidden=false;el('ops-release').textContent=blocked.state==='needs_review'?'Release / verify absence':blocked.state==='expiry_elapsed'?'Verify release / clear expired entry':'Release this IP';const note=node('p',blocked.state==='needs_review'?'Outcome needs review. Containment could not be confirmed; use Release to remove the managed entry and verify absence.':blocked.state==='expiry_elapsed'?'The five-minute expiry has elapsed. Kernel expiry is expected; current absence has not been reverified.':`Containment was verified ${date(blocked.verified_at)}. Automatic expiry is due ${date(blocked.expires_at)}.`);el('ops-block-status').textContent=note.textContent;}
    }controls();if(focused&&visible()){const candidates=[...el('ops-analysis').children,...el('ops-active-blocks').children.flatMap(n=>n.children)];const next=candidates.find(n=>n.dataset?.defenseAction===focused&&n.dataset?.ip===focusedIp);if(next&&!next.disabled)next.focus({preventScroll:true});}}
  function schedule(){clearTimeout(view.timer);if(visible()&&!view.paused)view.timer=setTimeout(refresh,2000);}
  async function refresh(){if(view.pending||!visible()||view.paused)return;const generation=view.refreshGeneration;clearTimeout(view.timer);view.pending=true;controls();try{const payload=checked(await request('/api/operations'));if(generation===view.refreshGeneration&&visible()){view.payload=payload;view.failed=false;brief.waiting=false;}}catch(_){if(generation===view.refreshGeneration&&visible())view.failed=true;}finally{view.pending=false;if(generation===view.refreshGeneration)render();else controls();schedule();}}
  function scheduleDefense(){clearTimeout(view.defenseTimer);if(visible())view.defenseTimer=setTimeout(readDefense,view.defense?.job.state==='running'?1500:5000);}
  async function readDefense(){if(view.defensePending||!visible())return;view.defensePending=true;controls();try{view.defense=checkedDefense(await request('/api/defense'));renderDefense();}catch(_){view.defense=null;view.plan=null;el('ops-analysis').hidden=true;el('ops-defense-status').textContent='Local response controls unavailable. Retrying the local service.';}finally{view.defensePending=false;controls();scheduleDefense();}}
  async function action(name,extra={}){if(view.defensePending||!view.defense||view.defense.job.state==='running'||!visible())return;const generation=view.selectionGeneration;if(name==='analyze')view.analysisRequest=null;view.defensePending=true;clearTimeout(view.defenseTimer);el('ops-defense-status').textContent='Submitting the selected local workflow…';controls();try{const response=await request('/api/defense',{action:name,...extra});if(response.schema==='megalodon-defense-v1')view.defense=checkedDefense({...response,token:response.token||view.defense.token});if(name==='analyze'&&text(response.job?.request_id,32)&&response.job.request_id.length===32)view.analysisRequest={id:response.job.request_id,generation};view.plan=name==='apply_containment'?null:view.plan;}catch(_){el('ops-defense-status').textContent='The action could not be confirmed. Checking its current state; no success is assumed.';}finally{view.defensePending=false;controls();readDefense();}}
  el('ops-facts-read').addEventListener('click',()=>{if(!el('ops-facts-read').disabled)readFacts();});
  for(const key of ['all','observed','review','unknown'])el('ops-filter-'+key).addEventListener('click',()=>setFilter(key));
  if(typeof ResizeObserver==='function')new ResizeObserver(()=>{if(view.payload&&visible())lens();}).observe(el('ops-lens'));
  for(const id of ['ops-back-to-connections','ops-roster-search'])el(id).addEventListener('click',()=>el('ops-search').focus());
  function togglePause(){view.paused=!view.paused;brief.waiting=true;view.refreshGeneration++;el('ops-pause').setAttribute('aria-pressed',String(view.paused));el('ops-pause').textContent=view.paused?'Resume view':'Pause view';lens();controls();if(view.paused)clearTimeout(view.timer);else refresh();}
  el('ops-pause').addEventListener('click',togglePause);
  el('ops-guide-refresh').addEventListener('click',()=>{if(!view.pending&&visible()){if(view.paused)togglePause();else refresh();}});
  el('ops-refresh').addEventListener('click',refresh);el('ops-search').addEventListener('input',()=>{view.query=el('ops-search').value.toLowerCase().trim();roster();lens();});el('ops-analyze').addEventListener('click',()=>{if(!el('ops-analyze').disabled)action('analyze',{ip:view.selected});});el('ops-plan').addEventListener('click',()=>{if(!el('ops-plan').disabled){view.plan=null;action('plan_containment',{ip:view.selected});}});el('ops-apply').addEventListener('click',async()=>{if(el('ops-apply').disabled||!view.plan||!window.MegalodonCaution)return;const plan=view.plan,generation=view.selectionGeneration,ip=view.selected;const valid=()=>visible()&&current()&&!view.defensePending&&view.defense?.audit_ready&&view.defense.job.state!=='running'&&view.selectionGeneration===generation&&view.selected===ip&&view.plan?.id===plan.id&&view.plan.ip===ip&&Date.parse(plan.expires_at)>Date.now()&&view.payload?.capture.state==='running'&&selected()?.active_connections>0&&selected()?.local===false&&selected()?.scope==='Public';const confirmed=await window.MegalodonCaution.open({owner:'operations',ip,planId:plan.id,expiresAt:plan.expires_at,effect:plan.effect,services:(selected()?.ports||[]).map(p=>`${p.protocol} port ${p.port}${p.hint?' · '+p.hint:''}`),unknowns:['Complete application dependencies and the person behind this address are unknown. VPNs and proxies may hide the original source.'],validate:valid});if(confirmed&&valid())action('apply_containment',{plan_id:plan.id});});el('ops-release').addEventListener('click',()=>{if(!el('ops-release').disabled)action('release_containment',{ip:view.selected});});el('ops-inventory').addEventListener('click',()=>{if(!el('ops-inventory').disabled)action('refresh_inventory');});el('ops-scan').addEventListener('click',()=>{if(!el('ops-scan').disabled)action('scan_files');});
  if(typeof window!=='undefined')window.MegalodonOperations=Object.freeze({selectEndpoint(ip,metadata=null){
    if(!text(ip,64)||!ip.length)return;
    if(view.selected!==ip)view.selectionGeneration++;view.selected=ip;view.plan=null;view.discovery=null;
    if(object(metadata)&&metadata.ip===ip){const names=Array.isArray(metadata.names)?metadata.names.filter(n=>object(n)&&text(n.name,253)&&text(n.source,128)&&stamp(n.observed_at)).slice(0,32):[];
      if(text(metadata.name,253)&&metadata.name&&metadata.name!==ip&&!['This PC','Gateway'].includes(metadata.name)&&!names.length&&stamp(metadata.last_seen))names.push({name:metadata.name,source:text(metadata.source,128)?metadata.source:'Discovery',observed_at:metadata.last_seen});
      view.discovery={ip,scope:text(metadata.scope,40)?metadata.scope:'Local network',version:ip.includes(':')?6:4,local:metadata.local===true,location_role:metadata.local===true?'local_exit_anchor':'observed_network_endpoint',discovery_only:!metadata.observed,services:Array.isArray(metadata.services)?metadata.services.slice(0,8):[],source:text(metadata.source,128)?metadata.source:'Unavailable',interface:text(metadata.interface,128)?metadata.interface:null,mac:text(metadata.mac,64)?metadata.mac:null,connections:count(metadata.active_connections)?metadata.active_connections:null,active_connections:0,packets:count(metadata.packets)?metadata.packets:null,bytes:null,sent_bytes:count(metadata.sent_bytes)?metadata.sent_bytes:null,received_bytes:count(metadata.received_bytes)?metadata.received_bytes:null,first_seen:stamp(metadata.first_seen)?metadata.first_seen:null,last_seen:stamp(metadata.last_seen)?metadata.last_seen:null,ports:Array.isArray(metadata.ports)?metadata.ports.filter(p=>object(p)&&text(p.protocol,40)&&count(p.port)&&p.port<=65535).slice(0,64):[],names,flags:[],findings:[],location:null};}
    roster();lens();inspector();if(typeof revealTargetDisclosure==='function')revealTargetDisclosure(el('ops-inspector-title'));el('ops-inspector-title').focus({preventScroll:true});if(el('ops-inspector-title').scrollIntoView)el('ops-inspector-title').scrollIntoView({block:'nearest',behavior:'auto'});
  }});
  function sync(){clearTimeout(view.timer);clearTimeout(view.defenseTimer);if(visible()){refresh();readDefense();}else{brief.waiting=true;view.refreshGeneration++;clearFacts('Read retained facts again after returning to this view.');renderFacts();controls();}}
  document.addEventListener('visibilitychange',sync);if(typeof MutationObserver!=='undefined')new MutationObserver(sync).observe(workspace,{attributes:true,attributeFilter:['hidden']});sync();
})();
'''
