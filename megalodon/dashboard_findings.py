"""Source-bound Findings workbench and shared human confirmation presentation.

Importing this module only composes local HTML/CSS/JavaScript. Evidence, model
review and response authority remain with the separately guarded APIs.
"""

from .dashboard_guardian import GUARDIAN_HTML, GUARDIAN_NOTICE_HTML
from .dashboard_host_checks import HOST_CHECKS_HTML
from .dashboard_ways_in import WAYS_IN_HTML
from .dashboard_intrusion import INTRUSION_CSS, INTRUSION_HTML, INTRUSION_JS
from .dashboard_operations import _take


FINDINGS_HTML = r'''
<section class="workspace-view" id="workspace-findings" role="tabpanel" aria-labelledby="workspace-tab-findings" hidden>
<div id="findings-workbench" data-findings-owned="true">
<header class="fw-heading"><div><h2 id="room-findings-title" tabindex="-1">Findings</h2></div><div class="fw-heading-links"><a href="#fw-overview-title" id="fw-explore">Explore activity ↓</a><a href="#knowledge-setup">AI preferences ↗</a></div></header>
<details class="fw-filter-panel" id="fw-filters"><summary><span id="fw-filter-summary">Past 24 hours · all sources</span><span>Refine view</span></summary><form id="fw-scope" class="fw-scope" aria-label="Findings scope">
<label>Time range<select id="fw-range"><option value="24">Past 24 hours</option><option value="1">Past hour</option><option value="168">Past 7 days</option><option value="custom">Custom range</option></select></label>
<label id="fw-start-label" hidden>From (local time)<input id="fw-start" type="datetime-local"></label><label id="fw-end-label" hidden>Until (local time)<input id="fw-end" type="datetime-local"></label>
<label>Source<select id="fw-source"><option value="all">All sources</option><option value="detector">Packet detector</option><option value="sensor">Sensor alert</option><option value="pattern">Pattern candidate</option></select></label>
<label>Severity<select id="fw-severity"><option value="all">All recorded labels</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="unknown">Unknown</option></select></label><button type="submit" id="fw-update">Update view</button>
</form></details>
<div class="fw-status-line"><div id="fw-status" class="fw-status" role="status" aria-live="polite">Reading retained findings…</div><details class="fw-scope-details"><summary>Range &amp; coverage</summary><p id="fw-window"></p><ul id="fw-coverage"></ul><p>Returned observations only. Unavailable sources and intervals remain unknown.</p></details></div>
<details id="fw-count-guide">
 <summary>Why can alerts outnumber blocks?</summary>
 <p id="fw-sensor-counts">Waiting for a current page.</p>
 <p>A repeat is another shown sensor alert with the same source label, title and known source address.
 Multiple retries can trigger the same rule. Matching labels alone cannot identify one incident or prove a login.</p>
 <p><strong>Zero blocks?</strong> Hundreds of alerts can come from observation alone. Look for a matching action receipt
 from the same monitor and time range. Check Range &amp; coverage for gaps.</p>
 <p>For example, 557 alerts and zero recorded blocks count two different things.
 A rule can match repeatedly in observe-only mode. A recommendation does not start an action.
 Check the expiry and current status before counting a past action as active.
 Alerts alone cannot establish compromise. Silence cannot establish safety.</p>
 <ul>
  <li><strong>Not attempted</strong> means no action was tried. <strong>Suppressed</strong> means it was withheld.</li>
  <li><strong>Planned</strong> means proposed. <strong>Applied</strong> records an action that may have expired.</li>
  <li><strong>Failed</strong> means the attempt failed. Without a receipt, the outcome is unknown.</li>
 </ul>
</details>

''' + GUARDIAN_HTML + HOST_CHECKS_HTML + WAYS_IN_HTML + INTRUSION_HTML + r'''
<section id="fw-desk" aria-labelledby="fw-desk-title">
 <header><h3 id="fw-desk-title">Incident investigation</h3><span id="fw-desk-state">Choose a finding</span></header>
 <nav aria-label="Investigation views">
  <button type="button" id="fw-desk-evidence" aria-controls="fw-evidence-context" disabled>Evidence review</button>
  <button type="button" id="fw-desk-time" aria-controls="fw-investigation" disabled>Timeline</button>
  <a href="#ops-sensor-coverage">Sensor coverage ↗</a>
  <button type="button" id="fw-desk-sim" aria-controls="ids-impact">Simulator · synthetic</button>
 </nav>
<details id="fw-file">
 <summary>Incident case file · <span id="fw-file-count">0 of 12</span></summary>
 <p>Group saved observations for review. A shared case does not establish a connection.
 References are snapshots. Reopened files are unverified and cannot change recorded assessments.</p>
 <button type="button" id="fw-file-add" disabled>Add selected finding</button>
 <ol id="fw-file-list" aria-label="Saved references in observation order"></ol>
 <label>Operator conclusion <select id="fw-file-choice" disabled>
 <option value="unresolved">Unresolved</option><option value="expected">Expected activity</option>
 <option value="investigate">Investigate further</option><option value="insufficient">Insufficient evidence</option>
 </select></label>
 <button type="button" id="fw-file-save" disabled>Download case JSON</button>
 <button type="button" id="fw-file-report" disabled>Download printable report</button>
 <p>Open the HTML report to print or save as PDF. Use JSON to reopen the case.
 Only downloads persist after reload. Keep both private. They include reference IDs, UTC times,
 recorded severity, assessment and your conclusion.</p>
 <details><summary>Reopen a downloaded case</summary>
 <label>Paste the original case JSON into an empty case
 <textarea id="fw-file-json" rows="3" maxlength="8192" autocomplete="off" spellcheck="false"></textarea></label>
 <button type="button" id="fw-file-load">Reopen locally</button></details>
 <p role="status" id="fw-file-status"></p>
</details>
</section>
<section id="fw-brief" aria-label="Findings on this page" hidden>
  <div class="fw-brief-copy">
    <div role="status" aria-atomic="true">
      <strong id="fw-priority"></strong>
      <p id="fw-priority-reason"></p>
    </div>
    <button type="button" id="fw-open-priority" aria-controls="fw-case-title" hidden>Review finding →</button>
  </div>
  <div class="fw-breakdown">
    <p id="fw-breakdown-label"></p>
    <div id="fw-severity-bar" aria-hidden="true"></div>
    <ul id="fw-severity-key" aria-labelledby="fw-breakdown-label"></ul>
  </div>
</section>
<div id="fw-page-note" hidden>
 <div role="status" aria-atomic="true"><strong id="fw-page-reason"></strong><p id="fw-page-hint"></p></div>
 <button type="button" id="fw-clear-page-filters" aria-controls="fw-list" hidden>Clear page filters</button>
</div>
<div class="fw-layout">
<aside class="fw-queue" aria-labelledby="fw-queue-title"><details id="fw-feed" open><summary>Browse observations <span id="fw-feed-count"></span></summary><header><h3 id="fw-queue-title" tabindex="-1">Observation feed</h3><span id="fw-queue-count">—</span></header><label class="fw-search">Search returned page<input id="fw-search" type="search" placeholder="Subject, title, source or exact finding reference" maxlength="160" autocomplete="off"></label><div class="fw-history-filter"><label for="fw-review-filter">Review history · returned page<select id="fw-review-filter" aria-describedby="fw-review-history-note"><option value="all">All observations</option><option value="reviewed">Any returned assessment</option><option value="investigate">Investigate</option><option value="expected">Expected activity</option><option value="incorrect">Incorrect match</option><option value="unreviewed">No assessment returned</option></select></label><p id="fw-review-history-note" class="fw-meta" role="status" aria-live="polite">Returned assessments unavailable.</p><p id="fw-review-selection-note" class="fw-meta" hidden>Selected observation is outside the list filter. Selection is unchanged.</p></div><div id="fw-list" class="fw-list" tabindex="0" role="region" aria-label="Scrollable observation feed"><p class="fw-empty">Waiting for a returned page…</p></div><div class="fw-page-options"><label>Rows per page<select id="fw-page-size"><option value="25">25</option><option value="50">50</option></select></label></div><nav class="fw-pagination" aria-label="Finding pages"><button type="button" id="fw-prev" disabled>← Previous</button><button type="button" id="fw-next" disabled>Next →</button></nav></details></aside>
<div class="fw-case">
<section class="fw-evidence" aria-labelledby="fw-case-title"><header><div class="fw-case-meta"><span id="fw-kind">SELECTED OBSERVATION</span><span id="fw-severity-label" class="fw-badge">Unknown severity</span></div><h3 id="fw-case-title" tabindex="-1">Choose a finding</h3><p id="fw-case-summary">Recorded facts remain useful when AI is unavailable.</p><p id="fw-packet-handoff-status" class="fw-meta" role="status" aria-live="polite"></p><button type="button" id="fw-return-packet" hidden>Return to saved packet</button><p id="fw-case-source" class="fw-meta"></p></header><div id="fw-story" class="fw-story" role="group" aria-label="Recorded connection"></div><dl id="fw-metrics" class="fw-metrics"></dl><div id="fw-missing" class="fw-missing"></div>
<section id="fw-investigation" class="fw-investigation" aria-labelledby="fw-investigation-title" hidden>
<header><h4 id="fw-investigation-title">Investigation timeline</h4><span class="fw-investigation-badge">Returned evidence</span></header>
<p id="fw-investigation-scope" class="fw-meta"></p>
<button type="button" id="fw-context-toggle" aria-pressed="false" aria-controls="fw-investigation-events" hidden>Nearby alerts &amp; responses</button>
<p id="fw-context-note" class="fw-meta" role="status" hidden></p>
<ol id="fw-investigation-events" aria-label="Selected evidence milestones" role="list"></ol>
<section id="fw-cadence" aria-label="Repeating connection" hidden></section>
<p id="fw-investigation-coverage" class="fw-meta"></p>
<p class="fw-meta">Recorded times only. Equal timestamps do not establish order; timing alone does not prove causation. Spacing shows sequence, not elapsed time.</p>
<div class="fw-investigation-actions"><button id="fw-investigation-packet" type="button" aria-controls="fw-linked-packet" hidden>Inspect linked packet ↓</button><button id="fw-investigation-conversation" type="button" aria-controls="fw-conversation" hidden>Open conversation sequence ↓</button></div>
</section>
<section id="fw-evidence-context" class="fw-evidence-context" aria-labelledby="fw-evidence-context-title" hidden>
<h4 id="fw-evidence-context-title">Evidence context</h4><div class="fw-context-lanes">
<div><h5>Recorded observation</h5><p id="fw-evidence-context-recorded"></p><p id="fw-evidence-context-refs" class="fw-meta"></p></div>
<div><h5>Local knowledge · context only</h5><p id="fw-evidence-context-status" class="fw-meta" role="status" aria-live="polite"></p><dl id="fw-evidence-context-reference"></dl><a id="fw-evidence-context-library" href="#knowledge-setup">Open local reference library</a></div>
<div><h5>Authorization and intent</h5><strong>Not established by this evidence</strong><p id="fw-evidence-context-assessment" class="fw-meta"></p><p class="fw-meta">A reference or assessment is not proof of authorization, identity or malicious intent.</p></div>
</div></section>
<details id="fw-linked-packet" class="packet-details" hidden><summary id="fw-linked-packet-summary">Inspect linked packet</summary><a class="packet-evidence-guide" href="#packet-evidence-glossary">Understand packet evidence terms →</a>
<dl id="fw-linked-packet-fields"></dl>
<details id="fw-conversation" hidden><summary id="fw-conversation-summary">Show conversation</summary><p id="fw-conversation-reply"></p><p id="fw-conversation-coverage" class="fw-meta"></p>
<section class="fw-conversation-visual" aria-label="Saved packet sequence">
<div class="fw-conversation-endpoints"><div><span>Recorded source</span><strong id="fw-conversation-source"></strong></div><div><span>Recorded destination</span><strong id="fw-conversation-destination"></strong></div></div>
<dl class="fw-conversation-counts"><div><dt>Returned packets</dt><dd id="fw-conversation-total"></dd></div><div><dt>Source to destination</dt><dd id="fw-conversation-forward"></dd></div><div><dt>Destination to source</dt><dd id="fw-conversation-reverse"></dd></div></dl>
<p class="fw-meta">Includes the linked packet. Chronological sequence: spacing shows order, not elapsed time. Offsets are relative to the linked packet, not measured response latency.</p>
<ol id="fw-conversation-packets" aria-label="Returned packets in time order" role="list"></ol></section></details>
<p id="fw-conversation-unavailable" class="fw-meta" hidden>Conversation detail is unavailable for this packet.</p></details>
<p id="fw-linked-packet-unavailable" class="fw-meta" role="status" hidden>Linked packet detail is unavailable for this finding.</p><details id="fw-source-summary" class="fw-source-summary" hidden><summary>Read complete source summary</summary><p id="fw-source-summary-full"></p></details><details class="fw-trace"><summary>All facts &amp; evidence details</summary><p id="fw-basis"></p><dl id="fw-facts" class="fw-facts"></dl><h4>Evidence references</h4><ol id="fw-refs"></ol><h4>Coverage gaps</h4><ul id="fw-gaps"></ul><p id="fw-context" class="fw-mono"></p></details></section>
<section class="fw-ai" aria-labelledby="fw-ai-title"><section class="fw-evidence-assistant" aria-labelledby="fw-evidence-assistant-title"><header><div><p class="eyebrow">READ-ONLY · RULES-BASED</p><h3 id="fw-evidence-assistant-title">Evidence assistant</h3></div><span class="fw-badge">No model required</span></header><p id="fw-evidence-assistant-status" class="fw-meta" role="status" aria-live="polite">Choose a returned finding.</p><div id="fw-evidence-assistant-result" class="fw-ai-result"></div><p class="fw-meta">No AI inference, new collection or action.</p></section><header><div><p class="eyebrow">LOCAL AI · ADVICE ONLY</p><h3 id="fw-ai-title" tabindex="-1">A second perspective</h3></div><span id="fw-ai-state" class="fw-badge">Not requested</span></header><div class="fw-ai-controls"><button id="fw-analyze" type="button" disabled>Ask local AI ↗</button><button id="fw-cancel" type="button" hidden disabled>Cancel review</button></div><p id="fw-ai-message" tabindex="-1" role="status" aria-live="polite">Ask about this observation’s exact evidence.</p><p id="fw-ai-setup" class="fw-meta" hidden><a href="#support-model-title">Setup → Local AI diagnostic</a> (an optional fixed response check, not model acceptance).</p><div id="fw-ai-result"></div><details class="fw-ai-technical"><summary>Model, citations &amp; sources</summary><p id="fw-model" class="fw-meta">Checking saved model…</p><div id="fw-ai-sources"></div></details><p class="fw-ai-boundary">Interpretation, never action authority.</p></section>
<section class="fw-overview" aria-labelledby="fw-overview-title"><header><div><h3 id="fw-overview-title" tabindex="-1">Activity ribbon</h3><p id="fw-chart-count">Returned page only</p></div><div id="fw-sources" class="fw-source-key"></div></header><div id="fw-timeline" class="fw-timeline" aria-label="Observation groups"><p>Waiting for observations.</p></div><div id="fw-axis" class="fw-axis"></div><div class="fw-ribbon-footer"><label id="fw-cluster-label"><span id="fw-cluster-caption">Choose an observation</span><select id="fw-observation" disabled></select></label><p id="fw-severities"></p></div></section>
<section class="fw-assessment" aria-labelledby="fw-assessment-title"><h3 id="fw-assessment-title">Your assessment</h3><div class="fw-actions" id="fw-feedback" role="group" aria-labelledby="fw-assessment-title"><button type="button" data-choice="expected" disabled aria-pressed="false">Expected</button><button type="button" data-choice="investigate" disabled aria-pressed="false">Investigate</button><button type="button" data-choice="incorrect" disabled aria-pressed="false">Incorrect match</button></div><p id="fw-assessment-status" tabindex="-1" role="status">Saved with this finding; detectors stay active.</p><p id="fw-rule-trust" class="fw-rule-trust" hidden></p></section>
<section class="fw-response" aria-labelledby="fw-response-title"><header><div><p class="eyebrow">OPTIONAL RESPONSE</p><h3 id="fw-response-title" tabindex="-1">A temporary pause</h3></div><span class="fw-duration">5 min · this PC</span></header><div class="fw-response-choice"><label>Recorded target<select id="fw-target" disabled><option value="">No target selected</option></select></label><div class="fw-actions"><button id="fw-preview" type="button" disabled>Preview containment</button><button id="fw-apply" type="button" hidden disabled>Review caution &amp; confirm</button></div></div><p id="fw-eligibility">A recorded address alone does not grant permission.</p><details class="fw-impact-details"><summary>What this can affect</summary><div id="fw-impact"></div></details><p id="fw-action-status" tabindex="-1" role="status" aria-live="polite"></p><div id="fw-receipt" class="fw-meta"></div><div id="fw-blocks"></div></section>
</div></div>
<details class="fw-advanced"><summary>About this view</summary><p>Charts count returned observations within the selected query range, not traffic rates or complete history. Recorded source labels are distinct from an AI interpretation.</p>__LEGACY_FINDINGS__</details>
</div></section>
'''

CAUTION_HTML = r'''
<dialog id="containment-caution" class="containment-caution" aria-labelledby="caution-title" aria-describedby="caution-effect caution-unknowns">
 <form method="dialog" id="caution-form"><header><p class="eyebrow">RESTRICTIVE ACTION / HUMAN CONFIRMATION</p><h2 id="caution-title" tabindex="-1">Pause communication with this IP?</h2></header><p id="caution-ip" class="caution-ip"></p><p id="caution-effect"></p><div class="caution-scope"><strong>Five minutes</strong><span>Only on this computer</span></div><h3>What could be interrupted</h3><p>All applications using this address may lose connectivity, including shared cloud services, sign-in, sync or downloads.</p><ul id="caution-services"></ul><p id="caution-unknowns">Dependencies and the person behind an address may be unknown. A VPN or proxy may hide the original source.</p><p id="caution-recovery">The managed kernel timeout expires automatically. Use Release to remove this managed block early; a receipt is required to confirm the result.</p><label class="caution-ack"><input id="caution-ack" type="checkbox"> <span>I understand this may interrupt legitimate connections on this PC.</span></label><p id="caution-expiry" role="status"></p><div class="caution-actions"><button type="button" id="caution-cancel">Cancel</button><button type="button" id="caution-confirm" disabled>Contain for 5 minutes</button></div></form>
</dialog>
'''


def compose_findings(html: str) -> str:
    """One authoritative workbench, with established IDs retained for readers."""
    html, legacy = _take(html, 'workspace-findings')
    # The old heading is now the workbench heading; preserve all other IDs once.
    import re
    legacy = re.sub(r'^<section[^>]*>', '<div class="fw-legacy" inert>', legacy)
    legacy = legacy.rsplit('</section>', 1)[0] + '</div>'
    legacy = re.sub(r'<h2 id="room-findings-title"[^>]*>.*?</h2>', '', legacy, count=1, flags=re.S)
    legacy = legacy.replace('<p>Fixed detector results linked to the qualified event set. A finding is a reason to review, not proof of malware.</p>', '')
    html = html.replace('  <noscript>', FINDINGS_HTML.replace('__LEGACY_FINDINGS__', legacy) + '  <noscript>', 1)
    html = html.replace('</body>', CAUTION_HTML + GUARDIAN_NOTICE_HTML + '</body>', 1)
    return html.replace('href="#pattern-reviews">Review activity', 'href="#room-findings-title">Review activity')


FINDINGS_CSS = INTRUSION_CSS + r'''

/* Scoped studio styling wins over shared button hover and reduced-motion rules. */
body:has(#workspace-findings:not([hidden])) .room-chrome{display:none}
#findings-workbench{--fw-line:#28424e;--fw-muted:#b0c5cf;--fw-teal:#9aedde;--fw-ai:#b9bcff;color:#e8f2f5;min-width:0;padding:8px 4px 28px;container-type:inline-size}
#findings-workbench *{box-sizing:border-box}#findings-workbench [hidden],.containment-caution [hidden]{display:none!important}
#findings-workbench h2,#findings-workbench h3,#findings-workbench h4,#findings-workbench p{margin:0}#findings-workbench p{line-height:1.6;overflow-wrap:anywhere}#findings-workbench h3{font-size:1.03rem;letter-spacing:-.02em}#findings-workbench label{display:flex;flex-direction:column;gap:6px;min-width:0;font-size:.75rem;color:var(--fw-muted)}
#findings-workbench button,#findings-workbench select,#findings-workbench input{font:inherit;font-size:.8rem;min-height:44px;max-width:100%;border:1px solid #3d5965;border-radius:7px;padding:9px 11px;background:#0b202b;color:#e8f2f5;box-shadow:none;transform:none!important}#findings-workbench button{font-weight:650;cursor:pointer}#findings-workbench button:hover:not(:disabled){border-color:#8fdfd4;background:#13383b;transform:none!important}#findings-workbench button:disabled{opacity:.45;cursor:default}#findings-workbench :is(button,input,select,summary):focus-visible{outline:2px solid var(--fw-teal);outline-offset:3px}#findings-workbench summary{cursor:pointer;min-height:40px;display:list-item;align-content:center;font-size:.78rem;font-weight:550;color:#c5d9e0}
#findings-workbench .fw-heading{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:18px}#findings-workbench .eyebrow{font-size:.64rem;letter-spacing:.16em;color:#83c9c1;margin-bottom:6px}#findings-workbench h2{font-size:1.85rem;letter-spacing:-.045em}#findings-workbench h2 span{font-size:.95rem;font-weight:400;color:var(--fw-muted);letter-spacing:0;margin-left:10px}.fw-heading-links{display:flex;gap:15px;flex-wrap:wrap;justify-content:end}.fw-heading a{font-size:.75rem;color:#a5dcd8;white-space:nowrap}
#findings-workbench .fw-scope{display:flex;align-items:end;gap:10px;flex-wrap:wrap;padding:12px 14px;background:#0a1b25;border:1px solid var(--fw-line);border-radius:9px}#findings-workbench .fw-scope label{flex:1 1 130px}#findings-workbench .fw-scope button{background:var(--fw-teal);color:#08272b;border-color:var(--fw-teal)}.fw-status-line{display:flex;justify-content:space-between;align-items:start;gap:18px;margin:10px 0 14px}.fw-status{display:flex;align-items:baseline;gap:8px;font-size:.75rem;line-height:1.6;color:#c7dce1}.fw-status:before{content:'';display:block;flex:none;width:6px;height:6px;border-radius:50%;background:#8eb8c5}.fw-status[data-state=partial]:before,.fw-status[data-state=unavailable]:before,.fw-status[data-state=stale]:before{background:#e6ba77}.fw-scope-details{min-width:170px;max-width:640px;font-size:.75rem;color:var(--fw-muted)}#findings-workbench .fw-scope-details>summary{min-height:24px;white-space:nowrap}.fw-scope-details p,.fw-scope-details ul{padding-top:8px}.fw-meta{font-size:.75rem;color:var(--fw-muted);overflow-wrap:anywhere}.fw-mono{font: .7rem ui-monospace,monospace;overflow-wrap:anywhere;color:var(--fw-muted)}
#findings-workbench .fw-overview{padding:15px 18px 12px;background:linear-gradient(110deg,#102c36,#091c28 80%);border:1px solid #34535d;border-radius:10px;margin-bottom:20px;min-width:0;overflow:visible}#findings-workbench .fw-overview>header{display:flex;justify-content:space-between;gap:18px;align-items:center}.fw-overview header p,.fw-axis,.fw-ribbon-footer p{font-size:.68rem;color:#a8c4ce}.fw-source-key{display:flex;flex-wrap:wrap;gap:6px 16px}.fw-source-row{display:flex;gap:6px;align-items:center;font-size:.68rem;color:#c4dbe3}.fw-source-row:before{content:'';width:6px;height:6px;border-radius:2px;background:#8ac8e2}.fw-source-row[data-kind=sensor]:before{background:#e7bd7b}.fw-source-row[data-kind=pattern]:before{background:#b7b4dd}.fw-source-row strong{font-size:.76rem}
#findings-workbench .fw-timeline{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:8px;min-height:62px;margin:14px 0 6px;align-items:stretch;background:none;position:static}#findings-workbench .fw-timeline.fw-single{grid-template-columns:minmax(100px,190px)}#findings-workbench .fw-timeline>p{grid-column:1/-1;font-size:.8rem;color:var(--fw-muted);padding:12px 0}#findings-workbench .fw-timeline button.fw-bin{display:flex;align-items:end;justify-content:space-between;position:relative;min-height:58px;padding:10px 12px;background:#102c36;border:1px solid #385964;border-radius:7px;isolation:isolate;overflow:hidden;transform:none!important;text-align:left;color:#dff9f4}#findings-workbench .fw-bin:before{content:'';position:absolute;inset:auto 0 0;height:var(--fill,5%);max-height:100%;z-index:-1;background:#69c3b32b;transition:height .15s ease}#findings-workbench .fw-bin[aria-pressed=true]{border-color:#94e5d9;background:#173e43;box-shadow:inset 0 -2px #96eadc}#findings-workbench .fw-bin strong{font-size:1.3rem;line-height:1}#findings-workbench .fw-bin span{font-size:.62rem;color:#b4d4da;text-align:right}#findings-workbench .fw-bin:disabled{opacity:.38}.fw-axis{display:flex;justify-content:space-between;gap:12px;line-height:1.5}.fw-ribbon-footer{display:flex;justify-content:space-between;gap:20px;align-items:center;margin-top:10px}.fw-ribbon-footer label{flex:0 1 560px}.fw-ribbon-footer select{width:100%;min-width:0}#findings-workbench .fw-ribbon-footer label{font-size:.68rem}.fw-ribbon-footer p{text-align:right;max-width:35ch}
#findings-workbench .fw-layout{display:grid;grid-template-columns:minmax(210px,260px) minmax(0,1fr);gap:18px;align-items:start}#findings-workbench .fw-queue{padding:0;background:#091b26;border:1px solid var(--fw-line);border-radius:9px;min-width:0;overflow:visible;position:static}#findings-workbench .fw-queue>header{display:flex;justify-content:space-between;gap:10px;padding:15px 14px 0}.fw-queue>header span{font-size:.75rem;color:var(--fw-muted)}#findings-workbench .fw-search{padding:12px 12px 14px;border-bottom:1px solid var(--fw-line)}#findings-workbench .fw-list{max-height:540px;overflow-y:auto;overflow-x:hidden;overscroll-behavior:contain;padding:7px;position:relative;scroll-padding:8px;isolation:isolate}#findings-workbench .fw-list button.fw-item{display:block;width:100%;padding:11px 10px;margin:0 0 5px;white-space:normal;text-align:left;background:transparent;border-color:transparent;border-radius:6px;transform:none!important}#findings-workbench .fw-item[aria-pressed=true]{background:#123639!important;border-color:#70b9b0!important;box-shadow:inset 3px 0 #a0eddf}.fw-item-meta{display:flex;align-items:start;justify-content:space-between;gap:6px;font-size:.57rem;letter-spacing:.03em;text-transform:uppercase;color:#acc7d0}.fw-item strong{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;font-size:.8rem;line-height:1.45;margin:6px 0}.fw-item-subject{display:block;font:.7rem ui-monospace,monospace;overflow-wrap:anywhere;color:#c5dce4}.fw-item time{display:block;font-size:.65rem;margin-top:6px;color:#a3bdc7}.fw-badge{font-size:.62rem;border:1px solid #405968;border-radius:4px;padding:3px 6px;color:#c2d4df;line-height:1.4;white-space:normal}.fw-badge[data-severity=high],.fw-badge[data-severity=critical]{border-color:#86574f;color:#ffb4a5}.fw-badge[data-severity=medium]{border-color:#756044;color:#eccc92}.fw-pagination{display:flex;justify-content:space-between;gap:7px;padding:10px;border-top:1px solid var(--fw-line);position:relative;background:#0a1c27}.fw-pagination button{flex:1;font-size:.68rem!important;padding:8px!important}.fw-empty{padding:14px;font-size:.8rem;color:var(--fw-muted)}
#fw-cadence{margin:12px 0;padding:14px;border-left:3px solid #62cdbb;border-radius:4px;background:#153440;overflow-wrap:anywhere}#fw-cadence h5{margin:0 0 6px}#fw-cadence p{margin:.35em 0}
#findings-workbench .fw-case{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(300px,.95fr);gap:18px;align-items:start;min-width:0}#findings-workbench .fw-case>section{min-width:0;padding:20px;border-radius:10px}.fw-evidence{grid-column:1;background:#0d2632;border:1px solid #34505c}.fw-case-meta{display:flex;justify-content:space-between;align-items:start;gap:12px;margin-bottom:13px}.fw-case-meta>span:first-child{font-size:.64rem;letter-spacing:.1em;color:#a7c9d6}#findings-workbench .fw-evidence h3{font-size:clamp(1.3rem,2vw,1.8rem);line-height:1.25;max-width:45ch;overflow-wrap:anywhere;scroll-margin-top:20px}#findings-workbench #fw-case-summary{font-size:.85rem;max-width:68ch;color:#c1d6df;margin-top:10px}#findings-workbench #fw-case-source{font-size:.68rem;margin-top:10px}.fw-story{display:grid;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr);gap:8px;align-items:center;margin:22px 0 15px;padding:16px 0;border-block:1px solid #2c4b59}.fw-endpoint{min-width:0}.fw-endpoint span{display:block;color:#97bdcb;font-size:.62rem;text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px}.fw-endpoint strong{display:block;font:550 .9rem ui-monospace,monospace;overflow-wrap:anywhere;line-height:1.5}.fw-endpoint:last-child{text-align:right}.fw-transport{text-align:center;color:#a6e2e2;font-size:.65rem;max-width:100px;line-height:1.6;overflow-wrap:anywhere}.fw-transport:before,.fw-transport:after{content:'—';display:block;color:#4c7684;line-height:.7}.fw-story-empty{grid-column:1/-1;color:#bbd0da;font-size:.85rem}.fw-metrics{display:flex;flex-wrap:wrap;gap:18px;margin:0 0 17px}.fw-metrics>div{display:flex;flex-direction:column;flex:1 1 80px;min-width:0}.fw-metrics dt{font-size:.66rem;color:#9ebdc9;margin-top:4px}.fw-metrics dd{order:-1;font-size:1.5rem;line-height:1.2;margin:0;font-weight:550;letter-spacing:-.03em;color:#b4efe3}.fw-missing{font-size:.75rem;color:#e8c58d;border-left:2px solid #c29960;padding-left:11px;margin:18px 0;line-height:1.6}#findings-workbench .fw-source-summary{margin:10px 0;border-top:1px solid var(--fw-line);padding-top:4px}#findings-workbench .fw-source-summary>p{font-size:.8rem;max-width:70ch;white-space:pre-wrap;margin:6px 0 14px;color:#c1d6df}.fw-trace{border-top:1px solid var(--fw-line);padding-top:8px}.fw-trace h4{font-size:.75rem;margin:14px 0 6px!important}.fw-trace p,.fw-trace li,.fw-facts{font-size:.72rem;color:#b5cbd6;overflow-wrap:anywhere;line-height:1.65}.fw-facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 18px;margin:12px 0}.fw-facts dt{color:#87aebf}.fw-facts dd{margin:3px 0 0;white-space:pre-wrap;overflow-wrap:anywhere}.fw-facts>div{min-width:0;padding-bottom:9px;border-bottom:1px solid #284551}
#findings-workbench .fw-ai{grid-column:2;grid-row:1 / span 2;background:linear-gradient(160deg,#202d45,#111f31 75%);border:1px solid #4d587e;border-top:2px solid #b0b3ee;min-width:0}.fw-ai>header{display:flex;justify-content:space-between;gap:10px;align-items:start}#findings-workbench .fw-ai .eyebrow{color:#bfc0f6;font-size:.6rem}#findings-workbench .fw-ai h3{font-size:1.2rem}.fw-ai-controls{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0 12px}#findings-workbench #fw-analyze{background:#c4c4fa;color:#192441;border-color:#c4c4fa;flex:1}#findings-workbench #fw-cancel{border-color:#8e93c1;color:#dcddff}#findings-workbench #fw-ai-message{font-size:.76rem;color:#bbc8e3;margin-bottom:13px;max-width:65ch}.fw-ai-result{display:grid;gap:15px}.fw-ai-readout{min-width:0;border-left:2px solid #747da7;padding-left:12px}.fw-ai-readout h4{font-size:.65rem;letter-spacing:.04em;color:#c6c9ff;text-transform:uppercase;margin-bottom:5px!important}.fw-ai-readout p{font-size:.85rem;max-width:70ch;white-space:pre-wrap}.fw-ai-readout details{margin-top:6px}.fw-ai-technical{border-top:1px solid #3c4864;margin-top:18px;padding-top:7px}.fw-ai-technical p,.fw-ai-technical li{font-size:.7rem;color:#b8c8de;overflow-wrap:anywhere;line-height:1.65}.fw-ai-technical a{color:#d1d4ff}.fw-ai-boundary{font-size:.65rem;color:#a5b4d2;margin-top:12px!important}
#findings-workbench .fw-assessment{grid-column:1;padding:0 2px;background:none;border:none}.fw-assessment h3{font-size:.75rem!important;color:#acc5d0}.fw-actions{display:flex;gap:7px;flex-wrap:wrap;margin-top:11px}.fw-assessment button{font-size:.72rem!important;padding:8px 10px!important;flex:1}#findings-workbench .fw-actions button[aria-pressed=true]{background:#1a4541;border-color:#91d5c7;color:#c8fff0}.fw-assessment p{font-size:.66rem;color:#9bb5c0;margin-top:8px!important}#findings-workbench .fw-response{grid-column:1/-1;padding:18px 20px;background:#0c202b;border:1px solid #2f4856;border-radius:8px}.fw-response>header{display:flex;justify-content:space-between;gap:12px;align-items:center}.fw-response .eyebrow{color:#a7bdc8!important;font-size:.58rem!important}.fw-duration{font-size:.7rem;color:#d7b987}.fw-response-choice{display:flex;align-items:end;gap:12px;margin:13px 0 10px}.fw-response-choice>label{flex:1 1 200px}.fw-response-choice>.fw-actions{margin:0}.fw-response #fw-eligibility,.fw-response #fw-action-status{font-size:.75rem;color:#b3cbd6}.fw-impact-details p{font-size:.72rem;color:#b8cad4;margin:8px 0!important}#findings-workbench #fw-apply{border-color:#bc9867;color:#eed1a6}.fw-response .fw-meta{font-size:.7rem}.fw-block{padding:12px 0;border-top:1px solid #36515d;margin-top:12px}.fw-block strong{font:.8rem ui-monospace,monospace}.fw-block p{font-size:.72rem;margin:6px 0!important;max-width:75ch}.fw-block button{font-size:.72rem!important}.fw-advanced{border-top:1px solid #2d4551;margin-top:20px;padding-top:8px;color:#a4bdca;font-size:.72rem}.fw-legacy{display:none}
#findings-workbench .fw-timeline button.fw-bin{min-height:92px;background:transparent;border:0;border-bottom:1px solid #3e6672;border-radius:0;overflow:visible}#findings-workbench .fw-timeline button.fw-bin:hover:not(:disabled){background:#74d4c807}#findings-workbench .fw-bin:before{left:calc(50% - 11px);right:auto;width:22px;border-radius:3px 3px 0 0;background:linear-gradient(#8cdce6,#4f9fb77a);box-shadow:0 0 13px #7bd5cf12}#findings-workbench .fw-bin strong{position:absolute;inset-inline:0;bottom:calc(var(--fill) + 8px);text-align:center;font-size:.9rem}#findings-workbench .fw-bin span{display:none}#findings-workbench .fw-bin[aria-pressed=true]{border-bottom-color:#a3f4df;background:linear-gradient(transparent,#82e6d216);box-shadow:none}#findings-workbench .fw-bin[aria-pressed=true]:before{background:linear-gradient(#c0fff0,#6fc7b2a1);box-shadow:0 0 19px #9cf8db38}.fw-story{column-gap:20px}.fw-transport{position:relative;border:1px solid #456875;padding:6px 9px;border-radius:4px;background:#102c39}.fw-transport:before,.fw-transport:after{content:'';position:absolute;top:50%;height:1px;width:20px;background:#456875}.fw-transport:before{right:100%}.fw-transport:after{left:100%}
#findings-workbench .fw-heading .eyebrow{display:none}#findings-workbench .fw-heading{margin-bottom:10px}#findings-workbench h2{font-size:1.65rem}.fw-filter-panel{margin-bottom:0}#findings-workbench .fw-filter-panel>summary{display:flex;justify-content:space-between;gap:12px;min-height:34px;color:#bed5df;font-size:.74rem}.fw-filter-panel>summary span:last-child{color:#a2e4d8}.fw-filter-panel[open]>summary{margin-bottom:7px}.fw-filter-panel #fw-filter-summary{color:#b2c8d3}#findings-workbench .fw-queue #fw-feed>summary{display:none}#findings-workbench .fw-ai{grid-row:1}#findings-workbench .fw-case>.fw-overview{grid-column:1/-1;grid-row:2;padding:12px 15px;margin:0}#findings-workbench .fw-case>.fw-assessment{grid-row:3}#findings-workbench .fw-case>.fw-response{grid-row:4}#findings-workbench .fw-overview>header h3{font-size:.78rem}#findings-workbench .fw-overview header p{margin:.4rem 0 0;line-height:1.4}#findings-workbench .fw-timeline{margin:7px 0 4px}#findings-workbench .fw-timeline button.fw-bin{min-height:58px}.fw-ribbon-footer{margin-top:7px}.fw-ribbon-footer>label{flex:1!important;flex-direction:row!important;align-items:center;gap:10px!important}.fw-ribbon-footer>label>span{flex:none}.fw-ribbon-footer select{min-width:0;flex:1}#findings-workbench .fw-ribbon-footer>p{display:none}#findings-workbench .fw-axis{font-size:.62rem}.fw-status-line{margin:5px 0 12px}
#findings-workbench .fw-queue #fw-feed>header{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:15px 14px 0}#findings-workbench .fw-queue #fw-feed>header span{font-size:.7rem;color:#a7c4cf;white-space:nowrap}.fw-page-options{padding:7px 12px;border-top:1px solid #28434e}.fw-page-options label{flex-direction:row!important;align-items:center;justify-content:space-between;font-size:.67rem!important}.fw-page-options select{min-width:68px;min-height:36px!important;font-size:.7rem!important;padding:4px 8px!important}
#findings-workbench .fw-evidence-assistant{border-bottom:1px solid #4d587e;padding-bottom:15px;margin-bottom:18px;min-width:0}.fw-evidence-assistant>header{display:flex;align-items:start;justify-content:space-between;gap:10px;flex-wrap:wrap}.fw-evidence-assistant .fw-meta{margin:8px 0;font-size:.72rem;overflow-wrap:anywhere}.fw-evidence-assistant .fw-ai-result{gap:10px}.fw-evidence-assistant .fw-ai-readout{border-color:#86cfc7}.fw-evidence-assistant .fw-ai-readout h4{color:#a6ded9}.fw-evidence-assistant .fw-ai-readout p{overflow-wrap:anywhere}
#findings-workbench .fw-layered-guide{background:#102633;padding:12px;border-radius:0 8px 8px 0}
#findings-workbench .fw-layered-guide p+p{margin-top:8px}
#findings-workbench .fw-layered-guide p:last-child{color:#b6efe4}
@media(min-width:1800px){#findings-workbench .fw-layout{grid-template-columns:280px minmax(0,1fr);gap:24px}#findings-workbench .fw-case{grid-template-columns:minmax(0,1.2fr) minmax(380px,.8fr);gap:22px}#findings-workbench .fw-case>section{padding:24px}.fw-ai-readout p{font-size:.95rem}.fw-endpoint strong{font-size:1.1rem}}
@media(max-width:1150px){#findings-workbench .fw-layout{grid-template-columns:220px minmax(0,1fr);gap:14px}#findings-workbench .fw-case{grid-template-columns:1fr;gap:14px}#findings-workbench .fw-ai{grid-column:1;grid-row:2}.fw-assessment{grid-row:3}.fw-response{grid-row:4}#findings-workbench .fw-list{max-height:480px}}
@media(max-width:760px){#findings-workbench{padding:4px 0 24px}#findings-workbench .fw-heading{margin-bottom:12px}#findings-workbench h2{font-size:1.65rem}#findings-workbench h2 span{display:none}#findings-workbench .fw-scope{padding:10px;gap:9px}#findings-workbench .fw-scope label{flex:1 1 40%}#findings-workbench .fw-scope button{flex:1 1 40%}.fw-status-line{display:block}.fw-scope-details{margin-top:4px}#findings-workbench .fw-overview{padding:13px 12px}#findings-workbench .fw-overview>header{align-items:start}.fw-source-key{max-width:48%;gap:4px 8px;justify-content:end}.fw-source-row{font-size:.6rem}#findings-workbench .fw-timeline{gap:5px}#findings-workbench .fw-timeline button.fw-bin{padding:9px 5px;min-height:55px;flex-direction:column;align-items:center;gap:5px}#findings-workbench .fw-bin strong{font-size:1rem}#findings-workbench .fw-bin span{font-size:.52rem;line-height:1.25}.fw-ribbon-footer{display:block}.fw-ribbon-footer p{text-align:left;max-width:none;margin-top:6px!important}.fw-axis{font-size:.6rem}#findings-workbench .fw-layout{grid-template-columns:1fr;gap:15px}#findings-workbench .fw-queue>header{padding:12px 12px 0}#findings-workbench .fw-search{padding:8px 10px 10px}#findings-workbench .fw-list{max-height:190px;padding:5px}#findings-workbench .fw-item{min-height:58px}.fw-item strong{font-size:.77rem;margin:4px 0}.fw-item time{font-size:.6rem}#findings-workbench .fw-case{gap:14px}#findings-workbench .fw-case>section{padding:17px}.fw-story{gap:6px;margin-top:18px}.fw-endpoint strong{font-size:.78rem}.fw-transport{font-size:.59rem;max-width:70px}.fw-facts{grid-template-columns:1fr}.fw-response-choice{align-items:stretch;flex-direction:column}.fw-response-choice>label{flex:auto}.fw-response-choice .fw-actions button{flex:1}.containment-caution{padding:21px}.caution-actions{flex-direction:column-reverse}.caution-actions button{width:100%}.caution-scope{flex-wrap:wrap}}
@media(min-width:761px) and (max-width:1150px){#findings-workbench .fw-case>.fw-ai{grid-row:2}#findings-workbench .fw-case>.fw-overview{grid-row:3}#findings-workbench .fw-case>.fw-assessment{grid-row:4}#findings-workbench .fw-case>.fw-response{grid-row:5}}
@media(max-width:760px){#findings-workbench .fw-queue #fw-feed>summary{display:flex;justify-content:space-between;gap:10px;padding:12px;font-size:.78rem;min-height:44px;color:#d1e8eb}#findings-workbench .fw-queue #fw-feed>summary span{font-size:.68rem;color:#a1c3ce}#findings-workbench .fw-case>.fw-ai{grid-row:2}#findings-workbench .fw-case>.fw-overview{grid-row:3}#findings-workbench .fw-case>.fw-assessment{grid-row:4}#findings-workbench .fw-case>.fw-response{grid-row:5}.fw-ribbon-footer>label{gap:6px!important}.fw-story{column-gap:14px}.fw-transport:before,.fw-transport:after{width:14px}}
/* A compact chronology of selected evidence, not an inferred attack graph. */
#fw-page-note { display:flex; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:14px; padding:12px 16px; background:#102c39; border-left:3px solid var(--fw-teal); border-radius:0 8px 8px 0; }
#fw-page-note>div { flex:1 1 24rem; min-width:0; font-size:.9rem; overflow-wrap:anywhere; }
#findings-workbench #fw-page-hint { margin-top:4px; color:#c5d9e0; font-size:.8rem; }
#findings-workbench #fw-clear-page-filters { min-height:44px; white-space:normal; color:var(--fw-teal); }
#findings-workbench .fw-history-filter { padding:.6rem .75rem; border-bottom:1px solid var(--fw-line); min-width:0; }
#findings-workbench .fw-history-filter label { display:grid; gap:.25rem; font-size:.73rem; min-width:0; }
#findings-workbench .fw-history-filter select { width:100%; min-width:0; min-height:44px; }
#findings-workbench .fw-history-filter p { margin:.3rem 0 0; overflow-wrap:anywhere; }
#findings-workbench .fw-item .fw-item-assessment { display:block; color:var(--fw-muted); font-size:.7rem; margin:.3rem 0; overflow-wrap:anywhere; }
#findings-workbench .fw-item-assessment[data-assessment="investigate"] { color:#e9c393; }
#fw-investigation { margin:.85rem 0; padding:.75rem; min-width:0; border:1px solid #4b717d; border-radius:8px; background:#102c39; }
#fw-investigation header { display:flex; align-items:baseline; flex-wrap:wrap; gap:.35rem .65rem; }
#fw-investigation h4 { margin:0; color:#e5f1f3; }
.fw-investigation-badge { color:#bed4db; font-size:.7rem; border:1px solid #4b717d; border-radius:4px; padding:.12rem .35rem; }
#fw-investigation-events { list-style:none; margin:.6rem 0; padding:0; display:grid; gap:.35rem; font-variant-numeric:tabular-nums; }
#fw-investigation-events li { position:relative; min-width:0; margin:0 0 0 .4rem; padding:.45rem .55rem .45rem .85rem; border-left:2px solid #668b97; background:#142e3a; border-radius:0 5px 5px 0; overflow-wrap:anywhere; }
#fw-investigation-events li::before { content:''; position:absolute; left:-.36rem; top:.68rem; width:.6rem; height:.6rem; background:#102c39; border:2px solid #a8dfe6; border-radius:50%; }
#fw-investigation-events li[data-kind="finding"] { border-color:#e3bd83; }
#fw-investigation-events li[data-kind="finding"]::before { border-color:#e3bd83; border-radius:2px; }
#fw-investigation-events li[data-kind="linked"] { background:#1a3c4d; }
#fw-investigation-events li[data-kind="sensor"] { border-color:#85ebcc; }
#fw-investigation-events li[data-kind="response"] { border-color:#c5adff; }
#fw-investigation-events li[data-kind="sensor"]::before,
#fw-investigation-events li[data-kind="response"]::before { border-color:inherit; transform:rotate(45deg); border-radius:1px; }
#fw-context-toggle { margin:.6rem 0; min-height:44px; max-width:100%; white-space:normal; }
#fw-context-toggle[aria-pressed="true"] { background:#18464b; color:#9dffea; border-color:#70d9cf; }
.fw-investigation-event-label { display:block; color:#e2f1f3; font-size:.82rem; }
.fw-investigation-time { display:block; margin-top:.15rem; color:#bed4db; font-size:.74rem; }
.fw-investigation-actions { display:flex; flex-wrap:wrap; gap:.4rem; }
#fw-investigation .fw-investigation-actions button { min-height:44px; min-width:0; max-width:100%; white-space:normal; overflow-wrap:anywhere; text-align:left; font-size:.78rem; }
@media(max-width:400px){.fw-investigation-actions>button{flex:1 1 100%}}
#fw-evidence-context { margin:.85rem 0; padding:.75rem; border:1px solid #4b717d; border-radius:8px; background:#102c39; }
#fw-evidence-context h4 { margin:0 0 .5rem; color:#e5f1f3; }
.fw-context-lanes { display:grid; grid-template-columns:minmax(0,1fr); gap:.5rem; }
.fw-context-lanes > div { min-width:0; padding:.55rem .65rem; border-left:3px solid #7eb5ba; background:#142e3a; border-radius:4px; overflow-wrap:anywhere; }
.fw-context-lanes > div:last-child { border-color:#e3bd83; }
.fw-context-lanes h5 { margin:0 0 .25rem; font-size:.85rem; color:#d7e8ed; }
.fw-context-lanes p { margin:.25rem 0; }
.fw-context-lanes strong { color:#f1d5aa; font-size:.86rem; }
#fw-evidence-context-reference { display:grid; grid-template-columns:minmax(0,1fr); gap:.25rem; margin:.4rem 0; }
#fw-evidence-context-reference div { min-width:0; display:grid; gap:.1rem; }
#fw-evidence-context-reference dt { font-size:.7rem; color:#bed4db; }
#fw-evidence-context-reference dd { margin:0; font-size:.78rem; overflow-wrap:anywhere; }
#fw-evidence-context-library { display:inline-block; min-height:44px; align-content:center; }
#fw-linked-packet { margin:.7rem 0; }
#fw-linked-packet > summary,#fw-conversation > summary { min-height:44px; align-content:center; cursor:pointer; }
#fw-conversation { margin-top:.7rem; border-top:1px solid #4b717d; }
/* Bounded sequence diagram; every directional cue also has a text label. */
.fw-conversation-visual { min-width:0; font-variant-numeric:tabular-nums; }
.fw-conversation-endpoints { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:.5rem; }
.fw-conversation-endpoints > div { min-width:0; padding:.6rem; background:#102c39; border:1px solid #4b717d; border-radius:6px; overflow-wrap:anywhere; }
.fw-conversation-endpoints > div:last-child { text-align:right; }
.fw-conversation-endpoints span { display:block; color:#bdd2d9; font-size:.72rem; }
.fw-conversation-endpoints strong { display:block; font-size:.85rem; color:#e2f1f3; }
.fw-conversation-counts { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:.35rem; margin:.65rem 0; }
#fw-conversation .fw-conversation-counts > div { display:flex; flex-direction:column; gap:.2rem; min-width:0; padding:.5rem; background:#142e3a; border:1px solid #355464; border-radius:6px; }
.fw-conversation-counts dt { font-size:.7rem; overflow-wrap:anywhere; }
.fw-conversation-counts dd { font-size:1.2rem; font-weight:700; }
#fw-conversation-packets { display:grid; gap:.5rem; padding:0; margin:.6rem 0; list-style:none; }
#fw-conversation-packets li { min-width:0; padding:.55rem; overflow-wrap:anywhere; background:#102c39; border:1px solid #4b717d; border-radius:6px; }
#fw-conversation-packets li[data-anchor="true"] { border:2px solid #a8dfe6; background:#1a3c4d; }
.fw-conversation-time { display:flex; flex-wrap:wrap; justify-content:space-between; gap:.2rem .55rem; color:#bdd2d9; font-size:.72rem; }
.fw-conversation-time > * { min-width:0; overflow-wrap:anywhere; }
.fw-conversation-offset { color:#e2f1f3; font-weight:600; }
.fw-conversation-flow { display:flex; align-items:center; gap:.3rem; margin:.4rem 0; color:#a8dfe6; }
#fw-conversation-packets li[data-direction="reverse"] .fw-conversation-flow { color:#e9c393; }
.fw-conversation-dot { flex:0 0 8px; height:8px; border:1px solid currentColor; border-radius:50%; }
.fw-conversation-arrow { display:flex; align-items:center; justify-content:center; gap:.2rem; flex:1; min-width:0; font-size:1.1rem; font-weight:700; line-height:1; }
.fw-conversation-arrow::before,.fw-conversation-arrow::after { content:''; height:1px; background:currentColor; flex:1; }
.fw-conversation-description { display:flex; flex-wrap:wrap; gap:.25rem .5rem; align-items:baseline; color:#e2f1f3; font-size:.8rem; }
.fw-conversation-description strong { color:#a8dfe6; }
#fw-conversation-packets li[data-direction="reverse"] .fw-conversation-description strong { color:#e9c393; }
.fw-conversation-anchor { display:inline-block; font-size:.72rem; font-weight:700; color:#e7f4f6; border:1px solid #a8dfe6; border-radius:4px; padding:.1rem .35rem; }
@media(max-width:400px){.fw-conversation-counts{grid-template-columns:1fr}.fw-conversation-endpoints>div{padding:.45rem}.fw-conversation-time{flex-direction:column}}
#fw-desk{padding:14px;border:1px solid #365b68;border-radius:12px;background:#091b29;margin-bottom:16px}
#fw-desk header{display:flex;align-items:baseline;justify-content:space-between;flex-wrap:wrap;gap:6px;margin-bottom:12px}
#fw-desk h3{margin:0;color:#e1f5fa}
#fw-desk-state{font-size:.85rem;color:#a4d9d7;overflow-wrap:anywhere}
#fw-desk nav{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,155px),1fr));gap:8px}
#fw-desk nav>*{display:flex;align-items:center;justify-content:center;min-height:44px;background:#143646;border:1px solid #396979;border-radius:7px;color:#b7f9ed;white-space:normal;text-align:center;padding:8px;font-size:.87rem}
#fw-desk nav button:disabled{opacity:.6}
#fw-desk nav>*:focus-visible{outline:2px solid white;outline-offset:2px}
#fw-file{margin:10px 0;padding:0 16px;border:1px solid #396070;border-radius:10px;background:#102534;overflow-wrap:anywhere}
#fw-file summary{padding:12px 0;color:#97e9df;cursor:pointer;font-weight:600}
#fw-file p{color:#c4dbe6;font-size:.9rem;line-height:1.5}
#fw-file-list{list-style:none;padding:0;display:grid;gap:8px}
#fw-file-list li{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:10px;background:#091c2a;border-left:3px solid #70cfc2}
#fw-file-list span{display:block;font:.84rem/1.6 monospace;color:#b2cedd;overflow-wrap:anywhere}
#fw-file-list div{min-width:0}
#fw-file textarea{display:block;width:100%;box-sizing:border-box;background:#091c2a;color:#e2f5ff}
#fw-file button,#fw-file select{min-height:44px;max-width:100%;white-space:normal;margin:4px 0}
#fw-count-guide{margin:0 0 1rem;padding:0 .85rem;border:1px solid #315463;border-radius:10px;background:#0b202c;color:#c6dce5}
#fw-count-guide summary{display:list-item;cursor:pointer;min-height:44px;box-sizing:border-box;padding:.75rem 0;color:#9de9db;font-weight:650;overflow-wrap:anywhere}
#findings-workbench #fw-count-guide p{font-size:.9rem;margin:0 0 .8rem;max-width:80ch}
#fw-sensor-counts{color:#f9d192;font-variant-numeric:tabular-nums}
#fw-brief{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px 32px;align-items:center;border:1px solid #325563;border-left:4px solid var(--level,#74cdbe);border-radius:10px;padding:15px 18px;background:#0c2330;margin:0 0 16px;overflow-wrap:anywhere}
#fw-brief[hidden],#fw-open-priority[hidden],#findings-workbench #fw-analyze[hidden]{display:none!important}
#fw-brief[data-level="critical"],#fw-brief [data-level="critical"]{--level:#ff9297}
#fw-brief[data-level="high"],#fw-brief [data-level="high"]{--level:#ffbc79}
#fw-brief [data-level="medium"]{--level:#eedb83}
#fw-brief [data-level="low"]{--level:#7acbdf}
#fw-brief [data-level="unknown"]{--level:#b8b9d5}
#fw-brief .fw-brief-copy{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
#fw-brief .fw-brief-copy>div{flex:1 1 190px}
#fw-brief #fw-priority{font-size:1.02rem;line-height:1.4;color:#eef7fb}
#fw-brief p,#fw-brief ul{margin:0;font-size:.78rem;color:#bad1dc;line-height:1.5}
#fw-brief #fw-priority-reason{margin-top:4px;color:var(--level,#bad1dc)}
#fw-brief #fw-open-priority{font-size:.8rem;min-height:44px;color:#baf1e6;background:#163543;border:1px solid #4c7a83;padding:8px 12px}
#fw-severity-bar{display:flex;gap:3px;overflow:hidden;border-radius:4px;height:10px;margin:8px 0}
#fw-severity-bar span{flex:var(--count) 1 0;background:var(--level)}
#fw-severity-key{list-style:none;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,8rem),1fr));gap:10px;padding:0}
#fw-severity-key li{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:6px;align-items:center;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
#fw-severity-key progress{grid-column:1/-1;min-width:0;height:5px}
#fw-severity-key progress::-webkit-progress-value{background:var(--level)}
#fw-severity-key progress::-moz-progress-bar{background:var(--level)}
#fw-severity-key b{color:var(--level);font-size:.84rem}
#findings-workbench .fw-timeline button.fw-bin{min-height:100px;margin-bottom:26px}
#findings-workbench .fw-bin .fw-share{position:absolute;display:block;inset-inline:0;top:100%;padding-top:6px;text-align:center;color:#bce4e2;font-size:.75rem;font-variant-numeric:tabular-nums}
#findings-workbench .fw-bin:disabled{opacity:1;color:#a8c1cc}
#findings-workbench .fw-bin[aria-pressed=true] .fw-share{color:#a3f4df;font-weight:800}
@media(max-width:480px){
 #findings-workbench .fw-timeline{gap:3px}
 #findings-workbench .fw-timeline button.fw-bin{min-width:0;padding-inline:0}
 #findings-workbench .fw-bin .fw-share{font-size:.65rem}
}
#fw-severity-key li:before{content:'';background:var(--level);width:8px;height:8px;border-radius:50%}
#findings-workbench .fw-next-step{background:#0c2833;border-left:3px solid #88d8c8;padding:12px 14px;border-radius:0 8px 8px 0}
#findings-workbench .fw-next-step strong{font-size:.95rem;color:#dcf8f2;line-height:1.45}
#findings-workbench .fw-next-step p{margin:.4rem 0 0;color:#b5d3de;font-size:.78rem}
#findings-workbench .fw-plain-words{background:#14233a;border-left:3px solid #9fb8ff;padding:12px 14px;border-radius:0 8px 8px 0;margin-bottom:10px}
#findings-workbench .fw-plain-words strong{font-size:.8rem;color:#c9d6ff;text-transform:uppercase;letter-spacing:.06em}
#findings-workbench .fw-plain-words p{margin:.35rem 0 0;color:#e4ebff;font-size:.9rem;line-height:1.45}
#findings-workbench .fw-guide-details>summary{color:#bce4e2;cursor:pointer;padding:10px 0;font-size:.85rem}
#findings-workbench .fw-guide-details>.fw-ai-readout{margin:10px 0}
@media(max-width:900px){#fw-brief{grid-template-columns:1fr;padding:14px}}
@media(prefers-reduced-motion:reduce){#findings-workbench *{transition:none!important;transform:none!important}.containment-caution::backdrop{backdrop-filter:none}}
.containment-caution{color:#e6eef0;background:#0c202b;border:1px solid #bc8b5c;border-top:3px solid #e5b36e;border-radius:12px;padding:28px;width:min(600px,calc(100% - 28px));max-height:calc(100dvh - 40px);overflow:auto;box-shadow:0 24px 100px #0009}.containment-caution::backdrop{background:#020b12c9;backdrop-filter:blur(3px)}.containment-caution h2{font-size:1.6rem;line-height:1.25;margin:8px 0 18px}.containment-caution h3{font-size:.9rem;margin:22px 0 6px}.containment-caution p,.containment-caution li{font-size:.86rem;line-height:1.6;color:#c0d1d8}.containment-caution p.caution-ip{font:600 1.3rem ui-monospace,monospace;color:#f4d0a2;overflow-wrap:anywhere}.caution-scope{display:flex;justify-content:space-between;gap:14px;padding:13px 0;border-block:1px solid #42535b;color:#e6c38e;font-size:.85rem}.caution-ack{display:flex!important;flex-direction:row!important;align-items:start;gap:12px;margin:20px 0;font-size:.9rem;line-height:1.6;color:#e8eef0}.caution-ack input{accent-color:#edbe80;width:20px!important;min-width:20px;min-height:20px!important;margin:3px 0}.caution-actions{display:flex;gap:10px;justify-content:flex-end;margin-top:20px}.caution-actions button{min-height:44px;font:600 .85rem system-ui,sans-serif;border:1px solid #59717b;border-radius:7px;color:#e4edef;background:#142e3a;padding:10px 16px;cursor:pointer}.caution-actions #caution-confirm{background:#e8b67b;color:#231a0e;border-color:#e8b67b}.caution-actions #caution-confirm:disabled{opacity:.4;cursor:default}.containment-caution :focus-visible{outline:2px solid #e8c58d;outline-offset:4px}

'''

CAUTION_JS = r'''
(()=>{
 const el=id=>document.getElementById(id),dialog=el('containment-caution');
 if(dialog?.getAttribute?.('aria-labelledby')!=='caution-title'||typeof dialog.showModal!=='function')return;
 let active=null,timer=null;
 function finish(confirmed,restore=true){if(!active)return;const old=active;active=null;clearTimeout(timer);timer=null;dialog.close();el('caution-ack').checked=false;el('caution-confirm').disabled=true;if(restore&&old.focus?.isConnected)old.focus.focus({preventScroll:true});old.resolve(confirmed);}
 function check(){if(!active)return false;let valid=false;try{valid=active.options.validate()===true&&Date.parse(active.options.expiresAt)>Date.now();}catch(_){}if(!valid){finish(false,false);return false;}el('caution-confirm').disabled=!el('caution-ack').checked;el('caution-expiry').textContent='Preview valid for '+Math.max(0,Math.ceil((Date.parse(active.options.expiresAt)-Date.now())/1000))+' seconds. No change until you confirm.';return true;}
 function schedule(owner){
   timer=setTimeout(()=>{
     if(active!==owner)return;
     timer=null;
     if(check()&&active===owner)schedule(owner);
   },250);
 }
 window.MegalodonCaution={open(options){if(active)finish(false);if(!options||typeof options.validate!=='function'||typeof options.ip!=='string'||!options.ip||!options.planId||!Number.isFinite(Date.parse(options.expiresAt)))return Promise.resolve(false);return new Promise(resolve=>{active={options,resolve,focus:document.activeElement};el('caution-ip').textContent=options.ip;el('caution-effect').textContent=options.effect||'Drop packets to and from this single address on this PC for five minutes.';el('caution-services').replaceChildren(...(options.services?.length?options.services:['No confirmed application identity is available.']).slice(0,12).map(value=>{const n=document.createElement('li');n.textContent=value;return n;}));el('caution-unknowns').textContent=(options.unknowns?.length?options.unknowns.join(' '):'Dependencies and the person behind an address may be unknown. A VPN or proxy may hide the original source.');el('caution-ack').checked=false;el('caution-confirm').disabled=true;if(!check())return;dialog.showModal();el('caution-title').focus({preventScroll:true});dialog.scrollTop=0;schedule(active);});},invalidate(owner){if(active&&(!owner||active.options.owner===owner))finish(false,false);}};
 el('caution-cancel').addEventListener('click',()=>finish(false));dialog.addEventListener('keydown',event=>{if(event.key!=='Tab'||!active||!dialog.open)return;const controls=[el('caution-ack'),el('caution-cancel'),el('caution-confirm')].filter(n=>!n.disabled&&!n.hidden),index=controls.indexOf(document.activeElement);if(index===-1||event.shiftKey&&index===0||!event.shiftKey&&index===controls.length-1){event.preventDefault();controls[event.shiftKey?controls.length-1:0]?.focus();}});dialog.addEventListener('cancel',event=>{event.preventDefault();finish(false);});el('caution-form').addEventListener('submit',event=>{event.preventDefault();});el('caution-ack').addEventListener('change',check);el('caution-confirm').addEventListener('click',()=>{if(check()&&el('caution-ack').checked)finish(true);});document.addEventListener('visibilitychange',()=>{if(document.hidden)finish(false,false);});
})();
'''


FINDINGS_JS = r'''
(()=>{
 const el=id=>document.getElementById(id),root=el('findings-workbench');
 if(root?.getAttribute?.('data-findings-owned')!=='true'||typeof root.querySelectorAll!=='function'||typeof MutationObserver!=='function')return;
 const workspace=el('workspace-findings'),S={feed:null,detail:null,selected:null,scope:null,cursor:null,history:[],page:1,query:'',reviewFilter:'all',limit:25,dirty:false,stale:true,pending:false,reading:false,serial:0,timer:null,plan:null,planRequest:null,actionRequest:null,renderKey:'',aiKey:'',queueKey:'',targetKey:'',factKey:'',packetKey:'',blockKey:'',receipt:null,groups:[],cluster:0,pickerKey:'',readAgain:false,navigating:false,feedPage:null,lastOk:0,packetHandoff:null};
 const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v),text=(v,n=2048)=>typeof v==='string'&&v.length<=n&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(v),stamp=v=>text(v,40)&&/Z$/.test(v)&&Number.isFinite(Date.parse(v)),hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v),id=v=>typeof v==='string'&&/^(detector:[a-f0-9]{32}:\d+|sensor:[a-f0-9]{32}:\d+|pattern:[a-f0-9]{32})$/.test(v),list=(v,n=64)=>Array.isArray(v)&&v.length<=n,strings=(v,n=64)=>list(v,n)&&v.every(s=>text(s)),token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{32,128}$/.test(v);
 const reviewLabels={unreviewed:'No assessment returned',expected:'Expected activity',investigate:'Investigate',incorrect:'Incorrect match'};
 const ruledOut=Object.freeze(roomCatalog.ruled_out_by),plainWords=Object.freeze(roomCatalog.plain_words);
 const kinds={detector:'Packet detector',sensor:'Sensor alert',pattern:'Pattern candidate'},date=v=>stamp(v)?new Date(v).toLocaleString():'Unknown time',utc=v=>stamp(v)?v.replace('T',' ').replace(/\.\d+Z$/,' UTC').replace('Z',' UTC'):'Unknown';
 function node(tag,value,cls){const n=document.createElement(tag);if(value!==undefined)n.textContent=String(value);if(cls)n.className=cls;return n;}
 function summary(v){return object(v)&&id(v.id)&&v.id.startsWith(v.kind+':')&&Object.hasOwn(kinds,v.kind)&&text(v.source,256)&&text(v.source_role,512)&&text(v.title,512)&&['critical','high','medium','low','unknown'].includes(v.severity)&&text(v.severity_basis,2048)&&stamp(v.observed_at)&&(v.subject===null||text(v.subject,256))&&text(v.summary,4096)&&['unreviewed','expected','investigate','incorrect'].includes(v.review_state)&&strings(v.evidence_refs);}
 function bounded(v,depth=0){if(depth>5)return false;if(v===null||typeof v==='boolean'||typeof v==='number'&&Number.isFinite(v)||text(v,4096))return true;if(list(v,64))return v.every(x=>bounded(x,depth+1));return object(v)&&Object.keys(v).length<=64&&Object.entries(v).every(([k,x])=>text(k,128)&&bounded(x,depth+1));}
 function validLinkedPacket(detail){
   const packet=detail.linked_packet;
   if(packet==null)return detail.conversation==null&&detail.capture===undefined;
   if(detail.finding.kind!=='detector'||!validRoomPacket(packet))return false;
   const segment=detail.finding.id.split(':')[1],ref=segment+':'+packet.id;
   if(detail.capture!==undefined&&(!validRoomCapture(detail.capture)||detail.capture.segment!==segment
       ||!roomCaptureMatches(packet,detail.capture)))return false;
   return detail.evidence_refs.includes(ref)&&detail.finding.evidence_refs.includes(ref)
     &&validConversation(detail.conversation,packet);
 }
 function validConversation(view,anchor){
   if(view==null)return true;
   if(!['TCP','UDP'].includes(anchor.protocol)||anchor.src_port===null||anchor.dst_port===null
       ||!referenceExactKeys(view,['interface','start','end','truncated','records'])
       ||!text(view.interface,128)||[...view.interface].length>64||!view.interface.trim()||/[\x00-\x1f\x7f]/.test(view.interface)
       ||!roomStamp(view.start)||!roomStamp(view.end)||typeof view.truncated!=='boolean'||!list(view.records,24))return false;
   const start=Date.parse(view.start),end=Date.parse(view.end),at=Date.parse(anchor.observed_at);
   if(start>at||end<at||at-start>15000||end-at>15000)return false;
   const ids=new Set([anchor.id]);
   for(const row of view.records){
     if(!referenceExactKeys(row,['id','observed_at','byte_count','direction','tcp_flags'])
         ||!['forward','reverse'].includes(row.direction)||ids.has(row.id)
         ||!validRoomPacket({...anchor,id:row.id,observed_at:row.observed_at,byte_count:row.byte_count,tcp_flags:row.tcp_flags})
         ||Date.parse(row.observed_at)<start||Date.parse(row.observed_at)>end)return false;
     ids.add(row.id);
   }
   return true;
 }
 function validReferenceContext(v){
   if(v===undefined)return true; // Older saved/API projections have no local context.
   if(!object(v)||!referenceExactKeys(v,['state','reference'])||!['available','no_match','not_mapped','unavailable'].includes(v.state))return false;
   if(v.state!=='available')return v.reference===null;
   const r=v.reference,fields={id:160,source:32,edition:96,identifier:96,title:240,url:512};
   return object(r)&&referenceExactKeys(r,[...Object.keys(fields),'context_only'])&&r.context_only===true
     &&Object.entries(fields).every(([k,n])=>text(r[k],n)&&r[k].length>0&&/^[^\x00-\x1f\x7f]+$/.test(r[k]))
     &&['attack','atlas','d3fend','owasp','kev'].includes(r.source)&&r.url.startsWith('https://');
 }
 function detail(v){if(v===null)return true;const a=v?.analysis,i=v?.impact;return object(v)&&summary(v.finding)&&hash(v.context_sha256)&&object(v.facts)&&bounded(v.facts)&&strings(v.evidence_refs)&&validLinkedPacket(v)&&validReferenceContext(v.reference_context)&&strings(v.gaps)&&object(a)&&['not_requested','running','ready','failed','cancelled','invalidated'].includes(a.state)&&['explanation','alternative','missing','model','model_digest'].every(k=>a[k]===null||text(a[k],16384))&&strings(a.citations,64)&&list(a.references,32)&&a.references.every(r=>object(r)&&bounded(r))&&a.context_sha256===v.context_sha256&&text(a.message,4096)&&object(i)&&text(i.effect,2048)&&i.duration_seconds===300&&i.preview_seconds===60&&strings(i.caution,32)&&strings(i.unknowns,32)&&list(i.targets,32)&&i.targets.every(t=>object(t)&&text(t.ip,64)&&t.ip.length&&typeof t.eligible==='boolean'&&text(t.reason,2048)&&list(t.observed_ports,64)&&t.observed_ports.every(p=>object(p)&&bounded(p))&&list(t.observed_services,64)&&t.observed_services.every(p=>object(p)&&bounded(p))&&strings(t.observed_peers,64));}
 function defense(v){return object(v)&&v.schema==='megalodon-defense-v1'&&token(v.token)&&typeof v.audit_ready==='boolean'&&object(v.job)&&['idle','running','finished','failed'].includes(v.job.state)&&text(v.job.message,2048)&&list(v.plans,64)&&list(v.recent,64)&&list(v.active,64)&&v.active.every(r=>object(r)&&text(r.ip,64)&&['applied','expiry_elapsed','needs_review'].includes(r.state)&&stamp(r.expires_at)&&typeof r.verified==='boolean');}
 const reviewBlocks={OWNER_MODEL_BINDING_NOT_RECORDED:['Analysis paused','No model is approved for live review (UNBOUND · OWNER_MODEL_BINDING_NOT_RECORDED). Saving or testing a model cannot lift this hold.'],DISABLED:['AI disabled','Local AI is disabled in saved settings. Saving settings does not authorize a model binding.'],REVIEW_UNAVAILABLE:['Analysis unavailable','Local AI review admission is unavailable. No review was queued.'],UNKNOWN:['Availability unknown','This view did not report local review admission. Refresh or update the HUD; a saved model is not proof that review is available.']};
 function reviewBlock(){const model=S.feed?.model;if(model?.release_hold===true)return 'OWNER_MODEL_BINDING_NOT_RECORDED';return model&&Object.hasOwn(model,'review_block')?model.review_block:'UNKNOWN';}
 function checked(v){if(!object(v)||v.schema!=='megalodon-findings-v1'||!stamp(v.generated_at)||!['available','empty','partial','unavailable'].includes(v.state)||!token(v.token)||!object(v.scope)||!stamp(v.scope.start)||!stamp(v.scope.end)||!['all','detector','sensor','pattern'].includes(v.scope.source)||!['all','critical','high','medium','low','unknown'].includes(v.scope.severity)||!list(v.items,50)||!v.items.every(summary)||new Set(v.items.map(x=>x.id)).size!==v.items.length||!object(v.page)||!Number.isSafeInteger(v.page.returned)||v.page.returned!==v.items.length||!(v.page.next_cursor===null||text(v.page.next_cursor,4096))||!strings(v.gaps,256)||!detail(v.selected)||!(v.selection_message===null||text(v.selection_message,2048))||!object(v.job)||!['idle','running','ready','failed','cancelled'].includes(v.job.state)||!text(v.job.message,4096)||!defense(v.defense)||!object(v.model)||!(v.model.name===null||text(v.model.name,256))||!(v.model.digest===null||text(v.model.digest,256))||!hash(v.model.settings_sha256)||(Object.hasOwn(v.model,'review_block')&&v.model.review_block!==null&&!['OWNER_MODEL_BINDING_NOT_RECORDED','DISABLED','REVIEW_UNAVAILABLE'].includes(v.model.review_block))||(Object.hasOwn(v.model,'release_hold')&&typeof v.model.release_hold!=='boolean'))throw Error('Findings data could not be validated.');if(Date.now()-Date.parse(v.generated_at)>15000||Date.now()-Date.parse(v.generated_at)<-5000)throw Error('Returned Findings snapshot is stale. Refresh before taking action.');if(v.scope.source!==S.scope.source||v.scope.severity!==S.scope.severity||Date.parse(v.scope.start)!==Date.parse(S.scope.start)||Date.parse(v.scope.end)!==Date.parse(S.scope.end))throw Error('Returned findings scope no longer matches this view.');if(v.selected&&v.selected.finding.id!==S.selected)throw Error('Selected evidence no longer matches this view.');return v;}
 function invalidate(){const hadPreview=Boolean(S.plan||S.planRequest);S.plan=null;S.planRequest=null;window.MegalodonCaution?.invalidate('findings');if(hadPreview)el('fw-action-status').textContent='Preview is no longer current. Evidence, scope or model changed, or its time limit expired. Request a fresh preview.';}
 const visible=()=>!document.hidden&&!workspace.hidden;
 const connected=()=>S.feed&&!S.stale&&Date.now()-S.lastOk<15000&&Date.now()-Date.parse(S.feed.generated_at)<15000&&Date.now()-Date.parse(S.feed.generated_at)>=-5000;
 const fresh=()=>connected()&&!S.dirty&&S.feed.state!=='unavailable';
 const canRelease=ip=>Boolean(connected()&&!S.pending&&visible()&&S.feed.defense.audit_ready&&S.feed.defense.job.state!=='running'&&S.feed.defense.active.some(r=>r.ip===ip&&['applied','expiry_elapsed','needs_review'].includes(r.state)));
 const selectedTarget=()=>S.detail?.impact.targets.find(t=>t.ip===el('fw-target').value)||null;
 const identity=()=>JSON.stringify([S.scope,S.cursor,S.selected,S.detail?.context_sha256,S.feed?.model.settings_sha256,el('fw-target').value]);
 function canAct(){return fresh()&&!S.pending&&S.detail&&S.detail.finding.id===S.selected&&visible();}
 function planValid(){const p=S.plan,t=selectedTarget();return Boolean(canAct()&&p&&t?.eligible&&p.ip===t.ip&&p.binding===identity()&&Date.parse(p.expires_at)>Date.now()&&S.feed.defense.audit_ready&&S.feed.defense.job.state!=='running'&&S.feed.defense.plans.some(r=>object(r)&&r.id===p.id&&r.ip===p.ip&&r.expires_at===p.expires_at));}
 async function request(payload){const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);try{let path='/api/findings';const options={method:payload?'POST':'GET',headers:payload?{'Content-Type':'application/json','X-Megalodon-Findings-Token':S.feed.token}:{'X-Megalodon-Check':'1'},credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store',signal:controller.signal};if(payload)options.body=JSON.stringify(payload);else{const q=new URLSearchParams({...S.scope,limit:String(S.limit)});if(S.cursor)q.set('cursor',S.cursor);if(S.selected)q.set('selected',S.selected);path+='?'+q;}const r=await fetch(path,options);if(Number(r.headers.get('content-length'))>1048576)throw Error('Findings response exceeded its display limit.');const raw=await r.text();if(raw.length>1048576)throw Error('Findings response exceeded its display limit.');const value=JSON.parse(raw);if(!r.ok)throw Error(text(value.error,2048)?value.error:'Findings request was not accepted.');return value;}finally{clearTimeout(timer);}}
 function setStatus(message,state){if(el('fw-status').textContent!==message)el('fw-status').textContent=message;el('fw-status').dataset.state=state;}
 function conversationPacketLabel(protocol,flags){
   if(protocol!=='TCP'||!flags.length)return protocol;
   const recorded=flags.join(', ');
   if(flags.includes('RST'))return `Reset (${recorded})`;
   if(flags.includes('SYN'))return flags.includes('ACK')?`Connection attempt acknowledged (${recorded})`:`Connection attempt (${recorded})`;
   if(flags.includes('FIN'))return `Close requested (${recorded})`;
   return recorded;
 }
 function conversationMicros(stamp){
   // The validated UTC timestamp preserves up to six fractional digits. Keep
   // the sub-millisecond remainder instead of rounding with Date.parse alone.
   const [second,fraction='']=stamp.slice(0,-1).split('.');
   return BigInt(Date.parse(second+'Z'))*1000n+BigInt(fraction.padEnd(6,'0'));
 }
 function conversationOffset(stamp,anchor){
   const delta=conversationMicros(stamp)-conversationMicros(anchor);
   if(delta===0n)return '0 µs';
   const sign=delta<0n?'−':'+',absolute=delta<0n?-delta:delta;
   if(absolute<1000n)return `${sign}${absolute} µs`;
   if(absolute<1000000n)return `${sign}${absolute/1000n}.${String(absolute%1000n).padStart(3,'0')} ms`;
   return `${sign}${absolute/1000000n}.${String(absolute%1000000n).padStart(6,'0')} s`;
 }
 function orderedPackets(anchor,view){
   return [...view.records,anchor].sort((a,b)=>
     roomPacketTimeKey(a.observed_at).localeCompare(roomPacketTimeKey(b.observed_at))
     ||(BigInt(a.id)<BigInt(b.id)?-1:BigInt(a.id)>BigInt(b.id)?1:0));
 }
 function conversation(detail,key,changed){
   const anchor=detail?.linked_packet,view=detail?.conversation,panel=el('fw-conversation');
   if(changed||!view)panel.open=false;
   panel.hidden=!view;
   el('fw-conversation-unavailable').hidden=!anchor||Boolean(view);
   const coverageNote=view?roomPacketCoverageNote(anchor,detail.capture):'';
   const contentKey=view?JSON.stringify([key,view,coverageNote]):'';
   if(S.conversationKey===contentKey)return;
   S.conversationKey=contentKey;
   const list=el('fw-conversation-packets'),reply=el('fw-conversation-reply'),coverage=el('fw-conversation-coverage');
   list.replaceChildren();
   reply.textContent='';
   coverage.textContent='';
   const source=el('fw-conversation-source'),destination=el('fw-conversation-destination');
   const total=el('fw-conversation-total'),forward=el('fw-conversation-forward'),back=el('fw-conversation-reverse');
   for(const field of [source,destination,total,forward,back])field.textContent='';
   if(!view)return;
   source.textContent=roomEndpoint(anchor.src_ip,anchor.src_port);
   destination.textContent=roomEndpoint(anchor.dst_ip,anchor.dst_port);
   const reverseCount=view.records.filter(row=>row.direction==='reverse').length;
   total.textContent=String(view.records.length+1);
   forward.textContent=String(view.records.length+1-reverseCount);
   back.textContent=String(reverseCount);
   reply.textContent=reverseCount>0?'Traffic observed in both directions.':'Reply unknown. No reverse packet is shown in this window.';
   const limited=view.truncated?' Only the nearest 12 matching packets on each side are shown.':'';
   const status=anchor.run_status==='running'?' This recording is still running.':` Ingestion outcome: ${roomPacketOutcome(anchor)}.`;
   coverage.textContent=`Interface ${view.interface} · one recording run · up to 15 seconds before and after the linked packet.${status}${limited} ${coverageNote} Matching endpoints can include more than one exchange.`;
   const records=orderedPackets({...anchor,direction:'forward'},view);
   list.replaceChildren(...records.map(row=>{
     const linked=row.id===anchor.id;
     const direction=row.direction==='reverse'?'Destination to source':'Source to destination';
     const label=conversationPacketLabel(anchor.protocol,row.tcp_flags);
     const entry=node('li');entry.dataset.direction=row.direction;entry.dataset.record=row.id;
     const when=node('div',undefined,'fw-conversation-time'),time=node('time',row.observed_at.replace('T',' ').replace(/Z$/,' UTC'));
     time.dateTime=row.observed_at;
     when.append(time,node('span',conversationOffset(row.observed_at,anchor.observed_at),'fw-conversation-offset'),node('span',`Record ${row.id}`));
     const flow=node('div',undefined,'fw-conversation-flow');flow.setAttribute('aria-hidden','true');
     flow.append(node('span',undefined,'fw-conversation-dot'),node('span',row.direction==='reverse'?'←':'→','fw-conversation-arrow'),node('span',undefined,'fw-conversation-dot'));
     const description=node('div',undefined,'fw-conversation-description');
     if(linked){entry.dataset.anchor='true';description.append(node('span','Linked packet','fw-conversation-anchor'));}
     description.append(node('strong',direction),node('span',label),node('span',`${row.byte_count} reported bytes`));
     entry.append(when,flow,description);
     return entry;
   }));
 }
 function linkedPacket(){
   const detail=fresh()&&visible()&&S.detail?.finding.id===S.selected?S.detail:null;
   const packet=detail?.linked_packet, panel=el('fw-linked-packet');
   el('fw-linked-packet-unavailable').hidden=detail?.finding.kind!=='detector'||Boolean(packet);
   const key=packet?JSON.stringify([detail.finding.id,detail.context_sha256,packet]):'';
   const changed=key!==S.packetKey;
   const finished=packet&&S.packetView?.findingId===detail.finding.id&&packetRunFinished(S.packetView.packet,packet);
   conversation(detail,key,changed&&!finished);
   const captureKey=detail?.capture?JSON.stringify(detail.capture):'';
   if(changed||captureKey!==(S.captureKey??'')){
     S.captureKey=captureKey;
     renderRoomPacketFields(el('fw-linked-packet-fields'),packet,detail?.capture);
   }
   if(!changed)return;
   S.packetKey=key;
   S.packetView=packet?{findingId:detail.finding.id,packet}:null;
   if(finished)return;
   const focused=panel.contains(document.activeElement);
   panel.open=false;
   panel.hidden=!packet;
   if(focused&&visible())el('fw-case-title').focus({preventScroll:true});
 }
 // Keep the overview bound to the same validated, fresh selected finding.
 function investigationDetail(){return fresh()&&visible()&&S.detail?.finding.id===S.selected?S.detail:null;}
 function investigationTimeKey(value){
   const match=/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?Z$/.exec(value);
   return match&&(typeof roomStamp!=='function'||roomStamp(value))?match[1]+'.'+(match[2]||'').padEnd(6,'0'):null;
 }
 // Context is local to this selection. A shared address is not an incident link.
 let nearbyFinding=null;
 function nearbyEvents(p,v){
   const start=investigationTimeKey(v.start),end=investigationTimeKey(v.end);
   const includes=(ip,at)=>{
     if(ip!==p.src_ip&&ip!==p.dst_ip)return false;
     const key=investigationTimeKey(at);
     return key&&key>=start&&key<=end;
   };
   const rows=[];
   for(const item of S.feed.items){
     if(item.kind==='sensor'&&includes(item.subject,item.observed_at)){
       rows.push({kind:'sensor',at:item.observed_at,label:'Nearby sensor alert · unlinked',
         description:item.source+' · '+item.title});
     }
   }
   const actions={plan_containment:'Containment plan',apply_containment:'Containment request',release_containment:'Release request'};
   let omitted=0;
   for(const row of S.feed.defense.recent){
     if(!object(row)||typeof row.action!=='string'||!Object.hasOwn(actions,row.action)||
        !text(row.timestamp,27)||!investigationTimeKey(row.timestamp)||
        !text(row.receipt_id,36)||!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(row.receipt_id)||
        !text(row.ip,45)||!['failed','not_attempted',row.action==='plan_containment'?'awaiting_confirmation':'applied'].includes(row.state)){
       omitted++;continue;
     }
     if(includes(row.ip,row.timestamp)){
       rows.push({kind:'response',at:row.timestamp,label:'Nearby response record · unlinked',
         description:actions[row.action]+' · recorded state: '+row.state.replaceAll('_',' ')});
     }
   }
   rows.sort((a,b)=>investigationTimeKey(a.at).localeCompare(investigationTimeKey(b.at)));
   return {rows:rows.slice(0,8),total:rows.length,omitted};
 }
 function investigationTimeline(){
   const d=investigationDetail(),p=d?.linked_packet,v=d?.conversation;
   const panel=el('fw-investigation'),events=el('fw-investigation-events'),scope=el('fw-investigation-scope'),coverage=el('fw-investigation-coverage');
   const packetButton=el('fw-investigation-packet'),conversationButton=el('fw-investigation-conversation');
   const toggle=el('fw-context-toggle'),note=el('fw-context-note');
   if(!v||nearbyFinding!==d.finding.id)nearbyFinding=null;
   const context=nearbyFinding?nearbyEvents(p,v):null;
   const pattern=d?.finding.kind==='pattern'&&d.facts.rule==='REGULAR_INTERVAL';
   const key=JSON.stringify(d?[d.finding,d.evidence_refs,pattern?d.facts.recorded_evidence:null,
     pattern?d.cadence_connection:null,p,v,d.capture,context]:null);
   if(S.investigationKey===key)return;
   const focused=document.activeElement;
   if(focused===toggle&&visible()&&(!v||S.investigationFinding!==d?.finding.id))el('fw-case-title').focus({preventScroll:true});
   toggle.hidden=!v;toggle.setAttribute('aria-pressed',String(Boolean(context)));
   note.hidden=!context;note.textContent='';
   if(visible()&&((focused===packetButton&&!p)||(focused===conversationButton&&!v)||(S.investigationFinding&&S.investigationFinding!==d?.finding.id&&(focused===packetButton||focused===conversationButton))))el('fw-case-title').focus({preventScroll:true});
   S.investigationKey=key;S.investigationFinding=d?.finding.id;
   panel.hidden=!d;packetButton.hidden=!p;conversationButton.hidden=!v;events.replaceChildren();scope.textContent='';coverage.textContent='';
   cadence(pattern?d:null);
   if(!d)return;
   const milestones=[{kind:'finding',at:d.finding.observed_at,label:'Finding recorded',description:d.finding.title}];
   if(p)milestones.push({kind:'linked',at:p.observed_at,label:'Linked packet recorded',description:'Record '+p.id});
   if(v){
     // Include only the boundaries of the returned sequence, and the anchor
     // above. The existing conversation disclosure owns the detailed list.
     const rows=orderedPackets(p,v);
     const first=rows[0],last=rows[rows.length-1];
     if(first.id!==p.id)milestones.push({kind:'neighbor',at:first.observed_at,label:'Earliest returned packet',description:'Record '+first.id});
     if(last.id!==p.id&&last.id!==first.id)milestones.push({kind:'neighbor',at:last.observed_at,label:'Latest returned packet',description:'Record '+last.id});
     scope.textContent=rows.length+' returned packet'+(rows.length===1?'':'s')+' · one recording run · '+(v.truncated?'bounded selection capped':'bounded conversation window');
     coverage.textContent=rows.length===1?'Only the linked packet was returned; other packets may be missing. ':'';
     coverage.textContent+=(p.run_status==='running'?'Recording is still running. ':`Ingestion outcome: ${roomPacketOutcome(p)}. `)+roomPacketCoverageNote(p,d.capture);
   }else if(p){
     scope.textContent='Finding and linked packet only · conversation detail unavailable.';
     coverage.textContent=(p.run_status==='running'?'Recording is still running. ':`Ingestion outcome: ${roomPacketOutcome(p)}. `)+roomPacketCoverageNote(p,d.capture);
   }else{
     scope.textContent=d.finding.kind==='detector'?'Linked packet unavailable · retained finding only.':'Retained finding only · no linked packet projection.';
     coverage.textContent='Packet and conversation coverage not established.';
   }
   if(context){
     milestones.push(...context.rows);
     note.textContent='Showing '+context.rows.length+' of '+context.total+' nearby records, earliest first. '+
       'Page alerts and recent containment records share a packet address and fall within this window. '+
       'These may be unrelated. History is partial. Current protection is unknown.'+
       (context.omitted?' Other or incomplete response records omitted: '+context.omitted+'.':'')+
       ' Capture losses have no event times here.';
   }
   if(milestones.every(x=>investigationTimeKey(x.at)))milestones.sort((a,b)=>investigationTimeKey(a.at).localeCompare(investigationTimeKey(b.at)));
   else scope.textContent+=' Timestamp format prevents exact ordering; displayed in evidence order.';
   events.replaceChildren(...milestones.map(m=>{
     const entry=node('li');entry.dataset.kind=m.kind;
     const label=node('strong',m.label,'fw-investigation-event-label'),when=node('time',m.at.replace('T',' ').replace(/Z$/,' UTC'),'fw-investigation-time');when.dateTime=m.at;
     entry.append(label,when,node('span',m.description,'fw-meta'));
     if(m.kind==='finding'){
       const n=d.evidence_refs.length;
       entry.append(node('div',d.finding.source+' · '+(d.finding.severity==='unknown'?'Severity unknown':d.finding.severity+' severity')+
         ' · '+n+' retained reference'+(n===1?'':'s'),'fw-meta'));
     }
     return entry;
   }));
 }
 // Detached reference snapshots only. No imported row enters the active feed.
 const caseSchema='megalodon-case-v1',caseLimit=12,caseRows=[];
 const caseChoice=el('fw-file-choice'),caseMessage=el('fw-file-status');
 const conclusions=['unresolved','expected','investigate','insufficient'];
 function validCaseRow(r){
   return object(r)&&text(r.id,64)&&id(r.id)&&typeof roomStamp==='function'&&roomStamp(r.observed_at)
     &&['critical','high','medium','low','unknown'].includes(r.severity)
     &&typeof r.review_state==='string'&&Object.hasOwn(reviewLabels,r.review_state);
 }
 function caseRow({id,observed_at,severity,review_state}){return {id,observed_at,severity,review_state};}
 function caseOrder(a,b){
   const left=investigationTimeKey(a.observed_at),right=investigationTimeKey(b.observed_at);
   return left<right?-1:left>right?1:a.id.localeCompare(b.id);
 }
 function caseCandidate(){
   const f=investigationDetail()?.finding;
   return f&&!S.pending&&!S.navigating&&caseRows.length<caseLimit&&validCaseRow(f)
     &&!caseRows.some(r=>r.id===f.id)?f:null;
 }
 function deskSelection(){
   return !S.pending&&!S.navigating?investigationDetail()?.finding:null;
 }
 for(const [control,target] of [['fw-desk-time','fw-investigation-title'],['fw-desk-evidence','fw-evidence-context-title']]){
   el(control).addEventListener('click',()=>{
     if(!deskSelection())return;
     const heading=el(target);
     heading.tabIndex=-1;heading.focus();heading.scrollIntoView?.({block:'nearest'});
   });
 }
 el('fw-desk-sim').addEventListener('click',()=>{
   const button=el('ids-toggle');
   if(button.getAttribute('aria-expanded')!=='true')button.click();
   const simulation=el('ids-impact');
   simulation.open=true;
   simulation.querySelector('summary').focus();
   simulation.scrollIntoView?.({block:'nearest'});
 });
 function caseControls(){
   const selected=deskSelection();
   el('fw-desk-time').disabled=el('fw-desk-evidence').disabled=!selected;
   const status=selected?kinds[selected.kind]+' · '+selected.severity+' · '+
      (caseRows.some(r=>r.id===selected.id)?'ID in case':'ID outside case'):'No current selection';
   if(el('fw-desk-state').textContent!==status)el('fw-desk-state').textContent=status;
   el('fw-file-add').disabled=!caseCandidate();
   el('fw-file-load').disabled=caseRows.length>0;
   caseChoice.disabled=el('fw-file-report').disabled=el('fw-file-save').disabled=!caseRows.length;
 }
 function caseRender(message){
   caseRows.sort(caseOrder);
   el('fw-file-count').textContent=caseRows.length+' of '+caseLimit;
   el('fw-file-list').replaceChildren(...caseRows.map((r,i)=>{
     const entry=node('li'),info=node('div'),remove=node('button','Remove');
     info.append(node('strong',kinds[r.id.split(':')[0]]+' · '+r.severity+' · '+reviewLabels[r.review_state]),
       node('span',r.observed_at),node('span',r.id));
     remove.type='button';remove.setAttribute('aria-label','Remove reference '+(i+1));
     remove.addEventListener('click',()=>{
       caseRows.splice(i,1);caseChoice.value='unresolved';
       caseRender('Reference removed. Review the conclusion again.');
       el('fw-file').querySelector('summary').focus();
     });
     entry.append(info,remove);return entry;
   }));
   caseMessage.textContent=message;caseControls();
 }
 function caseJSON(rows,conclusion){
   return JSON.stringify({schema:caseSchema,conclusion,references:rows.map(caseRow)},null,2);
 }
 el('fw-file-add').addEventListener('click',()=>{
   const f=caseCandidate();
   if(!f){caseControls();caseMessage.textContent='Choose a fresh finding that is not already in this case.';return;}
   caseRows.push(caseRow(f));caseChoice.value='unresolved';
   caseRender('Snapshot added. Review the conclusion before downloading.');
 });
 el('fw-file-load').addEventListener('click',()=>{
   if(caseRows.length)return;
   const input=el('fw-file-json');
   try{
     if(input.value.length>8192)throw Error();
     const raw=input.value.trim(),file=JSON.parse(raw),rows=file.references;
     // Round-trip the fixed export format to reject extra or duplicated keys.
     if(!list(rows,caseLimit)||!rows.length||!rows.every(validCaseRow)||
        new Set(rows.map(r=>r.id)).size!==rows.length||!conclusions.includes(file.conclusion)||
        raw!==caseJSON(rows,file.conclusion))throw Error();
     caseRows.push(...rows.map(caseRow));caseChoice.value=file.conclusion;input.value='';
     caseRender('Unverified file reopened locally. References have not been checked against this computer.');
   }catch{caseMessage.textContent='Cannot reopen. Paste an unchanged MEGALODON case download.';}
 });
 // Only fixed labels and validated reference fields enter the standalone document.
 function caseReport(){
   const conclusion={unresolved:'Unresolved',expected:'Expected activity',investigate:'Investigate further',insufficient:'Insufficient evidence'};
   const escapeText=value=>value.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
   const rows=caseRows.map(r=>`<li><strong>${escapeText(kinds[r.id.split(':')[0]])}</strong>
     · ${escapeText(r.severity)} · ${escapeText(reviewLabels[r.review_state])}
     <div>${escapeText(r.observed_at)}</div><code>${escapeText(r.id)}</code></li>`).join('');
   return `<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>MEGALODON incident case</title><style>
    @page{margin:16mm}body{font:16px/1.45 system-ui,sans-serif;color:#142737;max-width:46rem;margin:auto;padding:1rem}
    header{border-top:5px solid #126760;padding-top:1rem}h1{margin:.4rem 0}h2{font-size:1.1rem;break-after:avoid}
    li{break-inside:avoid;border-top:1px solid #9bb5bd;padding:.65rem 0}li::marker,small{color:#125c57;font-weight:bold}
    code,li div{overflow-wrap:anywhere;font: .9em/1.5 monospace}
    @media print{body{font-size:10pt;padding:0}li{padding:5pt 0}}
    </style></head><body><header><small>MEGALODON · PRIVATE</small><h1>Incident case</h1>
    <p>Operator conclusion · <strong>${conclusion[caseChoice.value]}</strong></p></header>
    <p>Unverified reference snapshots. Grouping does not establish a common cause or authorize a response.
    The report excludes nearby records, sensor coverage and simulations.</p>
    <h2>References in UTC order (${caseRows.length})</h2><ol>${rows}</ol></body></html>`;
 }
 function downloadCase(report){
   if(!caseRows.every(validCaseRow))return;
   if(!caseRows.length||!conclusions.includes(caseChoice.value))return;
   let url;
   try{
     const data=report?caseReport():caseJSON(caseRows,caseChoice.value);
     url=URL.createObjectURL(new Blob([data],{type:report?'text/html;charset=utf-8':'application/json'}));
     const link=node('a');link.href=url;link.download=report?'MEGALODON-case.html':'MEGALODON-case.json';link.click();
     caseMessage.textContent='Download requested. Check your browser before closing this page.';
   }catch{caseMessage.textContent='Download unavailable. Keep this page open.';}
   finally{if(url)setTimeout(()=>URL.revokeObjectURL(url),1000);}
 }
 el('fw-file-save').addEventListener('click',()=>downloadCase(false));
 el('fw-file-report').addEventListener('click',()=>downloadCase(true));
 function openInvestigationPart(conversation){
   const d=investigationDetail();
   if(!d?.linked_packet||(conversation&&!d.conversation))return;
   el('fw-linked-packet').open=true;
   if(conversation)el('fw-conversation').open=true;
   const target=el(conversation?'fw-conversation-summary':'fw-linked-packet-summary');
   target.focus();target.scrollIntoView?.({block:'nearest',behavior:'auto'});
 }
 function evidenceContext(){
   const d=fresh()&&visible()&&S.detail?.finding.id===S.selected?S.detail:null;
   const panel=el('fw-evidence-context'),ref=d?.reference_context;
   const key=JSON.stringify([d?.finding,d?.context_sha256,d?.evidence_refs,ref]);
   if(S.contextPanelKey===key)return;S.contextPanelKey=key;
   const recorded=el('fw-evidence-context-recorded'),refs=el('fw-evidence-context-refs');
   const status=el('fw-evidence-context-status'),reference=el('fw-evidence-context-reference'),assessment=el('fw-evidence-context-assessment');
   if(!d&&visible()&&document.activeElement===el('fw-evidence-context-library'))el('fw-case-title').focus({preventScroll:true});
   panel.hidden=!d;recorded.textContent='';refs.textContent='';status.textContent='';assessment.textContent='';reference.replaceChildren();
   if(!d)return;
   recorded.textContent=`${d.finding.source} · ${d.finding.severity} recorded severity`;
   refs.textContent=`${d.finding.source_role} · ${d.evidence_refs.length} retained reference${d.evidence_refs.length===1?'':'s'}.`;
   const names={attack:'MITRE ATT&CK',atlas:'MITRE ATLAS',d3fend:'MITRE D3FEND',owasp:'OWASP GenAI',kev:'CISA KEV'};
   if(ref?.state==='available'){
     const r=ref.reference;
     status.textContent='The local library returned one general reference for this rule. Relevance to this event is unverified.';
     for(const [label,value] of [['Publisher',names[r.source]],['Edition',r.edition],['Identifier',r.identifier],['Title',r.title],['Source URL (text only)',r.url]]){
       const entry=node('div');entry.append(node('dt',label),node('dd',value));reference.append(entry);
     }
   }else status.textContent=({no_match:'No mapped reference returned from the local library.',not_mapped:'This finding has no supported rule-to-reference mapping.',unavailable:'Local knowledge context unavailable.'}[ref?.state]||'No local knowledge context supplied by this view.');
   assessment.textContent=`Operator assessment: ${assessmentLabel(d.finding.review_state)}. This does not authorize an action.`;
 }
''' + INTRUSION_JS + r'''
 function controls(){caseControls();intrusion();evidenceAssistant();reviewHistoryStatus();el('fw-return-packet').hidden=!S.packetHandoff;el('fw-return-packet').disabled=S.pending;linkedPacket();evidenceContext();investigationTimeline();const okay=Boolean(canAct()),busy=S.feed?.job.state==='running';const ask=el('fw-analyze'),blocked=reviewBlock()!==null;
   if(blocked&&document.activeElement===ask)el('fw-ai-title').focus({preventScroll:true});
   ask.disabled=!okay||busy||blocked;
   ask.hidden=blocked;
   el('fw-ai-setup').hidden=!S.feed||!blocked;const cancelFocused=document.activeElement===el('fw-cancel');el('fw-cancel').hidden=!busy;el('fw-cancel').disabled=!fresh()||S.pending||!visible();if(cancelFocused&&!busy&&!el('fw-analyze').disabled)el('fw-analyze').focus({preventScroll:true});for(const b of el('fw-feedback').querySelectorAll('button')){b.disabled=!okay;b.setAttribute('aria-pressed',String(S.detail?.finding.review_state===b.dataset.choice));}el('fw-target').disabled=!okay||S.detail.impact.targets.length===0;el('fw-preview').disabled=!okay||!selectedTarget()?.eligible||!S.feed.defense.audit_ready||S.feed.defense.job.state==='running';el('fw-apply').hidden=!S.plan;el('fw-apply').disabled=!planValid();el('fw-prev').disabled=S.pending||S.navigating||!S.history.length;el('fw-next').disabled=S.pending||S.navigating||S.feedPage!==JSON.stringify([S.scope,S.cursor,S.limit])||!S.feed?.page.next_cursor;for(const b of el('fw-blocks').querySelectorAll('button'))b.disabled=!canRelease(b.dataset.releaseIp);}
 function scoped(){const s=S.feed.scope;el('fw-filter-summary').textContent=`${Math.round((Date.parse(s.end)-Date.parse(s.start))/3600000)}h · ${s.source==='all'?'All sources':kinds[s.source]} · ${s.severity==='all'?'all recorded severities':s.severity+' severity'}`;el('fw-window').textContent=`${utc(s.start)} → ${utc(s.end)} · ${s.source==='all'?'All source types':kinds[s.source]} · ${s.severity==='all'?'All recorded severities':s.severity+' severity'} · checked ${date(S.feed.generated_at)}`;el('fw-coverage').replaceChildren(...S.feed.gaps.map(g=>node('li',g)));const count=S.feed.page.returned;const pageNote=` · page ${S.page}${S.feed.page.next_cursor?' · more records available':''}`;setStatus(S.stale?'Connection lost · last returned evidence retained; actions paused':S.dirty?'Scope changed · choose Update view; actions paused':S.feed.state==='unavailable'?'Findings unavailable · source coverage is unknown':S.feed.state==='partial'?`${count} returned findings · partial source coverage${pageNote}`:S.feed.state==='empty'?'No matching records returned · missing data is not an all-clear':`${count} returned findings · bounded retained evidence${pageNote}`,S.stale?'stale':S.feed.state);}
 function groupPicker(){const rows=S.groups[S.cluster]||[],key=JSON.stringify(rows.map(r=>[r.id,r.title,r.subject]));if(key!==S.pickerKey){S.pickerKey=key;el('fw-observation').replaceChildren(...(rows.length?rows.map((r,index)=>{const option=node('option',`${index+1}. ${r.title} · ${r.subject||'Subject unknown'}`);option.value=r.id;return option;}):[node('option','No returned observations')]));}el('fw-observation').disabled=!rows.length;el('fw-observation').value=rows.some(r=>r.id===S.selected)?S.selected:S.packetHandoff?'':rows[0]?.id||'';el('fw-cluster-caption').textContent=rows.length?`${rows.length} in group`:'No group available';}
 const shareFormat=new Intl.NumberFormat(undefined,{style:'percent',maximumFractionDigits:1});
 function visuals(){
  const rows=S.feed.items,unavailable=S.feed.state==='unavailable';
  const key=JSON.stringify([S.feed.scope,unavailable,rows.map(r=>[r.id,r.observed_at,r.kind,r.severity])]);
  el('fw-chart-count').textContent=unavailable?'Observation count unknown':!rows.length?'0 observations on this page':`${rows.length} observations · share of returned page`;
  if(key!==S.renderKey){S.renderKey=key;const ordered=[...rows].sort((a,b)=>Date.parse(a.observed_at)-Date.parse(b.observed_at)||a.id.localeCompare(b.id)),start=ordered.length?Date.parse(ordered[0].observed_at):0,end=ordered.length?Date.parse(ordered[ordered.length-1].observed_at):0,count=start===end?1:6,groups=Array.from({length:count},()=>[]);for(const row of ordered){const index=start===end?0:Math.min(count-1,Math.floor((Date.parse(row.observed_at)-start)/(end-start)*count));groups[index].push(row);}S.groups=groups;S.cluster=Math.max(0,groups.findIndex(g=>g.some(r=>r.id===S.selected)));const max=Math.max(1,...groups.map(g=>g.length));
   el('fw-timeline').className='fw-timeline'+(count===1?' fw-single':'');el('fw-timeline').replaceChildren(...(rows.length?groups.map((g,index)=>{const button=node('button',undefined,'fw-bin');button.type='button';button.dataset.bin=String(index);button.disabled=!g.length;button.style.setProperty('--fill',(g.length?Math.max(4,g.length/max*65):0)+'%');button.append(node('strong',g.length),node('span',g.length===1?'observation':'observations'));
     const share=shareFormat.format(g.length/rows.length);
     button.append(node('span',share,'fw-share'));
     button.setAttribute('aria-label',g.length?`${g.length} returned observations, ${share} of this page, group ${index+1}, ${date(g[0].observed_at)} to ${date(g[g.length-1].observed_at)}. Choose an observation.`:`No returned observations in group ${index+1}`);button.title=button.getAttribute('aria-label');
     button.setAttribute('aria-controls','fw-observation');button.addEventListener('click',()=>{if(!g.length)return;S.cluster=index;groupPicker();if(!g.some(r=>r.id===S.selected))select(g[0].id);el('fw-observation').focus({preventScroll:true});});return button;}):[node('p',unavailable?'Evidence unavailable.':'No returned observations on this page. Missing intervals remain unknown.')]));
   el('fw-axis').replaceChildren(...(rows.length?[node('span',start===end?'Single observed time · '+date(ordered[0].observed_at):'Occupied observation span · '+date(ordered[0].observed_at)),...(start!==end?[node('span',date(ordered[ordered.length-1].observed_at))]:[])]:[node('span','Query range is shown in Range & coverage.')]));
   el('fw-sources').replaceChildren(...Object.keys(kinds).filter(k=>rows.some(r=>r.kind===k)).map(k=>{const row=node('div',undefined,'fw-source-row');row.dataset.kind=k;row.append(node('strong',rows.filter(r=>r.kind===k).length),node('span',kinds[k]));return row;}));const severities=['critical','high','medium','low','unknown'].map(k=>[k,rows.filter(r=>r.severity===k).length]).filter(x=>x[1]);el('fw-severities').textContent=severities.map(([k,n])=>`${n} ${k}`).join(' · ')+(rows.length?' · recorded labels':'');
  }const selectedGroup=S.groups.findIndex(g=>g.some(r=>r.id===S.selected));if(selectedGroup>=0)S.cluster=selectedGroup;for(const button of el('fw-timeline').querySelectorAll('button'))button.setAttribute('aria-pressed',String(S.groups[Number(button.dataset.bin)]?.some(r=>r.id===S.selected)||false));groupPicker();}
 function assessmentLabel(state){
   return state==='unreviewed'?reviewLabels[state]:'Prior context · '+reviewLabels[state];
 }
 function reviewMatches(row){return S.reviewFilter==='all'||(S.reviewFilter==='reviewed'?row.review_state!=='unreviewed':row.review_state===S.reviewFilter);}
 function queueMatches(row){return reviewMatches(row)&&(id(S.query)?row.id===S.query:(row.subject+' '+row.title+' '+row.source+' '+row.summary).toLowerCase().includes(S.query));}
 // A cursor means another page exists. It does not by itself indicate lost evidence.
 const partialCoverage=feed=>feed.state==='partial'||feed.gaps.length>0;
 // Source labels guide reading order, not risk scores or model conclusions.
 const severityLabels={critical:'Critical',high:'High',medium:'Medium',low:'Low',unknown:'Unknown'};
 function priorityRow(rows){
   for(const level of ['critical','high']){
     const candidate=rows.find(r=>r.severity===level&&['unreviewed','investigate'].includes(r.review_state));
     if(candidate)return candidate;
   }
   return null;
 }
 function canBrief(){
   return fresh()&&visible()&&!S.navigating&&!S.packetHandoff&&['available','partial'].includes(S.feed.state);
 }
 // The defense snapshot covers a different scope. Never infer a block count
 // or incident identity by matching it to this filtered page.
 function sensorCounts(rows){
   const field=el('fw-sensor-counts');
   let copy='No current rows to compare. Check the filters and coverage.';
   if(rows.length){
     let alerts=0,repeats=0;
     const labels=new Set();
     for(const row of rows){
       if(row.kind!=='sensor')continue;
       alerts++;
       if(!row.subject)continue;
       const key=JSON.stringify([row.source,row.title,row.subject]);
       if(labels.has(key))repeats++;
       labels.add(key);
     }
     copy=alerts+' sensor alert'+(alerts===1?'':'s')+' shown on this page · '+repeats+' repeat'+(repeats===1?'':'s')+
       (partialCoverage(S.feed)?' · Partial coverage':'');
   }
   if(field.textContent!==copy)field.textContent=copy;
 }
 const countGuide=el('fw-count-guide');
 countGuide.addEventListener('toggle',()=>{
   if(countGuide.open)sensorCounts(canBrief()?S.feed.items.filter(queueMatches):[]);
   else el('fw-sensor-counts').textContent='';
 });
 function pageBrief(items){
   const rows=canBrief()?items.filter(queueMatches):[];
   if(countGuide.open)sensorCounts(rows);
   if(typeof deskLenses!=='undefined')deskLenses.findings(rows,S.selected,S.pending,id=>{
     if(canBrief()&&!S.pending&&S.feed.items.some(r=>r.id===id&&queueMatches(r)))select(id,true);
   });
   const lead=priorityRow(rows),counts=Object.keys(severityLabels).map(level=>[level,rows.filter(r=>r.severity===level).length]);
   const marked=rows.filter(r=>r.review_state==='investigate').length;
   const missing=rows.filter(r=>r.review_state==='unreviewed').length;
   const partial=Boolean(rows.length&&partialCoverage(S.feed));
   const key=JSON.stringify([counts,marked,missing,partial,lead?.id,lead?.title,lead?.review_state,lead?.severity,
     lead?.id===S.selected,S.pending,items.length]);
   if(S.briefKey===key)return;
   S.briefKey=key;
   const panel=el('fw-brief'),open=el('fw-open-priority'),bar=el('fw-severity-bar'),legend=el('fw-severity-key');
   const canOpen=lead&&lead.id!==S.selected;
   if(!canOpen&&document.activeElement===open)el('fw-case-title').focus({preventScroll:true});
   open.hidden=!canOpen;open.disabled=!canOpen||S.pending;
   open.dataset.priorityId=lead?.id||'';
   panel.hidden=!rows.length;panel.dataset.level=lead?.severity||'';
   let headline='',reason='',label='';
   if(rows.length){
     const title=lead?.title.trim()||'Untitled finding';
     headline=lead?'Review first: '+(title.length>88?title.slice(0,87)+'…':title):
       marked?marked+' marked for investigation':missing?missing+(missing===1?' finding':' findings')+' without an assessment on this page':'Assessments returned for all shown findings';
     reason=lead?severityLabels[lead.severity]+' severity · '+assessmentLabel(lead.review_state):
       'Severity is a source label, not proof of harm.';
     label='Recorded severity · '+rows.length+' of '+items.length+' on this page · '+
       missing+' unreviewed · '+marked+' marked for investigation'+(partial?' · Partial coverage':'');
   }
   for(const [name,value] of [['fw-priority',headline],['fw-priority-reason',reason],['fw-breakdown-label',label]]){
     const field=el(name);if(field.textContent!==value)field.textContent=value;
   }
   bar.replaceChildren();legend.replaceChildren();
   for(const [level,count] of counts){
     if(!count)continue;
     const segment=node('span'),item=node('li',severityLabels[level]+' '+count);
     const meter=node('progress');
     meter.max=rows.length;meter.value=count;meter.setAttribute('aria-hidden','true');
     item.append(node('b',shareFormat.format(count/rows.length)),meter);
     segment.dataset.level=item.dataset.level=level;
     segment.style.setProperty('--count',String(count));
     bar.append(segment);legend.append(item);
   }
 }
 el('fw-open-priority').addEventListener('click',()=>{
   if(!canBrief()||S.pending||el('fw-open-priority').disabled)return;
   const lead=priorityRow(S.feed.items.filter(queueMatches));
   if(lead&&lead.id===el('fw-open-priority').dataset.priorityId&&lead.id!==S.selected)return select(lead.id,true);
 });
 function pageReason(items){
   if(!S.feed)return el('fw-status').dataset.state==='unavailable'?
     ['Current results unknown','No page received. Wait for the next refresh.']:[];
   if(S.navigating)return [];
   if(S.dirty)return ['Scope changes pending','Choose Update view to check the new range and filters.'];
   if(!connected())return ['Current results unknown','The last page may be out of date. Wait for a fresh response.'];
   if(S.feed.state==='unavailable')return ['Evidence unavailable','The current count is unknown. Check Range & coverage for source details.'];
   if(items.some(queueMatches))return [];
   const partial=partialCoverage(S.feed),more=S.feed.page.next_cursor?' Next opens another page.':'';
   if(items.length){
     const filters=S.reviewFilter==='all'?'Search hides':S.query?'Search and review history hide':'Review history hides';
     return [`${filters} ${items.length} observation${items.length===1?'':'s'} on this page`,
       'Clearing these filters keeps your selection and time range.'+(partial?' Source coverage is partial.':''),true];
   }
   if(partial)return ['Partial coverage · no records returned','Open Range & coverage to check what is missing.'+more];
   if(more||S.cursor)return ['No records on this page','Other pages may contain observations.'+more];
   const count=S.feed.page.candidate_count;
   if(S.feed.state==='empty'&&S.feed.scope.severity!=='all'&&!S.feed.scope.review&&Number.isSafeInteger(count)&&count>0)
     return ['No matches for this severity','This read found other severity labels. Use Refine view to change the severity filter.'];
   return ['No matching records returned','Check the time range and source in Refine view. An empty result cannot establish that the network was quiet.'];
 }
 function pageNotice(items){
   const [reason='',hint='',canClear=false]=pageReason(items);
   const panel=el('fw-page-note'),clear=el('fw-clear-page-filters');
   for(const [name,value] of [['fw-page-reason',reason],['fw-page-hint',hint]]){
     const field=el(name);if(field.textContent!==value)field.textContent=value;
   }
   if(!canClear&&document.activeElement===clear)el('fw-case-title').focus({preventScroll:true});
   clear.hidden=!canClear;panel.hidden=!reason;
 }
 function reviewHistoryStatus(){
   const status=el('fw-review-history-note'),notice=el('fw-review-selection-note'),items=S.feed?.items||[];
   pageNotice(items);pageBrief(items);
   const assessed=items.filter(r=>r.review_state!=='unreviewed').length;
   const copy=!S.feed||S.feed.state==='unavailable'?'Returned assessments unavailable.':
     S.navigating?'Previous returned page · waiting for the requested page.':!fresh()?'Last returned page · assessments may be stale.':`${assessed} of ${items.length} returned observations have an assessment. Other pages and unavailable assessments are not counted.`;
   if(status.textContent!==copy)status.textContent=copy;
   const selected=items.find(r=>r.id===S.selected);
   notice.hidden=!selected||queueMatches(selected);
 }
 function queue(){
   const rows=S.feed.items.filter(queueMatches),unavailable=S.feed.state==='unavailable';
   const key=JSON.stringify([S.reviewFilter,S.query,rows,unavailable,S.feed.items.length]);
   el('fw-queue-count').textContent=unavailable?'Unknown':`${rows.length} / ${S.feed.items.length}`;
   el('fw-feed-count').textContent=unavailable?'Unavailable':`${rows.length} shown`;
   if(key!==S.queueKey){
     S.queueKey=key;const focus=document.activeElement?.dataset?.finding;
     el('fw-list').replaceChildren(...(rows.length?rows.map(r=>{
       const b=node('button',undefined,'fw-item'),meta=node('span',undefined,'fw-item-meta'),severity=node('span',r.severity,'fw-badge');
       b.type='button';b.dataset.finding=r.id;b.setAttribute('aria-controls','fw-case-title');severity.dataset.severity=r.severity;
       meta.append(node('span',kinds[r.kind]),severity);
       const assessment=node('span',assessmentLabel(r.review_state),'fw-item-assessment');assessment.dataset.assessment=r.review_state;
       b.append(meta,node('strong',r.title),node('span',r.subject||'Subject not recorded','fw-item-subject'),assessment);
       const time=node('time',date(r.observed_at));time.dateTime=r.observed_at;b.append(time);
       b.addEventListener('click',()=>select(r.id,true));return b;
     }):[node('p',unavailable?'Source unavailable.':!S.feed.items.length?'No rows returned on this page.':S.reviewFilter!=='all'&&S.query?'No returned records match the review filter and search.':'No matches on this page.','fw-empty')]));
     if(focus)(Array.from(el('fw-list').children).find(b=>b.dataset.finding===focus)||el('fw-review-filter')).focus({preventScroll:true});
   }
   for(const b of el('fw-list').querySelectorAll('button'))b.setAttribute('aria-pressed',String(b.dataset.finding===S.selected));
   reviewHistoryStatus();
 }
 const label=k=>k.replace(/_/g,' ').replace(/^./,c=>c.toUpperCase());
 function factValue(v){if(v===null)return 'Unknown / not recorded';if(typeof v==='boolean')return v?'Yes':'No';if(Array.isArray(v))return v.length?v.map(factValue).join(' · '):'None returned';if(object(v))return Object.entries(v).map(([k,x])=>`${label(k)}: ${factValue(x)}`).join(' · ');return String(v);}
 function excerpt(copy,budget){if(copy.length<=budget)return {short:copy,clipped:false};let end=0;for(const match of copy.slice(0,budget+1).matchAll(/[.!?](?=\s|$)/g))if(match.index>=budget*.4)end=match.index+1;if(!end){const space=copy.lastIndexOf(' ',budget);end=space>=budget*.6?space:budget;}if(/[\uD800-\uDBFF]/.test(copy[end-1]))end--;return {short:copy.slice(0,end),clipped:true};}
 function cadence(d){
  const box=el('fw-cadence'),facts=d?.facts,counts=facts?.recorded_evidence||{},c=d?.cadence_connection;
  box.replaceChildren();box.hidden=!d;
  if(!d)return;
  box.append(node('h5','Which programs held matching sockets?'));
  const refs=d.evidence_refs;
  const lines=object(c?.programs)?Object.entries(c.programs):[];
  const matched=lines.length<=8&&lines.every(([name,n])=>/^[A-Za-z0-9_+.\-]{1,80}$/.test(name)
    &&name!=='.'&&name!=='..'&&Number.isInteger(n)&&n>0&&n<=8)
    ?lines.reduce((sum,[,n])=>sum+n,0):0;
  const linked=counts.protocol==='TCP'&&['suricata-eve','zeek-conn','zeek-sample'].includes(d.finding.source)
    &&text(c?.destination,64)&&c.destination.length>0&&c.checked===refs.length&&refs.length>0&&refs.length<=8
    &&new Set(refs).size===refs.length&&refs.every((ref,i)=>/^[a-f0-9]{32}:[1-9][0-9]{0,17}$/.test(ref)&&ref===d.finding.evidence_refs[i])
    &&d.finding.evidence_refs.length===refs.length;
  if(linked&&matched>0&&matched<=c.checked){
   for(const [name,n] of lines)box.append(node('p',name+' — Linux saw this program holding a matching socket during '+n+' of '+c.checked+' linked connections shown.'));
   const missing=c.checked-matched;
   if(missing>0)box.append(node('p','Program unknown for '+missing+' of the linked connections shown.'));
   box.append(node('p','Linux recorded a socket holder during the sensor’s reported time. Other programs may also have held it.'));
  }else box.append(node('strong','Program unknown'),node('p','The retained evidence does not establish a matching socket holder.'));
  const dt=Number.isInteger(counts.median_interval_us)&&counts.median_interval_us>0?new Intl.NumberFormat(undefined,{maximumFractionDigits:3}).format(counts.median_interval_us/1000000):null;
  const dest=text(c?.destination,64)&&c.destination?c.destination:'Unknown';
  box.append(node('p','Destination: '+dest+(Number.isInteger(counts.port)?' · port '+counts.port:'')+(typeof counts.protocol==='string'?' · '+counts.protocol:'')));
  if(Number.isInteger(counts.unique_observations)&&dt)box.append(node('p',counts.unique_observations+' connection starts, typically '+dt+' seconds apart.'));
  if(Number.isSafeInteger(counts.unique_observations)&&counts.unique_observations>=5&&Number.isSafeInteger(counts.median_interval_us)&&counts.median_interval_us>=1000000&&counts.median_interval_us<=3600000000&&Number.isSafeInteger(counts.interval_spread_us)&&counts.interval_spread_us>=0&&counts.interval_spread_us<=Math.floor(counts.median_interval_us/20)){
   const spread=new Intl.NumberFormat(undefined,{maximumFractionDigits:3}).format(counts.interval_spread_us/1000000),relative=new Intl.NumberFormat(undefined,{maximumFractionDigits:3}).format(100*counts.interval_spread_us/counts.median_interval_us);
   box.append(node('p','Why this pattern qualified: the longest gap minus the shortest gap is '+spread+' seconds ('+relative+'% of the lower median gap), within the fixed 5% tolerance. Simultaneous starts count once.'));
   box.append(node('p','This is a timing regularity check, not a maliciousness score. Scheduled jobs can match; missing starts or jitter can hide a cadence. Compare the program, destination, approved schedule and linked evidence.'));
  }
 }
 function ruleTrust(d){const node=el('fw-rule-trust'),t=d?.rule_trust,count=n=>Number.isSafeInteger(n)&&n>=0,share=x=>typeof x==='number'&&x>=0&&x<=1,pct=x=>`${Math.round(x*100)}%`;const ok=object(t)&&['reviewed','expected','investigate','incorrect'].every(k=>count(t[k]))&&t.reviewed>0&&share(t.incorrect_share)&&Array.isArray(t.credible_interval)&&t.credible_interval.length===2&&t.credible_interval.every(share)&&text(d.facts?.rule,64);node.hidden=!ok;node.textContent=ok?`Your reviews of ${d.facts.rule} in this range: ${t.incorrect} of ${t.reviewed} marked incorrect. Estimated share of incorrect ${d.facts.rule} findings: ${pct(t.incorrect_share)} (90% credible ${pct(t.credible_interval[0])}–${pct(t.credible_interval[1])}).`:'';}
 function evidence(){const d=S.detail,key=JSON.stringify([d?.finding,d?.context_sha256,d?.facts,d?.gaps,d?.rule_trust]);if(key===S.factKey)return;S.factKey=key;el('fw-kind').textContent=d?kinds[d.finding.kind].toUpperCase():'SELECTED OBSERVATION';el('fw-case-title').textContent=d?d.finding.title:'Choose a finding';const summary=d?d.finding.summary:S.packetHandoff?'The exact linked packet is not currently displayed; see transition status.':S.feed?.selection_message||'Choose a returned observation to inspect its evidence.',preview=excerpt(summary,130);el('fw-case-summary').textContent=preview.short+(preview.clipped?'…':'');el('fw-source-summary').hidden=!d||!preview.clipped;el('fw-source-summary-full').textContent=d?d.finding.summary:'';el('fw-severity-label').textContent=d?d.finding.severity+' severity':'Unknown severity';el('fw-severity-label').dataset.severity=d?.finding.severity||'unknown';el('fw-case-source').textContent=d?`${d.finding.source} · ${date(d.finding.observed_at)}`:'';ruleTrust(d);
  const f=d?.facts||{},source=typeof f.src_ip==='string'?f.src_ip:null,destination=typeof f.dst_ip==='string'?f.dst_ip:null;el('fw-story').replaceChildren();if(source||destination){for(const [caption,endpoint,port]of [['Recorded source',source,f.src_port],['Recorded destination',destination,f.dst_port]]){const box=node('div',undefined,'fw-endpoint');box.append(node('span',caption),node('strong',endpoint||'Not recorded'));if(Number.isInteger(port))box.append(node('span','Port '+port));if(caption==='Recorded destination'){const protocol=node('div',typeof f.protocol==='string'?f.protocol:'Protocol unknown','fw-transport');protocol.setAttribute('aria-label','Recorded protocol, not application identity');el('fw-story').append(protocol);}el('fw-story').append(box);}}else{const box=node('div',undefined,'fw-story-empty');box.append(node('strong',d?.finding.subject||'No endpoint recorded'),node('p',d?`${kinds[d.finding.kind]} · ${d.finding.source_role}`:'Select evidence to see its recorded connection.'));el('fw-story').append(box);}
  const recorded=object(f.recorded_evidence)?f.recorded_evidence:{},metrics=[];for(const [key,title]of [['count','Recorded count'],['distinct_ports','Distinct ports'],['window_seconds','Window / seconds'],['byte_count','Reported bytes']]){const value=recorded[key]??f[key];if(typeof value==='number'&&Number.isFinite(value)&&value>=0)metrics.push([title,value]);}el('fw-metrics').replaceChildren(...metrics.slice(0,4).map(([title,value])=>{const box=node('div');box.append(node('dt',title),node('dd',new Intl.NumberFormat().format(value)));return box;}));el('fw-metrics').hidden=!metrics.length;
  const gap=d?.gaps[0]||(f.rule==='REGULAR_INTERVAL'?'':d&&!source&&!destination?'Endpoints and connection measurements are not supplied by this source.':d&&!metrics.length?'No aggregate count or evaluation window was supplied.':'');el('fw-missing').textContent=gap;el('fw-missing').hidden=!gap;const pairs=d?[['Subject',d.finding.subject||'Unknown / not recorded'],['Source role',d.finding.source_role],...Object.entries(f).map(([k,v])=>[label(k),factValue(v)])]:[];el('fw-facts').replaceChildren(...pairs.map(([k,v])=>{const x=node('div');x.append(node('dt',k),node('dd',v));return x;}));el('fw-basis').textContent=d?'Recorded severity basis: '+d.finding.severity_basis:'';el('fw-refs').replaceChildren(...(d?.evidence_refs||[]).map(v=>node('li',v)));el('fw-gaps').replaceChildren(...(d?.gaps||[]).map(v=>node('li',v)));el('fw-context').textContent=d?'Selected context SHA-256 · '+d.context_sha256:'';}
 function prose(title,value){const box=node('section',undefined,'fw-ai-readout'),copy=typeof value==='string'&&value?value:'Not supplied by this review.',preview=excerpt(copy,150);box.append(node('h4',title),node('p',preview.short+(preview.clipped?'…':'')));if(preview.clipped){const more=node('details');more.append(node('summary','Read full explanation'),node('p',copy));box.append(more);}return box;}
 function layeredGuide(d){
   if(d?.finding.kind!=='pattern'||d.facts.rule!=='LAYERED_ACTIVITY')return null;
   const evidence=d.facts.recorded_evidence,q=evidence?.evidence_qualification;
   const unknown=['Shared references and timing unknown. Check the individual signals for missing records.'];
   // The producer compares two lists of up to 24 references, not the shorter Findings page.
   if(!d.evidence_refs.length||!object(evidence)||Object.hasOwn(evidence,'state')
       ||evidence.relationship!=='same_address_interface_hour'||evidence.window_seconds!==3600
       ||evidence.independent_corroboration!==false||evidence.attack_sequence_established!==false
       ||!object(q)||q.reference_scope!=='selected_reference_pages'||q.authorization_context!=='unavailable')return unknown;
   const n=q.shared_reference_count,gap=q.support_time_gap_seconds,relation=q.support_time_relation;
   if(!Number.isSafeInteger(n)||n<0||n>24)return unknown;
   const shared=n?`${n} shared reference${n===1?'':'s'} on the two signal lists. Count each shared record once. The lists may extend beyond this view.`
     :'No shared references on the two signal lists. Different records can still describe the same traffic.';
   let timing;
   if(relation==='separated'&&Number.isFinite(gap)&&gap>0&&gap<3600&&Number(gap.toFixed(6))===gap)
     timing=`The recorded ranges are ${gap} second${gap===1?'':'s'} apart.`;
   else if(relation==='overlapping_extents'&&gap===0)
     timing='The recorded ranges overlap. The events may still have happened at different times.';
   else if(relation==='unavailable'&&gap===null)timing='Timing unknown. A shared hour alone cannot establish a sequence.';
   else return unknown;
   return [shared,timing,'Check which device held the address at each time and whether approved work covered both signals.'];
 }
 function evidenceAssistant(){
   const d=fresh()&&visible()&&S.detail?.finding.id===S.selected?S.detail:null;
   const status=d?'Current returned evidence · recorded facts, not model output':S.selected?'Current selected evidence unavailable · explanation cleared':'Choose a returned finding.';
   const guide=layeredGuide(d),partial=Boolean(d&&partialCoverage(S.feed));
   const key=JSON.stringify([status,d?.finding,d?.context_sha256,d?.evidence_refs,d?.gaps,Boolean(d?.linked_packet),guide,partial]);
   if(S.evidenceAssistantKey===key)return;S.evidenceAssistantKey=key;
   el('fw-evidence-assistant-status').textContent=status;
   const result=el('fw-evidence-assistant-result');result.replaceChildren();if(!d)return;
   const f=d.finding,n=d.evidence_refs.length;
   const recorded=`${f.title} · ${kinds[f.kind]} from ${f.source}. Recorded severity: ${f.severity}. ${f.summary}`;
   const support=`${n} retained reference${n===1?'':'s'} returned. ${d.linked_packet?'Linked packet metadata is available for review.':'Linked packet detail was not returned.'} Returned references do not establish complete coverage.`;
   const gaps=d.gaps.slice(0,2).join(' '),remaining=Math.max(0,d.gaps.length-2);
   const coverage=partial?'Partial coverage. Check Range & coverage for gaps in this view. ':'';
   const unknown=coverage+(gaps||(partial?'No additional gap was reported for this finding.':'No explicit gap was returned; this does not establish completeness.'))+(remaining?` ${remaining} more recorded gap${remaining===1?'':'s'} in All facts & evidence details.`:'')+' Malicious intent, identity and authorization are not established by a recorded severity label.';
   const next=!n?'Check the original record. No supporting references were returned.':
     partial?'Check Range & coverage for missing sources before drawing conclusions.':
     d.gaps.length?'Check what is missing before assessing this finding.':
     d.linked_packet?'Compare the linked packet with the recorded observation.':
     'Compare the time and source with work you expected.';
   const cue=node('div',undefined,'fw-next-step');
   cue.append(node('strong',next),node('p',[
     n+' returned reference'+(n===1?'':'s'),d.linked_packet?'Packet linked':'No linked packet',
     partial?'Partial coverage':null
   ].filter(Boolean).join(' · ')));
   const details=node('details',undefined,'fw-guide-details');
   details.append(node('summary','Evidence and limitations'),prose('What was recorded?',recorded),
     prose('What evidence is available?',support),prose('What remains unknown?',unknown));
   // The usual innocent explanation for this rule, and the check that would show it is the right one.
   const rule=d.facts.rule;
   if(f.kind==='detector'&&typeof rule==='string'&&Object.hasOwn(ruledOut,rule))details.append(prose('What would prove it wrong?',
     ruledOut[rule]+' If that check shows the innocent explanation, mark the finding Expected activity. A check that comes back negative removes that one explanation; it does not prove an attack.'));
   // The same finding in everyday words for an owner who does not know the rule names, and the first thing to do.
   const plain=f.kind==='detector'&&typeof rule==='string'&&Object.hasOwn(plainWords,rule)?plainWords[rule]:null;
   const owner=plain?node('div',undefined,'fw-plain-words'):null;
   if(owner)owner.append(node('strong','In plain words'),node('p',plain[0]),node('p','First step: '+plain[1]));
   result.replaceChildren(...[owner,cue,details].filter(Boolean));
   if(guide){
     const panel=node('section',undefined,'fw-ai-readout fw-layered-guide');
     panel.append(node('h4','Before linking the signals'),...guide.map(line=>node('p',line)));
     result.append(panel);
   }
 }
 function ai(){const a=S.detail?.analysis,key=JSON.stringify([a,S.feed.model]);if(key===S.aiKey)return;S.aiKey=key;const names={not_requested:'Not requested',running:'Review running',ready:'Prior context · Review saved',failed:'Review failed',cancelled:'Cancelled',invalidated:'Evidence changed'};const block=reviewBlock(),blocked=block!==null&&reviewBlocks[block];el('fw-ai-state').textContent=blocked?blocked[0]:a?names[a.state]:'Not requested';el('fw-model').textContent=`Selected model: ${S.feed.model.name||'Unavailable'} · ${S.feed.model.digest||'digest unavailable'}${a?.model?'\nReview model: '+a.model+' · '+(a.model_digest||'digest unavailable'):''}`;el('fw-ai-message').textContent=blocked?blocked[1]+(a?.state==='ready'?' The saved model review below is prior context only. It does not establish runtime acceptance.':''):a?.message||'Select a finding to ask about its exact evidence.';const content=[],sources=[];if(a?.state==='ready'){for(const [title,k]of [['Prior context · Saved model summary','explanation'],['Another possibility','alternative'],['Still unknown','missing']])content.push(prose(title,a[k]));if(a.citations.length){const ol=node('ol');ol.setAttribute('aria-label','Validated citation identifiers');for(const citation of a.citations)ol.append(node('li',citation));sources.push(ol);}if(a.references.length){for(const ref of a.references){const p=node('p'),title=[ref.source,ref.identifier,ref.edition,ref.title].filter(x=>typeof x==='string').join(' · ');let url;try{url=new URL(ref.url);}catch(_){}if(url?.protocol==='https:'){const link=node('a',title||url.hostname);link.href=url.href;link.target='_blank';link.rel='noopener noreferrer';p.append(link);}else p.textContent=title||'Reference details unavailable';sources.push(p);}}}el('fw-ai-result').className='fw-ai-result';el('fw-ai-result').replaceChildren(...content);el('fw-ai-sources').replaceChildren(...sources);}
 function targets(){const rows=S.detail?.impact.targets||[],key=JSON.stringify(rows);if(key!==S.targetKey){const before=el('fw-target').value;S.targetKey=key;el('fw-target').replaceChildren(...(rows.length?rows.map(t=>{const o=node('option',`${t.ip}${t.eligible?'':' · unavailable'}`);o.value=t.ip;return o;}):[node('option','No recorded target')]));if(rows.some(r=>r.ip===before))el('fw-target').value=before;else el('fw-target').value=rows[0]?.ip||'';}const t=selectedTarget();el('fw-eligibility').textContent=t?(t.eligible?'Eligible for a fresh preview. ':'Preview unavailable. ')+t.reason:'No recorded target is available for this finding.';el('fw-impact').replaceChildren(...(S.detail?[node('p',S.detail.impact.effect),...S.detail.impact.caution.map(x=>node('p',x))]:[]));}
 function blocks(){const d=S.feed.defense,key=JSON.stringify(d.active);if(key===S.blockKey)return;S.blockKey=key;const focused=document.activeElement?.dataset?.releaseIp;const boxes=d.active.map(r=>{const box=node('div',undefined,'fw-block'),verified=r.state==='applied'&&r.verified===true;box.append(node('strong',r.ip),node('p',verified?`Block verified earlier; expiry ${date(r.expires_at)}. Current presence requires a fresh verification.`:r.state==='expiry_elapsed'?'Recorded expiry elapsed. Absence is not yet verified.':'Containment state needs review; success is unconfirmed.'));const b=node('button',r.state==='applied'?'Release this managed block':'Verify / release managed block');b.type='button';b.dataset.releaseIp=r.ip;b.addEventListener('click',()=>{if(!b.disabled)act({action:'release_containment',ip:r.ip});});box.append(b);return box;});if(!boxes.length)boxes.push(node('p','No managed block returned. This is not a firewall-wide status.','fw-meta'));el('fw-blocks').replaceChildren(...boxes);if(focused)Array.from(el('fw-blocks').querySelectorAll('button')).find(b=>b.dataset.releaseIp===focused)?.focus({preventScroll:true});}
 function acceptPlan(){const j=S.feed.defense.job;if(S.planRequest&&j.request_id===S.planRequest.id&&j.action==='plan_containment'&&j.state!=='running'){const r=j.result,binding=S.planRequest.binding;S.planRequest=null;if(j.state==='finished'&&object(r)&&/^[a-f0-9]{32}$/.test(r.id)&&r.ip===selectedTarget()?.ip&&r.duration_seconds===300&&stamp(r.expires_at)&&Date.parse(r.expires_at)>Date.now()&&text(r.effect,2048)&&text(r.impact,4096)&&binding===identity()){S.plan={...r,binding};el('fw-action-status').textContent='Preview ready. Review the caution dialog before making any change.';}else{invalidate();el('fw-action-status').textContent=j.message||'Preview is unavailable. Request a fresh preview.';}}if(S.actionRequest&&j.request_id===S.actionRequest.id&&j.state!=='running'){el('fw-action-status').textContent=(j.state==='failed'?'Action failed. ':'Action completed; inspect the returned receipt below. ')+j.message;S.receipt={action:j.action,state:j.state,message:j.message,request_id:j.request_id,result:object(j.result)&&bounded(j.result)?j.result:null};S.actionRequest=null;}if(S.receipt){const r=S.receipt;el('fw-receipt').replaceChildren(node('p',`Response receipt · ${r.action} · ${r.state} · ${r.message}`),node('p','Request: '+r.request_id,'fw-mono'),...(r.result?[node('p',factValue(r.result))]:[]));}}
 function packetHandoffStatus(message){const status=el('fw-packet-handoff-status');if(status.textContent!==message)status.textContent=message;}
 function clearPacketHandoff(){S.packetHandoff=null;packetHandoffStatus('');}
 function qualifyPacketHandoff(value){
   const h=S.packetHandoff;if(!h)return value;
   const d=value.selected, packet=d?.linked_packet, capture=d?.capture;
   if(!['available','partial'].includes(value.state)||!d||d.finding.id!==h.reference||!packet||!validRoomCapture(capture)||capture.segment!==h.segment
       ||!roomCaptureMatches(packet,capture)||!(sameRoomPacket(h.packet,packet)||packetRunFinished(h.packet,packet))){
     packetHandoffStatus('Exact linked finding unavailable in this scope, or its packet/provenance changed. No other case was selected. Refine the scope or choose a returned observation.');
     return {...value,selected:null};
   }
   h.packet={...packet,tcp_flags:[...packet.tcp_flags]};
   packetHandoffStatus('Exact packet and finding matched within the current retained scope. Recorded evidence only.');
   return value;
 }
 function openPacketFinding(reference,packet,capture){
   if(S.pending||S.dirty||!S.scope||typeof navigateWorkspace!=='function'||typeof reference!=='string'
       ||!/^detector:[a-f0-9]{32}:[1-9][0-9]{0,15}$/.test(reference)||!roomId(reference.split(':')[2])
       ||!object(packet)||!validRoomPacket(packet)||!validRoomCapture(capture)||!roomCaptureMatches(packet,capture)
       ||reference.split(':')[1]!==capture.segment)return false;
   // Explicit UI selection only: retain the existing time/source/severity scope.
   // Reset page traversal and invalidate any previous selection/preview.
   invalidate();S.packetHandoff={reference,segment:capture.segment,packet:{...packet,tcp_flags:[...packet.tcp_flags]}};
   S.selected=reference;S.detail=null;S.stale=true;S.cursor=null;S.history=[];S.page=1;S.query='';el('fw-search').value='';S.reviewFilter='all';el('fw-review-filter').value='all';
   S.factKey='';S.navigating=true;supersedeRead();
   packetHandoffStatus('Checking the exact packet and finding within the current Findings scope…');
   if(S.feed)render();else{evidence();controls();}
   navigateWorkspace('findings');el('fw-case-title').focus();read();return true;
 }
 el('fw-return-packet').addEventListener('click',()=>{
   const handoff=S.packetHandoff;
   if(!visible()||S.pending||!handoff)return;
   if(window.MegalodonPackets?.returnToPacket(handoff.packet,handoff.segment)===true){
     invalidate();clearPacketHandoff();controls();
   }
 });
 window.MegalodonFindings={openPacketFinding};
 function render(){if(!S.feed){controls();return;}scoped();visuals();queue();evidence();ai();targets();acceptPlan();blocks();controls();}
 async function read(){if(S.reading){S.readAgain=true;return;}if(S.pending||!visible())return;S.reading=true;S.readAgain=false;const serial=++S.serial;controls();try{const raw=await request();if(serial!==S.serial)return;const value=qualifyPacketHandoff(checked(raw));const old=identity();S.feed=value;S.feedPage=JSON.stringify([S.scope,S.cursor,S.limit]);S.navigating=false;S.detail=value.selected;S.stale=false;S.lastOk=Date.now();if(old!==identity()||!S.detail)invalidate();render();if(!S.selected&&canBrief()&&value.items.length&&S.reviewFilter==='all'&&!S.query){
     // Reuse the usual initial detail read; never switch an open case on refresh.
     S.selected=(priorityRow(value.items)||value.items[0]).id;
     S.readAgain=true;
   }}catch(e){if(serial!==S.serial)return;S.stale=true;invalidate();if(S.packetHandoff){S.detail=null;S.factKey='';packetHandoffStatus('Exact linked finding could not be verified. No other case was selected.');if(S.feed)render();else evidence();}setStatus(e.message+' Last evidence retained; actions paused.','unavailable');controls();}finally{S.reading=false;if(serial===S.serial)S.navigating=false;controls();if(S.readAgain){S.readAgain=false;await read();}}}
 function supersedeRead(){S.serial++;S.readAgain=true;controls();}
 async function select(value,focus=false){if(value===S.selected&&!S.packetHandoff){if(focus)el('fw-case-title').focus();return;}clearPacketHandoff();invalidate();S.selected=value;S.detail=null;supersedeRead();S.factKey='';evidence();controls();await read();if(focus)el('fw-case-title').focus();}
 async function act(payload){if(payload.action==='analyze'&&reviewBlock()!==null)return;if(S.pending||!visible()||(payload.action==='release_containment'?!canRelease(payload.ip):!fresh()||payload.action!=='cancel'&&!canAct()))return;const lane=el(['analyze','cancel'].includes(payload.action)?'fw-ai-message':payload.action==='feedback'?'fw-assessment-status':'fw-action-status'),initiating=document.activeElement,wasHere=root.contains(initiating);S.pending=true;const binding=identity();if(wasHere)lane.focus({preventScroll:true});controls();lane.textContent='Sending your explicit request…';try{const v=await request(payload);if(!object(v)||v.schema!=='megalodon-findings-action-v1'||!defense(v.defense))throw Error('The action response could not be validated.');if(payload.action==='plan_containment'){if(!text(v.defense.job.request_id,128)||v.defense.job.action!=='plan_containment')throw Error('The preview request identity is unavailable.');S.planRequest={id:v.defense.job.request_id,binding};}else if(['apply_containment','release_containment'].includes(payload.action)){S.actionRequest={id:v.defense.job.request_id};invalidate();}lane.textContent=payload.action==='feedback'?'Assessment request accepted. Checking the saved result.':'Request accepted. Checking its asynchronous result; no success is assumed.';}catch(e){S.stale=true;invalidate();lane.textContent='Outcome unconfirmed. '+e.message+' Checking current state; this request will not be replayed.';}finally{S.pending=false;await read();controls();if(wasHere&&document.activeElement===lane){const next=payload.action==='analyze'&&!el('fw-cancel').disabled&&!el('fw-cancel').hidden?el('fw-cancel'):payload.action==='plan_containment'&&planValid()?el('fw-apply'):payload.action==='cancel'||payload.action==='analyze'?el('fw-analyze'):initiating;if(next?.isConnected&&!next.disabled)next.focus({preventScroll:true});else el('fw-ai-title').focus({preventScroll:true});}}}
 function body(action,extra={}){return {action,finding_id:S.selected,context_sha256:S.detail.context_sha256,...extra};}
 function newScope(){const range=el('fw-range').value,end=new Date(),start=new Date(end-Number(range)*3600000);if(range==='custom'){start.setTime(new Date(el('fw-start').value).getTime());end.setTime(new Date(el('fw-end').value).getTime());}if(!Number.isFinite(+start)||!Number.isFinite(+end)||start>=end||end-start>31*86400000)throw Error('Choose an ordered time range of at most 31 days.');return {start:start.toISOString(),end:end.toISOString(),source:el('fw-source').value,severity:el('fw-severity').value};}
 function draft(){S.dirty=true;invalidate();el('fw-start-label').hidden=el('fw-range').value!=='custom';el('fw-end-label').hidden=el('fw-range').value!=='custom';el('fw-start').required=el('fw-end').required=el('fw-range').value==='custom';if(S.feed)scoped();controls();}
 el('fw-scope').addEventListener('input',draft);el('fw-scope').addEventListener('change',draft);el('fw-scope').addEventListener('submit',async e=>{e.preventDefault();try{S.scope=newScope();S.cursor=null;S.history=[];S.page=1;clearPacketHandoff();S.selected=null;S.detail=null;S.dirty=false;S.stale=true;supersedeRead();invalidate();await read();}catch(error){setStatus(error.message,'unavailable');}});el('fw-search').addEventListener('input',()=>{S.query=el('fw-search').value.toLowerCase().trim();if(S.feed)queue();});
 el('fw-review-filter').addEventListener('change',()=>{const value=el('fw-review-filter').value;if(value!=='all'&&value!=='reviewed'&&!Object.hasOwn(reviewLabels,value)){el('fw-review-filter').value=S.reviewFilter;return;}S.reviewFilter=value;if(S.feed)queue();});
 el('fw-next').addEventListener('click',async()=>{if(el('fw-next').disabled)return;S.navigating=true;S.history.push(S.cursor);S.page++;S.cursor=S.feed.page.next_cursor;clearPacketHandoff();S.selected=null;S.detail=null;supersedeRead();invalidate();await read();el('fw-queue-title').setAttribute('tabindex','-1');el('fw-queue-title').focus({preventScroll:true});});el('fw-prev').addEventListener('click',async()=>{if(el('fw-prev').disabled)return;S.navigating=true;S.cursor=S.history.pop();S.page--;clearPacketHandoff();S.selected=null;S.detail=null;supersedeRead();invalidate();await read();el('fw-queue-title').focus({preventScroll:true});});
 el('fw-clear-page-filters').addEventListener('click',()=>{
   if(!fresh()||S.navigating||el('fw-clear-page-filters').hidden)return;
   S.query='';el('fw-search').value='';S.reviewFilter='all';el('fw-review-filter').value='all';
   el('fw-feed').open=true;el('fw-search').focus();queue();
 });
 el('fw-context-toggle').addEventListener('click',()=>{
   const d=investigationDetail();
   nearbyFinding=d?.conversation&&nearbyFinding!==d.finding.id?d.finding.id:null;
   investigationTimeline();
 });
 el('fw-investigation-packet').addEventListener('click',()=>openInvestigationPart(false));
 el('fw-investigation-conversation').addEventListener('click',()=>openInvestigationPart(true));
 el('fw-explore').addEventListener('click',event=>{event.preventDefault();el('fw-overview-title').focus();el('fw-overview-title').scrollIntoView?.({block:'start',behavior:'auto'});});
 el('fw-page-size').addEventListener('change',async()=>{const value=Number(el('fw-page-size').value);if(![25,50].includes(value)||value===S.limit)return;S.limit=value;S.navigating=true;S.cursor=null;S.history=[];S.page=1;clearPacketHandoff();S.selected=null;S.detail=null;invalidate();supersedeRead();await read();});
 el('fw-observation').addEventListener('change',()=>{const value=el('fw-observation').value;if(S.groups[S.cluster]?.some(r=>r.id===value))select(value,true);});
 el('fw-target').addEventListener('change',()=>{invalidate();targets();controls();});el('fw-analyze').addEventListener('click',()=>{if(!el('fw-analyze').disabled)act(body('analyze'));});el('fw-cancel').addEventListener('click',()=>{if(!el('fw-cancel').disabled)act({action:'cancel'});});for(const b of el('fw-feedback').querySelectorAll('button'))b.addEventListener('click',()=>{if(!b.disabled)act(body('feedback',{choice:b.dataset.choice}));});el('fw-preview').addEventListener('click',()=>{if(!el('fw-preview').disabled){invalidate();act(body('plan_containment',{target_ip:selectedTarget().ip}));}});
 el('fw-apply').addEventListener('click',async()=>{if(!planValid()||!window.MegalodonCaution)return;const p=S.plan,t=selectedTarget(),key=identity();const confirmed=await window.MegalodonCaution.open({owner:'findings',ip:p.ip,planId:p.id,expiresAt:p.expires_at,effect:p.effect,services:[...t.observed_ports,...t.observed_services].map(factValue),unknowns:S.detail.impact.unknowns,validate:()=>S.plan===p&&identity()===key&&planValid()});if(confirmed&&S.plan===p&&identity()===key&&planValid())act({action:'apply_containment',plan_id:p.id,acknowledge_disruption:true});});
 if(typeof window.matchMedia==='function'){const compact=window.matchMedia('(max-width:760px)'),reflow=()=>{const feed=el('fw-feed');if(!feed.contains(document.activeElement))feed.open=!compact.matches;};compact.addEventListener?.('change',reflow);reflow();}
 let polling=false, generation=0;
 async function poll(epoch){
   if(epoch!==generation||!visible())return;
   S.timer=null;
   await read();
   // A read from a previous visit must never start a second timer.
   if(epoch!==generation||!visible())return;
   if(S.plan&&!planValid())invalidate();
   controls();
   S.timer=setTimeout(()=>poll(epoch),3000);
 }
 function syncPolling(){
   const active=visible();
   if(active===polling)return;
   polling=active;
   generation++;
   if(active){poll(generation);return;}
   clearTimeout(S.timer);S.timer=null;
   invalidate();controls();
 }
 S.scope=newScope();
 new MutationObserver(syncPolling).observe(workspace,{attributes:true,attributeFilter:['hidden']});
 document.addEventListener('visibilitychange',syncPolling);
 syncPolling();
})();
'''
