"""Browse the qualified packet metadata already returned to the Traffic view."""

PACKET_INSPECTOR_HTML = """
<section class="packet-inspector" aria-labelledby="room-packet-title">
  <h3 id="room-packet-title" tabindex="-1">Packet inspector</h3>
  <div id="room-packet-controls" class="packet-controls">
    <label>Search packets<input id="room-packet-search" type="search" maxlength="64"
      placeholder="IP address, port, or record ID" autocomplete="off" spellcheck="false" disabled></label>
    <label>Show<select id="room-packet-filter" disabled>
      <option value="all">All packets</option>
      <option value="syn">TCP connection attempts</option>
      <option value="rst">TCP resets</option>
      <option value="TCP">TCP</option>
      <option value="UDP">UDP</option>
      <option value="ICMP">ICMP</option>
      <option value="ICMPV6">ICMPv6</option>
      <option value="DNS">DNS</option>
      <option value="HTTP">HTTP</option>
      <option value="TLS">TLS</option>
      <option value="OTHER">Other</option>
    </select></label>
  </div>
  <p id="room-packet-status" class="room-meta" role="status">Waiting for saved packet metadata.</p>
  <p id="room-packet-selection-status" class="room-meta packet-selection-notice" role="status"></p>
  <div class="packet-layout">
    <div id="room-activity-table" class="room-table" tabindex="0" role="region"
      aria-label="Scrollable packet list or retained evidence references"></div>
    <section id="room-packet-details" class="packet-details" aria-labelledby="room-packet-details-title" hidden>
      <div class="packet-details-head">
        <h4 id="room-packet-details-title" tabindex="-1">Packet details</h4>
        <button type="button" id="room-packet-return">Back to packet list</button>
      </div>
      <a class="packet-evidence-guide" href="#packet-evidence-glossary">Understand packet evidence terms →</a>
      <dl id="room-packet-fields"></dl>
      <section class="packet-related" aria-labelledby="room-packet-related-title">
        <h5 id="room-packet-related-title">Related findings in this view</h5>
        <p id="room-packet-related-status" class="room-meta" role="status" aria-live="polite"></p>
        <ul id="room-packet-related-list"></ul>
        <p id="room-packet-related-guide" class="room-meta" hidden>Open a related finding to review its exact packet in the current Findings scope. You can also search the returned page in <a id="room-packet-findings-link" href="#room-findings-title">Findings</a> by exact reference. If absent, check the time range, source and pages.</p>
      </section>
    </section>
  </div>
</section>
"""

PACKET_INSPECTOR_CSS = """
.packet-inspector { padding:1rem; border:1px solid #355464; border-radius:8px; background:#0b202b; }
.packet-inspector h3 { margin:0 0 .75rem; }
.packet-controls { display:flex; flex-wrap:wrap; align-items:end; gap:.75rem 1rem; }
.packet-controls label { display:grid; gap:.35rem; min-width:0; color:#d5e8ef; }
.packet-controls label:first-child { flex:1 1 14rem; }
.packet-controls input,.packet-controls select,.packet-inspector button { min-height:44px; }
.packet-controls input,.packet-controls select { width:100%; box-sizing:border-box; }
.packet-selection-notice { color:#f3cda8; }
.packet-selection-notice:empty { margin:0; }
.packet-layout { display:grid; gap:.85rem; align-items:start; }
.packet-layout:has(.packet-details:not([hidden])) { grid-template-columns:minmax(0,1fr) minmax(16rem,28%); }
.packet-layout > * { min-width:0; }
.packet-table tbody tr[data-selected="true"] { background:#163a43; box-shadow:inset 3px 0 #a6f4df; }
.packet-table td { vertical-align:middle; }
.packet-endpoints { display:grid; gap:.25rem; overflow-wrap:anywhere; }
.packet-protocol { display:inline-block; padding:.18rem .4rem; border:1px solid #587181; border-radius:4px; }
.packet-protocol[data-kind="syn"] { border-color:#69bfae; color:#b4f4e8; }
.packet-protocol[data-kind="rst"] { border-color:#c59364; color:#f3cda8; }
.packet-table button,.packet-details button { white-space:nowrap; }
.packet-details { padding:.85rem; border:1px solid #4b717d; border-radius:6px; background:#102c39; }
.packet-details-head { display:flex; gap:.65rem; flex-wrap:wrap; align-items:center; justify-content:space-between; }
.packet-details h4 { margin:0; }
.packet-details dl { display:grid; gap:.5rem; margin:.7rem 0 0; }
.packet-details dl div { display:grid; grid-template-columns:minmax(6rem,1fr) minmax(0,2fr); gap:.5rem; }
/* One shared status treatment for Traffic and Findings; text carries meaning. */
.packet-details dl .packet-quality-summary { grid-template-columns:minmax(0,1fr); gap:.2rem; padding:.6rem; min-width:0; border:1px solid #587181; border-radius:6px; background:#142e3a; }
.packet-quality-summary dt { font-size:.75rem; font-weight:600; }
.packet-quality-summary dd { font-weight:700; color:#e2f1f3; }
.packet-quality-summary[data-quality="limited"] { border-color:#d2a873; }
.packet-quality-summary[data-quality="limited"] dd { color:#f2d2a6; }
.packet-quality-summary[data-quality="stale"] { border-style:dashed; }
.packet-evidence-guide { display:inline-block; min-height:44px; align-content:center; overflow-wrap:anywhere; max-width:100%; margin-top:.35rem; }
.packet-details dt { color:#bad0da; }
.packet-details dd { margin:0; overflow-wrap:anywhere; font-variant-numeric:tabular-nums; }
.packet-related { border-top:1px solid #4b717d; margin-top:1rem; padding-top:.75rem; }
.packet-related h5 { margin:0; font-size:1rem; }
.packet-related ul { padding-left:1.2rem; overflow-wrap:anywhere; }
.packet-related li { margin:.5rem 0; }
.packet-related code { display:block; overflow-wrap:anywhere; white-space:normal; }
.packet-related a { display:inline-block; min-height:44px; align-content:center; }
.packet-related button { margin-top:.35rem; white-space:normal; max-width:100%; }
.packet-inspector :focus-visible { outline:3px solid #a6f4df; outline-offset:2px; }
@media(max-width:860px) {
  .packet-layout:has(.packet-details:not([hidden])) { grid-template-columns:minmax(0,1fr); }
  .packet-details { scroll-margin-top:.6rem; }
}
"""

PACKET_INSPECTOR_JS = r"""
const packetInspector = {events:null, selected:null, buttons:new Map(), stale:false, capture:null, findings:[], generatedAt:null, relatedButtons:new Map()};

function roomPacketKind(event) {
  if (event.protocol !== 'TCP') return '';
  if (event.tcp_flags.includes('RST')) return 'rst';
  if (event.tcp_flags.includes('SYN') && !event.tcp_flags.includes('ACK')) return 'syn';
  return '';
}
function roomPacketStatus(message) {
  const status = byId('room-packet-status');
  if (status.textContent !== message) status.textContent = message;
}
function roomPacketSelectionNotice(message) {
  const notice = byId('room-packet-selection-status');
  if (notice.textContent !== message) notice.textContent = message;
}
function showRoomPacket(event) {
  packetInspector.selected = event;
  for (const [id, {button,row}] of packetInspector.buttons) {
    const selected = event?.id === id;
    button.setAttribute('aria-pressed', String(selected));
    row.setAttribute('data-selected', String(selected));
  }
  byId('room-packet-details').hidden = !event;
  renderRoomPacketFields(byId('room-packet-fields'), event, packetInspector.capture, packetInspector.stale);
  renderRoomPacketRelated(event);
}
function roomPacketHandoffFresh() {
  const stamp = packetInspector.generatedAt;
  return !packetInspector.stale && roomStamp(stamp) && Date.now()-Date.parse(stamp)<=300000
    && Date.parse(stamp)-Date.now()<=60000;
}
function returnToRoomPacket(packet,segment) {
  if (typeof navigateWorkspace!=='function' || typeof revealTargetDisclosure!=='function') return false;
  navigateWorkspace('analysis');
  const capture=packetInspector.capture;
  const exact=roomPacketHandoffFresh() && validRoomPacket(packet) && validRoomCapture(capture)
    && capture.segment===segment && roomCaptureMatches(packet,capture)
    && packetInspector.events?.find(event=>packetInspector.buttons.has(event.id)
      && roomCaptureMatches(event,capture) && (sameRoomPacket(packet,event)||packetRunFinished(packet,event)));
  const title=byId(exact?'room-packet-details-title':'room-packet-title');
  showRoomPacket(exact||null);
  roomPacketSelectionNotice(exact?'Returned to the exact saved packet.':
    'Original packet is unavailable in the current returned view. Review the current search, filters and recording.');
  revealTargetDisclosure(title);
  title.focus({preventScroll:true});
  title.scrollIntoView?.({block:'start'});
  return true;
}
if(typeof window!=='undefined')window.MegalodonPackets={returnToPacket:returnToRoomPacket};
function renderRoomPacketRelated(event) {
  // Both lists belong to the same validated, bounded Traffic projection. Do
  // not join by address, port, or an ID taken from another recording segment.
  const capture = packetInspector.capture;
  const related = event ? packetInspector.findings.filter(f => f.event_id === event.id) : [];
  const qualified = Boolean(event && !packetInspector.stale && validRoomCapture(capture) && roomCaptureMatches(event,capture));
  const status = byId('room-packet-related-status'), guide = byId('room-packet-related-guide');
  const focusedRef = [...packetInspector.relatedButtons].find(([,button])=>button===document.activeElement)?.[0];
  packetInspector.relatedButtons.clear();
  const entries = related.map(finding => {
    const item = textNode('li');
    item.append(textNode('strong', `${finding.rule_id} · ${finding.severity} recorded severity`),
      textNode('div', `${finding.detected_at} · local finding ${finding.id}`, 'room-meta'));
    if (qualified) {
      const reference = `detector:${capture.segment}:${finding.id}`;
      item.append(textNode('code',reference));
      if (roomPacketHandoffFresh()) {
        const button = textNode('button','Open exact finding');
        button.type='button';
        button.setAttribute('aria-label',`Open exact finding ${reference}`);
        button.addEventListener('click',()=>{
          const current=packetInspector.selected, receipt=packetInspector.capture;
          // A detached control or expired projection may not initiate a new review.
          if (packetInspector.relatedButtons.get(reference)!==button || !roomPacketHandoffFresh()
            || !current || !sameRoomPacket(event,current) || !validRoomCapture(receipt)
            || receipt.segment!==capture.segment || !roomCaptureMatches(current,receipt)
            || !packetInspector.findings.some(row=>row.id===finding.id&&row.event_id===current.id)) {
            roomPacketSelectionNotice('The linked finding reference is no longer current. Refresh or reselect the packet.');return;
          }
          if (window.MegalodonFindings?.openPacketFinding(reference,current,receipt)!==true)
            roomPacketSelectionNotice('Direct review unavailable. Open Findings, finish any pending scope changes, and search the exact reference.');
        });
        packetInspector.relatedButtons.set(reference,button);
        item.append(button);
      }
    }
    return item;
  });
  byId('room-packet-related-list').replaceChildren(...entries);
  if (!event) status.textContent = '';
  else if (!entries.length) status.textContent = 'No linked findings returned in this bounded view. Missing findings do not establish safe activity.';
  else status.textContent = `${entries.length} linked ${entries.length===1?'finding':'findings'} in this bounded view. Recorded observations, not proof of malicious intent.`
    + (packetInspector.stale ? ' Stale snapshot; refresh before using a qualified reference.'
      : qualified ? '' : ' Source-qualified references are unavailable for this packet.');
  if (event && focusedRef) (packetInspector.relatedButtons.get(focusedRef)||byId('room-packet-details-title')).focus({preventScroll:true});
  if (event && (!qualified || !entries.length) && document.activeElement===byId('room-packet-findings-link')) byId('room-packet-details-title').focus();
  guide.hidden = !qualified || !entries.length;
}
function renderRoomPacketFields(fields, event, capture=null, stale=false) {
  fields.replaceChildren();
  if (!event) return;
  const managed = validRoomCapture(capture) && roomCaptureMatches(event,capture);
  const quality = roomPacketEvidenceQuality(event,capture,stale);
  const status = textNode('div',undefined,'packet-quality-summary');
  status.setAttribute('data-quality',quality.state);
  status.append(textNode('dt','Evidence quality'),textNode('dd',quality.label));
  fields.append(status);
  const values = [
    ['Evidence basis', 'Saved packet metadata · native protocol dissection not established in this view'],
    ['Observed (UTC)', event.observed_at],
    ['Source', roomEndpoint(event.src_ip, event.src_port)],
    ['Destination', roomEndpoint(event.dst_ip, event.dst_port)],
    ['Protocol', event.protocol],
    ['TCP flags', event.tcp_flags.join(', ') || 'None recorded'],
    ['Reported bytes', event.byte_count],
    ['Source type', managed ? 'TShark · managed HUD capture' : event.source === 'jsonl' ? 'JSONL · declared source' : 'Scapy'],
    ['Ingestion run', event.run_id + ' · ' + event.run_status],
    ['Ingestion outcome', roomPacketOutcome(event)],
    ['Record ID', event.id],
  ];
  if (stale) values.unshift(['Evidence freshness', 'Stale · last returned metadata; current state unverified']);
  if (managed) {
    values.push(['Recorded interface', capture.interface],
      ['Session counts reported by dumpcap', capture.dropped===null?'Unknown':`${capture.dropped} dropped · ${capture.interface_received} received`],
      ['Session rows skipped by MEGALODON', capture.skipped===null?'Unknown':String(capture.skipped)]);
  }
  values.push(['Capture coverage', managed && capture.dropped>0?'Incomplete · drops reported':'Unknown · full capture coverage unverified'],
    ['Coverage explanation', roomPacketCoverageNote(event,capture)]);
  for (const [label, value] of values) {
    const field = textNode('div');
    field.append(textNode('dt', label), textNode('dd', value));
    fields.append(field);
  }
}
function roomPacketEvidenceQuality(event, capture, stale=false) {
  // Categorical observation of receipt limitations, not a confidence score.
  // Zero losses in a matched receipt never establish complete capture coverage.
  if (stale) return {state:'stale',label:'Stale snapshot · current evidence unverified'};
  if (!validRoomCapture(capture) || !roomCaptureMatches(event,capture))
    return {state:'unknown',label:'No matched managed receipt · coverage unknown'};
  if (capture.dropped>0 && capture.skipped>0)
    return {state:'limited',label:'Packet drops and skipped metadata reported'};
  if (capture.dropped>0) return {state:'limited',label:'Packet drops reported'};
  if (capture.skipped>0) return {state:'limited',label:'Metadata rows skipped'};
  if (event.run_status==='failed') return {state:'limited',label:'Ingestion failed · coverage unverified'};
  if (event.run_status==='incomplete') return {state:'limited',label:'Ingestion incomplete · coverage unverified'};
  if (event.run_status==='running') return {state:'pending',label:'Recording running · final receipt pending'};
  if (capture.dropped===null || capture.skipped===null)
    return {state:'unknown',label:'Receipt counters unknown · coverage unverified'};
  return {state:'bounded',label:'No drops or skipped metadata reported · full coverage unverified'};
}
function roomPacketOutcome(event) {
  // Only the closed, validated receipt outcomes; a finished ingestion is not
  // a claim of full capture coverage or a successful protocol exchange.
  if (event.run_status === 'running') return 'Running · final receipt pending';
  switch (event.termination_reason) {
    case 'source_exhausted': return 'Completed · source exhausted';
    case 'event_limit_reached': return 'Incomplete · configured event limit reached';
    case 'failed': return 'Failed · ingestion error recorded';
    case 'interrupted': return 'Failed · interrupted';
    default: return 'Unknown · receipt outcome unavailable';
  }
}
function roomPacketCoverageNote(event, capture) {
  if (!validRoomCapture(capture) || !roomCaptureMatches(event,capture)) return 'Capture coverage is unknown. No matched managed recording receipt.';
  const drops = capture.dropped === null ? 'Reported drop and received counts are unknown.'
    : capture.dropped > 0 ? 'The capture session reported drops.' : 'No drops reported.';
  const skipped = capture.skipped === null ? 'Skipped metadata count is unknown.'
    : capture.skipped === 0 ? 'No metadata rows reported skipped.'
    : `MEGALODON skipped ${capture.skipped} metadata ${capture.skipped===1?'row':'rows'}.`;
  return `${drops} ${skipped} Session counts span recording segments. Full capture coverage remains unverified.`;
}
function showRetainedPacketReferences() {
  packetInspector.events = null;
  packetInspector.findings = [];
  packetInspector.generatedAt = null;
  packetInspector.buttons.clear();
  if (packetInspector.selected) showRoomPacket(null);
  else renderRoomPacketRelated(null);
  byId('room-packet-controls').hidden = true;
  roomPacketSelectionNotice('');
  roomPacketStatus('Showing retained evidence references. Choose Return to latest to inspect individual packets.');
}
function roomPacketTimeKey(stamp) {
  const [seconds, fraction=''] = stamp.slice(0,-1).split('.');
  return seconds + fraction.padEnd(6,'0');
}
function renderRoomActivity(events, stale, filterChanged = false, capture=null, findings=[], generatedAt=null) {
  const previous = packetInspector.events;
  const wasLinkFresh = roomPacketHandoffFresh();
  const freshnessChanged = packetInspector.stale !== Boolean(stale);
  const previousCapture = packetInspector.capture;
  const segmentChanged = previousCapture?.segment !== capture?.segment;
  const captureChanged = JSON.stringify(previousCapture)!==JSON.stringify(capture);
  const findingsChanged = JSON.stringify(packetInspector.findings)!==JSON.stringify(findings);
  const sameRows = !segmentChanged && previous?.length === events.length && events.every((event, i) => sameRoomPacket(event, previous[i]));
  packetInspector.events = events;
  packetInspector.stale = Boolean(stale);
  packetInspector.capture = capture;
  packetInspector.findings = findings;
  packetInspector.generatedAt = generatedAt;
  const linkFreshnessChanged = wasLinkFresh!==roomPacketHandoffFresh();
  if (sameRows && !filterChanged && !freshnessChanged && !captureChanged && !findingsChanged && !linkFreshnessChanged) return;
  const search = byId('room-packet-search'), filter = byId('room-packet-filter');
  byId('room-packet-controls').hidden = false;
  search.disabled = filter.disabled = events.length === 0;
  const query = search.value?.trim().toLowerCase().slice(0,64) || '', choice = filter.value || 'all';
  const numeric = /^[0-9]+$/.test(query);
  const shown = events.filter(event => {
    const matchesFilter = choice === 'all' || choice === event.protocol || choice === roomPacketKind(event);
    if (!matchesFilter || !query) return matchesFilter;
    return numeric
      ? [event.id, event.src_port, event.dst_port].some(value => value !== null && String(value) === query)
      : [event.src_ip, event.dst_ip].some(ip => ip.toLowerCase().includes(query));
  });
  const count = events.length === 0 ? 'No saved packet metadata in this time range.'
    : shown.length === 0 ? 'No packets match. Change your search or filter.'
    : `${shown.length} of ${events.length} returned records in this time range. Select a packet to inspect it.`;
  roomPacketStatus(packetInspector.stale ? 'Stale view. ' + count : count);
  if (sameRows && !filterChanged) {
    if (captureChanged || freshnessChanged) showRoomPacket(packetInspector.selected);
    else if (findingsChanged || linkFreshnessChanged) renderRoomPacketRelated(packetInspector.selected);
    return;
  }

  const openPacket = packetInspector.selected;
  const matchesPrevious = (event,prior) => !segmentChanged && Boolean(prior) &&
    (sameRoomPacket(event,prior) || (roomCaptureMatches(prior,previousCapture)
      && roomCaptureMatches(event,capture) && packetRunFinished(prior,event)));
  const selected = openPacket && shown.find(event => matchesPrevious(event,openPacket));
  if (openPacket && !selected) {
    let reason;
    if (segmentChanged) reason = previousCapture?.segment && capture?.segment
      ? 'the recording segment changed' : 'the recording provenance changed';
    else if (!events.some(event => event.id === openPacket.id)) reason = 'the selected packet is no longer in the returned records';
    else if (!events.some(event => matchesPrevious(event,openPacket))) reason = 'the recorded packet details changed';
    else reason = 'the selected packet is hidden by the current search or filter';
    roomPacketSelectionNotice(`Selection cleared: ${reason}.`);
  } else if (filterChanged) roomPacketSelectionNotice('');
  const active = [...packetInspector.buttons].find(([,entry]) => entry.button === document.activeElement)?.[0];
  const activePacket = active && previous?.find(event => event.id === active);
  const restoreActive = activePacket && shown.some(event => matchesPrevious(event,activePacket));
  const detailsFocused = byId('room-packet-details').contains?.(document.activeElement);
  packetInspector.buttons.clear();
  const activity = textNode('table', '', 'packet-table');
  activity.setAttribute('aria-label','Saved packet metadata');
  const head = textNode('thead'), labels = textNode('tr');
  for (const label of ['Observed (UTC)', 'Source → destination', 'Protocol / flags', 'Reported bytes', 'Record']) {
    const cell = textNode('th', label);
    cell.scope = 'col';
    labels.append(cell);
  }
  head.append(labels);
  activity.append(head);
  const body = textNode('tbody');
  const ordered = shown.sort((a,b) => roomPacketTimeKey(b.observed_at).localeCompare(roomPacketTimeKey(a.observed_at))
    || Number(b.id)-Number(a.id));
  for (const event of ordered) {
    const row = textNode('tr');
    const path = textNode('td'), endpoints = textNode('div', '', 'packet-endpoints');
    endpoints.append(textNode('span', roomEndpoint(event.src_ip, event.src_port)),
      textNode('span', '→ ' + roomEndpoint(event.dst_ip, event.dst_port)));
    path.append(endpoints);
    const protocol = textNode('td'), badge = textNode('strong',event.protocol,'packet-protocol');
    badge.setAttribute('data-kind', roomPacketKind(event));
    protocol.append(badge);
    if (event.tcp_flags.length) protocol.append(textNode('span', ' ' + event.tcp_flags.join(', ')));
    const action = textNode('td'), inspect = textNode('button','Inspect ' + event.id);
    inspect.type = 'button';
    inspect.setAttribute('aria-controls','room-packet-details');
    inspect.addEventListener('click', () => {
      const closing = packetInspector.selected?.id === event.id;
      roomPacketSelectionNotice('');
      showRoomPacket(closing ? null : event);
      if (!closing) byId('room-packet-details-title').focus();
    });
    packetInspector.buttons.set(event.id, {button:inspect,row});
    action.append(inspect);
    row.append(textNode('td',event.observed_at), path, protocol, textNode('td',event.byte_count), action);
    body.append(row);
  }
  activity.append(body);
  byId('room-activity-table').replaceChildren(activity);
  showRoomPacket(selected || null);
  if (active || (detailsFocused && !selected)) {
    // A matching numeric ID alone cannot transfer focus onto another packet.
    const restored = restoreActive && packetInspector.buttons.get(active)?.button;
    (restored || byId('room-activity-table')).focus({preventScroll:true});
  }
}
for (const [id, event] of [['room-packet-search','input'],['room-packet-filter','change']]) {
  byId(id).addEventListener(event, () => {
    if (packetInspector.events) renderRoomActivity(packetInspector.events, packetInspector.stale, true, packetInspector.capture, packetInspector.findings, packetInspector.generatedAt);
  });
}
byId('room-packet-return').addEventListener('click', () => {
  const button = packetInspector.buttons.get(packetInspector.selected?.id)?.button;
  roomPacketSelectionNotice('');
  showRoomPacket(null);
  (button || byId('room-activity-table')).focus();
});
"""
