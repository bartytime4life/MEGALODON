"""Explicit, read-only pages of indexed local metadata in Evidence."""

METADATA_HTML = r'''
<section class="storage-panel" id="intel-index" aria-labelledby="intel-index-title">
  <header class="storage-head">
    <div><p class="eyebrow">LOCAL INDEX · 7 DAY WINDOW</p>
      <h2 id="intel-index-title">Local metadata</h2>
      <p>Browse observed entities and their latest evidence references.</p>
    </div>
    <span class="storage-badge" id="intel-index-model">AI · waiting for owner binding</span>
  </header>
  <div class="storage-history-actions">
    <button type="button" id="intel-index-read" data-index-page="first" disabled>Read index</button>
    <button type="button" id="intel-index-next" disabled>Next 25</button>
  </div>
  <p class="storage-caption" role="status" id="intel-index-state">Build or refresh locally with <code>megalodon intel index</code>.</p>
  <ul id="intel-index-rows"></ul>
  <details class="storage-scope"><summary>What this can't tell you</summary>
    <p>Only selected fields from closed segments and optional imports qualify. Missing hours are unknown.
    Grouping, registry names and package matches cannot establish exposure, identity or intent.
    Zeek is an unqualified producer (#445). This snapshot expires for display after 24 hours.
    Rebuilding replaces the separate index. Source records may rotate sooner.</p>
  </details>
</section>
'''

METADATA_CSS = r'''
#intel-index{overflow-wrap:anywhere}
#intel-index-rows{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,18rem),1fr));gap:.65rem;padding:0;list-style:none}
#intel-index-rows li{min-width:0;border-left:2px solid #66b5ae;background:#0d2734;padding:.75rem;font-size:.84rem}
#intel-index-rows span{display:block;font-size:.78rem;margin:.35rem 0;color:#bcd0db}
#intel-index-rows strong{color:#9ce6e0}
#intel-index-rows summary{cursor:pointer;padding:.45rem 0}
'''

METADATA_JS = r'''
;(() => {
  if (typeof localHudLaunch === 'undefined' || typeof document === 'undefined') return;
  const indexNode = name => document.getElementById('intel-index-' + name);
  const first = indexNode('read');
  if (first?.getAttribute?.('data-index-page') !== 'first') return;
  const next = indexNode('next'), rows = indexNode('rows'), state = indexNode('state');
  let cursor = null, expiresAt = 0, expiryTimer = null;
  function expireDisplay() {
    if (!expiresAt || Date.now() < expiresAt) return;
    clearTimeout(expiryTimer);
    expiryTimer = null;
    expiresAt = 0;
    cursor = null;
    rows.replaceChildren();
    next.disabled = true;
    state.textContent = 'Display expired after 24 hours. Read again or run megalodon intel index locally.';
  }
  function append(parent, tag, value) {
    const node = document.createElement(tag);
    node.textContent = value;
    parent.appendChild(node);
    return node;
  }
  async function page(more) {
    if (first.disabled || (more && !cursor)) return;
    const path = '/api/intelligence?view=metadata' + (more ? '&cursor=' + encodeURIComponent(cursor) : '');
    first.disabled = next.disabled = true;
    cursor = null;
    clearTimeout(expiryTimer);
    expiryTimer = null;
    expiresAt = 0;
    rows.replaceChildren();
    state.textContent = 'Reading local index…';
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch(path, {cache:'no-store', credentials:'same-origin', redirect:'error',
        headers:{'X-Megalodon-Check':'1'}, signal:controller.signal});
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (data.schema !== 'megalodon-intel-index-v1' || !Array.isArray(data.rows) || data.rows.length > 25 ||
          !Array.isArray(data.gaps) || data.provider_request_performed !== false) throw new Error();
      const expires = Date.parse(data.expires);
      if (!Number.isFinite(expires) || expires <= Date.now()) throw new Error();
      for (const row of data.rows) {
        const card = document.createElement('li');
        append(card, 'strong', row.kind.replaceAll('_',' ') + ' · ' + row.label);
        append(card, 'span', row.source + ' · ' + row.hour.slice(0,13).replace('T',' ') + ':00 UTC');
        if (row.producer) append(card, 'span', row.producer);
        if (row.context) append(card, 'span', row.context.fact + ' · ' + row.context.confidence);
        const details = document.createElement('details');
        append(details, 'summary', 'Source reference');
        append(details, 'code', row.evidence_ref);
        if (row.context) append(details, 'span', row.context.source + ' · ' + row.context.version);
        card.appendChild(details);
        rows.appendChild(card);
      }
      indexNode('model').textContent = 'AI · ' + data.model;
      state.textContent = data.rows.length + ' shown · ' + data.entities + ' indexed · ' +
        data.start + ' – ' + data.end + ' · Gaps · ' + data.gaps.join(' · ').replaceAll('_',' ');
      cursor = data.next_cursor;
      expiresAt = expires;
      expiryTimer = setTimeout(expireDisplay, Math.min(expires - Date.now() + 1000, 86400000 + 1000));
    } catch {
      rows.replaceChildren();
      state.textContent = 'Index unavailable, expired or changed. Read again or run megalodon intel index locally.';
    } finally {
      clearTimeout(timeout);
      first.disabled = false;
      next.disabled = !cursor;
      expireDisplay();
    }
  }
  document.addEventListener?.('visibilitychange', expireDisplay);
  first.addEventListener('click', () => page(false));
  next.addEventListener('click', () => page(true));
  first.disabled = false;
})();
'''
