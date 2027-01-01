// Synthetic incident rows through a fake local API. Every other external effect is recorded and forbidden.
const assert = require('node:assert/strict'), vm = require('node:vm');
const code = require('node:fs').readFileSync(0, 'utf8');
const nodes = new Map(), effects = [], posted = [], listeners = {}, requests = [];
let focused = null;
function node(tag) {
  if (['a', 'img', 'script'].includes(tag)) effects.push(tag);
  const n = {
    tagName: tag ? String(tag).toUpperCase() : undefined, text: '', children: [], events: {}, attrs: {}, dataset: {}, style: {},
    value: '', hidden: false, disabled: false, checked: false, className: '',
    get textContent() { return this.text + this.children.map(c => c.textContent ?? c).join(' '); },
    set textContent(value) { this.text = String(value); this.children = []; },
    set innerHTML(value) { effects.push('markup'); },
    focus() { focused = this; },
    append(...values) { this.children.push(...values); },
    replaceChildren(...values) { this.text = ''; this.children = values; },
    addEventListener(type, fn) { this.events[type] = fn; },
    getAttribute(key) { return this.attrs[key] ?? null; },
    setAttribute(key, value) { this.attrs[key] = String(value); },
    removeAttribute(key) { delete this.attrs[key]; },
    querySelectorAll() { return this.children.filter(c => c && c.tagName === 'BUTTON'); },
  };
  return n;
}
const get = id => { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); };
const atlas = id => get('ki-atlas-' + id);
nodes.set('ki-atlas-frame', node('iframe'));
const frameWindow = {postMessage(value, origin) { posted.push({value: JSON.parse(JSON.stringify(value)), origin}); }};
atlas('frame').contentWindow = frameWindow;
const chip = (group, key, value) => { const b = node('button'); b.dataset[key] = value; atlas(group).children.push(b); return b; };
for (const r of ['7', '30', '90', '365', 'all']) chip('range', 'range', r);
for (const s of ['all', 'rl', 'eu']) chip('sources', 'source', s);
const origin = 'http://127.0.0.1:8797', token = 'a'.repeat(32);
// Pin the UTC rollover. The six replay years end with yesterday's newest
// report (2026), even though the clock has already reached 2027.
const fixtureNow = Date.UTC(2027, 0, 1, 12);
const iso = back => new Date(fixtureNow - back * 864e5).toISOString().slice(0, 10);
const row = (source, title, actor, countries, category, date, extra = {}) =>
  ({source, id: source === 'eu' ? String(title.length) : '', title, actor, countries, category, date, note: '', ...extra});
const rows = [
  row('rl', 'Alpha Foundry', 'groupa', ['US'], 'Manufacturing', iso(1)),
  row('rl', 'Beta Clinic', 'groupb', ['DE'], 'Healthcare', iso(3)),
  row('rl', 'Gamma Ltd', 'groupa', ['US'], 'Manufacturing', iso(20), {note: 'Reported attack day ' + iso(25)}),
  row('rl', 'Delta Shipping', 'groupc', [], '', iso(60)),
  row('eu', 'State registries disrupted', 'Initiator: Russia', ['UA'], 'State institutions / political system', '2024-12-19', {note: 'EuRepoC #4163'}),
  row('eu', 'Ministries in two states', '', ['DE', 'PL'], 'State institutions / political system', '2021-05-03'),
  {source: 'rl', id: '', title: 'Bad', actor: '', countries: ['ZZ'], category: '', date: iso(1), note: ''},
];
let snapshot = {schema: 'megalodon-incident-atlas-v1', token, enabled: true, state: 'ready', rows,
  sources: {rl: {name: 'ransomware.live recent victims', retrieved_at: new Date(fixtureNow - 2 * 3600e3).toISOString(), checked_at: null,
                 next_check_at: new Date(fixtureNow + 3 * 3600e3).toISOString(), count: 4, skipped: 0, error: null, license: 'Source: Ransomware.live'},
            eu: {name: 'EuRepoC', retrieved_at: new Date(fixtureNow - 3 * 864e5).toISOString(), checked_at: null,
                 next_check_at: null, count: 2, skipped: 1, error: null, license: 'CC BY-NC 4.0'}}};
let hold = null, unavailable = true;
async function fakeFetch(path, options) {
  requests.push({path, options});
  if(unavailable) return {ok: false, text: async () => "{}"};
  if (hold && options.method !== 'POST') {
    const stale = JSON.stringify(snapshot);
    return new Promise(resolve => { hold = () => resolve({ok: true, text: async () => stale}); });
  }
  assert.equal(path, '/api/incidents');
  assert.equal(options.redirect, 'error');
  assert.equal(options.credentials, 'same-origin');
  if (options.method === 'POST') {
    assert.equal(options.headers['X-Megalodon-Intelligence-Token'], token);
    const body = JSON.parse(options.body);
    if (body.action === 'configure') snapshot = {...snapshot, ...('enabled' in body ? {enabled: body.enabled} : {}), ...('every' in body ? {every: body.every} : {})};
    if (body.action === 'update') snapshot = {...snapshot, state: 'updating'};
  } else assert.equal(options.headers['X-Megalodon-Check'], '1');
  return {ok: true, text: async () => JSON.stringify(snapshot)};
}
const timers = [], callbacks = [], cancelled = new Set();
let hidden = false, elapsed = 0;
class Clock extends Date { static now() { return fixtureNow + elapsed; } }
function visibility(value) {
  hidden = value;
  listeners.visibilitychange();
}
vm.runInNewContext(code, {
  document: {get activeElement() { return focused; }, getElementById: get, createElement: node, createElementNS: (_, tag) => node(tag), get hidden() { return hidden; },
    addEventListener(type, fn) { listeners[type] = fn; }},
  window: {location: {origin}, addEventListener(type, fn) { listeners[type] = fn; }},
  fetch: fakeFetch, AbortController, Date: Clock, Map, Set, JSON, Math, Number, String, Object, Array, Promise,
  setTimeout(fn, ms) { timers.push(ms); callbacks.push(fn); return timers.length; }, clearTimeout(id) { cancelled.add(id); },
});
const flush = () => new Promise(resolve => setImmediate(resolve));
const list = () => atlas('list').children.map(card => card.textContent);
const ranks = id => atlas(id).children.map(item => item.textContent.trim());
const message = (data, source = frameWindow, from = origin) => listeners.message({data, source, origin: from});

async function test() {
  await flush(); await flush();
  assert.equal(requests.length, 1, 'the panel reads the local cache once on load');
  for (const field of ['incidents', 'countries', 'actors']) {
    assert.equal(atlas('kpi-'+field).textContent, '–', 'an unreadable cache has no count');
  }
  assert.match(atlas('fresh').textContent,/unavailable/);
  assert.doesNotMatch(atlas('empty').textContent,/downloads it automatically/);
  unavailable = false;
  await callbacks.at(-1)(); await flush();
  assert.equal(atlas('kpi-incidents').textContent, '6');
  assert.equal(atlas('kpi-countries').textContent, '4');
  assert.equal(atlas('kpi-actors').textContent, '4');
  assert.equal(atlas('kpi-newest').textContent, iso(1));
  assert.match(atlas('fresh').textContent, /^Updated 2 hours ago · updates automatically$/);
  assert.equal(atlas('dot').className, 'ki-dot ok');
  assert.equal(atlas('frame').getAttribute('src'), '/incident-map');
  assert.equal(atlas('empty').hidden, true);
  assert.match(list()[0], new RegExp('^' + iso(1) + ' · ransomware.live · groupa Alpha Foundry United States of America · Manufacturing$'));
  assert.ok(list().some(t => t.includes('No country tag · Sector not reported')));
  assert.match(ranks('countries')[0], /^(Germany|United States of America) 2$/);
  assert.match(ranks('actors')[0], /^groupa 2$/);
  assert.match(ranks('sectors')[0], /^(Manufacturing|State institutions \/ political system) 2$/);
  assert.match(atlas('source-status').textContent, /1 unreadable rows skipped/);

  assert.equal(posted.length, 0, 'nothing is sent before the map document reports ready');
  message({type: 'megalodon:incident-map-ready'}, {postMessage() {}});
  message({type: 'megalodon:incident-map-ready'}, frameWindow, 'http://evil.invalid');
  assert.equal(posted.length, 0, 'foreign frames and origins are ignored');
  message({type: 'megalodon:incident-map-ready'});
  assert.equal(posted.at(-1).origin, origin);
  assert.deepEqual(posted.at(-1).value.points.map(p => [p.code, p.count]).sort(), [['DE', 2], ['PL', 1], ['UA', 1], ['US', 2]]);
  const us = posted.at(-1).value.points.find(p => p.code === 'US');
  assert.deepEqual([us.share, us.top, us.recent, us.pulse], [33, 'groupa', 1, true], 'map points carry share, top group and a pulse for fresh reports');
  assert.equal(posted.at(-1).value.points.find(p => p.code === 'UA').pulse, false);
  assert.equal(posted.at(-1).value.caption, '');

  // Live strip and facts.
  assert.equal(atlas('countdown').textContent, 'Next check in about 3 hours');
  assert.equal(atlas('beat').className, 'ki-live on');
  assert.match(atlas('feed').children[0].textContent, /^Yesterday Alpha Foundry groupa · United States of America$/);
  assert.equal(atlas('arrived').hidden, true);
  const facts = () => atlas('facts').children.map(b => b.textContent);
  assert.deepEqual(facts(), [
    'New 2 incidents in the 7 days to ' + iso(1) + ' Against 0 the week before',
    '2 new groups first seen in 30 days groupb, groupa',
    '67% Top 3 countries · 4 of 6 reports Germany, United States of America, Poland',
    '40% hit Manufacturing The most targeted sector of 5 incidents with a sector']);
  atlas('facts').children[2].events.click();
  assert.equal(atlas('kpi-incidents').textContent, '4', 'open all four reports behind 67%');
  assert.deepEqual(atlas('list').children.map(card => card.children[1].textContent),
    ['Alpha Foundry', 'Beta Clinic', 'Gamma Ltd', 'Ministries in two states']);
  assert.equal(focused, atlas('claims-title'));
  assert.match(atlas('active').textContent, /^Any of: Germany, United States of America, Poland ✕/);
  const selectedCodes = () => posted.at(-1).value.points.filter(p => p.selected).map(p => p.code).sort();
  assert.deepEqual(selectedCodes(), ['DE', 'PL', 'US']);
  assert.match(atlas('coverage').textContent, /^4 of 4 shown/);
  assert.equal(atlas('countries').children.filter(li => li.children[0].attrs['aria-pressed'] === 'true').length, 3);
  assert.equal(facts().some(f => f.includes('Top 3 countries')), false);
  atlas('sources').events.click({target: atlas('sources').children[2]});
  assert.deepEqual(selectedCodes(), ['DE', 'PL'], 'changing source does not recompute the three countries');
  assert.equal(list().length, 1, 'the joint report appears once');
  atlas('sources').events.click({target: atlas('sources').children[0]});
  atlas('active').children[0].events.click();
  assert.equal(list().length, 6);
  assert.deepEqual(selectedCodes(), []);
  atlas('facts').children[2].events.click();
  message({type: 'megalodon:incident-country', code: 'DE'});
  assert.deepEqual(selectedCodes(), ['DE']);
  assert.equal(list().length, 2);
  atlas('countries').children[0].children[0].events.click();
  assert.equal(list().length, 6);
  focused = null;

  // The Germany/Poland record contributes once to coverage and once to each column.
  const cells = () => atlas('matrix').children[1].children.flatMap(tr => tr.children.slice(1).map(td => td.children[0]));
  const findCell = text => cells().find(b => b.getAttribute('aria-label').startsWith(text));
  assert.match(atlas('coverage').textContent, /^5 of 6 shown · Missing country or sector: 1/);
  assert.equal(cells().length, 12);
  assert.equal(findCell('Germany · Manufacturing').disabled, true);
  assert.equal(findCell('Germany · State institutions').textContent, '1');
  assert.equal(findCell('Poland · State institutions').textContent, '1');
  findCell('United States of America · Manufacturing').events.click();
  assert.match(atlas('pair').textContent, /Manufacturing.*US 2 of 2 · 100%.*Elsewhere 0 of 3 · 0%/);
  findCell('Germany · State institutions').events.click();
  assert.match(atlas('pair').textContent, /DE 1 of 2 · 50%.*Elsewhere 1 of 3 · 33%.*0 ransomware.live +1 EuRepoC.*2021-05-03/);
  assert.equal(atlas('kpi-incidents').textContent, '6', 'inspection alone leaves the selection intact');
  atlas('open-pair').events.click();
  assert.equal(list().length, 1);
  assert.equal(cells().length, 1, 'a joint report cannot widen a selected country');
  assert.match(atlas('pair').textContent, /No tagged reports elsewhere/);
  assert.match(list()[0], /Ministries in two states/);
  atlas('by-actor').events.click();
  assert.equal(atlas('inspect').hidden, true, 'no actor, no inferred assignment');
  assert.equal(atlas('matrix').children.length, 0);
  atlas('active').children.at(-1).events.click();
  assert.equal(findCell('United States of America · groupa').textContent, '2');
  atlas('by-sector').events.click();
  assert.equal(requests.length, 2, 'only the initial read and retry were sent, comparisons are entirely local');

  // A background read must keep keyboard navigation independent of the inspected pair.
  const keyboardCell = () => findCell('Germany · Healthcare');
  keyboardCell().focus();
  await callbacks.at(-1)();
  assert.equal(focused, keyboardCell(), 'restore the same country and row after polling');
  assert.match(atlas('pair').textContent, /Manufacturing/, 'focus does not select another pair');
  focused = null;

  // Replay steps through the trend buckets and drives the map caption.
  assert.equal(atlas('play').disabled, false);
  assert.equal(atlas('scrub').max, '5', 'six yearly frames from 2021');
  const before = timers.length;
  atlas('play').events.click();
  assert.equal(atlas('when').textContent, '2021');
  assert.match(atlas('coverage').textContent, /^1 of 1 shown/);
  assert.equal(cells().length, 2, 'one multi-country report in the replay frame');
  assert.equal(atlas('kpi-incidents').textContent, '1');
  assert.equal(atlas('play').textContent, '❚❚ Pause');
  assert.equal(posted.at(-1).value.caption, '2021');
  assert.ok(posted.at(-1).value.points.every(p => !p.pulse), 'no pulses while replaying');
  assert.equal(timers.length, before + 1);
  callbacks.at(-1)();
  assert.equal(atlas('when').textContent, '2022');
  assert.equal(atlas('kpi-incidents').textContent, '0');
  const later = atlas('trend').children[0].children.filter(c => /later/.test(c.attrs.class || ''));
  assert.ok(later.length >= 3, 'bars outside the frame are dimmed');
  const replayHandle = timers.length;
  const callsBeforeHide = requests.length;
  visibility(true);
  assert.ok(cancelled.has(replayHandle));
  assert.equal(atlas('play').textContent, '▶ Resume');
  visibility(false);
  assert.equal(requests.length, callsBeforeHide, 'no early read on short hide');
  assert.equal(atlas('when').textContent, '2022');
  atlas('scrub').value = '5'; atlas('scrub').events.input();
  assert.equal(atlas('play').textContent, '▶ Replay');
  assert.equal(atlas('kpi-incidents').textContent, '4');
  assert.match(atlas('active').textContent, /^Replay: \d{4} ✕/);
  atlas('build').checked = true; atlas('build').events.change();
  assert.equal(atlas('kpi-incidents').textContent, '6');
  assert.equal(posted.at(-1).value.caption, 'Up to 2026');
  atlas('active').children[0].events.click();
  atlas('build').checked = false;
  assert.equal(atlas('when').textContent, 'All 6 years');
  assert.equal(posted.at(-1).value.caption, '');

  // Time range chips.
  atlas('range').events.click({target: atlas('range').children[1]});
  assert.equal(atlas('kpi-incidents').textContent, '3', '30 days keeps three recent claims');
  assert.equal(atlas('range').children[1].attrs['aria-pressed'], 'true');
  const svg = atlas('trend').children[0];
  assert.equal(svg.tagName, 'SVG');
  const hits = svg.children.filter(c => c.attrs.class === 'hit');
  assert.ok(hits.length >= 3);
  hits.at(-1).events.click();
  assert.match(atlas('active').textContent, /^Period: /);
  assert.equal(atlas('range').children[1].attrs['aria-pressed'], 'false');
  assert.equal(atlas('kpi-incidents').textContent, '1');
  atlas('active').children[0].events.click();
  assert.equal(atlas('kpi-incidents').textContent, '3');
  atlas('range').events.click({target: atlas('range').children[4]});

  // Source chips and map country selection.
  atlas('sources').events.click({target: atlas('sources').children[2]});
  assert.equal(atlas('kpi-incidents').textContent, '2');
  assert.equal(atlas('mix-rl').textContent, '· filtered out');
  assert.equal(atlas('mix-eu').textContent, '· 2');
  assert.equal(atlas('mix-claims').attrs.width, '0');
  assert.equal(atlas('mix-research').attrs.width, '1000');
  message({type: 'megalodon:incident-country', code: 'PL'});
  assert.equal(atlas('kpi-incidents').textContent, '1');
  assert.deepEqual(posted.at(-1).value.points.filter(p => p.selected).map(p => p.code), ['PL']);
  assert.match(atlas('active').textContent, /Country: Poland ✕/);
  message({type: 'megalodon:incident-country', code: 'FR'});
  assert.equal(atlas('kpi-incidents').textContent, '1', 'a country absent from the data cannot be selected');
  message({type: 'megalodon:incident-country', code: 'PL'});
  assert.equal(atlas('kpi-incidents').textContent, '2', 'selecting the highlighted country again clears it');
  atlas('sources').events.click({target: atlas('sources').children[0]});

  // Ranking buttons toggle filters; Clear all resets.
  atlas('actors').children[0].children[0].events.click();
  assert.equal(atlas('kpi-incidents').textContent, '2');
  atlas('filter').value = 'foundry'; atlas('filter').events.input();
  assert.equal(atlas('kpi-incidents').textContent, '1');
  const clearAll = atlas('active').children.at(-1);
  assert.equal(clearAll.textContent, 'Clear all');
  clearAll.events.click();
  assert.equal(atlas('kpi-incidents').textContent, '6');

  // A reply with a row this tab has not seen marks it as new.
  snapshot = {...snapshot, rows: [...snapshot.rows, row('rl', 'Omega Mills', 'groupd', ['FR'], 'Retail', iso(0))]};
  await atlas('update').events.click(); await flush();
  assert.equal(atlas('arrived').textContent, '1 new since you opened this');
  assert.match(atlas('feed').children[0].textContent, /^Today Omega Mills groupd · France New$/);
  assert.equal(posted.at(-1).value.points.find(p => p.code === 'FR').pulse, true);
  snapshot = {...snapshot, state: 'ready', rows: snapshot.rows.slice(0, -1)};
  atlas('every').value = '3600'; await atlas('every').events.change(); await flush();
  assert.deepEqual(JSON.parse(requests.at(-1).options.body), {action: 'configure', every: 3600});

  // A source's first download is its whole history, not a wave of new reports.
  const every = snapshot.rows;
  snapshot = {...snapshot, rows: every.filter(r => r.source === 'eu')};
  await atlas('update').events.click(); await flush();
  const seen = atlas('arrived').textContent;
  snapshot = {...snapshot, rows: [...snapshot.rows, row('rl', 'Omega Mills', 'groupd', ['FR'], 'Retail', iso(0))]};
  await atlas('update').events.click(); await flush();
  assert.equal(atlas('arrived').textContent, seen, 'evicted badges cannot mark a first download as new');
  snapshot = {...snapshot, rows: every};
  await atlas('update').events.click(); await flush();

  // Paging.
  snapshot = {...snapshot, rows: Array.from({length: 23}, (_, i) => row('rl', 'Org ' + i, 'g', ['FR'], 'Retail', iso(i)))};
  await (async () => { atlas('update').disabled = false; })();
  // A saved file overrides one source in this tab only.
  const csv = ['incident_id,name,start_date,incident_type,receiver_country_alpha_2_code,receiver_category,initiator_country',
    '9,"Imported, with comma",03.05.2021,Data theft,"DE;EU",Government,China', '10,Bad date,2021-05-03,x,DE,x,x'].join('\r\n');
  atlas('eurepoc-file').files = [{size: csv.length, text: async () => csv}];
  await atlas('eurepoc-file').events.change();
  assert.match(atlas('eurepoc-status').textContent, /^1 distinct incidents read in this tab · 1 unreadable rows skipped/);
  assert.match(atlas('fresh').textContent, /using your saved EuRepoC file$/);
  assert.equal(atlas('kpi-incidents').textContent, '5');
  atlas('eurepoc-clear').events.click();
  assert.equal(atlas('kpi-incidents').textContent, '6');
  atlas('file').files = [{size: 5, text: async () => 'nope!'}];
  await atlas('file').events.change();
  assert.match(atlas('status').textContent, /^Cannot read/);
  assert.equal(atlas('kpi-incidents').textContent, '6', 'a rejected file leaves the cached rows in place');

  // Actions carry the token and refresh from the reply.
  await atlas('update').events.click(); await flush();
  assert.equal(requests.at(-1).options.method, 'POST');
  assert.deepEqual(JSON.parse(requests.at(-1).options.body), {action: 'update'});
  assert.equal(atlas('dot').className, 'ki-dot busy');
  assert.equal(atlas('update').disabled, true);
  assert.equal(atlas('page').textContent, 'Showing 1–10 of 23');
  atlas('next').events.click(); atlas('next').events.click();
  assert.equal(atlas('page').textContent, 'Showing 21–23 of 23');
  assert.equal(timers.at(-1), 2500, 'an update in progress is re-read soon');
  atlas('auto').checked = false;
  await atlas('auto').events.change(); await flush();
  assert.deepEqual(JSON.parse(requests.at(-1).options.body), {action: 'configure', enabled: false});
  assert.equal(atlas('auto').checked, false);

  // A background read that started before a settings change cannot undo it.
  hold = true;
  atlas('auto').checked = true;
  await atlas('auto').events.change(); await flush();
  const late = callbacks.at(-1)(); await flush();
  assert.equal(typeof hold, 'function', 'the background read is outstanding');
  atlas('auto').checked = false;
  await atlas('auto').events.change(); await flush();
  assert.equal(snapshot.enabled, false);
  const scheduled = timers.length;
  hold(); hold = null; await late; await flush();
  assert.equal(atlas('auto').checked, false, 'the older enabled snapshot is discarded');
  assert.doesNotMatch(atlas('fresh').textContent, /updates automatically/);
  assert.equal(timers.length, scheduled, 'the discarded read does not reschedule polling');

  // An empty cache explains what happens next.
  snapshot = {...snapshot, state: 'ready', enabled: true, rows: []};
  await atlas('update').events.click(); await flush();
  assert.equal(atlas('frame').hidden, true);
  assert.equal(atlas('cross').hidden, true);
  assert.match(atlas('empty').textContent, /^Downloading incident lists for the first time/);
  // Before the first download finishes, the panel re-reads within seconds.
  snapshot = {...snapshot, state: 'ready', sources: Object.fromEntries(Object.entries(snapshot.sources).map(
    ([k, v]) => [k, {...v, retrieved_at: null, error: null}]))};
  atlas('auto').checked = true;
  await atlas('auto').events.change(); await flush();
  assert.equal(timers.at(-1), 15000, 'a pending first download is polled promptly');
  atlas('auto').checked = false;
  await atlas('auto').events.change(); await flush();
  assert.equal(timers.at(-1), 600000, 'with automatic updates off nothing is pending');
  const last = timers.length, prior = requests.length;
  visibility(true);
  assert.ok(cancelled.has(last));
  elapsed += 601000;
  await callbacks[last - 1]();
  assert.equal(timers.length, last, 'hidden timer cannot rearm');
  assert.equal(requests.length, prior);
  hold = true;
  visibility(false); await flush();
  visibility(true); visibility(false);
  assert.equal(requests.length, prior + 1, 'one overdue read, including a second toggle');
  hold(); hold = null; await flush();
  assert.equal(timers.at(-1), 600000);
  unavailable = true;
  await callbacks.at(-1)(); await flush();
  assert.match(atlas('fresh').textContent, /stale/);
  assert.equal(atlas('countdown').textContent, 'Update status unknown');
  unavailable = false;
  await callbacks.at(-1)(); await flush();
  assert.doesNotMatch(atlas('fresh').textContent, /stale/);
  // A fresh filter pass must move its UTC threshold when the day changes.
  elapsed = 0;
  snapshot = {...snapshot, rows: [row('rl', 'Edge', 'g', ['FR'], 'Retail', iso(30))]};
  await callbacks.at(-1)(); await flush();
  atlas('range').events.click({target: atlas('range').children[1]});
  assert.equal(atlas('kpi-incidents').textContent, '1');
  elapsed += 86400000;
  await callbacks.at(-1)(); await flush();
  assert.equal(atlas('kpi-incidents').textContent, '0');
  assert.deepEqual(effects, []);
}
test().catch(error => { console.error(error); process.exit(1); });
