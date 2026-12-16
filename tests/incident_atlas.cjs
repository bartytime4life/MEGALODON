// Synthetic ransomware.live-shaped claims. All external effects are recorded and forbidden.
const assert = require('node:assert/strict'), vm = require('node:vm');
const code = require('node:fs').readFileSync(0, 'utf8');
const nodes = new Map(), effects = [], posted = [], listeners = {};
function node(tag) {
  if (tag === 'a' || tag === 'img' || tag === 'iframe') effects.push(tag);
  return {
    tag, text: '', children: [], events: {}, attrs: {}, value: '', hidden: false, disabled: false,
    get textContent() { return this.text + this.children.map(c => c.textContent ?? c).join(' '); },
    set textContent(value) { this.text = String(value); this.children = []; },
    set innerHTML(value) { effects.push('markup'); },
    append(...values) { this.children.push(...values); },
    replaceChildren(...values) { this.text = ''; this.children = values; },
    addEventListener(type, fn) { this.events[type] = fn; },
    getAttribute(key) { return this.attrs[key] ?? null; },
    setAttribute(key, value) { this.attrs[key] = value; },
    removeAttribute(key) { delete this.attrs[key]; }
  };
}
const get = id => { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); };
const atlas = id => get('ki-atlas-' + id);
const frameWindow = {postMessage(value, origin) { posted.push({value: JSON.parse(JSON.stringify(value)), origin}); }};
atlas('frame').contentWindow = frameWindow;
for (const name of ['source', 'country', 'group', 'sector']) atlas(name).value = 'all';
const origin = 'http://127.0.0.1:8797';
vm.runInNewContext(code, {
  document: {getElementById: get, createElement: node},
  window: {location: {origin}, addEventListener(type, fn) { listeners[type] = fn; }},
  fetch() { effects.push('fetch'); }, XMLHttpRequest() { effects.push('xhr'); }
});

const claim = (victim, group, country, discovered, extra = {}) => ({
  activity: 'Manufacturing', attackdate: discovered, claim_url: 'http://example' + 'onion.onion/leak', country,
  data_size: null, description: 'synthetic', discovered, domain: '', group, press: null, ransom: null,
  screenshot: 'https://images.example.invalid/s.png', url: 'https://example.invalid/', victim, ...extra});
const sample = [
  claim('Alpha Foundry', 'groupa', 'US', '2026-12-14T10:00:00.000000+00:00'),
  claim('Beta Clinic', 'groupb', 'DE', '2026-12-15T09:00:00.123456+00:00', {activity: 'Healthcare'}),
  claim('Gamma Ltd', 'groupa', 'US', '2026-12-16T08:00:00+00:00', {attackdate: '2026-12-10'}),
  claim('Gamma Ltd', 'groupa', 'US', '2026-12-16T08:00:00+00:00'),
  claim('Delta Shipping', 'groupc', '', '2026-12-13 07:00:00', {activity: 'Not Found'}),
];
function read(raw, size = Buffer.byteLength(raw)) {
  atlas('file').files = [{size, text: async () => raw}];
  return atlas('file').events.change();
}
const rows = () => atlas('list').children.map(card => card.textContent);
const message = (data, source = frameWindow, from = origin) => listeners.message({data, source, origin: from});

async function test() {
  assert.equal(atlas('status').textContent, '');
  await read(JSON.stringify(sample));
  assert.match(atlas('status').textContent, /^4 distinct claims/);
  assert.equal(atlas('total').textContent, '4 incidents (ransomware.live 4) · 2 countries · 2026-12-13 to 2026-12-16 · 1 without a mapped country');
  assert.equal(atlas('frame').hidden, false);
  assert.equal(atlas('frame').getAttribute('src'), '/incident-map');
  assert.match(rows()[0], /^2026-12-16 · ransomware.live · groupa Gamma Ltd United States of America · Manufacturing · Reported attack day 2026-12-10$/);
  assert.match(rows()[3], /No country tag · Category not reported/);
  const everything = JSON.stringify([...nodes.values()].map(n => n.textContent));
  for (const hidden of ['onion', 'images.example', 'example.invalid', 'synthetic']) assert.ok(!everything.includes(hidden), hidden);

  assert.equal(posted.length, 0, 'nothing is sent before the map document reports ready');
  message({type: 'megalodon:incident-map-ready'}, {postMessage() {}});
  message({type: 'megalodon:incident-map-ready'}, frameWindow, 'http://evil.invalid');
  assert.equal(posted.length, 0, 'foreign frames and origins are ignored');
  message({type: 'megalodon:incident-map-ready'});
  assert.equal(posted.length, 1);
  assert.equal(posted[0].origin, origin);
  assert.deepEqual(posted[0].value.points.map(p => [p.code, p.count, p.selected]), [['US', 2, false], ['DE', 1, false]]);
  assert.deepEqual([posted[0].value.points[0].longitude, posted[0].value.points[0].latitude], [-97.5, 39.5]);

  message({type: 'megalodon:incident-country', code: 'DE'});
  assert.equal(atlas('country').value, 'DE');
  assert.equal(rows().length, 1);
  assert.deepEqual(posted.at(-1).value.points.map(p => [p.code, p.selected]), [['US', false], ['DE', true]]);
  message({type: 'megalodon:incident-country', code: 'FR'});
  assert.equal(atlas('country').value, 'DE', 'a country absent from the file cannot be selected');
  message({type: 'megalodon:incident-country', code: 'DE'});
  assert.equal(atlas('country').value, 'all', 'selecting the highlighted country again clears it');

  atlas('group').value = 'groupa'; atlas('group').events.change();
  assert.equal(rows().length, 2);
  assert.deepEqual(posted.at(-1).value.points.map(p => [p.code, p.count]), [['US', 2]]);
  atlas('reset').events.click();
  atlas('filter').value = 'clinic'; atlas('filter').events.input();
  assert.equal(rows().length, 1);
  assert.match(atlas('countries').textContent, /^Germany · 1/);
  atlas('reset').events.click();

  // EuRepoC: quoted fields with commas, quotes and line breaks; duplicate header names keep the first column.
  const header = ['incident_id','name','description','start_date','incident_type','receiver_country_alpha_2_code','receiver_category','initiator_country','source_url','initiator_country'];
  const q = v => '"' + String(v).replace(/"/g, '""') + '"';
  const line = cells => cells.map(q).join(',');
  const eurepoc = [line(header),
    line(['4163', 'State registries disrupted', 'Line one,\n"quoted" line two', '19.12.2024', 'Disruption;Hijacking with Misuse', 'UA', 'State institutions / political system', 'Russia', 'https://example.invalid/a', 'Ignored']),
    line(['17', 'Ministries in two states, with commas', '', '03.05.2021', 'Data theft', 'DE;PL;DE;EU', 'State institutions / political system;End user(s) / specially protected groups', 'Not available', '', '']),
    line(['18', 'Bad date row', '', '2021-05-03', 'Data theft', 'DE', 'x', 'Russia', '', '']),
    line(['17', 'Duplicate id', '', '03.05.2021', 'Data theft', 'DE', 'x', 'Russia', '', '']),
  ].join('\r\n') + '\r\n';
  const euFile = atlas('eurepoc-file');
  euFile.files = [{size: Buffer.byteLength(eurepoc), text: async () => eurepoc}];
  await euFile.events.change();
  assert.equal(get('ki-atlas-eurepoc-status').textContent, '2 distinct incidents read in this tab · 2 unreadable rows skipped. Nothing was uploaded or saved.');
  assert.match(atlas('total').textContent, /^6 incidents \(ransomware.live 4 · EuRepoC 2\) · 4 countries · 2021-05-03 to 2026-12-16/);
  assert.match(rows()[4], /^2024-12-19 · EuRepoC · Initiator: Russia State registries disrupted Ukraine · State institutions \/ political system · EuRepoC #4163 · Disruption, Hijacking with Misuse$/);
  assert.match(rows()[5], /^2021-05-03 · EuRepoC Ministries in two states, with commas Germany, Poland · /);
  assert.equal(atlas('list').children[4].className, 'ki-eu');
  const everythingEu = JSON.stringify([...nodes.values()].map(n => n.textContent));
  for (const hidden of ['Line one', 'example.invalid', 'Ignored']) assert.ok(!everythingEu.includes(hidden), hidden);
  assert.deepEqual(posted.at(-1).value.points.map(p => [p.code, p.count]), [['DE', 2], ['US', 2], ['PL', 1], ['UA', 1]]);
  atlas('source').value = 'eu'; atlas('source').events.change();
  assert.equal(rows().length, 2);
  message({type: 'megalodon:incident-country', code: 'PL'});
  assert.equal(rows().length, 1);
  atlas('reset').events.click();
  get('ki-atlas-eurepoc-clear').events.click();
  assert.equal(rows().length, 4);
  for (const bad of ['incident_id,name\r\n1,x\r\n', line(header) + '\r\n' + '"unterminated']) {
    euFile.files = [{size: bad.length, text: async () => bad}];
    await euFile.events.change();
    assert.match(get('ki-atlas-eurepoc-status').textContent, /^Cannot read/, bad);
  }
  assert.equal(rows().length, 4, 'a rejected EuRepoC file leaves ransomware claims in place');

  const many = Array.from({length: 23}, (_, i) => claim('Org ' + i, 'g', 'FR', '2026-11-' + String(i + 1).padStart(2, '0')));
  await read(JSON.stringify(many));
  assert.equal(atlas('page').textContent, 'Showing 1–10 of 23');
  atlas('next').events.click(); atlas('next').events.click();
  assert.equal(atlas('page').textContent, 'Showing 21–23 of 23');
  assert.equal(atlas('next').disabled, true);

  for (const bad of ['{}', '[]', 'not json', JSON.stringify([claim('X', 'g', 'USA', '2026-12-01')]),
    JSON.stringify([claim('X', 'g', 'US', 'yesterday')]), JSON.stringify([claim('', 'g', 'US', '2026-12-01')]),
    JSON.stringify([claim('X‮', 'g', 'US', '2026-12-01')])]) {
    await read(bad);
    assert.match(atlas('status').textContent, /^Cannot read/, bad);
    assert.equal(atlas('frame').hidden, true);
    assert.equal(atlas('frame').getAttribute('src'), null);
  }
  await read('[]', 4 * 1024 * 1024 + 1);
  assert.match(atlas('status').textContent, /^Cannot read/);
  await read(JSON.stringify(sample));
  atlas('clear').events.click();
  assert.equal(atlas('status').textContent, 'No file selected.');
  assert.deepEqual(rows(), []);
  assert.equal(atlas('frame').hidden, true);
  assert.deepEqual(effects, []);
}
test().catch(error => { console.error(error); process.exit(1); });
