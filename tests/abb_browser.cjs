// Synthetic, browser-local ABB index selections. No network or file APIs in the VM.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const code = require('node:fs').readFileSync(0, 'utf8');

const effects = [];
function node(tag = '') {
  if (tag === 'a') effects.push('link');
  return {
    children: [], events: {}, value: '', text: '', disabled: false, hidden: false,
    get textContent() { return this.text + this.children.map(v => v.textContent ?? v).join(' '); },
    set textContent(value) { this.text = String(value); this.children = []; },
    set innerHTML(value) { effects.push('markup'); },
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.text = ''; this.children = children; },
    addEventListener(type, listener) { this.events[type] = listener; },
    setAttribute(name, value) { this[name] = value; },
  };
}
const nodes = new Map();
function get(id) {
  if (!nodes.has(id)) nodes.set(id, node());
  return nodes.get(id);
}
const file = get('ki-abb-file'), clear = get('ki-abb-clear'), list = get('ki-abb-list');
const filter = get('ki-abb-filter'), view = get('ki-abb-view'), status = get('ki-abb-status');
view.value = 'all';
vm.runInNewContext(code, {document: {getElementById: get, createElement: node},
  fetch() { effects.push('fetch'); }, URL});

const date = hour => '2026-03-14T' + hour + ':00:00Z';
function row(id, title = 'Sample unit') {
  const src = 'https://psirt.abb.com/csaf/2026/' + id + '.json';
  return {id, title, published: date(10), updated: date(10),
    content: {type: 'application/json', src}, format: {version: '2.0'},
    link: [{rel: 'self', href: src}, {rel: 'signature', href: src + '.asc'},
      {rel: 'hash', href: src + '.sha256'}, {rel: 'hash', href: src + '.sha512'}]};
}
const page = (...entry) => ({feed: {id: 'abb-security-advisories-csaf-feed-tlp-white',
  updated: date(16), entry}});
function select(data, size = 1024, text = async () => JSON.stringify(data)) {
  file.files = [{size, text}];
  return file.events.change();
}
const shown = () => list.children.filter(child => !child.hidden).map(child => child.textContent);
function change(value) { view.value = value; view.events.change(); }

async function test() {
  const a = row('aa-01', 'Ex\u200bample <em>unit</em>');
  const b = {...row('bb02'), updated: date(14)};
  b.link = b.link.filter(item => item.rel !== 'signature');
  await select(page(a, b));
  assert.match(status.textContent, /2 advisories/i);
  assert.match(status.textContent, /1 revised/i);
  assert.equal(shown().length, 2);
  assert.match(shown()[0], /Revised/);
  assert.match(shown()[0], /Missing/i);
  assert.match(shown()[1], /Published/);
  assert.match(shown()[1], /Example <em>unit<\/em>/);
  for (const scope of ['revised', 'missing']) {
    change(scope);
    assert.equal(shown().length, 1);
    assert.match(shown()[0], /bb02/i);
  }
  change('all');
  filter.value = 'eXaMpLe'; filter.events.input();
  assert.equal(shown().length, 1);
  assert.match(shown()[0], /aa-01/i);
  clear.events.click();

  // Same titles and timestamps do not make different IDs interchangeable.
  const c = row('cc03'), d = row('dd04');
  await select(page(a, b, c, d, row('ee05')));
  await select(page({...a, updated: date(12)}, {...b, updated: date(11)},
    {...c, title: 'New label'}, {...d, link: [...d.link].reverse()}, row('ff06')));
  for (const [id, label] of [['aa-01', 'Updated later'], ['bb02', 'Earlier update'],
    ['cc03', 'Metadata changed'], ['dd04', 'No change'], ['ee05', 'Previous file only'],
    ['ff06', 'Only in this file']]) {
    assert.ok(shown().some(text => text.toLowerCase().includes(id) && text.includes(label)), id);
  }
  change('changed');
  assert.equal(shown().length, 5);
  assert.doesNotMatch(shown().join(' '), /dd04/i);

  clear.events.click();
  const many = Array.from({length: 501}, (_, i) => row('id' + String(i).padStart(3, '0')));
  await select(page(...many.slice(0, 500).reverse()));
  const first = shown();
  assert.match(first[0], /id000/i);
  assert.ok(first.length < 500);
  get('ki-abb-next').events.click();
  assert.doesNotMatch(shown().join(' '), /id000/i);
  get('ki-abb-prev').events.click();
  assert.deepEqual(shown(), first);

  for (const bad of [page(), page(...many), page(a, a), page({...a, updated: date(17)}),
    page({...a, published: date(11)}),
    page({...a, published: '2026-02-31T10:00:00Z'}),
    page({...a, content: {...a.content, src: b.content.src}})]) {
    await select(page(a));
    await select(bad);
    assert.equal(shown().length, 0);
  }
  let reads = 0;
  await select(null, 1048577, async () => { reads++; });
  assert.equal(reads, 0);
  for (const replace of [false, true]) {
    let finish;
    const pending = select(null, 100, () => new Promise(resolve => { finish = resolve; }));
    if (replace) await select(page(c));
    else clear.events.click();
    const before = [status.textContent, shown()];
    finish(JSON.stringify(page(b)));
    await pending;
    assert.deepEqual([status.textContent, shown()], before);
    assert.equal(shown().length, replace ? 1 : 0);
  }
  clear.events.click();
  const panel = get('ki-abb-document');
  const history = [{number:'1',date:date(10)},{number:'2',date:date(11)}];
  const doc = {category:'csaf_security_advisory',csaf_version:'2.0',
    publisher:{name:'ABB PSIRT',category:'vendor',
      namespace:'https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications'},
    tracking:{status:'final',id:'AA-01',version:'2',revision_history:history,
      initial_release_date:date(10),current_release_date:date(11)}};
  const advisory = {document:doc,vulnerabilities:[{remediations:
    ['vendor_fix','vendor_fix','workaround','mitigation','no_fix_planned','none_available'].map(
      category=>({category,details:'Private test text',url:'https://example.invalid/'}))}]};
  await select({document:doc});
  assert.match(panel.textContent,/Fix status unknown/);
  await select(page(a,b));
  assert.equal(panel.textContent,'');
  const later=page(a);
  later.feed.updated=date(18);
  await select(later);
  const readiness=get('ki-abb-readiness');
  await select(advisory);
  assert.match(readiness.textContent,/Vendor fix labels: 2\. Applicability unknown/);
  assert.match(status.textContent,/18:00:00Z.*1 advisory.*0 revised.*Previous index.*16:00:00Z.*1 difference\./);
  assert.match(get('ki-abb-page').textContent,/across both files/);
  assert.match(panel.textContent,/Vendor fix × 2.*Workaround × 1.*Mitigation × 1.*None available × 1.*No fix planned × 1/);
  assert.match(panel.textContent,/Same ID.*Edition match unverified.*Version 2.*Version 1/);
  assert.doesNotMatch(panel.textContent,/Private test text|example\.invalid/);
  change('missing');
  assert.equal(shown().length,1);
  assert.match(shown()[0],/Previous file only/);
  await select({document:{...doc,tracking:{...doc.tracking,id:'XX01'}}});
  assert.match(panel.textContent,/ID absent/);
  assert.doesNotMatch(panel.textContent,/Vendor fix/);
  assert.match(readiness.textContent,/Vendor fix labels: 0/);
  await select(advisory);
  await select(page(a));
  assert.equal(readiness.textContent,'No advisory preview.');
  await select(advisory);
  clear.events.click();
  assert.equal(readiness.textContent,'No advisory preview.');
  assert.equal(panel.textContent,'');

  const tracking = fields=>({document:{...doc,tracking:{...doc.tracking,...fields}}});
  for(const bad of [tracking({status:'draft'}), tracking({id:'invalid?'}), tracking({version:'1'}),
    tracking({revision_history:[...history,history[1]]}),
    tracking({revision_history:[...history,{number:'3',date:date(11)}]}),
    tracking({revision_history:[{number:'01',date:date(10)},history[1]]}),
    tracking({version:'4',revision_history:[...history,{number:'3',date:date(10)},{number:'4',date:date(11)}]}),
    tracking({revision_history:new Array(65).fill(history[0])}),
    {document:{...doc,publisher:{...doc.publisher,namespace:'https://example.invalid/'}}},
    {...advisory,...page(a)}, {...advisory,vulnerabilities:new Array(257).fill({})},
    {...advisory,vulnerabilities:[{remediations:[{category:'vendor_fix',details:''}]}]},
    {...advisory,vulnerabilities:[{remediations:[{category:'constructor',details:'text'}]}]}]){
    await select(advisory);
    await select(bad);
    assert.equal(readiness.textContent,'No advisory preview.');
    assert.equal(panel.textContent,'');
    assert.match(status.textContent,/history cleared/);
  }
  assert.deepEqual(effects, []);
}
test().catch(error => { console.error(error); process.exitCode = 1; });
