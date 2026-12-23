// Synthetic publication history. Timers stay dormant and all external effects are forbidden.
const assert = require('node:assert/strict'), vm = require('node:vm');
const code = require('node:fs').readFileSync(0, 'utf8');
const nodes = new Map(), effects = [];
function node(tag) {
  if (tag === 'a') effects.push('link');
  return {
    text: '', children: [], events: {}, attrs: {}, value: '', className: '', hidden: false, disabled: false,
    get textContent() { return this.text + this.children.map(c => c.textContent ?? c).join(' '); },
    set textContent(value) { this.text = String(value); this.children = []; },
    set innerHTML(value) { effects.push('markup'); },
    append(...values) { this.children.push(...values); },
    replaceChildren(...values) { this.text = ''; this.children = values; },
    addEventListener(type, fn) { this.events[type] = fn; },
    getAttribute(key) { return this.attrs[key] ?? null; },
    setAttribute(key, value) { this.attrs[key] = value; },
    contains() { return false; }
  };
}
function get(id) {
  if (!nodes.has(id)) nodes.set(id, node());
  return nodes.get(id);
}
get('knowledge-setup').setAttribute('aria-labelledby', 'knowledge-title');
get('findings-workbench').setAttribute('data-findings-owned', 'true');
const timeline = id => get('ki-timeline-' + id);
timeline('source').value = timeline('kind').value = 'all';
vm.runInNewContext(code, {
  document: {getElementById:get, createElement:node, addEventListener() {}, hidden:false},
  URL, AbortController, setTimeout() { return 1; }, clearTimeout() {}, fetch() { effects.push('fetch'); }
});

const first = '2026-12-01T00:00:00Z', last = '2026-12-02T00:00:00Z';
const ms = ID => ({ID, Alias:ID, DocumentTitle:'Demo <em>release</em>', Severity:null,
  InitialReleaseDate:first, CurrentReleaseDate:last, CvrfUrl:'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/' + ID});
const bundle = (...value) => JSON.stringify({'@odata.context':'https://api.msrc.microsoft.com/$metadata#Updates', value});
const record = ms('2026-Dec'), single = bundle(record);
const path = '2017/cisco-sa-sample_a.b.json', line = path + ',2026-12-03T00:00:00Z';
const rows = () => timeline('list').children.map(item => item.textContent);
const status = supplier => get('ki-' + supplier + '-status').textContent;
function read(supplier, raw, size = Buffer.byteLength(raw), text = async () => raw) {
  const file = get('ki-' + supplier + '-file');
  file.files = [{size,text}];
  return file.events.change();
}
function filter(key, value) {
  timeline(key).value = value;
  timeline(key).events[key === 'filter' ? 'input' : 'change']();
}
async function test() {
  await read('ms', bundle({...ms('Dec-2026'),CurrentReleaseDate:'1753-01-01T00:00:00Z'},record));
  assert.equal(rows().length, 2);
  assert.match(rows()[0], /2026-Dec/);
  assert.match(rows()[0], /Demo <em>release<\/em>/);
  assert.match(rows()[1], /Dec-2026/);
  assert.match(rows()[1], /Date conflict/);
  await read('cisco', path + ',' + first + '\r\n' + line + '\r\n');
  assert.equal(rows().length, 4);
  assert.ok(rows()[0].includes(path));
  filter('source', 'ms');
  filter('kind', 'gap');
  assert.equal(rows().length, 1);
  assert.match(rows()[0], /Date conflict/);
  filter('kind', 'fix');
  assert.equal(rows().length, 0);
  filter('kind', 'all');
  filter('source', 'all');
  filter('filter', 'SaMpLe');
  assert.equal(rows().length, 2);
  filter('filter', '');
  await read('cisco','\uFEFF"'+path+'","'+last+'"\r\n');
  await read('ms',bundle({...record,CurrentReleaseDate:first}));
  assert.match(rows().join(' '),/Initial release/);
  filter('filter','2026-12-02');
  assert.equal(rows().length,1);
  assert.ok(rows()[0].includes(path));
  timeline('reset').events.click();

  const manyMS = Array.from({length:501}, (_,i) => ms((2010 + Math.floor(i/12)) + '-M' + (i%12+1)));
  const manyCisco = Array.from({length:5001}, (_,i) => '2026/cisco-sa-demo-' + i + '.json,' + last);
  await read('ms', bundle(...manyMS.slice(0,500)));
  await read('cisco', manyCisco.slice(0,5000).join('\n'));
  assert.match(timeline('status').textContent, /of 5,?500/);
  const initial = rows();
  assert.equal(initial.length, 8);
  timeline('next').events.click();
  assert.notDeepEqual(rows(), initial);
  timeline('prev').events.click();
  assert.deepEqual(rows(), initial);
  for (const [supplier,valid,limit,invalid] of [
    ['ms',single,1048576, ['{',bundle(),bundle(record,record),bundle(...manyMS),
      bundle({...record,Alias:'other'}),bundle({...record,CvrfUrl:'https://example.invalid/'}),
      bundle({...record,InitialReleaseDate:'2026-02-30T10:00:00Z'})]],
    ['cisco',line,524288, ['path,date',line+'\n'+line,manyCisco.join('\n'),
      line.replace('2017/', '2026/../'),line.replace('T00:', 'T27:'),line.replace('Z','')]]
  ]) {
    const other = supplier === 'ms' ? 'cisco' : 'ms';
    await read(other, other === 'ms' ? single : line);
    const expected = other === 'ms' ? record.ID : path;
    for (const bad of invalid) {
      await read(supplier,valid);
      assert.equal(rows().length, 2);
      await read(supplier,bad);
      assert.match(status(supplier), /Cannot read/);
      assert.equal(rows().length, 1);
      assert.ok(rows()[0].includes(expected));
    }
    let attempts = 0;
    await read(supplier,valid,limit+1,async () => {attempts++;return valid;});
    assert.equal(attempts, 0);
    assert.match(status(supplier), /Cannot read/);
    for (const replacement of [null, supplier === 'ms' ? bundle(ms('2026-Nov')) : line.replace('sample','other')]) {
      let finish;
      const pending = read(supplier,valid,100,() => new Promise(resolve => {finish = resolve;}));
      if (replacement) await read(supplier,replacement);
      else get('ki-' + supplier + '-clear').events.click();
      const before = [status(supplier),rows()];
      assert.equal(rows().length, replacement ? 2 : 1);
      finish(valid);
      await pending;
      assert.deepEqual([status(supplier),rows()],before);
    }
  }
  get('ki-ms-clear').events.click();
  get('ki-cisco-clear').events.click();
  assert.equal(rows().length, 0);
  // A change to the other supplier must not cancel a still-current read.
  let finish;
  const pending = read('ms',single,100,() => new Promise(resolve => {finish = resolve;}));
  await read('cisco',line);
  assert.equal(rows().length,1);
  finish(single);
  await pending;
  assert.equal(rows().length,2);
  assert.deepEqual(effects, []);

  // The advisory, current ABB index and Ubuntu notice describe different records.
  const abbRow = id => ({id,title:'Test unit',published:first,updated:last,format:{version:'2.0'},
    content:{src:'https://psirt.abb.com/csaf/2026/'+id+'.json',type:'application/json'}});
  const abbIndex = id => JSON.stringify({feed:{id:'abb-security-advisories-csaf-feed-tlp-white',
    updated:last,entry:[abbRow(id)]}});
  const advisory = JSON.stringify({document:{category:'csaf_security_advisory',csaf_version:'2.0',
    publisher:{name:'ABB PSIRT',category:'vendor',
      namespace:'https://www.abb.com/global/en/company/about/cybersecurity/alerts-and-notifications'},
    tracking:{status:'final',id:'A2',version:'2',initial_release_date:first,current_release_date:first,
      revision_history:[{number:'1',date:first},{number:'2',date:first}]}},
    vulnerabilities:[{remediations:[{category:'vendor_fix',details:'For testing only'}]}]});
  const notice = JSON.stringify({notices:[{type:'USN',is_hidden:false,id:'USN-1234-1',
    published:'2026-12-02T10:00:00',release_packages:{noble:[{is_source:true,name:'demo',version:'1'}]}}]});
  await read('abb',abbIndex('a1'));
  await read('abb',abbIndex('a2'));
  await read('abb',advisory);
  await read('usn',notice);
  assert.match(timeline('total').textContent,/Microsoft 1.*Cisco 1.*Ubuntu 1.*ABB 2/);
  assert.equal(rows().length,5);
  assert.doesNotMatch(rows().join(' '),/a1/);
  filter('kind','fix');
  assert.equal(rows().length,1);
  assert.match(rows()[0],/Vendor fix labels 1/);
  filter('source','abb');
  filter('kind','revised');
  assert.equal(rows().length,2,'two numbered revisions can share an instant');
  filter('source','all');
  filter('kind','gap');
  assert.equal(rows().length,2);
  get('ki-usn-clear').events.click();
  assert.equal(rows().length,1);
  await read('abb','{}');
  timeline('reset').events.click();
  assert.equal(rows().length,2);
  assert.deepEqual(effects,['link'],'only the existing Ubuntu notice link is created');
}
// An unsettled promise without any live handles must not count as success.
process.exitCode = 1;
test().then(() => {process.exitCode = 0;}, error => console.error(error));
