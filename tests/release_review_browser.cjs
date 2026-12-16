const assert = require('node:assert/strict');
const vm = require('node:vm');
const {code, output} = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));

class Element {
  constructor() {this.children=[]; this.events={}; this.textContent='';}
  addEventListener(name, fn) {this.events[name]=fn;}
  append(child) {this.children.push(child);}
  replaceChildren(...children) {this.children=children;}
  text() {return [this.textContent,...this.children.map(c=>c.text())].join(' ');}
}
const elements=new Map();
function get(id){
  if(!elements.has(id)) elements.set(id,new Element());
  return elements.get(id);
}
const picker=get('release-pick'), view=get('release-output'), status=get('release-status');
picker.type='file';
const document={getElementById:get,createElement:()=>new Element(),createDocumentFragment:()=>new Element()};
const window=new Element();
vm.runInNewContext(code,{document,window,TextDecoder});
function choose(text,read){
  const bytes=Buffer.from(text);
  picker.files=[{size:bytes.byteLength, name:'private-sentinel', arrayBuffer:read||(()=>bytes)}];
  return picker.events.change();
}
async function reject(text){
  await choose(text);
  assert.equal(view.text(),'');
  assert.match(status.textContent,/Coverage unknown/);
  assert.doesNotMatch(status.textContent,/sentinel/);
}
(async()=>{
  await choose(output);
  assert.match(view.text(),/90 → 89/);
  assert.match(view.text(),/5 unchanged/);
  assert.match(view.text(),/Removed .*black-marble-2016.jpg/);
  assert.match(view.text(),/SBOM changed/);
  assert.match(view.text(),/2026-09-20T23:59:59Z/);
  assert.match(view.text(),/0 → 0/);
  assert.doesNotMatch(view.text(),/private-sentinel/);
  const older=JSON.parse(output);
  for(const side of [older.before,older.after]){
    delete side.generated_at;
    delete side.runtime_entries;
  }
  await choose(JSON.stringify(older));
  assert.match(view.text(),/Unknown → Unknown/);
  assert.match(view.text(),/Date unknown/);
  const other=JSON.parse(output);
  const files=other.changes.files;
  files.changed['bundled-file:megalodon/assets/example.txt']=['hashes'];
  files.unchanged_count--;
  await choose(JSON.stringify(other));
  assert.match(view.text(),/Fields · hashes/);
  for(const mutate of [
    p=>p.before.counts.files++,
    p=>delete p.before.counts,
    p=>p.after.runtime_entries=null,
    p=>p.before.generated_at='2026-02-30T00:00:00Z',
    p=>p.after.sbom_sha256=p.before.sbom_sha256,
    p=>p.authentication='verified',
    p=>p.before.source.commit='a'.repeat(39),
    p=>p.after.counts.sources=-1,
    p=>p.changes.files.removed[0]='bundled-file:megalodon/../private-sentinel',
    p=>p.changes.groups.removed[0]='<script>private-sentinel</script>',
    p=>{p.changes.files.added.push(p.changes.files.removed[0]);p.after.counts.files++;},
    p=>p.before.extra='private-sentinel',
  ]){
    const p=JSON.parse(output);
    mutate(p);
    await reject(JSON.stringify(p));
  }
  await reject(output.replace('{"after"', '{"after":null,"after"'));
  await reject('{"before":');
  let reads=0;
  await choose('x'.repeat(262145),()=>{reads++;});
  assert.equal(reads,0);
  let finish;
  const pending=()=>choose(output,()=>new Promise(resolve=>{finish=()=>resolve(Buffer.from(output));}));
  const first=pending();
  await reject('{}');
  finish();
  await first;
  assert.equal(view.text(),'');
  const second=pending();
  get('release-clear').events.click();
  finish();
  await second;
  assert.equal(view.text(),'');
  await choose(output);
  window.events.pagehide();
  assert.equal(view.text(),'');
  assert.equal(picker.value,'');
})().catch(e=>{console.error(e);process.exitCode=1;});
