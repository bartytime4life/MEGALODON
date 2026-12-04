const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');

const nodes = new Map(), document = {activeElement:null};
function textNode(tag, textContent='', className='') {
  return {
    tag, textContent, className, children:[], attrs:{}, handlers:{}, value:'',
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    setAttribute(key, value) { this.attrs[key] = value; },
    addEventListener(event, listener) { this.handlers[event] = listener; },
    focus() { document.activeElement = this; },
  };
}
function byId(id) {
  if (!nodes.has(id)) nodes.set(id,textNode('div'));
  return nodes.get(id);
}
function roomEndpoint(address, port) {
  return port === null ? address : `${address.includes(':') ? '['+address+']' : address}:${port}`;
}
const referenceExactKeys = (value, keys) => value!==null && typeof value==='object' && !Array.isArray(value)
  && Object.keys(value).length===keys.length && keys.every(key=>Object.hasOwn(value,key));
const context = vm.createContext({textNode,byId,document,roomEndpoint,referenceExactKeys});
vm.runInContext(fs.readFileSync(0,'utf8').replace('__RULE_CATALOG__','{"rules":[]}'),context);

const packet = (id, fields) => ({
  id, observed_at:'2026-12-04T10:00:00Z', src_ip:'192.0.2.1', dst_ip:'198.51.100.1',
  protocol:'TCP', src_port:40000, dst_port:443, tcp_flags:['SYN'], byte_count:'54',
  run_id:'7', source:'jsonl', run_status:'completed', termination_reason:'source_exhausted',
  ...fields,
});
context.rows = [
  packet('1',{observed_at:'2026-12-04T10:00:00.000019Z'}),
  packet('2',{observed_at:'2026-12-04T10:00:00.000018Z', tcp_flags:['SYN','ACK']}),
  packet('3',{observed_at:'2026-12-04T09:59:00Z', protocol:'UDP', tcp_flags:[], dst_port:53, dst_ip:'2001:db8::1'}),
  packet('4',{observed_at:'2026-12-04T09:59:00Z', protocol:'UDP', tcp_flags:[], dst_port:5353}),
  packet('5',{observed_at:'2026-12-04T09:58:00Z', tcp_flags:['RST']}),
];
const render = (expression='rows', stale=false, capture='null') => vm.runInContext(`renderRoomActivity(${expression},${stale},false,${capture})`,context);
const table = () => byId('room-activity-table').children[0];
const inspectButtons = () => table().children[1].children.map(row => row.children.at(-1).children[0]);
const labels = () => inspectButtons().map(button => button.textContent);
const details = () => byId('room-packet-fields').children.map(row => row.children[1].textContent);
const search = value => {
  const input = byId('room-packet-search');
  input.value = value;
  input.handlers.input();
};
const filter = value => {
  const input = byId('room-packet-filter');
  input.value = value;
  input.handlers.change();
};

render();
assert.deepEqual(labels(),['Inspect 1','Inspect 2','Inspect 4','Inspect 3','Inspect 5']);
assert.equal(byId('room-packet-details').hidden,true);
assert.match(byId('room-packet-status').textContent,/5 of 5 returned records/);

filter('syn');
assert.deepEqual(labels(),['Inspect 1']);
const first = inspectButtons()[0];
first.handlers.click();
assert.equal(document.activeElement,byId('room-packet-details-title'));
assert.equal(first.attrs['aria-pressed'],'true');
assert(details().includes('SYN'));
assert(details().includes('7 · completed'));

const rendered = table();
render('rows.map(row=>({...row,tcp_flags:[...row.tcp_flags]}))');
assert.equal(table(),rendered,'unchanged polling preserves the packet controls and selection');
render('rows',true);
assert.equal(table(),rendered);
assert.match(byId('room-packet-status').textContent,/^Stale view/);
assert.equal(byId('room-packet-details').hidden,false);
byId('room-packet-return').handlers.click();
assert.equal(document.activeElement,first);
assert.equal(byId('room-packet-details').hidden,true);

filter('rst');
assert.deepEqual(labels(),['Inspect 5']);
filter('all');
search('53');
assert.deepEqual(labels(),['Inspect 3'],'port terms are exact');
inspectButtons()[0].handlers.click();
assert(details().includes('[2001:db8::1]:53'));
search(' 2001:DB8 ');
assert.deepEqual(labels(),['Inspect 3'],'address fragments are case-insensitive');
assert.equal(byId('room-packet-details').hidden,false);
search('<script>');
assert.deepEqual(labels(),[]);
assert.match(byId('room-packet-status').textContent,/No packets match/);
assert.equal(byId('room-packet-details').hidden,true);

search('1');
assert.deepEqual(labels(),['Inspect 1'],'numeric record IDs are exact');
search('');
inspectButtons()[0].handlers.click();
assert(details().includes('7 · completed'));
render('rows.map(row=> row.id === "1" ? {...row,run_id:"8"} : row)');
assert.equal(byId('room-packet-details').hidden,true,'a reused record ID cannot silently change the selection');
assert.equal(byId('room-packet-fields').children.length,0);

context.capture = {producer:'tshark',segment:'a'.repeat(32),run_id:'7',interface:'eth0',
  interface_received:null,dropped:null,skipped:null};
assert.equal(vm.runInContext('validRoomCapture(capture)',context),true);
assert.equal(vm.runInContext('validRoomCapture({...capture,dropped:2})',context),false);
render('rows.map(row=>({...row,run_status:"running",termination_reason:null}))',false,'{...capture}');
inspectButtons()[0].handlers.click();
assert(details().includes('TShark · managed HUD capture'));
assert(details().includes('eth0'));
assert(details().includes('Unknown'));
assert(details().includes('7 · running'));
Object.assign(context.capture,{interface_received:500,dropped:0,skipped:1});
render('rows',false,'{...capture}');
assert.equal(byId('room-packet-details').hidden,false,'finishing the same capture keeps the packet open');
assert(details().includes('7 · completed'));
assert.equal(document.activeElement,byId('room-packet-details-title'));
const kept = table();
render('rows',false,'{...capture,skipped:2}');
assert.equal(table(),kept);
assert(details().includes('0 dropped · 500 received'));
assert(details().includes('Unknown · full capture coverage unverified'));
render('rows.map(row=>({...row,run_status:"running",termination_reason:null}))',false,'{...capture}');
inspectButtons()[0].handlers.click();
render('rows.map(row=>row.id==="1"?{...row,byte_count:"100"}:row)',false,'{...capture}');
assert.equal(byId('room-packet-details').hidden,true,'a receipt outcome cannot mask changed packet metadata');
render('rows',false,'{...capture}');
inspectButtons()[0].handlers.click();
render('rows',false,'{...capture, segment:"b".repeat(32), run_id:"8"}');
assert.equal(byId('room-packet-details').hidden,true);
inspectButtons()[0].handlers.click();
assert(details().includes('JSONL · declared source'));
assert(!details().includes('TShark · managed HUD capture'));
inspectButtons()[0].handlers.click();
vm.runInContext('showRetainedPacketReferences()',context);
assert.equal(byId('room-packet-controls').hidden,true);
assert.match(byId('room-packet-status').textContent,/Return to latest/);
assert.equal(byId('room-packet-details').hidden,true);
render('[]');
assert.equal(byId('room-packet-controls').hidden,false);
assert.equal(byId('room-packet-filter').disabled,true);
assert.match(byId('room-packet-status').textContent,/No saved packet metadata/);
