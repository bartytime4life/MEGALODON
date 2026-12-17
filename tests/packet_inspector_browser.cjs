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
// The Python harness supplies the production exact-key helper in the script.
const handoffs=[];
const navigations=[], revealed=[];
const window={MegalodonFindings:{openPacketFinding(...args){handoffs.push(args);return true;}}};
const context = vm.createContext({textNode,byId,document,roomEndpoint,window,
  navigateWorkspace:name=>navigations.push(name),revealTargetDisclosure:target=>revealed.push(target)});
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
const render = (expression='rows', stale=false, capture='null', findings='[]', generatedAt='null') => vm.runInContext(`renderRoomActivity(${expression},${stale},false,${capture},${findings},${generatedAt})`,context);
const table = () => byId('room-activity-table').children[0];
const inspectButtons = () => table().children[1].children.map(row => row.children.at(-1).children[0]);
const labels = () => inspectButtons().map(button => button.textContent);
const details = () => byId('room-packet-fields').children.map(row => row.children[1].textContent);
const quality = () => {
  const row=byId('room-packet-fields').children.find(r=>r.children[0].textContent==='Evidence quality');
  assert.ok(row,'evidence quality row must be present');
  return [row.attrs['data-quality'],row.children[1].textContent];
};
const notice = byId('room-packet-selection-status');
let noticeText = notice.textContent, noticeWrites = 0;
Object.defineProperty(notice,'textContent',{get:()=>noticeText,set:value=>{noticeText=value;noticeWrites++;}});
byId('room-packet-details').contains = node => [byId('room-packet-details-title'),byId('room-packet-return')].includes(node);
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
assert.deepEqual(quality(),['unknown','No matched managed receipt · coverage unknown']);
assert(details().includes('Saved packet metadata · native protocol dissection not established in this view'));

const rendered = table();
render('rows.map(row=>({...row,tcp_flags:[...row.tcp_flags]}))');
assert.equal(table(),rendered,'unchanged polling preserves the packet controls and selection');
render('rows',true);
assert.equal(table(),rendered);
assert.match(byId('room-packet-status').textContent,/^Stale view/);
assert.equal(byId('room-packet-details').hidden,false);
assert(details().includes('Stale · last returned metadata; current state unverified'));
assert.deepEqual(quality(),['stale','Stale snapshot · current evidence unverified']);
render('rows');
assert(!details().some(value=>value.startsWith('Stale')),'recovery removes the stale detail label');
assert.equal(document.activeElement,byId('room-packet-details-title'));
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
assert.match(notice.textContent,/hidden by the current search or filter/);
assert.equal(byId('room-packet-fields').children.length,0);
search('1');
assert.equal(notice.textContent,'','new filter clears the previous selection notice');
assert.deepEqual(labels(),['Inspect 1'],'numeric record IDs are exact');
search('');
inspectButtons()[0].handlers.click();
assert(details().includes('7 · completed'));
render('rows.map(row=> row.id === "1" ? {...row,run_id:"8"} : row)');
assert.equal(byId('room-packet-details').hidden,true,'a reused record ID cannot silently change the selection');
assert.equal(byId('room-packet-fields').children.length,0);
assert.match(notice.textContent,/recorded packet details changed/);
assert.equal(document.activeElement,byId('room-activity-table'));
const written = noticeWrites;
render('rows.map(row=> row.id === "1" ? {...row,run_id:"8"} : row)');
assert.equal(noticeWrites,written,'unchanged poll does not repeat the selection announcement');
context.capture = {producer:'tshark',segment:'a'.repeat(32),run_id:'7',interface:'eth0',
  interface_received:null,dropped:null,skipped:null};
for (const expression of ['null','undefined','[]','{}','42','"not a receipt"','true']) {
  assert.equal(vm.runInContext(`validRoomCapture(${expression})`,context),false,`invalid receipt ${expression} must be false, not throw`);
}
assert.equal(vm.runInContext('validRoomCapture(capture)',context),true);
assert.equal(vm.runInContext('validRoomCapture({...capture,dropped:2})',context),false);
render('rows.map(row=>({...row,run_status:"running",termination_reason:null}))',false,'{...capture}');
inspectButtons()[0].handlers.click();
assert(details().includes('TShark · managed HUD capture'));
assert(details().includes('eth0'));
assert(details().includes('Unknown'));
assert(details().includes('7 · running'));
assert(details().includes('Running · final receipt pending'));
assert.deepEqual(quality(),['pending','Recording running · final receipt pending']);
assert(details().some(value=>/Reported drop and received counts are unknown.*Skipped metadata count is unknown.*Full capture coverage remains unverified/.test(value)));
Object.assign(context.capture,{interface_received:500,dropped:0,skipped:1});
render('rows',false,'{...capture}');
assert.equal(byId('room-packet-details').hidden,false,'finishing the same capture keeps the packet open');
assert(details().includes('7 · completed'));
assert(details().includes('Completed · source exhausted'));
assert(details().some(value=>/No drops reported.*skipped 1 metadata row\..*Full capture coverage remains unverified/.test(value)));
assert.equal(document.activeElement,byId('room-packet-details-title'));
assert.equal(notice.textContent,'','same-record final receipt does not announce invalidation');
const kept = table();
render('rows',false,'{...capture,skipped:2}');
assert.equal(table(),kept);
assert(details().includes('0 dropped · 500 received'));
assert(details().includes('Unknown · full capture coverage unverified'));
assert.deepEqual(quality(),['limited','Metadata rows skipped']);
assert(details().some(value=>/No drops reported.*skipped 2 metadata rows.*Session counts span recording segments/.test(value)));
render('rows',false,'{...capture,dropped:2,skipped:0}');
assert(details().includes('Incomplete · drops reported'));
assert.deepEqual(quality(),['limited','Packet drops reported']);
assert(details().some(value=>/reported drops.*No metadata rows reported skipped.*Full capture coverage remains unverified/.test(value)));
// Counter states are independent; zero is not unknown and not full coverage.
for(const [receipt,run,expected] of [
  [{dropped:2,interface_received:500,skipped:3}, {}, ['limited','Packet drops and skipped metadata reported']],
  [{dropped:0,interface_received:500,skipped:0}, {}, ['bounded','No drops or skipped metadata reported · full coverage unverified']],
  [{dropped:null,interface_received:null,skipped:0}, {}, ['unknown','Receipt counters unknown · coverage unverified']],
  [{dropped:0,interface_received:500,skipped:0}, {run_status:'failed',termination_reason:'interrupted'}, ['limited','Ingestion failed · coverage unverified']],
  [{dropped:0,interface_received:500,skipped:0}, {run_status:'incomplete',termination_reason:'event_limit_reached'}, ['limited','Ingestion incomplete · coverage unverified']],
]) {
  context.qualityCase={...context.capture,...receipt};
  context.qualityEvent={...context.rows[0],...run};
  vm.runInContext('renderRoomPacketFields(byId("room-packet-fields"),qualityEvent,qualityCase)',context);
  assert.deepEqual(quality(),expected);
  assert(details().some(value=>/Full capture coverage remains unverified/.test(value)));
  assert(details().includes('Saved packet metadata · native protocol dissection not established in this view'));
}
for(const receipt of [{...context.capture,run_id:'8'}, {...context.capture,skipped:undefined}]) {
  context.qualityCase=receipt;
  vm.runInContext('renderRoomPacketFields(byId("room-packet-fields"),rows[0],qualityCase)',context);
  assert.deepEqual(quality(),['unknown','No matched managed receipt · coverage unknown']);
  assert(!details().includes('TShark · managed HUD capture'));
  assert(details().some(value=>/No matched managed recording receipt/.test(value)));
}
// Every valid terminal outcome preserves the selected packet and focus.
for (const [outcome,reason,label] of [
  ['incomplete','event_limit_reached','Incomplete · configured event limit reached'],
  ['failed','failed','Failed · ingestion error recorded'],
  ['failed','interrupted','Failed · interrupted'],
]) {
  render('rows.map(row=>({...row,run_status:"running",termination_reason:null}))',false,'{...capture}');
  inspectButtons()[0].handlers.click();
  render(`rows.map(row=>({...row,run_status:${JSON.stringify(outcome)},termination_reason:${JSON.stringify(reason)}}))`,false,'{...capture}');
  assert.equal(byId('room-packet-details').hidden,false);
  assert.equal(document.activeElement,byId('room-packet-details-title'));
  assert(details().includes(label));
  assert.equal(notice.textContent,'');
}
render('rows.map(row=>({...row,run_status:"running",termination_reason:null}))',false,'{...capture}');
inspectButtons()[0].handlers.click();
render('rows.map(row=>row.id==="1"?{...row,byte_count:"100"}:row)',false,'{...capture}');
assert.equal(byId('room-packet-details').hidden,true,'a receipt outcome cannot mask changed packet metadata');
assert.match(notice.textContent,/recorded packet details changed/);
render('rows',false,'{...capture}');
inspectButtons()[0].handlers.click();
// Simulate focus on the old row's button before a segment transition.
inspectButtons()[0].focus();
render('rows',false,'{...capture, segment:"b".repeat(32), run_id:"8"}');
assert.equal(byId('room-packet-details').hidden,true);
assert.equal(byId('room-packet-fields').children.length,0);
assert.match(notice.textContent,/recording segment changed/);
assert.equal(document.activeElement,byId('room-activity-table'),'focus cannot follow a reused ID across segments');
const rotationWrites = noticeWrites;
render('rows',false,'{...capture, segment:"b".repeat(32), run_id:"8"}');
assert.equal(noticeWrites,rotationWrites);
inspectButtons()[0].handlers.click();
assert(details().includes('JSONL · declared source'));
assert(!details().includes('TShark · managed HUD capture'));
assert(details().some(value=>/No matched managed recording receipt/.test(value)));
assert.equal(notice.textContent,'');
render('rows.filter(row=>row.id!=="1")',false,'{...capture, segment:"b".repeat(32), run_id:"8"}');
assert.equal(byId('room-packet-fields').children.length,0);
assert.match(notice.textContent,/no longer in the returned records/);
assert.equal(document.activeElement,byId('room-activity-table'));
render('rows',false,'{...capture}');
inspectButtons()[0].handlers.click();
render('rows',false,'null');
assert.match(notice.textContent,/recording provenance changed/);
assert.equal(byId('room-packet-details').hidden,true);
inspectButtons()[0].handlers.click();
vm.runInContext('showRetainedPacketReferences()',context);
assert.equal(byId('room-packet-controls').hidden,true);
assert.match(byId('room-packet-status').textContent,/Return to latest/);
assert.equal(notice.textContent,'');
assert.equal(byId('room-packet-details').hidden,true);
render('[]');
assert.equal(byId('room-packet-controls').hidden,false);
assert.equal(byId('room-packet-filter').disabled,true);
assert.match(byId('room-packet-status').textContent,/No saved packet metadata/);

// The inspector never claims a global relationship from a reused local ID.
context.linked = [
  {id:'7',event_id:'1',rule_id:'SYN_FLOOD',severity:'MEDIUM',detected_at:'2026-12-04T10:00:00Z'},
  {id:'8',event_id:'2',rule_id:'SYN_FLOOD',severity:'LOW',detected_at:'2026-12-04T10:00:00Z'},
];
const relatedList = () => byId('room-packet-related-list').children;
const relatedText = () => relatedList().map(li=>li.children.map(child=>child.textContent));
const guide = byId('room-packet-related-guide');
const status = byId('room-packet-related-status');
render('rows',false,'{...capture}','linked');
inspectButtons()[0].handlers.click();
assert.equal(relatedList().length,1,'only this packet’s exact event_id in the same returned projection');
assert(relatedText()[0].includes('detector:'+'a'.repeat(32)+':7'));
assert.equal(guide.hidden,false);
assert.match(status.textContent,/1 linked finding.*not proof/);
const packetTable=table(), linkedFields=byId('room-packet-fields').children;
render('rows',false,'{...capture}','linked.filter(row=>row.event_id!=="1")');
assert.equal(table(),packetTable,'finding-only polling preserves rows');
assert.equal(byId('room-packet-fields').children,linkedFields,'finding-only polling preserves packet detail');
assert.equal(relatedList().length,0);
assert.equal(guide.hidden,true);
assert.match(status.textContent,/No linked findings returned.*do not establish safe activity/);
render('rows',false,'{...capture}','linked');
assert.equal(relatedList().length,1);
search('192.0.2');
assert(relatedText()[0].includes('detector:'+'a'.repeat(32)+':7'),'filter retains links from this same returned view');
search('');
byId('room-packet-findings-link').focus();
render('rows',true,'{...capture}','linked');
assert.equal(relatedList().length,1);
assert(!relatedText()[0].some(x=>x.startsWith('detector:')));
assert.equal(guide.hidden,true);
assert.match(status.textContent,/Stale snapshot/);
assert.equal(document.activeElement,byId('room-packet-details-title'));
render('rows',false,'{...capture}','linked');
assert(relatedText()[0].includes('detector:'+'a'.repeat(32)+':7'));
render('rows',false,'{...capture,segment:"b".repeat(32)}','linked');
assert.equal(relatedList().length,0,'segment rotation clears old related finding list');
assert.equal(guide.hidden,true);
inspectButtons()[0].handlers.click();
assert(relatedText()[0].includes('detector:'+'b'.repeat(32)+':7'));
render('rows',false,'{...capture,segment:"b".repeat(32),run_id:"8"}','linked');
assert(!relatedText()[0].some(x=>x.startsWith('detector:')),'run-mismatched receipt cannot qualify links');
assert.match(status.textContent,/Source-qualified references are unavailable/);
assert.equal(guide.hidden,true);
render('rows',false,'null','linked');
inspectButtons()[0].handlers.click();
assert.equal(relatedList().length,1,'legacy projection still shows its local linked observation');
assert(!relatedText()[0].some(x=>x.startsWith('detector:')));
assert.equal(guide.hidden,true);
vm.runInContext('showRetainedPacketReferences()',context);
assert.equal(relatedList().length,0);
assert.equal(status.textContent,'');

// A direct review may only use the current fresh, qualified Traffic view.
context.freshStamp = new Date().toISOString();
context.expiredStamp = new Date(Date.now()-301000).toISOString();
render('rows',false,'{...capture}','linked','freshStamp');
inspectButtons()[0].handlers.click();
const reviewButton=()=>relatedList()[0]?.children.find(n=>n.tag==='button');
const direct=reviewButton();assert(direct);
assert.equal(direct.attrs['aria-label'],'Open exact finding detector:'+'a'.repeat(32)+':7');
direct.handlers.click();
assert.equal(handoffs.length,1);assert.equal(handoffs[0][0],'detector:'+'a'.repeat(32)+':7');
assert.equal(handoffs[0][1].id,'1');assert.equal(handoffs[0][2].segment,'a'.repeat(32));
// Polling a changed finding list replaces the button but retains exact focus.
direct.focus();
render('rows',false,'{...capture}','linked.concat({...linked[0],id:"9"})','freshStamp');
assert.notEqual(reviewButton(),direct);assert.equal(document.activeElement,reviewButton());
direct.handlers.click();assert.equal(handoffs.length,1,'detached control does not hand off');
const activeReview=reviewButton();
vm.runInContext('packetInspector.generatedAt=expiredStamp',context);
activeReview.handlers.click();assert.equal(handoffs.length,1,'expiry is checked on activation');
assert.match(notice.textContent,/no longer current/);
render('rows',true,'{...capture}','linked','expiredStamp');
assert.equal(reviewButton(),undefined);assert.equal(guide.hidden,true);
render('rows',false,'{...capture}','linked','freshStamp');
assert(reviewButton());
const previousReview=reviewButton();
render('rows',false,'{...capture,segment:"b".repeat(32)}','linked','freshStamp');
assert.equal(relatedList().length,0);
previousReview.handlers.click();assert.equal(handoffs.length,1,'rotation revokes direct controls');

// The return journey checks the currently returned qualified packet,
// including the original metadata, segment, current filters and freshness.
const [, original, receipt]=handoffs[0];
const back=window.MegalodonPackets.returnToPacket;
assert.equal(back(original,receipt.segment),true);
assert.equal(byId('room-packet-details').hidden,true,'a same-ID packet in a different segment is refused');
assert.equal(document.activeElement,byId('room-packet-title'));
assert.match(notice.textContent,/Original packet is unavailable/);
render('rows',false,'{...capture}','linked','freshStamp');
assert.equal(back(original,receipt.segment),true);
assert.equal(byId('room-packet-details').hidden,false);
assert.equal(document.activeElement,byId('room-packet-details-title'));
assert.equal(navigations.at(-1),'analysis');
assert.equal(revealed.at(-1),byId('room-packet-details-title'));
assert.match(notice.textContent,/Returned to the exact saved packet/);
search('not present');
assert.equal(back(original,receipt.segment),true);
assert.equal(byId('room-packet-details').hidden,true);
assert.equal(byId('room-packet-search').value,'not present','return preserves the existing search');
search('');
render('rows',true,'{...capture}','linked','expiredStamp');
assert.equal(back(original,receipt.segment),true);
assert.equal(byId('room-packet-details').hidden,true,'stale return is refused');
render('rows.map(row=>row.id==="1"?{...row,byte_count:"99"}:row)',false,'{...capture}','linked','freshStamp');
assert.equal(back(original,receipt.segment),true);
assert.equal(byId('room-packet-details').hidden,true,'changed metadata is refused');
render('rows.filter(row=>row.id!=="1")',false,'{...capture}','[]','freshStamp');
assert.equal(back(original,receipt.segment),true);
assert.equal(byId('room-packet-details').hidden,true,'a packet outside the returned window is refused');
render('rows',false,'{...capture}','linked','freshStamp');
const running={...original,run_status:'running',termination_reason:null};
assert.equal(back(running,receipt.segment),true);
assert.equal(byId('room-packet-details').hidden,false,'the same recording may finish while reviewing its finding');
